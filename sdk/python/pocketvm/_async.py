from __future__ import annotations

import asyncio
import os
import time
from typing import Any, Callable, Dict, Generator, Mapping, Optional, Sequence, Union

from . import _wire as wire
from ._wire import Command, CommandFailed, CommandTimeout, Data, OnOutput, PocketError, Result, Url


class _Conn:
    """One connection to pocketd. Each operation has its own, so they never wait for each other."""

    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter

    @classmethod
    async def open(cls) -> "_Conn":
        c = cls()
        for last in (False, True):
            try:
                c.reader, c.writer = await asyncio.open_unix_connection(
                    wire.socket_path(), limit=wire.MAX_LINE
                )
                break
            except (FileNotFoundError, ConnectionRefusedError) as e:
                if last:
                    raise PocketError(f"cannot reach pocketd: {e}", "daemon") from e
                await asyncio.get_running_loop().run_in_executor(None, wire.start_daemon)
        try:
            wire.check_peer(c.writer.get_extra_info("socket"))
            await c.send(wire.hello())
            await c.answer(0)
        except BaseException:
            c.close()
            raise
        return c

    async def send(self, data: bytes) -> None:
        try:
            self.writer.write(data)
            await self.writer.drain()
        except (BrokenPipeError, ConnectionResetError) as e:
            raise wire.lost() from e

    async def message(self) -> Dict[str, Any]:
        try:
            return wire.parse(await self.reader.readline())
        except (BrokenPipeError, ConnectionResetError) as e:
            raise wire.lost() from e

    async def answer(self, id: int, event: Optional[Callable[[str], None]] = None) -> Any:
        while True:
            m = await self.message()
            if m.get("id") != id and "error" not in m:
                continue
            if "error" in m:
                raise wire.error(m["error"])
            if "result" in m:
                return m["result"]
            if event and m.get("event") == "progress":
                event(m["data"])

    async def exactly(self, n: int) -> bytes:
        try:
            return await self.reader.readexactly(n)
        except (asyncio.IncompleteReadError, BrokenPipeError, ConnectionResetError) as e:
            raise wire.lost() from e

    async def rest(self) -> bytes:
        return await self.reader.readline()

    def close(self) -> None:
        self.writer.close()


# The event loop itself holds tasks only weakly.
_running: "set[asyncio.Task[Result]]" = set()


async def _call(op: str, **fields: Any) -> Any:
    c = await _Conn.open()
    try:
        await c.send(wire.line(1, op, **fields))
        return await c.answer(1)
    finally:
        c.close()


class AsyncProcess:
    """A command that runs in the VM while the program does other things."""

    def __init__(self, command: Command, output: wire.Output, conn: _Conn):
        self.command = command
        self._out = output
        self._conn = conn
        self._sending = asyncio.Lock()
        self._waiting: Dict[int, "asyncio.Future[None]"] = {}
        self._next = 1
        self._task: "asyncio.Task[Result]"

    @classmethod
    async def _start(
        cls, command: Command, fields: Dict[str, Any], output: wire.Output, stdin: bool, stays: bool
    ) -> "AsyncProcess":
        conn = await _Conn.open()
        try:
            await conn.send(wire.line(1, "run", stdin=stdin, keep_running=stays, **fields))
            m = await conn.message()
            if "error" in m:
                raise wire.error(m["error"])
        except BaseException:
            conn.close()
            raise
        p = cls(command, output, conn)
        p._task = asyncio.ensure_future(p._read())
        _running.add(p._task)
        p._task.add_done_callback(_running.discard)
        # Whoever does not wait for it need not hear how it ended.
        p._task.add_done_callback(lambda t: t.cancelled() or t.exception())
        return p

    async def _read(self) -> Result:
        try:
            while True:
                m = await self._conn.message()
                if m["id"] != 1:
                    waiting = self._waiting.pop(m["id"], None)
                    if waiting and not waiting.done():
                        if "error" in m:
                            waiting.set_exception(wire.error(m["error"]))
                        else:
                            waiting.set_result(None)
                elif "error" in m:
                    raise wire.error(m["error"])
                elif "result" in m:
                    return self._out.result(m["result"])
                else:
                    self._out.event(m)
        finally:
            # This ends the command if it is not over, as after an error in a callback.
            self._conn.close()
            for waiting in self._waiting.values():
                if not waiting.done():
                    waiting.set_exception(wire.NotFound("the command has ended", "not_found"))
            self._waiting.clear()

    async def _ask(self, op: str, **fields: Any) -> None:
        async with self._sending:
            if self._task.done():
                raise wire.NotFound("the command has ended", "not_found")
            self._next += 1
            answered = asyncio.get_running_loop().create_future()
            self._waiting[self._next] = answered
            await self._conn.send(wire.line(self._next, op, to=1, **fields))
        await answered

    @property
    def stdout(self) -> str:
        """What it wrote so far; the last 16 MiB or more."""
        return self._out.streams["stdout"].text()

    @property
    def stderr(self) -> str:
        return self._out.streams["stderr"].text()

    @property
    def running(self) -> bool:
        return not self._task.done()

    async def send(self, data: Data) -> None:
        """Writes to its input. Returns when the VM has it."""
        for part in wire.inputs(data):
            await self._ask("input", data=part)

    async def close_stdin(self) -> None:
        """Ends its input. A command that ends because of it may be gone before the answer."""
        try:
            await self._ask("input", end=True)
        except wire.NotFound:
            pass

    async def signal(self, number: int) -> None:
        """Sends a signal to the command and what it started."""
        try:
            await self._ask("signal", signal=int(number))
        except wire.NotFound:
            pass

    async def terminate(self) -> None:
        await self.signal(15)

    async def kill(self) -> None:
        await self.signal(9)

    async def wait(self, timeout: Optional[float] = None) -> Result:
        """Its result. After ``timeout`` seconds a CommandTimeout, and it goes on."""
        done, _ = await asyncio.wait([self._task], timeout=timeout)
        if not done:
            raise CommandTimeout(self.command, timeout or 0, self.stdout, self.stderr)
        return self._task.result()

    async def _abandon(self) -> None:
        """Ends the connection, and with it a command that does not stay."""
        self._task.cancel()
        await asyncio.wait([self._task], timeout=5)


class AsyncSandbox:
    """:class:`Sandbox` for asyncio. Made by ``async with`` or ``await``."""

    def __init__(
        self,
        image: Optional[str] = None,
        *,
        name: Optional[str] = None,
        memory: Union[str, int, None] = None,
        cpus: Optional[int] = None,
        disk: Union[str, int, None] = None,
        timeout: Optional[float] = None,
        keep: bool = False,
        net: Optional[str] = None,
        allow: Sequence[str] = (),
        deny: Sequence[str] = (),
        env: Optional[Mapping[str, str]] = None,
        secrets: Sequence[str] = (),
        logins: bool = False,
        on_progress: Optional[Callable[[str], None]] = None,
    ):
        options = wire.Options(
            image, name, memory, cpus, disk, timeout, keep, net, allow, deny, env, secrets, logins
        )
        self._later("create", on_progress, options=options.fields)

    @classmethod
    def connect(cls, name: str) -> "AsyncSandbox":
        """A VM that exists, such as one made with ``keep=True``. It stays afterwards."""
        box = cls.__new__(cls)
        box._later("connect", None, vm=name)
        return box

    def _later(self, op: str, progress: Optional[Callable[[str], None]], **fields: Any) -> None:
        self._how = (op, progress, fields)
        self._lease: Optional[_Conn] = None
        self._opened = False
        self.name = ""

    async def _open(self) -> "AsyncSandbox":
        if self._opened:
            return self
        self._opened = True
        op, progress, fields = self._how
        self._pid = os.getpid()
        # The VM belongs to this connection: it stays open as long as the sandbox.
        lease = await _Conn.open()
        try:
            await lease.send(wire.line(1, op, **fields))
            made = await lease.answer(1, progress)
        except BaseException:
            lease.close()
            raise
        self._lease = lease
        self._id: str = made["id"]
        self.name = made["vm"]
        self.dir: str = made["dir"]
        self.user: str = made["user"]
        self._stays: bool = made["keep"] or op == "connect"
        return self

    def __await__(self) -> Generator[Any, None, "AsyncSandbox"]:
        return self._open().__await__()

    async def __aenter__(self) -> "AsyncSandbox":
        return await self._open()

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    def __repr__(self) -> str:
        state = "" if self._lease else " (closed)" if self._opened else " (not started)"
        return f"<AsyncSandbox {self.name}{state}>"

    def _vm(self) -> str:
        if not self._opened:
            raise PocketError(
                "this sandbox was not started",
                "closed",
                "use `async with AsyncSandbox(...) as box` or `box = await AsyncSandbox(...)`",
            )
        if not self._lease:
            raise wire.closed()
        return self._id

    async def run(
        self,
        command: Command,
        *,
        input: Optional[Data] = None,
        cwd: Union[str, "os.PathLike[str]", None] = None,
        env: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        check: bool = False,
        root: bool = False,
        on_stdout: OnOutput = None,
        on_stderr: OnOutput = None,
    ) -> Result:
        """Runs a command and waits for it. A text is a line for a shell, a list is passed as it is."""
        wire.millis("timeout", timeout)
        until = None if timeout is None else time.monotonic() + timeout
        fields = wire.run_fields(self._vm(), command, cwd, env, root)
        output = wire.Output(on_stdout, on_stderr, None)
        try:
            left = None if until is None else max(0.0, until - time.monotonic())
            p = await asyncio.wait_for(
                AsyncProcess._start(command, fields, output, input is not None, False), left
            )
        except asyncio.TimeoutError:
            raise CommandTimeout(command, timeout or 0, "", "") from None
        feeder = None
        try:
            if input is not None:
                feeder = asyncio.ensure_future(_feed(p, input))
            left = None if until is None else max(0.0, until - time.monotonic())
            result = await p.wait(left)
        except CommandTimeout as e:
            raise CommandTimeout(command, timeout or 0, e.stdout, e.stderr) from None
        finally:
            await p._abandon()
            if feeder:
                await feeder
        if check and not result.ok:
            raise CommandFailed(command, result)
        return result

    async def start(
        self,
        command: Command,
        *,
        cwd: Union[str, "os.PathLike[str]", None] = None,
        env: Optional[Mapping[str, str]] = None,
        root: bool = False,
        on_stdout: OnOutput = None,
        on_stderr: OnOutput = None,
    ) -> AsyncProcess:
        """Starts a command and does not wait, for servers. In a kept VM it goes on after the program."""
        fields = wire.run_fields(self._vm(), command, cwd, env, root)
        output = wire.Output(on_stdout, on_stderr, wire.KEPT_OUTPUT)
        return await AsyncProcess._start(command, fields, output, True, True)

    async def write(self, path: Union[str, "os.PathLike[str]"], data: Data) -> None:
        """Writes a file, and the folders it is in. Paths count from ``box.dir``."""
        c = await _Conn.open()
        try:
            await c.send(wire.line(1, "write", vm=self._vm(), path=os.fspath(path)))
            try:
                for piece in wire.pieces(data):
                    await c.send(piece)
            except PocketError:
                await c.answer(1)  # Says why it was refused, or that pocketd is gone.
                raise
            await c.answer(1)
        finally:
            c.close()

    async def read(self, path: Union[str, "os.PathLike[str]"]) -> bytes:
        c = await _Conn.open()
        try:
            await c.send(wire.line(1, "read", vm=self._vm(), path=os.fspath(path)))
            data = bytearray()
            while True:
                head = await c.exactly(4)
                n = wire.piece_len(head, await c.rest() if head[:1] == b"{" else b"")
                if n == 0:
                    break
                data += await c.exactly(n)
            await c.answer(1)
            return bytes(data)
        finally:
            c.close()

    async def read_text(self, path: Union[str, "os.PathLike[str]"]) -> str:
        return (await self.read(path)).decode()

    async def upload(self, local: Union[str, "os.PathLike[str]"], path: str = ".") -> None:
        """Copies a file or folder of this computer into the VM."""
        await _call("upload", vm=self._vm(), **{"from": os.path.abspath(local), "to": path})

    async def download(self, path: str, local: Union[str, "os.PathLike[str]"] = ".") -> None:
        """Copies a file or folder out of the VM. Links and ``.git`` stay inside."""
        await _call("download", vm=self._vm(), **{"from": path, "to": os.path.abspath(local)})

    async def port(self, port: int, *, host: Optional[int] = None, wait: float = 30) -> Url:
        """Where a server in the VM can be reached from here. Waits until it listens."""
        ms = round(wait * 1000)
        r = await _call("port", vm=self._vm(), port=port, host=host, wait_ms=ms)
        return Url(r["host"], r["port"])

    async def save(self, name: str) -> None:
        """Saves the VM as it is now; ``AsyncSandbox(name)`` starts copies. Replaces an older one."""
        await _call("save", vm=self._vm(), name=name)

    async def close(self) -> None:
        """Deletes the VM, or leaves it if it is to be kept."""
        lease, self._lease = self._lease, None
        if not lease:
            return
        try:
            # A forked child has a copy of the sandbox, but the VM is its parent's.
            if not self._stays and os.getpid() == self._pid:
                await self._remove()
        finally:
            lease.close()

    async def delete(self) -> None:
        """Deletes the VM, also a kept one."""
        self._vm()
        lease, self._lease = self._lease, None
        try:
            await self._remove()
        finally:
            if lease:
                lease.close()

    async def _remove(self) -> None:
        try:
            await _call("remove", vm=self._id)
        except wire.NotFound:
            pass  # Its time was up, or someone else deleted it.


async def _feed(p: AsyncProcess, data: Data) -> None:
    try:
        await p.send(data)
        await p.close_stdin()
    except (PocketError, OSError, ValueError):
        pass  # It ended without reading everything.
