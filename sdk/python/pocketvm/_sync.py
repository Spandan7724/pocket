from __future__ import annotations

import collections
import os
import socket
import subprocess
import threading
import time
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Union

from . import _wire as wire
from ._wire import Command, CommandFailed, CommandTimeout, Data, OnOutput, PocketError, Result, Url


def _remaining(until: Optional[float]) -> Optional[float]:
    if until is None:
        return None
    left = until - time.monotonic()
    if left <= 0:
        raise TimeoutError()
    return left


class _Conn:
    """One connection to pocketd. Each operation has its own, so they never wait for each other."""

    def __init__(self, until: Optional[float] = None) -> None:
        self._until = until
        self.sock = self._connect(until)
        self.file = self.sock.makefile("rb")
        try:
            self.send(wire.hello())
            self.answer(0)
        except BaseException:
            self.close()
            raise

    @staticmethod
    def _connect(until: Optional[float]) -> socket.socket:
        for last in (False, True):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.settimeout(_remaining(until))
                s.connect(wire.socket_path())
                wire.check_peer(s)
                return s
            except (FileNotFoundError, ConnectionRefusedError) as e:
                s.close()
                if last:
                    raise PocketError(f"cannot reach pocketd: {e}", "daemon") from e
                wire.start_daemon(_remaining(until))
            except BaseException:
                s.close()
                raise
        raise AssertionError("unreachable")

    def send(self, data: bytes) -> None:
        try:
            if self._until is not None:
                self.sock.settimeout(_remaining(self._until))
            self.sock.sendall(data)
        except (BrokenPipeError, ConnectionResetError) as e:
            raise wire.lost() from e

    def message(self) -> Dict[str, Any]:
        try:
            if self._until is None:
                return wire.parse(self.file.readline())
            # Recheck the deadline even if a peer keeps sending partial lines.
            line = bytearray()
            while len(line) < wire.MAX_LINE:
                self.sock.settimeout(_remaining(self._until))
                available = len(self.file.peek(1))
                if not available:
                    raise wire.lost()
                line.extend(self.file.readline(min(available, wire.MAX_LINE - len(line))))
                if line.endswith(b"\n"):
                    return wire.parse(bytes(line))
            raise wire.lost()
        except (BrokenPipeError, ConnectionResetError) as e:
            raise wire.lost() from e

    def answer(self, id: int, event: Optional[Callable[[str], None]] = None) -> Any:
        while True:
            m = self.message()
            if m.get("id") != id and "error" not in m:
                continue
            if "error" in m:
                raise wire.error(m["error"])
            if "result" in m:
                return m["result"]
            if event and m.get("event") == "progress":
                event(m["data"])

    def exactly(self, n: int) -> bytes:
        try:
            data = self.file.read(n)
        except (BrokenPipeError, ConnectionResetError) as e:
            raise wire.lost() from e
        if len(data) < n:
            raise wire.lost()
        return data

    def close(self) -> None:
        self.file.close()
        self.sock.close()


def _call(op: str, **fields: Any) -> Any:
    c = _Conn()
    try:
        c.send(wire.line(1, op, **fields))
        return c.answer(1)
    finally:
        c.close()


class _Callbacks:
    """Calls the caller's functions in a thread of their own, so that these can use the process."""

    # Beyond that the command waits, unless a callback itself waits for an answer.
    MOST = 64

    def __init__(self, output: wire.Output, failed: Callable[[], None]):
        self._out = output
        self._failed = failed
        self._changed = threading.Condition()
        self._events: "collections.deque[Dict[str, Any]]" = collections.deque()
        self._asking = False
        self.error: Optional[BaseException] = None
        self.result: Optional[Result] = None
        self.thread = threading.Thread(target=self._run, name="pocketvm-output", daemon=True)
        self.thread.start()

    def add(self, m: Dict[str, Any]) -> None:
        with self._changed:
            self._changed.wait_for(
                lambda: len(self._events) < self.MOST or self._asking or self.error
            )
            self._events.append(m)
            self._changed.notify_all()

    def asking(self, yes: bool) -> None:
        with self._changed:
            self._asking = yes
            self._changed.notify_all()

    def _run(self) -> None:
        try:
            while True:
                with self._changed:
                    self._changed.wait_for(lambda: self._events)
                    m = self._events.popleft()
                    self._changed.notify_all()
                if "result" in m:
                    self.result = self._out.result(m["result"])
                if "event" not in m:
                    return
                self._out.event(m)
        except BaseException as e:
            with self._changed:
                self.error = e
                self._changed.notify_all()
            self._failed()


class Process:
    """A command that runs in the VM while the program does other things."""

    def __init__(
        self, command: Command, fields: Dict[str, Any], output: wire.Output, stdin: bool, stays: bool,
        until: Optional[float] = None,
    ):
        self.command = command
        self._out = output
        self._conn = _Conn(until)
        self._sending = threading.Lock()
        self._changed = threading.Condition()
        self._waiting: Dict[int, Optional[PocketError]] = {}
        self._next = 1
        # Nothing more is said to the command; the callbacks may still have output to come.
        self._ended = False
        self._result: Optional[Result] = None
        self._error: Optional[BaseException] = None
        try:
            self._conn.send(wire.line(1, "run", stdin=stdin, keep_running=stays, **fields))
            m = self._conn.message()
            self._conn._until = None
            self._conn.sock.settimeout(None)
            if "error" in m:
                raise wire.error(m["error"])
        except BaseException:
            self._conn.close()
            raise
        self._calls = _Callbacks(output, self._hang_up) if output.tells else None
        self._reader = threading.Thread(target=self._read, name="pocketvm", daemon=True)
        self._reader.start()

    def _read(self) -> None:
        result, error = None, None
        calls = self._calls
        try:
            while True:
                m = self._conn.message()
                if m["id"] != 1:
                    e = wire.error(m["error"]) if "error" in m else None
                    with self._changed:
                        self._waiting[m["id"]] = e
                        self._changed.notify_all()
                elif "error" in m:
                    raise wire.error(m["error"])
                elif "result" in m:
                    if not calls:
                        result = self._out.result(m["result"])
                    break
                elif calls:
                    calls.add(m)
                else:
                    self._out.event(m)
        except BaseException as e:
            error = e
            m = {}
        with self._changed:
            self._ended = True
            self._changed.notify_all()
        # Closing it here ends the command if it is not over, as after an error in a callback.
        with self._sending:
            self._conn.close()
        if calls:
            calls.add(m)
            calls.thread.join()
            result, error = calls.result, calls.error or error
        with self._changed:
            self._result, self._error = result, error
            self._changed.notify_all()

    def _over(self) -> bool:
        return self._result is not None or self._error is not None

    def _in_callback(self) -> bool:
        return self._calls is not None and threading.current_thread() is self._calls.thread

    def _ask(self, op: str, **fields: Any) -> None:
        over = wire.NotFound("the command has ended", "not_found")
        with self._sending:
            with self._changed:
                if self._ended:
                    raise over
                self._next += 1
                id = self._next
            line = wire.line(id, op, to=1, **fields)
            try:
                self._conn.send(line)
            except PocketError:
                raise over from None
        inside = self._calls if self._in_callback() else None
        if inside:
            inside.asking(True)
        with self._changed:
            self._changed.wait_for(lambda: id in self._waiting or self._ended)
            e = self._waiting.pop(id, over)
        if inside:
            inside.asking(False)
        if e:
            raise e

    def _hang_up(self) -> None:
        """The reader notices, and closes the connection."""
        with self._changed:
            if not self._ended:
                try:
                    self._conn.sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    @property
    def stdout(self) -> str:
        """What it wrote so far; the last 16 MiB or more."""
        return self._out.streams["stdout"].text()

    @property
    def stderr(self) -> str:
        return self._out.streams["stderr"].text()

    @property
    def running(self) -> bool:
        with self._changed:
            return not self._over()

    def send(self, data: Data) -> None:
        """Writes to its input. Returns when the VM has it."""
        for part in wire.inputs(data):
            self._ask("input", data=part)

    def close_stdin(self) -> None:
        """Ends its input. A command that ends because of it may be gone before the answer."""
        try:
            self._ask("input", end=True)
        except wire.NotFound:
            pass

    def signal(self, number: int) -> None:
        """Sends a signal to the command and what it started."""
        try:
            self._ask("signal", signal=int(number))
        except wire.NotFound:
            pass

    def terminate(self) -> None:
        self.signal(15)

    def kill(self) -> None:
        self.signal(9)

    def wait(self, timeout: Optional[float] = None) -> Result:
        """Its result. After ``timeout`` seconds a CommandTimeout, and it goes on."""
        if self._in_callback():
            raise RuntimeError("wait() in a callback would wait for the callback itself")
        with self._changed:
            if not self._changed.wait_for(self._over, timeout):
                raise CommandTimeout(self.command, timeout or 0, self.stdout, self.stderr)
            if self._error:
                raise self._error
            assert self._result
            return self._result

    def _abandon(self, until: Optional[float]) -> None:
        """Ends the connection, and with it a command that does not stay."""
        self._hang_up()
        self._reader.join(5 if until is None else max(0.0, until - time.monotonic()))


class Sandbox:
    """A virtual machine that ends with this program, unless ``keep=True``.

    ``image`` is a saved VM (``box.save(name)``) or an image from a registry such as
    ``python:3.12``; without one it is pocket's own Ubuntu.
    """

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
        self._open("create", on_progress, options=options.fields)

    @classmethod
    def connect(cls, name: str) -> "Sandbox":
        """A VM that exists, such as one made with ``keep=True``. It stays afterwards."""
        box = cls.__new__(cls)
        box._open("connect", None, vm=name)
        return box

    def _open(self, op: str, progress: Optional[Callable[[str], None]], **fields: Any) -> None:
        self._pid = os.getpid()
        self._lease: Optional[_Conn] = None
        # The VM belongs to this connection: it stays open as long as the sandbox.
        lease = _Conn()
        try:
            lease.send(wire.line(1, op, **fields))
            made = lease.answer(1, progress)
        except BaseException:
            lease.close()
            raise
        self._lease = lease
        self._id: str = made["id"]
        self.name: str = made["vm"]
        self.dir: str = made["dir"]
        self.user: str = made["user"]
        self._stays: bool = made["keep"] or op == "connect"

    def __repr__(self) -> str:
        return f"<Sandbox {self.name}{'' if self._lease else ' (closed)'}>"

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def __del__(self) -> None:
        lease = getattr(self, "_lease", None)
        if lease:
            lease.close()

    def _vm(self) -> str:
        if not self._lease:
            raise wire.closed()
        return self._id

    def run(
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
            p = Process(command, fields, output, input is not None, False, until)
        except (TimeoutError, subprocess.TimeoutExpired):
            raise CommandTimeout(command, timeout or 0, "", "") from None
        try:
            if input is not None:
                feeder = threading.Thread(target=_feed, args=(p, input), daemon=True)
                feeder.start()
            left = None if until is None else max(0.0, until - time.monotonic())
            result = p.wait(left)
        except CommandTimeout as e:
            raise CommandTimeout(command, timeout or 0, e.stdout, e.stderr) from None
        finally:
            p._abandon(until)
        if check and not result.ok:
            raise CommandFailed(command, result)
        return result

    def start(
        self,
        command: Command,
        *,
        cwd: Union[str, "os.PathLike[str]", None] = None,
        env: Optional[Mapping[str, str]] = None,
        root: bool = False,
        on_stdout: OnOutput = None,
        on_stderr: OnOutput = None,
    ) -> Process:
        """Starts a command and does not wait, for servers. In a kept VM it goes on after the program."""
        fields = wire.run_fields(self._vm(), command, cwd, env, root)
        output = wire.Output(on_stdout, on_stderr, wire.KEPT_OUTPUT)
        return Process(command, fields, output, True, True)

    def write(self, path: Union[str, "os.PathLike[str]"], data: Data) -> None:
        """Writes a file, and the folders it is in. Paths count from ``box.dir``."""
        c = _Conn()
        try:
            c.send(wire.line(1, "write", vm=self._vm(), path=os.fspath(path)))
            try:
                for piece in wire.pieces(data):
                    c.send(piece)
            except PocketError:
                c.answer(1)  # Says why it was refused, or that pocketd is gone.
                raise
            c.answer(1)
        finally:
            c.close()

    def read(self, path: Union[str, "os.PathLike[str]"]) -> bytes:
        c = _Conn()
        try:
            c.send(wire.line(1, "read", vm=self._vm(), path=os.fspath(path)))
            data = bytearray()
            while True:
                head = c.exactly(4)
                n = wire.piece_len(head, c.file.readline() if head[:1] == b"{" else b"")
                if n == 0:
                    break
                data += c.exactly(n)
            c.answer(1)
            return bytes(data)
        finally:
            c.close()

    def read_text(self, path: Union[str, "os.PathLike[str]"]) -> str:
        return self.read(path).decode()

    def upload(self, local: Union[str, "os.PathLike[str]"], path: str = ".") -> None:
        """Copies a file or folder of this computer into the VM."""
        _call("upload", vm=self._vm(), **{"from": os.path.abspath(local), "to": path})

    def download(self, path: str, local: Union[str, "os.PathLike[str]"] = ".") -> None:
        """Copies a file or folder out of the VM. Links and ``.git`` stay inside."""
        _call("download", vm=self._vm(), **{"from": path, "to": os.path.abspath(local)})

    def port(self, port: int, *, host: Optional[int] = None, wait: float = 30) -> Url:
        """Where a server in the VM can be reached from here. Waits until it listens."""
        ms = round(wait * 1000)
        r = _call("port", vm=self._vm(), port=port, host=host, wait_ms=ms)
        return Url(r["host"], r["port"])

    def save(self, name: str) -> None:
        """Saves the VM as it is now; ``Sandbox(name)`` starts copies. Replaces an older one."""
        _call("save", vm=self._vm(), name=name)

    def close(self) -> None:
        """Deletes the VM, or leaves it if it is to be kept."""
        lease, self._lease = self._lease, None
        if not lease:
            return
        try:
            # A forked child has a copy of the sandbox, but the VM is its parent's.
            if not self._stays and os.getpid() == self._pid:
                self._remove()
        finally:
            lease.close()

    def delete(self) -> None:
        """Deletes the VM, also a kept one."""
        self._vm()
        lease, self._lease = self._lease, None
        try:
            self._remove()
        finally:
            if lease:
                lease.close()

    def _remove(self) -> None:
        try:
            _call("remove", vm=self._id)
        except wire.NotFound:
            pass  # Its time was up, or someone else deleted it.


def _feed(p: Process, data: Data) -> None:
    try:
        p.send(data)
        p.close_stdin()
    except (PocketError, OSError, ValueError):
        pass  # It ended without reading everything.
