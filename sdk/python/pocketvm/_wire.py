"""What the two kinds of sandboxes share: messages, results and errors."""

from __future__ import annotations

import base64
import codecs
import json
import os
import shutil
import socket
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Union

__version__ = "0.0.0"

API_VERSION = 1
# A request is one line of at most 1 MiB; base64 makes input a third longer.
INPUT_PIECE = 512 * 1024
FILE_PIECE = 1024 * 1024
MAX_LINE = 2 * 1024 * 1024
# What a started process keeps of each of its outputs.
KEPT_OUTPUT = 16 * 1024 * 1024
MAX_OUTPUT = 256 * 1024 * 1024

Command = Union[str, Sequence[str]]
Data = Union[str, bytes, bytearray, memoryview]
OnOutput = Optional[Callable[[str], None]]


class PocketError(Exception):
    """Something pocket could not do. ``code`` names the kind, ``hint`` says what helps."""

    def __init__(self, message: str, code: str = "", hint: Optional[str] = None):
        super().__init__(message if not hint else f"{message}\n  help: {hint}")
        self.message = message
        self.code = code
        self.hint = hint


class NotFound(PocketError):
    """A file, VM, image or port that is not there."""


class CommandFailed(PocketError):
    """A command with ``check=True`` ended with something other than 0."""

    def __init__(self, command: Command, result: "Result"):
        last = result.stderr.strip().splitlines()[-1:]
        said = f": {last[0]}" if last else ""
        super().__init__(f"{show(command)} ended with {result.exit_code}{said}", "command_failed")
        self.command = command
        self.result = result


class CommandTimeout(PocketError, TimeoutError):
    """A command took longer than its ``timeout``. It was killed."""

    def __init__(self, command: Command, seconds: float, stdout: str, stderr: str):
        super().__init__(f"{show(command)} took longer than {seconds:g} s", "command_timeout")
        self.command = command
        self.stdout = stdout
        self.stderr = stderr


@dataclass(frozen=True, repr=False)
class Result:
    """What a command wrote, and how it ended (negative: by that signal)."""

    exit_code: int
    stdout_bytes: bytes
    stderr_bytes: bytes

    @property
    def stdout(self) -> str:
        return self.stdout_bytes.decode("utf-8", "replace")

    @property
    def stderr(self) -> str:
        return self.stderr_bytes.decode("utf-8", "replace")

    def __repr__(self) -> str:
        return f"Result(exit_code={self.exit_code}, stdout={self.stdout!r}, stderr={self.stderr!r})"

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


class Url(str):
    """``http://127.0.0.1:PORT``, with the parts for other protocols."""

    host: str
    port: int

    def __new__(cls, host: str, port: int) -> "Url":
        url = super().__new__(cls, f"http://{host}:{port}")
        url.host = host
        url.port = port
        return url


def show(command: Command) -> str:
    text = command if isinstance(command, str) else " ".join(os.fspath(a) for a in command)
    return repr(text if len(text) <= 80 else text[:77] + "...")


def error(e: Mapping[str, Any]) -> PocketError:
    code = str(e.get("code", ""))
    kind = NotFound if code == "not_found" else PocketError
    return kind(str(e.get("message", "unknown error")), code, e.get("hint"))


def lost() -> PocketError:
    return PocketError(
        "pocketd closed the connection",
        "daemon",
        "check $XDG_STATE_HOME/pocket/pocketd.log (default ~/.local/state/pocket/pocketd.log)",
    )


def closed() -> PocketError:
    return PocketError("this sandbox is closed", "closed")


def socket_path() -> str:
    run = os.environ.get("XDG_RUNTIME_DIR")
    if run:
        return os.path.join(run, "pocket", "api.sock")
    # As pocketd does it (paths.rs).
    tmp = os.environ.get("TMPDIR") or "/tmp"
    return os.path.join(tmp, f"pocket-{os.getuid()}", "api.sock")


def check_peer(sock: Any) -> None:
    """Without XDG_RUNTIME_DIR the path is in /tmp, where another user can be first."""
    size = struct.calcsize("3i")
    _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size))
    if uid != os.getuid():
        raise PocketError(
            f"{socket_path()} belongs to another user (uid {uid}), so nothing was sent to it",
            "daemon",
            "set XDG_RUNTIME_DIR to a folder that only you can write to",
        )


def start_daemon(timeout: Optional[float] = None) -> None:
    pocket = os.environ.get("POCKET") or shutil.which("pocket")
    if not pocket:
        raise PocketError(
            "pocket is not installed",
            "not_installed",
            "install it and run `pocket setup`; or set POCKET to the path of the command",
        )
    # A file, not a pipe: pocketd goes on and must not hold anything of ours open.
    with tempfile.TemporaryFile() as said:
        done = subprocess.run(
            [pocket, "daemon", "start"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=said,
            start_new_session=True,
            timeout=timeout,
        )
        if done.returncode:
            said.seek(0)
            text = said.read().decode("utf-8", "replace").strip()
            raise PocketError(f"pocketd did not start: {text}", "daemon")


def line(id: int, op: str, **fields: Any) -> bytes:
    given = {k: v for k, v in fields.items() if v is not None}
    try:
        text = json.dumps({"id": id, "op": op, **given}, ensure_ascii=False).encode()
    except UnicodeEncodeError as e:
        # As in the name of a file that os.listdir() could not decode.
        raise ValueError(f"{e.object!r:.80} is not valid Unicode text") from None
    return text + b"\n"


def hello() -> bytes:
    return line(0, "hello", version=API_VERSION)


def parse(raw: bytes) -> Dict[str, Any]:
    if not raw.endswith(b"\n"):
        raise lost()
    return json.loads(raw)


def piece_len(head: bytes, rest: bytes) -> int:
    """A piece has at most 1 MiB, so its length never looks like the beginning of an answer."""
    if head[:1] == b"{":
        raise error(parse(head + rest).get("error", {}))
    return int.from_bytes(head, "big")


def data_bytes(data: Data) -> bytes:
    return data.encode() if isinstance(data, str) else bytes(data)


def pieces(data: Data) -> List[bytes]:
    raw = memoryview(data_bytes(data))
    out = []
    for at in range(0, len(raw), FILE_PIECE):
        part = raw[at : at + FILE_PIECE]
        out.append(len(part).to_bytes(4, "big") + part)
    out.append(bytes(4))
    return out


def inputs(data: Data) -> List[str]:
    raw = data_bytes(data)
    parts = range(0, len(raw), INPUT_PIECE)
    return [base64.b64encode(raw[at : at + INPUT_PIECE]).decode() for at in parts]


def millis(name: str, seconds: Optional[float]) -> Optional[int]:
    if seconds is None:
        return None
    if not seconds > 0:
        raise ValueError(f"{name} is a number of seconds above 0")
    return max(1, round(seconds * 1000))


def run_fields(vm: str, command: Command, cwd: Any, env: Any, root: bool) -> Dict[str, Any]:
    return {
        "vm": vm,
        "command": command if isinstance(command, str) else [os.fspath(a) for a in command],
        "cwd": None if cwd is None else os.fspath(cwd),
        "env": {str(k): str(v) for k, v in (env or {}).items()},
        "root": root,
    }


class Options:
    """What a new VM should be like, as given by the caller."""

    def __init__(
        self,
        image: Optional[str],
        name: Optional[str],
        memory: Union[str, int, None],
        cpus: Optional[int],
        disk: Union[str, int, None],
        timeout: Optional[float],
        keep: bool,
        net: Optional[str],
        allow: Sequence[str],
        deny: Sequence[str],
        env: Optional[Mapping[str, str]],
        secrets: Sequence[str],
        logins: bool,
    ):
        for what, value in (("allow", allow), ("deny", deny), ("secrets", secrets)):
            if isinstance(value, str):
                raise TypeError(f"{what} is a list of names, not one text")
        fields = {
            "image": image,
            "name": name,
            "memory": None if memory is None else str(memory),
            "cpus": cpus,
            "disk": None if disk is None else str(disk),
            "timeout_ms": millis("timeout", timeout),
            "keep": keep,
            "net": net,
            "allow": list(allow),
            "deny": list(deny),
            "env": {str(k): str(v) for k, v in (env or {}).items()},
            "secrets": list(secrets),
            "logins": logins,
        }
        self.fields = {k: v for k, v in fields.items() if v is not None}


class Stream:
    """One output of a command."""

    def __init__(self, tell: OnOutput, kept: Optional[int]):
        self.data = bytearray()
        self.tell = tell
        self.kept = kept
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")

    def add(self, data: bytes) -> None:
        self.data += data
        # Cut seldom, as it moves everything.
        if self.kept is not None and len(self.data) > 2 * self.kept:
            del self.data[: len(self.data) - self.kept]
        self.say(data, False)

    def say(self, data: bytes, final: bool) -> None:
        if self.tell:
            text = self.decoder.decode(data, final)
            if text:
                self.tell(text)

    def text(self) -> str:
        return bytes(self.data).decode("utf-8", "replace")


class Output:
    """Both outputs of a command, and how it ended."""

    def __init__(self, on_stdout: OnOutput, on_stderr: OnOutput, kept: Optional[int]):
        self.streams = {"stdout": Stream(on_stdout, kept), "stderr": Stream(on_stderr, kept)}
        self.kept = kept
        self.tells = bool(on_stdout or on_stderr)

    def event(self, m: Mapping[str, Any]) -> None:
        stream = self.streams.get(m["event"])
        if stream:
            stream.add(base64.b64decode(m["data"]))
        if self.kept is None and sum(len(s.data) for s in self.streams.values()) > MAX_OUTPUT:
            raise PocketError(
                f"the command wrote more than {MAX_OUTPUT >> 20} MiB",
                "too_much_output",
                "write to a file in the VM, or use start() with on_stdout",
            )

    def result(self, answer: Mapping[str, Any]) -> Result:
        for s in self.streams.values():
            s.say(b"", True)
        return Result(
            answer["exit_code"],
            bytes(self.streams["stdout"].data),
            bytes(self.streams["stderr"].data),
        )
