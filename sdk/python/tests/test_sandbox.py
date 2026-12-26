"""Every case runs twice: against Sandbox and against AsyncSandbox.

Needs a pocketd to talk to (XDG_RUNTIME_DIR, POCKET); tests/tests/sdk.rs in the pocket
repository sets one up and runs these by group.
"""

import asyncio
import gc
import hashlib
import os
import re
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pocketvm
from pocketvm import _wire as wire
from pocketvm import (
    AsyncSandbox,
    CommandFailed,
    CommandTimeout,
    NotFound,
    PocketError,
    Sandbox,
)

SMALL = {"memory": "512M", "cpus": 1, "disk": "2G"}
README = Path(__file__).resolve().parents[1] / "README.md"


class Awaited:
    """The sync API with the shape of the async one, each call in a thread."""

    def __init__(self, it):
        self.it = it

    def __getattr__(self, name):
        value = getattr(self.it, name)
        if not callable(value):
            return value

        async def call(*args, **kwargs):
            r = await asyncio.to_thread(value, *args, **kwargs)
            return Awaited(r) if isinstance(r, pocketvm.Process) else r

        return call

    async def __aenter__(self):
        self.it.__enter__()
        return self

    async def __aexit__(self, *e):
        await asyncio.to_thread(self.it.__exit__, *e)


class Later:
    def __init__(self, make):
        self.make = make

    def __await__(self):
        return self._open().__await__()

    async def _open(self):
        self.box = Awaited(await asyncio.to_thread(self.make))
        return self.box

    async def __aenter__(self):
        return await (await self._open()).__aenter__()

    async def __aexit__(self, *e):
        await self.box.__aexit__(*e)


class Case(unittest.IsolatedAsyncioTestCase):
    def new(self, *args, **kwargs):
        raise NotImplementedError

    def small(self, *args, **kwargs):
        return self.new(*args, **{**SMALL, **kwargs})


class SyncApi:
    def new(self, *args, **kwargs):
        return Later(lambda: Sandbox(*args, **kwargs))

    def connect(self, name):
        return Later(lambda: Sandbox.connect(name))


class AsyncApi:
    def new(self, *args, **kwargs):
        return AsyncSandbox(*args, **kwargs)

    def connect(self, name):
        return AsyncSandbox.connect(name)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Commands:
    async def test_results(self):
        async with self.small(env={"EVERY": "one"}) as box:
            r = await box.run("echo out; echo err >&2; exit 3")
            self.assertEqual((r.stdout, r.stderr, r.exit_code, r.ok), ("out\n", "err\n", 3, False))
            # A text is a line for a shell, a list is not.
            self.assertEqual((await box.run("echo $((1 + 1)) | cat")).stdout, "2\n")
            odd = ["a b", "$HOME", "`id`", "", "'\"", "ü\n"]
            r = await box.run(["printf", "%s|", *odd])
            self.assertEqual(r.stdout, "".join(a + "|" for a in odd))
            r = await box.run("echo $EVERY $ONE; pwd", env={"ONE": "x y"}, cwd="/tmp")
            self.assertEqual(r.stdout, "one x y\n/tmp\n")
            self.assertEqual((await box.run("pwd")).stdout.strip(), box.dir)
            self.assertEqual((await box.run("id -un")).stdout.strip(), box.user)
            self.assertEqual((await box.run("id -u", root=True)).stdout, "0\n")
            # Bytes that are no text.
            r = await box.run(["printf", r"\377\000\n"])
            self.assertEqual((r.stdout_bytes, r.stdout), (b"\xff\0\n", "\ufffd\0\n"))
            self.assertEqual((await box.run("kill -TERM $$")).exit_code, -15)
            self.assertEqual((await box.run("no-such-command")).exit_code, 127)
            self.assertTrue((await box.run("true", check=True)).ok)
            with self.assertRaises(CommandFailed) as e:
                await box.run("echo why >&2; exit 4", check=True)
            self.assertEqual(e.exception.result.exit_code, 4)
            self.assertIn("why", str(e.exception))
            with self.assertRaisesRegex(CommandFailed, "/bin/false x"):
                await box.run([Path("/bin/false"), "x"], check=True)
            # It has no input unless it is given some.
            self.assertEqual((await box.run("cat; echo end", timeout=20)).stdout, "end\n")
            with self.assertRaises(PocketError):
                await box.run("true", cwd="/no/such/folder")
            # What it leaves running does not hold it up, nor keep it from working.
            began = time.monotonic()
            await box.run("sleep 60 & echo started", timeout=20)
            self.assertLess(time.monotonic() - began, 10)

    async def test_much_input_and_output(self):
        data = os.urandom(30 << 20)
        async with self.small(memory="1G") as box:
            # Both ways at once: neither side may wait for the other.
            r = await box.run("cat", input=data, timeout=120)
            self.assertEqual(sha(r.stdout_bytes), sha(data))
            r = await box.run("sha256sum", input=data, timeout=120)
            self.assertEqual(r.stdout.split()[0], sha(data))
            # It does not have to read it.
            r = await box.run("head -c 4 >/dev/null; echo done", input=data, timeout=60)
            self.assertEqual(r.stdout, "done\n")
            r = await box.run("sleep 1; echo slept", input=data, timeout=60)
            self.assertEqual(r.stdout, "slept\n")

    async def test_time_limits(self):
        async with self.small() as box:
            began = time.monotonic()
            with self.assertRaises(CommandTimeout) as e:
                await box.run("echo first; sleep 77 | cat", timeout=1.5)
            self.assertLess(time.monotonic() - began, 10)
            self.assertEqual(e.exception.stdout, "first\n")
            self.assertIsInstance(e.exception, TimeoutError)
            # Killed with everything it started, even while it ignores input or polite signals.
            with self.assertRaises(CommandTimeout):
                await box.run("trap '' TERM INT; sleep 78", input=b"x" * (8 << 20), timeout=1.5)
            left = "for i in $(seq 50); do pgrep -f 'sleep 7[78]' || exit 0; sleep 0.1; done; exit 1"
            self.assertTrue((await box.run(["sh", "-c", left])).ok)
            with self.assertRaises(ValueError):
                await box.run("true", timeout=0)

    async def test_processes(self):
        async with self.small() as box:
            heard = []
            p = await box.start("while read l; do echo got $l; done; echo end", on_stdout=heard.append)
            await p.send("one\n")
            await p.send("tw\u00f6\n")
            for _ in range(100):
                if "got tw\u00f6" in p.stdout:
                    break
                await asyncio.sleep(0.05)
            self.assertTrue(p.running)
            with self.assertRaises(CommandTimeout):
                await p.wait(0.2)
            self.assertTrue(p.running, "waiting in vain does not end it")
            await p.close_stdin()
            r = await p.wait(20)
            self.assertEqual(r.stdout, "got one\ngot tw\u00f6\nend\n")
            self.assertEqual("".join(heard), r.stdout)
            with self.assertRaises(NotFound):
                await p.send("late")
            await p.kill()  # Nothing left to do, and no error.
            await p.close_stdin()

            p = await box.start("trap 'echo bye; exit 5' TERM; echo up; while :; do sleep 0.1; done")
            while "up" not in p.stdout:
                await asyncio.sleep(0.02)
            await p.terminate()
            r = await p.wait(20)
            self.assertEqual((r.exit_code, r.stdout), (5, "up\nbye\n"))
            # Also one that takes no input while there is some for it.
            p = await box.start("sleep 60")
            sending = asyncio.ensure_future(p.send(b"x" * (4 << 20)))
            await asyncio.sleep(0.5)
            await p.kill()
            self.assertEqual((await p.wait(20)).exit_code, -9)
            await asyncio.wait([sending], timeout=20)
            self.assertIsInstance(sending.exception(), NotFound)
            # Right after its start, and while it ends by itself.
            for _ in range(20):
                p = await box.start("sleep 60")
                await p.kill()
                self.assertEqual((await p.wait(20)).exit_code, -9)
                p = await box.start("true")
                await p.kill()
                await p.kill()
                self.assertIn((await p.wait(20)).exit_code, (0, -9))

    async def test_an_error_in_a_callback_ends_the_command(self):
        async with self.small() as box:

            def fail(_):
                raise KeyError("mine")

            with self.assertRaises(KeyError):
                await box.run("echo x; sleep 79", on_stdout=fail, timeout=30)
            self.assertEqual((await box.run("sleep 0.5; pgrep -f 'sleep 7[9]'")).exit_code, 1)

    async def test_mistakes_are_named(self):
        for options, part in [
            ({"memory": "lots"}, "lots"),
            ({"name": "Not A Name"}, "invalid VM name"),
            ({"net": "sometimes"}, "sometimes"),
            ({"secrets": ["NO_SUCH_SECRET"]}, "NO_SUCH_SECRET"),
            ({"env": {"A=B": "c"}}, "env"),
        ]:
            with self.assertRaises(PocketError, msg=str(options)) as e:
                await self.small(**{**SMALL, **options})
            self.assertIn(part, str(e.exception))
        with self.assertRaises(TypeError):
            await self.new(allow="example.com")
        with self.assertRaises(NotFound):
            await self.connect("nobody")
        async with self.small() as box:
            pass
        with self.assertRaisesRegex(PocketError, "closed"):
            await box.run("true")


class Files:
    async def test_files(self):
        async with self.small() as box:
            for data in [b"", b"\0\r\n\xff", os.urandom((3 << 20) + 1)]:
                await box.write("deep/er/file.bin", data)
                self.assertEqual(await box.read("deep/er/file.bin"), data)
            await box.write("t\u00ebxt $x 'q'.txt", "h\u00e9llo\n")
            self.assertEqual(await box.read_text("t\u00ebxt $x 'q'.txt"), "h\u00e9llo\n")
            # The same folder as for commands, and theirs to change.
            r = await box.run("cat t*.txt; echo more >> deep/er/file.bin; stat -c %U deep")
            self.assertEqual(r.stdout, f"h\u00e9llo\n{box.user}\n")
            await box.write("/tmp/abs", "a")
            self.assertEqual((await box.run("cat /tmp/abs")).stdout, "a")
            await box.write("-n", "dash")
            self.assertEqual(await box.read("-n"), b"dash")
            with self.assertRaises(NotFound):
                await box.read("missing")
            with self.assertRaisesRegex(PocketError, "directory"):
                await box.read("deep")
            with self.assertRaises(PocketError):
                await box.read("../../etc/passwd")
            for call in (box.read("bad\udc80"), box.write("bad\udc80", b"x" * 100)):
                with self.assertRaisesRegex(ValueError, "not valid Unicode"):
                    await call
            # The reason, although it is refused while its contents are still on the way.
            with self.assertRaisesRegex(PocketError, "NUL|path") as e:
                await box.write("nul\0", os.urandom(5 << 20))
            self.assertEqual(e.exception.code, "bad_request")
            with self.assertRaisesRegex(PocketError, "NUL|path"):
                await box.read("nul\0")
            # Refused, but only after all of it was sent.
            with self.assertRaises(PocketError):
                await box.write("/proc/nope/x", os.urandom(5 << 20))

    async def test_folders(self):
        async with self.small() as box:
            with tempfile.TemporaryDirectory() as t:
                src = Path(t, "src")
                (src / "sub").mkdir(parents=True)
                (src / "sub/a.txt").write_text("a")
                await box.upload(src)
                self.assertEqual(await box.read("src/sub/a.txt"), b"a")
                await box.run("echo b > src/sub/b.txt; ln -s /etc/passwd src/link")
                await box.download("src", Path(t, "back"))
                back = {str(p.relative_to(t)) for p in Path(t, "back").rglob("*") if p.is_file()}
                self.assertEqual({p for p in back if p.endswith("b.txt")}, {"back/sub/b.txt"})
                self.assertFalse([p for p in back if p.endswith("link")], "no links from a VM")

    async def test_ports(self):
        async with self.small() as box:
            with self.assertRaisesRegex(NotFound, "nothing listens on port 8000"):
                await box.port(8000, wait=0.3)
            await box.write("index.html", "from the VM")
            server = await box.start("sleep 0.5; exec python3 -m http.server 8000")
            url = await box.port(8000)
            self.assertRegex(url, r"^http://127\.0\.0\.1:\d+$")
            self.assertEqual(url, f"http://{url.host}:{url.port}")
            got = await asyncio.to_thread(lambda: urllib.request.urlopen(url, timeout=20).read())
            self.assertEqual(got, b"from the VM")
            self.assertEqual(await box.port(8000), url)
            self.assertEqual(await box.port(8000, host=url.port), url)
            with self.assertRaisesRegex(PocketError, f"127.0.0.1:{url.port} already"):
                await box.port(8000, host=url.port - 1)
            self.assertTrue(server.running)


class Many:
    async def test_twenty_at_once(self):
        async def one(i):
            async with self.small(env={"N": str(i)}) as box:
                await box.write("n", str(i))
                r = await box.run("echo $N $(cat n) $(ls | wc -l); sleep 1; hostname")
                self.assertEqual(r.stdout, f"{i} {i} 1\n{box.name}\n")
                p = await box.start("cat")
                await p.send(f"to {i}")
                await p.close_stdin()
                self.assertEqual((await p.wait(60)).stdout, f"to {i}")
                return box.name

        names = await asyncio.gather(*(one(i) for i in range(20)))
        self.assertEqual(len(set(names)), 20)
        for n in names:
            with self.assertRaises(NotFound):
                await self.connect(n)

    async def test_many_commands_in_one_vm(self):
        async with self.small() as box:
            rs = await asyncio.gather(*(box.run(f"sleep 0.2; echo {i}") for i in range(60)))
            self.assertEqual([r.stdout for r in rs], [f"{i}\n" for i in range(60)])


class Saved:
    async def test_copies_of_a_saved_vm(self):
        async with self.small() as box:
            await box.write("state", "saved")
            await box.run("echo tool > ~/.local/bin/tool || echo tool > /usr/local/bin/tool")
            p = await box.start("sleep 1000")
            await box.save("ready")
            # The original goes on, with its commands.
            self.assertTrue(p.running)
            await box.write("state", "changed later")
            self.assertEqual((await box.run("cat state")).stdout, "changed later")

        async def copy(i):
            async with self.new("ready") as c:
                self.assertEqual(await c.read("state"), b"saved")
                await c.write("state", str(i))
                await asyncio.sleep(0.5)
                self.assertEqual(await c.read("state"), str(i).encode())
                return c.name, (await c.run("cat /etc/machine-id; head -c 16 /dev/urandom | xxd -p")).stdout

        copies = await asyncio.gather(*(copy(i) for i in range(4)))
        self.assertEqual(len({c for _, c in copies}), 4, "nothing they have is the same")
        with self.assertRaisesRegex(PocketError, "size of that VM"):
            await self.new("ready", memory="1G")


class Images:
    async def test_images_from_a_registry(self):
        for image, command, says in [
            ("python:3.12", "python --version", r"^Python 3\.12\."),
            ("node:22", "node --version", r"^v22\."),
            ("alpine", "cat /etc/os-release", r"Alpine"),
        ]:
            async with self.new(image=image, memory="1G") as box:
                r = await box.run(command)
                self.assertRegex(r.stdout, says)
                self.assertEqual(r.exit_code, 0)
                await box.write("dir/x", "y")
                self.assertEqual(await box.read("dir/x"), b"y")
                self.assertEqual((await box.run(["cat", "x"], cwd=f"{box.dir}/dir")).stdout, "y")

    async def test_an_image_that_does_not_exist(self):
        with self.assertRaisesRegex(PocketError, "no saved VM named no-such-image-here"):
            await self.new("no-such-image-here")


for group in (Commands, Files, Many, Saved, Images):
    for api in (SyncApi, AsyncApi):
        name = group.__name__ + api.__name__.replace("Api", "")
        globals()[name] = type(name, (api, group, Case), {})


class Readme(unittest.TestCase):
    """The examples run as they are written."""

    CODE = "import sys; print(sys.version_info[:2])"

    def example(self, which):
        found = re.findall(r"```python\n(.*?)```", README.read_text(), re.S)
        return next(b for b in found if which in b)

    def test_sync(self):
        text = self.example("with Sandbox(")
        text += "    assert r.stdout == '(3, 12)\\n', r\n    assert server.running\n"
        text += "with Sandbox('ready') as copy:\n    assert copy.read_text('main.py') == code\n"
        exec(compile(text, "README.md", "exec"), {"code": self.CODE})

    def test_async(self):
        text = self.example("async with AsyncSandbox(")
        lines = text.replace("from pocketvm import AsyncSandbox\n", "").splitlines()
        text = "from pocketvm import AsyncSandbox\nasync def main():\n"
        text += "".join(f"    {line}\n" for line in lines)
        text += "        assert r.stdout == '(3, 12)\\n', r\n        assert server.running\n"
        scope = {"code": self.CODE}
        exec(compile(text, "README.md", "exec"), scope)
        asyncio.run(scope["main"]())


class Cancelled(unittest.IsolatedAsyncioTestCase):
    async def test_a_cancelled_command_ends(self):
        async with AsyncSandbox(**SMALL) as box:
            t = asyncio.ensure_future(box.run("sleep 76"))
            await asyncio.sleep(1)
            t.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await t
            r = await box.run("sleep 0.5; pgrep -f 'sleep 7[6]'")
            self.assertEqual(r.exit_code, 1)

    async def test_a_sandbox_cancelled_while_it_starts_leaves_nothing(self):
        for wait in (0.01, 0.1, 0.3):
            t = asyncio.ensure_future(AsyncSandbox(name="half", **SMALL)._open())
            await asyncio.sleep(wait)
            t.cancel()
            await asyncio.wait([t])
            if not t.cancelled():
                await t.result().close()
            for _ in range(100):
                try:
                    box = await AsyncSandbox.connect("half")
                except NotFound:
                    break
                except PocketError:
                    pass
                else:
                    await box.close()
                await asyncio.sleep(0.1)
            else:
                self.fail(f"left after {wait}")

    async def test_a_command_nobody_holds_goes_on(self):
        heard = []
        async with AsyncSandbox(**SMALL) as box:
            await box.start("for i in 1 2 3; do sleep 0.3; echo $i; done", on_stdout=heard.append)
            for _ in range(20):
                gc.collect()
                await asyncio.sleep(0.1)
        self.assertEqual("".join(heard), "1\n2\n3\n")

    def test_callbacks_can_use_the_process(self):
        with Sandbox(**SMALL) as box:
            heard = []
            ready = threading.Event()

            def answer(text):
                ready.wait(10)
                heard.append(text)
                if "name?" in text:
                    p.send("pocket\n")
                if "bye" in text:
                    with self.assertRaises(RuntimeError):
                        p.wait()
                    p.kill()

            p = box.start(
                "printf 'name? '; read n; echo hello $n; head -c 9000000 /dev/zero; echo bye; sleep 74",
                on_stdout=answer,
            )
            ready.set()
            self.assertEqual(p.wait(30).exit_code, -9)
            self.assertTrue("".join(heard).startswith("name? hello pocket\n"))
            self.assertTrue("".join(heard).endswith("\0bye\n"))
            # It is over, but what it wrote before is still told, and late calls do not hang.
            late = []

            def slow(text):
                late.append(text)
                time.sleep(0.5)
                q.kill()

            ready.clear()
            q = box.start("echo a; sleep 0.2; echo b", on_stdout=slow)
            self.assertEqual(q.wait(30).exit_code, 0)
            self.assertEqual("".join(late), "a\nb\n")

    async def test_a_connection_that_breaks_off_is_a_pocket_error(self):
        from pocketvm import _async, _sync

        async def refuse(reader, writer):
            await reader.readline()
            writer.write(b'{"id":0,"result":{}}\n')
            await reader.readline()
            writer.transport.abort()

        with tempfile.TemporaryDirectory() as t:
            server = await asyncio.start_unix_server(refuse, f"{t}/s")
            before, wire.socket_path = wire.socket_path, lambda: f"{t}/s"
            try:
                data = os.urandom(30 << 20)
                box = _async.AsyncSandbox()
                box._opened, box._lease, box._id = True, object(), "x"
                for call in (lambda: box.write("f", data), lambda: box.read("f")):
                    with self.assertRaises(PocketError):
                        await call()
                box._lease = None
                same = _sync.Sandbox.__new__(_sync.Sandbox)
                same._lease, same._id = object(), "x"
                for call in (lambda: same.write("f", data), lambda: same.read("f")):
                    with self.assertRaises(PocketError):
                        await asyncio.to_thread(call)
                same._lease = None
            finally:
                wire.socket_path = before
                server.close()

    async def test_not_started(self):
        box = AsyncSandbox()
        with self.assertRaisesRegex(PocketError, "not started"):
            await box.run("true")

    def test_without_with_it_goes_when_nobody_has_it_any_more(self):
        name = Sandbox(**SMALL).name
        end = time.monotonic() + 20
        while time.monotonic() < end:
            try:
                Sandbox.connect(name).close()
            except NotFound:
                return
            except PocketError:
                pass
            time.sleep(0.1)
        self.fail("it is still there")

    def test_ctrl_c(self):
        import signal

        # Python leaves it off where the tests run in the background of a script.
        before = signal.signal(signal.SIGINT, signal.default_int_handler)
        self.addCleanup(signal.signal, signal.SIGINT, before)
        with Sandbox(**SMALL) as box:
            t = threading.Timer(1, lambda: os.kill(os.getpid(), signal.SIGINT))
            t.start()
            with self.assertRaises(KeyboardInterrupt):
                box.run("sleep 75")
            self.assertEqual(box.run("sleep 0.5; pgrep -f 'sleep 7[5]'").exit_code, 1)


if __name__ == "__main__":
    unittest.main()
