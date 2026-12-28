# pocketvm

Virtual machines for Python programs, on your own Linux computer. Code runs in a VM of its own,
which starts in a fraction of a second and is deleted when your program ends.

```python
from pocketvm import Sandbox

with Sandbox(image="python:3.12", memory="4G", timeout=600) as box:
    box.write("main.py", code)
    r = box.run("python main.py")          # r.stdout, r.stderr, r.exit_code
    server = box.start("python -m http.server 8000")
    print(box.port(8000))                  # http://127.0.0.1:…
    box.save("ready")                      # Sandbox("ready") starts a copy
```

With asyncio:

```python
from pocketvm import AsyncSandbox

async with AsyncSandbox(image="python:3.12", memory="4G", timeout=600) as box:
    await box.write("main.py", code)
    r = await box.run("python main.py")
    server = await box.start("python -m http.server 8000")
    print(await box.port(8000))
    await box.save("ready")
```

It needs [pocket](https://github.com/Spandan7724/pocket) on the same computer and Python 3.10 or newer,
and nothing else. Only your own programs can reach it; nothing listens on the network.

## A VM

`Sandbox(image)` takes the name of a VM you saved with `box.save(name)` or any image from a
registry (`"node:22"`, `"ghcr.io/you/tools"`). Without one it is pocket's own Ubuntu with Python,
Node, git, compilers and the usual command-line tools.

| Option | Meaning |
|---|---|
| `memory="4G"`, `cpus=2`, `disk="20G"` | Its largest size; it uses only what it needs. |
| `timeout=600` | It is deleted after this many seconds, whatever happens. |
| `keep=True`, `name="web"` | It stays after the program; `Sandbox.connect("web")` finds it again, also when it was stopped, and so does `pocket attach web`. |
| `net="offline"` | No network. `net="dev"` allows only common package sources, `allow=["example.com"]` adds sites. |
| `env={"A": "b"}` | Environment of every command. |
| `secrets=["openai"]` | Use the name from `pocket secrets ls`. The default for `pocket login openai` is `openai`. The VM sees a stand-in; the real value is added outside, on requests to its provider. |
| `on_progress=print` | Called with a line about what is being done. The first use of an image downloads it, which can take minutes. |

Without `keep=True` the VM ends with your program in every case: also after an exception,
`kill -9` or a crash.

## Commands

`box.run(command)` waits and returns a result. A text is a line for a shell; a list is passed as it
is, which is the safe way for arguments that come from elsewhere.

```python
r = box.run(["grep", "-c", pattern, "log.txt"], timeout=10, check=True)
```

`input=`, `cwd=`, `env=` and `root=True` are there, too. With `check=True` a failing command raises
`CommandFailed`; one that takes longer than `timeout` is killed and raises `CommandTimeout`.
`on_stdout=` and `on_stderr=` are called with output as it comes, in a thread of their own; they can
use the process, except to `wait()` for it.

`box.start(command)` returns at once with a `Process`: `stdout` and `stderr` so far, `send(text)`,
`close_stdin()`, `wait(timeout)`, `terminate()`, `kill()`.

## Files and ports

`box.write(path, data)`, `box.read(path)` (bytes) and `box.read_text(path)`; `box.upload(local, path)`
and `box.download(path, local)` for whole folders. Paths count from `box.dir`.

`box.port(8000)` waits until something listens on that port in the VM and returns an address on this
computer.
