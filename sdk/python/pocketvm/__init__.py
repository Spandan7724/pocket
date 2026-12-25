"""Virtual machines for programs, on your own computer.

    from pocketvm import Sandbox

    with Sandbox(image="python:3.12") as box:
        box.write("main.py", "print('hello')")
        print(box.run("python main.py").stdout)
"""

from ._async import AsyncProcess, AsyncSandbox
from ._sync import Process, Sandbox
from ._wire import (
    CommandFailed,
    CommandTimeout,
    NotFound,
    PocketError,
    Result,
    Url,
    __version__,
)

__all__ = [
    "AsyncProcess",
    "AsyncSandbox",
    "CommandFailed",
    "CommandTimeout",
    "NotFound",
    "PocketError",
    "Process",
    "Result",
    "Sandbox",
    "Url",
    "__version__",
]

# Errors and types show under the name people import them by.
for _name in __all__:
    if isinstance(globals()[_name], type):
        globals()[_name].__module__ = __name__
del _name
