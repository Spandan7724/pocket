"""A real local socket, with a daemon that never finishes starting the command."""

import asyncio
import os
import tempfile
import unittest
from unittest.mock import patch

from pocketvm import AsyncSandbox, CommandTimeout, Sandbox


class Deadline(unittest.IsolatedAsyncioTestCase):
    async def test_stalled_handshake_and_start(self):
        for box_type in (Sandbox, AsyncSandbox):
            for stall in ("hello", "run"):
                with self.subTest(client=box_type, stall=stall):
                    await self.check_stall(box_type, stall)

    async def check_stall(self, box_type, stall):
        closed = asyncio.Event()

        async def accept(reader, writer):
            try:
                await reader.readline()
                if stall == "run":
                    writer.write(b'{"id":0,"result":{}}\n')
                    await writer.drain()
                    await reader.readline()
                await reader.read()
            finally:
                writer.close()
                closed.set()

        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, XDG_RUNTIME_DIR=root):
            os.mkdir(root + "/pocket")
            server = await asyncio.start_unix_server(accept, root + "/pocket/api.sock")
            async with server:
                box = object.__new__(box_type)
                with patch.object(box, "_vm", return_value="test"):
                    if box_type is AsyncSandbox:
                        call = box.run("true", timeout=0.15)
                    else:
                        call = asyncio.to_thread(box.run, "true", timeout=0.15)
                    with self.assertRaises(CommandTimeout):
                        await asyncio.wait_for(call, 2)
                    await asyncio.wait_for(closed.wait(), 1)
