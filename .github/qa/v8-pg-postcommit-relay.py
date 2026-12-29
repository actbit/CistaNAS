#!/usr/bin/env python3
"""Disposable runner-only PG v3 wire relay. Drop only the selected backend's
successful COMMIT completion, before forwarding it to the stock client.
Never record startup/authentication data, SQL, key material or payload bytes.
"""
import argparse
import asyncio
import json
import os
from pathlib import Path
import struct

MAX_MESSAGE = 64 * 1024 * 1024
CHUNK = 64 * 1024


async def serve_client(client_r, client_w, port, control, trace):
    backend_w = None
    tasks = []
    try:
        backend_r, backend_w = await asyncio.open_connection("127.0.0.1", port)
        # Only the test fixture supports unencrypted loopback TCP / no TLS.
        # PostgreSQL's own SCRAM authentication still passes through unchanged.
        while True:
            length_raw = await client_r.readexactly(4)
            length = struct.unpack("!I", length_raw)[0]
            if not 8 <= length <= 1024 * 1024:
                return
            body = await client_r.readexactly(length - 4)
            code = struct.unpack("!I", body[:4])[0]
            backend_w.write(length_raw + body)
            await backend_w.drain()
            if code in (80877103, 80877104):  # SSL or GSS negotiation
                reply = await backend_r.readexactly(1)
                if reply != b"N":
                    return  # Never interpret an encrypted session as PG framing.
                client_w.write(reply)
                await client_w.drain()
                continue
            if code == 80877102:  # CancelRequest, no subsequent message stream
                return
            if code != 196608:  # Protocol v3 startup
                return
            break

        async def client_to_backend():
            while data := await client_r.read(CHUNK):
                backend_w.write(data)
                await backend_w.drain()

        async def backend_to_client():
            backend_pid = None
            while True:
                prefix = await backend_r.readexactly(5)
                kind, length = prefix[:1], struct.unpack("!I", prefix[1:])[0]
                if not 4 <= length <= MAX_MESSAGE:
                    return
                remain = length - 4
                if kind in (b"K", b"C") and remain <= 256:
                    body = await backend_r.readexactly(remain)
                    if kind == b"K" and len(body) == 8:
                        backend_pid = struct.unpack("!I", body[:4])[0]
                    if kind == b"C" and body == b"COMMIT\x00" and backend_pid is not None:
                        try:
                            raw = control.read_bytes()
                            setting = json.loads(raw) if len(raw) < 256 else {}
                        except (FileNotFoundError, ValueError, OSError):
                            setting = {}
                        if setting == {"pid": backend_pid}:
                            # The real PG backend already generated CommandComplete.
                            # Drop it and the socket, never a successful fake receipt.
                            with trace.open("a", encoding="utf-8") as f:
                                f.write(json.dumps({"pid": backend_pid, "event": "COMMIT_COMPLETE_DROPPED"}) + "\n")
                                f.flush()
                                os.fsync(f.fileno())
                            return
                    client_w.write(prefix + body)
                    await client_w.drain()
                else:
                    client_w.write(prefix)
                    await client_w.drain()
                    while remain:
                        data = await backend_r.readexactly(min(remain, CHUNK))
                        client_w.write(data)
                        await client_w.drain()
                        remain -= len(data)

        tasks = [asyncio.create_task(client_to_backend()), asyncio.create_task(backend_to_client())]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    except (asyncio.IncompleteReadError, ConnectionError, OSError):
        pass
    finally:
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if backend_w is not None:
            backend_w.close()
        client_w.close()
        await asyncio.gather(
            *(w.wait_closed() for w in (backend_w, client_w) if w is not None),
            return_exceptions=True,
        )


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend-port", type=int, required=True)
    parser.add_argument("--port-file", type=Path, required=True)
    parser.add_argument("--control", type=Path, required=True)
    parser.add_argument("--trace", type=Path, required=True)
    args = parser.parse_args()
    assert 1024 < args.backend_port < 65536
    runner = Path(os.environ["RUNNER_TEMP"]).resolve()
    for path in (args.port_file, args.control, args.trace):
        assert path.resolve().is_relative_to(runner)
    server = await asyncio.start_server(
        lambda r, w: serve_client(r, w, args.backend_port, args.control, args.trace),
        "127.0.0.1", 0,
    )
    args.port_file.write_text(str(server.sockets[0].getsockname()[1]), encoding="ascii")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
