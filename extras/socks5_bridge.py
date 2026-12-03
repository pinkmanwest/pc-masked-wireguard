"""Forward intact HTTPS streams for an explicit list of hosts via SOCKS5."""

import argparse
import asyncio
import json
from pathlib import Path


async def socks_connect(reader, writer, domain, user, password):
    writer.write(bytes([5, 1, 2]))
    await writer.drain()
    if await reader.readexactly(2) != b"\x05\x02":
        raise OSError("SOCKS5 username/password method unavailable")
    writer.write(bytes([1, len(user)]) + user + bytes([len(password)]) + password)
    await writer.drain()
    if await reader.readexactly(2) != b"\x01\x00":
        raise OSError("SOCKS5 authentication failed")
    host = domain.encode("idna")
    writer.write(bytes([5, 1, 0, 3, len(host)]) + host + (443).to_bytes(2, "big"))
    await writer.drain()
    version, status, reserved, address_type = await reader.readexactly(4)
    if version != 5 or status != 0 or reserved != 0:
        raise OSError(f"SOCKS5 CONNECT failed with status {status}")
    if address_type == 3:
        length = (await reader.readexactly(1))[0]
    else:
        length = {1: 4, 4: 16}[address_type]
    await reader.readexactly(length + 2)


async def copy(source, destination):
    while data := await source.read(65536):
        destination.write(data)
        await destination.drain()
    destination.write_eof()


async def forward(client_reader, client_writer, proxy, domain, user, password):
    upstream_writer = None
    tasks = []
    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(asyncio.open_connection(*proxy), 6)
        await asyncio.wait_for(socks_connect(upstream_reader, upstream_writer, domain, user, password), 10)
        tasks = [asyncio.create_task(copy(client_reader, upstream_writer)),
                 asyncio.create_task(copy(upstream_reader, client_writer))]
        await asyncio.gather(*tasks)
    except (asyncio.TimeoutError, OSError, asyncio.IncompleteReadError, KeyError) as error:
        print(f"{domain}: {type(error).__name__} {error}", flush=True)
    finally:
        for task in tasks:
            task.cancel()
        client_writer.close()
        if upstream_writer is not None:
            upstream_writer.close()
        await asyncio.gather(*tasks, return_exceptions=True)


async def serve(config):
    proxy = (config["proxy_host"], int(config["proxy_port"]))
    user, password = (config[key].encode("utf-8") for key in ("username", "password"))
    if not (0 < len(user) <= 255 and 0 < len(password) <= 255):
        raise ValueError("SOCKS5 credentials must be 1–255 bytes")
    servers = []
    for domain, port in config["listen_ports"].items():
        if not 0 < len(domain.encode("idna")) <= 255:
            raise ValueError("Invalid destination domain name")

        async def handler(reader, writer, target=domain):
            await forward(reader, writer, proxy, target, user, password)

        servers.append(await asyncio.start_server(handler, "127.0.0.1", int(port)))
    await asyncio.gather(*(server.serve_forever() for server in servers))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    args = parser.parse_args()
    asyncio.run(serve(json.loads(args.config.read_text(encoding="utf-8"))))


if __name__ == "__main__":
    main()
