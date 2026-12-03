import argparse
import base64
from contextlib import redirect_stderr, redirect_stdout
import hmac
import json
import os
from pathlib import Path
import secrets
import select
import socket
import struct
import time
import traceback

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


HEADER = struct.Struct("!8sQQH")
MAX_WG_PACKET = 1360
MAX_PADDING = 42
OUTER_LIMIT = 12 + HEADER.size + MAX_WG_PACKET + MAX_PADDING + 16
CLOCK_SKEW = 60
REPLAY_WINDOW = 256
REPLAY_MASK = (1 << REPLAY_WINDOW) - 1


class Frames:
    def __init__(self, key, server):
        labels = (b"client to server", b"server to client")
        outbound, inbound = labels[::-1] if server else labels
        self.encoder = ChaCha20Poly1305(hmac.digest(key, outbound, "sha256"))
        self.decoder = ChaCha20Poly1305(hmac.digest(key, inbound, "sha256"))
        self.session = os.urandom(8)
        self.sequence = 0
        self.received = {}

    def seal(self, packet):
        if not 32 <= len(packet) <= MAX_WG_PACKET:
            return None
        self.sequence += 1
        body = HEADER.pack(self.session, self.sequence, int(time.time()), len(packet))
        padding = os.urandom(secrets.randbelow(MAX_PADDING + 1))
        nonce = os.urandom(12)
        return nonce + self.encoder.encrypt(nonce, body + packet + padding, None)

    def open(self, datagram):
        if not 12 + HEADER.size + 32 + 16 <= len(datagram) <= OUTER_LIMIT:
            return None
        try:
            body = self.decoder.decrypt(datagram[:12], datagram[12:], None)
        except InvalidTag:
            return None
        session, sequence, timestamp, size = HEADER.unpack_from(body)
        if (sequence == 0 or abs(int(time.time()) - timestamp) > CLOCK_SKEW
                or not 32 <= size <= MAX_WG_PACKET
                or not size <= len(body) - HEADER.size <= size + MAX_PADDING):
            return None
        now = time.monotonic()
        if session not in self.received:
            self.received = {
                key: value for key, value in self.received.items() if now - value[2] <= 2 * CLOCK_SKEW + 2
            }
            if len(self.received) >= 16:
                return None
        latest, seen, _ = self.received.get(session, (0, 0, now))
        if sequence > latest:
            distance = sequence - latest
            seen = 1 if distance >= REPLAY_WINDOW else ((seen << distance) | 1) & REPLAY_MASK
            latest = sequence
        else:
            distance = latest - sequence
            if distance >= REPLAY_WINDOW or seen & (1 << distance):
                return None
            seen |= 1 << distance
        self.received[session] = (latest, seen, now)
        return body[HEADER.size:HEADER.size + size]


def forward(config, server):
    key = base64.b64decode(config["key"], validate=True)
    if len(key) != 32:
        raise ValueError("Invalid transport key")
    frames = Frames(key, server)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as plain, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as wrapped:
        if server:
            plain.connect(tuple(config["wireguard"]))
            wrapped.bind(tuple(config["bind"]))
            local = tuple(config["wireguard"])
            remote = None
        else:
            plain.bind(tuple(config["bind"]))
            if "ethernet_index" in config:
                wrapped.setsockopt(socket.IPPROTO_IP, 31, struct.pack("!I", config["ethernet_index"]))
            remote = tuple(config["server"])
            wrapped.connect(remote)
            local = None

        print("UDP transport ready", flush=True)
        authenticated = False
        while True:
            read, _, _ = select.select([plain, wrapped], [], [])
            for source in read:
                try:
                    packet, origin = source.recvfrom(65535)
                    if source is plain:
                        if not server:
                            local = origin
                        sealed = frames.seal(packet)
                        if remote is not None and sealed is not None:
                            if server:
                                wrapped.sendto(sealed, remote)
                            else:
                                wrapped.send(sealed)
                    else:
                        opened = frames.open(packet)
                        if opened is None:
                            continue
                        if server:
                            remote = origin
                        if local is not None:
                            if server:
                                plain.send(opened)
                            else:
                                plain.sendto(opened, local)
                            if not authenticated:
                                print("First authenticated packet forwarded", flush=True)
                                authenticated = True
                except (ConnectionResetError, ConnectionRefusedError):
                    continue
                except OSError as error:
                    if error.errno in (10051, 10065, 101, 113):
                        continue
                    raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("role", choices=("client", "server"))
    parser.add_argument("config", nargs="?", type=Path)
    parser.add_argument("--log", type=Path)
    args = parser.parse_args()
    config_path = args.config
    if config_path is None:
        if args.role != "server" or "CREDENTIALS_DIRECTORY" not in os.environ:
            parser.error("a config path is required")
        config_path = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "config"
    config = json.loads(config_path.read_text(encoding="utf-8"))
    if args.log is None:
        forward(config, args.role == "server")
    else:
        with args.log.open("w", encoding="utf-8") as log, redirect_stdout(log), redirect_stderr(log):
            try:
                forward(config, args.role == "server")
            except Exception:
                traceback.print_exc()
                raise SystemExit(1)


if __name__ == "__main__":
    main()
