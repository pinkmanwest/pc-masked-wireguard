#!/usr/bin/env python3
"""Install a single masked UDP entry beside an existing wg-quick interface."""

import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time


ROOT = Path("/etc/pc-masked")
UNIT = Path("/etc/systemd/system/pc-masked.service")


def run(*command, **kwargs):
    return subprocess.run(command, check=True, timeout=15, **kwargs)


def result(*command):
    return run(*command, capture_output=True, text=True).stdout.strip()


def put(path, content, mode):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, mode), "w") as stream:
        stream.write(content)


def replace_config(path, content):
    mode = path.stat().st_mode & 0o777
    with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as stream:
        staged = Path(stream.name)
        try:
            stream.write(content)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.replace(staged, path)
        finally:
            staged.unlink(missing_ok=True)


def arguments():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-ip", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--interface", default="wg0")
    parser.add_argument("--port", default=46937, type=int)
    parser.add_argument("--client-key", required=True)
    parser.add_argument("--client-address", action="append", required=True, type=ipaddress.ip_interface)
    parser.add_argument("--dns", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,15}", args.interface):
        parser.error("invalid interface name")
    if not 1024 <= args.port <= 65535:
        parser.error("use an unprivileged UDP port from 1024 to 65535")
    if len(base64.b64decode(args.client_key, validate=True)) != 32:
        parser.error("invalid WireGuard public key")
    versions = sorted(addr.version for addr in args.client_address)
    if versions not in ([4], [4, 6]):
        parser.error("provide one IPv4 client address and, optionally, one IPv6 address")
    return args


def main():
    args = arguments()
    if os.geteuid() != 0:
        raise SystemExit("Run the installer as root.")
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    ChaCha20Poly1305.generate_key()

    if ROOT.exists() or UNIT.exists() or args.output.exists() or not args.output.parent.is_dir():
        raise SystemExit("Installation already exists or the enrollment path cannot be created.")
    wg_config = Path("/etc/wireguard") / f"{args.interface}.conf"
    original = wg_config.read_text()
    run("systemctl", "is-active", "--quiet", f"wg-quick@{args.interface}.service")
    listen_port = int(result("wg", "show", args.interface, "listen-port"))
    if not listen_port or listen_port == args.port:
        raise SystemExit("The public port must differ from the current WireGuard port.")
    interfaces = json.loads(result("ip", "-j", "address", "show", "dev", args.interface))
    server_interfaces = [
        ipaddress.ip_interface(f"{item['local']}/{item['prefixlen']}")
        for item in interfaces[0]["addr_info"]
        if item["scope"] != "link"
    ]
    probe = next((server.ip for server in server_interfaces if server.version == 4), None)
    if probe is None:
        raise SystemExit("The existing WireGuard interface needs an IPv4 tunnel address.")
    for candidate in args.client_address:
        if not any(candidate.ip in server.network and candidate.ip != server.ip
                   for server in server_interfaces if server.version == candidate.version):
            raise SystemExit(f"Use an unused client address in the existing {args.interface} subnet.")
    occupied = [
        ipaddress.ip_network(address.rstrip(","))
        for row in result("wg", "show", args.interface, "allowed-ips").splitlines()
        for address in row.split()[1:] if address != "(none)"
    ]
    file_allowed = re.findall(r"(?im)^\s*AllowedIPs\s*=\s*([^#\r\n]+)", original)
    occupied.extend(ipaddress.ip_network(value.strip()) for row in file_allowed for value in row.split(","))
    if (args.client_key in original or args.client_key in result("wg", "show", args.interface, "peers").split()
            or any(addr.ip in network for addr in args.client_address for network in occupied
                   if addr.version == network.version)):
        raise SystemExit("The client public key or address already exists.")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe_socket:
        probe_socket.bind(("0.0.0.0", args.port))

    shared = base64.b64encode(os.urandom(32)).decode()
    psk = result("wg", "genpsk")
    allowed = ",".join(f"{addr.ip}/{addr.max_prefixlen}" for addr in args.client_address)
    enrollment = {
        "server": str(args.public_ip), "port": args.port, "dns": str(args.dns), "probe": str(probe),
        "addresses": [str(addr) for addr in args.client_address], "client_public_key": args.client_key,
        "server_public_key": result("wg", "show", args.interface, "public-key"),
        "preshared_key": psk, "transport_key": shared,
    }
    config = ROOT / "transport.json"
    code = ROOT / "transport.py"
    backup = ROOT / "wireguard.before.conf"
    ROOT.mkdir(mode=0o755)
    peer_added = False
    enrollment_added = False
    config_changed = False
    complete = False
    try:
        put(backup, original, 0o600)
        put(code, Path(__file__).with_name("transport.py").read_text(), 0o644)
        put(config, json.dumps({"key": shared, "bind": ["0.0.0.0", args.port],
                                "wireguard": ["127.0.0.1", listen_port]}), 0o600)
        put(UNIT, f"""[Unit]
Description=PC-Masked authenticated UDP transport
Wants=network-online.target
Requires=wg-quick@{args.interface}.service
After=network-online.target wg-quick@{args.interface}.service
PartOf=wg-quick@{args.interface}.service

[Service]
DynamicUser=yes
LoadCredential=config:{config}
ExecStart=/usr/bin/python3 -I {code} server
Restart=on-failure
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
RestrictAddressFamilies=AF_INET AF_UNIX

[Install]
WantedBy=multi-user.target
""", 0o644)
        run("systemd-analyze", "verify", str(UNIT))
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", UNIT.name)
        for _ in range(24):
            if result("ss", "-H", "-lun", f"( sport = :{args.port} )"):
                break
            time.sleep(0.25)
        else:
            raise RuntimeError("The transport did not bind its UDP port.")
        run("wg", "set", args.interface, "peer", args.client_key, "preshared-key", "/dev/stdin",
            "allowed-ips", allowed, input=psk + "\n", text=True)
        peer_added = True
        replace_config(wg_config, original.rstrip() + "\n\n# PC-Masked\n[Peer]\n"
                       f"PublicKey = {args.client_key}\nPresharedKey = {psk}\nAllowedIPs = {allowed}\n")
        config_changed = True
        put(args.output, json.dumps(enrollment, indent=2) + "\n", 0o600)
        enrollment_added = True
        complete = True
    finally:
        if not complete:
            if enrollment_added:
                args.output.unlink()
            if config_changed:
                replace_config(wg_config, original)
            if peer_added:
                run("wg", "set", args.interface, "peer", args.client_key, "remove")
            subprocess.run(["systemctl", "disable", "--now", UNIT.name], timeout=10)
            for path in (UNIT, code, config, backup):
                path.unlink(missing_ok=True)
            ROOT.rmdir()
            run("systemctl", "daemon-reload")
    print(f"UDP transport: {args.public_ip}:{args.port}")
    print(f"Transfer {args.output} privately. It contains credentials.")


if __name__ == "__main__":
    main()
