#!/usr/bin/env python3
"""Create a dedicated IPv4 WireGuard server and install PC-Masked on fresh Ubuntu."""

import argparse
import base64
import binascii
import ipaddress
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys

import server


CONF = Path("/etc/wireguard/wg0.conf")
FORWARDING = Path("/etc/sysctl.d/90-pc-masked-forwarding.conf")
WG_SERVICE = "wg-quick@wg0.service"
NETWORK = ipaddress.IPv4Network("10.77.0.0/24")
SERVER_ADDRESS = "10.77.0.1/24"
CLIENT_ADDRESS = "10.77.0.28/24"
WG_PORT = 51820


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--public-ip", required=True, type=ipaddress.IPv4Address)
    parser.add_argument("--client-key", required=True)
    parser.add_argument("--port", type=int, default=46937)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--dns", type=ipaddress.IPv4Address, default=ipaddress.IPv4Address("1.1.1.1"))
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535 or args.port == WG_PORT:
        parser.error(f"choose a UDP port from 1024 to 65535 other than {WG_PORT}")
    try:
        valid_key = len(base64.b64decode(args.client_key, validate=True)) == 32
    except binascii.Error:
        valid_key = False
    if not valid_key:
        parser.error("paste the client public key printed by Windows Prepare")
    return args


def command(action, rule):
    program, table, chain, *matches = rule
    return [program, "-w", "5", "-t", table, action, chain, *matches]


def rules_for(uplink, public_port, ipv6_enabled):
    rules = [
        ("iptables", "filter", "INPUT", "!", "-i", "lo", "-p", "udp", "--dport", str(WG_PORT), "-j", "DROP"),
        ("iptables", "filter", "INPUT", "-i", uplink, "-p", "udp", "--dport", str(public_port), "-j", "ACCEPT"),
        ("iptables", "filter", "FORWARD", "-i", "wg0", "-o", uplink, "-s", str(NETWORK), "-j", "ACCEPT"),
        ("iptables", "filter", "FORWARD", "-i", uplink, "-o", "wg0", "-d", str(NETWORK),
         "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"),
        ("iptables", "nat", "POSTROUTING", "-s", str(NETWORK), "-o", uplink, "-j", "MASQUERADE"),
    ]
    if ipv6_enabled:
        rules.append(("ip6tables", "filter", "INPUT", "!", "-i", "lo", "-p", "udp", "--dport",
                      str(WG_PORT), "-j", "DROP"))
    return rules


def wg_config(key, rules):
    lines = ["# Created by PC-Masked bootstrap", "[Interface]", f"Address = {SERVER_ADDRESS}",
             f"ListenPort = {WG_PORT}", f"PrivateKey = {key}", "MTU = 1280"]
    lines.extend("PostUp = " + shlex.join(command("-I", rule)) for rule in rules)
    lines.extend("PostDown = " + shlex.join(command("-D", rule)) for rule in reversed(rules))
    return "\n".join(lines) + "\n"


def exists(rule):
    return subprocess.run(command("-C", rule), capture_output=True, timeout=7).returncode == 0


def main(argv=None):
    args = parse_args(argv)
    if os.geteuid() != 0:
        raise SystemExit("Run bootstrap.py with sudo.")
    if any(path.exists() for path in (CONF, FORWARDING, server.ROOT, server.UNIT, args.output)):
        raise SystemExit("WireGuard, PC-Masked or the output already exists. Use server.py for an existing WireGuard server.")
    if not args.output.parent.is_dir():
        raise SystemExit("The enrollment output directory does not exist.")
    if "wg0" in server.result("wg", "show", "interfaces").split():
        raise SystemExit("wg0 is already running. Use server.py instead.")
    for port in (WG_PORT, args.port):
        if server.result("ss", "-H", "-lun", f"( sport = :{port} )"):
            raise SystemExit(f"UDP port {port} is already in use.")
    routes = json.loads(server.result("ip", "-j", "-4", "route", "show"))
    if any(NETWORK.overlaps(ipaddress.IPv4Network(route["dst"], strict=False))
           for route in routes if route.get("dst", "default") != "default"):
        raise SystemExit("The default VPN subnet 10.77.0.0/24 overlaps an existing route.")
    uplink = json.loads(server.result("ip", "-j", "-4", "route", "get", "1.1.1.1"))[0].get("dev", "")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", uplink) or uplink == "lo":
        raise SystemExit("Could not identify a usable IPv4 uplink.")
    ipv6 = Path("/proc/sys/net/ipv6/conf/all/disable_ipv6")
    rules = rules_for(uplink, args.port, ipv6.exists() and ipv6.read_text().strip() == "0")
    if any(exists(rule) for rule in rules):
        raise SystemExit("Matching firewall rules already exist. Review the network before bootstrapping.")

    previous_forwarding = server.result("sysctl", "-n", "net.ipv4.ip_forward")
    steps = [
        sys.executable, str(Path(__file__).with_name("server.py")), "--public-ip", str(args.public_ip),
        "--interface", "wg0", "--port", str(args.port), "--client-key", args.client_key,
        "--client-address", CLIENT_ADDRESS, "--dns", str(args.dns), "--output", str(args.output),
    ]
    config_written = False
    forwarding_written = False
    wg_attempted = False
    complete = False
    try:
        server.put(CONF, wg_config(server.result("wg", "genkey"), rules), 0o600)
        config_written = True
        server.put(FORWARDING, "net.ipv4.ip_forward = 1\n", 0o644)
        forwarding_written = True
        server.run("sysctl", "-w", "net.ipv4.ip_forward=1")
        wg_attempted = True
        server.run("systemctl", "enable", "--now", WG_SERVICE)
        subprocess.run(steps, check=True, timeout=120)
        complete = True
    finally:
        if not complete:
            if wg_attempted:
                subprocess.run(["systemctl", "disable", "--now", WG_SERVICE], timeout=15)
                for rule in reversed(rules):
                    if exists(rule):
                        server.run(*command("-D", rule))
            if config_written:
                CONF.unlink(missing_ok=True)
            if forwarding_written:
                FORWARDING.unlink(missing_ok=True)
                server.run("sysctl", "-w", f"net.ipv4.ip_forward={previous_forwarding}")
    print(f"Fresh WireGuard server and PC-Masked are ready. Public UDP port: {args.port}.")


if __name__ == "__main__":
    main()
