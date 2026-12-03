import base64
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import bootstrap


KEY = base64.b64encode(bytes(range(32))).decode()


class BootstrapTests(unittest.TestCase):
    def test_only_the_masked_port_is_public(self):
        config = bootstrap.wg_config(KEY, bootstrap.rules_for("ens3", 46937, True))
        self.assertIn("ListenPort = 51820", config)
        self.assertIn("MTU = 1280", config)
        self.assertIn("PostUp = iptables -w 5 -t filter -I INPUT '!' -i lo -p udp --dport 51820 -j DROP", config)
        self.assertIn("PostUp = ip6tables -w 5 -t filter -I INPUT '!' -i lo -p udp --dport 51820 -j DROP", config)
        self.assertIn("PostUp = iptables -w 5 -t filter -I INPUT -i ens3 -p udp --dport 46937 -j ACCEPT", config)
        self.assertIn("PostDown = iptables -w 5 -t nat -D POSTROUTING -s 10.77.0.0/24 -o ens3 -j MASQUERADE", config)

    def test_fresh_setup_starts_wireguard_before_installing_masked_peer(self):
        self.exercise_bootstrap(fail=False)

    def test_failed_install_restores_forwarding_and_removes_created_config(self):
        self.exercise_bootstrap(fail=True)

    def exercise_bootstrap(self, fail):
        queued = []

        def result(*args):
            output = {
                ("wg", "show", "interfaces"): "",
                ("ss", "-H", "-lun", "( sport = :51820 )"): "",
                ("ss", "-H", "-lun", "( sport = :46937 )"): "",
                ("ip", "-j", "-4", "route", "show"): '[{"dst":"default","dev":"ens3"}]',
                ("ip", "-j", "-4", "route", "get", "1.1.1.1"): '[{"dev":"ens3"}]',
                ("sysctl", "-n", "net.ipv4.ip_forward"): "0",
                ("wg", "genkey"): KEY,
            }
            return output[args]

        def run(*args, **kwargs):
            queued.append(args)

        def peer_install(args, **kwargs):
            queued.append(tuple(args))
            if fail and args[0] == sys.executable:
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0)

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            conf = root / "wg0.conf"
            forward = root / "forward.conf"
            output = root / "enrollment.json"
            args = ["--public-ip", "203.0.113.10", "--client-key", KEY, "--output", str(output)]
            with patch.object(bootstrap, "CONF", conf), patch.object(bootstrap, "FORWARDING", forward), \
                    patch.object(bootstrap.server, "ROOT", root / "transport"), \
                    patch.object(bootstrap.server, "UNIT", root / "transport.service"), \
                    patch.object(bootstrap.os, "geteuid", return_value=0, create=True), \
                    patch.object(bootstrap, "exists", return_value=False), \
                    patch.object(bootstrap.server, "result", side_effect=result), \
                    patch.object(bootstrap.server, "run", side_effect=run), \
                    patch.object(bootstrap.subprocess, "run", side_effect=peer_install):
                if fail:
                    with self.assertRaises(subprocess.CalledProcessError):
                        bootstrap.main(args)
                else:
                    bootstrap.main(args)
            self.assertEqual(queued[0], ("sysctl", "-w", "net.ipv4.ip_forward=1"))
            self.assertEqual(queued[1], ("systemctl", "enable", "--now", "wg-quick@wg0.service"))
            self.assertEqual(queued[2][0], sys.executable)
            self.assertIn("10.77.0.28/24", queued[2])
            self.assertIn(str(output), queued[2])
            if fail:
                self.assertIn(("systemctl", "disable", "--now", "wg-quick@wg0.service"), queued)
                self.assertIn(("sysctl", "-w", "net.ipv4.ip_forward=0"), queued)
                self.assertFalse(conf.exists())
                self.assertFalse(forward.exists())
            else:
                self.assertIn("Address = 10.77.0.1/24", conf.read_text())
                self.assertEqual(forward.read_text(), "net.ipv4.ip_forward = 1\n")


if __name__ == "__main__":
    unittest.main()
