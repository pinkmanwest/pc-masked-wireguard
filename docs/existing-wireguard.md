# PC-Masked with an existing WireGuard server

[Русская версия](existing-wireguard.ru.md) · [Fresh VPS setup](../README.md)

PC-Masked adds a separate Windows profile to an existing WireGuard VPS. A small UDP transport wraps the WireGuard packets between Windows and the VPS. The Windows tray icon controls the profile and a separate Windows Filtering Platform (WFP) kill switch.

- Switch the protected profile on and off from the Windows notification area.
- See VPS reachability, latency and receive/send totals.
- Keep the existing WireGuard listener and peers on their original ports.
- Choose English, Russian or the Windows display language.

The transport encrypts and authenticates an outer layer with ChaCha20-Poly1305 and adds variable padding. It changes what appears on the wire. It has not been independently audited or shown to withstand a particular traffic classifier.

## What you need

- A Linux VPS with systemd supporting LoadCredential, Python 3.10+, WireGuard tools, iproute2 and the Python cryptography module. This guide assumes an existing, running wg-quick tunnel such as wg0, with internet forwarding and NAT already configured.
- Windows x64, the official WireGuard desktop app, Python 3.10+ and the Python cryptography module. Start WireGuard once before installation. Use an Administrator PowerShell for the Windows Install step, under the Windows account that will use the tray.
- An available public IPv4 UDP port on the VPS. Permit incoming traffic to that port in both your provider firewall and the VPS firewall. The inner VPN may carry IPv6 if your existing VPS setup supports it.

## 1. Prepare the Windows key

Open PowerShell in this repository. Install the dependency and generate the key. The command displays only the client public key, and the private key stays in your Windows user profile.

    python -m pip install cryptography
    .\windows\setup.ps1 -Action Prepare

## 2. Add the separate peer on the VPS

On Debian or Ubuntu, install the system Python dependency if needed.

    sudo apt install python3-cryptography

Run the following on the VPS from a copy of this repository. Substitute your VPS address, an unused client address in the existing WireGuard subnet, the VPN DNS resolver and the public key from step 1. Use `--client-address` a second time for an IPv6 tunnel address if desired.

    sudo python3 server.py --public-ip 203.0.113.10 --interface wg0 \
      --port 46937 --client-key CLIENT_PUBLIC_KEY \
      --client-address 10.77.0.28/24 --dns 10.77.0.1 \
      --output /root/enrollment.json

The installer adds one peer and starts a separate service. Its change to the existing WireGuard configuration is saved without restarting that tunnel. Transfer the resulting `enrollment.json` privately to Windows, for example through SFTP. It contains credentials.

## 3. Install and connect on Windows

Run this in Administrator PowerShell. Use `-Language ru` for Russian, `-Language en` for English or omit it for Windows display-language detection. Use `-Adapter 'Wi-Fi'` or `-Adapter 'Ethernet'` if the automatically selected physical adapter is unsuitable. The transport is bound to the selected adapter.

    .\windows\setup.ps1 -Action Install -Enrollment "$HOME\Downloads\enrollment.json" -Language en

Open the shield in the notification area (it may be under the **^** overflow button) and choose **Connect with protection**. Approve the Windows elevation prompt. Connect or disconnect through this menu. Use **Disconnect PC-Masked** before using a different VPN. If you stop the tunnel in WireGuard itself while the protection is active, the block stays armed. Use **Reconnect PC-Masked** or **Remove block** in the tray.

After confirming the setup, store the enrollment file securely or remove its transferred copies.

## How it works

WireGuard sends its UDP packets to `127.0.0.1:34900` on Windows. The transport sends authenticated wrapped packets to your VPS. The VPS unwraps them and passes them to its local WireGuard listener. The WireGuard profile uses split IPv4/IPv6 default routes so the separate transport can run. When started with the tray guard, WFP allows traffic through the selected tunnel and a narrow physical-network exception for transport traffic to the configured endpoint, plus IPv4 DHCP. Local loopback also works. The filter remains armed if the tunnel stops unexpectedly.

The green indicator confirms that the VPN-side IPv4 address of the VPS responds to ICMP. Yellow means checking. Red means no reply after two probes or a tunnel that has stopped while the block remains armed. If you block ICMP at the VPS, app traffic may work while this check shows no reply.

## Troubleshooting

| What you see | Check |
|---|---|
| No shield near the clock | Look under **^**, or start the **PC-Masked Tray** task in Windows Task Scheduler. |
| No handshake | Check the public UDP port, the selected Windows adapter and `sudo journalctl -u pc-masked -n 40` on the VPS. Current system clocks are required on both ends. |
| Handshake works, websites fail | Verify forwarding, NAT and the DNS setting in the existing VPS configuration. |
| Internet remains blocked | Open the tray and choose **Remove block**. If the tray cannot start, run the line below in Administrator PowerShell. |

    & "$env:ProgramFiles\WireGuard Masked Guard\PCMaskedGuard.exe" disarm

Disarm removes the Windows traffic block. If the profile is still running, stop it separately before switching networks. Ordinary WireGuard on a phone needs its own peer and cannot import this localhost-endpoint profile.

On the VPS, stopping `pc-masked.service` disables the optional transport without stopping WireGuard. To remove the peer too, use `sudo wg set wg0 peer CLIENT_PUBLIC_KEY remove` and remove that peer's `[Peer]` block from the persistent WireGuard configuration. Substitute the original interface and client public key.

The optional [selective SOCKS5 setup](../extras/README.md) shows how the VPS can route only three Google API domains through an upstream proxy. The tunnel works without that configuration.

## Tests

With Python and cryptography installed:

    python -m unittest discover -s tests -v
