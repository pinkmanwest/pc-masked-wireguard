# PC-Masked

Set up WireGuard on a fresh Ubuntu VPS and control the connection and kill switch from the Windows tray.

[![Go to setup](docs/assets/install-en.png)](#setup)
[![Download ZIP](docs/assets/download-en.png)](https://github.com/pinkmanwest/pc-masked-wireguard/archive/refs/heads/main.zip)
[![Инструкция на русском](docs/assets/language-ru.png)](README.ru.md)

| VPS | PC |
| --- | --- |
| Ubuntu 22.04 or 24.04, public IPv4, SSH access | Windows x64, [WireGuard](https://www.wireguard.com/install/) and [Python](https://www.python.org/downloads/windows/) |

> [!IMPORTANT]
> Allow inbound **UDP 46937** in your hosting panel. The script installs WireGuard on a fresh VPS. If your VPS already runs WireGuard, use the [existing server guide](docs/existing-wireguard.md).

```mermaid
flowchart LR
    PC["Windows / WireGuard"] --> Wrap["PC-Masked on your PC"]
    Wrap -->|"UDP 46937"| VPS["Ubuntu VPS"]
    VPS --> Net["Internet"]
```

## Setup

### 1. Windows · get a key

Select **Add Python to PATH** in the Python installer. Open WireGuard once. Extract the project ZIP and open PowerShell in that folder.

```powershell
python -m pip install cryptography
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows\setup.ps1 -Action Prepare
```

Copy the value after `Client public key:`. The private key stays on your PC.

### 2. VPS · install the server

In PowerShell, run `ssh VPS_USER@VPS_IP` using the username and IP from your hosting panel. After signing in, run the commands below on the VPS.

```bash
sudo apt update
sudo apt install -y git wireguard-tools iproute2 iptables python3 python3-cryptography
git clone https://github.com/pinkmanwest/pc-masked-wireguard.git
cd pc-masked-wireguard
```

Replace `VPS_IP` with the VPS public IPv4 address and `CLIENT_PUBLIC_KEY` with the key from step 1.

```bash
sudo python3 bootstrap.py --public-ip VPS_IP --client-key CLIENT_PUBLIC_KEY --output "$HOME/pc-masked-enrollment.json"
sudo chown "$(id -u):$(id -g)" "$HOME/pc-masked-enrollment.json"
```

If you are logged in as `root` and `sudo` is missing, omit `sudo`. The script sets up WireGuard and IPv4 internet access. When it finishes, enter `exit` to return to Windows.

### 3. Windows · connect

Open the same project folder in **Administrator PowerShell**. Substitute your SSH username and VPS address.

```powershell
scp VPS_USER@VPS_IP:pc-masked-enrollment.json "$HOME\Downloads\pc-masked-enrollment.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows\setup.ps1 -Action Install -Enrollment "$HOME\Downloads\pc-masked-enrollment.json" -Language en
```

**Shield near the Windows clock → Connect with protection.** Look under **^** if the shield is hidden. 🟢 A green dot means the VPS responds. Choose **Disconnect PC-Masked** in the same menu to stop.

> [!WARNING]
> The `pc-masked-enrollment.json` file contains keys. After setup, remove temporary copies or store them securely.

## Troubleshooting

<details>
<summary>The VPS does not respond</summary>

Check inbound UDP 46937 in your hosting panel. On the VPS, inspect the service log.

```bash
sudo journalctl -u pc-masked -n 40
```

</details>

<details>
<summary>Internet stayed blocked after stopping WireGuard</summary>

Open the shield in the notification area and choose **Remove block**. For a normal disconnect, use **Disconnect PC-Masked** from the shield menu.

</details>

[Optional: route three Antigravity domains through SOCKS5](extras/README.md)
