# PC-Masked from scratch

[Инструкция на русском](README.ru.md) · [Already have WireGuard?](docs/existing-wireguard.md)

**You need:** a fresh Ubuntu 22.04 or 24.04 VPS, a public IPv4 address, SSH access and a Windows x64 computer. The script sets up WireGuard on the VPS. Allow inbound **UDP 46937** in your hosting panel.

## 1. Windows — get a key

Install [WireGuard](https://www.wireguard.com/install/) and [Python](https://www.python.org/downloads/windows/). Select **Add Python to PATH** in the Python installer. Open WireGuard once.

[Download the project ZIP](https://github.com/pinkmanwest/pc-masked-wireguard/archive/refs/heads/main.zip), extract it and open PowerShell in the extracted folder:

```powershell
python -m pip install cryptography
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows\setup.ps1 -Action Prepare
```

Copy the value after `Client public key:`. The private key stays on your PC.

## 2. VPS — install the server

In PowerShell, run `ssh VPS_USER@VPS_IP` using the username and IP from your hosting panel. After signing in, run these commands on the VPS:

```bash
sudo apt update
sudo apt install -y git wireguard-tools iproute2 iptables python3 python3-cryptography
git clone https://github.com/pinkmanwest/pc-masked-wireguard.git
cd pc-masked-wireguard
```

Replace `VPS_IP` with the VPS public IPv4 address and `CLIENT_PUBLIC_KEY` with the key from step 1:

```bash
sudo python3 bootstrap.py --public-ip VPS_IP --client-key CLIENT_PUBLIC_KEY --output "$HOME/pc-masked-enrollment.json"
sudo chown "$(id -u):$(id -g)" "$HOME/pc-masked-enrollment.json"
```

If you are logged in as `root` and `sudo` is missing, omit `sudo`. The script creates WireGuard, configures IPv4 internet access and opens the transport on **UDP 46937**. The regular WireGuard port stays local to the VPS.

## 3. Windows — connect

Open the same project folder in **Administrator PowerShell**. Replace `VPS_USER` and `VPS_IP` with your SSH username and server address:

```powershell
scp VPS_USER@VPS_IP:pc-masked-enrollment.json "$HOME\Downloads\pc-masked-enrollment.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows\setup.ps1 -Action Install -Enrollment "$HOME\Downloads\pc-masked-enrollment.json" -Language en
```

Click the **shield → Connect with protection** near the Windows clock. Look under **^** if the shield is hidden. A green dot means the VPS responds through the tunnel. To stop it, use **Disconnect PC-Masked** in that same menu.

The `pc-masked-enrollment.json` file contains keys. After setup, remove any temporary copies or store them securely.

## If it does not connect

- **No connection:** check inbound UDP 46937 in the hosting panel. On the VPS run `sudo journalctl -u pc-masked -n 40`.
- **Internet stayed blocked after stopping WireGuard:** open the shield and choose **Remove block**.
- **Only route three Antigravity domains through SOCKS5:** see the [optional example](extras/README.md).
