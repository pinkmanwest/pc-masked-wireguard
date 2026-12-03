# PC-Masked

WireGuard на чистом Ubuntu VPS с подключением и защитой от утечек из трея Windows.

[![Перейти к установке](docs/assets/install-ru.png)](#установка)
[![Скачать ZIP](docs/assets/download-ru.png)](https://github.com/pinkmanwest/pc-masked-wireguard/archive/refs/heads/main.zip)
[![English instructions](docs/assets/language-en.png)](README.md)

| VPS | Компьютер |
| --- | --- |
| Ubuntu 22.04 или 24.04, публичный IPv4, доступ по SSH | Windows x64, [WireGuard](https://www.wireguard.com/install/) и [Python](https://www.python.org/downloads/windows/) |

> [!IMPORTANT]
> В панели хостинга разрешите входящий **UDP 46937**. WireGuard на чистом VPS установит скрипт. Если VPN уже настроен, используйте [инструкцию для существующего сервера](docs/existing-wireguard.ru.md).

```mermaid
flowchart LR
    PC["Windows / WireGuard"] --> Wrap["PC-Masked на ПК"]
    Wrap -->|"UDP 46937"| VPS["Ubuntu VPS"]
    VPS --> Net["Интернет"]
```

## Установка

### 1. Windows · получите ключ

При установке Python отметьте **Add Python to PATH**. Один раз откройте WireGuard. Распакуйте ZIP проекта и откройте PowerShell в этой папке.

```powershell
python -m pip install cryptography
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows\setup.ps1 -Action Prepare
```

Скопируйте значение после `Client public key:`. Приватный ключ останется на ПК.

### 2. VPS · установите сервер

В PowerShell выполните `ssh VPS_USER@VPS_IP`, подставив логин и IP из панели хостинга. После входа выполните на VPS команды ниже.

```bash
sudo apt update
sudo apt install -y git wireguard-tools iproute2 iptables python3 python3-cryptography
git clone https://github.com/pinkmanwest/pc-masked-wireguard.git
cd pc-masked-wireguard
```

Подставьте **публичный IPv4 VPS** вместо `VPS_IP` и **ключ из шага 1** вместо `CLIENT_PUBLIC_KEY`.

```bash
sudo python3 bootstrap.py --public-ip VPS_IP --client-key CLIENT_PUBLIC_KEY --output "$HOME/pc-masked-enrollment.json"
sudo chown "$(id -u):$(id -g)" "$HOME/pc-masked-enrollment.json"
```

Если вошли как `root` и команды `sudo` нет, уберите `sudo`. Скрипт настроит WireGuard и выход по IPv4. Когда он завершится, введите `exit`, чтобы вернуться в Windows.

### 3. Windows · подключитесь

Откройте ту же папку в PowerShell **от администратора**. Подставьте логин SSH и IP сервера.

```powershell
scp VPS_USER@VPS_IP:pc-masked-enrollment.json "$HOME\Downloads\pc-masked-enrollment.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows\setup.ps1 -Action Install -Enrollment "$HOME\Downloads\pc-masked-enrollment.json" -Language ru
```

**Щит рядом с часами → Подключить с защитой.** Если щит спрятан, раскройте **^**. 🟢 Зелёная точка показывает, что VPS отвечает. Для отключения в том же меню выберите **Отключить PC-Masked**.

> [!WARNING]
> В `pc-masked-enrollment.json` находятся ключи. Удалите временные копии после установки или храните их в защищённом месте.

## Если не подключается

<details>
<summary>VPS не отвечает</summary>

Проверьте входящий UDP 46937 в панели хостинга. На VPS посмотрите журнал.

```bash
sudo journalctl -u pc-masked -n 40
```

</details>

<details>
<summary>После остановки в WireGuard интернет заблокирован</summary>

Откройте щит рядом с часами и выберите **Снять блокировку**. Для обычного отключения используйте **Отключить PC-Masked** в трее.

</details>

[Дополнительно: три домена Antigravity через SOCKS5](extras/README.ru.md)
