# PC-Masked с нуля

[English instructions](README.md) · [На VPS уже есть WireGuard?](docs/existing-wireguard.ru.md)

**Нужно:** чистый VPS с Ubuntu 22.04 или 24.04, публичный IPv4, доступ по SSH и компьютер с Windows x64. WireGuard на VPS скрипт настроит сам. В панели хостинга разрешите входящий **UDP 46937**.

## 1. Windows — получите ключ

Установите [WireGuard](https://www.wireguard.com/install/) и [Python](https://www.python.org/downloads/windows/). При установке Python отметьте **Add Python to PATH**. Один раз откройте WireGuard.

[Скачайте ZIP проекта](https://github.com/pinkmanwest/pc-masked-wireguard/archive/refs/heads/main.zip), распакуйте и откройте PowerShell в распакованной папке:

```powershell
python -m pip install cryptography
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows\setup.ps1 -Action Prepare
```

Скопируйте значение после `Client public key:`. Приватный ключ останется на ПК.

## 2. VPS — установите сервер

В PowerShell выполните `ssh VPS_USER@VPS_IP`, подставив логин и IP из панели хостинга. После входа выполните на VPS:

```bash
sudo apt update
sudo apt install -y git wireguard-tools iproute2 iptables python3 python3-cryptography
git clone https://github.com/pinkmanwest/pc-masked-wireguard.git
cd pc-masked-wireguard
```

Подставьте в команду **публичный IPv4 VPS** и **ключ из шага 1**:

```bash
sudo python3 bootstrap.py --public-ip VPS_IP --client-key CLIENT_PUBLIC_KEY --output "$HOME/pc-masked-enrollment.json"
sudo chown "$(id -u):$(id -g)" "$HOME/pc-masked-enrollment.json"
```

Если вошли как `root` и команды `sudo` нет, уберите `sudo`. Скрипт создаёт WireGuard, настраивает выход в интернет по IPv4 и открывает транспорт на **UDP 46937**. Обычный порт WireGuard он оставляет доступным только внутри VPS.

## 3. Windows — подключитесь

В PowerShell **от администратора** откройте ту же папку проекта. Замените `VPS_USER` и `VPS_IP` на свой логин SSH и адрес сервера:

```powershell
scp VPS_USER@VPS_IP:pc-masked-enrollment.json "$HOME\Downloads\pc-masked-enrollment.json"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\windows\setup.ps1 -Action Install -Enrollment "$HOME\Downloads\pc-masked-enrollment.json" -Language ru
```

Рядом с часами нажмите **щит → Подключить с защитой**. Если щита нет, раскройте **^**. Зелёная точка означает, что VPS отвечает через туннель. Для отключения выберите **Отключить PC-Masked** в том же меню.

Файл `pc-masked-enrollment.json` содержит ключи. После установки удалите его временные копии или храните их в защищённом месте.

## Если не подключается

- **Нет связи:** проверьте входящий UDP 46937 в панели хостинга. На VPS посмотрите `sudo journalctl -u pc-masked -n 40`.
- **Интернет заблокирован после остановки в WireGuard:** откройте щит и выберите **Снять блокировку**.
- **Нужно перенаправить только три домена Antigravity:** [отдельный пример с SOCKS5](extras/README.ru.md).
