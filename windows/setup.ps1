param(
    [ValidateSet('Prepare', 'Install')][string]$Action = 'Prepare',
    [string]$Enrollment,
    [string]$Adapter,
    [ValidateSet('auto', 'ru', 'en')][string]$Language = 'auto',
    [string]$Python = 'python'
)

$ErrorActionPreference = 'Stop'
$encoding = [Text.UTF8Encoding]::new($false)
$wgRoot = Join-Path $env:ProgramFiles 'WireGuard'
$wg = Join-Path $wgRoot 'wg.exe'
$pending = Join-Path $env:LOCALAPPDATA 'PC-Masked-Enrollment'
$privateFile = Join-Path $pending 'private-key.txt'
if (-not (Test-Path -LiteralPath $wg -PathType Leaf)) { throw 'Install WireGuard for Windows first.' }

if ($Action -eq 'Prepare') {
    if (-not (Test-Path -LiteralPath $pending)) { New-Item -ItemType Directory -Path $pending | Out-Null }
    if (-not (Test-Path -LiteralPath $privateFile)) {
        $newPrivateKey = (& $wg genkey | Out-String).Trim()
        if ($LASTEXITCODE -ne 0 -or [Convert]::FromBase64String($newPrivateKey).Length -ne 32) {
            throw 'WireGuard could not generate a key.'
        }
        [IO.File]::WriteAllText($privateFile, $newPrivateKey, $encoding)
    }
    $public = ([IO.File]::ReadAllText($privateFile).Trim() | & $wg pubkey | Out-String).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'WireGuard could not derive the public key.' }
    "Client public key: $public"
    return
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principalCheck = [Security.Principal.WindowsPrincipal]::new($identity)
if (-not $principalCheck.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run the Install action in an Administrator PowerShell for the same Windows account.'
}
if (-not $Enrollment -or -not (Test-Path -LiteralPath $privateFile)) {
    throw 'Run Prepare first and supply the enrollment JSON returned by the server.'
}
$enroll = Get-Content -LiteralPath $Enrollment -Raw | ConvertFrom-Json
$private = [IO.File]::ReadAllText($privateFile).Trim()
$public = ($private | & $wg pubkey | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $public -cne $enroll.client_public_key) {
    throw 'This enrollment is for a different client key.'
}
foreach ($key in $enroll.server_public_key, $enroll.preshared_key, $enroll.transport_key) {
    if ([Convert]::FromBase64String($key).Length -ne 32) { throw 'The enrollment contains an invalid key.' }
}
$server = [IPAddress]::Parse($enroll.server)
$dns = [IPAddress]::Parse($enroll.dns)
$probe = [IPAddress]::Parse($enroll.probe)
$port = [int]$enroll.port
if ($server.AddressFamily -ne 'InterNetwork' -or $dns.AddressFamily -ne 'InterNetwork' -or
    $probe.AddressFamily -ne 'InterNetwork' -or $port -lt 1024 -or $port -gt 65535) {
    throw 'Invalid IPv4 transport, DNS or probe configuration.'
}
$addresses = @($enroll.addresses)
if ($addresses.Count -lt 1 -or $addresses.Count -gt 2) { throw 'Invalid client address count.' }
$hostAddresses = foreach ($address in $addresses) {
    $parts = $address -split '/'
    $hostIp = [IPAddress]::Parse($parts[0])
    $prefix = 0
    $max = if ($hostIp.AddressFamily -eq 'InterNetwork') { 32 } else { 128 }
    if ($parts.Length -ne 2 -or -not [int]::TryParse($parts[1], [ref]$prefix) -or $prefix -lt 1 -or $prefix -gt $max) {
        throw 'Invalid tunnel address.'
    }
    $hostIp.ToString()
}

if (-not $Adapter) {
    $physical = @(Get-NetAdapter -Physical | Where-Object Status -eq Up | Select-Object -ExpandProperty ifIndex)
    $Adapter = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' |
        Where-Object { $_.InterfaceIndex -in $physical } | Sort-Object RouteMetric |
        Select-Object -First 1 -ExpandProperty InterfaceAlias
}
if (-not $Adapter) { throw 'Specify a connected adapter with -Adapter.' }
$matchingAdapters = @(Get-NetAdapter | Where-Object Name -eq $Adapter)
if ($matchingAdapters.Count -ne 1 -or $matchingAdapters[0].Status -ne 'Up') {
    throw 'Specify one active network adapter by its exact name.'
}
$adapterObject = $matchingAdapters[0]
$pythonPath = (& $Python -c 'import cryptography, sys; print(sys.executable)' | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $pythonPath -PathType Leaf)) {
    throw 'Install Python and its cryptography package first.'
}
$pythonw = Join-Path (Split-Path $pythonPath -Parent) 'pythonw.exe'
$dedicated = Join-Path (Split-Path $pythonw -Parent) 'PCMaskedTransport.exe'
if (-not (Test-Path -LiteralPath $pythonw -PathType Leaf)) { throw 'A regular Python installation with pythonw.exe is required.' }

$app = Join-Path $env:ProgramFiles 'WireGuard Masked Guard'
$client = Join-Path $env:LOCALAPPDATA 'WireGuardMaskedTransport'
$store = Join-Path $wgRoot 'Data\Configurations'
$profile = Join-Path $store 'PC-Masked.conf'
$encrypted = "$profile.dpapi"
$taskNames = @('WireGuard PC-Masked Transport', 'PC-Masked Tray')
$rules = @('PC-Masked-Inbound-TCP', 'PC-Masked-Inbound-UDP')
foreach ($path in $app, $client, $dedicated, $profile, $encrypted) {
    if (Test-Path -LiteralPath $path) { throw "An existing installation path was found: $path" }
}
foreach ($name in $taskNames) {
    if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { throw "Task already exists: $name" }
}
foreach ($name in $rules) {
    if (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue) { throw "Rule already exists: $name" }
}
if (-not (Get-Service WireGuardManager -ErrorAction SilentlyContinue)) {
    throw 'Open WireGuard once before installing the profile.'
}
if (Get-NetUDPEndpoint -LocalAddress 127.0.0.1 -LocalPort 34900 -ErrorAction SilentlyContinue) {
    throw 'UDP 34900 on loopback is already in use.'
}
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
$guardSource = Join-Path $PSScriptRoot 'PCMaskedGuard.cs'
$traySource = Join-Path $PSScriptRoot 'PCMaskedTray.cs'
$manifest = Join-Path $PSScriptRoot 'PCMaskedGuard.manifest'
$transportSource = Join-Path (Split-Path $PSScriptRoot -Parent) 'transport.py'
$profileStage = Join-Path $store ([Guid]::NewGuid().ToString('N') + '.tmp')
$registered = @()
$addedRules = @()
$complete = $false

try {
    New-Item -ItemType Directory -Path $app, $client | Out-Null
    $guard = Join-Path $app 'PCMaskedGuard.exe'
    $tray = Join-Path $app 'PCMaskedTray.exe'
    & $compiler /nologo /target:exe /platform:x64 /unsafe /optimize+ /codepage:65001 /r:System.ServiceProcess.dll /r:System.Windows.Forms.dll "/win32manifest:$manifest" "/out:$guard" $guardSource
    if ($LASTEXITCODE -ne 0) { throw 'Guard build failed.' }
    & $compiler /nologo /target:winexe /main:PCMaskedTray /platform:x64 /unsafe /optimize+ /codepage:65001 /r:System.ServiceProcess.dll /r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Core.dll "/out:$tray" $guardSource $traySource
    if ($LASTEXITCODE -ne 0) { throw 'Tray build failed.' }
    Copy-Item -LiteralPath $pythonw -Destination $dedicated
    Copy-Item -LiteralPath $transportSource -Destination (Join-Path $client 'transport.py')
    [IO.File]::WriteAllText((Join-Path $app 'transport-path.txt'), $dedicated, $encoding)
    [IO.File]::WriteAllLines((Join-Path $app 'network-settings.txt'), [string[]]@($Adapter, $server.ToString(), "$port", $probe.ToString()), $encoding)
    [IO.File]::WriteAllText((Join-Path $app 'ui-language.txt'), $Language, $encoding)
    $clientConfig = @{
        key = $enroll.transport_key
        bind = @('127.0.0.1', 34900)
        server = @($server.ToString(), $port)
        ethernet_index = $adapterObject.ifIndex
    }
    [IO.File]::WriteAllText((Join-Path $client 'client.json'), ($clientConfig | ConvertTo-Json -Compress), $encoding)

    $actionArgs = '"{0}" client "{1}" --log "{2}"' -f (Join-Path $client 'transport.py'), (Join-Path $client 'client.json'), (Join-Path $client 'transport.log')
    $actions = @(
        (New-ScheduledTaskAction -Execute $dedicated -Argument $actionArgs),
        (New-ScheduledTaskAction -Execute $tray -WorkingDirectory $app)
    )
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
    $principal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    for ($i = 0; $i -lt $taskNames.Length; $i++) {
        Register-ScheduledTask -TaskName $taskNames[$i] -Action $actions[$i] -Trigger $trigger -Principal $principal -Settings $settings | Out-Null
        $registered += $taskNames[$i]
    }
    New-NetFirewallRule -Name $rules[0] -DisplayName 'PC-Masked: block incoming Windows services TCP' -Direction Inbound -Action Block -LocalAddress $hostAddresses -Protocol TCP -LocalPort 135,139,445,3389,5985,5986 | Out-Null
    $addedRules += $rules[0]
    New-NetFirewallRule -Name $rules[1] -DisplayName 'PC-Masked: block incoming Windows services UDP' -Direction Inbound -Action Block -LocalAddress $hostAddresses -Protocol UDP -LocalPort 137,138,3389,5355 | Out-Null
    $addedRules += $rules[1]

    $profileText = @"
[Interface]
PrivateKey = $private
Address = $($addresses -join ', ')
DNS = $dns
MTU = 1280

[Peer]
PublicKey = $($enroll.server_public_key)
PresharedKey = $($enroll.preshared_key)
AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1
Endpoint = 127.0.0.1:34900
PersistentKeepalive = 25
"@
    [IO.File]::WriteAllText($profileStage, $profileText + [Environment]::NewLine, $encoding)
    [IO.File]::Move($profileStage, $profile)
    foreach ($name in $registered) { Start-ScheduledTask -TaskName $name }
    $timeout = (Get-Date).AddSeconds(12)
    while ((Get-Date) -lt $timeout) {
        $socket = Get-NetUDPEndpoint -LocalAddress 127.0.0.1 -LocalPort 34900 -ErrorAction SilentlyContinue
        $running = @(Get-ScheduledTask -TaskName $taskNames | Where-Object State -eq Running)
        if ((Test-Path -LiteralPath $encrypted) -and -not (Test-Path -LiteralPath $profile) -and
            $socket -and $running.Count -eq 2) {
            $complete = $true
            break
        }
        Start-Sleep -Milliseconds 250
    }
    if (-not $complete) { throw 'The profile import or background processes did not become ready.' }
    Remove-Item -LiteralPath $privateFile
    'PC-Masked is ready. Click its shield icon in the Windows notification area.'
} finally {
    Remove-Item -LiteralPath $profileStage -ErrorAction SilentlyContinue
    if (-not $complete) {
        foreach ($name in $registered) {
            Stop-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
        }
        foreach ($name in $addedRules) { Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue }
        foreach ($path in $profile, $encrypted, $dedicated, (Join-Path $app 'PCMaskedGuard.exe'),
                (Join-Path $app 'PCMaskedTray.exe'), (Join-Path $app 'transport-path.txt'),
                (Join-Path $app 'network-settings.txt'), (Join-Path $app 'ui-language.txt'),
                (Join-Path $client 'client.json'), (Join-Path $client 'transport.py'), (Join-Path $client 'transport.log')) {
            Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue
        }
        foreach ($path in $app, $client) { Remove-Item -LiteralPath $path -ErrorAction SilentlyContinue }
    }
}
