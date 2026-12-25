# Install SentinelLoop from this checkout on Windows.
# Accepts both PowerShell style (-Role agent) and shell style (--role agent) options.

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

function Show-Usage {
    @'
Usage:
  .\scripts\install.ps1 -Role standalone
  .\scripts\install.ps1 -Role agent -HubUrl https://hub.example:8787 -Token TOKEN    (as administrator)

Options:
  -Role standalone|agent   standalone: everything on this computer, for the current user
                           agent: background task that starts with Windows and connects to a Hub
  -HubUrl URL              address of the Hub (agent)
  -Token TOKEN             agent token from `sentinelloop hub --show-tokens`
                           (or set SENTINELLOOP_AGENT_TOKEN, which keeps it out of shell history)
  -ReadOnly                the agent refuses every state-changing command and runs as LocalService
  -AllowHttp               allow an unencrypted Hub address on a network you trust
  -Prefix DIR              install folder
  -Help                    show this help
'@
}

function Stop-Install([string]$Message) {
    [Console]::Error.WriteLine("Error: $Message")
    exit 1
}

$options = @{ role = ''; huburl = ''; token = "$env:SENTINELLOOP_AGENT_TOKEN"; prefix = ''; readonly = $false; allowhttp = $false }
for ($i = 0; $i -lt $args.Count; $i++) {
    $name = ([string]$args[$i]).TrimStart('-').Replace('-', '').TrimEnd(':').ToLowerInvariant()
    if ($name -in 'help', 'h') { Show-Usage; exit 0 }
    elseif ($name -in 'readonly', 'allowhttp') { $options[$name] = $true }
    elseif ($name -in 'role', 'huburl', 'token', 'prefix') {
        if ($i + 1 -ge $args.Count) { Stop-Install "$($args[$i]) needs a value" }
        $i++
        $options[$name] = [string]$args[$i]
    }
    else { Show-Usage; Stop-Install "unknown option $($args[$i])" }
}

$source = Split-Path -Parent $PSScriptRoot
if (-not (Test-Path (Join-Path $source 'pyproject.toml'))) { Stop-Install 'run this script from a SentinelLoop checkout' }

function Find-Python {
    $probe = 'import sys; print(sys.executable if sys.version_info >= (3, 10) else str())'
    foreach ($candidate in @(@('py', '-3'), @('python'), @('python3'))) {
        $command = Get-Command $candidate[0] -ErrorAction SilentlyContinue
        if (-not $command) { continue }
        $extra = @($candidate | Select-Object -Skip 1)
        try { $found = & $command.Source @extra -c $probe 2>$null } catch { continue }
        if ($LASTEXITCODE -eq 0 -and $found) { return [string]$found }
    }
    Stop-Install 'Python 3.10 or newer is needed: https://www.python.org/downloads/'
}

function Install-Venv([string]$Folder, [string]$Extras, [string]$Python) {
    Write-Host "Installing SentinelLoop to $Folder"
    New-Item -ItemType Directory -Force -Path $Folder | Out-Null
    & $Python -m venv (Join-Path $Folder 'venv')
    if ($LASTEXITCODE -ne 0) { Stop-Install 'cannot create a virtual environment' }
    $venvPython = Join-Path $Folder 'venv\Scripts\python.exe'
    & $venvPython -m pip install --quiet --disable-pip-version-check --upgrade "$source$Extras"
    if ($LASTEXITCODE -ne 0) { Stop-Install 'cannot install the packages' }
}

function Install-Standalone {
    $folder = if ($options.prefix) { $options.prefix } else { Join-Path $env:USERPROFILE '.sentinelloop-app' }
    Install-Venv $folder '[hub,web,device]' (Find-Python)
    $exe = Join-Path $folder 'venv\Scripts\sentinelloop.exe'
    $bin = Join-Path $folder 'bin'
    New-Item -ItemType Directory -Force -Path $bin | Out-Null
    Set-Content -Path (Join-Path $bin 'sentinelloop.cmd') -Encoding ascii -Value "@`"$exe`" %*"
    if (-not $options.prefix) {
        $config = Join-Path $env:USERPROFILE '.config\sentinelloop\config.yaml'
        if (-not (Test-Path $config)) {
            New-Item -ItemType Directory -Force -Path (Split-Path $config) | Out-Null
            & $exe init-config --output $config
        }
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        if (($userPath -split ';') -notcontains $bin) {
            [Environment]::SetEnvironmentVariable('Path', "$($userPath.TrimEnd(';'));$bin".TrimStart(';'), 'User')
            Write-Host "Added $bin to your PATH. Open a new terminal to use it."
        }
    }
    Write-Host ''
    Write-Host 'Installed. Next steps:'
    if (-not (Get-Command ollama -ErrorAction SilentlyContinue)) {
        Write-Host '  Install a local AI server: https://ollama.com/download or https://lmstudio.ai'
    }
    Write-Host '  sentinelloop doctor      check the local AI model'
    Write-Host '  sentinelloop run         get help or search for bugs'
    Write-Host '  sentinelloop hub         start the web dashboard'
}

function Protect-Folder([string]$Folder, [string]$ReaderSid) {
    # Only SYSTEM and Administrators, plus the service account if it is a different one.
    & icacls.exe $Folder /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Install "cannot protect $Folder" }
    if ($ReaderSid) {
        & icacls.exe $Folder /grant "*${ReaderSid}:(OI)(CI)M" /Q | Out-Null
        if ($LASTEXITCODE -ne 0) { Stop-Install "cannot protect $Folder" }
    }
}

function Install-Agent {
    $identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        Stop-Install 'the agent role installs a system task, so run this from an administrator PowerShell'
    }
    if (-not $options.token) { Stop-Install '-Token is needed' }
    if ($options.huburl -notmatch '^https?://[A-Za-z0-9.:-]+/?$') { Stop-Install '-HubUrl must look like https://hub.example:8787' }
    if ($options.huburl -match '^http://' -and -not $options.allowhttp -and
        $options.huburl -notmatch '^http://(127\.0\.0\.1|localhost)(:|/|$)') {
        Stop-Install 'this Hub address is not encrypted. Use https, or pass -AllowHttp on a network you trust'
    }
    $python = Find-Python
    $base = & $python -c 'import sys; print(sys.base_prefix)'
    if ($base -like "$(Split-Path $env:USERPROFILE)\*") {
        # A system task must not run a program that a normal user can replace.
        Stop-Install "Python at $base belongs to one user. Install Python for all users, then run this again"
    }

    $folder = if ($options.prefix) { $options.prefix } else { Join-Path $env:ProgramFiles 'SentinelLoop' }
    $data = Join-Path $env:ProgramData 'SentinelLoop'
    Install-Venv $folder '[device]' $python
    New-Item -ItemType Directory -Force -Path $data | Out-Null
    Protect-Folder $data $(if ($options.readonly) { 'S-1-5-19' } else { '' })
    $tokenFile = Join-Path $data 'agent.token'
    Set-Content -Path $tokenFile -Value $options.token -Encoding ascii -NoNewline

    $arguments = "agent --hub-url $($options.huburl) --token-file `"$tokenFile`" --state-dir `"$data`""
    if ($options.readonly) { $arguments += ' --read-only' }
    if ($options.allowhttp) { $arguments += ' --allow-http' }
    $exe = Join-Path $folder 'venv\Scripts\sentinelloop.exe'
    $action = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory $data
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $account = if ($options.readonly) { 'S-1-5-19' } else { 'S-1-5-18' }
    $principal = if ($options.readonly) {
        New-ScheduledTaskPrincipal -UserId $account -LogonType ServiceAccount
    } else {
        New-ScheduledTaskPrincipal -UserId $account -LogonType ServiceAccount -RunLevel Highest
    }
    $settings = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
    Register-ScheduledTask -TaskName 'SentinelLoop Agent' -Description 'Connects this computer to the SentinelLoop Hub.' `
        -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName 'SentinelLoop Agent'
    Write-Host ''
    Write-Host 'The agent is installed and starts with this computer.'
    Write-Host "  Get-ScheduledTask -TaskName 'SentinelLoop Agent'"
    Write-Host "  Help link for this computer's user (read as administrator): $(Join-Path $data 'help_link.txt')"
}

switch ($options.role) {
    'standalone' { Install-Standalone }
    'agent' { Install-Agent }
    default { Show-Usage; Stop-Install '-Role must be standalone or agent' }
}
