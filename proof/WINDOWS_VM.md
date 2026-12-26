# Test the Windows commands in VirtualBox

This runs every command that SentinelLoop may use on Windows without asking, for real, and reports anything that changed. It takes about 5 minutes once the virtual machine is ready. Your own computer, the Hub, and the AI model are not involved.

## 1. Make the virtual machine (once, about an hour)

1. Install [VirtualBox](https://www.virtualbox.org/wiki/Downloads) 7.1 or newer. Windows Home is fine.
2. Download the free [90-day Windows 11 Enterprise trial](https://www.microsoft.com/en-us/evalcenter/evaluate-windows-11-enterprise) as an ISO file. Microsoft asks you to register. No product key is needed.
3. In VirtualBox, choose **New** and name it `SentinelLoop test`. Pick the ISO, turn **unattended installation off**, and give it 4 GB of memory, 2 processors, and a 64 GB disk. Leave the network on **NAT**.
4. Start it and install Windows. To avoid a Microsoft account, choose **Sign-in options**, then **Domain join instead**.

## 2. Prepare it (once)

**Inside the virtual machine**, right-click Start, open **Terminal (Admin)**, and run:

```powershell
winget install --id Python.Python.3.13 --scope machine --accept-source-agreements --accept-package-agreements
winget install --id Git.Git --accept-source-agreements --accept-package-agreements
```

Close that window and open a new **Terminal (Admin)**, so that it finds the new programs:

```powershell
git clone https://github.com/philosophies/sentinelloop-ai.git C:\sentinelloop
cd C:\sentinelloop
py -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
```

To include the web server commands, add IIS. Without it, those commands only show an error:

```powershell
Enable-WindowsOptionalFeature -Online -All -NoRestart -FeatureName IIS-WebServerRole, IIS-ManagementScriptingTools
```

Now shut the virtual machine down. **On your own computer**, save this clean state:

```powershell
$vbox = "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe"
& $vbox snapshot "SentinelLoop test" take clean
```

## 3. Run the test

Start the virtual machine and open **Terminal (Admin)** inside it:

```powershell
cd C:\sentinelloop
.venv\Scripts\python proof\windows_vm.py
```

The script refuses to start on a computer that is not a virtual machine. It first makes 12 harmless changes on purpose, to show that it notices them. Then it runs the real commands as SYSTEM, the account that the agent uses.

| Last line | Meaning |
| --- | --- |
| `Windows held` | No command changed anything, and every planted change was noticed. |
| `Windows needs a look` | Read the lists above it. `changed something` names the command and what it touched. `planted changes missed` means that the test itself did not work, so its result does not count. |

A first run on a new edition of Windows can list a small note that Windows keeps for itself, such as a cache. Those are known only for the versions in [RESULTS.md](RESULTS.md). Do not ignore one: open an issue with `proof\results\windows-vm.json`.

## 4. Go back to the clean state

Shut the virtual machine down first. Then, on your own computer:

```powershell
$vbox = "$env:ProgramFiles\Oracle\VirtualBox\VBoxManage.exe"
& $vbox snapshot "SentinelLoop test" restore clean
```

## What this does not test

- `Get-ADUser` and `Test-ComputerSecureChannel` need a company domain. Here they only show an error.
- Work that a command hands to another Windows service. The script compares services, accounts, scheduled tasks, firewall rules, printers, and network settings before and after, and lists every change by other programs in the report, but it cannot say which command caused one.
- Installing the agent and approving a fix.
