<#
    install_autostart.ps1
    Installe au demarrage de Windows :
      - l'agent EDR (tache planifiee, arriere-plan, admin)
      - le dashboard web (tache planifiee, arriere-plan)
      - un raccourci "EDR Dashboard" sur le Bureau (ouvre http://localhost:8787)

    A lancer UNE FOIS, en PowerShell ADMINISTRATEUR, depuis le dossier qui
    contient edr_agent.py et dashboard.py.
#>

$ErrorActionPreference = "Stop"

# Verification admin
if (-not ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Relance ce script en PowerShell ADMINISTRATEUR." -ForegroundColor Red
    exit 1
}

$here      = Split-Path -Parent $MyInvocation.MyCommand.Path
$agent     = Join-Path $here "edr_agent.py"
$dashboard = Join-Path $here "dashboard.py"
$pythonw   = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source

foreach ($f in @($agent, $dashboard)) {
    if (-not (Test-Path $f)) { Write-Host "Introuvable : $f" -ForegroundColor Red; exit 1 }
}
if (-not $pythonw) { Write-Host "pythonw.exe introuvable dans le PATH." -ForegroundColor Red; exit 1 }

$trigger = New-ScheduledTaskTrigger -AtLogOn
$princ   = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" `
               -LogonType Interactive -RunLevel Highest
$set     = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
               -DontStopIfGoingOnBatteries -ExecutionTimeLimit 0 -Hidden

# --- Tache : agent EDR ---
Unregister-ScheduledTask -TaskName "EDR Agent" -Confirm:$false -ErrorAction SilentlyContinue
$a1 = New-ScheduledTaskAction -Execute $pythonw -Argument "`"$agent`"" -WorkingDirectory $here
Register-ScheduledTask -TaskName "EDR Agent" -Action $a1 -Trigger $trigger `
    -Principal $princ -Settings $set -Description "Agent de monitoring EDR local" | Out-Null

# --- Tache : dashboard ---
Unregister-ScheduledTask -TaskName "EDR Dashboard" -Confirm:$false -ErrorAction SilentlyContinue
$a2 = New-ScheduledTaskAction -Execute $pythonw -Argument "`"$dashboard`"" -WorkingDirectory $here
Register-ScheduledTask -TaskName "EDR Dashboard" -Action $a2 -Trigger $trigger `
    -Principal $princ -Settings $set -Description "Dashboard web de l'agent EDR" | Out-Null

# --- Raccourci Bureau vers le dashboard ---
$lnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "EDR Dashboard.url"
Set-Content -Path $lnk -Value "[InternetShortcut]`r`nURL=http://localhost:8787" -Encoding ASCII

# --- Demarrage immediat ---
Start-ScheduledTask -TaskName "EDR Agent"
Start-ScheduledTask -TaskName "EDR Dashboard"

Write-Host "Installe : taches 'EDR Agent' et 'EDR Dashboard' + raccourci Bureau." -ForegroundColor Green
Write-Host "Dashboard : http://localhost:8787 (ou double-clic sur 'EDR Dashboard' au Bureau)" -ForegroundColor Cyan
Write-Host ""
Write-Host "Verifier :     Get-Process pythonw   (2 process attendus)"
Write-Host "Tout arreter : Stop-ScheduledTask -TaskName 'EDR Agent'; Stop-ScheduledTask -TaskName 'EDR Dashboard'"
Write-Host "Desinstaller : Unregister-ScheduledTask -TaskName 'EDR Agent' -Confirm:`$false; Unregister-ScheduledTask -TaskName 'EDR Dashboard' -Confirm:`$false"
