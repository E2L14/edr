<#
    install_launchers.ps1
    Cree un dossier "Projets" sur le Bureau avec un raccourci / lanceur par projet :
      - Lancer JARVIS        (ouvre Ubuntu/WSL et demarre l'assistant vocal)
      - EDR Dashboard        (http://localhost:8787)
      - Dashboard taches     (artifact Claude de suivi des taches)

    A lancer UNE FOIS, dans PowerShell (pas besoin d'admin).
#>

$ErrorActionPreference = "Stop"

$desktop = [Environment]::GetFolderPath("Desktop")
$proj    = Join-Path $desktop "Projets"
New-Item -ItemType Directory -Path $proj -Force | Out-Null

# --- Lanceur JARVIS (WSL Ubuntu -> ~/projets/jarvis -> uv run assistant.py) ---
$jarvisBat = @'
@echo off
title JARVIS
wsl -d Ubuntu bash -ic "cd ~/projets/jarvis && uv run assistant.py"
echo.
echo (JARVIS s'est arrete - appuie sur une touche pour fermer)
pause >nul
'@
Set-Content -Path (Join-Path $proj "Lancer JARVIS.bat") -Value $jarvisBat -Encoding ASCII

# --- Raccourci EDR Dashboard ---
Set-Content -Path (Join-Path $proj "EDR Dashboard.url") `
    -Value "[InternetShortcut]`r`nURL=http://localhost:8787" -Encoding ASCII

# --- Raccourci Dashboard de taches (artifact Claude) ---
Set-Content -Path (Join-Path $proj "Dashboard taches.url") `
    -Value "[InternetShortcut]`r`nURL=https://claude.ai/artifact/X7uoLcTfTTtFmuPwGNc7jF" -Encoding ASCII

Write-Host "Dossier 'Projets' cree sur le Bureau avec les lanceurs :" -ForegroundColor Green
Write-Host "  - Lancer JARVIS.bat"
Write-Host "  - EDR Dashboard.url"
Write-Host "  - Dashboard taches.url"
Write-Host ""
Write-Host "Tu peux glisser ce dossier dans la barre des taches / epingler les raccourcis." -ForegroundColor Cyan
