<#
    Harden-Defender.ps1
    Durcissement de la configuration Microsoft Defender.
    A lancer dans une console PowerShell EN ADMINISTRATEUR.

    Chaque section est independante : commente/decommente selon tes besoins.
    Les regles ASR agressives sont volontairement en AuditOnly pour ne rien
    casser cote dev. Repasse-les en Enabled une fois les logs verifies.
#>

#--- Verification des privileges admin -------------------------------------
if (-not ([Security.Principal.WindowsPrincipal] `
        [Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "Relance ce script en PowerShell ADMINISTRATEUR." -ForegroundColor Red
    exit 1
}

Write-Host "`n=== Etat AVANT durcissement ===" -ForegroundColor Cyan
Get-MpPreference | Select-Object EnableNetworkProtection, PUAProtection,
    CloudBlockLevel, CloudExtendedTimeout, DisableRemovableDriveScanning,
    BruteForceProtectionConfiguredState, RemoteEncryptionProtectionConfiguredState,
    EnableControlledFolderAccess

#--- P1 : protections de base ----------------------------------------------
# Protection reseau : bloque les connexions vers domaines/IP malveillants
Set-MpPreference -EnableNetworkProtection Enabled

# PUA (logiciels indesirables) : passage d'Audit a Block
Set-MpPreference -PUAProtection Enabled

# Analyse cloud plus agressive + delai etendu pour les fichiers douteux
Set-MpPreference -CloudBlockLevel High
Set-MpPreference -CloudExtendedTimeout 50

# Verifier les signatures avant chaque scan
Set-MpPreference -CheckForSignaturesBeforeRunningScan $true

# Calcul de hash des fichiers (utile pour le threat hunting / IOC)
Set-MpPreference -EnableFileHashComputation $true

#--- P2 : surface d'attaque etendue ----------------------------------------
# Scanner les lecteurs amovibles (cles USB) lors d'un full scan
Set-MpPreference -DisableRemovableDriveScanning $false

# Attack disruption (fonctions recentes)
Set-MpPreference -BruteForceProtectionConfiguredState Block
Set-MpPreference -RemoteEncryptionProtectionConfiguredState Block

#--- ASR : regles sures (Block) --------------------------------------------
# Vol d'identifiants depuis LSASS
Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2 -AttackSurfaceReductionRules_Actions Enabled
# Office : creation de process enfant
Add-MpPreference -AttackSurfaceReductionRules_Ids d4f940ab-401b-4efc-aadc-ad5f3c50688a -AttackSurfaceReductionRules_Actions Enabled
# Office : creation de contenu executable
Add-MpPreference -AttackSurfaceReductionRules_Ids 3b576869-a4ec-4529-8536-b80a7769e899 -AttackSurfaceReductionRules_Actions Enabled
# Office : injection de code dans d'autres process
Add-MpPreference -AttackSurfaceReductionRules_Ids 75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84 -AttackSurfaceReductionRules_Actions Enabled
# Appels API Win32 depuis macros Office
Add-MpPreference -AttackSurfaceReductionRules_Ids 92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b -AttackSurfaceReductionRules_Actions Enabled
# JS/VBS : lancement d'executables telecharges
Add-MpPreference -AttackSurfaceReductionRules_Ids d3e037e1-3eb8-44c8-a917-57927947596d -AttackSurfaceReductionRules_Actions Enabled
# Scripts potentiellement obfusques
Add-MpPreference -AttackSurfaceReductionRules_Ids 5beb7efe-fd9a-4556-801d-275e5ffc04cc -AttackSurfaceReductionRules_Actions Enabled
# Executables depuis email/webmail
Add-MpPreference -AttackSurfaceReductionRules_Ids be9ba2d9-53ea-4cdc-84e5-9b1eeee46550 -AttackSurfaceReductionRules_Actions Enabled
# Persistance via abonnement WMI
Add-MpPreference -AttackSurfaceReductionRules_Ids e6db77e5-3df2-4cf1-b95a-636979351e5b -AttackSurfaceReductionRules_Actions Enabled
# Abus de drivers signes vulnerables
Add-MpPreference -AttackSurfaceReductionRules_Ids 56a863a9-875e-4185-98a7-b882c64b5ce5 -AttackSurfaceReductionRules_Actions Enabled
# Protection avancee anti-ransomware
Add-MpPreference -AttackSurfaceReductionRules_Ids c1db55ab-c21a-4637-bb3f-a12568109d35 -AttackSurfaceReductionRules_Actions Enabled

#--- ASR : regles risquees pour un dev (AuditOnly d'abord) ------------------
# Bloquer les executables peu repandus/recents -> casse les binaires compiles maison
Add-MpPreference -AttackSurfaceReductionRules_Ids 01443614-cd74-433a-b99e-2ecdc07bfc25 -AttackSurfaceReductionRules_Actions AuditMode
# Process depuis PSExec et WMI -> peut gener les outils d'admin
Add-MpPreference -AttackSurfaceReductionRules_Ids d1e49aac-8f56-4280-b9ba-993a6d77406c -AttackSurfaceReductionRules_Actions AuditMode
# Process non approuves/non signes depuis USB
Add-MpPreference -AttackSurfaceReductionRules_Ids b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4 -AttackSurfaceReductionRules_Actions AuditMode

#--- P3 : OPTIONNEL (decommente apres test en audit) -----------------------
# Controlled Folder Access = anti-ransomware, mais peut bloquer dev/gaming.
# Commence en Audit, surveille les logs, puis passe en Enabled si rien ne casse.
# Set-MpPreference -EnableControlledFolderAccess AuditMode

#--- Exclusions : a verifier manuellement (trou de secu classique) ----------
Write-Host "`n=== Exclusions configurees (verifie qu'elles sont legitimes) ===" -ForegroundColor Yellow
$pref = Get-MpPreference
"Chemins     : " + ($pref.ExclusionPath      -join ', ')
"Extensions  : " + ($pref.ExclusionExtension -join ', ')
"Process     : " + ($pref.ExclusionProcess   -join ', ')
"IP          : " + ($pref.ExclusionIpAddress -join ', ')

#--- Etat APRES + rappel scan complet --------------------------------------
Write-Host "`n=== Etat APRES durcissement ===" -ForegroundColor Green
Get-MpPreference | Select-Object EnableNetworkProtection, PUAProtection,
    CloudBlockLevel, CloudExtendedTimeout, DisableRemovableDriveScanning,
    BruteForceProtectionConfiguredState, RemoteEncryptionProtectionConfiguredState

Write-Host "`n=== Regles ASR actives ===" -ForegroundColor Green
$p = Get-MpPreference
for ($i = 0; $i -lt $p.AttackSurfaceReductionRules_Ids.Count; $i++) {
    "{0}  ->  {1}" -f $p.AttackSurfaceReductionRules_Ids[$i], $p.AttackSurfaceReductionRules_Actions[$i]
}

Write-Host "`nAucun full scan n'a jamais tourne sur cette machine." -ForegroundColor Yellow
Write-Host "Pour en lancer un (long) : Start-MpScan -ScanType FullScan" -ForegroundColor Yellow
