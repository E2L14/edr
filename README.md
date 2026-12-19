# EDR Agent — monitoring de sécurité local pour Windows

Agent de surveillance (mini-EDR) écrit en Python pour un poste Windows. Il tourne en tâche de fond et remonte les activités suspectes en temps réel, en complément de Microsoft Defender. Inclut un dashboard web local et un script de durcissement de Defender.

## Fonctionnalités

- **Process en temps réel** (via Sysmon) : création de process, lignes de commande obfusquées/encodées, injections de thread, process tampering.
- **Charge anormale** : alerte sur un process qui sature le CPU ; surveillance GPU (NVIDIA).
- **Téléchargements** : hash SHA256 de chaque nouveau fichier du dossier Downloads + verdict VirusTotal.
- **Journaux Windows** : comptes créés/supprimés, ajout à un groupe admin, nouveaux services, effacement du journal d'audit, échecs de connexion.
- **Réseau** : journalisation des connexions sortantes par process, alerte renforcée pour un process lancé depuis un dossier sensible.
- **Dashboard web** local pour visualiser et filtrer les alertes.
- **Durcissement Defender** : protection réseau, règles ASR, PUA, anti-ransomware.

## Prérequis

- Windows 10/11, Python 3.
- Dépendances : \`pip install psutil win11toast pywin32\`
- Sysmon installé (recommandé, pour la détection temps réel des process).
- Clé API VirusTotal (gratuite) dans la variable d'environnement \`VT_API_KEY\`.

## Utilisation

\`\`\`powershell
# Durcir Microsoft Defender (une fois, en admin)
powershell -ExecutionPolicy Bypass -File .\Harden-Defender.ps1

# Lancer l'agent (en admin pour le journal Security + reseau complet)
\$env:VT_API_KEY = "votre_cle"
python edr_agent.py

# Lancer le dashboard, puis ouvrir http://localhost:8787
python dashboard.py
\`\`\`

### Démarrage automatique (optionnel)

\`\`\`powershell
powershell -ExecutionPolicy Bypass -File .\install_autostart.ps1
\`\`\`

## Fichiers

- \`edr_agent.py\` — l'agent de surveillance
- \`dashboard.py\` — dashboard web local des alertes
- \`Harden-Defender.ps1\` — audit + durcissement de Microsoft Defender
- \`install_autostart.ps1\` — démarrage automatique (agent + dashboard)
- \`install_launchers.ps1\` — raccourcis de lancement sur le Bureau

## Limites

Outil de **détection et d'alerte** en espace utilisateur, pas un EDR kernel : il observe et notifie, il ne bloque pas au niveau noyau. Pensé pour un usage personnel et l'apprentissage.
