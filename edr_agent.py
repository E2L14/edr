"""
edr_agent.py - Agent de monitoring local (mini-EDR), v1.
Surveille process / CPU / GPU / telechargements et remonte des alertes.

Prerequis :
    pip install psutil win11toast
    (win11toast est optionnel : sans lui, les alertes restent en console + log)

Lancement :
    python edr_agent.py
"""

import os
import time
import json
import hashlib
import ipaddress
import subprocess
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
from datetime import datetime

# --- Notifications Windows (optionnel) -------------------------------------
try:
    from win11toast import notify
    _TOAST = True
except ImportError:
    _TOAST = False

# --- Configuration ----------------------------------------------------------
DOWNLOADS_DIR   = os.path.join(os.path.expanduser("~"), "Downloads")
ALERT_LOG       = "alerts.jsonl"
VT_API_KEY      = os.environ.get("VT_API_KEY", "")   # cle VirusTotal (variable d'env)
POLL_SECONDS    = 5          # frequence de la boucle
CPU_THRESHOLD   = 85.0       # CPU d'un process (brut ; 100 = un coeur plein)
GPU_THRESHOLD   = 90         # % d'utilisation GPU (info, souvent normal en jeu)

# Dossiers d'ou un binaire qui s'execute est suspect.
# NB : on evite AppData (Local/Roaming) : trop d'apps legitimes s'y installent
# (Discord, Spotify, Teams, Proton...). Temp et Downloads restent de vrais signaux.
SUSPECT_DIRS = [
    os.environ.get("TEMP", "").lower(),
    DOWNLOADS_DIR.lower(),
]

# Motifs suspects dans la ligne de commande
SUSPECT_CMDLINE = ["-enc", "-encodedcommand", "frombase64string",
                   "downloadstring", "invoke-expression", "iex ", "-nop",
                   "-windowstyle hidden", "-executionpolicy bypass"]

# La detection cmdline ne s'applique qu'aux interpreteurs de scripts
SCRIPT_HOSTS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe",
                "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"}

# Connexions reseau : log silencieux + apps a fort trafic legitime a ignorer
NET_LOG = "network.jsonl"
NET_WHITELIST = {"qbittorrent.exe", "steam.exe", "steamwebhelper.exe"}

import psutil  # import apres la config pour un message clair si absent

# Evite l'ouverture d'une fenetre console a chaque appel de nvidia-smi (Windows)
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

CORE_COUNT = psutil.cpu_count() or 1

# Process a ignorer pour l'alerte CPU (legitimement gourmands).
CPU_WHITELIST = {
    "system idle process", "system", "registry", "memory compression",
    "memcompression", "msmpeng.exe", "wmiprvse.exe", "ntoskrnl.exe",
    "dwm.exe", "csrss.exe",
    # --- Ajoute ici tes jeux / apps gourmands pour ne plus etre alerte ---
    "rpf.exe", "cls-magic2_x64.exe",
}

# --- Journaux d'evenements Windows (optionnel : necessite pywin32) ----------
try:
    import win32evtlog
    _EVTLOG = True
except ImportError:
    _EVTLOG = False

# Event IDs sensibles a surveiller, par journal. (severite, libelle)
SECURITY_EVENTS = {
    1102: ("CRITIQUE", "Journal d'audit de securite EFFACE"),
    4720: ("ALERTE",   "Compte utilisateur cree"),
    4726: ("ALERTE",   "Compte utilisateur supprime"),
    4728: ("ALERTE",   "Membre ajoute a un groupe global"),
    4732: ("ALERTE",   "Membre ajoute a un groupe local (ex. Administrateurs)"),
    4756: ("ALERTE",   "Membre ajoute a un groupe universel"),
    4625: ("info",     "Echec de connexion"),
    4740: ("info",     "Compte verrouille"),
    4672: ("info",     "Connexion avec privileges d'administrateur"),
}
SYSTEM_EVENTS = {
    7045: ("ALERTE", "Nouveau service installe"),
    7040: ("info",   "Type de demarrage d'un service modifie"),
}

# --- Alerting ---------------------------------------------------------------
def alert(categorie, message, details=None, toast=True):
    entry = {
        "ts": datetime.now().isoformat(timespec="seconds"),
        "categorie": categorie,
        "message": message,
        "details": details or {},
    }
    with open(ALERT_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    print(f"[ALERTE][{categorie}] {message}")
    if _TOAST and toast:
        try:
            notify("EDR - " + categorie, message)
        except Exception:
            pass

# --- Surveillance des process ----------------------------------------------
# On garde un objet psutil.Process par PID pour mesurer le CPU sur un intervalle.
# La creation de process / cmdline / dossiers suspects est geree en temps reel
# par Sysmon (check_sysmon), sans doublon. Ici : uniquement la charge CPU.
_procs = {}        # pid -> psutil.Process
_cpu_strikes = {}  # pid -> nb de mesures consecutives au-dessus du seuil
_cpu_alerted = set()  # pids deja signales (une seule alerte par process)

def check_processes():
    seen = set()
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            pid  = proc.info["pid"]
            name = (proc.info.get("name") or "").lower()
            seen.add(pid)

            if pid not in _procs:
                _procs[pid] = proc
                proc.cpu_percent(None)   # amorce la mesure
                continue

            # CPU brut : 100 = un coeur plein. ~15 s soutenu, une seule alerte.
            cpu = _procs[pid].cpu_percent(None)
            if cpu >= CPU_THRESHOLD and name not in CPU_WHITELIST:
                n = _cpu_strikes.get(pid, 0) + 1
                _cpu_strikes[pid] = n
                if n >= 3 and pid not in _cpu_alerted:
                    _cpu_alerted.add(pid)
                    alert("cpu_eleve",
                          f"{proc.info['name']} utilise {cpu:.0f}% CPU (100% = 1 coeur)",
                          {"pid": pid}, toast=False)  # log + dashboard, pas de notif
            else:
                _cpu_strikes.pop(pid, None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    # Nettoyage des process disparus
    for pid in set(_procs) - seen:
        del _procs[pid]
        _cpu_strikes.pop(pid, None)
        _cpu_alerted.discard(pid)

# --- Surveillance GPU (nvidia-smi) -----------------------------------------
def check_gpu():
    try:
        out = subprocess.run(
            ["nvidia-smi", "--query-gpu=utilization.gpu,memory.used",
             "--format=csv,noheader,nounits"],
            capture_output=True, text=True, timeout=5,
            creationflags=_NO_WINDOW,  # pas de fenetre console qui clignote
        )
        if out.returncode != 0:
            return
        util, mem = [x.strip() for x in out.stdout.strip().split(",")]
        if int(util) >= GPU_THRESHOLD:
            alert("gpu_eleve", f"Utilisation GPU a {util}% ({mem} Mo)",
                  {"util": util, "mem_mo": mem})
    except (FileNotFoundError, subprocess.TimeoutExpired, ValueError):
        pass  # pas de GPU Nvidia ou nvidia-smi absent

# --- Surveillance des telechargements --------------------------------------
_seen_files = set()

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def virustotal_lookup(digest):
    """Interroge VirusTotal sur un hash. Retourne un dict de stats, ou une
    chaine d'etat : 'nokey', 'inconnu', ou None en cas d'erreur."""
    if not VT_API_KEY:
        return "nokey"
    url = f"https://www.virustotal.com/api/v3/files/{digest}"
    req = urllib.request.Request(url, headers={"x-apikey": VT_API_KEY})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.load(r)
        return data["data"]["attributes"]["last_analysis_stats"]
    except urllib.error.HTTPError as e:
        return "inconnu" if e.code == 404 else None  # 404 = fichier jamais vu
    except Exception:
        return None

def check_downloads():
    if not os.path.isdir(DOWNLOADS_DIR):
        return
    for name in os.listdir(DOWNLOADS_DIR):
        path = os.path.join(DOWNLOADS_DIR, name)
        if path in _seen_files or not os.path.isfile(path):
            continue
        # Ignore les fichiers en cours de telechargement
        if name.endswith((".crdownload", ".part", ".tmp")):
            continue
        _seen_files.add(path)
        try:
            digest = sha256(path)
        except OSError:
            continue
        risky = name.lower().endswith(
            (".exe", ".msi", ".bat", ".cmd", ".ps1", ".scr", ".js", ".vbs"))
        alert("nouveau_telechargement" if not risky else "telechargement_risque",
              f"Nouveau fichier : {name}",
              {"sha256": digest, "path": path})
        # Verdict VirusTotal (si une cle API est configuree)
        stats = virustotal_lookup(digest)
        if isinstance(stats, dict):
            mal = stats.get("malicious", 0)
            if mal > 0:
                alert("virustotal",
                      f"VirusTotal : {name} detecte malveillant par {mal} moteurs",
                      {"sha256": digest, "stats": stats})
            else:
                print(f"[VT] {name} : clean ({stats.get('harmless', 0)} moteurs OK)")
        elif stats == "inconnu":
            print(f"[VT] {name} : inconnu de VirusTotal (jamais analyse)")
        elif stats == "nokey":
            print("[VT] cle VT_API_KEY absente -> lookup ignore")
        else:
            print(f"[VT] {name} : pas de reponse VirusTotal (erreur reseau ou cle invalide)")

# --- Surveillance des journaux Windows -------------------------------------
_evt_last = {}  # nom du journal -> dernier RecordNumber traite

def check_eventlog(logname, mapping):
    if not _EVTLOG:
        return
    try:
        h = win32evtlog.OpenEventLog(None, logname)
    except Exception:
        return  # acces refuse (Security sans admin) ou journal absent
    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    last = _evt_last.get(logname)
    newest = None
    done = False
    try:
        while not done:
            events = win32evtlog.ReadEventLog(h, flags, 0)
            if not events:
                break
            for ev in events:
                rec = ev.RecordNumber
                if newest is None:
                    newest = rec
                # Premier passage : on fixe juste le point de depart, sans alerter
                if last is None:
                    done = True
                    break
                if rec <= last:
                    done = True
                    break
                eid = ev.EventID & 0xFFFF
                if eid in mapping:
                    sev, label = mapping[eid]
                    alert("journal_windows",
                          f"[{logname}] {label} (ID {eid})",
                          {"severite": sev, "record": rec},
                          toast=(sev != "info"))
    finally:
        win32evtlog.CloseEventLog(h)
    if newest is not None:
        _evt_last[logname] = newest

# --- Surveillance des connexions reseau ------------------------------------
_seen_conns = set()

def _is_external(ip):
    try:
        addr = ipaddress.ip_address(ip)
        return not (addr.is_private or addr.is_loopback or
                    addr.is_link_local or addr.is_multicast)
    except ValueError:
        return False

def check_network():
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return
    for c in conns:
        if c.status != psutil.CONN_ESTABLISHED or not c.raddr:
            continue
        rip = c.raddr.ip
        if not _is_external(rip):
            continue
        key = (c.pid, rip, c.raddr.port)
        if key in _seen_conns:
            continue
        _seen_conns.add(key)
        exe = ""
        pname = "?"
        try:
            p = psutil.Process(c.pid)
            pname = p.name()
            exe = (p.exe() or "").lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied, ValueError):
            pass
        # Apps a fort trafic legitime (torrent, Steam) : on ignore totalement
        if pname.lower() in NET_WHITELIST:
            continue
        # Process dans un dossier louche = alerte forte (console + notif)
        if exe and any(exe.startswith(d) for d in SUSPECT_DIRS if d):
            alert("reseau_suspect",
                  f"{pname} -> {rip}:{c.raddr.port}",
                  {"pid": c.pid, "ip": rip, "port": c.raddr.port, "exe": exe})
        else:
            # Trafic normal : journalise en silence dans network.jsonl
            entry = {"ts": datetime.now().isoformat(timespec="seconds"),
                     "process": pname, "ip": rip, "port": c.raddr.port, "pid": c.pid}
            with open(NET_LOG, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")

# --- Surveillance Sysmon (temps reel, si installe) -------------------------
SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"
_EVT_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
_sysmon_last = None

def _parse_event(xml_str):
    """Retourne (event_id, record_id, {Data Name: valeur})."""
    root = ET.fromstring(xml_str)
    sysn = root.find("e:System", _EVT_NS)
    eid = int(sysn.find("e:EventID", _EVT_NS).text)
    rec = int(sysn.find("e:EventRecordID", _EVT_NS).text)
    data = {d.get("Name"): d.text for d in root.findall(".//e:EventData/e:Data", _EVT_NS)}
    return eid, rec, data

def _handle_sysmon(eid, d):
    if eid == 1:  # Creation de process (capte meme les tres courts)
        img  = (d.get("Image") or "").lower()
        cmd  = (d.get("CommandLine") or "").lower()
        base = os.path.basename(img)
        parent = d.get("ParentImage") or ""
        if img and any(img.startswith(x) for x in SUSPECT_DIRS if x):
            alert("sysmon_process",
                  f"Process depuis un dossier louche : {d.get('Image')}",
                  {"parent": parent, "cmdline": cmd[:300]})
        if base in SCRIPT_HOSTS and any(m in cmd for m in SUSPECT_CMDLINE):
            alert("sysmon_cmdline",
                  f"Commande encodee/obfusquee : {base}",
                  {"parent": parent, "cmdline": cmd[:300]})
    elif eid == 8:  # CreateRemoteThread = injection
        alert("sysmon_injection",
              f"Injection de thread : {d.get('SourceImage')} -> {d.get('TargetImage')}",
              {"source": d.get("SourceImage"), "cible": d.get("TargetImage")})
    elif eid == 25:  # Process tampering (process hollowing, etc.)
        alert("sysmon_tampering",
              f"Process tampering detecte : {d.get('Image')}",
              {"type": d.get("Type")})

def check_sysmon():
    global _sysmon_last
    if not _EVTLOG:
        return
    try:
        flags = win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection
        h = win32evtlog.EvtQuery(SYSMON_CHANNEL, flags)
    except Exception:
        return  # Sysmon pas installe ou canal absent
    newest = None
    stop = False
    while not stop:
        try:
            events = win32evtlog.EvtNext(h, 20)
        except Exception:
            break
        if not events:
            break
        for ev in events:
            try:
                xml_str = win32evtlog.EvtRender(ev, win32evtlog.EvtRenderEventXml)
                eid, rec, data = _parse_event(xml_str)
            except Exception:
                continue
            if newest is None:
                newest = rec
            if _sysmon_last is None:   # premier passage : baseline sans alerte
                stop = True
                break
            if rec <= _sysmon_last:
                stop = True
                break
            _handle_sysmon(eid, data)
    if newest is not None:
        _sysmon_last = newest

# --- Boucle principale ------------------------------------------------------
def main():
    print("Agent EDR demarre. Ctrl+C pour arreter.")
    print(f"Logs d'alertes : {os.path.abspath(ALERT_LOG)}")
    if not _EVTLOG:
        print("[!] pywin32 absent : journaux Windows desactives (pip install pywin32)")
    else:
        print("[i] Journaux Windows actifs (lance en admin pour le journal Security)")
        try:
            win32evtlog.EvtQuery(SYSMON_CHANNEL, win32evtlog.EvtQueryChannelPath)
            print("[i] Sysmon detecte : surveillance temps reel des process active")
        except Exception:
            print("[!] Sysmon non detecte (process ephemeres non captes)")
    # Premier passage : on enregistre l'existant et on amorce la mesure CPU
    for p in psutil.process_iter():
        try:
            _procs[p.pid] = p
            p.cpu_percent(None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    if os.path.isdir(DOWNLOADS_DIR):
        for n in os.listdir(DOWNLOADS_DIR):
            _seen_files.add(os.path.join(DOWNLOADS_DIR, n))

    while True:
        try:
            check_processes()
            check_gpu()
            check_downloads()
            check_eventlog("Security", SECURITY_EVENTS)
            check_eventlog("System", SYSTEM_EVENTS)
            check_sysmon()
            check_network()
            time.sleep(POLL_SECONDS)
        except KeyboardInterrupt:
            print("\nArret de l'agent.")
            break
        except Exception as e:
            print(f"[ERREUR] {e}")
            time.sleep(POLL_SECONDS)

if __name__ == "__main__":
    main()
