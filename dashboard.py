"""
dashboard.py - Tableau de bord local (style Grafana) pour l'agent EDR.
Lit alerts.jsonl et l'affiche dans le navigateur, rafraichi en continu.

Lancement :
    python dashboard.py
Puis ouvre http://localhost:8787
"""

import os
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALERT_LOG = "alerts.jsonl"
PORT      = 8787

PAGE = r"""<!doctype html>
<html lang="fr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>EDR - Dashboard</title>
<style>
  :root{
    --bg:#0b0e14; --panel:#161b22; --panel2:#1c2230; --border:#222b38;
    --txt:#e6edf3; --mut:#8b949e;
    --crit:#f85149; --warn:#e3b341; --info:#58a6ff; --ok:#3fb950;
  }
  *{box-sizing:border-box}
  body{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);
       color:var(--txt);margin:0;padding:20px 24px}
  header{display:flex;align-items:baseline;gap:14px;margin-bottom:18px}
  h1{font-size:18px;font-weight:600;margin:0;letter-spacing:.2px}
  .upd{color:var(--mut);font-size:12px}
  .dot{display:inline-block;width:8px;height:8px;border-radius:50%;
       background:var(--ok);margin-right:6px;animation:p 2s infinite}
  @keyframes p{0%,100%{opacity:1}50%{opacity:.3}}
  .grid{display:grid;gap:14px}
  .kpis{grid-template-columns:repeat(5,1fr);margin-bottom:14px}
  .panel{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:16px}
  .kpi .v{font-size:30px;font-weight:700;line-height:1}
  .kpi .l{font-size:12px;color:var(--mut);margin-top:6px;text-transform:uppercase;letter-spacing:.5px}
  .kpi.crit .v{color:var(--crit)} .kpi.warn .v{color:var(--warn)}
  .kpi.info .v{color:var(--info)} .kpi.ok .v{color:var(--ok)}
  .charts{grid-template-columns:1fr 1fr;margin-bottom:14px}
  .panel h2{font-size:12px;color:var(--mut);margin:0 0 14px;text-transform:uppercase;letter-spacing:.5px;font-weight:600}
  .bar{display:flex;align-items:center;gap:10px;margin-bottom:8px;font-size:13px}
  .bar .name{width:150px;color:var(--mut);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  .bar .track{flex:1;background:var(--panel2);border-radius:4px;height:16px;overflow:hidden}
  .bar .fill{height:100%;border-radius:4px;background:var(--info)}
  .bar .cnt{width:34px;text-align:right;font-variant-numeric:tabular-nums}
  .hours{display:flex;align-items:flex-end;gap:3px;height:120px}
  .hours .h{flex:1;background:var(--info);border-radius:3px 3px 0 0;min-height:2px;opacity:.85}
  .hours .h:hover{opacity:1}
  .hlabels{display:flex;justify-content:space-between;color:var(--mut);font-size:10px;margin-top:6px}
  .toolbar{display:flex;gap:8px;align-items:center;margin-bottom:10px;flex-wrap:wrap}
  .chip{background:var(--panel2);border:1px solid var(--border);color:var(--mut);
        padding:5px 12px;border-radius:16px;font-size:12px;cursor:pointer}
  .chip.active{background:var(--info);color:#0b0e14;border-color:var(--info);font-weight:600}
  input[type=search]{background:var(--panel2);border:1px solid var(--border);color:var(--txt);
        padding:6px 12px;border-radius:8px;font-size:13px;margin-left:auto;min-width:200px}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th{text-align:left;padding:8px 12px;color:var(--mut);font-weight:600;border-bottom:1px solid var(--border)}
  td{padding:9px 12px;border-bottom:1px solid #1a212c}
  tr:hover td{background:var(--panel2)}
  .ts{color:var(--mut);white-space:nowrap;font-variant-numeric:tabular-nums}
  .tag{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600}
  .tag::before{content:'';width:8px;height:8px;border-radius:50%}
  .t-crit{color:var(--crit)} .t-crit::before{background:var(--crit)}
  .t-warn{color:var(--warn)} .t-warn::before{background:var(--warn)}
  .t-info{color:var(--info)} .t-info::before{background:var(--info)}
  .t-ok{color:var(--ok)}     .t-ok::before{background:var(--ok)}
</style></head><body>
<header>
  <h1>Agent EDR &mdash; Dashboard</h1>
  <span class="upd"><span class="dot"></span><span id="upd">chargement...</span></span>
</header>

<div class="grid kpis">
  <div class="panel kpi"><div class="v" id="k-total">0</div><div class="l">Alertes totales</div></div>
  <div class="panel kpi crit"><div class="v" id="k-crit">0</div><div class="l">Critiques</div></div>
  <div class="panel kpi warn"><div class="v" id="k-warn">0</div><div class="l">Suspects</div></div>
  <div class="panel kpi info"><div class="v" id="k-info">0</div><div class="l">Journaux</div></div>
  <div class="panel kpi ok"><div class="v" id="k-last">--</div><div class="l">Derniere alerte</div></div>
</div>

<div class="grid charts">
  <div class="panel"><h2>Alertes par type</h2><div id="bytype"></div></div>
  <div class="panel"><h2>Activite (24 dernieres heures)</h2>
    <div class="hours" id="byhour"></div>
    <div class="hlabels"><span>-24h</span><span>-12h</span><span>maintenant</span></div>
  </div>
</div>

<div class="panel">
  <div class="toolbar">
    <span class="chip active" data-f="all">Toutes</span>
    <span class="chip" data-f="crit">Critiques</span>
    <span class="chip" data-f="warn">Suspects</span>
    <span class="chip" data-f="info">Journaux</span>
    <input type="search" id="q" placeholder="Rechercher...">
  </div>
  <table><thead><tr><th>Heure</th><th>Type</th><th>Message</th></tr></thead>
  <tbody id="rows"></tbody></table>
</div>

<script>
const CRIT=['virustotal','reseau_suspect','sysmon_injection','sysmon_tampering'];
const WARN=['process_suspect','cmdline_suspecte','sysmon_process','sysmon_cmdline',
            'telechargement_risque','cpu_eleve','gpu_eleve'];
function sev(c){
  if(CRIT.includes(c))return'crit';
  if(WARN.includes(c))return'warn';
  if(c==='journal_windows')return'info';
  return'ok';
}
let DATA=[], filter='all', query='';

function render(){
  const upd=document.getElementById('upd');
  upd.textContent=DATA.length+' alertes - maj '+new Date().toLocaleTimeString('fr-FR');

  // KPIs
  let c=0,w=0,i=0;
  DATA.forEach(x=>{const s=sev(x.categorie);if(s==='crit')c++;else if(s==='warn')w++;else if(s==='info')i++;});
  document.getElementById('k-total').textContent=DATA.length;
  document.getElementById('k-crit').textContent=c;
  document.getElementById('k-warn').textContent=w;
  document.getElementById('k-info').textContent=i;
  const last=DATA[DATA.length-1];
  document.getElementById('k-last').textContent=last?(last.ts||'').slice(11,16):'--';
  document.getElementById('k-last').style.fontSize=last?'30px':'';

  // Alertes par type (top 8)
  const cnt={};DATA.forEach(x=>cnt[x.categorie]=(cnt[x.categorie]||0)+1);
  const top=Object.entries(cnt).sort((a,b)=>b[1]-a[1]).slice(0,8);
  const max=Math.max(1,...top.map(t=>t[1]));
  const col={crit:'var(--crit)',warn:'var(--warn)',info:'var(--info)',ok:'var(--ok)'};
  document.getElementById('bytype').innerHTML=top.map(([k,v])=>
    `<div class="bar"><span class="name">${k}</span>
     <span class="track"><span class="fill" style="width:${v/max*100}%;background:${col[sev(k)]}"></span></span>
     <span class="cnt">${v}</span></div>`).join('')||'<span class="upd">aucune alerte</span>';

  // Activite par heure (24 buckets)
  const now=Date.now(),buckets=new Array(24).fill(0);
  DATA.forEach(x=>{const t=Date.parse(x.ts);if(!isNaN(t)){const h=Math.floor((now-t)/3600000);if(h>=0&&h<24)buckets[23-h]++;}});
  const hmax=Math.max(1,...buckets);
  document.getElementById('byhour').innerHTML=buckets.map(v=>
    `<div class="h" style="height:${v/hmax*100}%" title="${v} alertes"></div>`).join('');

  // Table (filtre + recherche), plus recentes en haut
  const rows=DATA.slice().reverse().filter(x=>{
    if(filter!=='all'&&sev(x.categorie)!==filter)return false;
    if(query&&!(x.message||'').toLowerCase().includes(query)&&!(x.categorie||'').includes(query))return false;
    return true;
  });
  document.getElementById('rows').innerHTML=rows.map(x=>
    `<tr><td class="ts">${(x.ts||'').replace('T',' ')}</td>
     <td><span class="tag t-${sev(x.categorie)}">${x.categorie}</span></td>
     <td>${(x.message||'').replace(/</g,'&lt;')}</td></tr>`).join('')
    ||'<tr><td colspan="3" class="upd" style="padding:20px">Aucune alerte</td></tr>';
}

document.querySelectorAll('.chip').forEach(ch=>ch.onclick=()=>{
  document.querySelectorAll('.chip').forEach(c=>c.classList.remove('active'));
  ch.classList.add('active');filter=ch.dataset.f;render();
});
document.getElementById('q').oninput=e=>{query=e.target.value.toLowerCase();render();};

async function refresh(){
  try{const r=await fetch('/api/alerts');DATA=await r.json();render();}catch(e){}
}
refresh();setInterval(refresh,3000);
</script></body></html>"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/api/alerts"):
            alerts = []
            if os.path.exists(ALERT_LOG):
                with open(ALERT_LOG, encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if line:
                            try:
                                alerts.append(json.loads(line))
                            except json.JSONDecodeError:
                                pass
            body = json.dumps(alerts[-1000:]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(PAGE.encode("utf-8"))

if __name__ == "__main__":
    print(f"Dashboard EDR sur http://localhost:{PORT}  (Ctrl+C pour arreter)")
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
