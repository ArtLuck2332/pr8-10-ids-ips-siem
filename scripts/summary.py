import json, pathlib, statistics, sys, collections, html
root=pathlib.Path(sys.argv[1])
def read(p):
    return [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
def alerts(p):
    return [e for e in read(p) if e.get('event_type')=='alert']
def stats(p):
    rows=read(p); good=[x['ms'] for x in rows if x['status']==200]
    return {'total':len(rows),'http_200':len(good),'statuses':dict(collections.Counter(str(x['status']) for x in rows)),'median_success_ms':round(statistics.median(good),3) if good else None}
phases={n:stats(root/(n+'.jsonl')) for n in ['baseline-test','baseline-control','signals','after-test','after-control']}
comparisons={}
for scenario in ('synthetic-scan','synthetic-syn-burst','synthetic-low-volume'):
    comparisons[scenario]={t:len(alerts(root/(scenario+'-'+t)/'eve.json')) for t in ['low','high']}
la=alerts(root/'live'/'eve.json'); ips=read(root/'ips.jsonl')
# First recorded signal request starts only after baseline. Use timestamps as evidence, not assumed exact attribution.
from datetime import datetime
start=datetime.fromisoformat(read(root/'signals.jsonl')[0]['utc'])
# UTC ISO time of first response is slightly after request; use end of last baseline as boundary instead.
endbase=datetime.fromisoformat(read(root/'baseline-control.jsonl')[-1]['utc'])
baseline_alerts=sum(datetime.fromisoformat(x['timestamp'])<=endbase for x in la)
summary={'phases':phases,'live_alerts':len(la),'baseline_alerts':baseline_alerts,'live_alerts_by_sid':dict(collections.Counter(str(x['alert']['signature_id']) for x in la)),'ips_actions':len(ips),'offline_threshold_comparison':comparisons,'limitations':['Synthetic SYN PCAP only; not real scan/flood.','HTTP signal endpoint returns fixed 401, no password guessing.','Reactive namespace firewall, not inline IPS.','Latency sample only, no load test.','No NAT or production SIEM.']}
(root/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
rows=[{'timestamp':x.get('timestamp'),'event_type':'ids','src_ip':x.get('src_ip'),'dest_ip':x.get('dest_ip'),'sid':x['alert']['signature_id'],'action':'alert','detail':x['alert']['signature']} for x in la]+[dict(x,detail=x['scope']) for x in ips]
rows.sort(key=lambda x:x['timestamp'])
(root/'central.jsonl').write_text(''.join(json.dumps(x)+'\n' for x in rows))
encoded=json.dumps(rows).replace('<','\\u003c')
page='''<!doctype html><meta charset="utf-8"><title>HelpDesk security events</title><style>body{font:16px system-ui;max-width:1200px;margin:24px auto;padding:12px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #bbb;padding:8px;text-align:left}input,select{padding:8px;margin:4px}</style><h1>HelpDesk security events</h1><p>Local event collector · captured live IDS alerts and IPS actions only</p><input id="ip" placeholder="Source IP"><select id="type"><option value="">All types</option><option>ids</option><option>ips</option></select><input id="sid" placeholder="Rule ID"><p id="total"></p><table><thead><tr><th>Time</th><th>Type</th><th>Source</th><th>Destination</th><th>SID</th><th>Action</th><th>Detail</th></tr></thead><tbody id="rows"></tbody></table><script>const data=DATA;function draw(){const selected=data.filter(x=>(!ip.value||x.src_ip.includes(ip.value))&&(!type.value||x.event_type===type.value)&&(!sid.value||String(x.sid).includes(sid.value)));total.textContent=selected.length+' / '+data.length+' events';rows.replaceChildren(...selected.map(x=>{const tr=document.createElement('tr');for(const k of ['timestamp','event_type','src_ip','dest_ip','sid','action','detail']){const td=document.createElement('td');td.textContent=x[k]??'';tr.append(td)}return tr}));}document.querySelectorAll('input,select').forEach(x=>x.addEventListener('input',draw));draw();</script>'''.replace('DATA',encoded)
(root/'dashboard.html').write_text(page)
print(json.dumps(summary,indent=2))
if not (phases['baseline-test']['http_200']==4 and phases['baseline-control']['http_200']==4 and phases['after-test']['http_200']==0 and phases['after-control']['http_200']==4 and len(ips)==1 and la):
    raise SystemExit('Expected protection checks did not all pass; inspect evidence.')
