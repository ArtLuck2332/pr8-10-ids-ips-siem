"""Watch real EVE events and restrict only the dedicated lab client in target netns."""
import json, pathlib, subprocess, sys, time, os
from datetime import datetime, timezone
p=pathlib.Path(sys.argv[1]); pid=sys.argv[2]; out=pathlib.Path(sys.argv[3])
end=time.monotonic()+30
while time.monotonic()<end:
    if p.exists():
        for line in p.read_text(errors='replace').splitlines():
            try: e=json.loads(line)
            except ValueError: continue
            if (e.get('event_type')=='alert' and e.get('alert',{}).get('signature_id')==810001 and e.get('src_ip')=='172.31.81.11' and e.get('dest_ip')=='172.31.81.10' and e.get('dest_port')==8080):
                args=['nsenter','-t',pid,'-n','iptables','-I','INPUT','1','-s','172.31.81.11/32','-d','172.31.81.10/32','-p','tcp','--dport','8080','-m','comment','--comment','pr810-artem-lab','-j','REJECT','--reject-with','tcp-reset']
                subprocess.run(args,check=True)
                row={'event_type':'ips','timestamp':datetime.now(timezone.utc).isoformat(),'src_ip':'172.31.81.11','dest_ip':'172.31.81.10','dest_port':8080,'sid':810001,'action':'blocked','scope':'target container INPUT only','trigger_timestamp':e.get('timestamp')}
                out.write_text(json.dumps(row)+'\n')
                print(json.dumps(row),flush=True)
                sys.exit(0)
    time.sleep(.25)
raise SystemExit('No matching live IDS alert within 30 seconds; no firewall change made.')
