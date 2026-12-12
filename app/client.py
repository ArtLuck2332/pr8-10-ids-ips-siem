"""Only fixed, bounded requests to the dedicated synthetic service."""
import sys, json, time, urllib.request, urllib.error
from datetime import datetime, timezone
kind=sys.argv[1]
if kind not in ('normal','signal'): raise SystemExit('normal or signal only')
path, count = ('/health', 4) if kind=='normal' else ('/training-event', 4)
for i in range(count):
    start=time.perf_counter()
    status=None
    error=None
    try:
        with urllib.request.urlopen('http://172.31.81.10:8080'+path, timeout=2) as r:
            status=r.status
            r.read()
    except urllib.error.HTTPError as e:
        status=e.code
        e.close()
    except (OSError, urllib.error.URLError) as e:
        error=type(e).__name__
    print(json.dumps({'utc':datetime.now(timezone.utc).isoformat(),'scenario':kind,'n':i+1,'status':status,'error':error,'ms':round((time.perf_counter()-start)*1000,3)}),flush=True)
    time.sleep(.25)
