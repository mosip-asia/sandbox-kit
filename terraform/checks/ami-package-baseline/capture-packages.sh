#!/bin/bash
set -euo pipefail
# Read dependency metadata only. Never update APT or install/change packages.
python3 - <<'PY'
import base64,datetime,hashlib,json,pathlib,subprocess,zlib
keep={'Package','Status','Version','Architecture','Depends','Pre-Depends','Provides','Conflicts','Breaks','Replaces','Essential','Multi-Arch'}
rows=[]
for paragraph in pathlib.Path('/var/lib/dpkg/status').read_text().split('\n\n'):
    lines=[]; active=False
    for line in paragraph.splitlines():
        if line[:1].isspace():
            if active: lines.append(line)
        else:
            active=line.split(':',1)[0] in keep
            if active: lines.append(line)
    if lines: rows.append('\n'.join(lines))
status='\n\n'.join(rows)+'\n'
release=dict(line.split('=',1) for line in pathlib.Path('/etc/os-release').read_text().splitlines() if '=' in line)
payload={'schema_version':1,'captured_at_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
         'os':{k:release[k].strip('"') for k in ['ID','VERSION_ID','VERSION_CODENAME']},
         'architecture':subprocess.check_output(['dpkg','--print-architecture'],text=True).strip(),
         'status':status,'status_sha256':hashlib.sha256(status.encode()).hexdigest(),'package_count':len(rows)}
raw=json.dumps(payload,sort_keys=True).encode(); encoded=base64.b64encode(zlib.compress(raw,9)).decode()
if len(encoded)>40000: raise RuntimeError('Baseline exceeds bounded console envelope; no truncated success')
with open('/dev/console','w') as console:
    console.write('\nKIT_AMI_BASELINE_BEGIN\n'+encoded+'\nKIT_AMI_BASELINE_END\n')
PY
