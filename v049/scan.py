import re, subprocess
patterns=[rb'fka_[A-Za-z0-9]{20,}',rb'gh[pousr]_[A-Za-z0-9]{30,}',rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',rb'AKIA[A-Z0-9]{16}']
# Limited pattern scan of reachable branch history, never print matching values.
objects=subprocess.check_output(['git','rev-list','--objects','--all']).splitlines()
count=0
for line in objects:
    parts=line.split(b' ',1)
    if len(parts)!=2: continue
    oid=parts[0]
    if subprocess.check_output(['git','cat-file','-t',oid]).strip()!=b'blob': continue
    if int(subprocess.check_output(['git','cat-file','-s',oid]))>5000000: continue
    data=subprocess.check_output(['git','cat-file','blob',oid])
    if any(re.search(p,data) for p in patterns): count+=1
print('Historical blobs matching limited credential patterns:',count)
if count: raise SystemExit(1)
