"""Counts-only credential review of reachable Git blobs. Never emit paths or values."""
import re, math, subprocess, collections
PROVIDER = [
 rb'fka_[A-Za-z0-9]{20,}', rb'gh[pousr]_[A-Za-z0-9]{30,}', rb'github_pat_[A-Za-z0-9_]{30,}',
 rb'-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----', rb'(?:AKIA|ASIA)[A-Z0-9]{16}',
 rb'xox[baprs]-[A-Za-z0-9-]{16,}', rb'sk_(?:live|test)_[A-Za-z0-9]{20,}',
 rb'AIza[0-9A-Za-z_-]{35}', rb'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'
]
ASSIGN = re.compile(rb"""(?i)(?:api[_-]?key|client[_-]?secret|system[_-]?key|access[_-]?token|refresh[_-]?token|password)\s*['"]?\s*[:=]\s*['"]([A-Za-z0-9_+/=-]{20,200})['"]""")
def entropy(value):
    n=len(value)
    return -sum((c/n)*math.log2(c/n) for c in collections.Counter(value).values())
def classify(data):
    return any(re.search(p,data) for p in PROVIDER), any(entropy(m.group(1))>=3.4 for m in ASSIGN.finditer(data))
def run():
    counts=collections.Counter()
    for line in subprocess.check_output(['git','rev-list','--objects','--all']).splitlines():
        oid=line.split(b' ',1)[0]
        if subprocess.check_output(['git','cat-file','-t',oid]).strip()!=b'blob': continue
        counts['blobs']+=1
        if int(subprocess.check_output(['git','cat-file','-s',oid]))>5000000:
            counts['oversize']+=1; continue
        data=subprocess.check_output(['git','cat-file','blob',oid])
        provider,generic=classify(data)
        counts['provider']+=provider
        counts['generic']+=generic
    print('Reachable blobs scanned:',counts['blobs']-counts['oversize'])
    print('Oversize blobs not scanned:',counts['oversize'])
    print('Provider-pattern candidate blobs:',counts['provider'])
    print('High-entropy assignment candidate blobs (review required):',counts['generic'])
    if counts['provider'] or counts['oversize']: raise SystemExit(1)
if __name__=='__main__': run()
