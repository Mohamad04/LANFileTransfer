import json, re, sys, urllib.request
from pathlib import Path
UA = {"User-Agent": "dep-audit/1.0"}
def get(url, data=None):
    h = dict(UA); h.update({"Content-Type": "application/json"} if data else {})
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h), timeout=30) as r:
        return json.load(r)
proj = Path(sys.argv[1])
for req in ["requirements.txt", "requirements-build.txt", "requirements-test.txt"]:
    lines = proj.joinpath(req).read_text(encoding="utf-8-sig").splitlines()
    for i, line in enumerate(lines):
        m = re.match(r"([A-Za-z0-9_.-]+)==([^\s]+)\s+--hash=sha256:([0-9a-f]{64})", line)
        if not m: continue
        name, ver, h = m.groups()
        comment = lines[i-1].lstrip("# ").strip() if i and lines[i-1].startswith("#") else "?"
        rel = get(f"https://pypi.org/pypi/{name}/{ver}/json")
        files = {f["digests"]["sha256"]: f for f in rel["urls"]}
        f = files.get(h)
        vulns = get("https://api.osv.dev/v1/query", json.dumps({"package": {"name": name, "ecosystem": "PyPI"}, "version": ver}).encode()).get("vulns", [])
        status = "MATCH" if f and f["filename"] == comment else ("HASH-OK/COMMENT-MISMATCH" if f else "NO-SUCH-FILE")
        print(f"{req:24} {name}=={ver:9} {status:8} {f['filename'] if f else '-':55} yanked={bool(f and f.get('yanked'))} osv={[v['id'] for v in vulns]}")
