"""Static heuristic audit: flags code patterns AV heuristics (e.g. Defender) score as suspicious.

Usage: python3 scripts/heuristic_audit.py <extracted app dir>
"""
import math, os, re, stat, sys, collections
root = sys.argv[1]
PAT = {
  "exec/eval/compile call": r"(?<![\w.])(exec|eval|compile)\s*\(",
  "dynamic import": r"__import__\s*\(|importlib\.import_module",
  "base64 decode": r"b64decode|urlsafe_b64decode|base64\.decode",
  "base64 encode": r"b64encode",
  "marshal/zlib/pickle load": r"marshal\.loads|zlib\.decompress|pickle\.loads|codecs\.decode\([^)]*rot",
  "process spawn": r"subprocess\.|os\.system|os\.popen|os\.exec|pty\.spawn|Popen",
  "raw socket send/recv": r"\.sendall\(|\.recv\(|socket\.socket\(",
  "socket connect": r"create_connection\(",
  "ctypes/native": r"\bctypes\b|cdll|windll",
  "shell strings": r"powershell|cmd\.exe|/bin/sh|/bin/bash|nc -e|mkfifo",
  "persistence": r"crontab|systemd|Run\\\\|schtasks|\.bashrc",
  "file perms/delete": r"os\.chmod|os\.remove|shutil\.rmtree|unlink\(",
  "hardcoded IPv4": r"\b(?!127\.0\.0\.1)(?:\d{1,3}\.){3}\d{1,3}\b",
  "credential words": r"password|passwd|secret|Authorization|Bearer",
}
def entropy(s):
    c = collections.Counter(s); n = len(s)
    return -sum(v/n*math.log2(v/n) for v in c.values())
own = lambda p: "/bin/lib/" not in p
res = collections.defaultdict(lambda: collections.defaultdict(list))
odd = []
for dp, dn, fn in os.walk(root):
    for name in dn + fn:
        p = os.path.join(dp, name)
        st = os.lstat(p)
        if stat.S_ISLNK(st.st_mode): odd.append(("symlink", p))
        if name.startswith("."): odd.append(("hidden file", p))
        if st.st_mode & (stat.S_ISUID | stat.S_ISGID): odd.append(("setuid/gid", p))
        if re.search(r"\.(exe|dll|scr|bat|cmd|ps1|vbs|js|jar|so|dylib)$", name, re.I) and not p.endswith(".js"):
            odd.append(("executable type", p))
    for name in fn:
        p = os.path.join(dp, name); data = open(p, "rb").read()
        if data[:2] == b"MZ" or data[:4] == b"\x7fELF" or data[:4] in (b"\xca\xfe\xba\xbe", b"\xcf\xfa\xed\xfe"):
            odd.append(("embedded binary", p))
        if name.endswith(".png") or name.endswith(".pem"):
            continue
        text = data.decode("utf-8", "replace")
        for label, rx in PAT.items():
            for i, line in enumerate(text.splitlines(), 1):
                if re.search(rx, line, re.I if label in ("shell strings", "credential words") else 0):
                    res[label][p.replace(root + "/", "")].append(i)
        for i, line in enumerate(text.splitlines(), 1):
            for tok in re.findall(r"[A-Za-z0-9+/=_-]{60,}", line):
                if entropy(tok) > 4.5: odd.append(("high-entropy blob L%d" % i, p.replace(root + "/", "")))
print("== structural anomalies:", odd or "none")
for label in PAT:
    hits = res.get(label, {})
    mine = {k: v for k, v in hits.items() if own(k)}
    lib = {k: v for k, v in hits.items() if not own(k)}
    print("%-26s app-code: %-55s vendored: %d file(s)" % (label, "; ".join("%s:%s" % (os.path.basename(k), v[:6]) for k, v in mine.items()) or "-", len(lib)))
