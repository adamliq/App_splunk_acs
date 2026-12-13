"""YARA scan of an extracted app and its .spl.

Usage: python3 scripts/yara_scan.py <rules_dir1,rules_dir2> <extracted dir> <file.spl>
Rule sets used: github.com/Neo23x0/signature-base, github.com/Yara-Rules/rules
"""
import glob, os, sys, yara
roots, target, spl = sys.argv[1].split(","), sys.argv[2], sys.argv[3]
EXT = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": "", "filemode": 0}
rules, bad, nrules = [], 0, 0
for root in roots:
    for f in glob.glob(root + "/**/*.yar*", recursive=True):
        try:
            r = yara.compile(filepath=f, externals=EXT)
            rules.append((f, r)); nrules += sum(1 for _ in r)
        except Exception:
            bad += 1
print("compiled %d rule files (%d rules), skipped %d" % (len(rules), nrules, bad))
files = [p for p in glob.glob(target + "/**/*", recursive=True) if os.path.isfile(p)] + [spl]
hits = 0
for p in files:
    ext = os.path.splitext(p)[1].lstrip(".")
    ex = dict(EXT, filename=os.path.basename(p), filepath=p, extension=ext)
    for f, r in rules:
        try:
            for m in r.match(p, externals=ex, timeout=30):
                hits += 1
                print("MATCH %-60s %s  (%s)" % (p.replace(target + "/", ""), m.rule, os.path.basename(f)))
        except Exception as e:
            pass
print("scanned %d files, %d matches" % (len(files), hits))
