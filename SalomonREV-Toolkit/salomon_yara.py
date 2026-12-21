#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
# SALOMON REV — Scanner YARA + extraction d'IOCs (standalone)
# "Salomon REV — en hommage à la NSA et à l'équipe Ghidra"
# Utilise yara-python si présent, sinon moteur intégré (sous-ensemble texte/hex).
import argparse, json, os, re, sys

# ---------------------------------------------------------------- moteur mini
class MiniMatch:
    def __init__(self, rule, strings):
        self.rule, self.strings = rule, strings  # dict id -> [offsets]

class MiniRuleset:
    """Sous-ensemble YARA : strings texte (nocase/wide) + hex (??), conditions
    any/all/N of them, identifiants combinés and/or/not + parenthèses."""
    def __init__(self, path):
        self.rules = []
        self.parse(open(path, "r", encoding="utf-8", errors="replace").read())

    def parse(self, src):
        src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
        for m in re.finditer(r"rule\s+(\w+)\s*\{", src):
            name, i = m.group(1), m.end()
            depth, j = 1, i
            while depth and j < len(src):
                depth += {"{": 1, "}": -1}.get(src[j], 0); j += 1
            self.rules.append(self.parse_rule(name, src[i:j-1]))

    def parse_rule(self, name, body):
        strings, sec = {}, None
        meta, conds = {}, []
        for line in body.splitlines():
            s = line.strip()
            if not s or s.startswith("//"): continue
            if s.startswith("meta:"): sec = "meta"; continue
            if s.startswith("strings:"): sec = "strings"; continue
            if s.startswith("condition:"): sec = "cond"; continue
            if sec == "meta":
                k = re.match(r"(\w+)\s*=\s*\"(.*)\"", s)
                if k: meta[k.group(1)] = k.group(2)
            elif sec == "strings":
                t = re.match(r'(\$\w+)\s*=\s*"(.*)"\s*(.*)', s)
                if t:
                    strings[t.group(1)] = ("text", t.group(2).encode("latin-1", "replace"),
                                           "nocase" in t.group(3), "wide" in t.group(3))
                    continue
                h = re.match(r"(\$\w+)\s*=\s*\{([^}]*)\}", s)
                if h:
                    toks = [x for x in h.group(2).split() if x != "|"]
                    strings[h.group(1)] = ("hex", toks, False, False)
            elif sec == "cond":
                conds.append(s)
        return {"name": name, "meta": meta, "strings": strings,
                "cond": " ".join(conds) or "any of them"}

    # --- matching ---
    @staticmethod
    def _find_text(hay, needle, nocase, wide):
        offs = []
        pools = [(hay.lower(), needle.lower())] if nocase else [(hay, needle)]
        if wide:
            w = needle.decode("latin-1").encode("utf-16-le")
            pools.append((hay.lower() if nocase else hay, w.lower() if nocase else w))
        for h, n in pools:
            if not n: continue
            i = h.find(n)
            while i >= 0:
                offs.append(i); i = h.find(n, i + 1)
        return offs

    @staticmethod
    def _find_hex(hay, toks):
        pat = []
        for t in toks:
            pat.append(None if t == "??" else int(t, 16))
        n, L = len(pat), len(hay)
        offs = []
        for i in range(L - n + 1):
            ok = True
            for k, b in enumerate(pat):
                if b is not None and hay[i+k] != b:
                    ok = False; break
            if ok: offs.append(i)
        return offs

    def _eval_cond(self, expr, hits):
        toks = re.findall(r"\(|\)|\$\w+|any|all|of|them|not|and|or|\d+", expr.lower())
        pos = [0]
        def peek(): return toks[pos[0]] if pos[0] < len(toks) else None
        def eat(): t = peek(); pos[0] += 1; return t
        def parse_or():
            v = parse_and()
            while peek() == "or":
                eat(); v = v or parse_and()
            return v
        def parse_and():
            v = parse_not()
            while peek() == "and":
                eat(); v = v and parse_not()
            return v
        def parse_not():
            if peek() == "not":
                eat(); return not parse_not()
            return parse_atom()
        def parse_atom():
            t = peek()
            if t == "(":
                eat(); v = parse_or(); eat(); return v
            if t in ("any", "all") or (t and t.isdigit()):
                count = 1 if t == "any" else (len(hits) if t == "all" else int(t))
                eat()  # any/all/N
                assert eat() == "of" and eat() == "them"
                got = sum(1 for h in hits.values() if h)
                return got >= count if t != "all" else got >= len(hits)
            if t and t.startswith("$"):
                eat(); return bool(hits.get(t))
            eat(); return False
        return parse_or()

    def match(self, data):
        out = []
        for r in self.rules:
            hits = {}
            for sid, spec in r["strings"].items():
                if spec[0] == "text":
                    hits[sid] = self._find_text(data, spec[1], spec[2], spec[3])
                else:
                    hits[sid] = self._find_hex(data, spec[1])
            if self._eval_cond(r["cond"], hits):
                out.append(MiniMatch(r["name"],
                            {k: v[:20] for k, v in hits.items() if v}))
        return out

# ------------------------------------------------------------------- IOCs
IOC_PATTERNS = {
    "ipv4":   re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "url":    re.compile(rb"https?://[^\s\"'<>]{4,120}"),
    "domain": re.compile(rb"\b[a-z0-9][a-z0-9\-]{1,60}\.(?:test|com|net|org|ru|cn|info|biz|xyz|top|io)\b", re.I),
    "email":  re.compile(rb"[a-z0-9._%+\-]{2,40}@[a-z0-9.\-]{2,60}\.[a-z]{2,10}", re.I),
    "btc":    re.compile(rb"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"),
    "winpath": re.compile(rb"[A-Z]:\\\\[^\s\"'<>|]{4,120}"),
    "regkey": re.compile(rb"HK(?:LM|CU|CR|U)\\\\[^\s\"'<>]{4,100}", re.I),
    "mutex":  re.compile(rb"(?:Global|Local)\\\\[A-Za-z0-9_\-\.]{4,60}"),
    "sha256": re.compile(rb"\b[a-f0-9]{64}\b", re.I),
    "md5":    re.compile(rb"\b[a-f0-9]{32}\b", re.I),
}

def extract_iocs(data):
    iocs = {}
    for kind, rx in IOC_PATTERNS.items():
        found = sorted({m.decode("latin-1") for m in rx.findall(data)})
        if found:
            iocs[kind] = found[:50]
    return iocs

# --------------------------------------------------------------- scanning
def scan_file(path, rules_path):
    data = open(path, "rb").read()
    result = {"file": path, "size": len(data), "matches": [], "iocs": extract_iocs(data),
              "engine": "yara-python"}
    try:
        import yara
        rules = yara.compile(filepath=rules_path)
        for m in rules.match(data=data):
            strs = []
            for s in (m.strings or []):
                try:  # yara-python >= 4.3 : objets StringMatch
                    for inst in s.instances[:10]:
                        strs.append({"id": s.identifier, "offset": inst.offset,
                                     "data": inst.matched_data.hex() if isinstance(inst.matched_data, bytes) else str(inst.matched_data)})
                except AttributeError:  # ancien API : tuples (offset, id, data)
                    strs.append({"id": s[1], "offset": s[0],
                                 "data": s[2].hex() if isinstance(s[2], bytes) else str(s[2])})
            result["matches"].append({
                "rule": m.rule,
                "meta": {k: (v.decode() if isinstance(v, bytes) else v) for k, v in m.meta.items()},
                "strings": strs[:10]})
    except ImportError:
        result["engine"] = "salomon-mini-yara"
        rs = MiniRuleset(rules_path)
        for m in rs.match(data):
            result["matches"].append({
                "rule": m.rule,
                "meta": next((r["meta"] for r in rs.rules if r["name"] == m.rule), {}),
                "strings": [{"id": k, "offset": v[0] if v else -1} for k, v in m.strings.items()]})
    return result

def main():
    ap = argparse.ArgumentParser(description="SALOMON REV — YARA + IOC scanner")
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("targets", nargs="+", help="fichiers ou dossiers")
    ap.add_argument("-r", "--rules", default=os.path.join(here, "rules", "salomonrev-rules.yar"))
    ap.add_argument("--json", help="sortie JSON")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()

    files = []
    for t in args.targets:
        if os.path.isdir(t):
            for root, _, names in os.walk(t):
                files += [os.path.join(root, n) for n in sorted(names)]
        elif os.path.isfile(t):
            files.append(t)

    results = [scan_file(f, args.rules) for f in files]
    if args.json:
        json.dump(results, open(args.json, "w"), indent=2, ensure_ascii=False)

    if not args.quiet:
        for r in results:
            print(f"\n=== {r['file']} ({r['size']} octets, moteur {r['engine']}) ===")
            if r["matches"]:
                for m in r["matches"]:
                    print(f"  [YARA] {m['rule']:<28} {m['meta'].get('desc','')}")
            else:
                print("  [YARA] aucune correspondance")
            for kind, vals in r["iocs"].items():
                print(f"  [IOC ] {kind:<8}: " + ", ".join(vals[:6]))
        total = sum(len(r["matches"]) for r in results)
        print(f"\n[SALOMON REV] {len(results)} fichier(s), {total} détection(s) YARA")
    return 0

if __name__ == "__main__":
    sys.exit(main())
