# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
## ###
#  IP: GHIDRA
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
##
# SalomonREV - Scanner YARA embarqué (moteur sous-ensemble, compatible Jython)
# Scan la mémoire du programme avec les règles de $SALOMON_RULES
# (défaut : salomonrev-rules.yar dans le répertoire courant).
# "Salomon REV — en hommage à la NSA et à l'équipe Ghidra"
# @category SalomonREV.Malware
import os, re, json
import json as _json_for_fallback  # printjson_fallback
try:
    printjson
except NameError:
    def printjson(o):
        print(_json_for_fallback.dumps(o, ensure_ascii=False))


# ---- moteur mini-YARA (texte/hex + any/all/N of them + and/or/not) ----
def _find_text(hay, needle, nocase, wide):
    offs = []
    pools = []
    if nocase: pools.append((hay.lower(), needle.lower()))
    else: pools.append((hay, needle))
    if wide:
        w = "".join(chr(c) + "\x00" for c in bytearray(needle))
        pools.append((hay.lower() if nocase else hay, w.lower() if nocase else w))
    for h, n in pools:
        i = h.find(n)
        while i >= 0:
            offs.append(i); i = h.find(n, i + 1)
    return offs

def _find_hex(hay, toks):
    pat = [None if t == "??" else int(t, 16) for t in toks if t != "|"]
    n = len(pat); offs = []
    for i in range(max(0, len(hay) - n + 1)):
        ok = True
        for k in range(n):
            if pat[k] is not None and ord(hay[i+k]) != pat[k]:
                ok = False; break
        if ok: offs.append(i)
    return offs

def _eval_cond(expr, hits):
    toks = re.findall(r"\(|\)|\$\w+|any|all|of|them|not|and|or|\d+", expr.lower())
    pos = [0]
    def peek(): return toks[pos[0]] if pos[0] < len(toks) else None
    def eat():
        t = peek(); pos[0] += 1; return t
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
            eat(); eat(); eat()  # of them
            got = 0
            for h in hits.values():
                if h: got += 1
            return got >= count
        if t and t.startswith("$"):
            eat(); return bool(hits.get(t))
        eat(); return False
    return parse_or()

def parse_rules(path):
    src = open(path).read()
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    rules = []
    for m in re.finditer(r"rule\s+(\w+)\s*\{", src):
        name, i = m.group(1), m.end()
        depth, j = 1, i
        while depth and j < len(src):
            if src[j] == "{": depth += 1
            elif src[j] == "}": depth -= 1
            j += 1
        body = src[i:j-1]
        strings, sec, cond = {}, None, ""
        meta = {}
        for line in body.splitlines():
            s = line.strip()
            if not s: continue
            if s.startswith("meta:"): sec = "meta"; continue
            if s.startswith("strings:"): sec = "strings"; continue
            if s.startswith("condition:"): sec = "cond"; continue
            if sec == "meta":
                k = re.match(r"(\w+)\s*=\s*\"(.*)\"", s)
                if k: meta[k.group(1)] = k.group(2)
            elif sec == "strings":
                t = re.match(r'(\$\w+)\s*=\s*"(.*)"\s*(.*)', s)
                if t:
                    strings[t.group(1)] = ("text", t.group(2), "nocase" in t.group(3), "wide" in t.group(3))
                    continue
                h = re.match(r"(\$\w+)\s*=\s*\{([^}]*)\}", s)
                if h:
                    strings[h.group(1)] = ("hex", h.group(2).split(), False, False)
            elif sec == "cond":
                cond += " " + s
        rules.append({"name": name, "meta": meta, "strings": strings,
                      "cond": cond.strip() or "any of them"})
    return rules

def run():
    rules_path = os.environ.get("SALOMON_RULES", "salomonrev-rules.yar")
    if not os.path.exists(rules_path):
        print("[SalomonREV] règles introuvables: %s (définissez $SALOMON_RULES)" % rules_path)
        return
    rules = parse_rules(rules_path)
    prog = currentProgram
    mem = prog.getMemory()
    data = ""
    for blk in mem.getBlocks():
        if not blk.isInitialized():
            continue
        size = blk.getSize()
        if size > 4 * 1024 * 1024: size = 4 * 1024 * 1024
        a = blk.getStart(); end = a.add(size)
        while a.compareTo(end) < 0:
            data += chr(mem.getByte(a) & 0xff); a = a.add(1)
    findings = []
    for r in rules:
        hits = {}
        for sid, spec in r["strings"].items():
            if spec[0] == "text":
                hits[sid] = _find_text(data, spec[1], spec[2], spec[3])
            else:
                hits[sid] = _find_hex(data, spec[1])
        if _eval_cond(r["cond"], hits):
            findings.append({"rule": r["name"], "meta": r["meta"],
                             "hits": dict((k, v[:5]) for k, v in hits.items() if v)})
    report = {"tool": "SalomonREV YARA", "program": prog.getName(),
              "rules": rules_path, "findings": findings}
    outdir = os.environ.get("SALOMON_REPORT_DIR")
    if outdir:
        p = os.path.join(outdir, "yara-%s.json" % prog.getName().replace("/", "_"))
        open(p, "w").write(json.dumps(report))
    printjson(report)
    print("[SalomonREV] YARA: %d regle(s) declenchee(s)" % len(findings))

run()
