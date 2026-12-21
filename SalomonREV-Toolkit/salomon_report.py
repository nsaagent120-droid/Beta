#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
# SALOMON REV — Agrégateur de rapports HTML (pipeline malware)
# "Salomon REV — en hommage à la NSA et à l'équipe Ghidra"
import argparse, glob, html, json, os, sys, datetime

CSS = """body{background:#1e1e2e;color:#cdd6f4;font-family:monospace;padding:2em}
h1{color:#f5c2e7}h2{color:#89b4fa}h3{color:#a6e3a1}
table{border-collapse:collapse;width:100%;margin:1em 0}
td,th{border:1px solid #45475a;padding:5px;text-align:left;vertical-align:top}
.tag{background:#45475a;border-radius:4px;padding:1px 6px;margin:1px;display:inline-block}
.warn{color:#f38ba8}.ok{color:#a6e3a1}.muted{color:#7f849c}"""

def load(path):
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception:
        return None

def main():
    ap = argparse.ArgumentParser(description="SALOMON REV — rapport HTML consolidé")
    ap.add_argument("inputs", nargs="+", help="fichiers JSON (yara/ioc/triage)")
    ap.add_argument("--out", default="salomonrev-rapport.html")
    ap.add_argument("--title", default="SALOMON REV — Rapport de triage")
    args = ap.parse_args()

    items = []
    for pat in args.inputs:
        for p in sorted(glob.glob(pat)):
            d = load(p)
            if d is not None:
                items.append((p, d))
    now = datetime.datetime.now().isoformat(timespec="seconds")
    h = [f"<html><head><meta charset='utf-8'><title>{html.escape(args.title)}</title>",
         f"<style>{CSS}</style></head><body>",
         f"<h1>{html.escape(args.title)}</h1>",
         "<p><i>Salomon REV — en hommage à la NSA et à l'équipe Ghidra</i></p>",
         f"<p class='muted'>Généré le {now} — {len(items)} fichier(s) de résultats</p>"]

    for path, d in items:
        h.append(f"<h2>{html.escape(os.path.basename(path))}</h2>")
        if isinstance(d, list):   # salomon_yara.py --json
            for r in d:
                h.append(f"<h3>{html.escape(str(r.get('file','?')))}</h3>")
                h.append("<table><tr><th>Règle</th><th>Description</th></tr>")
                for m in r.get("matches", []):
                    h.append(f"<tr><td class='warn'>{html.escape(m.get('rule',''))}</td>"
                             f"<td>{html.escape(str(m.get('meta',{}).get('desc','')))}</td></tr>")
                if not r.get("matches"):
                    h.append("<tr><td colspan='2' class='ok'>aucune détection</td></tr>")
                h.append("</table>")
                if r.get("iocs"):
                    h.append("<table><tr><th>Type IOC</th><th>Valeurs</th></tr>")
                    for kind, vals in r["iocs"].items():
                        h.append(f"<tr><td>{html.escape(kind)}</td><td>" +
                                 " ".join(f"<span class='tag'>{html.escape(v)}</span>" for v in vals[:20]) +
                                 "</td></tr>")
                    h.append("</table>")
        elif d.get("tool") == "SalomonREV YARA":
            h.append(f"<p>Programme : {html.escape(str(d.get('program','?')))} — "
                     f"{len(d.get('findings',[]))} règle(s) déclenchée(s)</p>")
            h.append("<table><tr><th>Règle</th><th>Description</th><th>CWE</th><th>Offsets</th></tr>")
            for f in d.get("findings", []):
                offs = ", ".join(str(v) for vs in f.get("hits", {}).values() for v in vs[:3])
                h.append(f"<tr><td class='warn'>{html.escape(f.get('rule',''))}</td>"
                         f"<td>{html.escape(str(f.get('meta',{}).get('desc','')))}</td>"
                         f"<td>{html.escape(str(f.get('meta',{}).get('cwe','')))}</td>"
                         f"<td>{html.escape(offs[:120])}</td></tr>")
            h.append("</table>")
        elif "findings" in d:     # SalomonVulnScan.py
            h.append(f"<p>Programme : {html.escape(str(d.get('program','?')))} — "
                     f"{len(d['findings'])} findings</p><table><tr><th>CWE</th><th>API</th><th>Adresse</th></tr>")
            for f in d["findings"][:200]:
                h.append(f"<tr><td class='warn'>{html.escape(f.get('cwe',''))}</td>"
                         f"<td>{html.escape(f.get('api',''))}</td><td>{html.escape(str(f.get('address','')))}</td></tr>")
            h.append("</table>")
        elif "entropy" in d:      # SalomonTriage.py
            h.append(f"<p>Programme : {html.escape(str(d.get('program','?')))}</p>")
            h.append("<table><tr><th>Bloc</th><th>Entropie</th></tr>")
            for b in d.get("entropy", []):
                cls = "warn" if b.get("entropy", 0) > 7.0 else ""
                h.append(f"<tr><td>{html.escape(b.get('name',''))}</td><td class='{cls}'>{b.get('entropy')}</td></tr>")
            h.append("</table>")
            if d.get("suspicious_apis"):
                h.append("<p>API suspectes : " +
                         " ".join(f"<span class='tag'>{html.escape(a)}</span>" for a in d["suspicious_apis"]) + "</p>")
        else:
            h.append("<pre class='muted'>" + html.escape(json.dumps(d, ensure_ascii=False)[:2000]) + "</pre>")
    h.append("</body></html>")
    open(args.out, "w", encoding="utf-8").write("\n".join(h))
    print(f"[SALOMON REV] rapport écrit : {args.out}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
