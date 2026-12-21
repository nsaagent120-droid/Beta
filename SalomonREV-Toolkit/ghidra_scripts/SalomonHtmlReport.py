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
# SalomonREV - Automated HTML Report Generator (headless post-script)
# Produces a standalone HTML report: summary, functions, strings, imports.
# @category SalomonREV.Report
import os, datetime, html

def run():
    prog = currentProgram
    outdir = os.environ.get("SALOMON_REPORT_DIR", "/tmp")
    path = os.path.join(outdir, "salomonrev-report-%s.html" % prog.getName().replace("/","_"))
    listing = prog.getListing()
    funcs = list(prog.getFunctionManager().getFunctions(True))
    imports = [s.getName() for s in prog.getSymbolTable().getExternalSymbols()]
    strings = []
    for d in listing.getDefinedData(True):
        if d.hasStringValue() and len(str(d.getValue())) >= 8:
            strings.append(str(d.getValue())[:100])
    h = []
    h.append("<html><head><meta charset='utf-8'><title>Salomon REV - %s</title>" % html.escape(prog.getName()))
    h.append("<style>body{background:#1e1e2e;color:#cdd6f4;font-family:monospace;padding:2em}")
    h.append("h1{color:#f5c2e7}h2{color:#89b4fa}table{border-collapse:collapse;width:100%%}")
    h.append("td,th{border:1px solid #45475a;padding:4px;text-align:left}</style></head><body>")
    h.append("<h1>SALOMON REV — Rapport d'analyse</h1>")
    h.append("<p><i>Salomon REV — en hommage à la NSA et à l'équipe Ghidra</i></p>")
    h.append("<p>Fichier : %s<br>Date : %s<br>Architecture : %s</p>" % (
        html.escape(prog.getName()), datetime.datetime.now().isoformat(),
        prog.getLanguageID()))
    h.append("<h2>Fonctions (%d)</h2><table><tr><th>Nom</th><th>Adresse</th></tr>" % len(funcs))
    for f in funcs[:200]:
        h.append("<tr><td>%s</td><td>%s</td></tr>" % (html.escape(f.getName()), f.getEntryPoint()))
    h.append("</table>")
    h.append("<h2>Imports (%d)</h2><ul>" % len(imports))
    for i in sorted(set(imports))[:150]:
        h.append("<li>%s</li>" % html.escape(i))
    h.append("</ul>")
    h.append("<h2>Chaînes (%d)</h2><ul>" % len(strings))
    for s in strings[:150]:
        h.append("<li>%s</li>" % html.escape(s))
    h.append("</ul></body></html>")
    open(path, "w").write("\n".join(h))
    print("[SalomonREV] HTML report written: %s" % path)

run()
