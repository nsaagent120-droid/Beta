
import json as _json_for_fallback  # printjson_fallback
try:
    printjson
except NameError:
    def printjson(o):
        print(_json_for_fallback.dumps(o, ensure_ascii=False))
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
# SalomonREV - CWE Vulnerability Pattern Scanner (Ghidra headless/PyGhidra)
# Scans for dangerous API patterns mapped to CWE classes.
# @category SalomonREV.Vuln
PATTERNS = [
    ("CWE-120", ["strcpy","strcat","sprintf","gets","scanf"], "Buffer copy without size check"),
    ("CWE-190", ["malloc","alloca"], "Integer overflow risk in allocation sizing"),
    ("CWE-78",  ["system","popen","execv","execl","ShellExecute"], "OS command injection sink"),
    ("CWE-89",  ["sqlite3_exec","mysql_query","PQexec"], "SQL injection sink"),
    ("CWE-416", ["free","realloc"], "Use-after-free review zone"),
    ("CWE-787", ["memcpy","memmove","read","recv"], "Out-of-bounds write review zone"),
    ("CWE-327", ["MD5","SHA1","RC4","rand"], "Weak crypto usage"),
    ("CWE-259", ["getenv","_getenv"], "Hardcoded credential / env trust"),
]

def run():
    prog = currentProgram
    st = prog.getSymbolTable()
    report = {"tool": "SalomonREV VulnScan", "program": prog.getName(), "findings": []}
    for cwe, apis, desc in PATTERNS:
        for api in apis:
            it = st.getSymbolIterator(api, True)
            while it.hasNext():
                s = it.next()
                report["findings"].append({
                    "cwe": cwe, "api": api, "desc": desc,
                    "address": str(s.getAddress())})
                break
    printjson(report)
    print("[SalomonREV] vuln scan complete: %d findings" % len(report["findings"]))

run()
