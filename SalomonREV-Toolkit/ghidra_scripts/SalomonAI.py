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
# SalomonREV - Assistant IA : renommage heuristique + résumé LLM local
# Renomme les fonctions anonymes selon les API utilisées, pose des résumés.
# Si $SALOMON_AI_URL est défini (ex: http://127.0.0.1:11434/v1/chat/completions),
# interroge le LLM local pour un résumé global ; sinon mode heuristique pur.
# "Salomon REV — en hommage à la NSA et à l'équipe Ghidra"
# @category SalomonREV.AI
import os, re, json
import json as _json_for_fallback  # printjson_fallback
try:
    printjson
except NameError:
    def printjson(o):
        print(_json_for_fallback.dumps(o, ensure_ascii=False))


API_HINTS = {
    "VirtualAlloc": "alloc_memory", "WriteProcessMemory": "write_process_memory",
    "CreateRemoteThread": "remote_thread", "LoadLibrary": "load_library",
    "GetProcAddress": "resolve_api", "WinExec": "exec_command",
    "ShellExecute": "shell_execute", "URLDownloadToFile": "download_file",
    "InternetOpen": "net_open", "connect": "net_connect", "send": "net_send",
    "recv": "net_recv", "socket": "net_socket", "CreateFile": "file_open",
    "WriteFile": "file_write", "ReadFile": "file_read", "RegSetValue": "reg_write",
    "CryptEncrypt": "crypt_encrypt", "GetAsyncKeyState": "keylog_poll",
    "SetWindowsHookEx": "hook_install", "IsDebuggerPresent": "anti_debug",
    "execve": "exec_binary", "ptrace": "anti_debug_ptrace", "mmap": "mem_map",
    "strcpy": "copy_string_unsafe", "system": "run_shell", "malloc": "alloc_heap",
}

def heuristics(func):
    hints = []
    called = func.getCalledFunctions(None)
    names = []
    if called is not None:
        for c in called:
            names.append(c.getName())
    for n in names:
        for api, hint in API_HINTS.items():
            if api.lower() == n.lower() and hint not in hints:
                hints.append(hint)
    # chaînes référencées
    strings = []
    try:
        from ghidra.program.model.data import StringDataTypeInstance
        listing = currentProgram.getListing()
        refs = getReferencesTo(func.getEntryPoint())
        # pas de refs vers l'entrée : on regarde les références FAITES par la fonction
    except:
        pass
    for addr in func.getBody().getAddresses(True):
        try:
            d = currentProgram.getListing().getDataAt(addr)
            if d is not None and d.hasStringValue():
                v = str(d.getValue())
                if 4 <= len(v) <= 60 and len(strings) < 3:
                    strings.append(v)
        except:
            pass
    return hints, strings, names

def try_llm_summary(text):
    url = os.environ.get("SALOMON_AI_URL")
    if not url:
        return None
    try:
        from java.net import URL, HttpURLConnection
        from java.io import BufferedReader, InputStreamReader, OutputStreamWriter
        payload = json.dumps({
            "model": os.environ.get("SALOMON_AI_MODEL", "qwen2.5-coder"),
            "messages": [
                {"role": "system", "content": "Tu es un analyste reverse engineering malware."},
                {"role": "user", "content": "Resume en 3 puces (role, risque CWE, techniques ATT&CK):\n" + text[:4000]}],
            "max_tokens": 300})
        conn = URL(url).openConnection()
        conn.setConnectTimeout(3000)
        conn.setReadTimeout(15000)
        conn.setRequestMethod("POST")
        conn.setRequestProperty("Content-Type", "application/json")
        conn.setDoOutput(True)
        w = OutputStreamWriter(conn.getOutputStream())
        w.write(payload); w.flush(); w.close()
        rd = BufferedReader(InputStreamReader(conn.getInputStream()))
        out = ""
        line = rd.readLine()
        while line is not None:
            out += line
            line = rd.readLine()
        rd.close()
        return json.loads(out)["choices"][0]["message"]["content"]
    except Exception as e:
        print("[SalomonREV] LLM indisponible (%s) — mode heuristique" % str(e))
        return None

def run():
    prog = currentProgram
    fm = prog.getFunctionManager()
    renamed = 0
    summary_lines = []
    funcs = fm.getFunctions(True)
    for func in funcs:
        name = func.getName()
        hints, strings, calls = heuristics(func)
        if hints and re.match(r"^(sub_|FUN_|LAB_|thunk_)", name):
            new = "fn_" + "_".join(hints[:2]) + "_" + name
            try:
                func.setName(new, ghidra.program.model.symbol.SourceType.ANALYSIS)
                renamed += 1
                name = new
            except:
                pass
        if hints:
            line = "%s : %s" % (name, ", ".join(hints[:4]))
            if strings:
                line += " | chaines: " + "; ".join(strings)
            summary_lines.append(line)
            try:
                from ghidra.program.model.listing import CodeUnit
                func.setComment("SalomonREV: " + ", ".join(hints[:4]))
            except:
                pass

    report = {"tool": "SalomonREV AI", "program": prog.getName(),
              "renamed": renamed, "flagged": len(summary_lines)}
    printjson(report)
    for l in summary_lines[:40]:
        print("  " + l)

    llm = try_llm_summary("\n".join(summary_lines))
    if llm:
        print("[SalomonREV] resume LLM :\n" + llm)
        report["llm_summary"] = llm
    outdir = os.environ.get("SALOMON_REPORT_DIR")
    if outdir:
        p = os.path.join(outdir, "ai-%s.json" % prog.getName().replace("/", "_"))
        open(p, "w").write(json.dumps(report))
    print("[SalomonREV] IA: %d fonction(s) renommee(s), %d analysee(s)" % (renamed, len(summary_lines)))

run()
