#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
# SALOMON REV — Assistant IA local (LLM type Ollama / OpenAI-compatible)
# "Salomon REV — en hommage à la NSA et à l'équipe Ghidra"
# Résume et renomme le code décompilé. Repli heuristique hors-ligne si aucun LLM.
# Config : SALOMON_AI_URL (défaut http://127.0.0.1:11434/v1/chat/completions)
#          SALOMON_AI_MODEL (défaut qwen2.5-coder)  SALOMON_AI_KEY (optionnel)
import argparse, json, os, re, sys, urllib.request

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
    "strcpy": "copy_string_unsafe", "malloc": "alloc_heap", "free": "free_heap",
    "system": "run_shell", "popen": "run_shell_pipe",
}

def parse_functions(src):
    """Extrait (nom, corps) des fonctions d'un fichier C décompilé."""
    funcs = []
    for m in re.finditer(r"^([\w\s\*]+?)\s+(\w+)\s*\([^;]*?\)\s*\{", src, re.M):
        name = m.group(2)
        i, depth, j = m.end() - 1, 0, m.end() - 1
        while j < len(src):
            if src[j] == "{": depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0: break
            j += 1
        funcs.append((name, src[m.start():j+1]))
    return funcs

def heuristics(body):
    """Proposition hors-ligne : renomme selon les API appelées + résumé."""
    hits = sorted({hint for api, hint in API_HINTS.items()
                   if re.search(r"\b" + re.escape(api) + r"\s*\(", body)})
    strings = re.findall(r'"([^"\n]{4,60})"', body)
    calls = sorted(set(re.findall(r"\b([a-zA-Z_]\w{3,})\s*\(", body)))[:12]
    return hits, strings[:5], calls

def llm_chat(prompt, system, timeout=20):
    url = os.environ.get("SALOMON_AI_URL", "http://127.0.0.1:11434/v1/chat/completions")
    model = os.environ.get("SALOMON_AI_MODEL", "qwen2.5-coder")
    body = {"model": model, "temperature": 0.1, "max_tokens": 512,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": prompt}]}
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json",
                                          "Authorization": "Bearer " + os.environ.get("SALOMON_AI_KEY", "local")})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)["choices"][0]["message"]["content"]

def main():
    ap = argparse.ArgumentParser(description="SALOMON REV — assistant IA local")
    ap.add_argument("file", help="fichier C décompilé (ou texte d'analyse)")
    ap.add_argument("--rename", action="store_true", help="proposer des renommages")
    ap.add_argument("--json", help="sortie JSON")
    args = ap.parse_args()
    src = open(args.file, encoding="utf-8", errors="replace").read()
    funcs = parse_functions(src) or [("bloc", src)]
    report = {"tool": "SalomonREV AI", "source": args.file, "mode": None, "functions": []}

    for name, body in funcs:
        hints, strings, calls = heuristics(body)
        entry = {"original": name, "hints": hints, "strings": strings, "calls": calls}
        if args.rename:
            entry["proposed"] = ("fn_" + "_".join(hints[:2]) + "_" + name) if hints else name
        report["functions"].append(entry)

    # tentative LLM (résumé global) — sinon repli
    try:
        excerpt = src[:6000]
        report["summary"] = llm_chat(
            "Résume ce code décompilé en 3 puces : rôle probable, risque sécurité (CWE si possible), "
            "techniques ATT&CK observées. Réponds en français, concis.\n\n" + excerpt,
            "Tu es un analyste reverse engineering expert malware.")
        report["mode"] = "llm"
    except Exception as e:
        report["mode"] = "heuristique (LLM indisponible: %s)" % type(e).__name__
        bullets = []
        for f in report["functions"][:8]:
            if f["hints"]:
                bullets.append(f"{f['original']} → {', '.join(f['hints'])}")
        report["summary"] = ("Résumé heuristique : " + ("; ".join(bullets) or "aucun signal API")) if bullets \
            else "Résumé heuristique : code sans API sensible détectée."

    if args.json:
        json.dump(report, open(args.json, "w"), indent=2, ensure_ascii=False)
    print("=== SALOMON REV — Assistant IA (%s) ===" % report["mode"])
    print(report["summary"])
    if args.rename:
        print("\n-- Renommages proposés --")
        for f in report["functions"]:
            if f.get("proposed") and f["proposed"] != f["original"]:
                print(f"  {f['original']:<24} → {f['proposed']}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
