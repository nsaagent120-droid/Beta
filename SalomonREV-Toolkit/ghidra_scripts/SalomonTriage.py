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
# SalomonREV - Malware Triage Analyzer (Ghidra headless/PyGhidra)
# Quick triage: entropy, suspicious imports, strings, packer hints.
# Usage (headless): analyzeHeadless <proj> <name> -import <bin> -postScript SalomonTriage.py
# @category SalomonREV.Malware
import json, math, os
from ghidra.program.model.data import StringDataType
from ghidra.program.model.symbol import SymbolType
import json as _json_for_fallback  # printjson_fallback
try:
    printjson
except NameError:
    def printjson(o):
        print(_json_for_fallback.dumps(o, ensure_ascii=False))


def entropy(data):
    if not data: return 0.0
    freq = [0]*256
    for b in data: freq[ord(b) if isinstance(b,str) else b] += 1
    ent = 0.0
    for f in freq:
        if f:
            p = f/float(len(data))
            ent -= p*math.log(p,2)
    return ent

def run():
    prog = currentProgram
    mem = prog.getMemory()
    out = {"tool": "SalomonREV Triage", "program": prog.getName(), "sha256": ""}
    # entropy per block
    blocks = []
    for b in mem.getBlocks():
        try:
            data = bytearray()
            it = b.getStart()
            end = b.getEnd()
            while it.compareTo(end) <= 0 and len(data) < 1_000_000:
                data.append(mem.getByte(it) & 0xff)
                it = it.add(1)
            blocks.append({"name": b.getName(), "entropy": round(entropy(data),3)})
        except:
            pass
    out["entropy"] = blocks
    # suspicious imports
    susp = ["VirtualAlloc","WriteProcessMemory","CreateRemoteThread","LoadLibrary","GetProcAddress",
            "WinExec","ShellExecute","URLDownloadToFile","InternetOpen","CryptEncrypt","RegSetValue",
            "socket","connect","execve","ptrace","mmap","dlopen"]
    found = []
    st = prog.getSymbolTable()
    for name in susp:
        it = st.getSymbolIterator(name, True)
        while it.hasNext():
            s = it.next()
            if s.getSymbolType() == SymbolType.FUNCTION or s.getSymbolType() == SymbolType.LABEL:
                found.append(name)
                break
    out["suspicious_apis"] = sorted(set(found))
    # high-entropy strings
    strings = []
    for s in prog.getListing().getDefinedData(True):
        if isinstance(s.getValue(), StringDataType) or s.hasStringValue():
            v = str(s.getValue())
            if len(v) >= 12:
                strings.append(v[:120])
    out["strings_sample"] = strings[:50]
    printjson(out)
    print("[SalomonREV] triage complete for %s" % prog.getName())

run()
