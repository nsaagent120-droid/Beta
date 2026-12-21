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
# SalomonREV - Deobfuscation Helper: XOR bruteforce on selection/data
# Tries single-byte XOR keys and reports printable hits.
# @category SalomonREV.Deobf
def run():
    prog = currentProgram
    mem = prog.getMemory()
    start = currentSelection.getMinAddress() if currentSelection else None
    if start is None:
        print("[SalomonREV] select a byte range first"); return
    end = currentSelection.getMaxAddress()
    data = bytearray()
    a = start
    while a.compareTo(end) <= 0 and len(data) < 4096:
        data.append(mem.getByte(a) & 0xff); a = a.add(1)
    hits = []
    for key in range(1, 256):
        dec = "".join(chr((b if isinstance(b, int) else ord(b)) ^ key) for b in data)
        printable = sum(1 for c in dec if 32 <= ord(c) < 127 or ord(c) in (9,10,13))
        ratio = printable / float(len(dec))
        if ratio > 0.85:
            hits.append((key, ratio, dec[:80]))
    hits.sort(key=lambda x: -x[1])
    for key, ratio, sample in hits[:5]:
        print("[SalomonREV] key=0x%02x printable=%.0f%% sample=%r" % (key, ratio*100, sample))
    if not hits:
        print("[SalomonREV] no single-byte XOR key found")

run()
