#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: Apache-2.0
# SALOMON REV — Driver headless PyGhidra (CPython 3)
# "Salomon REV — en hommage à la NSA et à l'équipe Ghidra"
# Exécute les scripts SalomonREV sur des échantillons VIA PyGhidra
# (import + analyse + scripts, sans passer par analyzeHeadless).
# Prérequis : pip install --no-index -f <Ghidra>/Ghidra/Features/PyGhidra/pypkg/dist pyghidra
# Usage : python3 salomon_pyghidra_run.py <binaire> [<binaire>...]
import os, sys, glob

def find_dist():
    env = os.environ.get("SALOMONREV_HOME")
    if env: return env
    here = os.path.dirname(os.path.abspath(__file__))
    parent = os.path.dirname(here)
    for c in (os.path.join(here, "ghidra_12.2_Hommage NSA"),
              os.path.join(parent, "salomonrev-dist", "ghidra_12.2_Hommage NSA"),
              os.path.join(parent, "dist", "ghidra_12.2_Hommage NSA")):
        if os.path.isdir(c): return c
    return None

def main():
    samples = sys.argv[1:]
    if not samples:
        print("usage: salomon_pyghidra_run.py <binaire> [...]"); return 1
    dist = find_dist()
    if not dist:
        print("[SalomonREV] distribution introuvable (SALOMONREV_HOME)"); return 1
    os.environ.setdefault("GHIDRA_INSTALL_DIR", dist)
    os.environ.setdefault("LANG", "C.UTF-8")

    import pyghidra
    print("[SalomonREV] démarrage PyGhidra (installation: %s)" % dist)
    pyghidra.start()

    scripts_dir = os.path.join(dist, "Ghidra", "Features", "Base", "ghidra_scripts", "salomonrev")
    scripts = [os.path.join(scripts_dir, s) for s in
               ("SalomonTriage.py", "SalomonVulnScan.py", "SalomonYara.py",
                "SalomonAI.py", "SalomonHtmlReport.py")]
    scripts = [s for s in scripts if os.path.exists(s)]

    proj = os.environ.get("SALOMON_PROJECT", "/tmp/salomonrev-projects")
    for sample in samples:
        print("\n=== [SalomonREV] échantillon : %s ===" % sample)
        for i, s in enumerate(scripts):
            try:
                print("---- script %s ----" % os.path.basename(s))
                pyghidra.run_script(sample, s,
                                    project_location=proj,
                                    project_name="SalomonREV",
                                    analyze=(i == 0))
            except Exception as e:
                print("[SalomonREV] script %s en erreur: %s" % (os.path.basename(s), e))
    print("\n[SALOMON REV] pipeline PyGhidra terminée")
    return 0

if __name__ == "__main__":
    sys.exit(main())
