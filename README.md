# SALOMON REV

> **Salomon REV — en hommage à la NSA et à l'équipe Ghidra**

Édition communautaire de **Ghidra®** (framework de rétro-ingénierie de la NSA),
enrichie d'une boîte à outils **malware & recherche de vulnérabilités**.
Hommage de fan — non affilié à la NSA. Licence **Apache 2.0**.

## 🚀 Téléchargement

👉 **[Release SalomonREV-12.2-HommageNSA](../../releases/tag/SalomonREV-12.2-HommageNSA)**
(binaire Linux x86_64 + guide d'installation, hébergé sur Google Drive)

## 🛠️ Contenu

- `SalomonREV-Toolkit/` — pipeline malware (`salomon_batch.sh`), scanner YARA+IOC
  (moteur intégré), assistant IA local (Ollama + repli heuristique), solveur z3,
  driver PyGhidra, pack de 12 règles YARA
- `SalomonREV-Toolkit/ghidra_scripts/` — 6 scripts Ghidra (Triage, VulnScan CWE,
  Rapport HTML, Déobfuscation, YARA, IA)
- `rebuild-salomonrev.sh` — reconstruction complète de l'outilchain
- `test-samples/` — échantillon bénin de démonstration

## ⚖️ Licence & attribution

Basé sur Ghidra® (National Security Agency) — Apache License 2.0.
Ghidra est une marque du gouvernement des États-Unis.
