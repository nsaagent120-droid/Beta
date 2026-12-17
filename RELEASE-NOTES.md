# SALOMON REV 12.2 — « Hommage NSA »

> **Salomon REV — en hommage à la NSA et à l'équipe Ghidra**

SALOMON REV est une édition communautaire de **Ghidra®**, le framework de rétro-ingénierie
de la National Security Agency, enrichie d'une **boîte à outils malware & recherche de
vulnérabilités**. Projet de fan, **non affilié à la NSA**.

## 📦 Contenu de la release

Le **code source complet** (boîte à outils, scripts, script de reconstruction
`rebuild-salomonrev.sh`) est dans ce dépôt. Le **binaire compilé** (466 Mo)
est hébergé sur Google Drive (limite GitHub : pièces jointes > réseau filtré) :

| Fichier | Lien Google Drive |
|---|---|
| `SalomonREV-12.2-HommageNSA-v2.zip.part000` | [télécharger](https://drive.google.com/file/d/1OAaoUAlRqPQI6NuVWR9zlppyeok-3YLa/view) |
| `SalomonREV-12.2-HommageNSA-v2.zip.part001` | [télécharger](https://drive.google.com/file/d/1dAW-UWdbkb5PJS1lAxesOJZOxz8YotA0/view) |
| `SalomonREV-12.2-HommageNSA-v2.zip.part002` | [télécharger](https://drive.google.com/file/d/1kvYUMPMArxMb8TwIkq3QyeLDGi0yubci/view) |
| `SalomonREV-12.2-HommageNSA-v2.zip.part003` | [télécharger](https://drive.google.com/file/d/1jr0SbA2M_mmLknQgh1c_DTId6KUOo-Dj/view) |
| `SalomonREV-12.2-HommageNSA-v2.zip.part004` | [télécharger](https://drive.google.com/file/d/1LyP8mZ__a-eduJ1Fie8Hzw_hdAfF9xy5/view) |
| `LISEZ-MOI-SalomonREV-v2.txt` | [guide](https://drive.google.com/file/d/1XVwPAZQwEL7FoMp6RWov1eFi5fpvWp0m/view) |

Réassemblage : `cat SalomonREV-12.2-HommageNSA-v2.zip.part* > SalomonREV.zip`

## 🚀 Installation rapide (Linux x86_64)

```bash
unzip SalomonREV-12.2-HommageNSA-v2.zip
chmod +x "ghidra_12.2_Hommage NSA/support/"* "ghidra_12.2_Hommage NSA/ghidraRun"
export LANG=C.UTF-8 LC_ALL=C.UTF-8
./ghidra_12.2_Hommage\ NSA/ghidraRun        # interface graphique (thème sombre)
```

Prérequis : **JDK 21+** (Java non fourni).

## 🛠️ Boîte à outils SalomonREV (nouveau)

```bash
# triage malware complet : YARA + IOCs + analyse Ghidra + rapport HTML
./SalomonREV-Toolkit/salomon_batch.sh ./echantillons ./rapport

# scanner YARA + extraction d'IOCs (moteur intégré si pas yara-python)
python3 SalomonREV-Toolkit/salomon_yara.py mon_echantillon

# analyse profonde via PyGhidra (pip install pyghidra requis)
python3 SalomonREV-Toolkit/salomon_pyghidra_run.py mon_binaire

# assistant IA local (Ollama) avec repli heuristique
python3 SalomonREV-Toolkit/salomon_ai.py code_decompile.c --rename

# solveur z3 : clés XOR, prédicats opaques
python3 SalomonREV-Toolkit/salomon_z3.py --demo
```

- **12 règles YARA** : UPX, rançongiciels, injection, anti-debug, Cobalt Strike,
  keylogger, exfil C2, shellcode, ELF suspect, PowerShell encodé, EICAR…
- **Scan CWE** : CWE-120/190/78/89/416/787/327/259…
- **6 scripts Ghidra** : Triage, VulnScan, HtmlReport, Deobfuscate, Yara, AI
- **IA** : résumé/renommage via LLM local (rien ne sort de la machine) + repli heuristique

## 🧪 Validation

Testé de bout en bout : import + analyse + désassemblage + décompilation +
scripts sur ELF réel (7 règles YARA avec offsets, findings CWE exacts,
rapports HTML). Voir `test-samples/` pour reproduire.

## ⚖️ Licence & attribution

- **Apache License 2.0** (voir `LICENSE.txt` / `NOTICE.txt`).
- **Basé sur Ghidra®** (National Security Agency). Ghidra est une marque du
  gouvernement des États-Unis. **Hommage de fan, sans affiliation officielle.**
