# SALOMON REV 12.2.1 — Téléchargement du binaire

> **Archive binaire publiée et vérifiée.** L'archive compilée historique est
> désormais attachée à la release GitHub
> [`SalomonREV-12.2.1`](https://github.com/nsaagent120-droid/Beta/releases/tag/SalomonREV-12.2.1)
> avec son empreinte SHA-256.

## Archive vérifiée (recommandée)

- **Fichier** : `SalomonREV-12.2-HommageNSA-v2.zip`
- **Taille** : 466 363 962 octets (444,8 Mio)
- **SHA-256** :

```text
3914c07b7ca2599162852e18cdb096d15e7126e58cb7564f2cd3f661a6207c32  SalomonREV-12.2-HommageNSA-v2.zip
```

- **Contenu** : distribution Ghidra 12.2 personnalisée
  (`ghidra_12.2_Hommage NSA/`) avec `LICENSE`, le dossier `licenses/`,
  l'extension Jython, le driver PyGhidra et le `SalomonREV-Toolkit` historique.
- **Prérequis** : Linux x86_64, JDK 25 (`application.java.min=25`), Bash.
  Le JDK n'est pas fourni dans l'archive.

### Installation

```bash
# 1. Vérifier l'empreinte avant de décompresser
sha256sum SalomonREV-12.2-HommageNSA-v2.zip

# 2. Extraire
unzip SalomonREV-12.2-HommageNSA-v2.zip

# 3. Lancer l'interface Ghidra
cd "ghidra_12.2_Hommage NSA"
export LANG=C.UTF-8 LC_ALL=C.UTF-8
./ghidraRun
```

Les scripts Python Ghidra nécessitent PyGhidra. Les wheels hors-ligne sont
fournies dans l'archive :

```bash
python3 -m venv .venv-pyghidra
.venv-pyghidra/bin/pip install --no-index \
  -f "ghidra_12.2_Hommage NSA/Ghidra/Features/PyGhidra/pypkg/dist" pyghidra

export LANG=C.UTF-8 LC_ALL=C.UTF-8
export SALOMONREV_HOME="$PWD/ghidra_12.2_Hommage NSA"
export SALOMON_RULES="$PWD/ghidra_12.2_Hommage NSA/SalomonREV-Toolkit/rules/salomonrev-rules.yar"
.venv-pyghidra/bin/python \
  "ghidra_12.2_Hommage NSA/SalomonREV-Toolkit/salomon_pyghidra_run.py" mon_binaire
```

## Contrôles effectués sur cette archive

- Réassemblage des 5 parties Google Drive : 466 363 962 octets.
- `unzip -t` : aucune erreur (4 338 entrées).
- Extraction : 736 Mio ; `ghidraRun`, `support/analyzeHeadless`,
  `support/launch.sh` et `SalomonREV-Toolkit/salomon_batch.sh` exécutables.
- `support/analyzeHeadless` avec OpenJDK 25 : import et analyse de
  `test-samples/suspicious_demo.elf` réussis.
- Pipeline PyGhidra sur le même ELF avec PyGhidra installé hors-ligne depuis
  l'archive : Triage (entropie + chaînes), VulnScan (CWE-120 et CWE-78),
  YARA (7 règles déclenchées avec `SALOMON_RULES`), assistant IA en repli
  heuristique (3 fonctions analysées) et rapport HTML générés.
- Pipeline batch historique sur `test-samples/` : JSON YARA/IOC et rapport
  HTML consolidé générés.

### Limites de l'archive historique

- L'archive est le build historique du 17 décembre 2026 ; le
  `SalomonREV-Toolkit` qu'elle embarque correspond à cet état. Les corrections
  de documentation, de licence et de scripts se trouvent sur `main` dans ce
  dépôt.
- Le script `SalomonYara.py` intégré cherche par défaut
  `salomonrev-rules.yar` dans le dossier courant : définissez
  `SALOMON_RULES` (comme ci-dessus) ou copiez les règles à côté du lancement.
- L'archive contient `LICENSE` (Apache 2.0) et `licenses/` pour les
  composants tiers, mais pas de fichier `NOTICE` séparé. Les attributions et
  la mention de non-affiliation du dépôt (`NOTICE`,
  `THIRD_PARTY_NOTICES.md`) s'appliquent à la redistribution.
- Vérifiez toujours le SHA-256 avant utilisation et n'exécutez l'archive que
  dans un environnement de confiance.

## Archive historique Google Drive (secours)

Les liens d'origine restent disponibles chez l'hébergeur externe, sans
garantie de disponibilité. Leurs empreintes SHA-256 sont fournies pour
contrôle :

| Fichier | SHA-256 |
|---|---|
| `SalomonREV-12.2-HommageNSA-v2.zip.part000` | `14b004176d8dd9c80328a76ffe6a9c14401f075cfb50bd01a91229db285d7f38` |
| `...zip.part001` | `f1980ea861eb48c962dcde444701f9b319b6ee76e65d3a60df143791a7b913ce` |
| `...zip.part002` | `8df1c51cb3a7be325bfccf44a3c30febd755d6bebbc329f6d98d5e8129ec3798` |
| `...zip.part003` | `04a2b65eb3adee41f1aabdbfbb7383b4fc7c05af738e42421fc01679bcf74961` |
| `...zip.part004` | `42246bb9b21d8619a0c405285c3f238b884dc790506585dee0b6bc305d86adc5` |

Liens d'origine : [part000](https://drive.google.com/file/d/1OAaoUAlRqPQI6NuVWR9zlppyeok-3YLa/view),
[part001](https://drive.google.com/file/d/1dAW-UWdbkb5PJS1lAxesOJZOxz8YotA0/view),
[part002](https://drive.google.com/file/d/1kvYUMPMArxMb8TwIkq3QyeLDGi0yubci/view),
[part003](https://drive.google.com/file/d/1jr0SbA2M_mmLknQgh1c_DTId6KUOo-Dj/view),
[part004](https://drive.google.com/file/d/1LyP8mZ__a-eduJ1Fie8Hzw_hdAfF9xy5/view).
