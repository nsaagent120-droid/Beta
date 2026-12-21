# SALOMON REV

![Logo SALOMON REV](docs/assets/salomonrev-logo.png)

**Boîte à outils de triage malware, de recherche de vulnérabilités et
d'analyse assistée pour la rétro-ingénierie**, accompagnée de scripts
d'extension pour Ghidra 12.2.

> **Projet communautaire indépendant.** SALOMON REV n'est affilié ni à la
> National Security Agency (NSA), ni au projet Ghidra, ni sponsorisé ou
> approuvé par un organisme gouvernemental. Le nom « Ghidra » est utilisé
> uniquement pour désigner le logiciel amont.

## État de la release

- **Dernière release** :
  [SalomonREV-12.2.1](https://github.com/nsaagent120-droid/Beta/releases/tag/SalomonREV-12.2.1)
  — archive source `.zip`, **binaire compilé**
  `SalomonREV-12.2-HommageNSA-v2.zip` (466 363 962 octets) et fichier
  `SHA256SUMS` vérifié.
- **Binaire compilé** : il n'est pas versionné dans Git mais attaché à la
  release GitHub. SHA-256 :

  ```text
  3914c07b7ca2599162852e18cdb096d15e7126e58cb7564f2cd3f661a6207c32  SalomonREV-12.2-HommageNSA-v2.zip
  ```

  Voir [`docs/BINARY-DOWNLOAD.md`](docs/BINARY-DOWNLOAD.md) pour
  l'installation, les prérequis (JDK 25) et les contrôles effectués.
- Une ancienne release (`SalomonREV-12.2-HommageNSA`) reste visible dans
  l'historique GitHub ; ses liens Google Drive sont conservés dans
  `docs/BINARY-DOWNLOAD.md`.

## Contenu du dépôt

```text
.
├── SalomonREV-Toolkit/           # Toolkit Python/Bash et scripts Ghidra
│   ├── salomon_batch.sh          # Pipeline : YARA/IOC + rapport HTML
│   ├── salomon_yara.py           # Scanner YARA + extraction d'IOCs
│   ├── salomon_report.py         # Agrégateur de rapports HTML
│   ├── salomon_ai.py             # Assistant IA local (repli heuristique)
│   ├── salomon_z3.py             # Démonstrations de déobfuscation avec z3
│   ├── salomon_pyghidra_run.py   # Analyse profonde via PyGhidra (optionnel)
│   ├── ghidra_scripts/           # 6 scripts Ghidra (Triage, CWE, HTML, etc.)
│   └── rules/                    # 12 règles YARA commentées
├── test-samples/                 # Échantillon synthétique bénin + source C
├── docs/                         # Téléchargement binaire et logo optimisé
├── scripts/experimental/         # Reconstruction expérimentale (non fiable)
├── tests/                        # Tests automatisés pytest
├── .github/workflows/            # CI qualité et publication de release
├── LICENSE                       # Apache License 2.0
├── NOTICE                        # Attribution et non-affiliation
└── THIRD_PARTY_NOTICES.md        # Notices des composants tiers
```

## Démarrage rapide

Prérequis : Python 3.9+ et Bash. Les dépendances optionnelles sont
`yara-python` (sinon un moteur YARA intégré limité est utilisé),
`z3-solver` (pour `salomon_z3.py`), `pyghidra` (analyse profonde) et un
serveur LLM local compatible OpenAI/Ollama (pour l'assistant IA).

```bash
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install pytest yara-python z3-solver

# Pipeline complet sur l'échantillon de démonstration
./SalomonREV-Toolkit/salomon_batch.sh test-samples /tmp/salomonrev-out

# Scanner YARA + IOCs
python3 SalomonREV-Toolkit/salomon_yara.py test-samples/suspicious_demo.elf

# Démonstrations z3
python3 SalomonREV-Toolkit/salomon_z3.py --demo

# Assistant IA : LLM local si disponible, sinon repli heuristique
python3 SalomonREV-Toolkit/salomon_ai.py test-samples/suspicious_demo.c --rename
```

Le pipeline écrit les résultats JSON et le rapport consolidé
`SALOMONREV-rapport-consolide.html` dans le dossier de sortie. Si
`SALOMONREV_HOME` pointe vers une distribution Ghidra et que `pyghidra` est
installé, le pipeline lance aussi l'analyse profonde ; sinon il s'arrête au
triage YARA/IOC.

### Tests et CI

```bash
python3 -m compileall -q SalomonREV-Toolkit tests
find SalomonREV-Toolkit scripts -name '*.sh' -print0 | xargs -0 -n1 bash -n
python3 -m pytest -q
```

Le workflow `quality` exécute ces vérifications sur chaque push et pull
request. Le workflow `release`, déclenché par un tag `SalomonREV-*`, rejoue
les contrôles puis publie l'archive source et `SHA256SUMS` dans la release.
Le workflow `binary-release` (déclenchement manuel ou tag
`binary-publish-*`) re-télécharge, vérifie par SHA-256 et publie l'archive
binaire historique dans la release, puis met à jour `SHA256SUMS` et les
notes de release.

## Limites et précautions

- **Outils heuristiques** : les règles YARA, patterns CWE et renommages
  automatiques produisent des indices, pas un verdict. Les faux positifs et
  faux négatifs sont possibles ; toute conclusion doit être vérifiée.
- **Échantillon de test** : `test-samples/suspicious_demo.elf` est un binaire
  synthétique contenant des chaînes de test (aucun code malveillant réel).
- **Assistant IA** : par défaut il interroge `http://127.0.0.1:11434`. Si
  `SALOMON_AI_URL` pointe ailleurs, des extraits de code décompilé sont
  envoyés à cette adresse ; n'y placez jamais de secrets.
- **Binaire compilé vérifié** : l'archive jointe à la release a été
  réassemblée depuis les 5 parties Google Drive, contrôlée (`unzip -t`,
  SHA-256) et testée avec OpenJDK 25 : import/analyse headless de
  `test-samples/suspicious_demo.elf`, scripts Triage/VulnScan/YARA/IA/HTML via
  PyGhidra et pipeline batch. Vérifiez toujours son empreinte avant usage ;
  voir `docs/BINARY-DOWNLOAD.md`.
- **Script de reconstruction expérimental** :
  `scripts/experimental/rebuild-salomonrev.sh` télécharge des sources et
  dépendances tierces, sans vérification cryptographique systématique, et
  n'est pas reproductible en l'état. Voir `scripts/experimental/README.md`.
- **Usage légal** : n'analysez que des fichiers et systèmes pour lesquels
  vous disposez d'une autorisation explicite.

## Licence et attribution

SALOMON REV est distribué sous **Apache License 2.0** (voir `LICENSE`).
Les attributions et la mention de non-affiliation figurent dans `NOTICE`, et
les composants tiers dans `THIRD_PARTY_NOTICES.md`. Les scripts et
documentation liés à Ghidra conservent l'attribution à la National Security
Agency (NSA) et le texte de la licence Apache 2.0. Toute redistribution d'un
binaire compilé doit conserver ces notices et indiquer clairement les
modifications.
