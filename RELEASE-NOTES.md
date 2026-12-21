# SALOMON REV 12.2.1

> **Projet communautaire indépendant, non affilié à la NSA ni au projet
> Ghidra.** Cette version est une régularisation du dépôt `Beta` : le code
> source complet est désormais sur `main`, la licence et la documentation
> sont cohérentes, et des tests/CI encadrent les évolutions.

## Changements

- **Code source sur `main`** : `main` pointe sur le contenu complet du
  toolkit et des scripts Ghidra (auparavant dispersé sur une branche
  `arena/...`), avec un historique linéaire conservé.
- **Licence unifiée** : `LICENSE` remplacé par Apache License 2.0, ajout de
  `NOTICE` (attribution NSA/Ghidra, non-affiliation) et de
  `THIRD_PARTY_NOTICES.md`. En-têtes `SPDX-License-Identifier: Apache-2.0`
  ajoutés aux sources.
- **Dépôt allégé et réorganisé** : logo optimisé en PNG 256×256 (14 Ko)
  dans `docs/assets/` ; script de reconstruction déplacé vers
  `scripts/experimental/` et documenté comme expérimental.
- **Documentation** : README réécrit (contenu, démarrage rapide, limites,
  sécurité), page `docs/BINARY-DOWNLOAD.md` pour l'archive externe et
  `scripts/experimental/README.md` pour les limites du rebuild.
- **Chemins configurés** : suppression des chemins absolus codés en dur ;
  `SALOMONREV_BUILD_DIR`, `SALOMONREV_HOME`, `SALOMON_RULES` et
  `SALOMON_REPORT_DIR` permettent de configurer les emplacements.
- **Robustesse du pipeline** : `salomon_batch.sh` gère correctement un
  dossier d'échantillons vide (`nullglob`) et ne passe plus de motif
  littéral vide à l'agrégateur HTML.
- **Tests et CI** : ajout de `tests/test_toolkit.py` (structure, licence,
  compilation, syntaxe Bash, YARA, z3, IA de repli, pipeline HTML) et des
  workflows GitHub Actions `quality` et `release`.

## Contenu de la release

| Asset | Taille | SHA-256 |
|---|---:|---|
| `SalomonREV-12.2.1-source.zip` | 79 351 octets | `2f05e5871f87594a7c9123fba1074bda8230da89c93151d589c88b90010d8f45` |
| `SalomonREV-12.2-HommageNSA-v2.zip` | 466 363 962 octets | `3914c07b7ca2599162852e18cdb096d15e7126e58cb7564f2cd3f661a6207c32` |
| `SHA256SUMS` | — | vérifie les deux archives ci-dessus |

Le fichier `SHA256SUMS` est mis à jour par le workflow `binary-release` à
partir des empreintes calculées sur l'archive source et sur le binaire.

### Binaire compilé ajouté et vérifié

L'archive binaire historique (`SalomonREV-12.2-HommageNSA-v2.zip`, 466 Mo)
a été téléchargée depuis les 5 parties Google Drive, réassemblée, puis
publiée comme asset de cette release. Elle contient la distribution Ghidra
12.2 personnalisée, `LICENSE`, `licenses/`, PyGhidra/Jython et le
`SalomonREV-Toolkit` historique.

Contrôles réalisés le 21 décembre 2026 :

- SHA-256 des 5 parties et de l'archive réassemblée vérifiés ;
- `unzip -t` : aucune erreur sur 4 338 entrées ;
- extraction : 736 Mio, permissions d'exécution présentes ;
- `support/analyzeHeadless` avec OpenJDK 25 : import et analyse de
  `test-samples/suspicious_demo.elf` réussis ;
- pipeline PyGhidra hors-ligne : Triage (entropie/chaînes), VulnScan
  (CWE-120 et CWE-78), YARA (7 règles), IA heuristique (3 fonctions) et
  rapport HTML générés ;
- pipeline `salomon_batch.sh` historique : JSON YARA/IOC et rapport HTML
  consolidé générés.

Prérequis et installation détaillée : [`docs/BINARY-DOWNLOAD.md`](docs/BINARY-DOWNLOAD.md).
Le `SalomonREV-Toolkit` embarqué dans l'archive correspond à l'état
historique du 17 décembre 2026 ; les corrections de ce dépôt sont sur `main`.

## Validation

Contrôles exécutés localement et dans la CI :

- compilation de toutes les sources Python (`compileall`) ;
- vérification syntaxique des scripts Bash (`bash -n`) ;
- compilation des 12 règles YARA et détection de 7 règles sur
  `test-samples/suspicious_demo.elf` ;
- exécution de `salomon_z3.py --demo` ;
- repli heuristique de l'assistant IA sans serveur LLM ;
- pipeline `salomon_batch.sh` avec génération des JSON et du rapport HTML,
  y compris sur dossier vide.

## Notes de mise à jour

- Remplacer les références éventuelles à `LICENSE.txt` / `NOTICE.txt` par
  `LICENSE` et `NOTICE` à la racine.
- Le script de reconstruction se trouve désormais dans
  `scripts/experimental/rebuild-salomonrev.sh` et reste expérimental.
- Le logo est dans `docs/assets/salomonrev-logo.png`.
