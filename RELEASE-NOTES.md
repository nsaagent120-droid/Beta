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

- `SalomonREV-12.2.1-source.zip` : archive complète des sources du tag.
- `SHA256SUMS` : empreinte SHA-256 de l'archive source.

**Aucun binaire compilé n'est attaché à cette release.** L'archive binaire
historique (`SalomonREV-12.2-HommageNSA-v2.zip.part000` à `part004`) reste
hébergée sur Google Drive et ne dispose pas d'empreinte SHA-256 publiée à ce
jour. Voir [`docs/BINARY-DOWNLOAD.md`](docs/BINARY-DOWNLOAD.md). Pour une
publication vérifiable, il faudra reconstruire le binaire, l'attacher à une
release GitHub (ou publier une URL avec `SHA256SUMS`) et indiquer les
modifications apportées à Ghidra.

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
