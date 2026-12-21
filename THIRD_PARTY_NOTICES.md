# Notices tierces

SALOMON REV est publié sous licence **Apache License 2.0** (voir `LICENSE`).
Les composants suivants conservent leurs licences et attributions d'origine.

## Ghidra

- **Projet** : Ghidra — National Security Agency (NSA)
- **Source** : https://github.com/NationalSecurityAgency/ghidra
- **Licence** : Apache License 2.0
- **Utilisation** : scripts d'extension et documentation de reconstruction
  d'une version personnalisée de Ghidra.
- **Marque** : Ghidra et les logos associés appartiennent à leurs détenteurs
  respectifs. SALOMON REV est un projet de fan indépendant, non affilié à la
  NSA ni au projet Ghidra.

Toute redistribution d'un binaire Ghidra modifié doit conserver la licence
Apache 2.0, les avis `NOTICE`/`LICENSE` de Ghidra et les notices des
dépendances embarquées, et indiquer clairement les modifications effectuées.

## Composants optionnels (non embarqués dans ce dépôt)

Les scripts Python peuvent s'appuyer, s'ils sont installés par l'utilisateur,
sur des outils tiers tels que `yara-python`, `z3-solver`, `pyghidra`, Jython,
OpenJDK ou un serveur LLM local compatible Ollama. Ils ne sont pas redistribués
dans ce dépôt et restent soumis à leurs licences respectives.

## Archive binaire externe

Une archive binaire compilée peut être hébergée hors de ce dépôt (voir
`docs/BINARY-DOWNLOAD.md`). Elle doit contenir ses propres fichiers de licence
et notices ; leur absence éventuelle ne doit pas être interprétée comme une
autorisation de redistribution.
