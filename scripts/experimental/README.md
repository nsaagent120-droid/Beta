# Scripts expérimentaux

## `rebuild-salomonrev.sh`

Ce script documente une tentative de reconstruction d'une chaîne Ghidra 12.2
personnalisée. Il est conservé à titre de trace technique et **n'est pas un
build reproductible ni vérifié**.

Points à connaître avant toute utilisation :

- racine configurable via `SALOMONREV_BUILD_DIR` (défaut : `./build`) ;
- nécessite `git`, `curl`, `gh` authentifié, Python 3 et un JDK 25 placé dans
  `$SALOMONREV_BUILD_DIR/tools/jdk-25` ;
- télécharge des sources et JAR depuis plusieurs dépôts tiers, sans la plupart
  du temps de vérification cryptographique ;
- utilise des contournements (stubs, téléchargements `gh api`, shim `javac`)
  qui peuvent casser dès que les branches ou versions des dépôts amont bougent.

Pour un usage sérieux, il faudra le réécrire avec des versions épinglées, des
URLs officielles, des sommes SHA-256 obligatoires et un environnement isolé
(conteneur). En l'état, ne l'exécutez pas sur une machine contenant des
données sensibles.
