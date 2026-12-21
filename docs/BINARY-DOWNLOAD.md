# SALOMON REV 12.2.1 — Téléchargement du binaire externe

> **Avertissement** : le code source de SALOMON REV est dans ce dépôt. Le
> binaire compilé n'est pas stocké dans Git. L'archive historique est hébergée
> sur Google Drive et **aucune empreinte SHA-256 n'est disponible dans le
> dépôt pour le moment**.

## Archive historique — `SalomonREV-12.2-HommageNSA-v2`

Les cinq parties suivantes proviennent de l'ancienne release
`SalomonREV-12.2-HommageNSA` (hébergement externe, non vérifié) :

| Fichier | Lien |
|---|---|
| `SalomonREV-12.2-HommageNSA-v2.zip.part000` | https://drive.google.com/file/d/1OAaoUAlRqPQI6NuVWR9zlppyeok-3YLa/view |
| `SalomonREV-12.2-HommageNSA-v2.zip.part001` | https://drive.google.com/file/d/1dAW-UWdbkb5PJS1lAxesOJZOxz8YotA0/view |
| `SalomonREV-12.2-HommageNSA-v2.zip.part002` | https://drive.google.com/file/d/1kvYUMPMArxMb8TwIkq3QyeLDGi0yubci/view |
| `SalomonREV-12.2-HommageNSA-v2.zip.part003` | https://drive.google.com/file/d/1jr0SbA2M_mmLknQgh1c_DTId6KUOo-Dj/view |
| `SalomonREV-12.2-HommageNSA-v2.zip.part004` | https://drive.google.com/file/d/1LyP8mZ__a-eduJ1Fie8Hzw_hdAfF9xy5/view |

Réassemblage et vérification manuelles :

```bash
cat SalomonREV-12.2-HommageNSA-v2.zip.part* > SalomonREV.zip
sha256sum SalomonREV.zip
unzip -l SalomonREV.zip | head
```

Ne considérez pas cette archive comme auditée tant qu'une empreinte publiée
hors ligne (ou dans une future release) ne permet pas de la vérifier. Pour une
publication propre, préférez des assets de GitHub Release (jusqu'à 2 Gio par
fichier) accompagnés d'un fichier `SHA256SUMS`.
