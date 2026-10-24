# Version 0.8 — profils, sauvegardes collectives et portabilité

> Depuis 0.13, une case explicite inclut l’état applicatif dans une charge v3 : sessions, préférences et coffre, restaurés sous une nouvelle clé et phrase. Les charges v1/v2 restent lisibles. Voir [PROFILES-VAULT-0.13.md](PROFILES-VAULT-0.13.md), notamment pour les véritables formats .gfp/.gfpack et leurs limites.

> Guide du lot 0.8. Depuis 0.9, les nouvelles archives emploient une charge de profil v2 incluant les clés rPGP ; les charges v1 restent lisibles. Les programmes d’extension ne sont pas restaurés comme code actif. Voir [Moteurs et interop PQ 0.9](ENGINES-PQ-0.9.md).

> Depuis 0.12, les composantes privées GnuPG excluent les références ADSK restreintes pour ne pas exporter un secret appartenant à un autre certificat. Les références restent présentes dans le public complet, fusionné à la restauration ; chaque secret est sauvegardé avec son certificat propriétaire. Le schéma d’archive reste inchangé. Voir [la gestion avancée 0.12](KEYS-ADVANCED-0.12.md).

## Profils isolés

La page **Profils & sauvegardes** gère jusqu’à 64 profils. Chaque profil possède son propre répertoire `gnupg`, ses identités/coffres `pq` et son fichier d’organisation. Le profil actif est affiché dans l’en-tête de toutes les pages.

Au premier démarrage 0.8, le stockage 0.7 existant devient le profil **Default**, sans déplacement ni réimportation de ses clés. Le catalogue `profiles.json` est créé à côté des données existantes. Les profils supplémentaires gérés sont placés dans `profiles/<ID>/` ; leurs chemins restent relatifs au répertoire de données.

### Créer, enregistrer, changer

- **Créer un profil vide** ajoute un nouveau profil sans l’activer immédiatement. On peut choisir un dossier parent externe ; un sous-dossier `Azrem-profile-<ID>` y est créé, sans remplacer un dossier existant.
- **Ajouter un profil existant** enregistre un dossier contenant le marqueur `azrem-profile.json`. Les données ne sont pas copiées. Le nom donné dans le catalogue est indépendant du nom de dossier.
- **Renommer** ne change que le nom du catalogue.
- **Retirer de la liste** ne supprime jamais le dossier ni ses clés. Le profil actif et le profil Default ne peuvent pas être retirés. Un profil retiré peut être réenregistré via son dossier marqué.
- **Utiliser ce profil** conserve le choix pour le prochain démarrage. Les documents ouverts sont fermés après confirmation lorsqu’ils contiennent des données ; buffers, résultats de clés, destinataires, rapports, files d’attente et aperçus de serveur de clés sont réinitialisés. La session privée PQ précédente est verrouillée. Le cache de phrases secrètes GnuPG reste géré par gpg-agent.

Les opérations sont sérialisées avec le changement de profil. Pendant un lot fichiers, le changement de profil et les sauvegardes/restaurations sont refusés par le backend ; suivi et annulation restent disponibles. Les rapports de lots terminés ne traversent pas un changement de profil. Le suivi repris après rechargement de la WebView identifie le bon profil.

Un verrou de session empêche deux instances 0.8 d’utiliser simultanément le même profil. Des profils distincts peuvent être utilisés par des processus distincts. Le catalogue est protégé par verrou, révision optimiste et remplacement atomique : si une autre instance l’a modifié, rafraîchir avant de réessayer. Un catalogue corrompu, de version inconnue ou des chemins incohérents sont refusés et préservés.

## Répertoire de données et mode portable

Sans option, Azrem utilise le répertoire Tauri habituel (`app.azrem.desktop`, généralement sous `$XDG_DATA_HOME` ou `~/.local/share`). On peut sélectionner un autre répertoire :

```bash
./target/debug/azrem --data-dir "/media/cle/Azrem-data"
AZREM_DATA_DIR="/media/cle/Azrem-data" ./target/debug/azrem
./target/debug/azrem --data-dir "/media/cle/Azrem-data" --profile ID_DU_PROFIL
```

Un répertoire personnalisé neuf doit être vide, ou déjà être un répertoire de données Azrem reconnu. Un dossier étranger non vide n’est pas adopté automatiquement. Les chemins fournis explicitement sur la ligne de commande ont priorité sur `AZREM_DATA_DIR`.

Le mode portable choisit `Azrem-data` à côté du binaire, ou à côté de **l’AppImage d’origine**, et non dans son montage/extraction temporaire :

```bash
./Azrem_0.8.0_amd64.AppImage --portable
APPIMAGE_EXTRACT_AND_RUN=1 ./Azrem_0.8.0_amd64.AppImage --portable
```

`--data-dir` peut aussi fournir explicitement le chemin à utiliser avec `--portable`. `--profile` accepte l’ID affiché dans la page des profils (`default` pour Default), pas son nom. Si le dernier profil utilisé est sur un volume absent, lancer avec `--profile default` pour revenir au profil disponible. `--help` et `--version` fonctionnent sans ouvrir de fenêtre.

Après fermeture d’Azrem et arrêt des opérations utilisant ces données, copier/déplacer le répertoire complet transporte les profils **gérés**. Les références à des profils externes sont absolues : leurs dossiers doivent être transportés séparément puis réenregistrés si leur chemin change. Les sockets, caches d’agents et autres ressources du système ne constituent pas un format portable ; la sauvegarde logique ci-dessous évite de les exporter.

Le mode portable désigne l’emplacement des données gérées ; il ne chiffre pas le répertoire entier et ne promet pas l’absence de caches/traces du système ou de la WebView. La langue reste une préférence de la WebView, pas une propriété du trousseau. GnuPG 2.4+, gpg-agent/gpgconf et Pinentry restent nécessaires sur la machine cible ; l’AppImage n’embarque pas un moteur GnuPG privé.

## Sauvegarde collective du profil actif

**Exporter le profil en .azbackup** crée une archive chiffrée du profil actif, sans écraser une sortie existante. Une phrase d’archive d’au moins 12 caractères et sa confirmation sont demandées. Cette phrase est indépendante de celles des clés.

Le contenu comprend :

- Tous les certificats OpenPGP, UID, sous-clés, signatures et révocations déjà portées par les certificats, y compris les certifications locales non exportables.
- Owner Trust des certificats présents et drapeaux de désactivation locaux.
- Toutes les identités publiques PQ et l’organisation (groupes/catégories et références, même indisponibles).
- Si l’option privée est cochée : les parties privées locales exportables OpenPGP, les coffres privés PQ et les fichiers de certificats de révocation préexistants.

La phrase OpenPGP facultative sert seulement à exporter/importer les clés privées. Si leurs phrases diffèrent, laisser ce champ vide et utiliser Pinentry. Les phrases des coffres PQ ne sont pas requises pour les copier : ceux-ci restent chiffrés avec leurs phrases originales et seront déverrouillés séparément après restauration.

Les secrets sur carte ne sont pas exportables. Le récapitulatif indique les certificats/coffres privés inclus et les parties privées indisponibles ou sur carte ; il ne prétend pas recréer ces secrets matériels. Si GnuPG refuse un export privé requis, aucune archive partielle n’est publiée. Un coffre PQ orphelin de son fichier public peut être récupéré grâce à l’identité publique qu’il contient.

Même une sauvegarde « publique seulement » est chiffrée : elle peut contenir des métadonnées locales, certifications non exportables et décisions de confiance. Elle n’équivaut pas à l’export public destiné à un correspondant.

Cette archive porte sur **un profil complet**, pas sur tous les profils du catalogue en une opération. Elle ne comprend pas les documents non enregistrés, le cache des phrases, les sockets, gpg.conf, les bases TOFU, les paramètres système/cartes ou des fichiers arbitraires ajoutés à côté des données gérées. Les profils/réglages GpgFrontend `.gfp` et KeyPackage `.gfpack` ne sont pas compatibles avec `.azbackup`.

## Examiner et restaurer

1. Choisir une archive, saisir sa phrase et **Examiner l’archive**. La vérification AEAD et le schéma sont contrôlés avant affichage du récapitulatif. Aucun profil n’est créé à cette étape.
2. Choisir un nom pour le nouveau profil et le stockage souhaité, puis saisir de nouveau la phrase d’archive et, si nécessaire, celle des clés OpenPGP.
3. **Créer le profil restauré** relit l’archive et vérifie son SHA-256 par rapport à l’inspection. Un fichier remplacé ou modifié exige une nouvelle inspection.
4. La restauration s’effectue dans un dossier temporaire privé : empreintes publiques exactes, absence de secrets dans la section publique, import des secrets et certifications locales, validation de confiance, liaison des coffres PQ et schéma d’organisation.
5. Le profil complet est publié et enregistré sous un nouvel ID. Le profil actif reste intact et actif. Choisir ensuite **Utiliser ce profil** pour travailler avec les données restaurées.

Une erreur de phrase, de schéma ou de liaison de clé ne fusionne rien dans le profil actif. Les dossiers de travail non publiés sont nettoyés sur erreur gérée. Les agents de la zone de restauration sont arrêtés avant déplacement du dossier final. Les certificats de révocation autonomes sont restaurés comme fichiers de secours : ils ne sont pas appliqués automatiquement aux clés.

Le format n’est pas une image disque ni un journal de reprise après panne. Une interruption brutale peut laisser des répertoires temporaires privés ; ne pas modifier les données par un outil externe pendant sauvegarde/restauration. Les instances anciennes d’Azrem et les outils GnuPG externes ne participent pas au verrou de profil 0.8.

## Format et limites

Le conteneur JSON strict `kind=azrem-backup`, version 1, utilise **Argon2id v1.3, 64 Mio, 3 passes, 1 voie**, sortie de 32 octets, puis **XChaCha20-Poly1305**, sel aléatoire de 16 octets et nonce aléatoire de 24 octets. Version/suite/domaine d’archive sont fixés ; aucun paramètre KDF fourni par un fichier ne peut imposer un coût arbitraire. Nom du profil, empreintes et données gérées restent dans la charge chiffrée `azrem-profile-backup` v1. L’intégrité est contrôlée avant désérialisation de cette charge.

Il s’agit d’un format Azrem distinct, fondé sur les primitives déjà employées pour les coffres PQ ; aucune revendication d’audit indépendant ou de certification du conteneur. Traitement en mémoire : charge JSON déchiffrée limitée à 64 Mio, fichier d’archive à 96 Mio, 1024 certificats OpenPGP et 256 identités PQ. Les limites des clés/documents et de l’organisation restent applicables. La collecte vérifie progressivement son budget avant l’écriture de l’archive. Les opérations de sauvegarde/restauration ne disposent pas encore d’un suivi annulable comme les lots fichiers.

## Contrôles 0.8

La suite complète comporte **42 tests Rust automatiques et 24 scénarios UI** (les deux contrôles optionnels HTTPS/Python restent ignorés dans cette suite).

- Archive : bonne/mauvaise phrase, altération et version/schéma inconnus ; aucun nom ou empreinte en clair dans le fichier généré.
- GnuPG/PQ réels : restauration de secrets utilisables, certificats locaux, Owner Trust, clés désactivées, coffres PQ et certificats de révocation, groupes et catégories ; sauvegarde publique sans secrets et rejet des sections de clés incohérentes.
- Profils : reprise du stockage ancien, isolation, verrouillage PQ, verrou de session, noms/révisions, dossiers externes et retrait sans suppression, déplacement d’un répertoire de données géré.
- Restauration : SHA-256 après inspection, échec en zone temporaire sans modification du profil actif, création d’un nouveau profil, refus pendant un lot et remise à zéro de l’historique de tâches lors du changement de profil.
- UI à IPC simulé : fermeture confirmée des documents, remise à zéro des sélections, séparation des phrases d’archive/clé, inspection/restauration, maintien du profil actif et parcours fr/en/kab.

Le binaire Linux a aussi été démarré avec `--data-dir` dans un chemin contenant des espaces et priorité sur l’environnement. L’AppImage 0.8 a été testée en mode normal et extraction avec `--portable`, puis après déplacement de l’ensemble image/données : le répertoire choisi est bien celui à côté de l’image d’origine, les données témoins sont conservées et le second démarrage réussit. Les paquets d’essai DEB/RPM/AppImage sont disponibles sous `target/debug/bundle/`.
