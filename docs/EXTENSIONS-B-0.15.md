# 0.15 — Extensions B : documents, flux et lots

> Contrat historique B. La [livraison C 0.16](EXTENSIONS-C-0.16.md) ajoute les opérations privées et les autorisations par clé, le registre v3 et les canaux Linux FD. Elle remplace les restrictions « public uniquement » ci-dessous dans ce nouveau périmètre ; les principes d’identité, de documents et de reprise restent applicables.

La livraison B intègre les fournisseurs SOP publics du [socle A](EXTENSIONS-A-0.14.md) aux documents texte et aux traitements de fichiers. Les opérations proposées sont **chiffrer** et **vérifier une signature détachée**. Le courriel/PGP-MIME conserve son routage GnuPG ; les opérations privées externes et l’API de modules applicatifs correspondent aux étapes suivantes du plan.

## Utilisation dans un document

1. Dans **Moteurs & extensions**, enregistrer/recontrôler, tester puis activer le fournisseur.
2. Dans **Espace de travail**, choisir **SOP · nom du fournisseur** dans **Moteur de ce document**. Les certificats publics proviennent du trousseau rPGP du profil, comme dans l’atelier SOP.
3. Désactiver explicitement l’exigence PQ pour cette voie externe non attestée. Le diagnostic classique du fournisseur n’est pas une attestation PQ.
4. Sélectionner les destinataires pour chiffrer, ou le signataire attendu facultatif pour vérifier. Fournir texte et signature détachée dans les champs de l’onglet.
5. Lancer l’opération. L’onglet qui la porte reste protégé contre les modifications de son contenu pendant son traitement. Il est possible de changer d’onglet, de créer un autre texte et de l’éditer ; le résultat revient uniquement dans son document d’origine.

Le choix du moteur, l’identité sélectionnée du fournisseur, les destinataires, le signataire attendu, les buffers et les rapports sont propres à chaque document. Le changement de moteur conserve le texte/signature fournis et efface les anciens résultats, verdicts et sélections de clés. Les signatures, déchiffrements, groupes de destinataires et IM ne sont pas proposés par le chemin SOP public.

## Fournisseur absent ou mis à jour

Une sélection est stockée sous la forme `sop:<identifiant>` avec un `provider_binding` SHA-256 calculé sur l’identifiant et l’identité des fichiers/arguments suivis par A. Ce lien n’est pas une signature d’éditeur et ne couvre pas les dépendances transitives non suivies.

- Une référence absente, désactivée ou différente est affichée et les opérations restent indisponibles.
- Aucun moteur intégré n’est sélectionné automatiquement à sa place.
- Après recontrôle/réactivation dans l’atelier, **Utiliser cette version du fournisseur** relie explicitement l’onglet à la nouvelle référence et efface ses anciens résultats.
- Le script d’exemple GnuPG a été adapté aux flux. Une installation A qui suivait son ancienne empreinte doit le recontrôler avant de l’utiliser.

Le serveur contrôle également le lien envoyé par une opération de document. Une interface qui conserve une ancienne fiche ne peut pas lancer silencieusement la nouvelle version du programme.

## Sessions et tâches en cours

Les sessions chiffrées conservent les références SOP et leur lien, sans mot de passe ni verdict de vérification. Au déverrouillage, une référence peut être restaurée même si son programme n’est pas disponible ; la restauration ne lance pas le programme.

Les sessions de documents intégrés gardent leur schéma compatible : le champ de lien est absent lorsqu’il n’est pas utilisé. Une ancienne version d’Azrem qui ne connaît pas les documents `sop:` ne doit pas modifier un profil contenant ces nouvelles sessions.

Une tâche texte externe porte l’identifiant de son document, de son profil et du fournisseur. Les réponses tardives sont écartées après changement de profil, suppression du document ou changement de sélection. Le rattachement après rechargement utilise ces références ; il n’injecte pas le résultat d’un document dans l’atelier ou dans un autre onglet.

L’autosauvegarde des autres documents reste possible pendant la tâche : l’état de session utilise son verrou de coffre propre et une association atomique profil/stockage, sans attendre le verrou de l’opération cryptographique. Les notifications d’activité restent possibles ; la fin de tâche actualise aussi l’activité du coffre. La modification du profil et son verrouillage manuel restent coordonnés avec l’arrêt de la tâche.

## Fichiers et lots en flux

L’onglet **Fichiers** est disponible pour un document SOP. Il utilise le gestionnaire de lots existant, avec :

- 1 à **256 fichiers**, sélection multiple, plans récursifs, chemins relatifs et dossiers vides ;
- choix des destinations pour chiffrer, ou association explicite d’une signature à chaque source pour vérifier ;
- compteurs d’octets, étapes, annulation et résultats individuels ;
- continuation après une erreur de fichier, conservation des sorties déjà terminées ;
- fichiers de staging privés, synchronisation et publication atomique sans écrasement ;
- journal par profil et reprise explicite au niveau du fichier.

Le bouton fichier de l’atelier SOP utilise aussi cette voie en flux pour un lot d’un fichier. Les anciens appels internes de fichier SOP bornés en mémoire sont refusés au profit de l’API de lots. L’API CLI du fournisseur (`encrypt`/`verify`) ne change pas.

Les archives TAR/TAR.GZ restent des tâches natives explicitement non chiffrées. Leur sélection n’entraîne pas une exécution SOP.

### Mémoire, limites et progression

Le texte garde les limites A : 16 Mio d’entrée et 32 Mio de document/sortie. **Les fichiers SOP n’ont plus cette limite d’entrée de 16 Mio** : les pipes utilisent des buffers de 64 Kio, avec contre-pression, délai configuré et annulation. Ni l’entrée ni le chiffrement complet ne sont accumulés en RAM.

La sortie chiffrée est bornée à `2 × taille d’entrée + 16 Mio` pour couvrir l’armure et les paquets de destinataires tout en arrêtant une sortie démesurée. La sortie de vérification reste bornée à 64 Kio ; les signatures détachées sont lues avec une borne de 32 Mio et au plus 32 signatures acceptées par le parseur. Les certificats et structures cryptographiques ont leurs bornes existantes.

La progression décrit les octets et la phase actuelle. Une vérification comporte une lecture native puis une lecture par SOP, en plus des contrôles d’empreinte du journal : ce n’est pas un pourcentage du travail interne opaque du fournisseur.

## Vérification indépendante

Le vérificateur rPGP/rpgpie reçoit maintenant un lecteur en flux et traite les configurations de toutes les signatures en une seule passe. La politique conserve les contrôles d’algorithmes, digest, liens, expiration/révocation et signataire attendu, avec exigence d’acceptation de toutes les signatures.

Le fournisseur SOP doit ensuite retourner les enregistrements correspondant aux signatures et empreintes nativement acceptées, sur les mêmes octets de signature copiés dans un temporaire privé. Un refus natif ne devient pas valide par succès externe. Cette voie n’est donc pas limitée aux algorithmes du GnuPG installé ; l’algorithme doit cependant être réellement pris en charge par les deux vérificateurs.

Les sources/signatures sont contrôlées par empreinte avant et après le traitement ; les entrées modifiées ne donnent pas un résultat accepté. Le texte à chiffrer est nécessairement transmis au processus externe. Les clés privées et leurs phrases ne le sont pas par cette API ; les limites de confinement restent celles du socle A.

## Reprise et identité du moteur

Les anciens journaux GnuPG/PQ restent **v1**. Un lot SOP utilise un journal **v2** contenant l’identifiant du fournisseur, son lien d’identité, la politique publique et les sélections de certificats. Aucune phrase de clé n’est enregistrée.

Avant une reprise et avant chaque fichier, le fournisseur doit être présent, activé, de même identité et autoriser l’opération. Un changement de programme/script/arguments suivis impose de préparer une nouvelle sélection et un nouveau lot ; il n’y a pas de reprise vers GnuPG par défaut.

Les sources, signatures et sorties déjà publiées conservent les contrôles SHA-256 du journal. Les sorties terminées sont gardées lorsque leurs empreintes concordent ; les vérifications sont réexécutées et les anciens rapports ne sont pas restaurés comme des verdicts actuels. Le nettoyage ne vise que les stagings enregistrés dont chemin, inode et périphérique concordent. Préparer un nouveau lot valide nettoie aussi les stagings identifiés du journal précédent avant son remplacement.

## Validation 0.15

- **86 tests Rust automatiques** : 27 Tauri et 59 core ; trois contrôles historiques restent optionnels.
- **58 tests UI**, TypeScript/Vite, Clippy sans avertissement.
- GnuPG/SOP réels : chiffrement d’un fichier de **20 Mio**, déchiffrement natif et empreinte identique ; signature et double vérification en flux, fichier altéré refusé, résultats partiels, refus de reprise après modification du script.
- Fournisseur de protocole de test : annulation, staging non publié supprimé, conservation du premier fichier et reprise du second sans réécrire le premier.
- Sessions : références SOP conservées sans fournisseur disponible, rejet des modes privés/IM/courriel, absence de repli ou d’exécution à la restauration.
- Interface : résultats isolés par onglet, autre document éditable et autosauvegardé pendant SOP, lien de version explicite, vérification invalidée après édition, lot routé avec son identité.
- Scénario natif B : sélection SOP, opération bloquée volontairement, édition d’un autre onglet, résultat au bon propriétaire et déchiffrement GnuPG du résultat réel ; coffre, fermeture et restauration contrôlés ensuite. Les fichiers/lots de grande taille sont testés par les moteurs réels et l’interface de lots par Playwright à IPC simulé ; le scénario natif n’automatise pas tous les dialogues de choix de fichiers.

```bash
cargo build -p azrem-core --example sop_stream_fixture --locked
python3 scripts/check-sop-documents-native.py target/debug/azrem
python3 scripts/check-sop-documents-native.py target/debug/bundle/appimage/Azrem_0.15.0_amd64.AppImage --extract
```

L’AppImage finale et le déplacement portable sont validés en extraction. Le montage FUSE reste refusé dans l’environnement de contrôle (`NoNewPrivs=1`). Les paquets, tailles et digest sont consignés dans [LINUX.md](LINUX.md).
