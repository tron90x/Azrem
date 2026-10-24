# 0.14 — Extensions, livraison A : socle SOP renforcé

> Contrat du socle A. La [livraison B 0.15](EXTENSIONS-B-0.15.md) ajoute les documents SOP et remplace les parcours de fichiers bornés par le gestionnaire de flux/lots, avec journal v2 lié au fournisseur. Les limites de texte et le périmètre public restent distincts des nouvelles limites de fichiers.

## Périmètre et référence

Ce lot fournit le socle **A** du plan Extensions : audit amont, identité/capacités des fournisseurs, diagnostics publics et supervision annulable. La [matrice d’audit](EXTENSIONS-AUDIT-A.md) fige les sources GpgFrontend 2.2.3 et ses six modules. Leur SDK C/C++/Qt/Lua, leurs commandes et leurs événements sont distincts du protocole SOP.

L’API cryptographique exposée reste celle des **opérations publiques SOP : encrypt et verify détaché**. Les signatures/déchiffrements externes avec accès aux secrets, le routage vers les onglets et flux, les modules applicatifs et leur installation correspondent aux livraisons suivantes du plan.

## Utiliser un fournisseur

Dans **Moteurs & extensions**, espace OpenPGP :

1. Choisir le programme, un nom et ses arguments initiaux sous forme de tableau JSON. Utiliser des chemins absolus pour les scripts/fichiers de configuration. Aucun shell n’est interposé.
2. Cliquer **Sonder et enregistrer désactivé**. La tâche affiche ses étapes ; le reste de la navigation reste disponible. Le programme est sondé explicitement, jamais lors du démarrage ou de l’actualisation de la liste.
3. Examiner la version annoncée, la référence SOP éventuelle, l’identité SHA-256 et les capacités détectées.
4. Cliquer **Tester l’interopérabilité publique** pour exécuter les essais locaux décrits ci-dessous. Cette action fonctionne aussi sur un fournisseur désactivé et ne l’active pas.
5. **Activer** le fournisseur, le sélectionner dans l’atelier et choisir les certificats publics du trousseau rPGP. Désactiver explicitement l’exigence PQ pour ce chemin externe non attesté.
6. Utiliser chiffrement ou vérification détachée. Les sorties et erreurs restent associées à l’atelier. Une erreur ou annulation ne remet pas un ancien résultat à disposition comme résultat de la nouvelle opération.

Exemple public fourni dans le dépôt : programme `/usr/bin/python3`, arguments JSON :

```json
["/chemin/absolu/vers/Azrem/packaging/extensions/gnupg-sop.py"]
```

Cet adaptateur GnuPG minimal est un exemple de sous-ensemble public, pas une implémentation SOP complète ni un moteur PQ. Il n’est pas installé automatiquement avec l’AppImage. Il utilise un GNUPGHOME temporaire et `--no-autostart` pour ses opérations publiques.

## Annoncé, détecté et vérifié

| Information | Provenance / portée |
| --- | --- |
| Version annoncée | Réponse UTF-8 non vide à `version` ; ce texte n’authentifie pas l’éditeur du programme |
| Référence SOP annoncée | Réponse facultative à `version --sop-spec`, si non vide et distincte de la version générale ; conservée comme déclaration, sans attestation de conformité |
| Détectée | `encrypt --help` / `verify --help` réussit et mentionne la commande ; une sonde d’aide n’est pas un essai cryptographique |
| Non établie | Sonde d’aide absente, incompatible ou non concluante ; les variations des CLI SOP ne sont pas toutes traitées comme une absence de fonction |
| Non prise en charge | Code SOP 69 sur la sonde correspondante ; l’opération est désactivée et refusée côté backend |
| Validée par essai classique local | Essais réussis sur la suite et le corpus publics indiqués dans le diagnostic |
| Échec de l’essai local | Échec du corpus d’essai ; des codes normalisés sont affichés/exportés. Cela ne prouve pas qu’aucun autre profil cryptographique ne fonctionne |

Le diagnostic crée une identité **OpenPGP v4 Ed25519/cv25519** protégée, exclusivement dans un répertoire temporaire local. Il contrôle :

- chiffrement binaire par le fournisseur, puis déchiffrement natif et égalité octet pour octet ;
- signature détachée créée nativement, puis enregistrement de vérification SOP portant l’empreinte attendue ;
- refus d’une entrée altérée avec le code SOP de mauvaise signature, **3**. Un crash, délai dépassé ou autre erreur n’est pas crédité comme refus cryptographique valide.

Seuls certificat public, signature et données de test publiques sont transmis au fournisseur. La clé privée et sa phrase aléatoire restent locales. Le diagnostic ne traite pas les documents de l’utilisateur et ne valide pas tous les algorithmes, tous les formats, l’ASCII armor ou la résistance PQ d’un fournisseur.

Lors d’une vérification utilisateur, le verdict externe reste complémentaire aux contrôles natifs existants : le fournisseur doit confirmer les signatures/empreintes déjà acceptées par la politique native. Un succès externe ne fait pas accepter un contenu refusé nativement.

## Identité et changement de programme

Une identité de contrôle comprend :

- chemin canonique, taille, date de modification et SHA-256 de l’exécutable ;
- SHA-256 de la liste exacte des arguments initiaux ;
- mêmes métadonnées et empreintes pour les arguments qui désignent des fichiers absolus réguliers, notamment les scripts d’un interpréteur.

La liste n’effectue que des contrôles de métadonnées légers. L’activation et chaque exécution contrôlent les empreintes ; elles sont aussi recontrôlées avant acceptation de la sortie. Un remplacement détecté impose **Recontrôler et désactiver**, puis une réactivation explicite. Le recontrôle garde l’identifiant du fournisseur, établit une nouvelle référence, efface ses anciens diagnostics et le désactive.

Ces empreintes détectent les changements des fichiers suivis. Elles ne sont pas une signature d’éditeur, ne couvrent pas toutes les bibliothèques, imports Python, programmes trouvés via PATH ou ressources indirectes, et ne prétendent pas supprimer toute course entre vérification et lancement.

## Registre par profil et migration

`extensions.json` devient un registre **v2**, atomique et privé, avec révision attendue, au plus 16 fournisseurs et 512 Kio sérialisés. Les registres v1 restent lisibles sans exécution. Noms, chemins, arguments, identifiants et état enregistré sont conservés ; un ancien fournisseur sans identité de contrôle reste inutilisable jusqu’au recontrôle explicite, qui le désactive.

Une liste corrompue ou non régulière est refusée. Les programmes d’extension ne deviennent pas du code activé par une restauration d’archive ; les règles des sauvegardes de profil restent celles du guide des moteurs.

## Tâches, progression, annulation et fermeture

Sondes, recontrôles, diagnostics et opérations cryptographiques externes utilisent un superviseur de tâches en mémoire. Une seule tâche externe est active à la fois. Elle porte son identifiant, son profil, son fournisseur et son type d’opération.

- États : en cours, annulation en cours, terminée, échec, annulée.
- Étape technique, durée, taille d’entrée, octets envoyés/reçus ; l’indicateur reste indéterminé pendant le travail opaque du moteur. Aucun pourcentage cryptographique fictif.
- Navigation disponible, champs conservés. Les contrôles susceptibles de modifier le profil ou de lancer une autre opération sont indisponibles tant que la tâche est active.
- Statut/annulation indépendants du verrou des opérations. L’acquisition d’un verrou côté travailleur peut également être annulée.
- Fermeture native : annulation et attente du travailleur avant destruction de la fenêtre ; le garde existant des lots et la sauvegarde de session restent coordonnés.
- Rechargement du WebView : rattachement à une tâche encore en cours, sans réexécution. Un résultat texte/fichier récupéré conserve l’attribution à son fournisseur. Les entrées de l’atelier ne sont pas rendues persistantes par ce mécanisme.
- Arrêt du processus : aucune tâche n’est redémarrée automatiquement. Les résultats en mémoire ne sont pas un journal de reprise persistant.

Une sortie fichier ou une mise à jour du registre utilise un point de publication coordonné avec l’annulation. Après une publication terminée, une demande tardive d’annulation ne présente pas cette publication comme annulée. Les nouveaux fichiers sont publiés atomiquement sans écrasement.

## Limites et exécution

| Élément | Limite |
| --- | --- |
| Sonde individuelle | Processus limité à 5 secondes ; quatre commandes au plus pendant le contrôle initial, hors contrôles de fichiers et actualisation du catalogue |
| Opération externe | 120 secondes par défaut, réglable entre 5 et 600 secondes par commande |
| Entrée des opérations publiques | 16 Mio |
| Sortie version / référence SOP / aide | 4 Kio / 256 octets / 16 Kio |
| Sortie de vérification / chiffrement | 64 Kio / 32 Mio |
| stderr | Drainé sans persistance du texte ; au-delà de 1 Mio, arrêt pour dépassement |
| Identité | Exécutable jusqu’à 256 Mio ; jusqu’à 16 fichiers d’arguments de 16 Mio chacun |

Supervision Unix par pipes non bloquants, groupe de processus et récollection du parent. Les descendants du groupe sont arrêtés à la fin, à l’erreur, à l’annulation ou au dépassement. Des pipes conservés ouverts après la sortie du parent provoquent une erreur bornée, pas une attente indéfinie ni l’acceptation d’une sortie tronquée. Un programme créant une autre session peut échapper au groupe : un confinement système complet relève du lot prévu à cet effet.

Le processus a un environnement réduit, un HOME/GNUPGHOME et un répertoire de travail temporaires. **Ce n’est pas un bac à sable** : les droits filesystem/réseau restent ceux de l’utilisateur. « Public » qualifie le flux de clés autorisé par cette API.

## Rapport exportable

**Exporter le diagnostic JSON** écrit un nouveau fichier `azrem-sop-diagnostic` v1 : version déclarée, référence SOP éventuelle, identité des fichiers suivis, capacités, résultat daté du corpus, codes d’échec et délai configuré. Il ne contient ni texte traité, phrase secrète, clé privée, arguments initiaux bruts ni stderr brut du programme. Les chemins des fichiers suivis restent des métadonnées du rapport.

## Stabilité et vérification

Le correctif graphique 0.13.1 est prolongé : avant GTK/WebKit, les chemins de plugins GStreamer du processus Azrem pointent vers un dossier privé contenant seulement **app et coreelements**, avec un registre temporaire et `GST_REGISTRY_FORK=no`. WebKit demande encore `appsink` même lorsque ses fonctions média sont désactivées : supprimer tous les plugins était insuffisant. Cette sélection évite les codecs/pilotes matériels et le scanner externe, sans modifier le cache personnel. Les deux éléments de base et leurs notices sont inclus dans l’AppImage ; DEB/RPM déclarent la dépendance aux plugins de base. Les paramètres média/WebAudio/WebGL et la politique `Never` restent appliqués. Les fournisseurs SOP ne reçoivent pas ces variables grâce à leur environnement réduit.

SHA-256 est optimisé aussi dans les compilations de développement, comme les autres primitives lourdes déjà configurées, afin que les contrôles répétés d’identité ne pénalisent pas les paquets d’essai.

Les contrôles Rust couvrent interop réelle GnuPG/rPGP, migration v1, changement de script, limites, délais, descendants, annulation et publication, rattachement au profil, arrêt pendant une attente de verrou et recontrôle sans activation. Les contrôles UI couvrent les niveaux de preuve, changements de fournisseur, export, conservation des champs/navigation, annulation, échec sans ancienne sortie ni verdict PQ, et rattachement sans relancement avec attribution correcte.

Validation : **83 tests Rust automatiques** (25 Tauri + 58 core), **52 tests UI**, Clippy sans avertissement, TypeScript/Vite. Trois contrôles historiques restent optionnels. Le scénario natif a réussi sur le binaire puis sur l’AppImage finale en extraction, y compris fermeture pendant un fournisseur bloqué et restauration. Le déplacement portable en extraction a également réussi. Le montage FUSE est refusé dans l’environnement de contrôle (`NoNewPrivs=1`) ; ce mode n’est pas annoncé validé pour la 0.14.

Pour le scénario natif X11/AT-SPI, construire le générateur de fixtures publiques puis lancer :

```bash
cargo build -p azrem-core --example sop_fixture --locked
python3 scripts/check-extensions-native.py target/debug/azrem
python3 scripts/check-extensions-native.py target/debug/bundle/appimage/Azrem_0.14.0_amd64.AppImage
python3 scripts/check-extensions-native.py target/debug/bundle/appimage/Azrem_0.14.0_amd64.AppImage --extract
```

Le scénario utilise des profils temporaires, vérifie l’absence d’exécution au démarrage/à la liste, bloque volontairement un fournisseur, navigue puis l’annule, réalise les trois essais cryptographiques et ferme l’application pendant un autre fournisseur bloqué. Il contrôle aussi géométrie, coffre, sauvegarde et restauration. Les essais AppImage/portables et les artefacts finaux sont consignés dans [LINUX.md](LINUX.md).

Les dossiers XDG du WebView sont également isolés : les préférences de langue/cache d’une vraie session ne doivent pas influer sur les scénarios ni être modifiées par eux.
