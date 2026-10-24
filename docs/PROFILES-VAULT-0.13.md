# 0.13 — Sessions persistantes, préférences, coffre vivant et échanges de formats

## Démarrer

Ouvrir **Profils & sauvegardes** dans l’application 0.13 :

1. Régler les **préférences de ce profil** puis les enregistrer.
2. Pour conserver des documents, créer le **coffre applicatif** avec une phrase d’au moins 12 caractères, confirmée. La session ouverte est incluse.
3. Laisser **Enregistrer automatiquement la session dans le coffre** et **Restaurer la session au déverrouillage** activés, ou utiliser les boutons manuels.
4. Ajouter des notes/fichiers au coffre et les enregistrer. **Enregistrer puis verrouiller** vide les documents et contenus du WebView après sauvegarde ; déverrouiller permet de reprendre la session enregistrée.

Le coffre protège les données applicatives, **pas l’ensemble du répertoire du profil**. Les bases GnuPG, clés rPGP et coffres PQ conservent leurs formats et protections propres ; leurs métadonnées publiques et le catalogue des profils ne deviennent pas secrets par cette fonction.

## Préférences par profil

Langue, espace initial, moteur des nouveaux textes OpenPGP, ASCII armor pour fichiers/exports de clés, type de signature des nouveaux documents, profils de génération, serveur de clés initial, taille de l’éditeur, autosauvegarde/restauration et délai de verrouillage sont enregistrés indépendamment.

Sans coffre, seules ces préférences non secrètes sont écrites dans `application-preferences.json`, privé sous Unix. Après création du coffre elles résident dans le contenu chiffré ; l’ancien fichier de préférences est retiré. Les valeurs techniques sont validées ; les préférences n’activent aucun programme externe ni requête réseau automatique.

Les défauts de moteur/signature s’appliquent aux **nouveaux** documents, sans reroutage silencieux des onglets existants. Changer de profil charge ses propres réglages. La langue globale mémorisée des anciens aperçus navigateur reste un repli pour les ponts ne fournissant pas le nouvel état applicatif.

## Session d’édition

Le schéma versionné et strict conserve jusqu’à **16 documents**, leurs identifiants et l’onglet actif, titres, données d’entrée/résultat/signature, sélections de clés/groupes, moteur, politique PQ et transport IM. Les brouillons courriel conservent champs, texte, options MIME et pièces jointes. Les EML source/résultat restent des octets base64.

Ne sont pas enregistrés : phrases de clé, phrase IM, champs de mot de passe, état déverrouillé PQ, catalogue de moteurs ou verdicts de vérification. Les structures ne possèdent pas de tels champs et refusent les propriétés inconnues. Au retour :

- rapports et indicateurs de validité sont effacés ; les résultats restaurés doivent être revérifiés ;
- les EML sont réinspectés sans déchiffrement ni validation automatique de signature ;
- aucun fichier référencé par un chemin n’est lu automatiquement ; les pièces jointes par chemin ne sont pas rendues portables implicitement. Utiliser un EML préparé pour transporter leurs octets ;
- les identifiants de documents sont rétablis sans collision avec les nouveaux onglets.

L’autosauvegarde est temporisée après modification, avec une file de sauvegardes et une révision attendue pour éviter qu’une réponse ancienne écrase une nouvelle session ou un autre profil. L’état applicatif est associé au profil actif dans le dispatch IPC. Un changement de profil attend la sauvegarde ; la fermeture native attend aussi la sauvegarde quand cette option est active.

Ce n’est pas une écriture synchrone à chaque frappe : après arrêt brutal, le dernier état dont l’enregistrement a réussi est repris. Limite de session : **32 Mio sérialisés**. Une erreur/quota laisse le précédent fichier intact et est affichée ; ne pas interpréter un message d’échec comme une sauvegarde réussie. Le verrouillage d’inactivité reprend ensuite le dernier état enregistré. L’effacement d’une session enregistrée n’efface pas les documents ouverts et ne désactive pas l’autosauvegarde pour les modifications suivantes.

## Coffre applicatif vivant

`application-vault.json` est un conteneur authentifié à révision, écrit atomiquement. Une clé applicative aléatoire de 32 octets chiffre les données ; elle est enveloppée par **Argon2id 64 Mio/t3/p1 + XChaCha20-Poly1305** avec sel/nonce aléatoires. L’identité du coffre et la révision sont liées par les données associées. Les nonces sont renouvelés, et le fichier n’est pas remplacé si la révision, l’authentification ou les validations échouent.

Le coffre offre notes modifiables, ajout de fichiers, lecture explicite, export dans un nouveau fichier et suppression. Les noms/contents sont chiffrés au repos. Les secrets exportés par une action explicite ne sont évidemment plus protégés par le coffre une fois enregistrés à l’extérieur.

- **256 éléments**, fichier jusqu’à **16 Mio**, coffre jusqu’à **64 Mio** de données (conteneur JSON borné à 96 Mio).
- Déverrouillage en mémoire, verrouillage manuel et après inactivité : délai configurable de 0 à 1440 minutes, 0 désactive ce délai.
- Au verrouillage : clé applicative et session privée PQ retirées, contenu d’édition et de note retiré du WebView, cache gpg-agent du profil arrêté. Les opérations applicatives sont refusées côté backend tant que le coffre est fermé.
- Les réponses tardives de lecture/cryptographie sont écartées après verrouillage/changement de profil.
- Les lots de fichiers déjà lancés ont leur propre traitement ; terminer/annuler un lot avant le verrouillage manuel. Le coffre n’est pas un mécanisme d’effacement de fichiers déjà publiés.
- Changer de phrase réauthentifie la phrase actuelle et réenveloppe la même clé sans perdre les entrées. Une mauvaise phrase ne crée pas de clé de remplacement.

Les écritures sont privées `0600` sous Unix, avec synchronisation et remplacement atomique. Les sauvegardes/quotas sont bornés. Le conteneur détecte les altérations mais ne prétend pas empêcher le remplacement par une **ancienne copie authentique**. La mémoire du navigateur et les copies FFI ne sont pas un espace d’effacement garanti ; aucun déverrouillage ne survit au redémarrage.

## Sauvegardes Azrem

La case **Inclure les préférences, sessions et contenu du coffre déverrouillé** ajoute l’état applicatif à `.azbackup`. La charge de profil devient **v3**, le conteneur AEAD de transport reste v1. Les charges v1/v2 restent lisibles ; elles n’ont pas d’état applicatif.

À la restauration, un nouveau profil et une nouvelle clé applicative sont créés. Le coffre est initialement verrouillé, protégé par la phrase de coffre importé indiquée ou, à défaut, celle de l’archive. Les clés continuent avec leurs phrases propres ; ces phrases ne deviennent pas celles du coffre. Le profil actif n’est pas fusionné ou remplacé.

## `.gfpack` et fichier `.key`

Échange implémenté selon **GpgFrontend 2.2.3**, snapshot `f7fd6c66656d7f0e879f6a5702f007c14aa60ad7` : `KeyPackageOperator.cpp`, `AESCryptoHelper.cpp`, `GFBufferFactory.cpp`.

Le paquet contient un export OpenPGP chiffré avec une phrase aléatoire ; le fichier compagnon chiffre cette phrase avec le PIN. Les deux utilisent le conteneur **GFSEC2** réel : magie, sel Argon2id, nonce XChaCha20 et ciphertext/tag. Ce n’est pas une archive Azrem simplement renommée.

Marquer **1 à 128 certificats GnuPG** dans Identités & clés puis ouvrir le panneau KeyPackage de Profils & sauvegardes. Choisir public/privé, PIN et deux fichiers distincts. Pour importer, choisir les deux fichiers, inspecter avec le PIN, vérifier les empreintes puis confirmer l’import avec le même jeu de fichiers. Leur digest est vérifié de nouveau, et le paquet est authentifié avant import. Aucune clé n’est importée pendant l’inspection.

Pas d’écrasement. Les deux écritures ne forment pas une transaction de filesystem : le compagnon est publié d’abord ; si l’écriture du paquet échoue, l’erreur indique ce compagnon déjà écrit. Le PIN peut être court pour lire des paquets amont, mais une phrase plus forte est préférable pour les nouveaux échanges. Les clés privées gardent leurs protections OpenPGP ; le PIN de transport n’est pas leur phrase de clé.

## `.gfp` GpgFrontend

Le sélecteur **Format d’export du profil** propose `.azbackup` ou **GpgFrontend .gfp v2**. L’import utilise le choix d’archive, inspection et restauration dans un nouveau profil.

Formats connus :

- préfixe `GFPROF1\n`, longueur et en-tête JSON ;
- v1 protégé : GFSEC2 ; v2 protégé : **secretstream XChaCha20-Poly1305**, sel Argon2id et blocs d’au plus 1 Mio avec tag final obligatoire ;
- lecture de la variante non protégée (gzip/TAR), explicitement non authentifiée ; l’export Azrem écrit la variante protégée ;
- manifeste intérieur comparé à l’en-tête et à son digest BLAKE2b-256 ; limites de taille, chemins relatifs, doublons/liens/périphériques refusés.

Le profil transporté contient une base GnuPG gérée standard, un marqueur et une clé applicative GpgFrontend pour ses objets. La liste des bases est régénérée avec les chemins portables `@profile/...`, sans copier un chemin de moteur de la machine d’origine. L’état propre à Azrem — session, préférences, notes et identités natives — est transporté dans un **objet chiffré d’extension**. GpgFrontend peut utiliser la base GnuPG, mais ne comprend pas ces fonctions Azrem par cet objet ; Azrem peut les reprendre lors d’un aller-retour.

### Limites explicites de conversion

- Conversion d’**une seule base GnuPG gérée**, dans `db`/`dbs`. Chemins externes, moteurs non pris en charge et bases keyboxd ne sont pas transformés silencieusement.
- Lecture uniquement des fichiers de clés autorisés ; configurations `gpg.conf`/`gpg-agent.conf`, programmes, sockets, modules et chemins de moteur externes ne sont jamais activés depuis le profil importé.
- Les réglages, sessions et objets **propres à GpgFrontend** sans équivalent direct ne sont pas convertis en sessions Azrem. La liste des membres non appliqués tels quels est fournie avant import ; elle peut aussi inclure des index régénérés. Le fichier d’origine reste intact.
- Les identités rPGP/PQ Azrem voyagent dans l’extension Azrem, pas comme une base rPGP native GpgFrontend.
- Paquet au plus **96 Mio**, données décompressées au plus **64 Mio**, au plus **10 000 entrées**. Cette première implémentation est bornée en mémoire, contrairement au lecteur amont qui peut traiter de plus grands profils en flux.
- Une phrase de coffre importé de 12 caractères minimum est nécessaire si la phrase source est trop courte ou si le paquet source n’est pas protégé.

La compatibilité annoncée est celle des **conteneurs et de la base GnuPG dans ce périmètre**, pas une équivalence intégrale de toutes les données, politiques, modules ou versions de GpgFrontend.

## Vérification et provenance

Validation initiale 0.13.0 : **78 tests Rust automatiques** (22 Tauri + 56 core), **46 tests UI** à IPC simulé. Le [correctif de stabilité 0.13.1](STABILITY-0.13.1.md) porte ces nombres à **79 Rust et 48 UI**, avec des contrôles natifs supplémentaires. Clippy sans avertissement, TypeScript/Vite. Trois contrôles historiques restent optionnels dans la suite générale.

Les tests contrôlent : absence de contenu/phrase en clair dans le coffre, mauvais mot de passe, changement de phrase, révision obsolète, corruption, isolation, refus des champs de mot de passe/verdict dans les sessions, restauration sans badges de validité, blocage backend au verrouillage et échanges réels GnuPG/notes dans de nouveaux profils.

Contrôle indépendant des formats avec **libsodium système via Python ctypes**, dans les deux sens : GFSEC2, `.gfpack`/`.key`, `.gfp` v1/v2/non protégé et objets chiffrés. Les primitives Rust sont fournies par les bibliothèques, dont `crypto_secretstream=0.2.0` ; aucun format cryptographique de substitution n’est nommé `.gfp`.

```bash
cargo run -p azrem-core --locked --example profile_wire_interop -- generate target/interop/profiles-wire-new
python3 scripts/check-gpgfrontend-wire.py target/interop/profiles-wire-new
cargo run -p azrem-core --locked --example profile_wire_interop -- check target/interop/profiles-wire-new
```

Ce contrôle de référence n’est **pas** une exécution du binaire graphique GpgFrontend. La référence est figée dans les sources amont citées ; les versions de format plus récentes ne sont pas déclarées compatibles. Données/phrases de test sont jetables et restent sous `target/interop`, hors paquets.

## Distribution Linux

Le binaire et les paquets d’essai **DEB/RPM/AppImage 0.13.1**, issus de la compilation de développement et non signés, sont générés sous `target/debug/`. Les tailles, digest SHA-256 et résultats du conditionnement sont consignés dans [LINUX.md](LINUX.md).

Le contrôle natif initial 0.13.0 était incomplet. Il a été repris après les [correctifs 0.13.1](STABILITY-0.13.1.md) : vraie interface, géométrie dans la zone utile, création/verrouillage/déverrouillage du coffre, fermeture, redémarrage et restauration du texte réussis. L’AppImage finale a passé ce parcours et le déplacement portable en mode normal et extraction, avec des profils temporaires isolés.
