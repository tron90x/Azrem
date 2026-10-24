# Extensions E — paquets, éditeurs, mises à jour et confinement, 0.18

L’étape E ajoute un cycle de vie géré aux modules applicatifs de [D](EXTENSIONS-D-0.17.md) : paquets `.azmod` signés, éditeurs approuvés par profil, installation hors processus, mises à jour explicites, versions conservées, retour arrière et confinement Linux Bubblewrap. Six adaptateurs indépendants couvrent des sous-ensembles documentés des rôles des modules GpgFrontend audités.

Ce lot termine le plan Extensions A–E **dans ces périmètres**. Il ne signifie pas que toute la parité GpgFrontend est atteinte. Aucun chargeur ABI Qt/C++/Lua, client IMAP/SMTP ou mécanisme de mise à jour automatique de l’application Azrem n’est ajouté.

## Parcours dans l’interface

Dans **Moteurs & extensions → Modules applicatifs → Paquets signés et éditeurs** :

1. **Examiner un paquet .azmod**. L’hôte vérifie son format, sa signature, son manifeste et ses fichiers sans lancer son programme. L’aperçu affiche version, numéro de publication, catégories de permissions, tailles, empreinte du paquet et empreinte de la clé de l’éditeur.
2. Comparer l’empreinte de l’éditeur à une source indépendante puis **Autoriser cet éditeur** si cette identité convient. Une signature valide seule ne prouve pas l’identité d’un auteur. Aucun éditeur n’est approuvé par défaut ou implicitement par l’examen d’un fichier.
3. **Installer désactivé**. L’installation vérifie à nouveau les octets de l’aperçu, publie une version isolée et sonde le protocole sous Bubblewrap. Le registre ne pointe vers la version qu’après succès. Le module n’a encore ni activation ni accès au contexte.
4. Activer le module et enregistrer explicitement les permissions nécessaires. La permission **réseau** est distincte des données du document ou du profil ; elle ne sert qu’aux actions qui la demandent.
5. Pour mettre à jour, examiner une publication supérieure du même éditeur puis **Mettre à jour et désactiver**. Anciennes permissions et activation ne sont pas reprises, même si les capacités semblent identiques.
6. **Revenir à la version conservée et désactiver** sélectionne une version déjà installée, vérifie sa signature et ses fichiers, la sonde dans le confinement et efface ses permissions. Trois références de versions antérieures au maximum sont conservées ; des retours successifs parcourent les versions retenues.
7. **Révoquer cet éditeur** rend immédiatement ses modules inutilisables. Une réautorisation ne restaure pas les anciens accès : un recontrôle explicite, une activation et de nouvelles permissions sont nécessaires.
8. Retirer un module supprime sa référence du registre. **Nettoyer les versions intactes non référencées** retire seulement les versions signées intactes qui ne servent plus au module ou à son historique. Les fichiers inconnus, modifiés, additionnels et liens sont conservés.

Les formulaires, actions et résultats déclaratifs de D restent disponibles. L’application d’un texte au document est toujours explicite et contrôlée par profil, document et empreinte d’entrée ; elle ne produit jamais un verdict cryptographique.

## Paquet signé v1

Le conteneur est un JSON UTF-8 strict, non compressé, de **16 Mio maximum** :

```text
kind = "azrem-module-package"
version = 1
publisher_key = base64(clé publique Ed25519 de 32 octets)
payload = {
  module_id, module_version, release,
  files: [{path, executable, sha256, content_base64}]
}
signature = base64(signature Ed25519 de 64 octets)
```

La signature porte sur le domaine `Azrem application module package v1` suivi d’un octet nul puis la sérialisation JSON compacte du `Payload` typé, dans l’ordre des champs du SDK Rust. Elle couvre également chemins, droits exécutables et digests des contenus. Vérification stricte via `ed25519-dalek`, refus des clés faibles. L’empreinte d’éditeur est SHA-256 sur les 32 octets de sa clé publique. Le digest de l’aperçu est SHA-256 sur le fichier paquet entier.

Limites supplémentaires :

- Le conteneur refuse plus de 64 entrées et plus de 8 Mio décodés cumulés ; `module.json` est limité à 128 Kio. Le manifeste v1 conserve sa limite de **16 ressources déclarées**, et chaque fichier livré autre que le manifeste doit y figurer : les paquets admis sont donc aussi soumis à ce plafond plus strict.
- Chemins relatifs réguliers, profondeur au plus 8, longueur au plus 200 octets ; ni chemins absolus, `.`/`..`, segments vides, liens ou fichiers spéciaux.
- Nom interne `.azrem-package.json` réservé à la copie attestée du conteneur.
- Version de module SemVer ; numéro de publication positif, au plus `2^53 − 1`, afin d’être représentable exactement dans l’interface.
- Programme Python système `/usr/bin/python3`, ou programme exécutable relatif inclus dans les fichiers. Les arguments absolus sont refusés dans les paquets.
- Toutes les ressources livrées autres que le manifeste figurent dans `manifest.files`. Les ressources exécutables, dont le codec IM, sont signées avec ce droit.

Le SDK inclut seulement les ressources déclarées, le programme relatif et les arguments désignant des fichiers existants. Il ne parcourt pas récursivement un répertoire source et ne reprend pas automatiquement les fichiers adjacents.

## Stockage, publication et reprise

Chaque profil contient :

```text
application-modules.json       registre v2, lit les registres D v1
module-publishers.json         clés publiques, libellés, générations d’autorisation
module-packages/<ID>/<SHA256>/ fichiers d’une publication et conteneur signé
```

Les éditeurs sont limités à 32, les modules actifs dans le registre à 16. Le registre garde jusqu’à 128 compteurs de publication par identifiant, y compris après désinstallation : supprimer puis réinstaller ne doit pas rendre possible un ancien paquet rejoué. Le dernier paquet accepté exact peut être réinstallé après retrait ; une publication plus ancienne demeure refusée. Un changement d’éditeur pour le même identifiant n’est pas accepté automatiquement. Rotation de clé et réinitialisation administrative de ces compteurs ne sont pas des fonctions v1.

Le numéro de publication augmente strictement pour une mise à jour, sa version doit être supérieure à la version courante, et la clé d’éditeur reste épinglée. Le retour arrière est une opération distincte sur l’historique déjà installé ; il ne diminue pas le compteur de publication le plus élevé.

Les fichiers sont préparés dans un dossier temporaire privé, synchronisés avec leurs sous-répertoires, puis publiés par renommage dans un dossier adressé par digest. La référence de registre est publiée atomiquement en dernier, sous le contrôle de révision et d’annulation. Une panne avant cette dernière publication peut laisser du code inerte non référencé ; une nouvelle tentative vérifie ce code avant toute exécution. Une erreur de sonde ne remplace pas la version active. Les versions publiées ne sont pas écrasées en place.

Le stockage est borné à 512 Mio par profil. Le nettoyage ne supprime pas l’historique encore référencé ; pour libérer aussi cet historique, retirer le module puis nettoyer les versions non référencées. Conserver le paquet à réinstaller. Les compteurs anti-rejeu et approbations d’éditeurs restent des métadonnées du profil.

Un déplacement de profil ou du mode portable retrouve les versions par leurs digests, vérifie la signature et les contenus à leur nouvel emplacement puis recapture l’identité, **sans exécuter le module et sans conserver ses permissions ou son activation**. Le changement d’emplacement se matérialise dans le registre lors de la prochaine modification explicite. Les mécanismes de sauvegarde de clés/profil existants ne restaurent pas ces programmes et approbations comme code actif.

## Révocation d’éditeur

Chaque modification de l’autorisation d’un éditeur avance sa génération. L’installation conserve la génération approuvée et l’hôte la contrôle avant invocation. Révoquer puis réautoriser la même clé ne rend donc pas valides les anciennes permissions. Le catalogue les présente comme inactives et affiche `publisher_revoked` jusqu’à renouvellement explicite par recontrôle.

La signature et les octets du paquet conservé sont revérifiés avant exécution, en plus des empreintes d’invocation de D. Modifier un fichier d’un paquet géré ne peut pas être légitimé par un simple recontrôle : il faut une publication signée valide.

Une mise à jour légitime de l’interpréteur système peut en revanche être adoptée par recontrôle : les octets du paquet signé sont d’abord vérifiés, la nouvelle identité du runtime est sondée sous confinement, puis activation et permissions sont retirées. La signature du paquet ne sert pas à approuver silencieusement un runtime changé.

## Confinement Linux réel

Les modules gérés utilisent obligatoirement **`/usr/bin/bwrap`**, sans repli vers une exécution ordinaire si l’outil ou les espaces de noms requis sont indisponibles.

- Espaces de noms séparés, dont processus et réseau ; capacités Linux retirées, `no_new_privs`, nouvelle session et arrêt du groupe/de l’espace de processus à la fin ou à l’annulation.
- Runtime système `/usr` et alias de bibliothèques accessibles en lecture seule.
- Seuls le manifeste et les fichiers attestés du module sont exposés sous `/module`, en lecture seule. Les autres données du profil courant ne sont pas montées. Un profil dont l’emplacement chevauche un runtime monté est refusé pour cette exécution gérée.
- `/proc` isolé, `/dev` minimal, `/tmp` privé en mémoire, limité à 64 Mio. HOME et GNUPGHOME pointent dans ce stockage temporaire.
- Environnement réduit ; aucune variable de session, socket d’agent, cache de navigateur ou répertoire personnel n’est transmis.
- Limites par processus : espace d’adressage de 1 Gio, fichier de 16 Mio, 128 descripteurs, temps CPU au plus délai configuré + 2 s. Le superviseur conserve aussi ses délais muraux et limites JSON/stdout/stderr.
- Réseau absent pour la négociation et les actions ordinaires. Une action déclarant `network` et autorisée pour cette identité partage explicitement le réseau hôte ; certificats système et résolution de noms sont alors exposés. Cette permission est un accès réseau complet, y compris local, pas un filtrage par domaine.

Cela constitue un confinement de fichiers/processus/réseau aux frontières décrites, pas une VM ni un quota cgroup agrégé pour tout un arbre de processus. Le noyau, Bubblewrap, le runtime système et l’interpréteur restent des composants de confiance.

Les **nouveaux manifestes externes** sont également sondés sous Bubblewrap. Les entrées historiques peuvent conserver le mode non confiné, indiqué sur leur fiche ; elles ne sont pas converties silencieusement. Un bouton permet de changer explicitement leur mode en retirant les accès ; les ressources confinées doivent se trouver dans le dossier du module ou dans le runtime système. Les modules gérés ne proposent pas de retrait du confinement. Les **fournisseurs SOP A/B/C restent des processus ordinaires** : cette livraison n’ajoute pas Bubblewrap aux canaux privés SOP.

## Six adaptateurs indépendants

Références amont conservées : hôte GpgFrontend 2.2.3 `f7fd6c66656d7f0e879f6a5702f007c14aa60ad7`, modules `0cddf993b303216d452cc9c9a9ebdb452b59f86e`. Les adaptateurs sont du code Azrem, pas les binaires amont et pas une reprise de leur interface Qt/Lua.

| Rôle amont | Adaptateur Azrem | Ce qui est réellement réalisé | Ce qui n’est pas revendiqué |
| --- | --- | --- | --- |
| `m_pgp_inspect` | `azrem.adapter.pgp-inspect` | Encadrement extérieur des paquets OpenPGP anciens/nouveaux, longueurs partielles, refus des troncatures, algorithmes déclarés dont IDs RFC 9980 30/31/35/36 | Analyse sémantique complète des clés/signatures, décompression, déchiffrement, verdict CRC/cryptographique |
| `m_email` | `azrem.adapter.email` | Métadonnées des en-têtes EML et des parties MIME d’un document texte ; HTML jamais rendu | Comptes et envoi/réception IMAP/SMTP ; le parcours natif Azrem conserve PGP/MIME et ses vérifications |
| `m_gpg_info` | `azrem.adapter.gpg-info` | Version et configuration d’algorithmes du GnuPG système, dans un HOME vide isolé | Inventaire des agents, cartes ou clés du profil personnel |
| `m_key_server_sync` | `azrem.adapter.key-server-sync` | Requête HKP d’index explicite HTTP/HTTPS, résultats bornés et empreintes contrôlées en forme | Import/publication/actualisation par ce module ; ces opérations restent dans l’interface native existante |
| `m_ver_check` | `azrem.adapter.ver-check` | Lecture explicite de métadonnées de publication amont, référence de tag et différences | Mise à jour de l’application Azrem, téléchargement automatique ou authenticité cryptographique des métadonnées distantes |
| `m_im` | `azrem.adapter.im` | Encodage/décodage du transport IM v3 avec livre public, via le codec Rust déjà confronté aux vecteurs amont | Phrase de livre partagée ou opérations cryptographiques dans le module ; elles restent disponibles dans l’éditeur natif |

Les sources et six manifestes sont dans `packaging/extensions/adapters/`. L’adaptateur IM transporte des paquets OpenPGP encadrés et restitue un bloc MESSAGE ; il ne transforme pas un jeton en contenu vérifié. Pour les parcours cryptographiques, utiliser les commandes natives documentées.

Les deux adaptateurs réseau envoient seulement leurs paramètres de requête explicitement renseignés ; ils ne demandent pas le texte du document. Les contrôles d’acceptation utilisent des serveurs HTTP locaux, pas des services publics ou un compte personnel.

## Produire des paquets avec le SDK hors ligne

```bash
cargo build -p azrem-core --example module_package --example im_adapter
strip --strip-unneeded target/debug/examples/im_adapter

# La clé de signature est créée hors du dossier source et n’est jamais empaquetée.
./target/debug/examples/module_package keygen /chemin/prive/publisher.key
./target/debug/examples/module_package pack /chemin/prive/publisher.key \
  packaging/extensions/text-tools 1 /chemin/sortie/text-tools_1.azmod
./target/debug/examples/module_package inspect /chemin/sortie/text-tools_1.azmod

# Les six adaptateurs ; incrémenter la publication pour les futures mises à jour.
python3 scripts/build-module-adapters.py --key /chemin/prive/publisher.key \
  --output /chemin/sortie/adapters --release 1
```

La clé du SDK est une graine Ed25519 locale de 32 octets, fichier réservé au propriétaire, **non chiffré par cet outil**. Elle doit être conservée pour signer les futures publications de la même identité. La commande refuse un fichier de clé accessible aux autres et une clé placée dans le répertoire source. Les sorties existantes ne sont pas écrasées. Aucun éditeur de développement n’est ajouté aux approbations de l’application.

Le codec IM natif livré dans le paquet est lié pour la plateforme de construction ; la cible contrôlée ici est Linux x86-64. Python 3 et Bubblewrap sont des dépendances système, y compris lors de l’exécution de l’AppImage.

## Validation et reproduction

La suite comprend **107 tests Rust automatiques** (32 bureau + 75 core), trois contrôles historiques optionnels, et **65 tests UI** à IPC simulé. Les tests E vérifient signatures, absence d’exécution à l’examen, permissions, empreinte d’aperçu, révisions, générations d’éditeur, replay, échec de mise à jour, fichiers altérés, chemins, nettoyage, retour arrière et déplacement de profil. Le test UI supplémentaire retarde le catalogue initial et vérifie que la saisie attend sa fin : le rafraîchissement ne doit pas retirer le focus à un éditeur déjà devenu interactif.

Les essais Bubblewrap utilisent réellement les espaces de noms : témoin extérieur invisible, écriture système refusée, réseau absent sans accord et descendants nettoyés. Le contrôle SDK exécute les six paquets signés, les opérations GnuPG réelles, le codec IM natif, des données MIME/paquets tronqués et deux serveurs réseau locaux ; l’autorisation réseau est refusée avant accord.

```bash
cargo test --workspace -- --test-threads=1
cargo clippy --workspace --all-targets -- -D warnings
npm run build
npm run test:ui

cargo build -p azrem-core --example module_package --example im_adapter \
  --example check_module_adapters --example managed_module_fixture
strip --strip-unneeded target/debug/examples/im_adapter
python3 scripts/check-module-adapters.py
python3 scripts/check-module-packages-native.py target/debug/azrem
python3 scripts/check-module-packages-native.py \
  target/debug/bundle/appimage/Azrem_0.18.0_amd64.AppImage --extract
```

Les essais natifs utilisent des clés d’éditeur et profils temporaires, jamais les approbations ni le trousseau personnel. Les paquets Linux de l’application restent des compilations de développement non signées, distinctes des signatures des modules `.azmod`. Le montage FUSE n’est pas validé dans cet environnement ; l’AppImage est contrôlée en extraction.

Résultats finaux : 32 tests bureau et 75 tests core réussis, trois ignorés, dans la **suite entière en série**, puis 65 tests UI, Clippy sans avertissement, six adaptateurs signés exécutés réellement sous Bubblewrap et scénarios natifs sur binaire/AppImage. Le journal de référence est `target/debug/checks-0.18.0-rust.log`, avec état final et code 0 dans `checks-0.18.0-rust-status.json`.

Deux passages précédents avec concurrence ont rencontré des erreurs GnuPG 2.4.4 intermittentes : `Corrupted protection` à la génération RSA et code 3 du fournisseur SOP privé. Le RSA a ensuite réussi isolément, le test SOP privé cinq fois isolément, puis les deux dans la suite entière en série. Aucun contrôle cryptographique ni test n’a été désactivé ou assorti d’une relance automatique ; la cause de ces échecs concurrents n’est pas établie par ce lot. Le résultat de référence est celui de la commande en série ci-dessus.
