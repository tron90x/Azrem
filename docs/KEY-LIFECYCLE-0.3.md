# Azrem 0.3 — cycle de vie des clés OpenPGP

## Accès

Ouvrir **OpenPGP → Identités & clés**, puis choisir un certificat dans **Clé sélectionnée**. Le panneau **Gestion de la clé OpenPGP** charge ses détails et les opérations disponibles. Les libellés sont proposés en français, anglais et kabyle.

Les actions sont limitées au trousseau Azrem. Les opérations de certification exigent une primaire privée locale disponible ; les clés publiques seules, les primaires privées absentes et les clés sur carte sont affichées comme telles. Les cartes à puce et leurs PIN relèvent du futur contrôleur matériel.

## Détails du certificat

- Empreintes et IDs de la primaire et de chaque sous-clé.
- Algorithme, courbe, taille et usages propres **C/S/E/A**, sans assimiler une primaire de certification à une clé de signature.
- Dates de création et d’expiration, état expiré/révoqué/désactivé.
- Version du certificat lue dans son export public ; dernière mise à jour lorsque GnuPG la fournit, sans inventer de date en son absence.
- Owner Trust et validité GnuPG affichés séparément de la disponibilité du matériel privé.
- Présence privée locale, stub absent ou référence de carte ; références ADSK identifiées.
- Toutes les UID, l’UID principale telle qu’ordonnée par GnuPG, leurs dates, leur état et leurs certifications.

Les certifications d’UID sont listées, mais ne sont pas soumises ici à une nouvelle vérification cryptographique complète des signatures tierces. Le panneau les marque **Non vérifiée ici** lorsque GnuPG ne rapporte pas un contrôle. L’édition d’Owner Trust et la certification d’autres clés font partie du lot suivant.

## UID

Le formulaire permet d’ajouter une identité avec nom, courriel et commentaire facultatif. Les contrôles et délimiteurs de format sont refusés ; GnuPG reçoit un argument UTF-8 complet, sans shell.

Pour une UID textuelle active sélectionnée, il est possible de :

- la définir comme UID principale ;
- la révoquer avec le motif standard GnuPG « UID no longer valid » ;
- la supprimer de la copie locale du certificat.

Au moins une UID textuelle active doit subsister. Les actions utilisent le hash de l’UID dans l’API et le retrouvent dans l’état courant du certificat avant d’agir ; les indices d’un ancien écran ne sont pas acceptés comme cibles. Les identités avec attribut/photo sont affichées, sans assistant de création ou de modification d’image.

Une suppression locale ne retire pas les copies déjà distribuées ; une révocation accompagne le certificat public mis à jour.

## Expiration

Choisir la **primaire** ou une **sous-clé précise**, puis une durée, une date exacte `YYYY-MM-DD` ou **Sans expiration**. Le backend valide les dates calendaires et les durées bornées, puis appelle `--quick-set-expire` avec l’empreinte complète.

La primaire borne la validité du certificat entier. La prolonger ne prolonge pas automatiquement les sous-clés ; chacune possède sa propre échéance. Le renouvellement d’une primaire déjà expirée est pris en charge lorsqu’elle est encore privée, locale et non révoquée. Une révocation n’est pas annulée par un changement d’expiration.

Les clés créées conservent une validité initiale d’un an, ajustable ensuite depuis ce panneau.

## Sous-clés

Le formulaire ajoute des sous-clés de **chiffrement**, de **signature** ou d’**authentification**, avec leur propre expiration :

- RSA **4096 bits par défaut** ou RSA 3072 bits ;
- famille Curve25519 : Ed25519 pour signer/authentifier, cv25519 pour chiffrer.

La révocation d’une sous-clé emploie son empreinte complète dans le contexte de sa primaire. La cible doit appartenir au certificat sélectionné. Le motif et la description sont inclus dans l’opération GnuPG. La révocation de la sous-clé ne révoque pas la primaire ou les autres sous-clés.

La suppression physique d’une sous-clé seule, la création d’ADSK et le transfert vers une carte ne sont pas proposés dans ce lot. Les ADSK déjà importées sont reconnues comme des références restreintes à une autre clé et exclues des changements de phrases secrètes du certificat.

## Révocation de la primaire

Deux parcours sont proposés :

1. **Exporter un certificat de révocation de la primaire** : choisir un motif et une description puis un nouveau fichier `.rev`. Cette exportation ne révoque pas encore la clé.
2. **Importer un certificat de révocation de la primaire**, ou **Révoquer la clé sélectionnée** : la seconde action génère puis importe le certificat dans le trousseau local.

Le certificat de révocation permet à son détenteur de révoquer la clé : conserver le fichier en conséquence. Il est écrit sans écrasement et avec permissions `0600` sous Unix.

L’import dédié effectue un contrôle structurel et exige une empreinte d’émetteur dans les sous-paquets **hachés**, égale à celle de la primaire sélectionnée. Les IDs courts ou champs d’émetteur non hachés ne suffisent pas. Seuls des paquets de révocation de primaire sont acceptés dans ce parcours, puis **GnuPG vérifie les signatures et applique l’import**. Les fichiers de révocation automatiques de GnuPG avec préambule et marqueur neutralisé sont normalisés pour cette vérification.

Une révocation doit être distribuée aux correspondants via la clé publique mise à jour. Ce lot ne publie rien automatiquement sur un serveur. La révocation ne détruit pas les secrets privés et ne rend pas les anciens ciphertexts indéchiffrables.

L’import OpenPGP générique reste un import de clés/mises à jour GnuPG, susceptible d’intégrer des révocations valides. La sélection stricte de cible et la confirmation décrites ici concernent les commandes de gestion et l’import dédié.

## Suppression

La commande **Supprimer du trousseau** propose :

- partie publique seulement, pour un certificat sans partie privée enregistrée ;
- parties privées du trousseau seulement, en conservant le certificat public ;
- parties publique et privées.

Les commandes de révocation/suppression du panneau demandent une confirmation explicite, remise à zéro après l’opération. Le backend refuse une commande destructive dont `confirmed` n’est pas vrai. Une suppression de stub local n’efface pas une clé physique sur une carte.

Les secrets sont supprimés **par empreinte de partie exacte** (`fpr!`), en excluant les ADSK externes : la suppression globale native de GnuPG 2.4.4 parcourt aussi ces références. Un test réel vérifie que la clé référencée reste capable de déchiffrer après suppression du certificat porteur. Si du matériel privé non restreint est partagé par plusieurs certificats, la suppression privée automatique est refusée avant de commencer.

La sauvegarde privée et la restauration du lot 0.2 restent accessibles depuis le même écran. Après suppression, les sélections de destinataires et de signataire sont actualisées pour ne pas conserver une cible disparue.

## Changer les phrases secrètes

Choisir **toutes les parties privées locales** ou une primaire/sous-clé locale précise, saisir la phrase actuelle et deux fois la nouvelle phrase. Une ancienne clé non protégée utilise une phrase actuelle vide ; la nouvelle doit contenir au moins 12 caractères, au plus 255 octets UTF-8 et aucun délimiteur de ligne/NUL.

Sur la compilation Unix, Azrem parle au gpg-agent de **ce trousseau** via son socket Assuan :

1. identification des keygrips locaux, sans carte ni référence ADSK ;
2. effacement des entrées de cache concernées et contrôle de chaque phrase actuelle (`PASSWD --verify`) avant tout changement ;
3. changement de protection (`PASSWD`), avec réponses distinctes à `PASSPHRASE` et `NEW_PASSPHRASE` ;
4. nettoyage des entrées de cache concernées.

Si les sous-clés ont des phrases différentes, choisir chaque partie séparément. Le mode groupé refuse une phrase actuelle qui ne correspond pas à toutes les parties concernées avant de commencer. Une clé publique, une carte ou une référence externe n’est pas re-protégée par ce mécanisme.

Les phrases circulent en mémoire/IPC et sur le canal local de l’agent, pas dans argv ni dans un fichier de mots de passe. Les tampons Rust possédés sont protégés avec `Zeroizing`, avec les limites mémoire JS/FFI déjà documentées.

Le changement de plusieurs fichiers privés n’est pas une transaction atomique face à un arrêt système : en cas d’erreur en cours d’exécution, Azrem tente de restaurer les parties déjà changées ; il signale explicitement une éventuelle restauration incomplète. Le chemin est validé sur Linux ; il est annoncé indisponible par le backend sur les compilations non Unix.

Pour les autres opérations privées du panneau, la phrase actuelle est facultative : un champ vide laisse le fonctionnement habituel de gpg-agent/Pinentry intervenir.

## Implémentation et contrôles

- `openpgp/details.rs` : modèle des certificats, UID, certifications et parties privées ; analyse des listes GnuPG.
- `openpgp/lifecycle.rs` : opérations typées, cibles validées, expiration, UID, sous-clés, révocation et suppression.
- `openpgp/interaction.rs` : protocole des commandes interactives, prompts connus uniquement, arrêt sur un prompt inconnu et limite de 90 secondes.
- `openpgp/agent.rs` : changement des protections privées via le socket de l’agent.
- `openpgp/packets.rs` : lecture de version publique et contrôle structurel/cible des certificats de révocation ; l’authentification reste déléguée à GnuPG.
- Les requêtes du store sont sérialisées par instance. Après une mutation, le trousseau et les détails sont relus ; l’interface tente aussi une relecture après erreur.

Les tests réels couvrent les UID multiples, UID principale, suppression/révocation et dernier UID, expiration indépendante et renouvellement d’une clé expirée, sous-clés E/S/A, révocation par empreinte, certificats tronqués/altérés/d’une autre clé, certificats automatiques GnuPG, suppressions et restauration, anciennes phrases erronées, phrases Unicode/`%`, clés initialement non protégées, phrases différentes par sous-clé et primaire privée absente. Le profil RSA 4096 est également exercé. Les références ADSK ne doivent ni changer la phrase de la clé référencée ni supprimer sa partie privée avec le certificat porteur.

Les tests du backend passent par de vraies requêtes JSON et GnuPG. Les tests d’interface simulent l’IPC pour contrôler les formulaires, cibles, confirmations, réactualisation et cas publics en lecture seule ; ils ne remplacent pas une campagne manuelle de chaque dialogue Pinentry. La version de référence de la campagne est **GnuPG 2.4.4 sur Linux**.

Validation finale 0.3 : **16 tests Rust et 8 tests d’interface réussis**, Clippy sans avertissement, compilation TypeScript/Vite et binaire Linux reconstruits, démarrage graphique contrôlé dans un répertoire de données d’essai. Paquets DEB/RPM de développement générés avec le nom et l’icône Azrem. Le premier essai UI avait expiré lors de la navigation initiale ; la surveillance Vite exclut désormais les sorties Rust/tests et les relances complètes ont réussi.

Voir [FEATURES.md](FEATURES.md) pour le reste de la parité : confiance/certifications, groupes/catégories/recherche, serveurs, profils, cartes, traitement de fichiers avancé et moteurs OpenPGP supplémentaires.
