# Azrem 0.2 — premier lot OpenPGP de l’audit

Cette version implémente les parcours prioritaires d’échange de clés privées, d’opérations combinées et de rapports de signatures. Elle ajoute aussi les signatures intégrées/en clair, le chiffrement symétrique et le choix de sortie fichier ASCII/binaire.

## Clés privées : sauvegarde et restauration

Dans **Identités & clés**, choisir une identité privée OpenPGP :

1. Choisir **Complet** ou **Minimal** dans le contenu de l’export privé.
2. Choisir ASCII (`.secret.asc`) ou binaire (`.secret.gpg`).
3. Saisir éventuellement la phrase secrète actuelle ; sinon GnuPG utilise son agent et Pinentry.
4. Cliquer **Exporter la clé privée OpenPGP** et choisir un nouveau fichier.
5. Dans une autre installation/trousseau Azrem, cliquer **Importer un fichier**, sélectionner la sauvegarde et fournir sa phrase secrète si nécessaire.

Le mode complet exporte les données privées du certificat et de ses sous-clés avec ses informations publiques. Le mode minimal utilise `export-minimal` de GnuPG pour retirer les certifications non essentielles ; il ne signifie pas « sans sous-clés privées ». Les clés exportées conservent la protection de leur phrase secrète existante ; un ancien import non protégé ne devient pas chiffré du seul fait de l’export.

L’import depuis un fichier transmet directement les octets à GnuPG : les clés binaires ne sont plus forcées en UTF-8. Le collage reste un import de texte. Les compteurs ajoutées/inchangées/privées ajoutées sont affichés, avec des compteurs plus détaillés dans la réponse backend. Les sauvegardes sont écrites sans écrasement, avec permissions `0600` sous Unix.

Le chiffrement d’une clé privée PQ reste une sauvegarde `.azkey`, distincte d’un export OpenPGP.

## Chiffrer + signer

Dans l’espace OpenPGP :

1. Cocher un ou plusieurs destinataires.
2. Choisir sa clé privée de signature.
3. Saisir le texte, ou choisir le fichier source.
4. Utiliser **Chiffrer + signer**.

GnuPG réalise une véritable opération `--sign --encrypt`, pas une juxtaposition de signature et de ciphertext dans un format maison.

## Déchiffrer + vérifier

**Déchiffrer + vérifier** déchiffre, contrôle les signatures et produit un rapport. Le signataire attendu est facultatif : s’il est choisi, au moins une signature valide doit correspondre à son certificat primaire ; toutes les autres signatures présentes doivent également être valides.

Le contenu est restitué uniquement si :

- le déchiffrement et son contrôle d’intégrité réussissent ;
- au moins une signature est présente ;
- toutes les signatures sont cryptographiquement valides et leurs empreintes identifiées ;
- aucune signature/clé n’est déclarée expirée ou révoquée dans les statuts de signature utilisés ;
- le signataire attendu, s’il est renseigné, correspond ;
- le processus GnuPG réussit.

Sinon le rapport reste visible, mais la sortie texte est vide et aucun fichier de destination n’est publié. Une sortie existante n’est jamais remplacée. Cette politique stricte s’applique aussi aux cas de signature historique dont la clé est aujourd’hui expirée : le rapport explique l’état, sans acceptation automatique.

**Déchiffrer** seul effectue le déchiffrement avec contrôle d’intégrité mais ignore volontairement les signatures (`--skip-verify`). Il n’affiche pas « signature valide » et retire le précédent rapport de l’écran. Cela permet notamment de lire un message sans disposer de la clé publique de son expéditeur, sans prétendre l’avoir authentifié.

## Types de signature et formats

Ouvrir **Options OpenPGP** :

- **Détachée** : contenu original dans Entrée, signature dans son champ dédié ; pour les fichiers, choisir séparément contenu et signature à la vérification.
- **Intégrée** : un message OpenPGP signé contient les octets originaux ; le placer dans Entrée ou le choisir comme fichier et utiliser Vérifier.
- **En clair** : message `BEGIN PGP SIGNED MESSAGE`, réservé à du texte UTF-8 ; choisir le même type pour sa vérification. Les règles OpenPGP de canonicalisation des signatures en clair s’appliquent.

La case **Sorties de fichiers en ASCII** choisit `.asc` au lieu de `.gpg` / `.sig`. Les sorties fichier sont binaires par défaut ; les textes de l’éditeur restent en ASCII. Les signatures en clair sont toujours textuelles. Les limites de traitement en mémoire de 16 Mio de clair et 32 Mio de document restent applicables.

## Chiffrement symétrique

Ouvrir Options OpenPGP, saisir et confirmer une phrase d’au moins 12 caractères puis utiliser **Chiffrer par phrase secrète**, sans sélectionner de clé. GnuPG produit un message OpenPGP symétrique avec AES-256 et son S2K natif. La même phrase, saisie dans le champ facultatif ou via Pinentry, permet le déchiffrement. Le cache des clés symétriques est désactivé à la création.

Ce S2K OpenPGP n’est pas l’Argon2id du coffre PQ Azrem. **Déchiffrer + vérifier** ne publiera pas un message symétrique non signé ; utiliser Déchiffrer pour ce cas.

## Rapport de signatures

Chaque signature dispose d’une fiche :

- état valide, incorrect, clé publique manquante ou non vérifiable ;
- identité annoncée, Key ID, empreinte de signature et du certificat primaire ;
- date de création et expiration de la signature lorsqu’elles sont disponibles ;
- identifiants d’algorithmes de clé et de hachage ;
- confiance/validité `TRUST_*` renvoyée par GnuPG ;
- avertissements de clé expirée/révoquée ou de signature expirée.

Le champ de confiance ne modifie pas Owner Trust et ne remplace pas une comparaison d’empreinte. Une confiance « non définie » n’invalide pas à elle seule une bonne signature cryptographique. Le rapport et les libellés sont disponibles en français, anglais et kabyle ; les diagnostics techniques bruts des erreurs restent ceux de GnuPG.

Le statut machine vient d’un fichier temporaire privé dédié (`--status-file`), séparé du contenu et des diagnostics. Les UID sont décodées après découpage des enregistrements puis échappées dans l’interface. Les tampons de clair non validé sont effacés via `Zeroizing` lorsqu’ils sont abandonnés.

## Tests du lot

Contrôles terminés : **10 tests Rust et 6 tests d’interface réussis**, Clippy sans avertissement, compilation TypeScript/Vite, binaire Linux reconstruit et démarrage graphique contrôlé dans un répertoire de données d’essai. Paquets DEB/RPM de développement 0.2 générés avec le nom et l’icône Azrem.

- Restaurations réelles de clés privées complètes ASCII et minimales binaires dans des trousseaux neufs, puis signature **et déchiffrement** avec les clés restaurées.
- Message chiffré et signé pour deux destinataires, vérifié par chacun ; signature manquante, clé publique inconnue, signataire attendu incorrect et ciphertext altéré.
- Signatures détachées, intégrées, en clair et message comportant deux signatures réelles ; signature détachée altérée.
- Chiffrement symétrique et mauvaise phrase secrète.
- Parseur : signatures multiples, états expirés/révoqués et UID contenant une fausse ligne de statut échappée.
- Commandes desktop : import binaire, sauvegarde privée, permissions, publication atomique vérifiée, refus des sorties non validées et collisions.
- Interface : routage des exports/imports, actions combinées, affichage multi-signatures, retrait d’un ancien rapport et absence de contenu publié en cas d’échec. Ces tests d’interface simulent l’IPC ; les tests Rust exécutent réellement GnuPG.

## Suite de la parité

Ce lot traite O05–O08, O11/O12, F02, I01/I02, I07 et le parcours individuel de sauvegarde/restauration de l’audit initial. Les rapports couvrent plusieurs signatures reçues, mais l’interface ne sélectionne toujours qu’une clé pour créer une signature. L’import dispose de compteurs mais pas encore du dialogue complet de l’amont.

Le lot suivant de cycle de vie des clés — UID, expiration, sous-clés, révocation, suppression, changements de phrase secrète — est désormais livré dans [la version 0.3](KEY-LIFECYCLE-0.3.md). Les autres écarts restent suivis dans [FEATURES.md](FEATURES.md). La parité globale n’est pas déclarée acquise.
