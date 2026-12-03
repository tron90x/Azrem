# Azrem

Application de bureau Linux indépendante, inspirée des usages de **GpgFrontend**, avec deux espaces cryptographiques et une interface **français / anglais / kabyle (latin, `kab`)**.

## Version 1.2.0 — Mode « Post-Quantique d’abord » (*PQ-First*) & terminologie kabyle `Aglezkwantum`

Azrem **1.2.0** démarre directement sur l’espace **Post-Quantique** (*`Aglezkwantum`* en kabyle, d’après le lexique informatique de Samiya At Velaid) avec **`X25519+FrodoKEM-1344-SHAKE + SLH-DSA-SHA2-256f`** par défaut, 4 profils Catégorie NIST 5, chiffrement symétrique par phrase secrète (`Argon2id + XChaCha20-Poly1305`) en Vue simple et Vue avancée, et OpenPGP conservé en mode compatibilité (Git, Thunderbird, archives) avec avertissement CNSA 2.0 / 2027 :

- **Interface adaptative (Vue simple / Vue avancée)** : démarrage en **Vue simple** épurée par défaut pour les usages quotidiens, bascule vers la **Vue avancée** mémorisée entre les sessions, et **Assistant de démarrage (Onboarding Wizard)** en 4 étapes animées et 3 langues.
- **Cryptographie Post-Quantique diversifiée (4 profils Catégorie NIST 5 — mode PQ par défaut)** :
  - **`X25519+FrodoKEM-1344-SHAKE` + `SLH-DSA-SHA2-256f`** *(par défaut — réseau non structuré recommandé ANSSI/BSI + hachage pur FIPS 205)*
  - **100 % sans réseaux (codes correcteurs + hachage pur)** : `X25519+HQC-256` + `SLH-DSA-SHA2-256f`
  - **Hybride ANSSI/BSI compact** : `X25519+ML-KEM-1024` + `Ed25519+ML-DSA-87`
  - **CNSA 2.0 pur compact** : `ML-KEM-1024 + ML-DSA-87` *(rétrocompatibilité complète en lecture pour les anciennes clés ML-KEM-768/ML-DSA-65)*
  - Support complet PQ v2 **multi-destinataires** (mixtes), **chiffrement de fichiers en flux (`AZPQ2`)** et **chiffrement symétrique par phrase secrète (`Argon2id + XChaCha20-Poly1305`)**.
- **Mode CLI (`azrem-cli`) & intégration Git** : signature et vérification automatiques de commits et tags Git (`azrem-cli git setup`), automatisation de scripts PQ v2 (`--stream`, `--json`) et OpenPGP isolé. Voir le [tutoriel CLI & Git](docs/CLI-GIT-TUTORIAL.md).
- **Synchronisation chiffrée multi-appareils** : synchronisation de bout en bout (`Argon2id + XChaCha20-Poly1305`) via **dossier synchronisé** (Syncthing, Nextcloud, USB, NAS) ou **serveur WebDAV HTTPS**, avec détection de conflits et inspection préalable avant restauration.
- **Sauvegardes résilientes hors ligne** :
  - **Partage de secret de Shamir (SSSS)** authentifié sur `GF(256)` + `XChaCha20-Poly1305` ;
  - **Fiche papier imprimable (Paperkey)** avec QR codes découpés et sommes de contrôle `CRC-16`.
- **Cartes à puce OpenPGP avancées** : détection et bascule multi-cartes, génération de clés directement sur carte, et configuration des **Touch Policies (UIF)** YubiKey.
- **7 thèmes complets hors ligne**, dont **Djurdjura — crépuscule** (`Ǧerǧer — tameddit`) et le nouveau thème **Pax Romana — siècle d’or** (`Pax Romana — tasut n wureɣ`, verre porphyre dépoli, or d’Aureus et filigrane architectural Panthéon / Colisée / Colonne Trajane).
- **Distribution Linux complète** : paquets `.rpm`, `.deb`, `AppImage`, **Flatpak (Flathub)** et support natif **Wayland**.

---

**Version 0.23.0** : ajout de la **recherche WKD (Web Key Directory)** et de l'**API VKS dédiée** (`/vks/v1/upload` et `request-verify`), de la **vérification par QR Code (`OPENPGP4FPR:`) et empreinte visuelle** (blocs, Randomart et comparaison instantanée), du **support des cartes à puce OpenPGP (YubiKey / Nitrokey)**, de l'**Espace PQ v2** (multi-destinataires 1–64 et chiffrement de fichiers en flux `AZPQ2` rétrocompatible v1), des **signatures multi-signataires OpenPGP**, de la **visualisation graphique de la chaîne de confiance (Web of Trust)**, de la prise en charge des **éditeurs riches (WYSIWYG / iframes same-origin / Shadow DOM)** et des **pièces jointes** dans les extensions navigateur, ainsi que du 6e thème **Djurdjura — crépuscule** (`Ǧerǧer — tameddit`, verre dépoli & animations).

**Rendu Linux 0.22.2** : la restriction globale `HardwareAccelerationPolicy::Never`, héritée du contournement Mint/Intel i965, est retirée du lancement normal. WebKit conserve sa politique native ; le filtre de codecs GStreamer reste actif et le mode logiciel est disponible explicitement. Les deux modes passent les contrôles natifs Mint/X11 avec vérification des pixels affichés. **L’utilisateur confirme que ce correctif résout l’écran noir sur son poste Fedora Silverblue.** [Correction, comparaison et paquet 0.22.2](docs/RENDERING-0.22.2.md). L’écran de secours et les étapes de démarrage du [diagnostic 0.22.1](docs/STARTUP-0.22.1.md) sont également présents.

## Version 0.22 — actions navigateur avec approbation native

Les [extensions navigateur 0.2](docs/BROWSER-ACTIONS-0.22.md) ajoutent **chiffrement, chiffrement signé, signature détachée, déchiffrement et vérification** avec GnuPG/rPGP sur les champs texte HTTP(S) pris en charge. Le bouton Azrem accorde un accès ponctuel au champ ; le texte est prévisualisé, sa transmission confirmée, puis chaque demande est approuvée dans **Azrem → Profils & sauvegardes → Intégration navigateur**. Le résultat ne remplace le champ qu’après une confirmation distincte, sans envoi de formulaire. Aucun accès permanent aux sites ; aucune phrase ni clé privée dans le navigateur.

Validation 0.22 : **124 tests Rust en série**, trois contrôles optionnels ignorés, **85 tests UI**, **19 tests des extensions**, un test de paquets et quatre tests d’installateur. Les parcours avec **Firefox et Chromium réellement chargés**, action `activeTab`, vraie approbation native et vrais résultats cryptographiques passent sur binaire et AppImage finale en extraction. Les paquets Linux sont dans `target/debug/bundle/`, les extensions dans `target/browser-extensions/`. [Installation, usage, limites et empreintes](docs/BROWSER-ACTIONS-0.22.md).

### Point 4 — premier éditeur courriel réel validé

**[Roundcube 1.7.5 en mode texte brut](docs/BROWSER-ROUNDCUBE-0.22.md)** est validé dans Firefox et Chromium, sur binaire et AppImage en extraction : rédaction réelle, chiffrement signé approuvé dans Azrem, réinsertion confirmée, sauvegarde et réouverture du brouillon IMAP, déchiffrement vérifié et retour du texte exact. Les adresses et l’objet restent inchangés ; une cible modifiée est refusée dans Chromium. Une lecture IMAP indépendante vérifie les brouillons chiffrés et le compteur SMTP reste à zéro. Exécution reproductible : `npm run prepare:webmail`, puis `npm run test:webmail` ; rapports dans `target/debug/checks-roundcube-{binary,appimage}.json`.

### Pont Native Messaging — socle 0.21

Le **pont Native Messaging** relie un connecteur léger `azrem-native-host` à l’application ouverte par une socket Unix privée, sans HTTP ni port réseau. Il est désactivé par défaut et propose uniquement la négociation de version, l’état, les profils autorisés et les résumés publics des clés GnuPG/rPGP. Les autorisations sont explicites par navigateur/identifiant d’extension et profil ; le coffre verrouillé bloque les catalogues. L’installateur génère les manifestes Firefox/Chrome/Chromium et préserve les fichiers étrangers ou modifiés. [Installation, protocole et périmètre](docs/BROWSER-BRIDGE-0.21.md).

Validation du pont : **121 tests Rust en série**, **84 tests UI**, quatre tests d’installateur, compilation et Clippy. Le trajet natif complet utilise le vrai connecteur et l’application sur binaire/AppImage, avec installation isolée, lecture publique, refus des accès non approuvés et privés, révocation et fermeture.

### Historique des extensions navigateur 0.1 — deuxième point

Les [extensions Firefox et Chrome/Chromium](docs/BROWSER-EXTENSIONS-0.1.md) ajoutent un panneau fr/en/kab partagé : profil actif autorisé, moteur GnuPG/rPGP, identité locale et clés publiques destinataires. Permissions limitées à Native Messaging et stockage ; références d’empreintes en session, catalogue non persisté. **13 tests Node/Playwright et un test de paquets** complètent les parcours avec extensions réellement chargées dans **Firefox et Chromium**, connecteur et application réels, sur profils temporaires. Les archives sont sous `target/browser-extensions/` après `npm run build:extensions`. Firefox est livré non signé pour chargement temporaire, Chrome en dossier décompressé/ZIP de développement. Aucune action cryptographique ni intervention dans les pages n’est encore livrée.

### Thèmes complets conservés

**Azrem reste le thème par défaut**, avec Material Design conservé. Le sélecteur **Thème**, sous la langue, ajoute dans l’ordre **Fluent Design** (ardoise/bleu, Noto Sans), **Contraste élevé** (noir/blanc, Atkinson Hyperlegible, grands contrôles et focus épais), puis **Nord** (bleu polaire, IBM Plex Sans et Mono). Chacun couvre composants, typographie, états, confirmations et barre de titre intégrée avec commandes natives. Les polices sont embarquées hors ligne ; le choix est mémorisé sans reconstruire les saisies. [Guide et périmètre 0.20](docs/THEMES-0.20.md).

Les termes kabyles **Sifeḍ** pour exporter et **taskint** pour manifeste sont conservés. Les thèmes gardent leurs contrôles natifs documentés, avec fermeture protégée, coffre et restauration. Les dialogues de fichiers restent ceux du système. Le [guide 0.19](docs/THEMES-0.19.md) conserve l’historique du thème Material.

### Socle Extensions A–E

La [livraison E](docs/EXTENSIONS-E-0.18.md) ajoute les paquets `.azmod` signés Ed25519, éditeurs approuvés par profil, installation et mises à jour explicites, versions conservées, retour arrière et confinement Linux Bubblewrap obligatoire pour les modules gérés. Les permissions sont retirées à chaque installation, mise à jour, retour arrière ou renouvellement d’identité. Six adaptateurs indépendants couvrent des sous-ensembles vérifiés des rôles amont : inspection OpenPGP/EML, informations GnuPG, recherche HKP, publications et transport IM v3. Le [SDK déclaratif D](docs/EXTENSIONS-D-0.17.md), les [opérations privées SOP C](docs/EXTENSIONS-C-0.16.md), [documents/flux B](docs/EXTENSIONS-B-0.15.md), le [socle A](docs/EXTENSIONS-A-0.14.md) et la [matrice amont](docs/EXTENSIONS-AUDIT-A.md) restent documentés. L’API ne charge pas les binaires Qt/Lua de GpgFrontend ; les fournisseurs SOP et les entrées historiques non confinées conservent leur périmètre explicite.

Les corrections de [fermeture et de géométrie](docs/STABILITY-0.13.1.md) et la sélection privée des deux éléments GStreamer de base sont conservées. Les scénarios natifs E couvrent un module signé réellement confiné, son formulaire, l’application ciblée, le retour arrière sans permissions, la révocation d’éditeur, le coffre et la fermeture/restauration. Le montage FUSE reste refusé dans l’environnement de contrôle ; le lancement AppImage est vérifié en extraction.

- **OpenPGP** : GnuPG système, trousseau Azrem isolé, génération RSA **4096 bits par défaut**, RSA 3072, familles 25519/448, courbes NIST/Brainpool/secp256k1 si annoncées. Génération avancée avec primaire de certification, jusqu’à 8 sous-clés et usages/expirations indépendants. Import/export public et privé ASCII/binaire, chiffrement multi-destinataires, opérations combinées, signatures détachées/intégrées/en clair, symétrique AES-256 et rapports multi-signatures.
- **Post-quantique distinct** : identités **ML-KEM-1024 + ML-DSA-87 par défaut** (catégorie NIST 5), ou ML-KEM-768 + ML-DSA-65 (catégorie 3), clés privées protégées par Argon2id + XChaCha20-Poly1305, import/export, déverrouillage en mémoire, chiffrement mono-destinataire et signatures détachées. Texte et fichiers binaires jusqu’à **16 Mio**.
- **Gestion OpenPGP** : cycle de vie des UID et sous-clés, photos JPEG d’attributs utilisateur, exports ciblés de sous-clés, suppression physique publique/privée par empreinte exacte, révocations et phrases secrètes locales. Exports collectifs et expirations des clés marquées avec rapports par certificat ; filtrage des secrets ADSK étrangers dans les exports privés. [Périmètre 0.12](docs/KEYS-ADVANCED-0.12.md).
- **Confiance et organisation** : Owner Trust individuel/collectif/par groupe, certifications d’UID tierces locales ou exportables, vérification/révocation ciblées, groupes OpenPGP persistants et imbriqués, catégories colorées par espace, recherche multi-UID, filtres, tri et marquage.
- **Serveurs de clés** : recherche HKP/HKPS, aperçu sans import, import par empreinte complète contrôlée, publication des seules parties publiques et actualisation de clés sélectionnées avec rapport individuel. Serveur personnalisable ; opérations réseau explicites.
- **Fichiers et dossiers** : OpenPGP en flux sans limite applicative de 16 Mio, lots de 1 à 256 fichiers, ajout récursif avec conservation des chemins et dossiers vides, progression/annulation et sorties sans écrasement. Archives TAR/TAR.GZ en flux et extraction atomique dans un nouveau dossier. Journal par profil et reprise explicite après panne au niveau du fichier, avec contrôle des empreintes, sans mot de passe enregistré. PQ v1 conserve sa limite de 16 Mio par fichier. [Périmètre 0.10](docs/FILES-TREES-0.10.md).
- **Éditeur et courriel** : jusqu’à 16 documents indépendants ; EML et PGP/MIME, alternatives texte/HTML, ressources CID, en-têtes protégés RFC 9788 et historiques v1, Cc/Reply-To/fils de discussion, réponses et transferts assistés dans de nouveaux brouillons. HTML affiché en source uniquement. Corpus réellement lu/vérifié dans Thunderbird et NeoMutt ; différences de rendu documentées. [Guide 0.11](docs/MAIL-ADVANCED-0.11.md).
- **Messagerie instantanée** : transport **GpgFrontend IM v3** dans les onglets texte OpenPGP GnuPG/rPGP, avec phrase partagée facultative non enregistrée, limites explicites et vecteurs amont vérifiés. Ce transport ne remplace pas les garanties OpenPGP.
- **Profils, sessions et coffre** : préférences indépendantes, sessions d’édition persistantes chiffrées, coffre de notes/fichiers avec verrouillage manuel/inactivité et changement de phrase. Sauvegarde `.azbackup` avec état applicatif optionnel et restauration dans un nouveau profil. Échanges réels `.gfpack` + `.key` et `.gfp` v1/v2 dans un périmètre documenté, contrôlés avec libsodium. [Guide 0.13](docs/PROFILES-VAULT-0.13.md). Données sélectionnables avec `--data-dir`, `AZREM_DATA_DIR` ou `--portable`.
- **Moteurs & extensions** : atelier rPGP 0.21/rpgpie 0.12, composites RFC 9980 catégories 3 et 5, [GnuPG/rPGP par onglet](docs/EDITOR-ENGINES.md). Fournisseurs SOP par profil/document, [diagnostics/tâches A](docs/EXTENSIONS-A-0.14.md), [flux/lots B](docs/EXTENSIONS-B-0.15.md) et [opérations privées C](docs/EXTENSIONS-C-0.16.md) avec permissions par clé et canaux FD. [Modules applicatifs D](docs/EXTENSIONS-D-0.17.md), puis [paquets, éditeurs, rollback, confinement et adaptateurs E](docs/EXTENSIONS-E-0.18.md), distincts du SDK binaire amont.
- Interface locale, opérations Rust en arrière-plan, cinq thèmes complets dont Azrem par défaut, langues mémorisées, aucune télémétrie. Le navigateur permet un aperçu de l’interface ; les opérations nécessitent Tauri.

La parité complète avec GpgFrontend est l’objectif du projet, **pas l’état de cette version**. Après les [clés avancées 0.12](docs/KEYS-ADVANCED-0.12.md), la 0.13 ajoute les [sessions/préférences par profil, coffre et échanges de formats](docs/PROFILES-VAULT-0.13.md). Le reste de l’[audit initial](docs/PARITY-AUDIT.md) est suivi dans la [matrice et feuille de route](docs/FEATURES.md).

### Standards

OpenPGP est un standard IETF ; GnuPG en est une implémentation. La RFC 9580 définit OpenPGP actuel. La page IETF consultée le 14 octobre 2026 indique que l’extension post-quantique **RFC 9980** a été publiée en juin 2026. GpgFrontend 2.2 annonce déjà un moteur rPGP et des fonctions PQ.

L’espace **Post-quantique Azrem v1** utilise toujours un conteneur JSON expérimental, non interchangeable avec OpenPGP. L’atelier **Moteurs & extensions → rPGP** produit et lit, séparément, des paquets composites RFC 9980. Les primitives/combinaisons OpenPGP sont déléguées aux bibliothèques, sans algorithme inventé. Le GnuPG 2.4.4 de validation ne prend pas en charge ces composites. Pas de revendication de module certifié FIPS. Voir le [périmètre vérifié](docs/ENGINES-PQ-0.9.md) et l’[architecture](docs/ARCHITECTURE.md).

## Démarrage

Prérequis : Rust stable récent (validation avec 1.93.1 ; verrouillage de fichiers nécessitant au moins 1.89), Node.js 22.12+ ou 24+, GnuPG 2.4, pinentry graphique, dépendances système Tauri 2.

Python 3 est utilisé par les tests SOP Linux et les outils de vérification des vecteurs ; les adaptateurs applicatifs demandent Python 3.9+ et Bubblewrap avec espaces de noms Linux disponibles. Le moteur rPGP de l’application ne dépend pas de Python.

Ubuntu / Mint :

```bash
sudo apt install build-essential pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev \
  libssl-dev libayatana-appindicator3-dev librsvg2-dev gnupg pinentry-gnome3 gstreamer1.0-plugins-base bubblewrap python3
```

Fedora :

```bash
sudo dnf install gcc gcc-c++ make pkgconf-pkg-config webkit2gtk4.1-devel \
  gtk3-devel openssl-devel libappindicator-gtk3-devel librsvg2-devel gnupg2 pinentry-gnome3 gstreamer1-plugins-base bubblewrap python3
```

Depuis `Azrem` :

```bash
npm ci
npm run tauri -- dev
```

Le binaire de développement compilé peut aussi être lancé directement, depuis ce dossier :

```bash
./target/debug/azrem
```

Répertoire de données personnalisé : `./target/debug/azrem --data-dir "/chemin/Azrem-data"`. L’image d’essai courante est `target/debug/bundle/appimage/Azrem_0.23.0_amd64.AppImage`. Sans montage FUSE : `APPIMAGE_EXTRACT_AND_RUN=1 ./target/debug/bundle/appimage/Azrem_0.23.0_amd64.AppImage`. Ajouter `--portable` utilise `Azrem-data` à côté de l’image ; `--profile ID` sélectionne un profil enregistré. Le connecteur navigateur est un **binaire compagnon séparé**, à construire/installer selon le [guide](docs/BROWSER-ACTIONS-0.22.md) ; les paquets de l’application n’enregistrent pas automatiquement les navigateurs.

Aperçu navigateur : `npm run dev`, puis `http://localhost:1430`.

Compiler les paquets Linux avec le **nom Azrem et son icône** :

```bash
npm run package:linux
```

Les paquets DEB/RPM/AppImage sont créés dans `target/release/bundle/`. Pour générer uniquement l’AppImage : `npm run package:appimage` ; elle se trouve sous `target/release/bundle/appimage/`. Le lanceur porte le nom **Azrem** et utilise l’icône du bouclier jade. [Compilation, lancement AppImage et icônes Linux](docs/LINUX.md).

Vérifications :

```bash
cargo test -p azrem-core -- --test-threads=1
cargo test --workspace -j 2 -- --test-threads=1
cargo clippy --workspace --all-targets -- -D warnings
npm run build
npx playwright install chromium
npm run test:ui
npm run test:extensions
npm run build:extensions
```

## Utilisation

1. Choisir OpenPGP ou Post-quantique. Les clés et formats sont séparés.
2. Créer une identité en choisissant le type et la taille des clés, puis une phrase secrète, ou importer une clé publique / privée PQ chiffrée / clé OpenPGP. Le panneau de génération et les fiches de clés affichent les paramètres utilisés.
3. Sélectionner les destinataires pour chiffrer et une identité pour signer. En mode PQ, déverrouiller sa clé privée avant déchiffrement ou signature ; le bouton de verrouillage la retire de la session Rust.
4. Dans **Options OpenPGP**, choisir le type de signature. En mode détaché, le texte original reste dans Entrée et la signature dans son champ dédié. En mode intégré/en clair, placer le message signé complet dans Entrée pour le vérifier. Une phrase secrète OpenPGP peut être saisie ici ; sinon les opérations privées utilisent Pinentry.
5. Pour les fichiers, ajouter une ou plusieurs sources, choisir le dossier de sortie ou modifier chaque destination, puis démarrer le lot. Les sorties binaires sont proposées par défaut, avec une case pour l’ASCII. Pour vérifier des signatures détachées, associer explicitement chaque signature à sa source. Le suivi affiche les octets et les résultats ; l’annulation conserve les fichiers déjà terminés. Les sorties existantes sont refusées. [Guide 0.6](docs/FILES-0.6.md).
6. Exporter les clés publiques pour les correspondants ; sauvegarder une clé privée OpenPGP en mode complet/minimal, ou la clé privée PQ **chiffrée** depuis son bouton dédié.
7. **Déchiffrer + vérifier** n’affiche/écrit le contenu que si toutes les signatures sont valides, non expirées/révoquées et conformes au signataire attendu lorsqu’il est choisi. Sinon seul le rapport est fourni. **Déchiffrer** seul vérifie l’intégrité du chiffrement mais ne vérifie pas les signatures.
8. Le chiffrement symétrique demande une phrase d’au moins 12 caractères et sa confirmation dans Options OpenPGP, sans choisir de destinataire.
9. Dans **Identités & clés**, sélectionner une clé OpenPGP pour ouvrir son panneau de gestion. Les modifications de certificat exigent sa primaire privée locale. Les révocations/suppressions nécessitent la confirmation du panneau ; l’export d’un certificat de révocation seul ne révoque pas la clé.
10. Pour changer les phrases secrètes, choisir toutes les parties locales ou une partie précise, saisir l’actuelle et confirmer la nouvelle. Les cartes/PIN et références ADSK sont traités séparément ; voir le [guide du lot 0.3](docs/KEY-LIFECYCLE-0.3.md).
11. Dans **Organisation**, définir des groupes de destinataires OpenPGP et des catégories. Dans les listes, rechercher, filtrer, trier ou marquer des clés. Le résumé des destinataires reste visible même si un filtre masque leurs lignes.
12. Dans **Confiance et certifications**, régler Owner Trust ou certifier/vérifier une UID tierce. Owner Trust ne prouve pas l’identité d’une clé et ne change pas la validité cryptographique d’une signature. Voir le [guide 0.4](docs/TRUST-ORGANIZATION-0.4.md).
13. Dans **Serveurs de clés**, choisir le serveur, rechercher puis examiner une clé avant son importation. Cocher des clés locales pour publier leurs parties publiques ou les actualiser. Les termes de recherche et empreintes sont transmis au serveur choisi ; les règles de publication dépendent de celui-ci. Voir le [guide 0.5](docs/KEYSERVERS-0.5.md).
14. Utiliser **Nouveau texte**, **Nouveau courriel** ou **Ouvrir un EML** pour travailler sur plusieurs documents. Activer le coffre dans **Profils & sauvegardes** pour enregistrer et restaurer les sessions ; sans coffre, exporter les contenus à conserver avant de quitter. Les rapports de vérification ne sont pas restaurés comme des validations. [Guide 0.13](docs/PROFILES-VAULT-0.13.md).
15. Pour PGP/MIME, composer le corps et les pièces jointes, choisir les clés dans le panneau OpenPGP, préparer puis exporter l’EML. Pour un message reçu, vérifier/déchiffrer son original conservé ; les champs De/À/Objet externes ne sont pas protégés par la signature MIME. Azrem ne réalise pas l’envoi SMTP. [Guide 0.7](docs/EDITOR-MIME-0.7.md).
16. Dans **Profils & sauvegardes**, créer/ajouter un profil, choisir celui à utiliser, ou exporter le profil actif en archive chiffrée. Examiner une archive puis la restaurer crée un nouveau profil, sans fusionner ni remplacer l’actif. La phrase d’archive ne remplace pas les phrases des clés. [Guide 0.8](docs/PROFILES-BACKUPS-0.8.md).
17. Dans **Moteurs & extensions**, choisir rPGP pour les suites composites RFC 9980. L’exigence PQ initialement active refuse les replis classiques et messages mixtes concernés. L’atelier a ses propres clés/sélections et ne reroute pas les onglets GnuPG. Les sauvegardes incluent ses clés depuis la charge v2, conservée dans la charge v3 actuelle ; les programmes d’extension ne sont pas restaurés comme code actif. [Guide 0.9](docs/ENGINES-PQ-0.9.md).
18. Pour les modules applicatifs, examiner un paquet signé, approuver son éditeur après contrôle de son empreinte, puis l’installer désactivé. Activer et autoriser les seules catégories de contexte nécessaires. Les mises à jour et retours arrière effacent les permissions ; le réseau est distinct. Les manifestes externes sont sondés sous confinement, les anciennes entrées restent identifiées par leur mode. [Guide E et SDK de paquets](docs/EXTENSIONS-E-0.18.md), [contrat déclaratif D](docs/EXTENSIONS-D-0.17.md).
19. Dans **Thème**, choisir Azrem, Material Design, Fluent Design, Contraste élevé ou Nord. Le choix s’applique à tous les écrans et à la barre de titre, sans effacer le document ni les champs en cours ; il est conservé au redémarrage. Les fenêtres et dialogues de fichiers externes gardent le thème du système. [Guide 0.20](docs/THEMES-0.20.md).
20. Dans **Profils & sauvegardes → Intégration navigateur**, approuver les IDs réels des extensions pour le catalogue du profil actif. Installer séparément le connecteur 0.22 et les extensions 0.2. Sur une page HTTP(S), focaliser un champ texte, cliquer sur le bouton Azrem puis lire le champ, choisir l’opération et confirmer la transmission. Dans le panneau navigateur du bureau, actualiser et examiner la demande avant de l’approuver, avec la phrase de clé saisie uniquement dans Azrem. Prévisualiser le résultat dans l’extension puis confirmer séparément son insertion. [Guide du troisième point](docs/BROWSER-ACTIONS-0.22.md).

Par défaut, les données sont placées dans le répertoire applicatif Tauri (`app.azrem.desktop`, généralement sous `$XDG_DATA_HOME`, sinon `~/.local/share`). Le stockage ancien reste le profil Default ; les autres profils gérés résident dans `profiles/<ID>/`, avec leurs propres `gnupg`, `pq` et `organization.json`. Le catalogue `profiles.json` conserve les noms et emplacements. Les métadonnées de profil et d’organisation ne sont pas chiffrées sur place, mais protégées par les permissions du dossier ; l’archive `.azbackup` chiffre son contenu. `~/.gnupg` n’est pas utilisé.

### Type et taille des clés

| Profil de génération | Signature | Chiffrement |
| --- | --- | --- |
| OpenPGP par défaut | RSA 4096 bits | Sous-clé RSA 4096 bits |
| OpenPGP RSA 3072 | RSA 3072 bits | Sous-clé RSA 3072 bits |
| OpenPGP ECC | Ed25519, courbe 255 bits | cv25519, courbe 255 bits |
| PQ par défaut, NIST 5 | ML-DSA-87 : clé publique **2592 octets** | ML-KEM-1024 : clé publique **1568 octets** |
| PQ NIST 3 | ML-DSA-65 : clé publique **1952 octets** | ML-KEM-768 : clé publique **1184 octets** |

4096 est la plus grande taille RSA proposée dans Azrem. Les courbes ont une taille fixe : on choisit une famille de clés, pas une longueur arbitraire. Les nombres 1024/87/768/65 sont des paramètres normalisés, pas des longueurs en bits. La taille stockée d’une clé publique PQ n’est pas son niveau de sécurité ; celui-ci est indiqué séparément par sa catégorie NIST. Les bits RSA, ECC et PQ ne se comparent pas directement. La validité OpenPGP initiale est d’un an, modifiable ensuite. Les deux suites PQ utilisent une clé symétrique de contenu de 256 bits.

Les choix ont été confrontés aux recommandations NIST et RFC disponibles en octobre 2026 pour un **horizon de dimensionnement 2031** : RSA 3072 au niveau classique de 128 bits, RSA 4096 avec marge, Curve25519 au niveau ~128 bits, PQ aux catégories 3 et 5. RSA et ECC ne sont pas résistants au quantique. Cette projection doit être revue avec les mises à jour ; elle ne constitue ni une garantie de cinq ans ni une certification. [Évaluation sourcée des profils](docs/SECURITY-PROFILES.md).

La traduction kabyle est une première proposition à relire avec des locuteurs, notamment pour la terminologie cryptographique. Les détails techniques des erreurs Rust/GnuPG restent en anglais dans cette version. [Traduction](docs/I18N.md).

## Structure

```text
crates/azrem-core/  GnuPG, primitives PQ, formats, tests
src-tauri/         commandes de bureau, coffre local, dialogues fichiers
src/               interface TypeScript, catalogues fr/en/kab
docs/              architecture, parité, traduction
tests/             vérifications de l’interface
```

Code original sous **GPL-3.0-or-later** ; aucune reprise de code de GpgFrontend. Dépendances sous leurs licences respectives. Texte de licence : https://www.gnu.org/licenses/gpl-3.0.html.
