# Compiler Azrem avec son nom et son icône

## Rendu Linux 0.22.2 — correction de la restriction globale

Le [réexamen de la correction Mint/Intel](RENDERING-0.22.2.md) a retrouvé une politique `Never` imposée à tous les WebViews Linux. Le lancement normal conserve désormais la politique native WebKit ; l’ancien mode logiciel est explicite. Les protections contre la découverte des codecs i965/VA-API restent actives. Les deux modes ont passé les contrôles natifs Mint/X11, y compris capture des pixels du client, fermeture et restauration. RPM ciblé local : `target/debug/bundle/rpm/Azrem-0.22.2-1.x86_64.rpm`, SHA-256 `917405072ef88fcffc1e8e5ecb5c35726ae9fd1efae61b4883ffbb6885d498d3`. **L’utilisateur a confirmé la résolution de l’écran noir sur son poste Fedora Silverblue après le correctif 0.22.2.** Ce retour valide l’affichage sur cette machine ; ses versions précises de Fedora/WebKit et son protocole graphique n’ont pas été relevés.

## Diagnostic de démarrage 0.22.1 — Fedora Silverblue

Le [guide de diagnostic 0.22.1](STARTUP-0.22.1.md) décrit le signalement réel d’une fenêtre noire sous Silverblue et les nouvelles traces de chargement. Les essais utilisateur `WEBKIT_DISABLE_DMABUF_RENDERER=1` et `GDK_BACKEND=x11` sont restés sans effet ; ce lot ne déclare pas le défaut Fedora résolu. RPM de diagnostic local : `target/debug/bundle/rpm/Azrem-0.22.1-1.x86_64.rpm`, SHA-256 `3387c6f2d3962bf630f14b01da93acc7164e93cfafff623a7addc58e1e05c322`. Après installation, `azrem --diagnostics` permet de distinguer chargement de page, démarrage JavaScript et arrêt du processus WebKit. Les contrôles natifs de ce lot restent Mint/X11.

## Binaire et paquets courants 0.22.0

Le [point 4, premier éditeur courriel réel](BROWSER-ROUNDCUBE-0.22.md), valide aussi ces paquets et les extensions 0.2 avec Roundcube 1.7.5 en texte brut : quatre parcours Firefox/Chromium × binaire/AppImage en extraction, approbation native, sauvegarde/relecture IMAP et déchiffrement vérifié, compteur SMTP nul. `npm run test:webmail` produit le rapport du binaire ; le même pilote accepte `--roundcube --app CHEMIN.AppImage --extract`. Les services PHP/GreenMail de test restent dans des environnements temporaires ; leurs téléchargements ne font pas partie des paquets Azrem.

Le [troisième point navigateur](BROWSER-ACTIONS-0.22.md) ajoute les opérations GnuPG/rPGP après approbation native et la réinsertion explicite dans les champs texte HTTP(S). Les extensions Firefox/Chrome **0.2.0** restent des paquets de développement séparés. Les parcours avec extensions réellement chargées dans Firefox et Chromium passent sur le **binaire final et l’AppImage finale en extraction**, avec vrais hôte, application, approbation et cryptographie ; la page cible est une fixture HTTP locale. Aucun site tiers, Google Chrome propriétaire, FUSE ou Wayland natif n’est déclaré validé dans ces essais.

Validation : **124 tests Rust en série**, trois contrôles optionnels ignorés, **85 tests UI**, **19 tests des extensions**, un contrôle des archives, quatre tests d’installateur, compilation et Clippy. Journal Rust et statut code 0 : `target/debug/checks-0.22.0-rust{.log,-status.json}`.

Builds **debug avec symboles retirés, non signés** :

| Artefact | Octets | SHA-256 |
| --- | ---: | --- |
| `target/debug/bundle/appimage/Azrem_0.22.0_amd64.AppImage` | 95 291 896 | `e90de608866bafb0b6b846778680c92566d84e38512ac83be0118b61f12615e8` |
| `target/debug/bundle/deb/Azrem_0.22.0_amd64.deb` | 15 760 014 | `fa729d0fee7e42801de143d84f3a7054ed8acd79d699ee527dda0db09414aaf0` |
| `target/debug/bundle/rpm/Azrem-0.22.0-1.x86_64.rpm` | 14 351 724 | `8174ff4e65e5abd53df6812e9fca55b1333fb06a12b055832bfe33fb50f813f4` |

DEB/RPM générés par Tauri ; AppImage réassemblée avec le runtime/AppDir 0.21 après égalité des dépendances ELF, RPATH et ressources mis à jour, sans téléchargement du runtime. Métadonnées dans `target/debug/package-0.22.0-status.json`. Le connecteur séparé `target/debug/azrem-native-host` doit être réinstallé explicitement avec les identifiants autorisés ; les paquets n’enregistrent pas les navigateurs.

### Historique 0.21 et extensions 0.1

Le [deuxième point navigateur](BROWSER-EXTENSIONS-0.1.md) livre séparément les extensions 0.1.0, compatibles avec ce bureau : Firefox temporaire non signé et Chrome/Chromium décompressé. Les essais avec add-ons réellement chargés couvrent Firefox et Chromium sur profils isolés ; les validations historiques du pont ci-dessous conservent leur périmètre binaire/AppImage. Construction : `npm run build:extensions`, sorties dans `target/browser-extensions/`.

La version 0.21 ajoute le [premier point navigateur](BROWSER-BRIDGE-0.21.md) : connecteur Native Messaging séparé, API locale en lecture seule, autorisations par client/profil et révocation. **121 tests Rust en série, 84 tests UI et quatre tests d’installateur** passent, avec compilation/Clippy et trajet natif sur binaire/AppImage. Les cinq thèmes et le socle Extensions A–E sont conservés. Les paquets 0.21.0 restent des builds d’essai non signés ; FUSE et Wayland natif ne sont pas validés.

## Identité visuelle intégrée

- Nom affiché et titre de fenêtre : **Azrem** (`productName` et `windows.title`).
- Binaire : `azrem` ; identifiant applicatif : `app.azrem.desktop`.
- Source de l’icône : `public/azrem.svg`, bouclier jade sur fond sombre.
- Icônes de bureau générées : `src-tauri/icons/`, PNG multirésolutions, ICO et ICNS.
- La liste `bundle.icon` est explicite : elle fournit également l’icône par défaut intégrée au contexte Tauri pour la fenêtre.
- Lanceur Linux : `packaging/linux/azrem.desktop`, avec `Name=Azrem`, `Exec=azrem` et `Icon=azrem`.
- Les paquets installent les PNG générés par Tauri et le SVG dans `/usr/share/icons/hicolor/scalable/apps/azrem.svg`.

Sous Linux, l’icône d’un programme dans le menu et le lanceur est associée au fichier `.desktop` installé. Un fichier ELF copié seul peut conserver une icône de fichier générique dans le gestionnaire de fichiers, même si la fenêtre affiche l’icône Azrem.

## Compilation

Depuis le dossier `Azrem`, avec les prérequis du README :

```bash
npm ci
npm run package:linux
```

Cette commande produit le binaire optimisé et les paquets **DEB / RPM / AppImage** dans :

```text
target/release/azrem
target/release/bundle/deb/
target/release/bundle/rpm/
target/release/bundle/appimage/
```

Pour un paquet d’essai à partir d’une compilation de développement avec les mêmes métadonnées et icônes :

```bash
npm run tauri -- build --debug --no-bundle
strip --strip-unneeded target/debug/azrem
npm run stage:media
npm run tauri -- bundle --debug --bundles deb,rpm,appimage --no-binary-patching --no-sign
```

Les fichiers sont alors sous `target/debug/` et `target/debug/bundle/`. Le retrait des symboles réduit le binaire et accélère l’assemblage RPM. La production retire déjà ces symboles grâce à `profile.release.strip = true`. Le hook de construction prépare automatiquement les deux plugins GStreamer de base ; `stage:media` reste nécessaire avant un conditionnement autonome après un simple `cargo build`.

Pour régénérer les icônes après modification du SVG :

```bash
npm run icons
```

Les paquets DEB/RPM déclarent GnuPG, un pinentry graphique, les plugins GStreamer de base, Bubblewrap et Python 3 en plus de GTK/WebKit ; GnuPG visé est 2.4 ou ultérieur, les adaptateurs utilisent Python 3.9+. Les espaces de noms Linux nécessaires à Bubblewrap doivent être autorisés ; les modules gérés refusent de démarrer sans leur confinement. L’AppImage inclut les deux éléments CPU `app` et `coreelements`, ainsi que leurs notices, sans charger les codecs/pilotes matériels. Le staging utilise Node et les fichiers de la machine de compilation. La compilation locale dépend des versions de glibc/WebKit présentes ; une génération de paquet ne valide pas son installation sur toutes les distributions.

## AppImage

Pour compiler uniquement ce format :

```bash
npm run package:appimage
```

L’AppImage conserve le nom, la fenêtre et l’icône Azrem. Elle s’exécute sans installation de paquet DEB/RPM. Les commandes système **GnuPG 2.4+**, **gpg-agent/gpgconf** et un **Pinentry graphique** restent nécessaires aux opérations OpenPGP : elles ne sont pas incluses comme moteur privé dans l’image. Les modules gérés utilisent également le **Bubblewrap système `/usr/bin/bwrap`** et les adaptateurs le **Python système `/usr/bin/python3`**.

Depuis le dossier contenant le fichier :

```bash
chmod +x Azrem_0.22.0_amd64.AppImage
./Azrem_0.22.0_amd64.AppImage
```

Si FUSE n’est pas disponible, le runtime AppImage peut extraire puis lancer le contenu :

```bash
APPIMAGE_EXTRACT_AND_RUN=1 ./Azrem_0.22.0_amd64.AppImage
```

Cette variable peut aussi être utilisée lors de la construction si les outils AppImage téléchargés par Tauri ne peuvent pas se monter avec FUSE : `APPIMAGE_EXTRACT_AND_RUN=1 npm run package:appimage`. La première construction télécharge les outils de conditionnement Linux. Par défaut les données restent dans le répertoire applicatif Tauri habituel ; depuis 0.8, `--portable` utilise `Azrem-data` à côté de l’AppImage d’origine et `--data-dir CHEMIN` choisit explicitement un répertoire. Le dossier choisi doit être accessible en écriture. Voir les [profils et données portables](PROFILES-BACKUPS-0.8.md).

```bash
APPIMAGE_EXTRACT_AND_RUN=1 ./Azrem_0.22.0_amd64.AppImage --portable
APPIMAGE_EXTRACT_AND_RUN=1 ./Azrem_0.22.0_amd64.AppImage --data-dir "/media/cle/Azrem-data" --profile default
```

L’assemblage des bibliothèques GTK/WebKit et de leurs notices peut prendre plusieurs minutes (environ 21 min 24 s pour le conditionnement initial 0.14). Attendre la réussite finale : `Azrem.AppDir/` seul ne prouve pas que l’image est terminée. Fermer les exécutables de contrôle avant de reconditionner leurs fichiers.

L’AppImage d’essai générée à partir du binaire de développement est disponible dans :

```text
target/debug/bundle/appimage/Azrem_0.22.0_amd64.AppImage
```

## Vérifications locales historiques 0.21

- Binaire et AppImage en extraction répondent `Azrem 0.21.0` ; le compagnon `target/debug/azrem-native-host` annonce sa version et API 1 avec `--version`. Ce compagnon se construit et s’installe séparément ; l’application n’enregistre aucun navigateur automatiquement.
- Lanceur du projet et lanceur embarqué dans l’AppDir validés avec `desktop-file-validate`.
- DEB : `Azrem_0.21.0_amd64.deb`, 15 703 200 octets (14,98 Mio), version/architecture/dépendances contrôlées avec `dpkg-deb`, dont Bubblewrap et Python.
- RPM : `Azrem-0.21.0-1.x86_64.rpm`, 14 275 791 octets (13,61 Mio).
- AppImage : `Azrem_0.21.0_amd64.AppImage`, 95 234 552 octets (90,82 Mio), ELF x86-64. SHA-256 : `5fa32eba3f15ba34e8ddb939222cea9572c4ea23fe7f048f5dcbf027ca66ad24`.
- Conditionnement : DEB/RPM via Tauri ; réutilisation de l’AppDir et du runtime précédents après contrôle d’égalité des dépendances ELF, mise à jour du binaire/RPATH, de la version des lanceurs et des deux plugins de base/notices. Assemblage sans téléchargement de runtime avec `scripts/reassemble-appimage.py --previous target/debug/bundle/appimage/Azrem_0.20.0_amd64.AppImage`. Les outils sont extraits dans un nouveau dossier privé du build. Journal `target/debug/package-0.21.0-appimage.log` et digests `package-0.21.0-status.json` ; les contrôles portent sur l’image finale. Les cinq familles de polices locales et leurs licences restent embarquées.
- Contrôle **natif réel**, avec AT-SPI/X11 : navigation, création du coffre, repos, verrouillage/déverrouillage, saisie, fermeture via le gestionnaire de fenêtres, redémarrage verrouillé et restauration exacte du texte. La fenêtre et ses décorations restent dans la zone utile 1366 × 728 ; client observé 1100 × 640 à (266, 88), décoration supérieure 32 px. Aucun dépassement ni fermeture par destruction forcée de processus dans les essais réussis.
- AppImage finale **en extraction**, scénario navigateur : autorisation GUI d’un ID Chrome temporaire, installation du connecteur et manifestes dans un home temporaire, appels Native Messaging réels vers le catalogue de l’application, refus d’un ID Firefox non approuvé et des opérations privées, révocation, désinstallation, coffre et fermeture/restauration. CPU principal sur 15 s au repos : 0,63 s. Les navigateurs sont simulés au niveau du lancement ; ni add-on ni site réel n’est déclaré testé.
- Les parcours natifs des cinq thèmes restent ceux de [0.19](THEMES-0.19.md)/[0.20](THEMES-0.20.md), conservés dans les tests UI actuels. Le panneau du pont reprend les composants de chaque thème.
- Mutter/Cinnamon peut conserver `_NET_FRAME_EXTENTS` après un changement de décoration GTK. Le pilote vérifie le parent X11 réel et les indications Motif pour éviter de confondre ce cache avec une double barre. Il déplace également les contrôles dans la zone visible avant les événements XTest, plutôt que cliquer sur un bord de redimensionnement quand seule une ligne du champ est visible.
- Une course de démarrage a été corrigée : les contrôles restent désactivés jusqu’à la fin du chargement initial des préférences et du catalogue, au lieu de permettre une saisie avant un rafraîchissement qui peut retirer le focus. Un test UI retarde le catalogue pour vérifier ce comportement. Le pilote natif attend aussi la fenêtre active et visible, focalise le vrai contrôle GTK/WebKit et synchronise les événements XTest ; il n’utilise plus un `XSetInputFocus` direct pendant un remappage de fenêtre. La persistance est vérifiée par le texte exact après redémarrage/déchiffrement.
- Contrôle portable historique 0.16 en extraction : copie dans un chemin contenant des espaces, déplacement image+données, témoin et texte conservés après déverrouillage. Les répertoires explicites/portables ont priorité sur `AZREM_DATA_DIR` ; l’alternative n’est pas créée. Scénario relancé séparément après expiration du délai global de la chaîne d’empaquetage/essais, puis réussi.
- **FUSE non validé dans ce contrôle** : montage refusé dans l’environnement restreint (`Operation not permitted`, `NoNewPrivs=1`). L’extraction exécute la vraie interface ; elle ne valide pas le montage FUSE.
- Le [diagnostic 0.13.1](STABILITY-0.13.1.md) conserve l’historique du défaut de fermeture/tailles. La sélection des éléments GStreamer est renforcée en 0.14 : WebKit conserve `appsink`, avec registre privé et sans scanner externe ni plugins matériels.
- Contenu du DEB inspecté : binaire, lanceur, PNG multirésolutions et SVG du thème d’icônes.
- Validation de cette livraison : **121 tests Rust en série** (35 bureau, 75 core, 9 pont, 2 connecteur réel), trois ignorés, **84 UI**, quatre tests d’installateur, Clippy et TypeScript/Vite. Le nouveau catalogue GnuPG est supervisé et borné, sans export privé. Journal complet `checks-0.21.0-rust.log`, état final code 0 dans `checks-0.21.0-rust-status.json`. Les erreurs GnuPG concurrentes historiques restent documentées dans le guide E ; aucun test n’est supprimé. Les trames/arguments navigateur sont testés avec le connecteur réel mais sans add-on installé.
- Un contrôle historique supplémentaire, optionnel dans la suite Rust, a réussi en HTTPS réel contre keyserver.ubuntu.com : recherche et aperçu sans import de la clé d’archive Ubuntu 2018. Les tests de publication utilisent uniquement le serveur local. Voir [le guide 0.5](KEYSERVERS-0.5.md).
