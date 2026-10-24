# Fluent, Contraste élevé et Nord — Azrem 0.20

Les thèmes ont été ajoutés et contrôlés dans cet ordre : **Fluent Design**, **Contraste élevé**, puis **Nord**. Le sélecteur sous la langue propose désormais, dans l’ordre : Azrem, Material Design, Fluent Design, Contraste élevé et Nord. **Azrem reste le défaut** d’une installation sans choix enregistré ; Material et les préférences de thème existantes sont conservés.

Le socle de [0.19](THEMES-0.19.md) conserve la mémorisation locale commune aux profils, les changements sans reconstruction des saisies et les commandes de fenêtre natives. Les nouveaux thèmes possèdent chacun leur palette complète, leur typographie et les états de leurs composants.

## 1. Fluent Design

- Adaptation de bureau inspirée de Fluent, **opaque**, sans dépendance à un flou du compositeur ou à l’accélération graphique.
- Surfaces charbon/ardoise `#202020`, conteneurs `#2B2B2B`, accent bleu `#60CDFF`, violet distinct pour PQ.
- **Noto Sans** locale, poids 400/600, latin et latin étendu.
- Navigation compacte à indicateur vertical, boutons à coins de 4 px, panneaux de 8 px, champs à contour inférieur accentué.
- États de survol, pression, désactivation et focus ; tableaux, lots, coffre, profils et confirmations assortis.
- Barre de titre sombre compacte, boutons rectangulaires et fermeture rouge au survol.

La police ne dépend pas d’une installation de Segoe UI. Ce thème est une implémentation Azrem, pas un chargement de composants WinUI natifs.

## 2. Contraste élevé

- Palette noire/blanche, accent jaune `#FFD800`, actions cyan, vert/ambre/rouge clairs pour les états.
- **Atkinson Hyperlegible** locale, poids 400/700, latin et latin étendu.
- Corps de 16 px, libellés agrandis, boutons d’au moins 44 px, cases de 24 px, contours de 2 px et focus clavier de 4 px.
- L’éditeur conserve les grandes tailles choisies par l’utilisateur et impose un plancher de 16 px dans ce thème.
- Les actions désactivées restent opaques et lisibles, avec contours en pointillés. La navigation sélectionnée est aussi marquée par un contour, un soulignement et `aria-current`, sans dépendre de la couleur seule.
- Pas d’ombres décoratives ni d’animations ; les préférences système de couleurs forcées sont respectées.
- Barre de titre à commandes séparées, contours nets, fermeture fortement contrastée et aucun effacement des libellés lorsque la fenêtre perd le focus.

Les tests calculent un rapport d’au moins **7:1** pour le texte des champs et du bouton principal. Cette mesure ciblée n’est pas une certification d’accessibilité globale : photos, couleurs de catégories utilisateur et services système conservent leur contenu propre.

## 3. Nord

- Surfaces Polar Night `#2E3440`, conteneurs `#3B4252`, accent Frost `#88C0D0` et violet pour PQ.
- **IBM Plex Sans** locale pour l’interface, poids 400/500/600 ; **IBM Plex Mono** locale pour les empreintes et données techniques.
- Boutons de 6 px, panneaux de 10 px, contours discrets, navigation à repère vertical et absence d’élévation lourde.
- Champs, listes, rapports de signature, tableaux, modales et suivi des tâches assortis.
- Les rouges de texte sont éclaircis pour conserver la lisibilité sur les surfaces Nord ; le thème ne se limite pas à recopier des accents décoratifs insuffisamment contrastés.
- Barre de titre bleu ardoise, commandes compactes à coins de 6 px et focus atténué sans modifier l’état du document.

## Comportement commun et architecture

- `src/themes.ts` conserve une liste fermée d’identifiants. Une valeur inconnue, y compris une URL de CSS, revient à Azrem ; aucun thème externe n’est téléchargé ou exécuté.
- `src/fluent.css`, `src/high-contrast.css`, `src/nord.css` définissent les rôles sémantiques et les formes propres à chaque thème. Les styles historiques restent les replis d’Azrem.
- L’attribut interne `data-custom-chrome` généralise la barre intégrée à tous les thèmes personnalisés. Azrem conserve sa décoration système ; les autres utilisent la même implémentation native éprouvée de déplacement, redimensionnement, réduction, agrandissement/restauration et fermeture.
- Le gestionnaire de confirmations applique les surfaces, contours, couleurs et typographies du thème actif. Annuler reste le choix initial, Échap fonctionne et les actions sensibles gardent les contrôles de profil/document.
- Changer de thème ne remplace pas les nœuds des formulaires : les documents, signatures et phrases présentes dans les champs sont conservés. Les thèmes ne reçoivent pas ces valeurs.
- Les préférences de langue et les corrections **Sifeḍ/taskint** restent disponibles dans les cinq thèmes.
- Les fenêtres du portail et sélecteurs de fichiers sont toujours gérés par le système.

Le choix reste enregistré sur l’appareil, avant le déverrouillage du coffre, indépendamment des profils cryptographiques. Aucune modification de schéma du coffre ou des clés n’est requise.

## Polices et licences

Les quatre nouvelles familles sont livrées via Fontsource **5.3.0**, épinglé dans le verrou npm : Noto Sans, Atkinson Hyperlegible, IBM Plex Sans et IBM Plex Mono. Roboto du thème Material reste disponible. Les fichiers latin/latin étendu nécessaires sont embarqués dans les ressources de l’application, sans service de police distant.

**Le projet → Polices locales — licences et attributions** donne accès aux textes complets de licence et de copyright de chaque famille. Les polices restent sous leurs licences propres, distinctes de celle du code original d’Azrem.

## Vérifications effectuées

- **81 tests UI réussis**, comprenant les 72 précédents, les trois nouvelles identités visuelles, les transitions dans les deux sens, les champs et phrases préservés, les confirmations et gardes de fermeture pour chaque thème, le retour au défaut après une valeur inconnue et les couleurs système forcées.
- Compilation TypeScript/Vite, `cargo check --workspace` et Clippy sans avertissement.
- Sur le **binaire puis l’AppImage en extraction**, chaque nouveau thème est testé séparément : brouillon préservé, barre unique, réduire/agrandir/restaurer, déplacement et redimensionnement natifs, retour à Azrem avec sa décoration native, puis au thème choisi, fermeture par le bouton intégré, coffre et restauration. La préférence est retrouvée avant déverrouillage.
- Les contrôles sont réalisés sous **Mint/X11**. L’application emploie les API Tauri/GTK, mais Wayland natif n’est pas annoncé validé. FUSE n’est pas validé dans cet environnement.
- Le code cryptographique Rust n’est pas modifié par ce lot ; les 107 tests Rust de référence restent ceux de [0.18](EXTENSIONS-E-0.18.md), sans annoncer leur réexécution pour ces styles.

```bash
npm run build
npm run test:ui
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
python3 scripts/check-themes-native.py target/debug/azrem --theme fluent
python3 scripts/check-themes-native.py target/debug/azrem --theme high-contrast
python3 scripts/check-themes-native.py target/debug/azrem --theme nord
```

Pour l’AppImage, utiliser le même script avec `--extract` et le chemin `target/debug/bundle/appimage/Azrem_0.20.0_amd64.AppImage`. Les paquets sont des builds d’essai non signés.
