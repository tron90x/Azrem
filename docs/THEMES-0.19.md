# Thèmes complets — Azrem 0.19

## Choix et persistance

Le sélecteur **Thème**, sous la langue dans la barre latérale, propose :

- **Azrem — par défaut** : palette sombre jade/violet, typographie et formes historiques, décoration native de la fenêtre.
- **Material Design** : adaptation de bureau de **Material Design 3**, palette claire violette, surfaces tonales et police Roboto locale. Ce n’est pas un fond d’écran : les composants et leurs états changent sur l’ensemble des pages.

Une installation sans choix enregistré utilise toujours Azrem. Un identifiant local inconnu revient également à Azrem. Le choix est enregistré dans le stockage local de l’interface (`azrem-theme`, valeurs fermées `azrem`/`material`), commun aux profils cryptographiques de cet appareil. Il s’applique également à l’écran de déverrouillage. Il n’ajoute aucun secret aux préférences de profil et n’impose pas de recréer ou réencrypter le coffre.

La sélection d’un thème modifie les variables et attributs CSS **sans reconstruire les formulaires** : document en cours, sélection, champs de saisie et phrases déjà entrées ne sont pas effacés par ce changement. La décoration native doit accuser réception avant que le nouveau thème soit validé et mémorisé. Pendant cette courte transition, le sélecteur garde le choix demandé et reste désactivé ; une erreur conserve le thème précédent et ses contrôles de fenêtre.

Le choix est propre au stockage de l’interface sur l’appareil ; il n’est pas ajouté à la sauvegarde cryptographique d’un profil. La taille de police de l’éditeur, déjà configurable par profil, continue de s’appliquer au contenu édité.

## Périmètre visuel Material

| Composant | Adaptation |
| --- | --- |
| Palette | Primaire `#6750A4`, fond `#FFFBFE`, texte `#1D1B20`, surfaces et conteneurs tonals, contraste des champs et sélections natives explicite |
| Typographie | Roboto 400/500/700, variantes latin et latin étendu, hiérarchie titres/corps/libellés ; empreintes et données techniques conservent une police à chasse fixe |
| Navigation | Indicateurs de sélection en capsules, espacements, états actifs, mode OpenPGP et espace PQ distincts |
| Boutons | Boutons remplis, tonals et textuels, arrondis, élévation, survol, pression, désactivation, focus clavier et effet d’onde local |
| Champs | Contours et focus primaires, coins de 4 px, états désactivés, listes déroulantes, cases à cocher et boutons radio |
| Surfaces | Panneaux, onglets de documents, fiches de clés/UID/photos, groupes, profils/coffre, fichiers/lots, courriel, rapports, modules et tableaux |
| Retours d’état | Erreurs rouges, avertissements ambre et validations vertes ; le thème ne transforme jamais un résultat non vérifié en validation |
| Progression | Barres de progression tonales, suivi des tâches et lots |
| Confirmations | Modales Material avec focus initial sur Annuler, Échap, contenu rendu comme texte et arrière-plan inerte |
| Mouvement | Transitions discrètes, effet d’onde borné ; respect de `prefers-reduced-motion` |
| Fenêtre | Barre de titre intégrée Material et commandes natives, détaillées ci-dessous |

Les couleurs de catégories choisies par l’utilisateur et les photos de certificats gardent leur contenu propre. L’identité visuelle du bouclier Azrem est conservée.

Les dialogues de fichiers et autres services natifs du système restent ceux de GTK/du portail de bureau et suivent le thème de Linux. L’application ne remplace pas ces services par une fausse sélection de fichiers. Le thème couvre les surfaces appartenant à Azrem, dont ses confirmations et sa barre de titre Material.

## Barre de titre et comportement de fenêtre

Pour réellement personnaliser la zone réduire/agrandir/fermer, Material désactive la décoration native de cette fenêtre et affiche une **unique barre intégrée**, de 44 px. Le retour à Azrem réactive la décoration du système et masque la barre intégrée.

Les boutons ne simulent pas la fenêtre en CSS :

- Réduire : `Window.minimize()`.
- Agrandir/restaurer : `Window.toggleMaximize()` ; icône, libellé et poignées suivent l’état réel fourni par Tauri.
- Fermer : `Window.close()`, avec le garde natif des tâches et le traitement existant de sauvegarde/fermeture. Aucun appel direct à `destroy()` n’est ajouté aux boutons.
- Déplacement : commande native `startDragging()` depuis la zone libre du titre ; double clic pour agrandir/restaurer.
- Redimensionnement : huit zones de bord et d’angle utilisant `startResizeDragging()`, masquées lorsque la fenêtre est maximisée ou en plein écran.
- Plein écran et focus : synchronisation via les événements natifs ; la barre est masquée en plein écran.

Les permissions correspondantes sont explicites dans `src-tauri/capabilities/main.json`. Les contrôles de fenêtre restent accessibles quand le contenu est verrouillé ou qu’une tâche occupe l’interface. Dans l’aperçu navigateur, la barre est visible pour montrer le thème, mais ses boutons de fenêtre sont désactivés.

Les opérations passent par les API Tauri/GTK ; aucune commande X11 n’est introduite dans l’application. **Les essais natifs de cette livraison sont réalisés sur Mint/X11. Le fonctionnement Wayland natif n’est pas déclaré validé.** Le placement et certaines politiques de décoration restent soumis au compositeur.

## Architecture et extension future

- `src/style.css` : les couleurs historiques deviennent les valeurs de repli de rôles sémantiques. En mode Azrem, ces valeurs restent identiques.
- `src/material.css` : palette Material complète, typographie, formes et états des composants.
- `src/themes.ts` : identifiants autorisés, mémorisation et effets d’interaction, sans téléchargement de CSS ou de JavaScript externe.
- `src/window-chrome.ts` / `.css` : présentation et commandes de fenêtre, état natif et redimensionnement.
- `src/theme-dialog.ts` : confirmations Material ; le thème Azrem conserve ses confirmations historiques.
- `src/appearance-i18n.ts` : commandes et libellés fr/en/kab.

Les confirmations asynchrones conservent les contrôles de propriété du document/profil : si le contexte a changé pendant une modale, l’action n’est pas appliquée à un nouveau document. Les raccourcis de l’éditeur ne créent ni ne ferment des onglets derrière une modale.

Le système est préparé pour d’autres thèmes contrôlés, mais cette version n’installe pas de thèmes arbitraires exécutables ou de fichiers CSS fournis par des modules.

## Roboto et licence

Roboto est fournie via `@fontsource/roboto` **5.2.9**, embarquée par Vite sous forme WOFF2/WOFF. Aucun appel à Google Fonts ou à un CDN n’est nécessaire à l’exécution. Le latin étendu couvre le texte kabyle, dont les caractères spécifiques.

La police est sous **SIL Open Font License 1.1**. Son copyright et sa licence complets sont embarqués et consultables dans **Le projet → Police Roboto — licence SIL Open Font License 1.1**. Le code original d’Azrem conserve sa licence propre.

## Corrections kabyles demandées

La terminologie validée est centralisée dans `src/kabyle-terminology.ts` et appliquée au catalogue commun :

- **Exporter → Sifeḍ**, sur les actions d’export texte/EML/pièces jointes, coffre, clés publiques/privées, photos, sous-clés, exports collectifs et diagnostics.
- **Manifeste → taskint**, notamment **Sesten taskint n uzegrir** pour la sonde d’un manifeste.

La publication vers un serveur et l’extraction d’une archive restent des opérations distinctes ; leurs termes ne sont pas remplacés aveuglément par celui de l’export. Les noms techniques de champs JSON (`manifest`, etc.) ne sont pas traduits dans les protocoles.

## Validation 0.19

- **72 tests Playwright réussis** : les 65 parcours précédents et sept contrôles de thème/fenêtre, persistance, toutes les pages, police locale, conservation des saisies, erreurs de décoration, choix en attente, modales et corrections kabyles.
- Compilation TypeScript/Vite, `cargo check --workspace` et Clippy sans avertissement.
- Le code cryptographique Rust et ses schémas ne sont pas modifiés par ce lot ; la référence des **107 tests Rust en série** reste celle de la [livraison E](EXTENSIONS-E-0.18.md). Cette suite complète n’est pas annoncée comme réexécutée pour le seul changement d’interface.
- Contrôle **réel GTK/WebKit** sur binaire puis AppImage en extraction : Azrem initial, passage Material, brouillon conservé, absence de double barre, maximisation/restauration, déplacement et redimensionnement natifs, réduction, retour à la décoration Azrem puis Material, fermeture par le bouton intégré, coffre et restauration après redémarrage. La préférence Material est retrouvée avant déverrouillage.
- Sur Mutter/Cinnamon, `_NET_FRAME_EXTENTS` peut rester en cache après un changement de décoration. Le contrôle utilise le parent X11 réel et les indications Motif, pas seulement cette propriété périmée. Le pilote aligne aussi les champs dans la zone visible avant les événements XTest.

Reproduction des contrôles de cette livraison :

```bash
npm run build
npm run test:ui
cargo check --workspace
cargo clippy --workspace --all-targets -- -D warnings
python3 scripts/check-themes-native.py target/debug/azrem
python3 scripts/check-themes-native.py target/debug/bundle/appimage/Azrem_0.19.0_amd64.AppImage --extract
```

Les paquets de l’application restent des builds d’essai non signés. L’AppImage est validée en extraction, pas en montage FUSE dans cet environnement.
