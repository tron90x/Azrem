# 0.13.1 — Fenêtre, fermeture native et charge de fond

**Réexamen ultérieur :** la [correction 0.22.2](RENDERING-0.22.2.md) sépare la sélection des codecs du rendu du WebView et retire la politique `Never` imposée par défaut à toutes les machines Linux. Ce document conserve le diagnostic et les mesures historiques 0.13.1.

Ce correctif suit le signalement d’une AppImage 0.13.0 lourde graphiquement, difficile à fermer et dont la barre de titre pouvait devenir inaccessible. Le diagnostic précédent, limité au blocage noyau observé sur l’hôte, était insuffisant : un défaut de fermeture existait bien dans l’application.

## Défauts identifiés et corrections

### Fermeture Tauri refusée

Depuis 0.13, `installApplicationLifecycle()` intercepte la fermeture pour enregistrer la session. L’API Tauri `Window.onCloseRequested()` appelle ensuite `destroy()` quand la fermeture est autorisée. La capacité de la fenêtre autorisait `close`, mais pas **`core:window:allow-destroy`**.

Cela pouvait empêcher la fermeture même sans coffre ni sauvegarde en cours. La permission manquante est ajoutée à la fenêtre locale `main`. Le parcours natif reproduisait un délai de fermeture dépassé avant correction ; il se termine normalement après correction.

Le gestionnaire évite aussi les sauvegardes concurrentes lors de clics répétés. Si une sauvegarde reste en attente, une nouvelle demande de fermeture permet de confirmer une fermeture sans attendre ; l’abandon potentiel des dernières modifications est explicite.

La destruction finale respecte également le garde Rust des lots : une sonde mémoire `file_job_running`, indépendante du verrou des opérations et sans récupération de journal, empêche le listener JavaScript de détruire la fenêtre avant l’annulation/fin du lot. Le garde natif relance la fermeture après l’arrêt des travailleurs. Une régression UI vérifie l’absence de destruction pendant le lot, puis son autorisation après arrêt.

### Taille de fenêtre incompatible avec l’écran

L’ancienne taille initiale était **1280 × 880**, minimum **900 × 650**, pour un écran de validation **1366 × 768** dont la zone utile est **1366 × 728**.

La fenêtre est désormais créée explicitement après initialisation des états Tauri. Sa taille initiale cible est **1100 × 640**, réduite selon la zone de travail et le facteur d’échelle du moniteur principal, avec une marge pour les décorations. Les minima diminuent également sur les petits écrans/écrans haute densité. Le centrage utilise la fenêtre native réalisée. Le gestionnaire de fenêtres conserve sa politique de placement.

Le contrôle X11 vérifie les coordonnées **absolues** du client et les décorations `_NET_FRAME_EXTENTS` par rapport à `_NET_WORKAREA`. Sur Cinnamon, les coordonnées de `wmctrl -G` incluent ici des décalages relatifs supplémentaires ; elles ne suffisent pas pour cette assertion.

### Initialisation multimédia et pilote vidéo

Les essais natifs ont révélé des erreurs `gst-plugin-scanner`, `_dma_fmt_to_dma_drm_fmts` et une assertion du pilote **Intel i965/VA-API**, alors qu’Azrem n’affiche ni vidéo ni lecteur audio. Ces erreurs coexistaient avec le défaut de fermeture ; elles ne justifiaient pas d’attribuer tous les symptômes à un seul problème de pilote.

Sur Linux, les réglages du WebView désactivent désormais média, MediaSource, MediaStream, WebAudio et WebGL ; la politique d’accélération matérielle est `Never`. Cette interface locale texte/crypto n’a pas besoin de ces fonctions. Les opérations GnuPG/rPGP et les formats cryptographiques ne sont pas modifiés par ces réglages. Le contrôle natif échoue si un scanner GStreamer apparaît dans le journal de l’application.

### Surveillance du coffre coûteuse et requêtes accumulables

Le contrôle périodique utilisait `status`, qui charge et déchiffre le coffre complet, potentiellement volumineux, toutes les cinq secondes. `touch` renvoyait également ce statut complet.

- Nouveau `lock_status` : renvoie seulement l’état verrouillé, sans lire ni déchiffrer le contenu du coffre.
- `touch` renvoie le même état léger après actualisation de l’activité.
- La prochaine sonde est programmée **après** la résolution de la précédente ; au plus une sonde périodique et une notification d’activité sont en attente.
- Les réponses restent liées au profil et à l’époque de l’interface ; elles ne verrouillent pas un profil différent à leur retour.
- Les demandes explicites de statut complet, de lecture, de sauvegarde et de restauration conservent leurs validations.

## Périmètre de revue

Les parcours de démarrage, rendu/liaison des contrôles, génération/photos/exports avancés 0.12, sessions/préférences/coffre 0.13, dispatch IPC, watcher, sauvegardes et échanges de profils ont été examinés avec leurs tests. Les opérations cryptographiques lourdes restent dans les traitements Rust en arrière-plan. Les anomalies corrigées concernent la fenêtre, les capacités natives, le WebView et la surveillance de l’état applicatif. Ce travail n’est pas une revendication d’audit cryptographique indépendant ni de validation de tous les pilotes/distributions.

## Vérification

- **79 tests Rust automatiques** : 23 Tauri et 56 core ; trois contrôles historiques optionnels ignorés.
- **48 tests UI** à IPC simulé, TypeScript/Vite et Clippy sans avertissement.
- Régression backend : les sondes `lock_status`/`touch` fonctionnent sans charger le contenu, même quand le JSON du coffre de test est temporairement illisible ; le statut complet détecte toujours cette altération.
- Régression UI : une sonde artificiellement retenue ne déclenche pas l’accumulation de requêtes, et aucun statut complet n’est demandé par la surveillance.
- Géométrie : zone utile petite et facteur d’échelle élevé couverts par test Rust, puis contrôle de la fenêtre réellement affichée sous X11.
- Binaire natif : navigation, création du coffre, attente au repos, verrouillage/déverrouillage, saisie, fermeture native, redémarrage verrouillé et restauration exacte du texte sauvegardé. Environ **0,4 à 0,5 seconde CPU du processus principal sur 15 secondes au repos** lors des essais locaux ; ce chiffre n’est ni une mesure GPU ni la somme des sous-processus WebKit.

### Reproduire le contrôle natif

Dans une session X11 avec Python GI/AT-SPI, `wmctrl`, `xprop`, `xwininfo` et `libXtst` :

```bash
python3 scripts/check-native-linux.py target/debug/azrem
python3 scripts/check-native-linux.py target/debug/bundle/appimage/Azrem_0.13.1_amd64.AppImage --portable
python3 scripts/check-native-linux.py target/debug/bundle/appimage/Azrem_0.13.1_amd64.AppImage --extract --portable
```

Le script crée des données temporaires isolées. Pour le mode portable, il copie d’abord l’image dans un dossier temporaire, puis déplace cette copie et ses données avant de vérifier la restauration. Il utilise une phrase et un texte de test publics, jamais les profils personnels. Les essais de saisie demandent de laisser le focus à la fenêtre de test.

Les résultats de conditionnement et de validation de l’AppImage finale sont consignés dans [LINUX.md](LINUX.md).

Le conditionnement des trois formats et leur finalisation ont terminé avec code 0. Le scénario natif ci-dessus a aussi réussi sur l’**AppImage 0.13.1 finale**, en mode normal puis extraction : copie portable, déplacement et conservation du témoin, redémarrage/déverrouillage, texte restauré à l’identique, cadre dans la zone utile et fermeture normale dans les quatre lancements. Le processus principal a consommé environ **0,40 s puis 0,51 s CPU sur 15 s au repos** dans ces deux parcours AppImage.
