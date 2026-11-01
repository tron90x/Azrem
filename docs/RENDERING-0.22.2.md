# 0.22.2 — séparer la protection Intel/VA-API du rendu WebKit

## Origine du réglage

Le signalement Fedora Silverblue d’une fenêtre entièrement noire a conduit à revoir la correction Mint/Intel historique, comme demandé par l’utilisateur.

Le [lot 0.13.1](STABILITY-0.13.1.md) documente une assertion **Intel i965/VA-API**, des erreurs `gst-plugin-scanner` et `_dma_fmt_to_dma_drm_fmts`. Deux restrictions ont été cumulées :

1. Désactivation des fonctions média/WebAudio/WebGL et de l’accélération matérielle du WebView avec **`HardwareAccelerationPolicy::Never`**.
2. À partir de [0.14](EXTENSIONS-A-0.14.md), sélection, avant GTK/WebKit, des seuls plugins GStreamer **`app` et `coreelements`**, registre temporaire privé et `GST_REGISTRY_FORK=no`, afin d’éviter le scanner externe et les codecs matériels.

Le point important est que **`Never` était appliqué inconditionnellement sur tout Linux**, sans détection d’Intel, de la version du pilote ou de la distribution. Ce réglage concernait le rendu du WebView, plus largement que la découverte des codecs vidéo. Les commandes `WEBKIT_DISABLE_DMABUF_RENDERER=1 azrem` et `GDK_BACKEND=x11 azrem` essayées sur Fedora ne retiraient pas cette politique imposée par le code.

Cette restriction globale est un défaut de portée identifiable dans l’application. Après l’essai du correctif 0.22.2, l’utilisateur confirme que l’interface fonctionne sur sa machine Fedora Silverblue : la résolution du signalement d’écran noir est donc confirmée sur ce poste.

## Changement ciblé

Dans `src-tauri/src/window_geometry.rs` :

- **Lancement normal** : Azrem laisse la politique d’accélération du WebView à sa valeur native WebKit. Le code ne la remplace pas par `Never`, `Always` ou `OnDemand`.
- **`--software-rendering` explicite** : applique la politique **`Never`** et désactive DMA-BUF avant GTK/WebKit. Ce mode permet de comparer l’ancien choix logiciel avec le rendu normal.
- Les médias, MediaSource, MediaStream, WebAudio et WebGL restent désactivés ; les plugins GStreamer restent limités à `app` et `coreelements` dans le registre privé. La protection ciblant la découverte i965/VA-API est donc conservée.
- `--diagnostics` affiche la politique WebKit effective et son origine. Aucun choix de rendu n’est enregistré de façon persistante dans les profils.

Documentation de l’API : [politiques d’accélération WebKitGTK](https://webkitgtk.org/reference/webkit2gtk/stable/enum.HardwareAccelerationPolicy.html). `Never` désactive l’accélération même lorsqu’un contenu la demande ; cette politique n’est pas spécifique à Intel.

## Validation locale comparative

Sur le poste Mint/X11 avec WebKitGTK **2.52.6**, les deux modes ont passé le parcours natif complet : affichage, navigation, création du coffre, verrouillage/déverrouillage, saisie, fermeture et redémarrage avec restauration exacte. Les profils et textes utilisés sont des fixtures temporaires.

| Mode | Politique observée | Origine | Couleurs du client affiché, démarrage / restauration | CPU principal sur 15 s au repos |
| --- | --- | --- | --- | --- |
| Normal | `Always` | `webkit-default` | 417 / 444 | 0,78 s |
| `--software-rendering` | `Never` | `software-override` | 400 / 424 | 0,63 s |

`Always` est ici **la valeur observée de WebKit**, pas une valeur forcée par Azrem. Le relevé CPU concerne uniquement le processus principal ; ce n’est pas une mesure de consommation GPU ni un benchmark global. Le contrôle continue d’exiger l’absence de scanner GStreamer dans les journaux.

Le pilote vérifie aussi les pixels de la région centrale du client sur le **bureau X11 composé**, avec au moins 16 couleurs distinctes échantillonnées. Les seuls nœuds d’accessibilité ne suffisent pas à prouver que l’interface est visible. La capture du pixmap de la fenêtre parente peut renvoyer un fond noir lorsque WebKit utilise une surface enfant accélérée : le contrôle utilise donc le rectangle correspondant sur le bureau, après activation de la fenêtre.

Vérifications ciblées :

- Deux tests Rust réussis pour la politique de rendu explicite et la géométrie.
- Clippy sans avertissement, compilation Rust et TypeScript/Vite, validation du lanceur `.desktop`.
- Quatre lancements natifs réussis : démarrage/restauration dans chacun des deux modes, avec `frontend-ready`, politique attendue et pixels non uniformes.
- Les 88 tests UI du lot de diagnostic 0.22.1 constituent la dernière validation complète de l’interface ; ce changement 0.22.2 porte sur le réglage natif et est couvert par les contrôles comparatifs ci-dessus.

```bash
cargo test -p azrem window_geometry -- --test-threads=1
cargo clippy --workspace --all-targets -- -D warnings
npm run build
python3 -u scripts/check-native-linux.py target/debug/azrem --diagnostics
python3 -u scripts/check-native-linux.py target/debug/azrem --software-rendering --diagnostics
```

## Retour utilisateur Fedora Silverblue

Après proposition du RPM 0.22.2 et du lancement normal, l’utilisateur a confirmé que l’application s’affiche et fonctionne. Le périmètre confirmé est la résolution de l’écran noir sur la machine à l’origine du signalement. Les versions exactes de Fedora et de WebKit, le modèle de GPU et le protocole graphique effectivement utilisé n’ont pas été relevés dans ce retour. Les parcours cryptographiques détaillés restent ceux des validations locales et navigateur documentées séparément.

### Reproduire le contrôle de rendu

Installer le nouveau RPM et vérifier `azrem --version` : **0.22.2**. Le premier essai doit utiliser le lancement normal afin de tester la suppression de la restriction globale :

```bash
azrem --diagnostics 2>&1 | tee "$HOME/azrem-rendu-0.22.2.log"
```

La ligne attendue contient :

```text
policy-source=webkit-default media-plugins=app,coreelements
```

La politique effective dépend du WebKit installé. Confirmer ensuite si l’interface s’affiche. Pour une comparaison distincte, après fermeture de la première fenêtre :

```bash
azrem --software-rendering --diagnostics
```

Cette seconde commande doit indiquer `webview-hardware-policy=Never policy-source=software-override`. Le [guide de démarrage](STARTUP-0.22.1.md) détaille les autres étapes du journal.

La suppression du réglage global et les essais Mint sont vérifiés ; **l’utilisateur a confirmé la résolution de l’écran noir sur son poste Fedora Silverblue**. Le journal GLib initial ne permettait pas, à lui seul, de conclure à cette cause ; c’est le retour après correction qui valide le résultat sur cette machine.

## Paquet ciblé

Bureau **0.22.2**, core/connecteur **0.22.0**, extensions **0.2.0**. RPM d’essai local debug avec symboles retirés, non signé, produit à partir du binaire testé :

```text
target/debug/bundle/rpm/Azrem-0.22.2-1.x86_64.rpm
SHA-256: 917405072ef88fcffc1e8e5ecb5c35726ae9fd1efae61b4883ffbb6885d498d3
```
