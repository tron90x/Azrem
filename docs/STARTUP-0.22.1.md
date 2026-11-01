# Démarrage Linux et fenêtre noire — diagnostic 0.22.1

**Suite 0.22.2 :** le [réexamen du contournement Mint/Intel](RENDERING-0.22.2.md) retire la politique `Never` imposée globalement et conserve la protection de découverte des codecs. Le nouveau mode normal utilise les réglages natifs WebKit ; `--software-rendering` force désormais explicitement `Never` en plus de désactiver DMA-BUF. **L’utilisateur a confirmé que le correctif 0.22.2 résout l’écran noir sur son poste Fedora Silverblue.** Les informations ci-dessous décrivent le lot initial de diagnostic, avant cette résolution.

## État du signalement Fedora Silverblue

Un RPM 0.22 ouvre sa fenêtre native sur Fedora Silverblue mais affiche un contenu entièrement noir. Les essais utilisateur suivants n’ont pas changé le résultat :

```bash
WEBKIT_DISABLE_DMABUF_RENDERER=1 azrem
GDK_BACKEND=x11 azrem
```

Le journal GLib détaillé reçu montre le démarrage de composants GTK/GIO et des processus auxiliaires. Il ne contient pas d’erreur fatale qui établisse la cause de l’écran noir. L’avertissement de traduction `default:LTR` est suivi du repli GTK vers LTR. Le processus `glycin-svg` est arrêté lors du nettoyage d’un lecteur d’images inactif après 30 secondes ; ce message n’établit pas un plantage de WebKit.

**La cause sur Fedora reste à identifier.** Le présent lot ajoute des points d’observation et un écran de secours pour les échecs de chargement JavaScript. Ce n’est pas une validation de fonctionnement du RPM sur Silverblue.

## Ce qu’ajoute le bureau 0.22.1

- Un petit point d’entrée `src/bootstrap.ts`, indépendant des écrans applicatifs et des polices, charge le module principal et laisse un message visible si ce chargement échoue.
- `index.html` contient un écran initial lisible, avant tout JavaScript. Un échec de rendu WebKit peut encore empêcher son affichage ; son existence ne suffit donc pas à prouver qu’une fenêtre noire est corrigée.
- `azrem --diagnostics` imprime la version du bureau, la présence des ressources embarquées, la version **du WebKit réellement chargé**, les paramètres de session graphique et les étapes fixes du chargement. Aucun texte de document, clé ou phrase n’est transmis par ces étapes.
- `page-load=Started` / `page-load=Finished` distinguent le chargement du document de l’exécution du module principal ; `frontend-ready` confirme le chargement de ce module et son premier rendu DOM, pas la visibilité effective des pixels ni la fin de toutes les opérations de profil.
- `frontend-module-failed`, `page-load-failed`, `web-process-terminated=…` et l’absence de confirmation après 20 secondes rendent les échecs de démarrage repérables dans le terminal.
- `--software-rendering` positionne `WEBKIT_DISABLE_DMABUF_RENDERER=1` **avant** l’initialisation GTK/WebKit. Ce mode est aussi accessible par l’action « Mode de compatibilité graphique » du lanceur Linux. Il correspond au contournement DMA-BUF déjà essayé sans succès dans le signalement Fedora ; il n’est pas présenté comme sa solution.

Le moteur core et le connecteur restent en 0.22.0, les extensions en 0.2.0. Le changement de version concerne le bureau et ses ressources.

## Recueillir le prochain diagnostic sur Fedora

Avec le paquet initial, relever d’abord :

```bash
azrem --version
cat /etc/fedora-release
printenv XDG_SESSION_TYPE
rpm -q Azrem webkit2gtk4.1 gtk3
```

Après installation du **RPM de diagnostic 0.22.1**, vérifier que `azrem --version` affiche bien cette version, fermer les autres fenêtres Azrem, puis lancer :

```bash
azrem --diagnostics 2>&1 | tee "$HOME/azrem-demarrage-0.22.1.log"
```

Laisser la fenêtre ouverte au moins 20 secondes avant de la fermer. Interprétation :

| Étape observée | Information obtenue |
| --- | --- |
| `embedded-assets=true` | Le binaire est construit pour utiliser les ressources embarquées. |
| `page-load=Finished` sans `frontend-ready` | Le document a fini de charger, mais le module principal n’a pas confirmé son démarrage. |
| `frontend-module-failed` | Le point d’entrée a constaté un échec de chargement/évaluation du module principal. |
| `frontend-ready` et fenêtre toujours noire | Le module principal fonctionne ; il faut approfondir l’affichage natif/compositeur. |
| `web-process-terminated=…` | WebKit a signalé la fin de son processus de contenu avec la raison indiquée. |
| Aucune confirmation après 20 secondes | La séquence de démarrage reste incomplète ; les autres événements et les messages WebKit sont nécessaires pour la localiser. |

Le journal recueilli avec `G_MESSAGES_DEBUG=all` sur la version 0.22 ne contient naturellement pas ces nouvelles étapes. La version exacte de Fedora, de WebKit et du paquet installé doit accompagner le prochain journal. Un programme installé dans un conteneur et un paquet superposé sur l’hôte Silverblue ont des environnements différents : préciser le mode d’installation réellement utilisé.

## Vérifications locales

Sur la machine Linux Mint/X11, WebKitGTK **2.52.6** :

- **88 tests UI réussis**, dont chargement retardé, module principal indisponible et notification native d’échec sans contenu applicatif.
- Tests Rust ciblés réussis : états du démarrage et analyse des nouveaux arguments, avec conservation des tests d’isolation des répertoires.
- Compilation TypeScript/Vite, `cargo check`, Clippy sans avertissement et validation du lanceur `.desktop` réussies.
- Deux parcours natifs, normal et `--software-rendering`, avec `--diagnostics` : chargement de la page et `frontend-ready`, création/verrouillage/déverrouillage du coffre, saisie et sauvegarde, fermeture, redémarrage et restauration exacte. Les profils utilisés sont temporaires. Ces contrôles ne remplacent pas le test Fedora demandé.

```bash
npm run build
npm run test:ui
cargo test -p azrem startup -- --test-threads=1
cargo test -p azrem launch_flags_and_invalid_catalog_preserve_existing_files -- --test-threads=1
cargo clippy --workspace --all-targets -- -D warnings
python3 -u scripts/check-native-linux.py target/debug/azrem --diagnostics
python3 -u scripts/check-native-linux.py target/debug/azrem --software-rendering --diagnostics
```

Le pilote natif utilise AT-SPI/XTest ; les interactions clavier/souris concurrentes sur le bureau peuvent interférer avec ses saisies.

## Paquet préparé

RPM d’essai **debug avec symboles retirés, non signé**, produit par Tauri à partir du binaire contrôlé localement :

```text
target/debug/bundle/rpm/Azrem-0.22.1-1.x86_64.rpm
SHA-256: 3387c6f2d3962bf630f14b01da93acc7164e93cfafff623a7addc58e1e05c322
```

Ce RPM est un outil pour poursuivre le diagnostic. La validation du correctif Fedora attend les résultats de la machine concernée.
