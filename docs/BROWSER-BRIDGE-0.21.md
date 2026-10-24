# Intégration navigateur, point 1 — Native Messaging et API locale, 0.21

**Historique du point 1.** Le [point 3, bureau 0.22 et extensions 0.2](BROWSER-ACTIONS-0.22.md), ajoute les demandes cryptographiques approuvées nativement et les actions explicites sur les champs web. Les restrictions et résultats ci-dessous restent ceux du protocole initial en lecture seule.

Cette livraison réalise le **premier point** du chantier navigateur : un connecteur natif réel et une API locale restreinte dans l’application Azrem ouverte.

**Suite livrée séparément :** les [extensions Firefox/Chrome 0.1, deuxième point](BROWSER-EXTENSIONS-0.1.md), utilisent ce protocole sans modification du bureau 0.21. Elles ont leurs propres essais avec extensions réellement chargées dans Firefox et Chromium. Les résultats historiques du premier point ci-dessous décrivent les contrôles effectués avant ces add-ons.

```text
Firefox / Chrome : future extension, permission nativeMessaging
    ↕ stdin/stdout : longueur u32 native + JSON UTF-8
azrem-native-host : connecteur sans GTK/WebKit
    ↕ socket Unix privée, jeton de session, UID identique
Azrem ouvert : autorisations, profil actif, coffre et catalogues natifs
```

Le nom de l’hôte est **`app.azrem.browser`**. Il n’y a ni serveur HTTP ni port TCP. Le connecteur ne démarre pas une seconde instance d’Azrem, n’ouvre pas un trousseau indépendamment et ne contourne pas les verrous de l’application.

**Périmètre v1 : lecture seule.** Les opérations sont `hello`, `status`, `list_profiles`, `list_keys`. La signature, le chiffrement, le déchiffrement, les mots de passe, fichiers, imports/exports et commandes Tauri générales ne sont pas exposés. L’interface des extensions Firefox/Chrome et la détection des champs web sont les points suivants ; aucun XPI/CRX n’est annoncé livré ici.

## Activer dans Azrem

Dans **Profils & sauvegardes → Intégration navigateur — pont Native Messaging** :

1. Choisir le profil dans Azrem et déverrouiller son coffre s’il est configuré.
2. Cocher l’autorisation de lecture du catalogue de ce profil.
3. Renseigner les **identifiants réels des extensions**, un par ligne : ID Firefox déclaré dans `browser_specific_settings.gecko.id` ou GUID, et/ou ID Chrome de 32 lettres `a` à `p`.
4. Enregistrer. Aucun joker, URL de site ou identifiant arbitraire n’est accepté.

L’autorisation est liée au couple **navigateur/identifiant d’extension et profil**. Changer de profil n’ajoute aucune autorisation. La lecture des clés concerne seulement le profil actuellement actif et autorisé ; un appel ne peut pas activer un autre profil. Les noms des profils non autorisés ne sont pas retournés.

Le pont est désactivé par défaut. Sans autorisation, aucun fichier de découverte n’est publié. Le bouton **Révoquer tous les navigateurs et tous les profils** retire les autorisations et le point de découverte, y compris lorsque le coffre est verrouillé ou qu’un accès au profil est occupé. Les lectures en cours contrôlent à nouveau la révision avant de restituer leurs données.

Les mises à jour du panneau ne reconstruisent pas les autres formulaires de la page : une phrase de coffre en cours de saisie n’est ni effacée ni consommée par cette configuration.

## Construire et installer le connecteur

```bash
cargo build -p azrem-browser-bridge --bin azrem-native-host
./target/debug/azrem-native-host --version
```

L’exécutable de bureau doit également être celui de cette livraison. Le connecteur est un **binaire compagnon distinct** ; il n’est pas automatiquement enregistré par l’installation ou le lancement de l’AppImage.

L’installateur reçoit explicitement le binaire, la racine de données Azrem et les IDs choisis. Les variables ci-dessous doivent contenir vos identifiants réels ; le point 2 définira ceux des extensions Azrem :

```bash
python3 scripts/install-browser-bridge.py \
  --host ./target/debug/azrem-native-host \
  --data-dir "/chemin/vers/la/racine-de-donnees-Azrem" \
  --firefox-id "$FIREFOX_ID" \
  --chrome-id "$CHROME_ID"
```

Une seule option de navigateur suffit. La racine doit contenir `profiles.json`, pas seulement `gnupg/`. Le panneau d’Azrem affiche le chemin du fichier de découverte pour identifier cette racine.

Les fichiers générés dans le dossier personnel standard sont :

```text
~/.local/lib/azrem-browser/azrem-native-host
~/.local/lib/azrem-browser/azrem-native-messaging
~/.config/azrem/native-messaging.json
~/.config/azrem/native-host-installation.json
~/.mozilla/native-messaging-hosts/app.azrem.browser.json
~/.config/google-chrome/NativeMessagingHosts/app.azrem.browser.json
~/.config/chromium/NativeMessagingHosts/app.azrem.browser.json
```

Le lanceur appelle le binaire avec un fichier de configuration absolu et transmet les arguments du navigateur sans interprétation shell. Les manifestes Firefox utilisent `allowed_extensions`, ceux de Chrome/Chromium `allowed_origins` avec des URI `chrome-extension://ID/` exactes. L’installation n’accorde **aucune permission dans Azrem** : le contrôle du navigateur et celui de l’application sont indépendants.

Les exécutables sont réservés au propriétaire, mode 0700 ; configuration et manifestes sont en 0600. L’installateur est idempotent pour les mêmes contenus. Une modification demande `--replace` et doit concerner une installation intacte enregistrée ; les fichiers étrangers ou modifiés ne sont pas écrasés. Pour retirer l’enregistrement :

```bash
python3 scripts/install-browser-bridge.py --uninstall
```

Les fichiers modifiés sont préservés et signalés. `--prefix "/chemin/home-isole"` sert aux tests/staging et ne touche pas le dossier personnel réel. Les chemins cibles sont les **emplacements Linux standards** ; les profils navigateur personnalisés, chemins XDG externes, Snap/Flatpak, macOS et Windows ne sont pas déclarés validés par cet installateur.

## Protocole navigateur v1

Chaque message est un JSON UTF-8 précédé d’une longueur **u32 dans l’ordre natif des octets**. Ce n’est ni du JSONL ni une longueur en nombre de caractères. stdin/stdout sont exclusivement réservés aux trames. stderr du connecteur ne contient qu’un diagnostic générique de configuration/lancement/transport, jamais le message reçu.

Requête :

```json
{"api_version":1,"request_id":"catalog-1","operation":{"op":"hello"}}
```

Réponse réussie :

```json
{
  "api_version":1,
  "request_id":"catalog-1",
  "ok":true,
  "result":{
    "type":"hello",
    "host":"app.azrem.browser",
    "app_version":"0.21.0",
    "operations":["hello","status","list_profiles","list_keys"],
    "max_request_bytes":65536,
    "max_response_bytes":1048572,
    "private_operations":false
  }
}
```

Exemples d’opérations :

```json
{"api_version":1,"request_id":"state-1","operation":{"op":"status"}}
{"api_version":1,"request_id":"profiles-1","operation":{"op":"list_profiles"}}
{"api_version":1,"request_id":"keys-1","operation":{"op":"list_keys","profile_id":"default","engine":"gnupg","offset":0,"limit":50}}
```

- `request_id` : 1 à 64 caractères ASCII alphanumériques, `.`, `_`, `-`.
- `status` : ID actif seulement s’il est autorisé, autorisation effective du catalogue et état de verrouillage. Un profil non autorisé n’est pas identifié.
- `list_profiles` : IDs, noms, disponibilité et marqueur actif pour les seuls profils approuvés. Le coffre actif verrouillé bloque cette lecture.
- `list_keys` : moteurs **`gnupg`** ou **`rpgp`** ; profil `default` ou ID interne, offset de 0 à 1 000 000, limite de 1 à 100 (défaut 50). Il faut activer le profil dans Azrem. Le format JSON PQ distinct n’est pas inclus dans ce catalogue.

Une fiche de clé contient `fingerprint`, `label`, `algorithms`, `has_private_key`, `can_encrypt`, `can_sign`, `usable`, `revoked`, `expired`. `has_private_key` décrit seulement une présence/référence locale. `usable` et les capacités sont des informations d’état fournies par le moteur, **pas une preuve d’identité, un verdict de confiance ou une promesse de déverrouillage**. Aucun bloc de certificat, clé privée, phrase, chemin de stockage, secret d’authentification ou Owner Trust n’est retourné.

Une erreur est un code fermé :

```json
{"api_version":1,"request_id":"keys-1","ok":false,"error":{"code":"vault_locked"}}
```

Codes : `invalid_request`, `unsupported_version`, `invalid_credentials`, `client_not_authorized`, `profile_not_authorized`, `profile_not_active`, `vault_locked`, `busy`, `backend_unavailable`, `bridge_unavailable`, `bridge_disabled`, `response_too_large`, `transport_error`. Une requête malformée ou non validée peut recevoir `request_id: null`. Aucun détail brut GnuPG, chemin ou contenu du message n’est inclus dans l’erreur.

Les champs inconnus sont refusés dans l’enveloppe comme dans chaque opération, y compris les opérations sans paramètres. Les commandes `sign`, `decrypt`, `unlock`, `export_private`, `file`, `workspace`, etc. ne font pas partie du schéma. Le pont ne transmet pas la requête au dispatcher Tauri.

## Authentification locale et contraintes

- Le navigateur ne fournit pas lui-même son identité dans le JSON : le connecteur l’établit à partir des arguments de lancement vérifiés. Chrome passe son origine ; Firefox passe le chemin du manifeste puis l’ID de l’extension. Ces conventions sont testées séparément.
- La socket se trouve dans un nouveau dossier privé 0700, dans `XDG_RUNTIME_DIR` privé si disponible, sinon un dossier temporaire privé. Le chemin reste court même si les données sont dans un long chemin contenant des espaces.
- Azrem génère un jeton aléatoire de session de 32 octets. Le fichier `browser-bridge-endpoint.json` de la racine de données est en 0600, appartient au compte courant et n’est publié qu’après autorisation. Le jeton est ajouté par le connecteur et n’est jamais envoyé à l’extension.
- Les deux côtés vérifient l’UID du pair via `SO_PEERCRED`. Les fichiers de configuration/découverte symboliques ou accessibles aux autres comptes sont refusés. Les identifiants Firefox et Chrome sont validés strictement.
- La politique `browser-bridge.json` a une révision atomique et contient uniquement des autorisations de **lecture du catalogue**, par client/profil. Une future opération privée ne doit pas hériter implicitement de cette permission.
- Maximum quatre connexions locales en traitement ; lecture d’une trame socket sous délai absolu de cinq secondes, délais d’écriture de trois secondes, connexion du connecteur sous deux secondes et réponse attendue sous huit secondes. La lecture publique GnuPG utilise le superviseur de processus, sortie bornée et délai global de six secondes.
- Requêtes limitées à **64 Kio**, réponses à **1 Mio moins 4 octets**, pagination et textes publics tronqués sur des limites UTF-8 valides. Les trames tronquées, invalides, trop longues et les réponses non corrélées sont refusées.
- Une opération de bureau en cours peut produire `busy`. Le connecteur ne déverrouille pas le coffre, ne prolonge pas son délai d’inactivité et ne change pas le profil actif.
- Le point de découverte est retiré à la révocation et à la fermeture normale ; le jeton change à chaque lancement. Une fermeture brutale peut laisser un fichier périmé, qui ne réactive pas un service absent.

La frontière est celle du navigateur, des autorisations explicites et du **compte utilisateur local**. Elle ne prétend pas protéger contre un programme malveillant disposant déjà des mêmes droits utilisateur : celui-ci peut lire les fichiers de ce compte et forger des arguments de lancement. Les listes des manifestes sont contrôlées par les navigateurs ; elles ne constituent pas une attestation cryptographique du processus appelant. Les futurs scripts de fond devront également valider les messages et origines des pages avant toute demande.

## Structure et validation

- `crates/azrem-browser-bridge` : types fermés, trames, fichiers privés, politique, socket Linux et binaire léger `azrem-native-host` ; aucune dépendance GTK/WebKit ou clé native du moteur.
- `src-tauri/src/browser_bridge.rs` : autorisations de l’application ouverte, verrous, coffre, profils et DTO publics.
- `src/browser-bridge.ts` / `browser-i18n.ts` : panneau d’administration local fr/en/kab, compatible avec les cinq thèmes.
- `scripts/install-browser-bridge.py` : générateur/installation/désinstallation des manifestes.

Validation 0.21 : **121 tests Rust automatiques réussis dans la suite entière en série** (35 bureau, 75 core, 9 bibliothèque de pont, 2 connecteur réel), trois contrôles historiques optionnels ignorés ; **84 tests UI**, **4 tests d’installateur**, compilation et Clippy sans avertissement.

Le test natif lance la vraie application avec un profil temporaire, accorde un ID Chrome de test, installe le vrai connecteur dans un home temporaire et l’appelle par stdin/stdout. Il vérifie les quatre opérations, les catalogues publics, le refus d’un ID Firefox non approuvé et d’une commande privée, la révocation, la désinstallation, le coffre et la fermeture/restauration. Les tests Rust couvrent aussi les clés GnuPG/rPGP réelles et les limites d’accès au coffre/profil. **Les conventions de lancement des navigateurs sont simulées ; aucune extension ni page web réelle n’est déclarée testée à ce stade.**

```bash
cargo test --workspace -- --test-threads=1
cargo test -p azrem-browser-bridge
cargo clippy --workspace --all-targets -- -D warnings
npm run build
npm run test:ui
python3 -m unittest discover -s tests -p 'test_native_host_install.py' -v
python3 scripts/check-browser-bridge-native.py target/debug/azrem
python3 scripts/check-browser-bridge-native.py target/debug/bundle/appimage/Azrem_0.21.0_amd64.AppImage --extract
```

`python3 scripts/run-rust-checks.py --background` enregistre la suite complète dans `target/debug/checks-0.21.0-rust.log` et son état/code de sortie JSON, pour les exécutions longues. La cible native de ce lot est Linux ; le protocole Native Messaging est indépendant d’X11/Wayland mais les essais GUI restent Mint/X11.

Références : [Mozilla Native Messaging](https://developer.mozilla.org/en-US/docs/Mozilla/Add-ons/WebExtensions/Native_messaging), [Chrome Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging).
