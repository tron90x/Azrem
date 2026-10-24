# Intégration navigateur, point 2 — extensions Firefox et Chrome 0.1.0

**Historique du point 2.** Pour la livraison courante, utiliser le [guide du point 3, bureau 0.22 et extensions 0.2](BROWSER-ACTIONS-0.22.md). Les versions, permissions, archives et tests ci-dessous décrivent le panneau initial en lecture seule. Les scripts de construction/contrôle du dépôt produisent désormais la version courante.

Les extensions **0.1.0** utilisent l’API Native Messaging v1 de l’application **Azrem 0.21.0**. Leur version est indépendante de celle du bureau. Le panneau commun français/anglais/kabyle permet de consulter le profil actif autorisé, de choisir le moteur GnuPG ou rPGP, une identité locale et jusqu’à 32 clés publiques destinataires.

Ce lot reste en lecture seule : aucune signature, aucun chiffrement/déchiffrement, aucune détection ou injection dans les pages. Choisir une identité ne déclenche pas de signature. La présence d’une partie privée est une métadonnée, jamais une transmission de clé privée ou de phrase secrète. L’état « utilisable » ne prouve pas l’identité ou la confiance du correspondant.

## Construire et charger

Depuis la racine du projet :

```bash
npm run build:extensions
```

Les sorties sont sous `target/browser-extensions/` :

| Navigateur | Dossier | Archive | Identifiant exact |
| --- | --- | --- | --- |
| Firefox | `firefox/` | `Azrem_firefox_0.1.0.xpi` | `browser@azrem.local` |
| Chrome / Chromium | `chrome/` | `Azrem_chrome_0.1.0.zip` | `lnkeieeekgjbonedbbipmhlamemdnola` |

- **Firefox** : ouvrir `about:debugging#/runtime/this-firefox`, choisir « Charger un module complémentaire temporaire », puis le XPI ou `firefox/manifest.json`. Le XPI est **non signé**, destiné au chargement temporaire de développement ; il n’est pas une publication Mozilla Add-ons et disparaît au redémarrage.
- **Chrome / Chromium** : ouvrir `chrome://extensions`, activer le mode développeur, puis « Charger l’extension non empaquetée » et sélectionner `chrome/` (ou le dossier extrait du ZIP). La clé publique du manifeste fixe l’ID de développement. Ce n’est ni une signature CRX ni un ID attribué par Chrome Web Store.

Le bouton Azrem ouvre le panneau. Son encart de configuration affiche l’ID réel à comparer avec celui autorisé dans Azrem. Les manifestes indiquent Firefox 128+ et Chrome 116+ ; les essais réels de cette livraison portent sur Firefox 158.0.1 et le Chromium fourni par Playwright (révision 1248), sous Linux Mint/X11.

## Installer le connecteur et autoriser le profil

Construire les binaires si nécessaire :

```bash
cargo build -p azrem-browser-bridge -p azrem --bins
```

Puis installer le connecteur en remplaçant le chemin par la **racine de données réellement utilisée par Azrem**, affichée dans son panneau navigateur :

```bash
python3 scripts/install-browser-bridge.py \
  --host target/debug/azrem-native-host \
  --data-dir "/chemin/absolu/Azrem-data" \
  --firefox-id browser@azrem.local \
  --chrome-id lnkeieeekgjbonedbbipmhlamemdnola
```

Dans **Profils & sauvegardes → Intégration navigateur**, accorder séparément Firefox et Chrome avec les IDs ci-dessus pour le profil actif, et laisser l’application ouverte. Déverrouiller le coffre s’il est activé. Les droits du navigateur et ceux du bureau sont deux contrôles distincts ; charger l’extension n’accorde aucun accès au profil. Le panneau ne peut pas activer un autre profil. Les profils non autorisés ne sont pas exposés.

Voir le [guide du pont](BROWSER-BRIDGE-0.21.md) pour les emplacements Linux, le remplacement contrôlé et la désinstallation du connecteur. Snap/Flatpak, magasins d’extensions et installations signées ne sont pas validés dans ce lot.

## Sélections et limites

- Sélection d’identité limitée aux clés utilisables avec partie privée locale et capacité de signature ; destinataires limités aux clés utilisables pour chiffrer. Les clés expirées/révoquées sont désactivées.
- Chargement par pages de 100, plafond de 2 000 clés affichées ; bouton pour charger la suite et recherche sur les clés déjà chargées.
- Seules les références `profile_id`, moteur et empreintes sont conservées dans `storage.session`. Elles sont revalidées contre le catalogue courant à chaque ouverture/actualisation. Aucun catalogue ni libellé d’UID n’est persisté. La langue seule est enregistrée dans `storage.local`.
- Changer de moteur retire les références précédentes. Fermer/masquer le panneau efface le catalogue en mémoire et ferme le canal natif ; les références de session peuvent être restaurées après revalidation.
- Vérification de l’état toutes les cinq secondes tant que le panneau est visible et disponible. Un verrouillage, une révocation, un changement de profil ou une erreur de transport constatés effacent le catalogue et les sélections. Le bouton d’actualisation relit aussi les clés ; le sondage d’état ne surveille pas chaque modification individuelle de certificat.

## Frontière des messages

Permissions des deux manifestes : **`nativeMessaging`, `storage` uniquement**. Aucun script de contenu, accès aux sites, permission d’onglet, télémétrie ou code distant. CSP locale avec connexions réseau interdites.

Le script de fond n’accepte que le port nommé du panneau, provenant de l’ID de l’extension et de l’URL exacte `panel.html`. Deux panneaux au maximum, une requête en cours par panneau. Il filtre les quatre opérations en lecture seule, crée ses propres IDs natifs, vérifie corrélation, contexte, schémas fermés et limites des réponses, puis ferme le canal sur erreur/délai dépassé. Les libellés publics sont insérés comme texte DOM, jamais interprétés en HTML. Les réponses d’un ancien canal ou d’un chargement devenu périmé ne peuvent pas remplacer le contexte courant.

## Vérifications reproductibles

```bash
npx playwright install chromium
npm run test:extensions
npm run build:extensions
python3 -u scripts/check-browser-extensions-native.py
```

Le dernier contrôle exige Firefox système, l’environnement graphique Linux de l’application, GnuPG, `wmctrl`, les deux binaires et `/tmp/opencode` disponible. Il génère une clé éphémère, lance Azrem et installe les hôtes dans un home temporaire. Aucun profil ou trousseau personnel n’est utilisé.

Résultats : **13 tests Node/Playwright** (protocole, accès au broker, corrélation, réponse tardive, rendu hostile, clés inéligibles, pagination, langue, stockage de références, verrouillage/révocation simulés et panneau masqué), **un test Python** de paquets/permissions/identités et reproductibilité. Le parcours natif utilise de vraies extensions chargées dans **Firefox et Chromium**, le vrai connecteur et Azrem : profil, catalogue, sélection identité/destinataire et isolation entre moteurs. Les scénarios de verrouillage/révocation du panneau utilisent un backend simulé ; ceux du pont natif restent décrits dans le guide 0.21. Aucun site web ou Google Chrome propriétaire n’est déclaré testé ici.

Les archives déterministes et leurs SHA-256 sont consignés dans `target/browser-extensions/extension-identities.json` :

| Archive | Octets | SHA-256 |
| --- | ---: | --- |
| `Azrem_firefox_0.1.0.xpi` | 19 541 | `2eda7886b264a804760e8d1952d73bd69df632317472b81b659ac7320e4ad41d` |
| `Azrem_chrome_0.1.0.zip` | 19 818 | `23c8c290564c7588249bebbadf9592a6ddb724d84865f32a250617b3d9759943` |
