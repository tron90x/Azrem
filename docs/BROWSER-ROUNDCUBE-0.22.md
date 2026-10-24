# Intégration navigateur, point 4 — premier éditeur courriel réel

**Roundcube Webmail 1.7.5, thème Elastic, mode texte brut**, est le premier éditeur de courriel réel validé avec les extensions Azrem. Le parcours passe dans **Chromium 156.0.8078.4 et Firefox 158.0.1**, avec le vrai connecteur, la vraie application **Azrem 0.22.0** et les extensions **0.2.0**, sur binaire et AppImage en extraction.

Il s’agit de l’application Roundcube complète, servie par PHP et connectée en IMAP à une boîte éphémère GreenMail. Son code d’éditeur n’est pas modifié et son formulaire n’est pas remplacé par une fixture HTML. Les mécanismes de champ texte du point 3 suffisent : aucun adaptateur de production supplémentaire n’a été nécessaire.

## Parcours vérifié

Pour chacun des deux navigateurs, sur chacun des deux exécutables du bureau :

1. Connexion à Roundcube avec le compte de test, ouverture de sa vraie fenêtre de rédaction, saisie d’un destinataire, d’un objet et d’un corps UTF-8 multiligne contenant notamment `é` et `ⵣ`.
2. Vérification que le corps est en **texte brut** (`_is_html=0`), puis activation de l’extension par l’action de barre du navigateur et capture du vrai `textarea` de rédaction.
3. Sélection de l’identité et du destinataire cryptographiques, confirmation de transmission et demande de **chiffrement signé GnuPG**. Tant que l’utilisateur du bureau n’a pas approuvé, aucun résultat n’est disponible.
4. Examen et approbation dans la vraie interface Azrem, phrase de clé saisie par AT-SPI/XTest dans le champ natif. La phrase n’entre pas dans le navigateur.
5. Réinsertion explicitement confirmée du bloc OpenPGP dans le corps Roundcube. Le destinataire et l’objet sont comparés à leurs valeurs avant l’opération ; ils sont inchangés.
6. Utilisation de la commande **Enregistrer** de Roundcube, puis ouverture d’une nouvelle session de rédaction du brouillon stocké. Cette ouverture relit le brouillon depuis IMAP, au lieu de réutiliser simplement la valeur en mémoire du premier formulaire.
7. Capture du bloc relu, demande de déchiffrement avec **empreinte du signataire attendu**, nouvelle approbation native, vérification de l’empreinte et comparaison stricte du texte déchiffré avec le corps original. Réinsertion confirmée du clair dans le vrai éditeur, sans enregistrer ce dernier état.
8. Dans Chromium, préparation d’un autre résultat, modification du corps par l’utilisateur et tentative de réinsertion : la cible périmée est refusée et le texte modifié est conservé.

Après la fermeture des navigateurs, une lecture IMAP indépendante contrôle les deux brouillons : type **`text/plain`**, corps correspondant au bloc chiffré inséré, destinataire et objet attendus. Un proxy TCP transparent devant le serveur SMTP compte **zéro connexion SMTP** ; la boîte Sent est vide lorsqu’elle existe et INBOX reste vide. Les brouillons chiffrés sont les seuls états enregistrés par ce scénario.

### Normalisation observée

Roundcube normalise les fins de ligne MIME et le saut de ligne terminal du bloc ASCII armuré. La comparaison de l’armure enregistrée/rechargée normalise **CRLF vers LF et ignore uniquement les LF terminaux**. Tous les autres caractères de l’armure doivent correspondre. Cette normalisation est inscrite dans les rapports.

Le **contenu déchiffré**, lui, doit correspondre strictement à l’original : accents, caractères Unicode, retours à la ligne et texte. La signature et le signataire attendu doivent rester valides après le passage dans le brouillon Roundcube.

## Utiliser Azrem avec Roundcube

1. Installer le bureau/connecteur **0.22** et l’extension **0.2** selon le [guide du point 3](BROWSER-ACTIONS-0.22.md), puis autoriser son identifiant pour le profil actif.
2. Dans la rédaction Roundcube, choisir le **mode texte brut**, placer le curseur dans le corps du message et cliquer sur le bouton Azrem de la barre du navigateur.
3. Lire le champ, choisir les clés et l’opération, puis confirmer la transmission. Examiner la demande dans **Azrem → Profils & sauvegardes → Intégration navigateur → Actualiser l’état du pont** et l’approuver.
4. Examiner le résultat dans l’extension avant de confirmer son insertion dans le corps. Le bouton d’enregistrement et le bouton d’envoi restent ceux de Roundcube.

Les destinataires courriel ne sont pas automatiquement convertis en clés : vérifier explicitement les empreintes choisies dans l’extension. Le bloc inséré protège **le corps sélectionné**, pas l’objet, les adresses ou les pièces jointes. Cette intégration utilise de l’OpenPGP inline dans un corps texte ; ce n’est pas un échange PGP/MIME. La sauvegarde automatique du brouillon est désactivée dans la configuration de test afin de contrôler exactement les états persistés ; une installation courante de Roundcube peut sauvegarder le texte initial avant toute action de l’extension.

## Reproduire le contrôle

Depuis la racine du projet, avec les binaires 0.22 déjà construits, un bureau Linux/X11 et les outils natifs décrits dans le [guide 0.22](BROWSER-ACTIONS-0.22.md) :

```bash
npx playwright install chromium
npm run build:extensions
npm run prepare:webmail
npm run test:webmail
python3 -u scripts/check-browser-extensions-native.py --roundcube \
  --app target/debug/bundle/appimage/Azrem_0.22.0_amd64.AppImage --extract
```

En plus de Firefox, Node, Python GI/AT-SPI, GnuPG, XTest et `wmctrl`, le contrôle demande **Java 11+**, `apt-cache`, `apt-get` et `dpkg-deb` sur une base Ubuntu/Mint amd64 compatible PHP 8.3. Aucun paquet n’est installé dans le système : le préparateur télécharge les `.deb`, les vérifie contre les SHA-256 des métadonnées APT locales et les extrait sous `target/webmail-tools/php/`. Il n’exécute pas les scripts d’installation des paquets et ne modifie pas la configuration système PHP.

Roundcube et GreenMail sont téléchargés avec versions et SHA-256 épinglés, puis vérifiés à chaque préparation. Les outils et archives restent dans `target/webmail-tools/` pour les exécutions suivantes. PHP est recréé depuis les `.deb` enregistrés et vérifiés du cache ; les versions exactes sont consignées dans `php-packages.json` et chaque rapport. La préparation initiale demande un accès réseau aux dépôts officiels ; les services de validation HTTP/IMAP/SMTP sont liés uniquement à `127.0.0.1`.

Chaque exécution utilise un dossier temporaire sous `/tmp/opencode`, des profils navigateur, un trousseau et une racine Azrem isolés, une base SQLite Roundcube et un compte GreenMail éphémères. Les services et données de session sont supprimés après le contrôle. Les comptes et enregistrements navigateur personnels ne sont pas utilisés.

### Versions des services de test

| Composant | Version | Provenance |
| --- | --- | --- |
| Roundcube complet | 1.7.5 | [Release officielle](https://github.com/roundcube/roundcubemail/releases/tag/1.7.5), archive SHA-256 `93a66c94e3efff7db93187c1c9d7f35546647a3e1e7b9327cc87911564edf9d1` |
| GreenMail standalone | 2.1.14 | Maven Central `com.icegreen:greenmail-standalone:2.1.14`, SHA-256 `0381392f3a44e4d8ae78051778440f58820d01acaf5757c3f43649deda8c1d23` |
| PHP CLI/modules | 8.3.6-0ubuntu0.24.04.13 | Paquets Ubuntu, versions/digests détaillés dans les rapports ; dépendance portable `libonig5` 6.9.9-1build1 |

GreenMail est un serveur de test IMAP/SMTP non relayant ; le contrôle ne prétend pas valider une délivrabilité sur Internet. Le compte, le texte et les adresses `example.invalid` appartiennent uniquement au scénario. Les téléchargements tiers ne sont pas intégrés aux paquets Azrem ou aux extensions distribuées.

## Rapports et artefacts

Les quatre parcours réels réussis sont enregistrés dans :

- `target/debug/checks-roundcube-binary.json` : Chromium et Firefox avec `target/debug/azrem`.
- `target/debug/checks-roundcube-appimage.json` : Chromium et Firefox avec l’AppImage 0.22 finale en extraction.

Chaque rapport contient les SHA-256 de l’exécutable et du connecteur, l’identité et les digests des extensions, les versions/provenances des services, la version réelle des navigateurs, l’empreinte publique attendue, les contrôles du parcours, les empreintes des messages MIME et du chiffré inséré, ainsi que le compteur SMTP nul. Les clés privées, phrases de clé et identifiants secrets du compte temporaire ne sont pas conservés dans ces rapports.

Le point 4 est une **validation d’interopérabilité** des versions existantes : bureau/connecteur **0.22.0**, extensions **0.2.0**. La reconstruction des archives est déterministe et retrouve les mêmes SHA-256 que le [point 3](BROWSER-ACTIONS-0.22.md). Les **19 tests Node/Playwright** des extensions et le test Python des paquets passent également sur ce dépôt.

## Périmètre vérifié

Cette étape valide **Roundcube 1.7.5 / Elastic / texte brut / corps de brouillon**, GnuPG classique, dans les deux navigateurs cités, sur Linux Mint/X11. Elle ne valide pas son éditeur HTML TinyMCE, les iframes, les pièces jointes, le chiffrement des en-têtes, les parcours rPGP/PQ dans ce webmail, l’envoi SMTP ou tous les hébergeurs et plugins Roundcube. Gmail et Outlook ne sont pas déclarés testés. Les permissions ponctuelles `activeTab`/`scripting` et les approbations du point 3 restent celles du parcours validé.
