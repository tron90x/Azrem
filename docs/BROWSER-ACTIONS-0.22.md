# Intégration navigateur, point 3 — actions explicites, bureau 0.22 / extensions 0.2

Cette livraison ajoute les actions textuelles sur un champ web aux extensions Firefox et Chrome/Chromium : **chiffrer, chiffrer et signer, signer en détaché, déchiffrer et vérifier une signature détachée**, avec GnuPG ou rPGP. Une demande ne s’exécute qu’après **approbation ponctuelle dans la vraie application Azrem**. Le résultat reste dans la fenêtre de l’extension avant une seconde confirmation de réinsertion.

**Point 4 validé ensuite :** [Roundcube 1.7.5 en mode texte brut](BROWSER-ROUNDCUBE-0.22.md), application réelle avec brouillons IMAP et contrôles Firefox/Chromium sur binaire et AppImage, utilise ces mêmes versions 0.22/0.2. Les scénarios de fixture du point 3 décrits ici conservent leur périmètre initial.

Versions : bureau/core/connecteur **0.22.0**, extensions **0.2.0**. Les quatre opérations de catalogue de l’API v1 sont conservées ; trois opérations de demandes différées sont ajoutées. Installer le bureau et le connecteur 0.22 avec les extensions 0.2. L’extension 0.2 peut lire un ancien catalogue 0.21, mais désactive alors les actions. L’ancien panneau 0.1 refuse le nouveau `hello` annonçant les opérations privées : ce lot demande de mettre à jour les deux côtés.

## Installation

Construire les extensions et les binaires depuis la racine du projet :

```bash
npm run build:extensions
cargo build -p azrem -p azrem-browser-bridge --bins
python3 scripts/install-browser-bridge.py \
  --host target/debug/azrem-native-host \
  --data-dir "/chemin/absolu/Azrem-data" \
  --firefox-id browser@azrem.local \
  --chrome-id lnkeieeekgjbonedbbipmhlamemdnola
```

La racine de données réelle est affichée dans **Profils & sauvegardes → Intégration navigateur**. Si un connecteur 0.21 a déjà été installé, le remplacement exige `--replace` et ne remplace que les fichiers attestés intacts ; consulter le [guide d’installation du pont](BROWSER-BRIDGE-0.21.md). L’enregistrement du connecteur n’accorde pas de droits dans Azrem : autoriser séparément les IDs Firefox et/ou Chrome pour le profil actif, puis laisser l’application ouverte et le coffre déverrouillé.

Sorties dans `target/browser-extensions/` :

- Firefox : `Azrem_firefox_0.2.0.xpi`, **non signé pour chargement temporaire**, via `about:debugging#/runtime/this-firefox` → « Charger un module complémentaire temporaire ». On peut également sélectionner `firefox/manifest.json`.
- Chrome/Chromium : dossier `chrome/` ou `Azrem_chrome_0.2.0.zip` à extraire, puis `chrome://extensions` → mode développeur → « Charger l’extension non empaquetée ».
- IDs inchangés : `browser@azrem.local` et `lnkeieeekgjbonedbbipmhlamemdnola`. La clé publique du manifeste Chrome fixe l’ID décompressé de développement ; aucune signature CRX ou publication en magasin n’est livrée.

## Parcours utilisateur

1. Dans la page cible, placer le curseur dans le champ ou sélectionner une partie de son texte, puis cliquer sur le **bouton Azrem de la barre du navigateur**. Une fenêtre dédiée reste ouverte pendant l’approbation dans Azrem ; ce n’est plus un popup qui disparaît dès qu’il perd le focus.
2. Cliquer sur **Lire le champ actif / sa sélection**. Une sélection non vide est utilisée ; sinon le champ complet. Le texte et son origine sont affichés dans la fenêtre locale. Rien n’est encore envoyé à Azrem.
3. Choisir le moteur, les destinataires, l’identité et l’opération. L’identité rPGP sert aussi à choisir la clé privée de déchiffrement ; GnuPG résout ses destinataires localement. La signature est **détachée** : conserver le texte original pour sa vérification et coller la signature dans le champ dédié. Le chiffrement signé utilise une signature intégrée au message chiffré.
4. Pour rPGP, l’exigence post-quantique est active par défaut. La décocher est un choix explicite autorisant les clés classiques ; GnuPG ne reçoit jamais une revendication PQ. Une empreinte de signataire attendu peut être saisie pour la vérification ou le déchiffrement.
5. Examiner le contenu et cocher l’autorisation de transmission, puis **Envoyer la demande à Azrem**. Le changement de texte, de clés ou d’opération retire cette confirmation et invalide un résultat précédent.
6. Dans **Azrem → Profils & sauvegardes → Intégration navigateur**, cliquer sur **Actualiser l’état du pont**. Examiner le client, l’origine déclarée, le profil, le moteur, l’action, les empreintes, l’exigence PQ et le contenu exact. Saisir si nécessaire la phrase de clé **dans Azrem uniquement**, puis approuver ou refuser cette demande. Aucun accord permanent d’opérations privées n’est créé. Le nom d’origine est une indication de l’extension, pas une identité authentifiée.
7. Le résultat revient dans la fenêtre de l’extension. Les vérifications réussies affichent les empreintes des signataires. Un résultat non signé ne revendique pas d’authenticité. Le résultat peut être sélectionné et copié manuellement ; aucun presse-papiers n’est lu automatiquement.
8. Pour écrire dans la page, cocher la confirmation de remplacement puis **Remplacer explicitement le champ**. La sélection initiale seule est remplacée, avec conservation du texte autour ; sans sélection, le champ entier est remplacé. Le résultat devient alors accessible au site et à ses scripts. **Aucun formulaire n’est envoyé.** Pour une signature détachée, ce remplacement remplacerait le texte par sa signature : conserver préalablement l’original si cette action est voulue.

L’autorisation de catalogue permet de proposer des demandes, pas de les exécuter sans l’utilisateur du bureau. Le bouton **Annuler la demande** abandonne le résultat ; si le canal est occupé/fermé, la demande résiduelle expire également. Une approbation tardive n’autorise jamais une insertion automatique.

## Champs et tailles pris en charge

- Page principale **HTTP(S)** uniquement, après l’activation ponctuelle `activeTab` par le bouton Azrem.
- `textarea`, `input` de type `text` ou `search`, et `contenteditable` contenant uniquement des nœuds texte. Les champs désactivés, en lecture seule, invisibles, mots de passe et autocomplétions de mots de passe/codes temporaires sont refusés.
- Pas de parcours des iframes, de shadow DOM, d’éditeur riche structuré ou d’adaptateur Gmail/Outlook. Aucun script n’est injecté automatiquement dans les pages ; l’extension ne parcourt pas tous les champs.
- Le champ original est conservé comme référence dans le monde isolé du script injecté. Avant l’écriture, contrôle du jeton, du même élément connecté, de son contenu complet et de l’URL exacte. Navigation, remplacement du nœud, modification du texte ou veto `beforeinput` font refuser l’insertion. Les événements `beforeinput`/`input` sont émis, jamais `submit`.
- Entrée et signature détachée : **24 Kio UTF-8 chacune**, dans la limite totale de trame de 64 Kio. Les échappements JSON peuvent faire atteindre la limite de trame avant la limite du texte brut. Sortie UTF-8 : **256 Kio** au maximum. Un texte chiffré plus grand que 24 Kio ne peut pas être relu intégralement par cette interface ; utiliser alors l’éditeur de bureau. Aucune prise en charge des fichiers dans ce lot.
- Jusqu’à 32 destinataires ; catalogue paginé et affichage borné à 2 000 clés comme au point 2.

## Protocole et contrôles du bureau

API v1 additive, opérations fermées :

```text
propose_text { request: { profile_id, engine, action, origin, text, signature,
                         recipients, identity, expected, require_pq } }
    → text_job { ticket, state:"awaiting_approval", text:null, signature:null,
                 verified:null, signers:[], error:null }
text_result { ticket } → attente, exécution, résultat ou erreur fermée
cancel_text { ticket } → annulation / abandon de la demande
```

Le ticket aléatoire de 32 octets est lié au client, profil et à la révision d’autorisation. Une seule demande par client, quatre au total, expiration à trois minutes. Le nettoyage des demandes expirées se fait aux accès suivants ; elles ne sont jamais persistées. Les résultats terminés sont remis **une seule fois**, puis retirés : une réponse perdue impose une nouvelle demande et approbation. Aucun JSON navigateur ne peut approuver, déverrouiller, fournir une phrase, accéder à un chemin de fichier ou appeler le dispatcher Tauri général.

L’action `resolve_text` appartient exclusivement au dispatcher du bureau. Les verrous de profil et de moteur, le coffre, les tâches concurrentes et les capacités/états réels des clés sont contrôlés avant l’opération. Révision des droits, expiration du coffre et annulation sont recontrôlées avant la restitution. Une modification des droits supprime les demandes ; les demandes d’un autre profil ou d’un coffre verrouillé sont retirées à l’actualisation du panneau natif. La fermeture native annule les demandes et attend les opérations en cours.

GnuPG utilise le superviseur de groupes de processus, avec délai de 45 secondes, sortie bornée, statut distinct et récupération automatique de clés désactivée. La phrase passe par stdin, jamais argv/environnement ou disque ; le contenu reste dans des canaux mémoire. Seule la signature publique détachée et le statut machine peuvent utiliser des fichiers temporaires privés. rPGP réutilise le moteur applicatif borné, ses contrôles PQ et ses politiques de signature ; son calcul en processus n’est pas préemptible, l’annulation en retire le résultat aux points de contrôle.

Le déchiffrement contrôle l’intégrité. **Si des signatures sont présentes, elles doivent toutes être valides selon le moteur et le signataire attendu doit correspondre lorsqu’il est fourni** ; sinon aucun clair n’est rendu. Une entrée chiffrée non signée est admise sans revendication de signature vérifiée, sauf si un signataire attendu est exigé. La vérification détachée échouée ne restitue pas de contenu comme « vérifié ». `usable` et une signature mathématiquement valide ne suffisent pas à authentifier un correspondant.

## Permissions et conservation

Manifestes : **`nativeMessaging`, `storage`, `activeTab`, `scripting`**. Aucun accès permanent aux sites, permission `tabs`, `host_permissions`, script de contenu déclaré, écoute de messages des pages, télémétrie ou code distant. L’appel natif reste limité aux ports des URL exactes du panneau, avec le seul paramètre optionnel `?tab=ID_NUMÉRIQUE`. Le script injecté ne possède aucun point d’entrée de messages de page.

Le texte, les signatures, tickets et résultats restent transitoires dans les fenêtres/instances en mémoire et ne sont jamais écrits dans le stockage de l’extension. Seules les références de clés en session et la langue locale sont conservées. Le catalogue peut être effacé lors du masquage ; pendant une demande active, le canal et le contexte sont gardés pour permettre l’approbation dans Azrem. Fermer la fenêtre abandonne ce contexte ; l’annulation distante à la fermeture est au mieux et le délai natif reste la borne de rétention logique.

## Validation réalisée

- **124 tests Rust réussis en série** : 38 bureau, 75 core, neuf bibliothèque de pont, deux connecteur ; trois contrôles historiques optionnels ignorés. Journal `target/debug/checks-0.22.0-rust.log`, état code 0 dans `checks-0.22.0-rust-status.json`.
- **85 tests UI du bureau**, dont affichage échappé d’une demande, approbation et séparation de la phrase de clé d’un champ de coffre voisin.
- **19 tests Node/Playwright**, un test Python des archives/permissions/identités/reproductibilité, quatre tests d’installation du connecteur. Clippy sans avertissement et compilation TypeScript/Vite.
- Rust avec vraies clés **GnuPG et rPGP classiques** : approbation obligatoire, chiffrement simple/signé, déchiffrement signé/non signé, signataire attendu, signature détachée, modification du texte, refus, annulation, liaison client/révision/profil, verrouillage et expiration. Les suites PQ positives sont celles du moteur core ; aucune nouvelle matrice navigateur PQ complète n’est revendiquée.
- **Firefox 158.0.1 et Chromium Playwright révision 1248**, extensions réellement chargées et action de barre déclenchée par leurs interfaces d’automatisation : capture avec `activeTab`, chiffrement signé et déchiffrement, signatures et empreintes, approbation/saisie de phrase via AT-SPI/XTest dans la vraie fenêtre Azrem, réinsertion explicite, absence d’envoi de formulaire. Chromium contrôle en plus le refus privé et la cible modifiée. Ces parcours passent sur **binaire final et AppImage finale en extraction**, avec hôte réel et profils/trousseaux temporaires. Le site est une fixture HTTP locale ; Google Chrome propriétaire, sites de messagerie tiers, FUSE et Wayland natif ne sont pas déclarés validés.

```bash
npm run test:extensions
npm run test:ui
python3 scripts/run-rust-checks.py --background
cargo clippy --workspace --all-targets -- -D warnings
python3 -u scripts/check-browser-extensions-native.py
python3 -u scripts/check-browser-extensions-native.py \
  --app target/debug/bundle/appimage/Azrem_0.22.0_amd64.AppImage --extract
```

Les tests natifs exigent un bureau Linux/X11, Firefox, Chromium Playwright, Python GI/AT-SPI, GnuPG, `wmctrl`, XTest et `/tmp/opencode`. Aucun enregistrement navigateur personnel ni trousseau personnel n’est utilisé.

## Artefacts d’essai

Application/core/connecteur 0.22 : build **debug avec symboles retirés, non signé**. Les paquets ne modifient pas l’enregistrement des navigateurs ; le connecteur reste un compagnon séparé. AppImage réassemblée avec AppDir/runtime 0.21 après égalité des dépendances ELF, sans téléchargement de runtime.

| Fichier | Octets | SHA-256 |
| --- | ---: | --- |
| `target/browser-extensions/Azrem_firefox_0.2.0.xpi` | 28 150 | `955543aa1c57e2c0917906d511fd31390c19ae3b46168c1cbb6effaf07f0bbc5` |
| `target/browser-extensions/Azrem_chrome_0.2.0.zip` | 28 430 | `dc2a61a46080b4a479ef53754cea77f40dc1bcca39071a0cbd275fda3f2a708a` |
| `target/debug/bundle/appimage/Azrem_0.22.0_amd64.AppImage` | 95 291 896 | `e90de608866bafb0b6b846778680c92566d84e38512ac83be0118b61f12615e8` |
| `target/debug/bundle/deb/Azrem_0.22.0_amd64.deb` | 15 760 014 | `fa729d0fee7e42801de143d84f3a7054ed8acd79d699ee527dda0db09414aaf0` |
| `target/debug/bundle/rpm/Azrem-0.22.0-1.x86_64.rpm` | 14 351 724 | `8174ff4e65e5abd53df6812e9fca55b1333fb06a12b055832bfe33fb50f813f4` |

Métadonnées complètes : `target/browser-extensions/extension-identities.json` et `target/debug/package-0.22.0-status.json`. Le [guide du point 1](BROWSER-BRIDGE-0.21.md) et le [guide du point 2](BROWSER-EXTENSIONS-0.1.md) conservent l’historique de leur périmètre initial.
