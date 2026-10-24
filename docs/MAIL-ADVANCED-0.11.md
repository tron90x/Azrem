# 0.11 — MIME avancé, en-têtes protégés, réponses/transferts et IM

## Composition et lecture MIME

L’éditeur courriel reste un éditeur **EML local**, avec GnuPG pour PGP/MIME. Aucun compte, envoi SMTP ou synchronisation IMAP n’est ajouté.

Les brouillons proposent désormais :

- champs From, To, **Cc**, **Reply-To**, In-Reply-To et References ; Date et Message-ID générés si absents ;
- alternative `text/plain` / `text/html` dans `multipart/alternative` ; HTML saisi et affiché **en source**, jamais exécuté ;
- ressources **Content-ID** dans `multipart/related`, avec fichiers ordinaires dans `multipart/mixed` ;
- signature MIME imbriquée dans le chiffrement, ou signature/chiffrement OpenPGP combinés ;
- choix explicite de la protection des en-têtes : aucune, RFC 9788, historique `protected-headers="v1"`.

Les adresses To/Cc sont des en-têtes de message : elles ne sélectionnent pas automatiquement les clés de chiffrement. Destinataires cryptographiques et signataire restent des choix explicites.

À la lecture, les alternatives de même type ne sont plus concaténées ; la dernière représentation correspondante est retenue. La racine d’un `multipart/related` est déterminée par `start` ou par sa première partie. Les ressources CID restent des pièces jointes exportables, sans chargement HTML actif. Les messages `message/rfc822` joints sont conservés comme EML, sans confondre leurs en-têtes avec ceux du message courant. Le texte `format=flowed`, avec `delsp`, est interprété pour la lecture/citation, sans modifier les octets utilisés pour vérifier la signature.

Les chaînes de protection de l’ensemble du contenu prennent en charge signé-dans-chiffré, signature/chiffrement combinés, et chiffré-dans-signé. Toutes les signatures concernées doivent être acceptées pour **Déchiffrer + vérifier**. Une sous-partie protégée au milieu d’un message mixte non protégé est conservée comme pièce jointe EML opaque : elle ne fait pas considérer les autres parties comme authentifiées.

Limites : 16 Mio de contenu traité, document EML 32 Mio, 32 pièces jointes, 128 nœuds MIME analysés, profondeur MIME 16 et enveloppes cryptographiques 8. Les limites s’appliquent aussi au contenu décodé et aux représentations alternatives. Les types et encodages structurels ambigus, doublons d’en-têtes structuraux et protocoles PGP/MIME incorrects sont refusés. Base64, quoted-printable, 7bit/8bit/binary et les charsets pris en charge par `mailparse` conservent leurs parcours bornés.

## En-têtes protégés

### RFC 9788

Pour une opération signée, les champs non structuraux construits par Azrem sont copiés à la racine du contenu cryptographique, avec `hp="clear"` pour la signature seule ou `hp="cipher"` pour signer/chiffrer. Dans ce dernier cas, l’objet extérieur devient **`[...]`** ; les autres champs de routage restent visibles. Des champs `HP-Outer` conservent une copie signée des valeurs volontairement exposées.

La lecture distingue :

1. les **en-têtes extérieurs**, non authentifiés ;
2. les champs protégés effectivement présents ;
3. leur authentification par une signature acceptée, distincte du seul déchiffrement ;
4. les différences extérieur/intérieur et celles détectées par rapport aux copies HP-Outer.

Les extensions non structurales répétées dans HP-Outer sont comparées avec leur multiplicité. Un champ d’objet retiré de l’extérieur est pris en charge. Un `hp="cipher"` rencontré sans enveloppe de chiffrement est refusé ; un marqueur placé sur un message simplement en clair ne lui confère aucune protection.

L’option RFC 9788 nécessite une signature : le chiffrement seul est proposé avec les autres options, sans prétendre authentifier les en-têtes. Le bouton d’export en clair produit explicitement un message sans protection des en-têtes.

Ce lot compose la politique de confidentialité **baseline**, pour les champs exposés par l’éditeur. Il ne revendique pas tous les parcours du RFC : pas de politique shy personnalisable, Bcc, génération des éléments décoratifs `hp-legacy-display`, ni moteur S/MIME. Un ancien emballage RFC 8551 en `message/rfc822` est conservé comme message joint ; ses en-têtes ne sont pas automatiquement promus comme ceux du message courant.

### Historique v1

Le format `protected-headers="v1"` est aussi émis et lu. Les messages ne protégeant que Subject sont reconnus sans attribuer une authentification à From ou aux autres champs absents du bloc protégé. Les champs réellement couverts sont listés dans l’interface. Le bloc d’affichage `text/rfc822-headers; protected-headers=v1`, lorsqu’il est présent dans ce contexte, n’est pas utilisé comme un second expéditeur concurrent.

Une signature valide prouve l’usage d’une clé ; elle ne prouve pas à elle seule qu’une personne possède l’adresse From. La confirmation des empreintes et le rapport de signature restent nécessaires.

## Réponse et transfert assistés

Sur un EML reçu, fournir **votre adresse d’expéditeur**, puis choisir :

- **Répondre** : destinataire Reply-To ou From, objet Re:, citation et fil de discussion ;
- **Répondre à tous** : ajoute To/Cc, déduplique et retire l’adresse propre ;
- **Transférer le contenu** : citation et copies des pièces jointes, avec indication que la signature d’origine ne s’applique pas à ce nouveau brouillon ;
- **Transférer l’EML original** : pièce jointe `message/rfc822` contenant exactement les octets d’origine. Une enveloppe d’origine chiffrée reste chiffrée dans cette pièce jointe.

Ces commandes créent un **nouvel onglet**. Le document reçu et ses octets ne sont pas modifiés. Aucun destinataire cryptographique ni signataire n’est automatiquement repris.

Le backend réanalyse et revérifie l’EML d’origine : il ne fait pas confiance au rapport fourni par le WebView. Les messages protégés doivent être vérifiés avant ces parcours. Un écart entre les adresses From protégée et extérieure bloque les réponses automatiques ; les destinataires peuvent être choisis dans un nouveau brouillon explicite.

Les champs protégés authentifiés priment pour la réponse. Un Reply-To ajouté seulement à l’extérieur n’est pas repris lorsqu’un From protégé existe. Pour les formats ne protégeant pas l’expéditeur, les champs de réponse restent des métadonnées extérieures, sans nouvelle garantie d’identité.

Un brouillon dérivé d’un message déchiffré garde l’obligation de **chiffrement**, y compris via la copie en brouillon. Le backend refuse une composition en clair ou seulement signée quand cette obligation est active. Une phrase nécessaire à la revérification peut devoir être fournie de nouveau. Les citations et pièces jointes restent éditables ; les sessions ne sont pas sauvegardées automatiquement.

## Transport GpgFrontend IM v3

Dans un **onglet texte OpenPGP**, activer **Transport GpgFrontend IM v3**. Ce réglage est propre au document, avec GnuPG ou rPGP ; les fichiers, PGP/MIME et le format JSON PQ Azrem n’utilisent pas ce transport.

Le jeton contient le résultat OpenPGP binaire, dans le conteneur v3 attendu par la référence auditée. Les actions sont chiffrer, signer/chiffrer, déchiffrer et déchiffrer/vérifier. Pas de conversion automatique en arrière-plan, de signature détachée IM ou de repli vers un autre moteur.

Une **phrase IM partagée** facultative sélectionne le livre du transport. Elle est distincte de la phrase de clé privée, effacée du champ après usage, non sauvegardée et non transmise dans le jeton. Sans phrase, le livre par défaut est public. Ce conteneur est un transport d’obfuscation : il ne remplace ni le chiffrement OpenPGP, ni son intégrité, ni les signatures. Aucune promesse d’indétectabilité n’est revendiquée.

Limites : **7 000 octets OpenPGP**, jeton compact au plus 16 384 caractères Base58, entrée avec espaces au plus 65 536 octets. Certains messages PQ signés dépassent cette limite ; ils sont refusés sans repli classique. La politique PQ rPGP et la restitution conditionnée par la vérification restent actives après décodage.

Implémentation indépendante avec bs58, Argon2id v1.3 et ChaCha20 original fournis par les bibliothèques. Livres : dérivation 64 Mio/t3/p1 pour une phrase ; clé par message : 128 Mio/t3/p1. Pas de cache persistant de phrase ou de livre.

Référence de format : sous-module **GpgFrontend-Modules `0cddf993b303216d452cc9c9a9ebdb452b59f86e`** du snapshot GpgFrontend 2.2.3 déjà audité :

- [`ImToken.cpp`](https://github.com/saturneric/GpgFrontend-Modules/blob/0cddf993b303216d452cc9c9a9ebdb452b59f86e/src/m_im/ImToken.cpp) : contrat du conteneur v3 ;
- [`im_core_fixtures.txt`](https://github.com/saturneric/GpgFrontend-Modules/blob/0cddf993b303216d452cc9c9a9ebdb452b59f86e/src/m_im/test/im_core_fixtures.txt), blob Git `c74305adbc4fe63cec59beb7a7775e8c2dbd1ea4` : deux jetons et empreintes de livres vérifiés ; données de test amont sous GPL-3.0-or-later, pas des clés privées de production.

Les autres versions du conteneur ne sont pas déclarées compatibles. Les tests de vecteurs ne constituent pas une exécution du binaire GpgFrontend.

## Validation avec des clients courriel réels

Corpus généré avec de nouvelles clés de test dans `target/interop/`, sans utilisation du vrai `~/.gnupg` ni d’un profil Thunderbird existant. Six messages valides et une signature altérée sont lus dans chaque client.

| Cas Azrem → client | Thunderbird 153.4.0 ESR | NeoMutt 20231103 / GPGME 1.18.0 |
| --- | --- | --- |
| Alternative texte/HTML, CID, pièce jointe binaire | Corps HTML et pièce jointe affichés | Corps texte et parties MIME affichés |
| Signature MIME avec/sans en-têtes protégés | Signature valide | Signature valide |
| Signé-dans-chiffré RFC 9788 | Déchiffré, signature valide | Déchiffré, signature valide |
| Signature/chiffrement OpenPGP combinés | Déchiffré, signature valide | Déchiffré, signature valide |
| Historique protected-headers v1 | Déchiffré, signature valide, objet protégé restitué dans l’en-tête d’interface | Déchiffré, signature valide, objet intérieur visible dans le rendu |
| Signature altérée | Indiquée invalide | Indiquée invalide |

**Différence mesurée :** Thunderbird conserve l’objet extérieur `[...]` pour le RFC 9788 chiffré, alors que v1 restaure l’objet dans son interface. NeoMutt montre l’objet intérieur dans son rendu texte ; la mise à jour de sa liste de messages n’est pas une assertion du test. Ces différences ne sont pas interprétées comme une invalidité des signatures.

Le test utilise Thunderbird en mode headless avec son vrai affichage de messages et sa bibliothèque RNP, et NeoMutt avec son vrai lecteur MIME/pager et GPGME. Le rendu et les états de signature sont capturés dans `report.json`. Les clients peuvent afficher le corps d’un message dont la signature est invalide avec un avertissement ; Azrem garde sa politique de non-restitution pour une opération exigeant une vérification acceptée.

Dernier contrôle local : `target/interop/mail-0.11-final/client-run-yse194fn/report.json`, **7 cas par client**. Le corpus final contient une image PNG CID valide de 1 × 1 pixel ; ses dimensions décodées sont vérifiées dans Thunderbird, en plus du texte, des pièces jointes et des états de signature/chiffrement capturés.

Périmètre de cette matrice : **lecture des EML produits par Azrem**, sans envoi réseau ni comptes réels. Pas de revendication de validation de toutes les fonctions de composition/réponse de ces clients, ni d’Outlook, Apple Mail, Evolution ou KMail. Les ressources CID sont affichées activement uniquement dans les clients externes, pas dans Azrem.

### Reproduire

```bash
cargo run -p azrem-core --locked --example mail_interop -- generate target/interop/mail-validation
python3 scripts/check-mail-clients.py target/interop/mail-validation \
  --thunderbird /chemin/vers/thunderbird --neomutt /chemin/vers/neomutt
```

Le dossier de corpus doit être neuf. Le script crée des profils jetables, ne modifie pas les profils personnels et arrête ses processus/agents de test. Pour des bibliothèques NeoMutt extraites localement, `--library-dir` configure leur chemin pour le seul processus de test. `--only thunderbird` ou `--only neomutt` cible un client. Aucune dépendance à ces clients n’est ajoutée à l’application.

Les clés du corpus et leur phrase connue sont **jetables** ; corpus et rapports ne sont pas intégrés aux paquets. Le mode `mail_interop check` sert à analyser d’éventuels fichiers `incoming-*.eml` fournis séparément ; il refuse de conclure s’il n’en trouve aucun. Il ne prouve pas un échange inverse qui n’a pas été exécuté.

## Vérifications applicatives

**64 tests Rust automatiques** (19 Tauri + 45 core), **38 tests UI** à IPC simulé, Clippy sans avertissement et compilation TypeScript/Vite. Trois contrôles historiques restent optionnels/ignorés dans la suite générale. Les parcours courriel sont testés avec les vrais moteurs dans Rust : en-têtes modifiés, signatures invalides, parties alternatives/liées, fils de discussion, transfert exact, chiffrement conservé, IM GnuPG/rPGP et refus du repli PQ.

Références : [RFC 3156](https://www.rfc-editor.org/rfc/rfc3156), [RFC 9788](https://www.rfc-editor.org/rfc/rfc9788), [RFC 3676](https://www.rfc-editor.org/rfc/rfc3676), [RFC 2387](https://www.rfc-editor.org/rfc/rfc2387).
