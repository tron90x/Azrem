# Audit de parité : Azrem / GpgFrontend

**Date : 15 octobre 2026 — Azrem 0.1.0.**

> **Rapport historique de la version 0.1.** Les constats et positions de code ci-dessous décrivent cet état initial. Depuis, le [lot 0.2](OPENPGP-0.2.md) a ajouté notamment les exports privés, imports binaires, restaurations, opérations combinées, signatures intégrées/en clair, chiffrement symétrique et rapports multi-signatures. Consulter [FEATURES.md](FEATURES.md) pour l’état courant.

> Le [lot 0.3](KEY-LIFECYCLE-0.3.md) ajoute les détails des certificats, UID et sous-clés, le cycle de vie des clés locales, les révocations, suppressions et changements de phrases secrètes. Les lignes anciennes « absent » correspondantes ci-dessous restent les constats de l’audit initial, pas le statut courant.

> Le [lot 0.4](TRUST-ORGANIZATION-0.4.md) ajoute Owner Trust, les certifications tierces d’UID par primaire locale, les groupes OpenPGP imbriqués, les catégories persistantes, la recherche, les filtres, le tri et le marquage. La visualisation des chaînes de confiance et les autres limites restent suivies dans la matrice courante.

> Le [lot 0.5](KEYSERVERS-0.5.md) ajoute les échanges explicites avec les serveurs HKP/HKPS : recherche, aperçu sans import, import par empreinte vérifiée, publication publique et actualisation avec rapports par clé.

> Le [lot 0.6](FILES-0.6.md) ajoute les fichiers OpenPGP en flux, les lots de fichiers réguliers, la progression, l’annulation et les rapports individuels. Les répertoires récursifs et le format PQ en flux restent à suivre.

> Le [lot 0.7](EDITOR-MIME-0.7.md) ajoute l’éditeur multi-onglets, les brouillons avec pièces jointes, l’ouverture/export EML et les parcours PGP/MIME RFC 3156 dans le périmètre documenté. Les sessions persistantes, l’interop exhaustive avec les clients courriel et les formats IM restent à suivre.

> Le [lot 0.8](PROFILES-BACKUPS-0.8.md) ajoute les profils isolés, dossiers de données portables et archives collectives chiffrées `.azbackup`, restaurées sous un nouvel ID. Ces archives ne sont pas les formats `.gfp`/`.gfpack` de GpgFrontend et ne les déclarent pas compatibles.

> Le [lot 0.9](ENGINES-PQ-0.9.md) ajoute un atelier rPGP pour les composites RFC 9980 (vecteurs A.3/A.4 vérifiés), les échanges classiques GnuPG et une API publique d’extensions SOP. L’éditeur existant reste GnuPG ; le routage complet et la compatibilité des modules amont restent partiels.

## Verdict

> Le [lot 0.13](PROFILES-VAULT-0.13.md) ajoute sessions/préférences par profil, coffre applicatif vivant et échanges .gfpack/.gfp dans le périmètre documenté. Les formats sont contrôlés avec une référence libsodium indépendante ; aucune équivalence complète de toutes les données GpgFrontend n’est revendiquée.

> Le [lot 0.12](KEYS-ADVANCED-0.12.md) ajoute génération avancée/courbes, photos JPEG, exports ciblés et suppression physique des sous-clés, exports collectifs et expirations avec rapports. Les détails de propriété et le filtrage des secrets ADSK sont documentés dans ce guide ; la matrice courante reste la référence de statut.

> Le [lot 0.11](MAIL-ADVANCED-0.11.md) ajoute variantes MIME, en-têtes protégés, réponses/transferts assistés et transport IM v3, avec corpus lu dans Thunderbird et NeoMutt. Il prolonge les [dossiers/archives/reprise 0.10](FILES-TREES-0.10.md). Les constats historiques ci-dessous restent ceux de la version initiale.

**Non : toutes les fonctionnalités et tous les détails de GpgFrontend ne sont pas réimplémentés dans Azrem.**

Azrem possède un socle fonctionnel de chiffrement, déchiffrement, signatures détachées, génération et échange de clés. La majorité des parcours avancés de GpgFrontend est absente ou partielle. Le kabyle et le mode PQ indépendant sont des fonctionnalités propres à Azrem ; ils ne remplacent pas les fonctions OpenPGP manquantes.

La présence d’un moteur GnuPG ne suffit pas à considérer toutes ses capacités comme intégrées à l’application. Une fonction est comptée comme présente seulement si Azrem fournit effectivement le parcours ou la commande correspondante.

## Référentiel figé et méthode

Références récupérées pour cet audit :

- **Code GpgFrontend** : commit [`f7fd6c66656d7f0e879f6a5702f007c14aa60ad7`](https://github.com/saturneric/GpgFrontend/tree/f7fd6c66656d7f0e879f6a5702f007c14aa60ad7), daté du 29 septembre 2026. La version déclarée dans `CMakeLists.txt:35–40` est **2.2.3**. Il s’agit du snapshot amont examiné, pas d’une certification de chaque binaire publié.
- **Manuel GpgFrontend** : commit [`fb63080408d7d10612b9db4c6074e073d61adaad`](https://github.com/saturneric/GpgFrontend-Manual/tree/fb63080408d7d10612b9db4c6074e073d61adaad), daté du 19 août 2026. Les 30 pages des sections Guides / Advanced ont été examinées, avec la comparaison des algorithmes et la vérification des distributions. Plusieurs fonctions y sont décrites comme introduites en 2.2.2.
- **Recoupement source** : actions et menus de la fenêtre principale, registre des commandes, import des clés et gestionnaire de clés amont. Voir [S1], [S2], [S3], [S4]. Les fonctions de modules sont également identifiées par le manuel ; leur présence amont dépend de l’édition et des modules activés.
- **Azrem** : lecture des écrans, commandes Tauri, implémentations GnuPG/PQ, limites, dépendances et tests. Les points d’entrée sont listés ci-dessous.
- **Contrôles exécutés** : tests Rust, compilation TypeScript/Vite et tests Playwright existants.

Cet inventaire couvre les fonctions publiques documentées et les actions principales recoupées dans le code. Il ne constitue pas une exécution exhaustive de GpgFrontend, de ses modules tiers, de toutes les versions de GnuPG, de tous les périphériques ou de chaque détail graphique.

### Statuts

- **Présent** : opération effectivement implémentée dans le périmètre indiqué ; cela ne signifie pas que tous ses cas limites sont testés.
- **Partiel** : un sous-ensemble du parcours existe, avec une différence fonctionnelle identifiée.
- **Absent** : pas de parcours/commande applicative correspondant dans le code examiné.
- **Hérité / non validé** : peut être fourni indirectement par GnuPG ou le système, sans intégration ou vérification suffisante pour revendiquer la fonction.
- **Ajout Azrem** : hors parité avec GpgFrontend.

### Preuves locales

| Repère | Code examiné | Rôle |
| --- | --- | --- |
| L1 | [src/main.ts](../src/main.ts) | Trois pages, choix des clés, quatre actions, sélection d’un fichier, formulaires |
| L2 | [src-tauri/src/main.rs](../src-tauri/src/main.rs) | `Request`, `Action`, `Store::handle`, `operate`, stockage local, export/import |
| L3 | [openpgp.rs](../crates/azrem-core/src/openpgp.rs) | Profils classiques et appels GnuPG autorisés |
| L4 | [pq.rs](../crates/azrem-core/src/pq.rs) | Deux suites PQ et formats JSON Azrem |
| L5 | [lib.rs](../crates/azrem-core/src/lib.rs) | Limites 16/32 Mio, permissions, écritures sans écrasement |
| L6 | [i18n.ts](../src/i18n.ts) | Catalogues fr/en/kab |
| L7 | [Cargo core](../crates/azrem-core/Cargo.toml), [Cargo desktop](../src-tauri/Cargo.toml) | Dépendances et moteurs réellement utilisés |
| L8 | [tauri.conf.json](../src-tauri/tauri.conf.json) | Fenêtre, CSP, icônes et paquets Linux |
| L9 | [tests/interface.spec.ts](../tests/interface.spec.ts) | Quatre scénarios d’interface, dont le pont desktop simulé |

La liste fermée `Action` de L2 contient uniquement `Encrypt`, `Decrypt`, `Sign`, `Verify`. `Mode` contient uniquement `Openpgp` et `Pq`. Les fonctions avancées absentes ne sont pas simplement cachées dans un autre écran.

## 1. Opérations cryptographiques et formats

Références : [M2], [M4], [M5], [S1], [S2]. Preuves Azrem : L1–L4.

| ID | Fonction ou détail de GpgFrontend | Azrem | Écart / preuve |
| --- | --- | --- | --- |
| O01 | Chiffrer du texte OpenPGP | Présent | `Gpg::encrypt`, sortie ASCII, clés explicitement choisies |
| O02 | Déchiffrer du texte, détection de la clé privée | Présent | `Gpg::decrypt` délègue la sélection à GnuPG |
| O03 | Chiffrer pour plusieurs destinataires | Présent | Plusieurs `--recipient` dans L3 ; cas multi-destinataires non isolé par la suite actuelle |
| O04 | Signer et vérifier une signature détachée | Présent | `--detach-sign`, `verify_with_key` ; texte original et signature séparés |
| O05 | Signer/vérifier un message intégré ou en clair dans un parcours dédié | Absent | Pas de sélection du type de signature ni de commande de vérification intégrée |
| O06 | Chiffrer et signer en une opération OpenPGP | Absent | Pas d’action `EncryptSign` ; signer puis chiffrer manuellement n’est pas ce parcours |
| O07 | Déchiffrer et vérifier avec rapport de signatures | Absent | Le déchiffrement retourne le contenu sans rapport `VALIDSIG` exploité par l’interface |
| O08 | Rapports comportant plusieurs signatures / signataires | Absent | Un seul signataire choisi et une seule empreinte retournée par la vérification |
| O09 | Choisir précisément une sous-clé de chiffrement | Absent | Sélection des certificats primaires, sous-clé choisie par GnuPG |
| O10 | Confirmation détaillée des destinataires / confidentialité des destinataires | Partiel | Cases à cocher présentes ; pas du dialogue et des réglages du code amont |
| O11 | Chiffrement symétrique OpenPGP par phrase secrète | Absent | Aucune action ni invocation `--symmetric` |
| O12 | Déchiffrement de messages symétriques OpenPGP | Hérité / non validé | `gpg --decrypt` peut le faire ; aucun scénario dédié de l’application n’a été validé |
| O13 | IM Encrypt, IM Encrypt & Sign, détection au déchiffrement | Absent | Pas du format IM, de l’encodeur ou du décodeur amont |
| O14 | Phrase partagée IM, génération, copie, empreinte du « book » | Absent | Aucun stockage ni écran de ces paramètres |

## 2. Fichiers et espace de travail

Références : [M1], [M3], [S1]. Preuves Azrem : L1, L2, L3, L5.

| ID | Fonction ou détail de GpgFrontend | Azrem | Écart / preuve |
| --- | --- | --- | --- |
| F01 | Chiffrer, déchiffrer, signer et vérifier un fichier | Partiel | Les quatre actions existent pour un fichier, en mémoire, jusqu’à 16 Mio de contenu clair |
| F02 | Choisir sortie ASCII ou binaire `.gpg` / `.sig` | Absent | Chiffrement et signature GPG imposent `--armor` ; entrée binaire ne signifie pas sortie OpenPGP binaire |
| F03 | Sélection multiple et traitement par lots | Absent | `open({ multiple: false, directory: false })`, une seule source dans `Request::File` |
| F04 | Chiffrer un dossier en archive TAR et restaurer son arborescence | Absent | Aucun archivage ni traitement de répertoire |
| F05 | Navigateur de fichiers, chemin cliquable, saisie Ctrl+L, volumes | Absent | Dialogue système de sélection uniquement |
| F06 | Filtres, fichiers cachés, compteurs et espace libre | Absent | Pas de panneau de fichiers intégré |
| F07 | Glisser-déposer de fichiers/dossiers, copie/déplacement | Absent | Aucun gestionnaire applicatif correspondant |
| F08 | Création de fichiers/dossiers et mise à la corbeille dans le panneau | Absent | Pas de gestionnaire de fichiers applicatif |
| F09 | Écriture temporaire puis publication du résultat final | Présent | `write_new`, `persist_noclobber` ; collision refusée et testée dans le parcours PQ |
| F10 | Confirmer puis remplacer une sortie existante | Absent | Azrem refuse l’écrasement ; c’est un choix distinct du parcours amont |
| F11 | Traitement de gros fichiers en flux | Absent | Lecture complète en mémoire ; limites fixes `MAX_PLAINTEXT` / `MAX_DOCUMENT` |
| F12 | Exécution en arrière-plan | Présent | `spawn_blocking`, interface occupée pendant le traitement |
| F13 | Progression détaillée / annulation de l’opération | Absent | Un état « en cours » ne fournit ni progression ni commande d’annulation |
| E01 | Plusieurs onglets texte / fichiers / courriel | Absent | Un seul état d’éditeur ; les deux onglets Texte/Fichiers ne sont pas des documents multiples |
| E02 | Édition de texte UTF-8, copier/coller et effacer | Partiel | Zone de texte et commandes natives du WebView ; pas du système documentaire amont |
| E03 | Ouvrir, sauvegarder et « Enregistrer sous » le document texte | Absent | Les sorties des opérations fichier et les exports de clés ne sauvegardent pas l’éditeur |
| E04 | Impression | Absent | Aucun parcours dédié |
| E05 | Recherche, citation du texte, nettoyage des doubles sauts de ligne | Absent | Actions présentes dans [S1], pas dans L1 |
| E06 | Commandes de zoom, police, direction du texte et préférences d’édition | Absent | Pas d’équivalent applicatif ; les comportements natifs du WebView ne valent pas ces réglages |
| E07 | Raccourcis cryptographiques et gestion des onglets | Absent | Aucun gestionnaire des raccourcis amont dans L1 |
| E08 | Avertissement de document modifié, restauration d’onglets et d’état | Absent | Seule la langue est persistée par le frontend |
| E09 | Panneaux déplaçables / masquables et géométrie mémorisée | Absent | Disposition CSS fixe, sans contrôles de dock |
| E10 | Statut résumé/détails, copier/sauver/agrandir/effacer le rapport | Partiel | Bandeau de dernier résultat avec erreurs et empreinte, sans ces vues et actions |
| E11 | Statut cliquable du profil, moteur/version, déploiement | Partiel | Version GPG et mode affichés, pas du diagnostic de profil/déploiement |

## 3. Courriel OpenPGP/MIME

Référence : [M6]. Preuves Azrem : L1, L2, L7.

| ID | Fonction | Azrem | Écart |
| --- | --- | --- | --- |
| C01 | Éditeur EML, ouverture et sauvegarde `.eml` | Absent | Chiffrer les octets d’un EML comme un fichier ne construit pas un message PGP/MIME |
| C02 | En-têtes From/To/Subject/CC/BCC, validation et suggestions de destinataires | Absent | Aucun modèle de courriel |
| C03 | Signature `multipart/signed` et chiffrement `multipart/encrypted` | Absent | Aucun constructeur/analyseur MIME |
| C04 | Lecture, déchiffrement/vérification et cartes de résultats EML | Absent | Aucun résultat détaillé des en-têtes, micalg ou destinataires MIME |

GpgFrontend ne fournit pas de client SMTP/IMAP : leur absence dans Azrem ne constitue donc pas un écart de parité.

## 4. Génération des clés et identité

Références : [M7], [M10], [M19], [M31]. Preuves Azrem : L1–L4.

| ID | Fonction ou détail | Azrem | Écart / preuve |
| --- | --- | --- | --- |
| G01 | Nom, courriel et phrase secrète avec confirmation | Présent | Création OpenPGP via formulaire et validation backend ; identité PQ limitée à une étiquette |
| G02 | Commentaire d’identité et identité anonyme aléatoire | Absent | Pas de champs/assistant correspondants |
| G03 | Choix de type/taille avec résumé avant génération | Partiel | Trois profils OpenPGP fixes et deux profils PQ propres à Azrem |
| G04 | Générer Ed448/X448, NIST, Brainpool, secp256k1 | Absent | Leur utilisation éventuelle après import dépend de GnuPG, mais ils ne sont pas proposés à la génération |
| G05 | Profils de génération enregistrables, suppression et réinitialisation | Absent | Les préréglages de L3/L4 sont codés en dur |
| G06 | Paramètres indépendants primaire/sous-clé et usages C/E/S/A | Absent | Primaire de signature et une sous-clé de chiffrement imposés |
| G07 | Choisir « primaire seule » ou « primaire avec sous-clé » | Absent | Une sous-clé de chiffrement est toujours créée |
| G08 | Date/durée personnalisée ou sans expiration | Absent | Les deux étapes GPG utilisent `1y` |
| G09 | Choisir/expliquer le format de clé v4/v5/v6 selon moteur | Absent | Pas de sélecteur ni de version remontée à l’interface |
| G10 | Génération sans phrase secrète quand permise | Absent / divergence de politique | Azrem impose au moins 12 caractères pour une création |
| G11 | Génération historique de petits RSA / DSA selon moteur | Absent / divergence de politique | Ne pas réintroduire ces choix simplement pour imiter l’amont, au détriment de la politique 2031 demandée |

## 5. Import, export et sauvegardes

Références : [M8], [M24], [S3], [S4]. Preuves Azrem : L1–L4.

| ID | Fonction ou détail | Azrem | Écart / preuve |
| --- | --- | --- | --- |
| I01 | Import de clés OpenPGP depuis texte et fichier | Partiel | Passage à `gpg --import`, mais le chemin desktop exige UTF-8 et ne gère pas les fichiers de clés binaires ; test actuel d’import public |
| I02 | Import de clés privées OpenPGP protégées | Partiel | Le backend transmet aussi ces blocs à GnuPG, sans assistant ni scénario de restauration privé dédié dans les tests actuels |
| I03 | Détection/import depuis l’éditeur, bouton presse-papiers, glisser-déposer | Absent | Le collage manuel dans le champ d’import existe ; pas de ces parcours spécialisés |
| I04 | Rapport d’import détaillé : nouvelles clés, mises à jour, ignorées, erreurs | Absent | Retour générique de succès/erreur puis relecture des clés |
| I05 | Export public OpenPGP en texte et fichier | Présent | `export_public`, `Export`, `SaveExport` |
| I06 | Export public multiple / insertion dans l’éditeur / copie dédiée | Partiel | Une clé exportée dans un champ texte ou fichier ; pas de commandes multi-clés ou d’ajout au document |
| I07 | Export privé OpenPGP complet ou minimal | Absent | `Store::export` retourne explicitement « not implemented » pour ce cas |
| I08 | Export d’une sous-clé / primaire seule, configuration primaire hors ligne | Absent | Aucun parcours applicatif correspondant |
| I09 | Export OpenSSH d’une clé d’authentification | Absent | Pas d’invocation dédiée |
| I10 | Sauvegarder toutes les clés privées OpenPGP en une fois | Absent | Pas d’export privé OpenPGP, individuel ou collectif |
| I11 | KeyPackage `.gfpack` + fichier `.key` + PIN et filtres | Absent | Un coffre `.azkey` PQ n’est pas un KeyPackage OpenPGP |
| I12 | Import/export public et privé chiffré PQ Azrem | Ajout Azrem | Effectif et testé, mais format propre au projet |

## 6. Détails et cycle de vie des clés

Références : [M9], [M10], [M11], [M26]. Preuves Azrem : L1–L3.

| ID | Fonction ou détail | Azrem | Écart / preuve |
| --- | --- | --- | --- |
| D01 | Identité, empreinte, public/privé, algorithmes et tailles | Partiel | Ces champs existent ; seule la première UID OpenPGP est exposée |
| D02 | Key ID, dates de création/expiration/mise à jour, version du certificat | Absent | Pas de champs de réponse ni d’écran correspondant |
| D03 | Vue complète des UID et signatures/certifications de chaque UID | Absent | Pas de modèle de liste d’UID ni de certifications |
| D04 | Vue des sous-clés avec empreinte/ID, usages, validité et sélection | Partiel | Algorithme et taille des sous-clés E/S seulement, pas leur identité complète |
| D05 | Statuts expirée, révoquée, désactivée, primaire absente et carte | Partiel | GPG restreint les booléens `encrypt`/`sign`, mais l’interface ne reçoit pas les états et leurs motifs |
| D06 | Recherche par nom, courriel, ID et empreinte espacée | Absent | Une liste déroulante n’est pas le moteur de recherche amont |
| D07 | Tri, colonnes personnalisées et compteurs de clés à renouveler | Absent | Fiches simples et compteur global dans l’espace de travail |
| D08 | Copier empreinte/ID/UID/courriel par commandes dédiées | Absent | Copie manuelle possible, pas de commandes équivalentes |
| L01 | Ajouter/révoquer une UID, choisir l’UID primaire | Absent | Pas de commande de gestion des UID |
| L02 | Ajouter/retirer/révoquer une sous-clé après création | Absent | `--quick-add-key` est utilisé uniquement pendant la création initiale |
| L03 | Modifier l’expiration de la clé ou d’une sous-clé | Absent | Pas d’opération après génération |
| L04 | Changer la phrase secrète, globalement ou par sous-clé | Absent | Aucun parcours OpenPGP ; pas non plus de changement de phrase du coffre PQ |
| L05 | Certificat de révocation : motif, création, export/import et publication | Partiel | GnuPG produit son certificat automatique à la génération ; pas d’assistant Azrem. L’import générique n’équivaut pas à ce parcours |
| L06 | Supprimer les parties publiques/privées ou la clé primaire | Absent | Pas de commande de suppression |
| L07 | ADSK : ajout d’une sous-clé de déchiffrement supplémentaire | Absent | Fonction GnuPG avancée non exposée |

## 7. Organisation, confiance et réseau

Références : [M11]–[M15], [M25]. Preuves Azrem : L1–L3, L7.

| ID | Fonction ou détail | Azrem | Écart / preuve |
| --- | --- | --- | --- |
| K01 | Groupes nommés, membres modifiables, groupes imbriqués | Absent | Plusieurs destinataires cochés ne constituent pas un groupe enregistré |
| K02 | Validation et désactivation des groupes cassés | Absent | Pas de modèle de groupe |
| K03 | Catégories automatiques : privées/publiques, expiration, révocation, etc. | Absent | Filtrage E/S de sélection seulement |
| K04 | Catégories personnalisées, couleurs, ordre, ajout/retrait de clés | Absent | Aucun stockage de catégories |
| K05 | Tout cocher/décocher et mémoriser les destinataires entre sessions | Absent | Sélection multiple manuelle, non persistée |
| T01 | Distinguer signature valide et identité de confiance | Partiel | Explication et empreinte présentes, sans modèle de confiance ni détail de validité des certificats |
| T02 | Lire/modifier Owner Trust, individuellement ou en lot | Absent | Aucun champ/commande ; chiffrement avec `--trust-model always` pour les clés choisies |
| T03 | Certifier une clé / UID avec une autre clé | Absent | Une signature de message ne certifie pas une UID |
| N01 | Rechercher/importer sur serveur par ID, empreinte ou courriel | Absent | Pas de client de serveurs de clés |
| N02 | Publier une clé, confirmation de courriel VKS | Absent | Pas d’upload ni d’API VKS |
| N03 | Synchroniser une sélection ou toutes les clés publiques | Absent | Aucune commande de synchronisation |
| N04 | Détecter la publication d’une clé | Absent | Aucun indicateur serveur |
| N05 | Liste de serveurs et serveur de recherche par défaut | Absent | Pas de préférences réseau |
| N06 | Configuration proxy / activation des accès réseau | Absent | Application locale, sans ces réglages |

La gestion de CA / gpgsm / S/MIME n’est pas implémentée dans le GpgFrontend décrit par le manuel : elle ne doit pas être comptée comme une fonction amont à reproduire dans cet audit.

## 8. Cartes à puce et moteurs

Références : [M16], [M17], [M22], [M23], [M31]. Preuves Azrem : L2–L4, L7.

| ID | Fonction ou détail | Azrem | Écart / preuve |
| --- | --- | --- | --- |
| H01 | Contrôleur de cartes, sélection, série, clés et compteurs PIN | Absent | Pas d’écran ou de commande de carte |
| H02 | Modifier titulaire, langue, URL et données de connexion de carte | Absent | Non exposé |
| H03 | Changer PIN utilisateur/admin/reset | Absent | Non exposé |
| H04 | Générer des clés sur carte ou déplacer une sous-clé vers une carte | Absent | Pas d’assistant de transfert, slots ou sauvegarde avant transfert |
| H05 | Signer/déchiffrer via un stub de carte déjà configuré | Hérité / non validé | Possible via gpg-agent ; aucun matériel ni stub testé dans cette session |
| B01 | Moteur OpenPGP GnuPG | Présent | CLI système ; GpgFrontend utilise GPGME, différence d’architecture à traiter fonctionnellement |
| B02 | Deuxième moteur OpenPGP rPGP et choix par base | Absent | Aucune dépendance rPGP ni sélection de moteur OpenPGP |
| B03 | Génération et opérations OpenPGP v6 via rPGP | Absent | Pas de modèle/packets OpenPGP v6 propre à Azrem |
| B04 | PQ OpenPGP hybride ML-KEM + X25519/X448 | Absent | Azrem n’associe pas ses ML-KEM aux courbes classiques et ne produit pas ces certificats OpenPGP |
| B05 | PQ OpenPGP hybride ML-DSA + Ed25519/Ed448 | Absent | Signatures ML-DSA pures dans un format JSON distinct |
| B06 | Signatures SLH-DSA-SHAKE-128s/128f/256s | Absent | Aucun algorithme SLH-DSA dans L4/L7 |
| B07 | Stockage rPGP SQLite et import inter-moteurs | Absent | Les fichiers PQ Azrem ne remplacent pas `gf_keydb.sqlite` |
| B08 | Espace distinct ML-KEM-768/1024 et ML-DSA-65/87 | Ajout Azrem | Fonctionnel dans le format Azrem, pas une équivalence OpenPGP avec l’amont |

La page PQ du manuel figé emploie encore le terme « draft ». Cet audit ne transforme pas cette annonce expérimentale en preuve de conformité à la version finale de la RFC 9980 pour le binaire amont. Azrem, pour sa part, indique explicitement que son format PQ n’implémente pas la RFC 9980.

## 9. Profils, bases et portabilité

Références : [M20]–[M24]. Preuves Azrem : L1, L2, L7.

| ID | Fonction ou détail | Azrem | Écart / preuve |
| --- | --- | --- | --- |
| P01 | Créer, renommer, supprimer et ouvrir plusieurs profils | Absent | Un seul répertoire applicatif et une seule fenêtre configurée |
| P02 | Profil personnel/travail, choix trousseau système ou isolé | Partiel | Trousseau Azrem isolé uniquement ; aucun choix de profil utilisateur |
| P03 | Profils récents, ouverture par argument `--profile` | Absent | Pas de parseur de ces arguments |
| P04 | Export/import de profil `.gfp`, options de contenu, protection | Absent | Aucun paquet de profil |
| P05 | Session depuis un fichier de profil, enregistrement à la fermeture | Absent | Pas de session empaquetée ni de gestion du write-back |
| P06 | Verrou d’exclusivité par profil ouvert | Absent | Pas du mécanisme applicatif par profil de l’amont |
| P07 | Mode portable autonome avec données près du programme | Absent | `app_data_dir()` ; copier le binaire ne rend pas son stockage portable |
| P08 | Plusieurs bases nommées, ajouter/éditer/retirer/réordonner | Absent | Un home GPG fixe et un répertoire PQ fixe, pas un gestionnaire de bases |
| P09 | Chemins manuels/automatiques/relatifs et bases inactives | Absent | Aucun réglage de chemin ou diagnostic équivalent |
| P10 | Sélection du moteur par base et base par défaut | Absent | Les profils de génération ne sont ni des profils utilisateurs ni des bases |

## 10. Réglages, sécurité applicative, modules et distribution

Références : [M1], [M18], [M27]–[M30], [M32], [S1]. Preuves Azrem : L1, L2, L4–L9.

| ID | Fonction ou détail | Azrem | Écart / preuve |
| --- | --- | --- | --- |
| A01 | Préférences avec recherche, groupes de pages, OK/Annuler et redémarrage | Absent | Sélecteur de langue et préréglages de génération seulement |
| A02 | Thèmes, polices, tailles d’icônes et actions de barre d’outils | Absent | Thème sombre et contrôles fixes |
| A03 | Avertissement d’expiration et seuil configurable | Absent | Dates non remontées au frontend |
| A04 | Choisir le chemin GnuPG / moteur par défaut | Absent | `Command::new("gpg")`, résolution via PATH |
| A05 | Vider le cache GPG, recharger/redémarrer ses composants | Absent | Le bouton de verrouillage PQ ne pilote pas gpg-agent |
| A06 | Cache des phrases rPGP, durée et maintenance | Absent | Pas de moteur rPGP ; session PQ à verrouillage manuel seulement |
| A07 | Clé applicative distincte protégeant les données enregistrées | Absent | Le coffre chiffré de clé privée PQ n’est pas la clé applicative de GpgFrontend |
| A08 | Protection par trousseau OS ou PIN de démarrage et changement de PIN | Absent | Pas de service de trousseau OS ni de PIN applicatif |
| A09 | Chiffrement des objets de configuration et rotation de clé applicative | Absent | Pas du stockage `data_objs` ni des niveaux correspondants |
| A10 | Niveaux de sécurité mémoire, buffers effacés, mémoire verrouillée | Partiel | `Zeroizing` pour certains buffers Rust ; pas de niveaux, de `mlock` ni d’effacement garanti JS/IPC/FFI |
| A11 | Réduction de l’historique d’annulation contenant du clair | Absent | Pas du traitement mémoire/historique des niveaux forts de l’amont |
| A12 | Contrôleur de modules, activation, démarrage, filtres et répertoire | Absent | Un plugin Tauri de dialogue n’est pas le système de modules GpgFrontend |
| A13 | SDK / registre de commandes / extensions de menus et interfaces modules | Absent | Pas d’équivalent au SDK et au registre examinés dans [S2] |
| A14 | Assistant de première utilisation, journal et diagnostic « À propos » | Absent | Page « Le projet » et message de statut uniquement |
| A15 | Toutes les langues proposées par GpgFrontend | Partiel | Anglais/français présents ; pas du reste des catalogues amont |
| A16 | Kabyle et corrections demandées | Ajout Azrem | `kab`, libellés corrigés ; détails d’erreurs backend encore en anglais |
| A17 | Usage local, sans compte ni télémétrie applicative | Présent | Aucun compte/service distant ajouté dans les commandes examinées ; pas d’audit réseau exhaustif des dépendances |
| A18 | Application Linux avec nom, icône et paquets | Présent | Configuration DEB/RPM et lanceur Azrem ; validation précédente documentée dans [LINUX.md](LINUX.md), sans nouvelle installation dans cet audit |
| A19 | Applications et distributions natives Windows/macOS | Non validé | La pile est multiplateforme, mais pas de compilation/validation de ces cibles ici |
| A20 | Distribution portable / AppImage / Flatpak | Absent | Aucun de ces profils de distribution dans la configuration actuelle |
| A21 | Pipeline de publication signé, signatures de paquets et provenance affichée | Absent | Paquets locaux ; pas du dispositif de publication décrit en [M32] |

## 11. Détails techniques à corriger ou à approfondir

Ces points expliquent pourquoi un simple résultat de test « OK » ne suffit pas à déclarer un parcours équivalent.

1. **Import binaire bloqué à la frontière desktop.** `Store::handle`, branche `ImportFile` (L2:334–340), convertit le fichier en UTF-8 avant appel du moteur. Le moteur GPG accepte des octets, et l’import amont passe un buffer binaire ([S3]:65–103). Corriger le parcours fichier, puis tester public/privé en ASCII et binaire.
2. **Export privé OpenPGP explicitement manquant.** L2:197–202 refuse ce cas. Un export de coffre PQ ne sauvegarde pas une identité OpenPGP. Ajouter export complet/minimal et test de restauration dans un trousseau neuf.
3. **Format de sortie imposé.** L3:327 et L3:356 emploient `--armor`. Le choix ASCII/binaire et les extensions correspondantes font partie de la parité fichier, pas uniquement de la présentation.
4. **Rapport de déchiffrement incomplet.** `Gpg::decrypt` utilise seulement les octets retournés ; les informations de signature du statut GPG ne sont pas exploitées dans le résultat applicatif. Ne pas présenter « déchiffré » comme « signature vérifiée ».
5. **Métadonnées de clés simplifiées.** L3:203–209 classe toujours les paramètres de la primaire comme `sign`, puis collecte certains paramètres de sous-clés, sans modèle complet C/E/S/A. Examiner les clés de certification seule, les sous-clés de signature et les primaires privées absentes avant de revendiquer des détails complets.
6. **Vérification historique à valider.** La liste des clés de vérification filtre `sign` dans L1:59 ; ce booléen est désactivé pour une primaire expirée/révoquée/désactivée dans L3:201–208. Les signatures historiques, les dates de validité et leurs avertissements ne disposent pas d’une politique de présentation testée.
7. **Disponibilité des actions encore générique.** Les actions ne sont pas toutes désactivées selon possession de la clé privée ou déverrouillage PQ ; plusieurs erreurs ne sont détectées qu’au backend. L’amont a des états d’actions et des explications dédiées. Voir L1:130–133 et L2:250–267.
8. **Couverture GPG interactive limitée.** Les tests GPG utilisent des trousseaux temporaires et un pinentry en loopback pour certaines opérations. Ils ne valident pas chaque dialogue graphique de phrase secrète de la version de bureau.

Il s’agit de constats de code ou de cas non couverts, pas d’une revendication d’exploitation de vulnérabilité. La revue cryptographique indépendante du conteneur PQ reste une tâche distincte.

## 12. Contrôles exécutés et portée réelle

| Commande | Résultat de cette session |
| --- | --- |
| `cargo test --workspace --locked -j 2` | **7 tests réussis** : 6 core, 1 stockage/commandes desktop |
| `npm run build` | **Réussi** : TypeScript et bundle Vite |
| `npm run test:ui` | **4 tests réussis** après relance isolée |
| `gpg --version` | **GnuPG 2.4.4**, libgcrypt 1.10.3 |

Le premier essai UI parallèle à la compilation a expiré et laissé son serveur de test sur le port 1430. Le processus orphelin de cet essai a été identifié puis arrêté ; la relance isolée a réussi. Ce premier essai n’est pas compté comme une réussite.

### Ce que les tests couvrent

- Génération RSA 3072/4096 et Ed25519/cv25519, tailles relues dans GPG, export/import public dans un autre trousseau, opérations sur petits contenus et refus de signatures modifiées ou d’une clé différente.
- Les deux jeux de paramètres PQ : chiffrement/déchiffrement, signature/vérification, verrouillage/restauration du coffre et refus des données/suites altérées.
- Commandes de stockage PQ et fichiers binaires, collision de destination, import/export et anciennes identités PQ 768/65.
- Interface en trois langues, corrections kabyles, profils et tailles affichés, contraste des listes, séparation signature/chiffrement et aperçu navigateur.

### Ce qu’ils ne prouvent pas

- Les tests Playwright de bureau **simulent `__TAURI_INTERNALS__.invoke`** : ils ne réalisent pas une cryptographie réelle à travers une fenêtre Tauri. Les tests Rust vérifient séparément le moteur et les commandes.
- Pas de campagne croisée avec un binaire GpgFrontend, Thunderbird, rPGP ou des vecteurs OpenPGP PQ officiels.
- Pas de validation de cartes physiques, des fonctions absentes, des gros fichiers, de toutes les variantes de certificats, de Windows/macOS ou de tous les dialogues pinentry.
- Aucun pourcentage de parité globale n’est déduit de ces 11 tests. Il faudrait une spécification d’acceptation fermée et un scénario validé pour chaque exigence pour annoncer une couverture chiffrée.

## 13. Ordre de travail proposé pour atteindre la parité

1. **Parcours OpenPGP quotidiens** : O05–O12, I01–I10 et rapports structurés. Export/restauration privée, signatures intégrées, chiffrer+signer et déchiffrer+vérifier avant d’élargir la promesse fonctionnelle.
2. **Cycle de vie et exactitude des clés** : D01–D08, L01–L07, T01–T03 ; modèles UID/sous-clé/validité, expiration, révocation, phrase secrète, confiance.
3. **Fichiers et interface complète** : F02–F13, E01–E11 ; formats, flux, lots, dossiers, progression/annulation et système documentaire.
4. **Organisation et mobilité** : groupes/catégories, bases multiples, profils, KeyPackage, mode portable et migrations.
5. **Fonctions spécialisées** : serveurs de clés, IM, PGP/MIME, contrôleur de cartes et réglages GPG.
6. **Moteurs, sécurité applicative et diffusion** : rPGP/OpenPGP v6 et PQ hybride interopérable, stockage/clé applicative, modules, mémoire, distribution multi-OS et signatures de publication.

Pour chaque ligne : spécifier le comportement attendu, implémenter UI + backend, tester résultat et erreurs, vérifier les échanges de formats applicables, puis seulement actualiser le statut. Les différences de politique voulues — kabyle, mode PQ indépendant, exclusion de générations faibles, refus d’écraser — doivent être explicitement conservées comme divergences plutôt que déclarées identiques à GpgFrontend.

## Références amont permanentes

Les liens ci-dessous pointent vers les commits examinés, pour que les constats restent vérifiables après une mise à jour du site.

[M1]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/understand-interface.mdx
[M2]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/text-operations.md
[M3]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/file-operations.md
[M4]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/symmetric-encrypt-decrypt.mdx
[M5]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/instant-messaging.mdx
[M6]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/email-operations.md
[M7]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/generate-key.md
[M8]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/import-export-key-pair.md
[M9]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/view-keypair-info.md
[M10]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/generate-use-subkey.md
[M11]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/key-management.mdx
[M12]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/key-group.md
[M13]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/key-categories.mdx
[M14]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/key-server-operations.md
[M15]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/openpgp-trust-manage.md
[M16]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/smart-card.mdx
[M17]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/post-quantum.md
[M18]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/settings.md
[M19]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/guides/fundamental-concepts.md
[M20]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/advanced/profiles.mdx
[M21]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/advanced/portable-mode.md
[M22]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/advanced/key-database.mdx
[M23]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/advanced/key-storage.md
[M24]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/advanced/key-package.mdx
[M25]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/advanced/sync-public-keys.md
[M26]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/advanced/key-revocation.mdx
[M27]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/advanced/app-secure-key.md
[M28]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/advanced/app-data-storage.md
[M29]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/advanced/memory-security.md
[M30]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/advanced/module-controller.md
[M31]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/extra/algorithms-comparison.md
[M32]: https://github.com/saturneric/GpgFrontend-Manual/blob/fb63080408d7d10612b9db4c6074e073d61adaad/src/content/docs/appendix/code-binary-verify.md
[S1]: https://github.com/saturneric/GpgFrontend/blob/f7fd6c66656d7f0e879f6a5702f007c14aa60ad7/src/ui/main_window/MainWindowUI.cpp
[S2]: https://github.com/saturneric/GpgFrontend/blob/f7fd6c66656d7f0e879f6a5702f007c14aa60ad7/src/ui/main_window/MainWindowCommands.cpp
[S3]: https://github.com/saturneric/GpgFrontend/blob/f7fd6c66656d7f0e879f6a5702f007c14aa60ad7/src/ui/function/ImportKey.cpp
[S4]: https://github.com/saturneric/GpgFrontend/blob/f7fd6c66656d7f0e879f6a5702f007c14aa60ad7/src/ui/main_window/KeyMgmt.cpp
