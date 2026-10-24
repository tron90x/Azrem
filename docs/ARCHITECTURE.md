# Architecture 0.13 et formats cryptographiques

## État applicatif de profil et coffre

`application` définit les préférences, sessions typées sans champs de mot de passe/verdict et données du coffre. Une clé aléatoire par coffre est enveloppée avec Argon2id/XChaCha20-Poly1305 ; les données utilisent une révision authentifiée et un remplacement atomique. Le `LiveVault` du Store garde seulement la clé déverrouillée et le délai d’activité. Le backend bloque les opérations au verrouillage ; le WebView écarte les réponses tardives et retire son contenu.

`src/application-state.ts` sérialise uniquement les champs autorisés des documents. La file d’autosauvegarde est attachée au profil actif, et la restauration réinspecte les EML sans réutiliser les rapports de validité. Les préférences peuvent être seules dans un fichier privé ; les sessions restent dans le coffre chiffré.

`gf_interchange` lit/écrit les conteneurs GFSEC2 et .gfp, avec `crypto_secretstream` pour les blocs compatibles libsodium. `profiles/interchange` convertit une base GnuPG gérée isolée, sans activer ses fichiers de configuration, et transporte les données Azrem dans un objet d’extension chiffré. Les archives Azrem de charge v3 peuvent aussi transporter cet état et recréer une nouvelle clé de coffre. [Contrat, limites et vérifications 0.13](PROFILES-VAULT-0.13.md).

## Clés avancées et périmètre de propriété

`openpgp/advanced_keys` expose un catalogue borné, filtré par les courbes annoncées par GnuPG, et un plan de génération primaire/sous-clés validé avant création. Les mutations restent des commandes GnuPG sans shell, avec résultat partiel explicite si plusieurs étapes étaient nécessaires.

Les photos sont extraites des paquets publics User Attribute, associées au hash d’attribut GnuPG et décodées par `jpeg-decoder` avec limites avant aperçu. Aucun visualiseur configuré par l’utilisateur n’est exécuté. `src-tauri/advanced_keys` fournit les commandes JSON de génération, photos, exports ciblés et lots de clés ; le WebView ne reçoit pas les exports secrets.

Les exports privés filtrent les ADSK restreints : la disponibilité d’un secret appartenant à un autre certificat ne permet pas de l’exporter implicitement via une référence. Les sauvegardes conservent les références dans leur composante publique et les secrets par certificat propriétaire. Suppression de sous-clé et re-protection excluent aussi ces références ; les suppressions privées utilisent l’empreinte exacte `FPR!` et contrôlent les keygrips partagés. [Contrat et tests 0.12](KEYS-ADVANCED-0.12.md).

## Courriel avancé et IM

`mime/advanced` compose les alternatives/ressources liées, les en-têtes RFC 9788/v1 et les deux formes de signature/chiffrement. La lecture déroule les enveloppes de l’ensemble du message, agrège les contrôles avant restitution et garde les en-têtes extérieurs distincts des champs protégés. `mail/respond` revérifie les octets source avant de produire un nouveau brouillon, son fil et ses contraintes de chiffrement. Le WebView n’exécute aucun HTML de message.

`azrem-core/im` implémente indépendamment le transport GpgFrontend v3 avec les primitives des bibliothèques et des vecteurs amont. Le drapeau IM des documents texte est transmis aux commandes `text` et `engines/text`, avant les contrôles cryptographiques au décodage et après chiffrement à l’encodage. La phrase est éphémère et aucun changement de moteur n’est implicite. [Contrat, provenance et validation multiclients](MAIL-ADVANCED-0.11.md).

## Dossiers et reprise de lots

`azrem-core/trees` parcourt les arborescences et crée/extrait TAR/TAR.GZ en flux. `file_tree` produit le plan relatif consommé par la file ; `jobs::Task` distingue crypto, création et extraction d’archives. Les flux GnuPG existants traitent les fichiers récursifs.

`jobs/journal` écrit `file-job.json` par profil, sans phrase ni contenu, avec paramètres, empreintes SHA-256 et identités des temporaires. `Control` enregistre les temporaires avant écriture et la sortie avant publication. Au redémarrage, `file_job_current` charge un état interrompu ; `file_job_resume` vérifie sources/sorties, nettoie les temporaires reconnus et relance les éléments restants. L’état final devient visible après synchronisation du journal. Les sorties déjà publiées ne sont jamais écrasées. Voir [le contrat et les limites 0.10](FILES-TREES-0.10.md).

## Séparation des modes

L’atelier 0.9 ajoute `rpgp` (pgp 0.21/pqc et rpgpie 0.12), des certificats OpenPGP composites RFC 9980 et un trousseau distinct `rpgp/` par profil. `src-tauri/engines` distribue explicitement les opérations vers GnuPG, rPGP ou un fournisseur SOP. Les onglets texte de l’éditeur stockent leur moteur et politique PQ dans `EditorDocument` et appellent aussi `engines/text` en rPGP ; le parcours GnuPG existant reste `text`. Flux et PGP/MIME restent GnuPG. `extensions` supervise les programmes externes Unix, uniquement pour encrypt/verify avec clés publiques ; aucun code d’extension n’est chargé au démarrage. Le format JSON PQ Azrem reste distinct. [Contrat 0.9](ENGINES-PQ-0.9.md) et [intégration texte](EDITOR-ENGINES.md).

- `azrem-core::openpgp` appelle `gpg` avec une liste d’arguments, sans shell. Chaque requête utilise un `--homedir` Azrem, `--no-options` et les empreintes complètes pour sélectionner les clés. Les phrases secrètes facultatives passent sur stdin en loopback, jamais dans argv ; sinon les opérations privées utilisent gpg-agent/Pinentry. L’import fichier OpenPGP conserve directement les octets, y compris les clés binaires.
- `azrem-core::openpgp_report` analyse les statuts issus d’un fichier temporaire privé dédié, séparé de stderr et des données. Le rapport couvre plusieurs signatures, les empreintes de sous-clé/primaire, dates, algorithmes, `TRUST_*` et états expirés/révoqués. Les règles de restitution du clair sont décrites dans [OPENPGP-0.2.md](OPENPGP-0.2.md).
- `openpgp/details`, `lifecycle`, `interaction`, `agent` et `packets` implémentent la gestion typée des certificats. Les commandes rapides utilisent les empreintes complètes ; les échanges interactifs répondent seulement aux prompts connus. Les changements de phrases privées Unix utilisent le socket Assuan de l’agent du trousseau. Les références ADSK externes et parties sur carte sont exclues de ces changements. [Guide 0.3](KEY-LIFECYCLE-0.3.md).
- `openpgp/trust` gère Owner Trust, certification locale/exportable, révocation ciblée et vérification des certifications. `organization` conserve groupes et catégories dans un JSON versionné non chiffré, avec verrouillage/révision et remplacement atomique privé. Le store sérialise les opérations ; les groupes sont résolus et revalidés au moment de chiffrer, sans résultat partiel en cas de membre indisponible. [Guide 0.4](TRUST-ORGANIZATION-0.4.md).
- `openpgp/keyserver` réalise les échanges HKP/HKPS via `reqwest`/Rustls : index machine, téléchargement borné, inspection GnuPG sans import et contrôle de l’empreinte primaire, import explicite, publication publique et actualisation. Les commandes Tauri sérialisent ces opérations comme les mutations locales. Aucun téléchargement automatique au déchiffrement ou à la vérification. [Guide 0.5](KEYSERVERS-0.5.md).
- `files` et `openpgp/stream` implémentent les opérations fichiers OpenPGP par blocs de 64 Kio, le contrôle d’annulation et la publication privée sans écrasement. `src-tauri/jobs` gère une tâche séquentielle de 1–256 fichiers ; suivi et annulation contournent le verrou des opérations. La tâche est conservée en mémoire du processus et récupérable après rechargement de la WebView. [Guide 0.6](FILES-0.6.md).
- `mime` implémente les enveloppes RFC 3156 et leur découpage borné, sans reconstruire les données signées avant vérification. `mailparse` décode les feuilles MIME et leurs en-têtes. `src-tauri/mail` expose composition, lecture/contrôle et exports ; le frontend `documents`/`mail-editor` conserve jusqu’à 16 documents en mémoire, avec original EML distinct du brouillon et résultat des clés séparé de celui de l’éditeur. [Guide 0.7](EDITOR-MIME-0.7.md).
- `src-tauri/profiles` sélectionne le répertoire de données et le `Store` actif, conserve un verrou par profil et sérialise opérations/démarrages de tâches/changements de profil. Le `Store` du lot est capturé au démarrage ; un changement est refusé tant que le lot est actif. Le catalogue versionné utilise verrou et révision optimiste. `backup` et `openpgp/backup` collectent les exports logiques, les chiffrent avec Argon2id/XChaCha20-Poly1305 et les restaurent dans un dossier privé neuf avant publication. [Guide 0.8](PROFILES-BACKUPS-0.8.md).
- `azrem-core::pq` utilise PQClean via `pqcrypto-mlkem` et `pqcrypto-mldsa`, HKDF-SHA-256, XChaCha20-Poly1305, Argon2id, aléa système.
- Tauri stocke les identités publiques et les clés privées PQ chiffrées. Une seule clé privée PQ peut être déverrouillée en mémoire. Les commandes travaillent dans `spawn_blocking` ; l’interface ne reçoit pas les clés privées déchiffrées.
- Le frontend ne fait aucune cryptographie et ne charge aucun script distant. La préférence de langue est la seule donnée en localStorage. Les messages, phrases secrètes et signatures ne sont pas mémorisés dans le navigateur. Les échanges réseau avec les serveurs de clés sont réalisés par Rust uniquement après une action explicite ; l’URL du serveur et la recherche restent en mémoire de session.

## Conteneur PQ propre à Azrem

JSON UTF-8, schémas stricts (`deny_unknown_fields`), chaînes base64 standard. Version et suite inconnues refusées. Pas de détection d’algorithme par extension ni repli automatique vers OpenPGP. Limite plaintext 16 Mio ; limite document JSON 32 Mio.

### Profils de génération et paramètres affichés

Rust définit la liste des profils, leurs tailles et leur valeur par défaut ; l’interface reçoit ces métadonnées dans le snapshot. Le navigateur utilise une liste descriptive pour l’aperçu. Un identifiant de profil inconnu ou destiné à l’autre mode est refusé avant génération.

- OpenPGP : `rsa4096` par défaut, `rsa3072`, `curve25519`. La clé primaire signe et la sous-clé chiffre. Les fiches affichent les paramètres lus dans les enregistrements `pub` / `sub` de GnuPG, y compris pour les clés importées, plutôt que les paramètres de génération courants.
- PQ : `mlkem1024_mldsa87` par défaut (catégorie NIST 5), `mlkem768_mldsa65` (catégorie 3). Les tailles publiques viennent des bibliothèques PQ utilisées. L’identité publique détermine strictement les primitives employées pour chaque opération. Les clés et documents 768/65 restent pris en charge avec leurs suites d’origine.

### Identité publique

`kind = azrem-pq-public`, `version = 1`, `suite = ML-KEM-1024/ML-DSA-87` ou `ML-KEM-768/ML-DSA-65`, `label`, `kem`, `signing`, `fingerprint`. Empreinte : SHA-256 du domaine `Azrem public identity v1\0` suivi des clés binaires KEM et signature. L’étiquette est descriptive, non une preuve d’identité. Comparer l’empreinte par un canal indépendant.

### Message chiffré

Un header contient `kind = azrem-pq-message`, `version`, `suite = ML-KEM-1024/HKDF-SHA256/XChaCha20Poly1305` ou `ML-KEM-768/HKDF-SHA256/XChaCha20Poly1305`, `recipient`, `kem_ciphertext`, `nonce`. La suite doit correspondre exactement à celle de l’identité destinataire.

1. ML-KEM-1024 ou ML-KEM-768, selon l’identité, encapsule vers la clé publique du destinataire.
2. HKDF-SHA-256 dérive 32 octets depuis le secret partagé, avec sel `Azrem PQ message v1` et le header canonique (sérialisation Rust des champs dans leur ordre défini) comme info.
3. XChaCha20-Poly1305 chiffre le contenu, nonce aléatoire 24 octets, header canonique comme AAD.
4. JSON final : `header` et `ciphertext` (tag AEAD inclus).

Modifier version, suite, destinataire, encapsulation, nonce ou contenu empêche le déchiffrement. ML-KEM n’authentifie pas l’émetteur ; une signature détachée est une opération indépendante. Pour une encapsulation corrompue, le rejet implicite ML-KEM conduit à un échec AEAD.

### Signature détachée

`kind = azrem-pq-signature`, version 1, suite `ML-DSA-87` ou `ML-DSA-65`, empreinte signataire, signature base64. La suite doit correspondre à l’identité sélectionnée. ML-DSA signe le domaine `Azrem detached signature v1\0`, puis l’empreinte ASCII, puis les octets originaux. Le mode PQ exige la clé sélectionnée ; en OpenPGP, un signataire attendu peut être choisi ou laissé vide pour analyser toutes les signatures. Aucun parcours ne télécharge ni n’importe de clé automatiquement. Réussite cryptographique et authenticité d’une personne restent deux informations distinctes.

### Clé privée chiffrée

`kind = azrem-pq-secret`, version 1, objet public, suite `Argon2id-64MiB-t3-p1/XChaCha20Poly1305`, sel 16 octets, nonce 24 octets, ciphertext base64.

Argon2id v1.3 : 65536 Kio, 3 passes, 1 voie, sortie 32 octets ; XChaCha20-Poly1305 chiffre les clés privées binaires encodées en JSON base64. AAD : domaine coffre v1 + identité publique canonique. Les paramètres sont fixes dans cette version : un import ne peut pas imposer un coût arbitraire. Une phrase secrète de 12 caractères minimum est exigée pour créer un coffre, avec confirmation UI. Au déverrouillage, une encapsulation de contrôle et une signature de contrôle vérifient la correspondance entre clés publiques et privées.

## Fichiers et limites

Les fichiers des parcours GnuPG existants sont traités en flux ; l’atelier moteurs rPGP/SOP, l’éditeur, les clés et le format PQ v1 restent bornés avec leurs limites en mémoire. Les fichiers peuvent contenir des octets arbitraires, sauf la signature en clair réservée à UTF-8. Les écritures sont privées (`0600` sous Unix), par temporaire puis publication sans écrasement. Le déchiffrement GnuPG en flux prépare du clair privé, publié après les contrôles et supprimé sur refus/annulation. La vérification seule ne restitue aucun contenu. Les statuts GPG utilisent un temporaire séparé. Les répertoires sont `0700` sous Unix. Voir les [garanties des flux](FILES-0.6.md#publication-et-vérification) et les [limites de l’atelier](ENGINES-PQ-0.9.md).

Les messages EML/PGP-MIME sont traités en mémoire (32 Mio de message, 16 Mio d’entité MIME ou de contenu décodé selon l’opération). Le corps et les pièces jointes d’un message vérifié ne quittent le core que si les contrôles requis sont acceptés ; un déchiffrement simple reste explicitement non authentifié. Le HTML n’est jamais rendu. Les originaux sont transportés en base64 via l’IPC pour préserver tous les octets, et les noms de pièces jointes ne deviennent pas des chemins d’extraction automatiques. Les en-têtes SMTP externes ne sont pas présentés comme couverts par la signature MIME.

Les archives de profils créées en 0.9 emploient une charge v2 incluant les certificats natifs rPGP/protégés ; le conteneur AEAD reste v1 et les charges v1 0.8 restent lisibles. Les enregistrements de programmes externes ne sont pas réactivés par une restauration.

## Propriétés et travaux restants

- Ce format v1 PQ est mono-destinataire, non hybride classique/PQ ; ce n’est **pas** RFC 9980. Il repose uniquement sur les hypothèses PQ pour l’asymétrique. Une suite hybride sera ajoutée par version explicite avec une construction publiée, puis évaluée indépendamment.
- Aucune revendication de conformité FIPS : algorithmes standardisés ≠ module certifié.
- La zeroization couvre les buffers Rust possédés ; les types internes PQClean/FFI peuvent laisser des copies temporaires. Le texte et les phrases secrètes saisis transitent par la mémoire JavaScript/IPC ; pas de garantie de mémoire verrouillée ou d’effacement total. Verrouiller retire la clé de la session Rust, pas les sorties déjà affichées.
- La version ne propose ni révocation PQ, ni certificats d’identité PQ, ni journal de confiance. Le cycle de vie OpenPGP local, Owner Trust et les certifications tierces par primaire privée locale sont gérés ; cartes et visualisation des chaînes de confiance restent à suivre.
- Les exports privés OpenPGP, imports binaires, restaurations, opérations combinées et rapports sont implémentés et testés. Le déchiffrement seul ignore les signatures et n’annonce pas une signature valide. Les étapes restantes de parité sont suivies dans [FEATURES.md](FEATURES.md).
- Référence d’interop de l’atelier : [RFC 9980](https://datatracker.ietf.org/doc/rfc9980/). Les vecteurs A.3/A.4 passent via rPGP ; les autres variantes, le routage des flux/PGP-MIME et la matrice multi-implémentations restent à approfondir.
