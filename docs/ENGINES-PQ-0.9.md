# Version 0.9 — OpenPGP post-quantique, moteurs et extensions

> Contrat historique 0.9. Le [socle Extensions A 0.14](EXTENSIONS-A-0.14.md) remplace les détails de registre, délais, supervision et diagnostics SOP ci-dessous : registre v2 lisant v1, identités contrôlées, tâches annulables et délais configurables. Les opérations exposées restent publiques.

## Formats et moteurs distincts

| Contexte | Moteur / stockage | Format |
| --- | --- | --- |
| Onglet texte avec choix GnuPG, confiance, cycle de vie, serveurs, flux et PGP/MIME | GnuPG système, `gnupg/` du profil | OpenPGP pris en charge par ce GnuPG |
| Onglet texte avec choix rPGP | Même moteur et trousseau rPGP que l’atelier | OpenPGP RFC 9580/9980, sortie texte ASCII armor |
| **Moteurs & extensions → rPGP** | `pgp=0.21.0` avec `pqc`, `rpgpie=0.12.0`, `rpgp/` du profil | OpenPGP RFC 9580/9980, ASCII armor ou binaire |
| Espace **Post-quantique** historique | PQClean, `pq/` du profil | JSON Azrem v1, non OpenPGP |

Aucune conversion automatique ni repli entre moteurs. Les clés rPGP ne sont pas ajoutées au trousseau GnuPG. Le GnuPG de validation est 2.4.4/libgcrypt 1.10.3 : il n’annonce pas les algorithmes RFC 9980, et Azrem ne lui attribue pas une capacité PQ vérifiée.

## Atelier rPGP

Dans l’espace OpenPGP, ouvrir **Moteurs & extensions**. Cet atelier possède ses propres données, résultats, signatures et sélections de clés. L’éditeur principal permet aussi de choisir rPGP explicitement par onglet texte ; voir le [guide d’intégration](EDITOR-ENGINES.md).

1. Choisir **rPGP — RFC 9980**, une suite, une UID et une phrase de génération d’au moins 12 caractères, confirmée.
2. Cocher les destinataires de l’atelier et choisir une clé privée pour signer/déchiffrer. Le signataire attendu, facultatif, désigne une empreinte primaire complète.
3. Chiffrer, signer/chiffrer, signer en détaché, vérifier, déchiffrer ou déchiffrer/vérifier. **Utiliser comme entrée** reprend explicitement le résultat.
4. Pour un fichier : sélectionner l’opération, la source, la signature associée si nécessaire et une nouvelle destination. Les sorties existantes sont refusées.

| Profil | Signature | Chiffrement | Version |
| --- | --- | --- | --- |
| RFC 9980 catégorie 3 | ML-DSA-65+Ed25519, ID 30 | ML-KEM-768+X25519, ID 35 | v6 |
| RFC 9980 catégorie 5, choix initial | ML-DSA-87+Ed448, ID 31 | ML-KEM-1024+X448, ID 36 | v6 |
| Classique d’interopérabilité | Ed25519 legacy | ECDH cv25519 | v4 |

Les combinateurs et primitives sont fournis par rPGP/RustCrypto ; Azrem ne les réimplémente pas. Les nouvelles clés ont une validité initiale sans expiration. Les contrôles normatifs portent sur les composites des annexes A.3/A.4, pas sur une matrice exhaustive de toutes les variantes RFC, notamment SLH-DSA et les certificats hybrides v4.

### Import, mises à jour et protection privée

L’import rPGP accepte exactement un certificat transférable. Les mises à jour publiques de même empreinte sont fusionnées sans remplacer le secret. Un nouvel import privé différent d’un secret déjà enregistré est refusé plutôt que d’écraser des parties privées.

La matière privée générée ou importée non chiffrée est protégée par une phrase OpenPGP avant écriture. L’import d’une clé non protégée exige au moins 12 caractères dans le champ de phrase. Une clé déjà protégée conserve sa phrase d’origine ; celle-ci est fournie lors des opérations privées. Pas de session privée rPGP déverrouillée persistante ni de Pinentry rPGP.

`rpgp/<EMPREINTE>.json` contient le public et, éventuellement, un TSK OpenPGP déjà protégé, en base64. Empreintes, noms de fichiers et protection privée sont contrôlés à la lecture. Les exports publics excluent le secret ; les exports privés restituent un TSK protégé et interopérable, pas un format JSON de message Azrem.

La gestion complète des UID/sous-clés, cartes, Owner Trust et certifications tierces n’est pas dupliquée ici. Une révocation importée comme mise à jour publique rend la clé indisponible pour de nouvelles signatures/chiffrements. Les parcours GnuPG existants gardent leur périmètre.

## Politique PQ et vérification

**Exiger des algorithmes PQ** est initialement coché :

- Chaque destinataire d’un chiffrement doit avoir une composante PQ actuellement valide. Préférence au PQ, sans repli classique silencieux.
- Pour signer, une composante de signature PQ valide est requise ; une signature composite n’est valide que si ses deux parties le sont.
- Au déchiffrement, un message mixte contenant un PKESK classique ou un SKESK à mot de passe ne peut pas satisfaire l’exigence de confidentialité PQ.
- Toutes les signatures présentes doivent être acceptées, conformes au signataire attendu lorsqu’il est choisi et utiliser au moins 256 bits de digest. Cette politique « toutes acceptées » est plus conservative que certains choix permis par RFC 9980 pour des signatures multiples.

rpgpie vérifie liaisons, révocations, expiration, capacités et temps ; Azrem complète ces contrôles et vérifie aussi les liaisons one-pass/signatures finales après consommation du message. Une clé non valide actuellement ou une signature expirée ne fait pas accepter la restitution, même si une politique historique plus permissive serait possible.

**Déchiffrer** seul n’authentifie pas les signatures. **Déchiffrer + vérifier** ne restitue/publie le contenu qu’après acceptation ; sinon seul le rapport reste disponible. Aucune clé n’est téléchargée automatiquement. Une signature valide ne prouve pas seule l’identité humaine.

L’indicateur PQ vise les signatures pour signer/vérifier, les destinataires pour chiffrer/déchiffrer, les deux pour une opération combinée ; ce n’est pas une certification du moteur. Pour GnuPG ou une extension, désactiver explicitement l’exigence : leur chemin externe n’obtient pas une attestation PQ automatique.

## Extensions SOP — API publique v1

Une extension est un programme SOP enregistré dans `extensions.json` du profil. Aucun chargement automatique de bibliothèque/JavaScript distant, aucune exécution d’extension au démarrage.

1. Choisir un programme par chemin absolu, un nom et des arguments initiaux sous forme de tableau JSON, sans shell.
2. **Tester version et enregistrer désactivé** exécute explicitement `PROGRAMME [ARGUMENTS] version`. La réponse ne prouve ni l’authenticité du programme ni toutes ses capacités.
3. **Activer**, puis sélectionner le fournisseur et désactiver l’exigence PQ pour ses parcours non attestés.

L’interface v1 expose seulement :

```text
PROGRAMME [ARGUMENTS] encrypt --as=binary [--no-armor] -- CERTIFICAT...
PROGRAMME [ARGUMENTS] verify -- SIGNATURE CERTIFICAT...
```

Le contenu est sur stdin ; stdout porte message ou lignes SOP de vérification. Les certificats sont des exports publics rPGP, dans des temporaires privés. Azrem ne transmet pas ses clés privées ni phrases par cette API. La vérification SOP doit confirmer toutes les signatures et empreintes déjà acceptées nativement : un succès externe seul ne fait pas accepter une signature rejetée par Azrem.

**Ce n’est pas un bac à sable.** Les programmes ont les droits de l’utilisateur, et peuvent accéder au système au-delà du flux explicitement fourni. HOME/GNUPGHOME de travail sont temporaires et l’environnement transmis réduit ; cela n’isole pas leurs droits filesystem/réseau. L’API est « publique » pour son flux de clés, pas une garantie de confinement.

Supervision Unix : 30 secondes/commande, arrêt du groupe de processus en dépassement/erreur ou après fin du parent ; stdout limité à 4 Kio pour version, 64 Kio pour verify, 32 Mio pour encrypt ; stderr capturé à 64 Kio. Pas de signature, déchiffrement, génération ni accès explicite aux secrets dans API v1. Compatibilité avec les modules GpgFrontend non revendiquée.

### Exemple du dépôt

`packaging/extensions/gnupg-sop.py` est un fournisseur public minimal et indépendant via GnuPG. Enregistrer `/usr/bin/python3` avec les arguments JSON `["/chemin/vers/Azrem/packaging/extensions/gnupg-sop.py"]`.

Il crée un GNUPGHOME temporaire, importe seulement les certificats fournis, chiffre/vérifie et arrête ses agents de travail. Il sert aux échanges classiques de validation ; GnuPG 2.4.4 ne devient pas PQ par cet adaptateur. L’exemple est fourni dans le dépôt, pas installé automatiquement comme moteur dans les paquets.

## Profils, sauvegardes et limites

Trousseau et registre sont propres au profil. Le changement de profil réinitialise aussi l’atelier après confirmation du contenu ouvert. Retirer l’extension ne supprime pas son programme.

Les nouvelles `.azbackup` gardent le conteneur cryptographique v1 mais utilisent une **charge de profil v2**, comprenant les certificats rPGP et privés protégés si demandés. Les charges v1 0.8 restent lisibles ; un ancien Azrem ne doit pas restaurer une charge v2. Les statistiques distinguent GnuPG, rPGP et PQ Azrem. Les chemins/programmes d’extension ne sont pas restaurés comme code actif : réenregistrer les fournisseurs sur la cible.

Atelier en mémoire : 16 Mio de contenu, 32 Mio de document, 256 certificats natifs, 256 destinataires, 32 signatures ; décompression avec profondeur limitée et lecture de sortie bornée. Gros fichiers en flux/annulation, groupes et PGP/MIME restent des parcours GnuPG ; leur routage complet vers rPGP n’est pas livré. Le sélecteur de l’atelier ne change pas le moteur des onglets existants.

rpgpie se décrit comme expérimental : versions épinglées, capacités revendiquées bornées aux contrôles réalisés. Pas de revendication d’audit indépendant, module FIPS certifié ou parité globale GpgFrontend.

## Vérifications et provenance

**48 tests Rust automatiques et 31 scénarios UI** sur Linux après intégration des onglets texte. Contrôles : deux suites composites et altération séparée EdDSA/ML-DSA ; signataire incorrect, chiffrement altéré, message mixte ; interop classique bidirectionnelle GnuPG ; révocation publique sans perte du secret ; sauvegarde/restauration native ; commandes JSON/fichiers sans publication refusée ; fournisseur SOP réel et limites/nettoyage de descendants ; UI à IPC simulé pour clés, données, extensions, profils et routage par document.

Les vecteurs proviennent du texte officiel, dont le script contrôle le SHA-256 :

```text
https://www.rfc-editor.org/rfc/rfc9980.txt
3d2b30bdaecaf28bfde85545bd24e661a97f1e7b371a963778d4314a678c93ac
```

```bash
python3 scripts/fetch-rfc9980-vectors.py
cargo test -p azrem-core official_rfc9980_composite_vectors --locked -- --ignored
```

Le contrôle a réussi sur **A.3 et A.4** : empreintes attendues, signatures détachées et messages donnant `Testing\n`. Les fichiers dérivés/manifeste sont sous `target/interop/rfc9980/` ; clés d’exemple publiées, non confidentielles et non incluses dans les paquets. Les dispositions IETF Trust du RFC s’appliquent.

Ce contrôle, HTTPS public 0.5 et MIME Python 0.7 sont optionnels, ignorés dans la suite automatique. Les tests SOP Linux utilisent Python 3 ; le moteur rPGP de l’application n’en dépend pas. La première compilation crypto est longue ; les dépendances ML-KEM/ML-DSA/cx448/pgp sont optimisées même pour les paquets de développement.
