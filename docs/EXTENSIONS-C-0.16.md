# 0.16 — Extensions C : opérations privées SOP

Cette livraison complète les [socles A](EXTENSIONS-A-0.14.md) et [B](EXTENSIONS-B-0.15.md) avec **signature détachée, chiffrement signé, déchiffrement et déchiffrement avec vérification**, dans l’atelier, les documents texte et les lots de fichiers.

## Autoriser un fournisseur et des clés

Dans **Moteurs & extensions**, après sondage/recontrôle et activation :

1. Ouvrir sa fiche **Accès privé par fournisseur et par clé**.
2. Cocher uniquement les certificats privés rPGP protégés à autoriser.
3. Cliquer **Enregistrer l’autorisation des clés cochées**. Cocher seul n’accorde rien.
4. Sélectionner le fournisseur dans un document ou dans l’atelier. Les opérations privées deviennent disponibles selon ses capacités et ses autorisations.
5. Pour signer/chiffrer-signé, choisir la clé de signature. Pour déchiffrer, choisir séparément la clé privée de déchiffrement ; le signataire attendu reste un choix distinct.
6. Fournir la phrase de cette clé pour l’opération. Elle est retirée du champ lors de la demande et n’est pas conservée dans la session ni le journal de lot.

**Révoquer l’accès privé** retire les autorisations sans retirer le fournisseur public. Son recontrôle le désactive, supprime les autorisations et nécessite une nouvelle décision. Une ancienne autorisation ne s’applique pas à un programme/script/arguments d’identité différente.

Les permissions sont liées à l’empreinte de fournisseur A/B et à une liste de certificats primaires. Une permission pour un certificat couvre les composantes privées protégées de ce certificat transférable, pas toutes les clés du profil. Aucun export privé GnuPG, stub de carte ou accès à un agent personnel n’est ajouté par C : cette voie utilise les clés protégées du trousseau rPGP. Les fonctions GnuPG natives conservent leur gestion Pinentry/matérielle.

## Ce qui est transmis

Le broker transmet au programme autorisé :

- le **TSK OpenPGP protégé** de la clé sélectionnée ;
- la phrase nécessaire à son utilisation ;
- les données de l’opération et les certificats publics nécessaires.

Sous Linux, clé et phrase passent par des **memfd anonymes scellés** : pas de nom de fichier de clé/phrase sur disque, pas de valeur secrète dans argv ou l’environnement. Seuls des désignateurs `@FD:n` figurent dans la commande. Les descripteurs parent restent `CLOEXEC` ; seuls les canaux voulus sont héritables dans le processus SOP. Les entrées sont scellées contre écriture, croissance et troncature.

Un canal de sortie distinct reçoit au plus 64 Kio de vérifications ; sa taille est scellée et ses enregistrements sont validés. Les buffers de sortie et de comparaison sensibles utilisent les protections mémoire disponibles dans le projet. Les descripteurs sont fermés et les travaux temporaires nettoyés à la fin/annulation.

Ce transfert requiert un fournisseur implémentant les désignateurs SOP `@FD:` d’entrée et, pour le déchiffrement vérifié, de sortie. Aucun repli vers des fichiers nommés ou des mots de passe en arguments n’est effectué. Les autres plateformes conservent leur périmètre existant ; le transport privé C livré est Linux.

Le fournisseur est un processus avec les droits de l’utilisateur, **pas un bac à sable**. Une autorisation transmet effectivement du matériel utilisable ; son retrait ne peut pas reprendre une information qu’un fournisseur aurait déjà copiée. Le confinement système et la gestion des paquets de modules restent des chantiers distincts. Ni les memfd ni les copies navigateur/FFI ne constituent une garantie générale d’effacement mémoire/swap.

## Commandes SOP et contrôles

Référence : [draft-dkg-openpgp-stateless-cli-16](https://www.ietf.org/archive/id/draft-dkg-openpgp-stateless-cli-16.html), sections 5.4.1, 5.4.3, 5.4.4 et 7.1.2. Il s’agit d’un Internet-Draft, pas d’une revendication de conformité complète.

| Opération | Forme du transfert | Condition d’acceptation |
| --- | --- | --- |
| Signer | `sign --with-key-password=@FD:P -- @FD:K` | Phrase authentifiée localement sur la composante de signature utilisable ; résultat détaché revérifié nativement sur les données et l’empreinte attendue |
| Chiffrer + signer | `encrypt --sign-with=@FD:K --with-key-password=@FD:P -- CERTS…` | Clé autorisée/authentifiée, destinataires publics utilisables, identité du programme contrôlée ; pas de badge de signature revérifiée sur le contenu chiffré |
| Déchiffrer | `decrypt --with-key-password=@FD:P -- @FD:K` | Déchiffrement natif et intégrité réussis, puis égalité complète du clair natif et externe |
| Déchiffrer + vérifier | idem, avec `--verify-with=CERTS` et `--verifications-out=@FD:V` | Tous les contrôles natifs de signatures/liaisons/temps/signataire attendu, puis égalité du clair et enregistrements SOP correspondant aux signatures nativement acceptées |

Le code de retour de `sop decrypt` ne certifie pas ses signatures. Une réponse de succès avec vérifications vides ne suffit donc jamais à libérer le clair par **Déchiffrer + vérifier**. Un message non signé, une mauvaise identité attendue, un faux clair ou une mauvaise signature externe sont refusés dans ce parcours.

**Déchiffrer** seul reste une action distincte : il contrôle le déchiffrement/l’intégrité et compare les deux moteurs, sans revendiquer une vérification de signature. Les messages symétriques ou mixtes contenant des destinataires SKESK sont refusés par cette voie privée : la phrase de clé n’est pas réutilisée comme mot de passe de chiffrement symétrique.

Le chiffrement signé n’est pas déchiffré automatiquement pour contrôler son contenu : les clés privées des destinataires ne sont pas forcément locales. L’interface indique une génération par le fournisseur, sans inventer de validation indépendante de sa signature encapsulée. Les tests d’interopérabilité couvrent le cas où un destinataire local permet le contrôle.

Le chemin externe reste non attesté PQ ; l’exigence PQ doit être explicitement désactivée. Les algorithmes réellement utilisables dépendent du fournisseur et des contrôles natifs rPGP ; l’exemple GnuPG 2.4.4 ne devient pas compatible RFC 9980 par cette API.

## Documents, fichiers et reprise

Les résultats, signatures et clés sélectionnées restent propres au document B. Une signature produite alimente également son champ de signature détachée. Les phrases et octets de clé ne sont jamais sérialisés dans sa session ; seules les références publiques de clés/fournisseur le sont. Une session importée ne crée pas d’autorisation privée.

Les fichiers privés utilisent le gestionnaire de lots B, ses contrôles d’identité/source, son annulation et sa publication atomique sans écrasement. Le journal ne contient que le plan public et les références de clé ; la phrase est exclue avant même la construction de la copie persistante. Une reprise privée exige une nouvelle phrase et une autorisation courante du même fournisseur pour la même clé.

Pour signer un gros fichier, le résultat détaché est vérifié nativement en flux. Pour déchiffrer, un fichier anonyme local reçoit le résultat natif et le résultat SOP est conservé en staging privé ; l’égalité est contrôlée avant publication. Le déchiffrement vérifié ajoute les deux contrôles de signatures. Aucune sortie finale n’est créée en cas de rejet.

Limites : texte clair 16 Mio / document chiffré ou signature 32 Mio ; fichiers signés/chiffrés-signés en flux avec les bornes B. Le clair d’un déchiffrement de fichier est borné à `clamp(1024 × taille chiffrée, 256 Mio, 8 Gio)` pour limiter l’expansion ; la signature reste bornée à 32 Mio. Les délais configurés et les bornes de diagnostic A restent actifs.

## Registre et cycle de vie

Le registre devient **v3**, lisant v1/v2, avec capacités `sign`/`decrypt` et autorisation privée optionnelle liée à l’identité. Les anciens fournisseurs arrivent sans autorisation privée. Une ancienne version d’Azrem ne doit pas modifier un registre v3. Le rapport de diagnostic devient v2 et décrit les permissions/canaux, sans octets de clé, phrase, texte traité ou stderr brut.

Verrouiller le coffre ou changer de profil exige l’arrêt des tâches comme dans A/B. La fermeture native annule les travailleurs avant destruction ; les FD privés ne sont pas un cache de déverrouillage et ne survivent pas à l’opération. Le broker refuse les opérations privées sur un profil verrouillé.

L’adaptateur de référence GnuPG utilise un agent limité à son répertoire temporaire, vérifie qu’il reste dans le groupe supervisé, et l’arrête à la fin. Son travail temporaire est placé sous le répertoire du broker pour être supprimé aussi après arrêt forcé du processus. Aucun agent personnel n’est utilisé. Certains refus supplémentaires d’un fournisseur restent possibles selon ses formats/profils pris en charge.

## Vérification

**91 tests Rust automatiques** (30 Tauri + 61 core), **60 tests UI**, TypeScript/Vite et Clippy sans avertissement. Trois contrôles historiques restent optionnels. Les parcours privés et les lots de 20 Mio ont réussi avec GnuPG réel ; les essais natifs ont également réussi sur le binaire et l’AppImage finale en extraction.

Les tests Rust couvrent transport FD et scellés, absence de phrase en argv/environnement, refus sans permission ou avec mauvaise identité/phrase, recontrôle/révocation, interopérabilité GnuPG réelle des quatre opérations privées, faux résultats refusés et lots privés de 20 Mio. Les UI simulées contrôlent le consentement par clé, la visibilité des opérations, l’effacement du champ de phrase et la portée de la requête.

```bash
cargo build -p azrem-core --example sop_private_fixture --locked
python3 scripts/check-sop-private-native.py target/debug/azrem
python3 scripts/check-sop-private-native.py target/debug/bundle/appimage/Azrem_0.16.0_amd64.AppImage --extract
```

Ce scénario utilise uniquement des clés/phrases publiques de test, un profil et des dossiers XDG temporaires. Il accorde l’autorisation dans la vraie interface, signe/chiffre/déchiffre-vérifie, révoque l’accès, puis contrôle coffre, fermeture et restauration. Les résultats de distribution sont consignés dans [LINUX.md](LINUX.md).
