# 0.12 — Génération avancée, photos et opérations collectives sur les clés

## Où trouver les fonctions

Dans **Compatible OpenPGP → Identités & clés** :

- **Génération avancée** dans le formulaire de création ;
- après sélection d’un certificat : **Photos du certificat**, cases de sélection des sous-clés, exports ciblés et suppression physique ;
- dans la collection : marquer les clés puis utiliser **Opérations sur les clés marquées**.

Ces parcours utilisent le trousseau GnuPG du profil actif. Ils ne modifient pas le trousseau rPGP ni les identités JSON PQ Azrem. Les réglages de génération et rapports sont en mémoire, réinitialisés au changement de profil ; aucune phrase n’est enregistrée.

## Génération avancée

Le formulaire simple garde **RSA 4096 par défaut**, et son comportement de validité initiale d’un an. Les profils supplémentaires disponibles sont annoncés par le GnuPG effectivement exécuté.

Le mode avancé permet :

1. une primaire qui conserve toujours la **certification**, avec signature des messages facultative ;
2. nom, adresse et commentaire d’UID ;
3. **0 à 8 sous-clés**, chacune avec algorithme, usages et expiration indépendants ;
4. usages signature, chiffrement et authentification selon les capacités de l’algorithme ;
5. expiration `0` (aucune), durée bornée telle que `3m`, `1y`, `5y`, ou date future `AAAA-MM-JJ`.

Le plan avancé initial sépare primaire de certification, sous-clé de chiffrement et sous-clé de signature. RSA peut combiner plusieurs usages ; les courbes de chiffrement ne sont pas mélangées avec des usages de signature dans la même partie. Les entrées sont validées avant la première création, y compris le plafond de sous-clés et les combinaisons d’usages.

La phrase de génération doit comporter au moins 12 caractères et au plus 255 octets UTF-8, sans délimiteurs de ligne/NUL. Elle passe au moteur sur stdin, pas en argument de processus.

| Famille | Algorithmes / courbes proposés si annoncés | Usages |
| --- | --- | --- |
| RSA | 3072, 4096 bits | Certification, signature, chiffrement, authentification selon la partie |
| Famille 25519 | Ed25519 et cv25519 | Certification/signature/authentification ou chiffrement |
| Famille 448 | Ed448 et cv448 | Certification/signature/authentification ou chiffrement |
| NIST | nistp256, nistp384, nistp521 | ECDSA / ECDH selon l’usage |
| Brainpool | brainpoolP256r1, brainpoolP384r1, brainpoolP512r1 | ECDSA / ECDH selon l’usage |
| secp256k1 | 256 bits | ECDSA / ECDH selon l’usage |

La liste vient de `gpg --with-colons --list-config curve`, combinée avec la liste d’algorithmes acceptés par Azrem. Il ne s’agit pas d’une boîte d’options GnuPG arbitraires. Les courbes sont classiques, pas post-quantiques. Les parcours de génération, signature et chiffrement des courbes supplémentaires ont été exécutés avec **GnuPG 2.4.4 / libgcrypt 1.10.3** ; cela ne valide pas chaque courbe dans tous les autres clients OpenPGP.

### Résultat partiel

Les créations successives ne constituent pas une transaction GnuPG. Si une erreur survient après création de la primaire et retour de son empreinte, le rapport conserve cette empreinte, les sous-clés créées et l’erreur. Le certificat est sélectionné pour inspection. Azrem ne supprime pas automatiquement une clé déjà créée et n’affiche pas une réussite globale à la place d’un résultat partiel.

## Photos : attributs utilisateur OpenPGP

Une photo est un **User Attribute** du certificat, pas une image arbitrairement associée à une UID texte. Azrem permet ajout, aperçu, export JPEG, révocation et suppression locale de l’attribut.

- JPEG uniquement, **256 Kio maximum**, dimensions jusqu’à **1024 × 1024** ; décodage borné avant ajout et avant aperçu.
- Au plus **16 attributs photo** ; les attributs non pris en charge restent listés avec un aperçu indisponible.
- Le JPEG est conservé tel quel, **métadonnées comprises**, dans les exports publics du certificat. Une photo n’est pas une preuve d’identité humaine.
- Le rattachement utilise le hash d’UID/UAT GnuPG, RIPEMD-160 du contenu de l’attribut exporté. Il ne dépend pas d’une simple position d’affichage.
- Aucun visualiseur externe arbitraire n’est lancé ; le WebView affiche uniquement l’image JPEG validée via une URL de données bornée.
- Un certificat public peut être consulté et sa photo exportée. Modifier ses attributs exige la primaire locale de certification ; révocation et suppression utilisent la confirmation déjà présente dans la gestion de clés.
- La dernière UID texte n’est pas supprimée ou révoquée par une opération photo. Les opérations sur un attribut utilisent son hash puis son index courant, relu dans le certificat.

La révocation fait partie du certificat et peut être exportée. La suppression locale ne retire pas l’image des copies déjà distribuées. Les aperçus conservent la distinction entre attribut révoqué et actif.

## Exporter des sous-clés

Cocher les sous-clés à exporter dans leurs fiches, choisir ASCII ou binaire, puis :

- **Exporter la sélection publique** : primaire publique, UID/attributs et liaisons des seules sous-clés choisies ;
- **Exporter les secrets sélectionnés** : `--export-secret-subkeys` avec filtre de sous-clés exact ; seule la matière privée sélectionnée est incluse. La primaire privée est remplacée par un **stub GnuPG**, sans secret de certification.

Limite : **1 à 16 sous-clés**, sélectionnées par empreinte complète sur ce certificat. Les sélections étrangères, doublons, références ADSK et secrets absents/non locaux sont refusés. Les fichiers existants ne sont pas remplacés. Les données privées ne sont pas retournées à l’interface comme texte d’aperçu.

Dans un trousseau neuf, cet export privé permet les opérations autorisées par les sous-clés importées, mais pas la certification de nouvelles UID avec la primaire manquante. Les tests vérifient le jeu exact de sous-clés et l’absence de primaire privée utilisable. La protection des secrets dépend des clés et de l’export GnuPG ; ce n’est pas une archive `.azbackup` avec une nouvelle phrase collective.

### Filtrage des secrets ADSK

GnuPG 2.4 peut inclure le secret d’un ADSK dans un export privé si le certificat propriétaire de cette matière est aussi présent localement. Azrem 0.12 filtre donc les références restreintes dans les exports privés individuels, collectifs et dans les composantes privées des sauvegardes de profil.

Ces références demeurent dans **l’export public complet**. Pour les sauvegardes de profil, le public et les secrets propres à chaque certificat sont restaurés séparément puis fusionnés par GnuPG. Un test avec deux certificats et import dans des trousseaux vierges contrôle qu’exporter les secrets du premier ne transfère jamais le secret ADSK du second.

## Suppression physique d’une sous-clé

Le sélecteur désigne exclusivement une sous-clé par **empreinte complète**, jamais la primaire. Trois portées :

- **Privée** : suppression de la matière privée locale avec `FPR!`, partie publique conservée ;
- **Publique** : suppression locale du paquet public et de ses liaisons, refusée si la matière privée doit d’abord être retirée ;
- **Les deux** : retrait du secret puis du paquet public.

L’action exige la confirmation explicite de la gestion des clés. Les sous-clés révoquées peuvent être retirées ; cartes et références restreintes ne sont pas proposées. Une suppression de secret est refusée si le même keygrip est détenu par une autre partie possédée, pour ne pas effacer implicitement une autre clé.

La suppression est distincte d’une révocation et ne modifie pas les copies distantes. Supprimer un secret peut empêcher de déchiffrer d’anciens fichiers ; sa récupération nécessite un export/sauvegarde approprié. Les étapes privée/publique ne sont pas atomiques : en cas d’échec, les détails sont relus et le résultat effectif doit être inspecté.

## Opérations collectives

Marquer **1 à 128 certificats** dans la collection, puis :

- export public ou privé dans un dossier existant, **un fichier par empreinte**, selon les réglages ASCII/binaire et complet/minimal ;
- modification de l’expiration de chaque primaire, avec option pour inclure les sous-clés non révoquées, hors références ADSK et cartes.

Une phrase commune facultative est disponible. Pour des phrases différentes, laisser Pinentry gérer les demandes. Les clés publiques sans primaire privée restent exportables publiquement, mais ne peuvent pas changer leurs expirations ou fournir un export privé.

Le rapport donne chaque empreinte, réussite/échec, chemin et parties effectivement modifiées. Une erreur n’annule pas les résultats précédents et n’empêche pas les certificats suivants d’être traités. Un certificat peut être partiellement modifié avant une erreur sur l’une de ses sous-clés ; `changed_targets` et les détails rechargés permettent de le voir. Aucun écrasement d’export, aucune suppression ou révocation collective implicite.

Ce sont des opérations séquentielles de gestion des clés. Elles n’utilisent pas le journal de reprise des lots de fichiers et n’ont pas de reprise persistante après panne.

## Vérifications et limites du lot

**71 tests Rust automatiques** (20 Tauri + 51 core), **42 scénarios UI** à IPC simulé ; trois contrôles historiques optionnels restent ignorés dans la suite générale. Clippy avec avertissements refusés et compilation TypeScript/Vite passent.

Contrôles réels GnuPG :

- toutes les courbes supplémentaires annoncées sur l’hôte : génération, signature/chiffrement et restitution vérifiée ;
- séparation certification/signature/chiffrement/authentification, dates indépendantes et rejet des plans invalides avant création ;
- exports publics et privés de sous-ensembles importés dans des trousseaux vierges, primaire privée inutilisable et autres sous-clés exclues ;
- suppression privée et publique exacte, conservation de la primaire et des autres parties, fichier de keygrip retiré ;
- JPEG ajouté, retrouvé par hash, exporté octet pour octet, révoqué et supprimé, sans perte d’UID texte ;
- exports privés protégés contre les secrets ADSK étrangers ; opérations interdites sur ADSK refusées ;
- erreurs partielles entre certificats publics/privés et refus d’écraser les exports précédents.

Le lot ne couvre pas une édition arbitraire de tous les attributs OpenPGP, RSA 8192/algorithmes historiques supplémentaires, création d’ADSK, opérations sur carte, ni la même gestion avancée dans le moteur rPGP. Les usages déjà présents de confiance et catégories collectives restent disponibles.

## Distribution d’essai Linux

Paquets de développement 0.12.0 générés : `target/debug/bundle/deb/Azrem_0.12.0_amd64.deb`, `target/debug/bundle/rpm/Azrem-0.12.0-1.x86_64.rpm` et `target/debug/bundle/appimage/Azrem_0.12.0_amd64.AppImage`. Le binaire et l’image confirment leur version ; les lancements AppImage portables normal/extraction et après déplacement ont été contrôlés. Voir [LINUX.md](LINUX.md) pour tailles, empreinte et commandes de lancement.
