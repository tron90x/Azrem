# Extensions — référence et matrice de la livraison A

Référence hôte : GpgFrontend **2.2.3**, `f7fd6c66656d7f0e879f6a5702f007c14aa60ad7`.
Référence modules : `0cddf993b303216d452cc9c9a9ebdb452b59f86e`.
Revue de sources et de manifestes ; les modules graphiques amont ne sont pas exécutés dans cet audit.

## Contrats amont examinés

- [Sous-modules de l’hôte](https://github.com/saturneric/GpgFrontend/blob/f7fd6c66656d7f0e879f6a5702f007c14aa60ad7/.gitmodules).
- [GFModule.h](https://github.com/saturneric/GpgFrontend/blob/f7fd6c66656d7f0e879f6a5702f007c14aa60ad7/src/module_runtime/include/GFModule.h) : point d’entrée C `GFModuleGetApi`, négociation ABI, hooks activation/désactivation/unload, commandes et événements, contexte SDK explicite, widgets natifs et actions Lua.
- [GFModuleRuntimeBoot.cpp](https://github.com/saturneric/GpgFrontend/blob/f7fd6c66656d7f0e879f6a5702f007c14aa60ad7/src/module_runtime/GFModuleRuntimeBoot.cpp) : tables extensibles par `struct_size`, capacités accordées par l’hôte, métadonnées de bootstrap vérifiées.
- [Liste de construction des modules](https://github.com/saturneric/GpgFrontend-Modules/blob/0cddf993b303216d452cc9c9a9ebdb452b59f86e/src/CMakeLists.txt), et `module.json` de chacun des six modules ci-dessous. `m_ver_check`/`m_gpg_info` sont exclus de l’édition Xcode sandbox citée par ce CMake.

## Matrice fonctionnelle

| Module amont / manifeste sous `src/` | Capacités déclarées | État Azrem / voie de réalisation | Acceptation requise |
| --- | --- | --- | --- |
| `m_key_server_sync` 2.0.0 | gpg, réseau, stockage, UI et UI personnalisée ; recherche/publication/actualisation et événements de demande de clé | HKP/HKPS déjà natif dans Azrem ; publication conditionnelle, autres services et événements à compléter hors A | Matrice de requêtes/réponses et erreurs, aucune publication privée |
| `m_email` 2.0.0 | gpg, réseau, stockage, UI ; opérations courriel, nouveau message et contrôleur IMAP | EML/PGP-MIME déjà natifs ; comptes, IMAP/SMTP et widgets exigent une intégration applicative distincte de SOP | Corpus MIME + tests de protocoles/comptes et annulation |
| `m_pgp_inspect` 1.0.0 | éditeur, pgp, UI ; `open_inspector` | Inspecteur de paquets à réaliser ; API applicative/parseur, pas un simple moteur SOP | Paquets classiques/PQ, troncatures et limites de ressources |
| `m_im` 1.0.0 | éditeur, gpg, stockage, UI ; encode/decode/encrypt/encrypt_sign | Transport v3 déjà natif dans Azrem ; équivalence d’interface/configuration partielle | Vecteurs amont, limites et parcours IM documentés en 0.11 |
| `m_ver_check` 2.0.0 | réseau, stockage, UI ; `APPLICATION_LOADED`, recherche de nouvelle version | Gestion de versions/mises à jour à développer indépendamment de SOP | Métadonnées authentifiées, réseau explicite et erreurs |
| `m_gpg_info` 2.0.0 | gpg, processus, stockage, UI ; affichage d’informations GnuPG | Informations GnuPG partielles ; A améliore les diagnostics SOP, pas tous les écrans GnuPG amont | Inventaire local reproductible, résultats bornés |
| Runtime / manifeste signé / SDK C, C++, Qt et Lua | capacités, événements, commandes, traductions, stockage et cycle de vie | API de modules applicatifs future ; aucune compatibilité ABI binaire annoncée par A | Module de référence et tests de contrat avant revendication |

Les noms, versions et capacités de la table sont ceux des manifestes figés, pas une déduction à partir des noms des répertoires. Aucun des six modules ne devient compatible par l’ajout d’un fournisseur SOP.

## Livraison A — critères de sortie

1. Registre par profil lisant les anciens fournisseurs, sans exécution au démarrage.
2. Version annoncée distincte des capacités détectées par sondes et des essais cryptographiques validés.
3. Empreinte de l’exécutable et des fichiers absolus d’arguments initiaux contrôlée avant exécution ; changement visible et recontrôle explicite.
4. Diagnostic classique local : chiffrement externe/déchiffrement natif, signature native/vérification externe, refus d’une altération. Aucun secret transmis au fournisseur.
5. Supervision Unix bornée, annulation et nettoyage des descendants sans attente indéfinie sur leurs pipes.
6. Tâches de fond, navigation disponible, états/progression technique, fermeture et changements de profil coordonnés.
7. Rapports exportables sans texte traité, clés privées, phrases ni stderr brut du fournisseur ; tests Rust/UI et contrôle natif de la distribution.

Cette table conserve le périmètre historique de l’audit A. Depuis, [B](EXTENSIONS-B-0.15.md) a livré les documents/flux, [C](EXTENSIONS-C-0.16.md) les opérations privées autorisées, [D](EXTENSIONS-D-0.17.md) l’API déclarative et [E](EXTENSIONS-E-0.18.md) les paquets signés, éditeurs par profil, mises à jour explicites, rollback, confinement et six adaptateurs indépendants. La [matrice E](EXTENSIONS-E-0.18.md#six-adaptateurs-indépendants) précise le sous-ensemble validé pour chacun des rôles ; elle ne transforme pas ces adaptateurs en équivalents complets des modules amont. Aucune compatibilité ABI binaire Qt/C++/Lua n’est annoncée.
