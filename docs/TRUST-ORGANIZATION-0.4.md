# Version 0.4 — confiance, certifications et organisation

## Owner Trust et certifications OpenPGP

Dans **Identités & clés**, sélectionner un certificat pour ouvrir **Confiance et certifications**. Owner Trust représente la confiance accordée au titulaire pour certifier d’autres clés : non définie, aucune, marginale, complète ou ultime. La décision est enregistrée dans le trousseau GnuPG Azrem et la base de confiance est recalculée. Les clés marquées peuvent recevoir la même décision en une opération. Dans **Organisation**, modifier un groupe donne également accès à cette action pour tous ses membres résolus.

Owner Trust, validité du certificat et validité cryptographique d’une signature sont distincts. Le chiffrement continue d’utiliser `--trust-model always` pour les destinataires explicitement choisis : cette version n’ajoute pas de politique de blocage du chiffrement fondée sur la toile de confiance.

Pour certifier une UID tierce :

1. Sélectionner le certificat cible puis son UID exacte.
2. Choisir une **primaire privée locale** de certification différente de la cible.
3. Choisir une certification **locale non exportable** ou **exportable**, le niveau déclaré 0–3 et sa durée.
4. Saisir éventuellement la phrase secrète du certificateur ; sinon GnuPG utilise Pinentry.
5. Lancer la certification après comparaison indépendante de l’identité et de l’empreinte.

Le backend résout l’UID par son hash puis transmet son libellé exact à GnuPG ; des libellés actifs identiques sont refusés comme ambigus. Les certifications sur carte et l’auto-certification ne sont pas couvertes par ce panneau. Une certification ne vérifie pas automatiquement l’identité d’une personne. La révocation d’une certification exige la confirmation du panneau de gestion et vise l’UID et le certificateur sélectionnés.

**Vérifier les certifications d’UID** exécute `--check-sigs`. Les fiches distinguent signature valide, incorrecte, clé publique manquante, erreur de vérification, révocation et expiration. Une simple consultation ne revendique pas cette vérification. Les révocations sont listées séparément des certifications devenues révoquées. Aucun téléchargement de clé n’est effectué.

## Groupes de destinataires

La page **Organisation**, dans l’espace OpenPGP, permet de créer, modifier et supprimer des groupes : nom, courriel/commentaire descriptifs, clés destinataires et groupes imbriqués. Ces descriptions ne deviennent pas des UID OpenPGP.

- Les cycles sont refusés ; l’imbrication est limitée à 32 niveaux.
- Une référence manquante ou une clé devenue inutilisable rend le groupe entier indisponible. Supprimer un sous-groupe conserve sa référence dans les parents pour permettre une réparation explicite.
- L’éditeur conserve les membres absents afin de les retirer consciemment.
- Dans l’espace de messages, sélectionner des clés et/ou groupes ; le résumé conserve les groupes sélectionnés même lorsqu’un filtre les masque, affiche les empreintes résolues et déduplique les clés communes.
- Au chiffrement texte ou fichier, avec ou sans signature, le backend relit les groupes et revalide tous les destinataires. Un groupe indisponible provoque un refus ; aucun chiffrement partiel silencieux n’est réalisé.
- Les groupes ne sont pas disponibles en PQ, qui reste mono-destinataire.

## Catégories, recherche et marquage

Les catégories sont nommées, colorées, réordonnables et séparées entre OpenPGP et PQ. Leur suppression ne supprime aucune clé. Les clés marquées peuvent être ajoutées/retirées d’une catégorie ; le marquage reste conservé lorsqu’un filtre masque une clé.

La recherche couvre le nom, les UID textuelles, le courriel, l’ID et l’empreinte, y compris les empreintes espacées. Filtres : clés publiques/avec partie privée, expiration sous 30 jours, expirées, révoquées, désactivées, primaire privée absente, groupes et catégories personnalisées ; filtre Owner Trust en OpenPGP. Tri par nom, empreinte, création ou expiration, dans les deux sens. `Ctrl+F`/`Cmd+F` cible la recherche et `Échap` l’efface. Les filtres et sélections sont propres à la session et réinitialisés au changement de mode.

## Stockage et limites

`organization.json`, dans le répertoire applicatif, contient le schéma `azrem-organization` version 1. Le fichier est **non chiffré** : noms, descriptions, appartenances et empreintes sont des métadonnées privées par permissions de fichiers, pas un coffre applicatif chiffré. Sauvegarder ce fichier avec le trousseau si l’organisation doit être restaurée ; les exports de clés seuls ne l’emportent pas.

Les écritures utilisent un verrou, une révision optimiste, un temporaire privé, synchronisation et remplacement atomique. Un fichier corrompu ou de version inconnue est refusé et préservé. Limites : fichier 1 Mio, 128 groupes et 128 catégories, 256 membres directs par groupe, 1024 destinataires distincts par opération. Le stockage ne crée ni profils multiples, ni synchronisation réseau, ni format de groupe interopérable avec GpgFrontend.

## Contrôles

- Tests réels GnuPG : niveaux Owner Trust, validation des cibles avant mutation, certifications locales absentes de l’export normal, exportables présentes, UID ciblée, clé du certificateur absente puis disponible, révocation ciblée.
- Tests d’organisation : persistance, groupes imbriqués, cycles, profondeur, références cassées, révisions périmées, catégories séparées/réordonnées, données corrompues préservées.
- Test du pont Rust : chiffrement signé d’un fichier pour un groupe, déchiffrement/vérification, persistance après réouverture, confiance du groupe et refus après suppression d’un membre.
- Scénarios UI à IPC simulé : recherche multi-UID/empreinte espacée, sélection conservée malgré les filtres, groupe supprimé sélectionné refusé, marquage/actions collectives, catégories par mode et certification avec ses propres paramètres.

Ce lot ne couvre pas la visualisation graphique d’une chaîne de confiance, les serveurs de clés, la certification sur carte ou la parité globale avec GpgFrontend.
