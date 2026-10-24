# Version 0.6 — fichiers en flux et par lots

## Utilisation

Dans **Espace de travail → Fichiers** :

1. Choisir l’opération et, selon le cas, les destinataires/groupes, le signataire ou le signataire attendu. Les options OpenPGP règlent le type de signature et la sortie ASCII/binaire.
2. **Ajouter des fichiers** ouvre une sélection multiple. Maximum : 256 fichiers réguliers. La liste permet d’en retirer ou de la vider.
3. Choisir le dossier de sortie pour proposer un nom à chaque résultat. **Modifier la destination** permet d’ajuster un fichier individuellement. Changer le dossier ou les options de format régénère les destinations proposées ; ajouter des fichiers conserve les destinations des lignes déjà présentes.
4. Pour une vérification détachée, **Choisir la signature associée** pour chaque fichier. Il n’y a pas d’association implicite fondée sur l’ordre des fichiers. La vérification seule ne crée aucun fichier de destination.
5. Saisir éventuellement la phrase secrète OpenPGP, puis **Démarrer le lot**. En PQ, déverrouiller d’abord l’identité privée si l’opération l’exige.
6. Le suivi affiche les octets lus/produits, la phase du fichier courant, le nombre de fichiers traités et les résultats individuels. **Annuler le lot** arrête le fichier courant et les suivants ; les résultats déjà terminés restent conservés.

Les fichiers sont traités successivement. Un échec ou une vérification non validée ne bloque pas les fichiers suivants ; l’annulation termine le lot. Les destinations existantes et les collisions entre destinations sont refusées lors du contrôle initial, avant le traitement. Une collision créée ensuite est également refusée lors de la publication, sans écrasement. Les sous-répertoires de destination doivent déjà exister.

## Flux OpenPGP

Chiffrement, chiffrement signé, symétrique AES-256, déchiffrement, déchiffrement/vérification, signature et vérification utilisent GnuPG via des flux bornés. Les fichiers OpenPGP ne sont plus soumis aux limites applicatives de 16/32 Mio des opérations en mémoire. Les capacités de GnuPG, du système de fichiers et l’espace disque disponible continuent de s’appliquer. L’éditeur texte, les imports de clés et le format PQ v1 gardent leurs limites propres.

- Lecture source et écriture de sortie par blocs de 64 Kio, sans charger le contenu complet dans Rust ou le frontend.
- Stdin/stdout/stderr de GnuPG drainés simultanément ; diagnostics capturés limités à 64 Kio, statuts machine séparés et lus avec une limite de 2 Mio.
- Phrases secrètes facultatives sur stdin en loopback, jamais dans les arguments ni les rapports ; sinon Pinentry. Aucun téléchargement automatique de clé pendant la vérification.
- Signatures en clair : validation UTF-8 incrémentale, y compris les caractères coupés entre deux blocs.
- Les groupes sont relus et les destinataires revalidés pour chaque fichier.
- Une modification de la taille ou de la date de modification de la source pendant sa lecture fait refuser la publication. Éviter de modifier un fichier pendant son traitement.

Les octets lus mesurent la consommation de la source, **pas la fin de la cryptographie**. La lecture peut atteindre 100 % alors que GnuPG ou la publication est encore en cours. Les phases « traitement / finalisation » et « publication » rendent cette distinction visible ; aucune durée restante n’est inventée.

## Publication et vérification

Chaque sortie est préparée dans un fichier temporaire privé (`0600` sous Unix) du dossier de destination, synchronisée puis publiée atomiquement sans écrasement. Les erreurs et annulations suppriment le temporaire du fichier courant.

Le déchiffrement en flux peut donc écrire du **clair dans ce temporaire privé**, avant sa publication. Il ne s’agit pas d’un coffre chiffré ni d’un effacement sécurisé des blocs disque. Le chemin final n’est créé qu’après les contrôles requis :

- **Déchiffrer** exige la réussite de GnuPG et de ses contrôles d’intégrité, sans annoncer une validation de signature.
- **Déchiffrer + vérifier** exige également toutes les signatures valides, non expirées/révoquées et conformes au signataire attendu lorsqu’il est choisi. Sinon le rapport reste disponible, le temporaire est supprimé et la destination reste absente.
- **Vérifier** utilise `--verify`, consomme le fichier et sa signature éventuelle, produit un rapport sans restituer ni publier de contenu.
- Les rapports de chaque fichier possèdent leur propre zone de détail ; une signature valide n’est pas présentée comme une preuve automatique d’identité.

## Annulation et gestion des tâches

Une seule tâche fichiers est active par processus Azrem. Les opérations cryptographiques restent sérialisées avec les autres opérations du trousseau ; le suivi et l’annulation disposent d’un chemin IPC qui contourne ce verrou.

L’annulation est vérifiée entre les blocs et pendant l’attente de GnuPG. Le processus GnuPG du fichier est arrêté et récollecté, les flux sont fermés et le temporaire est supprimé. L’agent GnuPG partagé n’est pas tué. Un verrou de publication arbitre la course entre publication et annulation : un résultat dont la publication avait déjà terminé est conservé et déclaré terminé ; une annulation prise en compte avant publication empêche cette dernière.

L’interface interroge le suivi environ toutes les 250 ms. Une interruption du suivi déclenche de nouvelles tentatives et laisse l’annulation disponible. Recharger la WebView reprend le suivi de la tâche du processus, sans la relancer. Fermer normalement la fenêtre pendant un lot demande son annulation et attend sa fin avant fermeture. Les tâches et leurs rapports ne constituent pas un journal persistant : ils sont perdus au redémarrage du processus. Un arrêt brutal du processus ou du système peut laisser des temporaires ; la reprise après panne n’est pas implémentée.

## PQ et périmètre restant

Le format PQ Azrem v1 reste mono-destinataire, traité en mémoire et limité à 16 Mio de contenu par fichier (32 Mio de document). Les lots et rapports sont communs avec OpenPGP. L’annulation PQ est coopérative avant/après les étapes cryptographiques et pendant la publication ; elle n’interrompt pas une fonction native ML-KEM/ML-DSA déjà en cours. Une sortie annulée n’est pas publiée.

Ce lot sélectionne des **fichiers réguliers**, pas des dossiers récursifs. Archives de répertoires, parcours récursif avec conservation de l’arborescence, parallélisme des fichiers, reprise après panne et nouveau format PQ en flux restent à suivre.

## Vérifications

- Tests GnuPG réels : chiffrement signé/déchiffrement vérifié d’un fichier de 24 Mio, comparaison bloc à bloc du contenu, refus d’un autre signataire et d’un chiffrement corrompu, refus d’écrasement.
- Signatures détachées/intégrées/en clair, vérification sans sortie, UTF-8 coupé entre blocs, refus du binaire en signature claire.
- Annulation en cours de traitement, juste avant publication et avant démarrage ; absence de destination et nettoyage des temporaires.
- Gestionnaire de lots : succès/échec/succès, clair non vérifié retenu, annulation pendant l’attente du verrou, refus d’une deuxième tâche active, préservation du premier résultat et annulation des suivants, collisions et signature manquante.
- UI à IPC simulé : sélection multiple/destinations, progression, annulation, rapports de vérification par fichier, association explicite des signatures et reprise du suivi.

La suite complète 0.6 comporte **30 tests Rust automatiques et 17 scénarios UI** ; le contrôle HTTPS public optionnel du lot 0.5 reste ignoré dans la suite automatique. Les tests ne constituent pas un benchmark de fichiers de plusieurs gigaoctets ni une validation multi-OS.
