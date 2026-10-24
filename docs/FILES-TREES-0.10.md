# 0.10 — Dossiers, archives et reprise de lots après panne

## Parcours dans l’interface

Dans l’éditeur GnuPG, onglet **Fichiers** :

1. Sélectionner l’opération cryptographique et les clés comme pour les lots ordinaires.
2. **Ajouter un dossier récursivement** affiche ses fichiers dans la file. Le nom du dossier sélectionné préfixe les chemins relatifs : `Projet/a/document.txt` et `Projet/b/document.txt` restent distincts.
3. Choisir un dossier de sortie extérieur aux dossiers sources, puis lancer le lot. Les sous-dossiers, y compris les dossiers vides, sont créés dans cette destination. Les suffixes d’opération existants sont conservés (`.gpg`, `.asc`, `.decrypted`, etc.).
4. Pour une vérification détachée, associer explicitement une signature à chaque fichier ; les signatures ne sont pas recherchées automatiquement.

Les dossiers récursifs alimentent les mêmes flux GnuPG et lots PQ Azrem que les fichiers individuels. La limite de lot reste **256 fichiers** ; la limite mémoire PQ Azrem reste **16 Mio par fichier**. Les onglets rPGP gardent leur périmètre texte ; les archives ne routent pas les flux vers rPGP.

Le parcours de dossier crypto exige au moins un fichier régulier. Pour un dossier entièrement vide ou contenant plus de 256 fichiers, utiliser une archive.

## Archives TAR et TAR.GZ

Deux nouvelles opérations, dans l’espace OpenPGP :

- **Créer une archive TAR / TAR.GZ** : ajouter un dossier, choisir une destination, activer/désactiver gzip. Le dossier racine, les fichiers, sous-dossiers et dossiers vides sont inclus. Un dossier par archive ; plusieurs dossiers peuvent former un lot de plusieurs archives.
- **Extraire une archive TAR / TAR.GZ** : ajouter les archives comme fichiers sources. Chaque extraction prépare une nouvelle arborescence privée puis publie un nouveau dossier, par exemple `archive.tar.gz.extracted`. Le format gzip est détecté par sa signature binaire.

Une archive est **non chiffrée et non authentifiée**. Les sélections de clés ne sont pas transmises à ces tâches. Pour protéger un dossier : créer l’archive, puis chiffrer/signer le fichier obtenu avec le parcours ordinaire. Pour recevoir : déchiffrer/vérifier le fichier protégé, puis extraire son archive.

Format TAR avec fichiers réguliers, dossiers et noms longs GNU bornés. Pas de ZIP, de liens symboliques/durs, de périphériques, de FIFOs ni de métadonnées PAX. La structure et les octets sont préservés ; les droits, propriétaires, dates, ACL et attributs d’origine ne sont pas restaurés. Fichiers privés `0600`, nouveaux dossiers `0700` sous Unix.

### Limites et publication

- Au plus **10 000 entrées**, métadonnées GNU comprises pour les archives ; **16 Gio** de données régulières par arborescence/archive et à l’extraction.
- Chemins relatifs UTF-8, profondeur au plus **64**, longueur au plus **4096 octets**. Chemins absolus, composants `..`, antislashs et `:` refusés.
- Traversée bornée, ordre déterministe ; liens et fichiers spéciaux refusés, sans suivi. Aucune extraction partielle publiée en cas d’entrée invalide, collision de chemins, doublon, dépassement, erreur de checksum gzip ou annulation.
- Création en flux TAR/gzip ; extraction avec tampons de 64 Kio. Les entêtes, données et trailer gzip sont consommés avant publication.
- Les sorties existantes ne sont jamais remplacées. L’extraction utilise une publication atomique de dossier sans écrasement par `renameat2(RENAME_NOREPLACE)` sur Linux. Les fichiers/dossiers et le parent de publication sont synchronisés.
- Les dossiers de sortie d’un lot récursif sont préparés avant son lancement ; ils peuvent rester vides si une validation ultérieure échoue. L’atomicité porte sur chaque fichier et chaque arborescence extraite, pas sur le lot entier.

## Journal persistant et reprise

Chaque profil conserve le **dernier lot** dans `file-job.json`, privé, borné à 8 Mio, écrit par remplacement atomique et synchronisé. Un nouveau lot remplace ce journal.

Le journal contient paramètres, destinataires figés, chemins absolus, empreintes SHA-256 des sources/signatures et des sorties préparées, états et identités des temporaires. **Aucun mot de passe, clé privée ni contenu en clair n’y est enregistré.** Les chemins et empreintes sont toutefois des métadonnées lisibles par l’utilisateur propriétaire du profil.

Au redémarrage, le lot interrompu est affiché, sans exécution automatique. **Contrôler et reprendre le lot** :

1. Nettoie les temporaires privés enregistrés, en contrôlant leur emplacement et leur identité Unix (périphérique/inode). Un temporaire peut contenir du clair jusqu’à ce nettoyage ; il reste privé et n’est pas une sortie acceptée.
2. Contrôle intégralement les empreintes des sources et signatures. Une modification ou absence refuse la reprise et nécessite un nouveau lot.
3. Vérifie les sorties déjà présentes contre leurs empreintes enregistrées. Une sortie différente ou sans preuve enregistrée n’est jamais écrasée.
4. Conserve les résultats correspondants, et recommence les éléments restants depuis le début du fichier ou de l’archive. **Pas de reprise au milieu d’un flux OpenPGP/TAR.** Une sortie manquante peut être recalculée.
5. Demande à nouveau la phrase si nécessaire. Pour les opérations PQ Azrem privées, déverrouiller la clé du profil ; aucun déverrouillage n’est restauré.

L’empreinte d’une sortie est journalisée **avant** sa publication. Cela couvre aussi la panne entre publication et enregistrement de l’état « terminé ». L’état final du lot devient visible après synchronisation du journal final.

Les groupes sont résolus en empreintes au lancement afin que la reprise conserve les destinataires initiaux. Les opérations restantes passent à nouveau par les contrôles du moteur : journal de progression et empreintes ne remplacent pas la vérification cryptographique. Les anciens rapports de signature ne sont pas réaffichés comme validations actuelles après un redémarrage ; les vérifications sans sortie sont réexécutées si leur lot est repris.

Le journal est propre au profil et utilise les chemins d’origine ; il ne remappe pas les sources/destinations déplacées. Il ne fait pas partie des sauvegardes de clés `.azbackup`. Il reprend des lots de fichiers/archives, pas les brouillons de l’éditeur, sauvegardes de profils ou opérations réseau.

## Vérifications

- **55 tests Rust automatiques** (16 Tauri + 39 core), 3 contrôles optionnels ignorés ; **34 scénarios UI** à IPC simulé.
- Dossier récursif réellement chiffré avec GnuPG, binaire déchiffré identique, dossier vide conservé ; destination dans la source et liens refusés.
- TAR et TAR.GZ : octets, noms UTF-8/longs GNU, dossiers vides, non-écrasement ; traversée de chemins, liens, dépassement de taille et corruption du trailer gzip refusés sans publication.
- Un processus Rust de travail est réellement tué par `SIGKILL` avant publication : reprise dans un nouveau gestionnaire, conservation du résultat précédent, nettoyage du temporaire, rejet des sources/sorties modifiées et achèvement du reste.
- Panne entre publication et checkpoint simulée : adoption uniquement si l’empreinte correspond, sans réécrire les sorties.
- Clippy avec avertissements refusés, formatage Rust et compilation TypeScript/Vite contrôlés.
