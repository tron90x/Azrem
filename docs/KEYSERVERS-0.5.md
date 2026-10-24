# Version 0.5 — serveurs de clés OpenPGP

## Parcours

Ouvrir **Serveurs de clés** dans l’espace OpenPGP. L’écran propose `https://keyserver.ubuntu.com`, `https://keys.openpgp.org` ou une adresse personnalisée. L’adresse doit être l’origine seule : schéma, hôte et port éventuel, sans chemin, identifiants, requête ou fragment. `hkps://` correspond à HTTPS ; `hkp://` à HTTP sur le port 11371 par défaut. Les adresses HTTP(S) conservent leurs ports habituels. L’adresse et la recherche restent en mémoire pendant la session ; elles ne sont pas mémorisées au redémarrage.

### Rechercher et importer

1. Saisir au moins trois caractères : nom, courriel ou empreinte.
2. **Rechercher sur le serveur** envoie une requête HKP d’index machine. Aucun import n’est effectué.
3. **Examiner avant importation** télécharge le certificat choisi. GnuPG l’inspecte sans l’importer et calcule sa véritable empreinte primaire.
4. Comparer l’empreinte et l’identité par un canal indépendant, puis **Importer cette empreinte**. Le certificat est téléchargé de nouveau par empreinte complète et revalidé avant fusion dans le trousseau Azrem.

Les résultats du serveur peuvent donner une empreinte complète ou un ID long de 16 chiffres. Les IDs courts sont refusés. Un ID long sert uniquement à l’aperçu ; l’import exige l’empreinte complète calculée. Un téléchargement contenant une autre primaire, plusieurs certificats ou du matériel privé est refusé. Changer l’adresse du serveur ou la recherche efface les anciens résultats et aperçus.

### Publier

Cocher les clés locales souhaitées, puis **Publier les clés publiques sélectionnées**. L’application exporte uniquement leurs parties publiques et poste le champ HKP `keytext`. Cela peut inclure les UID, certifications exportables et révocations ; aucune clé privée ni phrase secrète n’est envoyée. Les certifications locales restent exclues de l’export public normal de GnuPG.

Le rapport indique l’acceptation de la requête HTTP, pas une garantie d’indexation ou de disponibilité mondiale. Chaque serveur applique ses propres règles de filtrage, conservation et vérification des adresses courriel. Cette version ne gère pas l’envoi d’un courriel de validation via l’API VKS spécifique d’un serveur.

### Actualiser

Cocher les clés locales puis **Actualiser les clés sélectionnées**. Chaque téléchargement vise son empreinte primaire exacte. GnuPG fusionne les nouvelles UID, sous-clés, certifications et révocations ; les parties privées et Owner Trust locaux sont conservés. Les groupes et les états d’utilisation sont recalculés après l’opération, notamment lorsqu’une révocation rend un destinataire inutilisable.

Les clés marquées dans **Identités & clés** et la sélection de cet écran sont communes. Maximum : 20 clés par opération. Le traitement est séquentiel ; chaque clé possède un résultat propre. Les réussites restent appliquées si une autre clé échoue. L’interface affiche le rapport complet et signale l’échec partiel. Les compteurs sont ceux de GnuPG : une révocation reçue avec un certificat peut être comptabilisée comme nouvelle signature plutôt que comme certificat de révocation séparé.

## Réseau et limites

- Réseau effectué par Rust avec `reqwest` bloquant dans les tâches d’arrière-plan Tauri ; analyse/import/export cryptographiques par GnuPG. L’écran n’appelle pas directement les serveurs depuis JavaScript.
- Connexion limitée à 5 secondes et requête HTTP à 20 secondes. Les redirections et tentatives automatiques supplémentaires sont désactivées. Les erreurs HTTP/TLS/transport sont remontées, sans repli automatique vers un autre serveur ou vers HTTP.
- TLS est vérifié pour HTTPS/HKPS. HTTP/HKP est non chiffré. Les termes de recherche et les empreintes sont transmis au serveur choisi.
- Index limité à 1 Mio et 100 résultats affichés ; un dépassement du nombre de résultats invite à préciser la recherche. Certificat téléchargé limité à 4 Mio ; réponse de publication à 64 Kio.
- Aucun échange au démarrage, changement de page ou déchiffrement/vérification. Chaque requête résulte d’une action explicite.
- Pas de synchronisation automatique, d’annulation/progression par clé, de WKD, de découverte DNS, de LDAP, de gestion VKS dédiée ou de préférences persistantes pour les serveurs dans ce lot.
- La recherche par nom dépend du serveur. Certains, dont keys.openpgp.org, exigent un courriel exact ou une empreinte et filtrent les UID/certifications disponibles. L’application ne prétend pas restaurer des informations que le serveur ne fournit pas.
- Ces serveurs ne prennent pas en charge les identités PQ au format propre à Azrem.

## Vérifications

Les tests automatiques utilisent un serveur HTTP local, sans publication sur un service public, et de véritables clés GnuPG dans des répertoires temporaires isolés. Ils couvrent : index HKP/UTF-8/encodage, limites et URL, recherche, aperçu sans mutation, import par empreinte, actualisation d’UID et de révocation, conservation du secret et d’Owner Trust, publication publique, refus de substitution et de clé privée, HTTP 404/503, redirection refusée et réponse trop volumineuse.

Les tests d’interface simulent l’IPC : aucune requête implicite, recherche/aperçu/import distincts, contenu serveur échappé, invalidation d’un aperçu après changement de serveur, publication explicite, actualisation avec échec partiel, état local rafraîchi, français/anglais/kabyle et séparation PQ. La suite complète comprend 24 tests Rust et 13 scénarios UI.

Un test manuel supplémentaire a réussi avec le client Rust en HTTPS réel contre keyserver.ubuntu.com : recherche de la clé publique d’archive Ubuntu 2018, téléchargement et calcul de son empreinte par GnuPG, sans import ni publication. Le lancer explicitement :

```bash
cargo test -p azrem-core public_https_index_and_preview --locked -- --ignored
```

Ce contrôle est ignoré dans la suite automatique pour ne pas dépendre du service public. Les politiques d’acceptation des publications et les échanges depuis chaque distribution restent à valider ; aucune clé d’essai n’a été publiée sur un service public.
