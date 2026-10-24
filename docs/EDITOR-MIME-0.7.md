# Version 0.7 — éditeur multi-onglets et PGP/MIME

## Documents indépendants

L’espace de travail propose jusqu’à **16 documents ouverts**, espaces OpenPGP/PQ confondus. Chaque document texte conserve son entrée, résultat, signature détachée, type de signature, destinataires/groupes, signataire attendu et rapport de vérification. Les exports de clés disposent désormais de leur propre résultat et ne remplacent plus celui de l’éditeur.

Les commandes permettent de créer, renommer, dupliquer et fermer un onglet, ouvrir des fichiers texte UTF-8 et exporter entrée/résultat. Une fermeture d’onglet modifié demande confirmation. Les onglets et leurs contenus restent **en mémoire uniquement**, sans sauvegarde automatique ni restauration au redémarrage de l’application ; exporter les contenus à conserver avant de quitter. Les phrases secrètes ne sont pas stockées dans les documents.

Les documents sont séparés par espace : changer OpenPGP/PQ retrouve le dernier document de cet espace, sans effacer ceux de l’autre. Les flèches gauche/droite, Début/Fin naviguent dans la barre d’onglets. Raccourcis dans l’espace de travail : `Ctrl`/`Cmd` + `T` nouveau texte, `W` fermer, `O` ouvrir un texte ou EML selon le document actif, `S` exporter l’entrée texte ou l’EML disponible. Les exports refusent les fichiers déjà existants.

Modifier l’entrée ou la signature d’un document texte invalide son ancien rapport de vérification. Les résultats et rapports des autres documents restent conservés.

## Composer un courriel

Dans l’espace **OpenPGP**, choisir **Nouveau courriel** :

1. Renseigner **De**, **À**, **Objet** et le corps texte.
2. Ajouter les pièces jointes souhaitées. Elles sont lues au moment de préparer l’EML.
3. Sélectionner les clés destinataires/groupes dans le panneau OpenPGP ; pour signer, choisir une clé privée disponible et éventuellement sa phrase secrète, sinon Pinentry.
4. Choisir **Préparer l’EML non chiffré**, **Signer en PGP/MIME**, **Chiffrer en PGP/MIME** ou **Signer et chiffrer en PGP/MIME**.
5. **Exporter l’EML** enregistre exactement le message préparé dans un nouveau fichier.

Les adresses du champ À ne choisissent pas automatiquement les clés. Le titulaire d’une clé et une adresse de courriel restent à vérifier indépendamment. Le changement du corps, des en-têtes, des pièces jointes ou des clés invalide le résultat préparé ; le préparer de nouveau avant export.

La composition génère un corps `text/plain; charset=utf-8`, encodé en base64 avec lignes CRLF. Les pièces jointes sont des parties base64 d’un `multipart/mixed`, avec noms Unicode RFC 2231. Les noms affichés et l’objet utilisent RFC 2047 ; les adresses de boîte restent ASCII. Date, Message-ID et MIME-Version sont générés. Les groupes d’adresses et SMTPUTF8/EAI ne sont pas pris en charge.

## Ouvrir et vérifier un EML reçu

**Ouvrir un EML** crée un nouvel onglet par fichier sélectionné et conserve ses octets d’origine, indépendamment des données affichées. Le message reçu n’est pas modifié par l’éditeur :

- EML non protégé : lecture du texte et des pièces jointes avec indication de contenu non authentifié.
- `multipart/signed` OpenPGP : **Vérifier** analyse la signature ; le corps et les pièces jointes ne sont restitués que si la vérification est acceptée.
- `multipart/encrypted` : **Déchiffrer** restitue le contenu après contrôle du chiffrement, sans annoncer une signature valide. **Déchiffrer + vérifier** exige aussi une signature acceptée et le signataire attendu s’il est choisi.
- Une vérification refusée ne laisse aucun corps/pièce jointe dans la réponse. Le rapport décrit notamment les signatures incorrectes, clés absentes ou signataires non conformes. Une nouvelle tentative efface d’abord l’ancien affichage déchiffré.
- **Exporter l’EML** dans ce lecteur enregistre les octets reçus, pas une reconstruction du message.
- **Copier le contenu dans un nouveau brouillon** copie le contenu restitué et les pièces jointes dans un autre document éditable. L’original et sa signature restent inchangés. Si seul du HTML est disponible, sa source devient du texte de brouillon ; il n’y a pas de conversion en éditeur HTML riche.

Le HTML est présenté uniquement comme **source dans une zone de texte**. Aucun script, image distante ou contenu HTML du message n’est rendu. Les pièces jointes sont exportées une à une, après choix explicite de la destination ; leurs noms ne sont jamais utilisés comme chemins d’extraction automatiques. Les propositions de noms sont normalisées et les sorties existantes refusées.

## Portée de la signature et RFC 3156

Le chiffrement produit un `multipart/encrypted` à deux parties, `protocol="application/pgp-encrypted"`, contrôle `Version: 1` et contenu `application/octet-stream` avec OpenPGP ASCII-armored.

La signature produit un `multipart/signed` à deux parties, `protocol="application/pgp-signature"`, `micalg=pgp-sha256` et signature OpenPGP détachée SHA-256. Le contenu MIME complet, y compris ses en-têtes MIME et pièces jointes encodées, est signé. Signer puis chiffrer compose un `multipart/signed` à l’intérieur du message chiffré (RFC 3156 §6.1). Le lecteur accepte aussi la méthode OpenPGP combinée signature+chiffrement (§6.2).

À la vérification, les octets de la première partie signée sont conservés, sans décodage/résérialisation avant GnuPG. Seules les fins de ligne sont canonicalisées en CRLF. Le CRLF appartenant à la frontière multipart est distingué de celui terminant éventuellement le contenu signé. `micalg` est comparé à l’algorithme de hachage indiqué par GnuPG lorsqu’il est connu.

**De, À et Objet externes ne sont ni chiffrés ni couverts par cette signature du contenu MIME.** Une signature valide n’authentifie donc pas automatiquement ces champs, ni l’identité humaine du titulaire. L’interface le rappelle aussi sur les messages vérifiés. Les en-têtes protégés de type Memory Hole/RFC 9788 ne sont pas implémentés dans ce lot.

Référence : [RFC 3156 — MIME Security with OpenPGP](https://www.rfc-editor.org/rfc/rfc3156), notamment §§3–6.

## Architecture et limites

- `azrem-core/mime` construit les enveloppes, découpe les parties en préservant les octets signés et impose les limites de structure ; `mailparse` décode en-têtes, paramètres, charsets et encodages de transfert des feuilles.
- GnuPG effectue les opérations OpenPGP ; aucune implémentation cryptographique MIME spécifique n’est inventée et aucune clé n’est téléchargée automatiquement.
- Les commandes `mail` Tauri réalisent lecture/écriture, chargement des pièces jointes et résolution des groupes. Les fichiers sont privés et publiés sans écrasement.
- EML traité **en mémoire**, distinct des fichiers en flux 0.6 : 32 Mio d’EML reçu/exporté, 16 Mio d’entité MIME à signer/chiffrer et 16 Mio de contenu décodé cumulé. Base64 et en-têtes consomment une partie du budget : les pièces jointes disponibles avant encodage représentent généralement moins de 12 Mio pour une composition protégée.
- Jusqu’à 32 pièces jointes, 128 parties, profondeur MIME 16, en-têtes 64 Kio par entité. En-têtes MIME structuraux et paramètres dupliqués, multiparts incomplets, protocoles/types de parties incohérents et versions non prises en charge sont refusés.
- Les variantes protégées imbriquées dans des contenus multipart génériques, au-delà des deux enveloppes signées/chiffrées décrites, ne sont pas traitées automatiquement.
- PGP/MIME reste réservé à OpenPGP ; le format PQ Azrem n’est pas un format de courriel PGP/MIME.
- Pas de client SMTP/IMAP, de carnet d’adresses, de réponse/transfert automatisé, de format IM GpgFrontend ou d’éditeur HTML riche dans ce lot.

## Contrôles

La suite 0.7 comporte **36 tests Rust automatiques et 21 scénarios UI** :

- En-têtes Unicode, noms de pièces jointes RFC 2231 et octets binaires inchangés.
- EML signé, absence de clé publique puis import local, altération de contenu, signataire attendu incorrect, `micalg` incohérent.
- Enveloppe reçue construite indépendamment, contenu signé avec/sans CRLF final et EML converti aux fins de ligne LF.
- Signature puis chiffrement imbriqués et méthode combinée ; refus de restituer un message chiffré non signé en mode déchiffrer/vérifier.
- Limites de structure, multipart incomplet, doublons structuraux, injection d’en-tête et nom de pièce jointe contenant un chemin.
- Commandes JSON de composition, sauvegarde/réouverture, déchiffrement vérifié et extraction binaire, sans écrasement.
- UI à IPC simulé : indépendance des onglets et rapports, duplication/fermeture, séparation des modes, brouillons, pièces jointes, export exact et retrait d’un ancien clair après vérification refusée.

Un contrôle supplémentaire, réussi avec le parseur indépendant `email` de Python 3, relit un EML signé généré et vérifie structure, protocole, objet Unicode, nom et contenu binaire de la pièce jointe :

```bash
cargo test -p azrem-core python_email_parser_interoperability --locked -- --ignored
```

Ce test optionnel et le contrôle HTTPS 0.5 sont ignorés dans la suite automatique. Cela ne constitue pas une matrice exhaustive d’échanges avec Thunderbird, KMail, Outlook ou d’autres clients ; celle-ci reste à construire.
