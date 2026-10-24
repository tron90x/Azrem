# Intégration de rPGP dans l’éditeur texte

> Guide du contrat GnuPG/rPGP historique. La [livraison B 0.15](EXTENSIONS-B-0.15.md) étend le choix par document aux fournisseurs SOP publics, avec lien d’identité, sessions, flux et lots.

## Utilisation

1. Dans **Compatible OpenPGP**, ouvrir un onglet texte puis choisir son **Moteur de ce document** : GnuPG (choix initial) ou rPGP.
2. Pour créer/importer une clé rPGP, utiliser **Gérer les clés rPGP**, puis revenir à l’éditeur. **Actualiser les moteurs** recharge le catalogue du profil.
3. Choisir les destinataires pour chiffrer. Le champ signataire sert à signer et à choisir, facultativement, l’empreinte attendue lors de la vérification.
4. Pour déchiffrer, choisir séparément la **clé privée de déchiffrement rPGP**. Pour signer/déchiffrer avec une clé protégée, fournir sa phrase ; elle est effacée du champ après lecture et n’est pas enregistrée dans le document.
5. Les six opérations rPGP sont : chiffrer, déchiffrer, signer en détaché, vérifier une signature détachée, signer/chiffrer, déchiffrer/vérifier. Les résultats et rapports apparaissent dans l’éditeur habituel.

**Exiger des algorithmes PQ** est activé initialement pour rPGP. Sa désactivation est explicite, par document, pour les clés/messages classiques. Les contrôles sont les mêmes que dans l’atelier : [politique PQ et vérification](ENGINES-PQ-0.9.md#politique-pq-et-vérification).

## État par document et routage

Chaque document conserve moteur, exigence PQ, destinataires, signataire, clé privée de déchiffrement, données, résultat, rapport et indicateur PQ. La duplication reprend cet état ; un nouvel onglet part sur GnuPG sans sélection. L’état reste en mémoire, pas de nouvelle persistance de session.

Changer de moteur conserve le texte d’entrée et la signature fournie, et efface résultat, rapport, sélections et indicateur PQ. Le mode de signature repasse en détaché. Les clés ne sont ni copiées ni converties entre les trousseaux. Les groupes et catégories GnuPG ne sont pas proposés avec rPGP.

Le choix rPGP appelle la commande existante `engines/text`, jamais la commande GnuPG `text`. Le choix GnuPG conserve le parcours précédent. Une erreur rPGP ne déclenche aucun repli. Le profil actif fournit le trousseau ; changer de profil ferme/réinitialise les documents et le catalogue.

Avant une nouvelle opération, résultat et rapport précédents sont effacés. Un déchiffrement/vérification ne restitue le clair que si le rapport accepte toutes les signatures et autorise sa restitution. Modifier texte, signature, signataire ou politique PQ invalide le rapport et son indicateur.

## Capacités du premier lot

- Texte UTF-8 en mémoire : contenu jusqu’à 16 Mio, document OpenPGP jusqu’à 32 Mio ; sortie ASCII armor.
- Signature détachée uniquement pour signer/vérifier ; chiffrement signé pris en charge.
- Les contrôles non disponibles ne sont pas proposés : signature claire/intégrée, chiffrement symétrique et groupes.
- L’onglet de fichiers en flux est désactivé pour un document rPGP. Choisir explicitement GnuPG pour ce parcours, ou utiliser les opérations fichier bornées de l’atelier rPGP.
- Les documents PGP/MIME continuent avec GnuPG ; ils n’exposent pas le sélecteur de moteur texte.
- Depuis 0.15, les extensions SOP publiques sont également sélectionnables par document ; consulter le [guide B](EXTENSIONS-B-0.15.md) pour leur périmètre distinct.

## Vérification

Les quatre nouveaux tests Playwright vérifient : isolation des clés et paramètres entre onglets, duplication et routage GnuPG/rPGP ; signature/vérification et invalidation après modification ; effacement du clair après échec ou rejet PQ ; réinitialisation au changement de profil. Ils utilisent un IPC simulé. Les tests Rust existants du moteur et du pont JSON couvrent les vraies opérations cryptographiques.
