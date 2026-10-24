# Profils cryptographiques : recommandations actuelles et horizon 2031

Évaluation documentaire du **15 octobre 2026**, avec un horizon de planification jusqu’au **15 octobre 2031**. Elle porte sur les algorithmes et jeux de paramètres proposés à la génération, et ne constitue pas une certification de l’application ou de ses bibliothèques.

**Extension 0.12 :** le catalogue de génération GnuPG ajoute les familles 448, NIST, Brainpool et secp256k1 si annoncées par le moteur ; voir [KEYS-ADVANCED-0.12.md](KEYS-ADVANCED-0.12.md). Leur fonctionnement est contrôlé avec GnuPG 2.4.4/libgcrypt 1.10.3. Ces options sont classiques ; la taille de la courbe n’est pas une garantie du niveau de toute opération, qui dépend aussi des hachages, formats et clients. RSA 4096 reste le choix simple initial. L’évaluation initiale ci-dessous décrit ses profils d’origine.

## Références et conclusion

La [NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final), tableaux 2 et 4, rattache RSA 3072 au niveau de sécurité classique de **128 bits** et projette l’utilisation des niveaux 128, 192 et 256 bits en 2031 et au-delà. Le niveau 112 bits — notamment RSA 2048 — n’est pas retenu dans Azrem pour générer de nouvelles clés à cet horizon.

Tous les choix actuellement proposés peuvent être conservés selon les hypothèses précisées ci-dessous. Les valeurs par défaut sont RSA 4096 dans l’espace OpenPGP et ML-KEM-1024 + ML-DSA-87 dans l’espace PQ.

| Profil proposé | Niveau et référence | Interprétation pour l’horizon 2031 |
| --- | --- | --- |
| RSA 3072 | 128 bits classiques, SP 800-57 tableau 2 | Taille cohérente avec le seuil classique projeté après 2030 |
| RSA 4096, par défaut OpenPGP | Marge supérieure à RSA 3072 ; ne pas l’assimiler à 192 ou 256 bits | Choix classique avec marge, toujours vulnérable à Shor |
| Ed25519 / cv25519 | Environ 128 bits classiques, [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html), [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html) | Choix moderne pour l’interop OpenPGP ; pas une affirmation de conformité stricte de X25519 au catalogue NIST |
| ML-KEM-768 + ML-DSA-65 | Catégorie NIST 3, FIPS 203 / 204 | Jeux de paramètres normalisés post-quantiques conservés comme alternative |
| ML-KEM-1024 + ML-DSA-87, par défaut PQ | Catégorie NIST 5, FIPS 203 / 204 | Plus grands jeux de paramètres proposés, à privilégier pour une conservation longue dans le mode PQ |

La RFC 7748 indique explicitement que Curve25519 est légèrement en dessous d’un niveau mathématique strict de 128 bits, tout en la plaçant au niveau conventionnel **~128 bits**. Il serait donc incorrect de présenter sa courbe de 255 bits comme une clé de sécurité de 255 bits, ou comme une équivalence réglementaire automatique à toutes les courbes NIST.

Les catégories PQ sont des objectifs de résistance définis dans les standards, pas la taille du fichier de clé. La catégorie 3 se compare à la recherche exhaustive d’une clé AES-192 et la catégorie 5 à celle d’une clé AES-256 selon le cadre NIST ; cela ne signifie pas que l’application entière offre une résistance de 192/256 bits dans tous ses usages. La dérivation, l’authentification, les mots de passe et la composition applicative ont leurs propres limites.

## Cinq ans : objectif documenté, pas garantie immuable

Les publications fournissent des recommandations et des projections, pas une garantie qu’aucune avancée cryptanalytique ou vulnérabilité d’implémentation ne surviendra avant 2031. L’état de la sécurité doit être réévalué au moins annuellement, lors des mises à jour des bibliothèques et lors d’une modification importante des recommandations ou errata.

RSA et ECC ne sont pas post-quantiques, quelle que soit leur taille proposée. Le [NIST recommande de commencer la transition PQ dès maintenant](https://www.nist.gov/cybersecurity-and-privacy/what-post-quantum-cryptography), notamment pour les données susceptibles d’être collectées aujourd’hui et déchiffrées plus tard. [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/ipd) est un **projet de plan de transition**, pas une date certaine d’apparition d’un ordinateur quantique cryptographiquement pertinent.

Les clés OpenPGP créées dans Azrem ont une validité initiale d’**un an** : leur cryptopériode est distincte de cet horizon de dimensionnement de cinq ans. La version 0.3 permet de modifier l’expiration et de gérer les révocations dans le panneau du certificat.

## Standards des primitives et état de l’application

- [FIPS 203 : ML-KEM](https://csrc.nist.gov/pubs/fips/203/final), publié le 13 août 2024 ; consulter ses errata et mises à jour.
- [FIPS 204 : ML-DSA](https://csrc.nist.gov/pubs/fips/204/final), publié le 13 août 2024 ; consulter ses errata et mises à jour.
- GnuPG et les bibliothèques PQ réalisent les primitives. La génération accepte uniquement les identifiants explicites `rsa3072`, `rsa4096`, `curve25519`, `mlkem768_mldsa65` et `mlkem1024_mldsa87` dans leurs modes respectifs. Aucun champ libre ne permet de demander RSA 1024/2048 ou une variante arbitraire.
- Le format PQ Azrem est encore expérimental et n’a pas été audité indépendamment. Des primitives normalisées ne rendent pas automatiquement le conteneur conforme à OpenPGP RFC 9980 ni le logiciel certifié FIPS 140.
- Les tests vérifient les tailles effectivement générées, le déchiffrement, les signatures, le coffre et le refus des suites modifiées. Ils ne prouvent pas la résistance à toutes les attaques.

Voir également [architecture et format](ARCHITECTURE.md).
