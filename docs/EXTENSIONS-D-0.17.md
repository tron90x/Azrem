# Extensions D — modules applicatifs, Azrem 0.17

Cette livraison ajoute une **API Azrem v1 de modules applicatifs**, distincte de SOP et du SDK C/C++/Qt/Lua de GpgFrontend. Un module est un programme externe lancé pour une négociation ou une action ; il retourne des données déclaratives que l’hôte affiche. Le module de référence transforme du texte et présente des résumés de clés publiques.

## Utilisation

1. Ouvrir un document texte dans l’espace OpenPGP.
2. Dans **Moteurs & extensions → Modules applicatifs**, choisir **Sonder un manifeste de module** et sélectionner `packaging/extensions/text-tools/module.json` dans les sources. Python 3 doit être installé sous `/usr/bin/python3` pour cet exemple.
3. Le programme est sondé et enregistré **désactivé**, sans autorisation de contexte. Activer le module puis cocher les données à autoriser et enregistrer les autorisations. Activation et autorisation sont distinctes.
4. Choisir une action dans son menu et remplir les champs. La transformation cible le document texte actif, pas le champ « Données ou message OpenPGP » de l’atelier. L’action de résumé utilise les destinataires cochés dans l’atelier GnuPG/rPGP natif.
5. Exécuter l’action. Progression et annulation utilisent le superviseur des tâches externes. Les résultats ne sont appliqués à aucun document automatiquement.
6. Pour une sortie texte qui le propose, **Remplacer l’entrée du document ciblé** exige le même profil, le même document et la même empreinte SHA-256 d’entrée. Une modification ou une fermeture du document rend le résultat inapplicable. L’application efface les anciens résultats/signatures/verdicts de ce document.
7. **Révoquer et désactiver** retire tous les accès au contexte. Un recontrôle réussi remplace l’identité et retire également activation et autorisations.

L’interface hôte est traduite fr/en/kab. Les libellés fournis par le manifeste et les panneaux restent ceux du module ; l’exemple les fournit en anglais.

## Identité et registre

`application-modules.json` est indépendant du registre SOP et propre à chaque profil. Il utilise `kind: "azrem-application-modules"`, `version: 1`, une révision contrôlée à chaque modification et une publication atomique synchronisée. Au plus 16 modules, registre de 2 Mio maximum. Une simple actualisation de liste ne lance aucun programme.

L’identité lie l’exécutable, les arguments, leurs fichiers absolus réguliers, le manifeste et les fichiers additionnels déclarés : chemins canoniques, SHA-256, tailles et dates de modification. Le manifeste est relu et comparé au snapshot avant exécution. L’identité complète est vérifiée avant/après le processus, et de nouveau avant restitution d’une invocation. Le catalogue utilise seulement les métadonnées pour afficher rapidement les changements.

Cette identité couvre les fichiers attestés, pas toutes les dépendances chargées dynamiquement par un interpréteur. Les fichiers additionnels doivent être réguliers et rester dans le dossier du module après résolution canonique. Un changement impose un recontrôle et une nouvelle activation/autorisation. Le programme et les autorisations ne sont pas restaurés comme code actif par les sauvegardes de clés/profil existantes.

## Manifeste v1

Le fichier JSON UTF-8, de 128 Kio maximum, refuse les champs inconnus. Exemple minimal :

```json
{
  "kind": "azrem-application-module",
  "api_version": 1,
  "id": "example.text",
  "version": "1.0.0",
  "name": "Text example",
  "description": "An explicit text action",
  "program": "/usr/bin/python3",
  "arguments": ["module.py"],
  "files": [],
  "capabilities": ["document_read"],
  "actions": [{
    "id": "inspect",
    "label": "Inspect text",
    "context": "document",
    "requires": ["document_read"],
    "fields": [],
    "allow_apply": false
  }]
}
```

Un programme relatif est résolu depuis le dossier du manifeste. Les arguments relatifs désignant un fichier existant dans ce dossier sont transformés en chemins canoniques absolus ; les autres arguments restent littéraux. Aucun shell n’est utilisé. `files` permet d’attester jusqu’à 16 ressources additionnelles de 16 Mio chacune ; l’exécutable est limité à 256 Mio, les fichiers d’arguments à 16 Mio.

Les identifiants utilisent uniquement lettres/chiffres ASCII, `.`, `_`, `-`. Les actions ont des identifiants uniques, de 64 octets maximum, et un contexte `document`, `keys` ou `global`. `document_read` et `allow_apply` nécessitent un contexte `document`. Chaque module déclare 1 à 16 actions, chacune avec au plus 12 champs :

| Champ | Propriétés, outre `id` et `label` |
| --- | --- |
| `string` | `default` texte, `max_length` en octets UTF-8, au plus 65 536 |
| `integer` | `default`, `min`, `max`, entre −1 000 000 000 et 1 000 000 000 |
| `boolean` | `default` booléen |
| `enum` | `default` et `options: [{value, label}]`, 1 à 32 valeurs uniques |

Les valeurs absentes prennent leur défaut côté Rust. Paramètres inconnus, types incorrects, valeurs hors bornes et défauts invalides sont refusés avant invocation.

## Échange JSONL

Chaque message est un objet JSON terminé par `\n` sur stdin/stdout. stdout est réservé au protocole ; stderr est drainé et borné sans être affiché comme diagnostic brut. Une seule invocation par processus, sans état de service persistant.

L’hôte envoie d’abord :

```json
{"type":"hello","api_versions":[1],"module_id":"example.text"}
```

Le module doit répondre, dans les cinq secondes :

```json
{"type":"hello","api_version":1,"module_id":"example.text","version":"1.0.0","actions":["inspect"]}
```

Version, identifiant et liste ordonnée des actions doivent correspondre au manifeste. Une sonde ferme ensuite stdin et attend une sortie réussie, sans invoquer d’action. Pour une exécution, **aucun paramètre ni contexte n’est envoyé avant une négociation réussie**, puis l’hôte transmet et ferme stdin :

```json
{"type":"invoke","request_id":"invoke","api_version":1,"action":"inspect","parameters":{},"context":{"document":{"id":7,"text":"example"}}}
```

`request_id` est local à ce processus à invocation unique. Le contexte contient seulement les catégories demandées par l’action **et** autorisées pour cette identité :

- `document_read` : `document: {id, text}` ; 2 Mio maximum de texte UTF-8 ; pas de fichier ni d’EML implicite.
- `selection_public` : `selection: [{fingerprint, user_ids, algorithm}]` ; résumés publics résolus côté Rust depuis le trousseau natif explicitement choisi. Au plus 128 clés. `user_ids` contient ici le libellé représentatif de la clé ; ce n’est pas l’export complet du certificat. L’algorithme GnuPG de ce résumé est actuellement vide.
- `profile_info` : `profile: {id, name}` ; identifiant opaque du profil. `name` est actuellement vide. Aucun chemin de profil n’est transmis.

Clés privées, phrases, chemins de données et verdicts de confiance/vérification ne font pas partie de cette API. Les métadonnées internes de ciblage du résultat restent dans l’hôte. Le profil de l’invocation est contrôlé sous le verrou d’accès aux profils ; les tâches ne peuvent pas écrire dans un profil basculé entre-temps.

Le module peut envoyer des événements de progression puis exactement un résultat ou une erreur :

```json
{"type":"progress","request_id":"invoke","phase":"processing","done":1,"total":1}
{"type":"result","request_id":"invoke","output":{"panels":[{"type":"text","title":"Summary","text":"example","apply_input":false}]}}
```

Alternative terminale : `{"type":"error","request_id":"invoke","code":"unsupported_content"}`. Le code est un identifiant borné, jamais un message libre contenant le document. Les erreurs de contrat utilisent des codes tels que `negotiation_failed`, `malformed_event`, `permission_denied`, `invalid_progress`, `missing_result` ou `module_changed` sous le préfixe `module API:` ; les erreurs du superviseur gardent leur présentation existante.

Une progression impose `0 ≤ done ≤ total`, `1 ≤ total ≤ 10¹²`, phase identifiante de 48 octets maximum ; pour une même phase consécutive, total constant et progression non décroissante. Limite de 4 096 événements, ligne de 2 Mio, stdout cumulé de 8 Mio et stderr de 1 Mio. La requête sérialisée d’invocation est limitée à 2 Mio + 128 Kio, donc les maxima individuels de texte/champs ne sont pas tous cumulables.

## Panneaux et publication

- `text` : `title`, `text`, `apply_input` facultatif (défaut faux). Texte de 512 Kio maximum. `apply_input: true` exige `allow_apply` dans l’action.
- `table` : `title`, `columns: [texte]`, `rows: [[texte]]`. De 1 à 8 colonnes, au plus 200 lignes, cellules de 2 048 octets ; les lignes ont exactement le nombre de colonnes déclaré.
- Au plus 8 panneaux et 1 Mio de contenu texte cumulé. Les champs inconnus sont refusés. HTML, JavaScript, URL d’images et widgets arbitraires n’appartiennent pas au contrat : titres, libellés, cellules et texte sont échappés par l’hôte.

Une sortie terminale n’est publiée qu’après fermeture correcte des flux et sortie réussie du processus. JSON tronqué/malformé, événements après le terminal, mauvais identifiants, sortie non nulle, dépassement ou annulation invalident le résultat. Un résultat de module ne reçoit aucun badge de validation cryptographique.

Les résultats/formulaires restent en mémoire ; les sessions ne les restaurent pas comme validations ou autorisations. Un rechargement de la WebView peut se rattacher à la tâche encore active, sans la relancer. La reprise automatique de processus après arrêt complet de l’application n’est pas fournie.

## Exécution, annulation et périmètre

Le superviseur Unix partage le pompage non bloquant et le nettoyage des groupes de processus avec les fournisseurs SOP. Le délai total est configurable de 5 à 600 secondes, 120 secondes par défaut ; la négociation reste bornée à 5 secondes. L’annulation termine le groupe de processus, sans message coopératif `cancel` v1. Une fermeture native attend la fin du nettoyage.

Le processus reçoit un environnement réduit : PATH système, locale C.UTF-8, HOME/GNUPGHOME/TMPDIR dans un dossier temporaire et répertoire courant temporaire. **Il conserve les droits système de l’utilisateur ; les permissions ci-dessus contrôlent les transmissions du protocole, pas ses accès directs au système ou au réseau.** Ce n’est pas un confinement.

Installation de paquets, signatures/chaînes de mise à jour, rollback, confinement système, adaptateurs des six modules amont et compatibilité ABI GpgFrontend restent du travail de l’étape E. Aucun des modules amont ne devient chargeable grâce à cette API.

## Vérification 0.17

- **99 tests Rust automatiques** (31 bureau + 68 core), trois contrôles historiques optionnels ignorés : négociation invalide, absence de transmission avant accord, permissions, contexte filtré, formulaires, identité modifiée, révisions/profils, erreurs JSON/progression/double résultat/crash, limites des panneaux, annulation silencieuse et module réel Python.
- **62 tests Playwright** avec IPC simulé : nouveaux formulaires typés, activation/permissions distinctes, contenus HTML échappés, application explicite, refus de cible modifiée et recontrôle révoquant les accès.
- `cargo clippy --workspace --all-targets -- -D warnings`, format Rust et compilation TypeScript/Vite contrôlés.
- `scripts/check-application-modules-native.py` : binaire réel puis AppImage en extraction, formulaire Python, transmission du document, résultat appliqué explicitement, révocation au recontrôle, géométrie, coffre, fermeture et restauration. Aucun profil personnel n’est utilisé.

Reproduire le contrôle natif :

```bash
cargo build -p azrem-core --example application_module_fixture --locked
python3 scripts/check-application-modules-native.py target/debug/azrem
python3 scripts/check-application-modules-native.py target/debug/bundle/appimage/Azrem_0.17.0_amd64.AppImage --extract
```

Les paquets sont des compilations de développement dépouillées de leurs symboles, non signées. FUSE reste refusé dans l’environnement de contrôle ; seule l’extraction AppImage est validée ici. Les résultats de tests établissent ce périmètre, pas la parité complète avec GpgFrontend.
