# Tutoriel `azrem-cli` — Ligne de commande, scripts PQ v2 et signature Git

`azrem-cli` est l’interface en ligne de commande officielle d’**Azrem**. Elle réutilise directement les **profils**, le **trousseau OpenPGP isolé** et les **identités Post-Quantiques (AZREM PQ v2)** créés dans l’application de bureau, sans aucun serveur externe ni télémétrie.

---

## 1. Compiler et installer `azrem-cli`

Depuis la racine du dépôt Azrem :

```bash
# Compiler le binaire optimisé (release)
cargo build --release -p azrem-cli

# L’installer dans votre PATH utilisateur (~/.local/bin)
install -Dm755 target/release/azrem-cli ~/.local/bin/azrem-cli

# Vérifier que la commande fonctionne
azrem-cli --version
azrem-cli --help
```

> **Astuce :** si `~/.local/bin` n’est pas encore dans votre `PATH`, ajoutez `export PATH="$HOME/.local/bin:$PATH"` à votre `~/.bashrc` ou `~/.zshrc`.

---

## 2. Profils et clés : les bases

Par défaut, `azrem-cli` ouvre le **profil actif** d’Azrem dans `~/.local/share/azrem` (ou `$AZREM_DATA_DIR`).

### Lister vos profils
```bash
azrem-cli profiles
azrem-cli --json profiles
```

### Lister vos clés (OpenPGP et Post-Quantiques)
```bash
# Toutes les clés du profil actif
azrem-cli keys

# Uniquement OpenPGP ou uniquement Post-Quantique (PQ)
azrem-cli keys --openpgp
azrem-cli keys --pq

# Cibler un profil précis (par nom ou par identifiant)
azrem-cli --profile "Travail" keys

# Sortie JSON exploitable avec jq
azrem-cli --json keys --pq | jq '.[].fingerprint'
```

---

## 3. Signer automatiquement vos commits et tags Git

### Comment ça fonctionne ?
Azrem isole ses clés OpenPGP dans son propre dossier `gnupg/` (distinct de `~/.gnupg`).
La commande `azrem-cli git setup` :
1. génère un petit wrapper exécutable (`~/.local/share/azrem/bin/azrem-git-gpg`, permissions `0700`) qui appelle `azrem-cli git-gpg` avec le bon `GNUPGHOME` ;
2. configure Git (`gpg.format`, `gpg.program`, `user.signingkey`, `commit.gpgsign`, `tag.gpgsign`).

### Étape 1 — Configurer Git

Pour **un seul dépôt** (recommandé pour tester) :
```bash
cd /chemin/vers/mon-depot
azrem-cli git setup --local
```

Pour **tous vos dépôts** (`--global`), en précisant éventuellement une clé ou un profil :
```bash
azrem-cli --profile "Default" git setup --global --key <EMPREINTE_OPENPGP>
```

### Étape 2 — Vérifier la configuration
```bash
azrem-cli git status
```
Vous devez voir `Key in profile: yes` et le chemin vers `azrem-git-gpg`.

### Étape 3 — Signer et vérifier un commit ou un tag
```bash
# Commit signé automatiquement (Pinentry vous demande votre phrase secrète si nécessaire)
git commit -m "Ma contribution signée avec Azrem"

# Vérifier la signature cryptographique du dernier commit
git verify-commit HEAD
git log --show-signature -1

# Créer et vérifier un tag signé
git tag -s v1.0.0 -m "Version 1.0.0"
git verify-tag v1.0.0
```

### Étape 4 — Obtenir le badge « Verified » sur GitHub / GitLab
Exportez votre clé publique depuis l’interface Azrem (*Identités & clés → Exporter la clé publique*), puis collez-la dans **Settings → SSH and GPG keys → New GPG key** sur GitHub ou GitLab.

### Utilisation en CI/CD sans interface graphique
Si vous signez un commit dans un environnement headless (sans Pinentry), fournissez le chemin d’un fichier temporaire en mode `0600` via `AZREM_PASSPHRASE_FILE` :
```bash
AZREM_PASSPHRASE_FILE=/run/secrets/gpg_pass git commit -S -m "Release automatisée"
```

---

## 4. Chiffrement et signature Post-Quantique (AZREM PQ v2)

Les opérations `azrem-cli pq` utilisent le format **AZREM PQ v2** (`ML-KEM-1024 / ML-DSA-87` ou `ML-KEM-768 / ML-DSA-65`) avec support **multi-destinataires** et **fichiers en flux (`--stream`)**.

### Chiffrer un message texte (un ou plusieurs destinataires)
```bash
# Via pipe stdin -> stdout
echo "Message confidentiel" | azrem-cli pq encrypt -r <FP_ALICE> -r <FP_BOB> > message.azenc

# Via fichiers d’entrée et de sortie
azrem-cli pq encrypt -r <FP_ALICE> -r <FP_BOB> -i note.txt -o note.azenc
```

### Déchiffrer un message texte
> **Sécurité :** `azrem-cli` n’accepte jamais une phrase secrète en argument de commande (pour éviter qu’elle n’apparaisse dans `ps` ou l’historique shell). Utilisez une variable d’environnement (`AZREM_PASSPHRASE` ou `--passphrase-env`) ou un fichier protégé (`--passphrase-file`).

```bash
# Avec une variable d’environnement
read -rsp "Phrase secrète PQ : " AZREM_PASSPHRASE && echo
export AZREM_PASSPHRASE
azrem-cli pq decrypt -k <FP_BOB> -i note.azenc -o note.clair.txt
unset AZREM_PASSPHRASE

# Ou depuis un fichier de secret (permissions 0600)
azrem-cli pq decrypt -k <FP_BOB> --passphrase-file ~/.config/azrem-pass -i note.azenc
```

### Chiffrer et déchiffrer de gros fichiers en flux (`--stream`)
Le mode `--stream` chiffre par blocs authentifiés (idéal pour les archives `.tar.gz`, vidéos ou sauvegardes volumineuses sans charger tout le fichier en RAM) :

```bash
# Chiffrement streaming multi-destinataires
azrem-cli pq encrypt --stream \
  -r <FP_ALICE> -r <FP_BOB> \
  -i archive.tar.gz \
  -o archive.tar.gz.azpq

# Déchiffrement streaming
azrem-cli pq decrypt --stream \
  -k <FP_ALICE> \
  --passphrase-file /run/secrets/pq_pass \
  -i archive.tar.gz.azpq \
  -o archive.restored.tar.gz
```

### Signer et vérifier en Post-Quantique (`ML-DSA`)
```bash
# Créer une signature détachée
azrem-cli pq sign \
  -k <FP_ALICE> \
  --passphrase-file /run/secrets/pq_pass \
  -i release.tar.gz \
  -o release.tar.gz.azsig

# Vérifier la signature (code retour 0 = valide, 1 = invalide)
azrem-cli pq verify -k <FP_ALICE> -s release.tar.gz.azsig -i release.tar.gz

# Version JSON pour les scripts CI
azrem-cli --json pq verify -k <FP_ALICE> -s release.tar.gz.azsig -i release.tar.gz
```

---

## 5. Opérations OpenPGP en ligne de commande

Vous pouvez aussi chiffrer, déchiffrer, signer et vérifier en **OpenPGP standard** avec le trousseau isolé de votre profil Azrem :

```bash
# Chiffrer
azrem-cli pgp encrypt -r <FP_DEST> -i secret.txt -o secret.txt.asc

# Déchiffrer
azrem-cli pgp decrypt --passphrase-file /run/secrets/pgp_pass -i secret.txt.asc -o secret.txt

# Signer (signature détachée ASCII)
azrem-cli pgp sign -k <FP_MOI> --passphrase-file /run/secrets/pgp_pass -i document.pdf -o document.pdf.asc

# Vérifier
azrem-cli pgp verify -s document.pdf.asc -i document.pdf
```

---

## 6. Exemple de script : sauvegarde quotidienne chiffrée en PQ v2

```bash
#!/usr/bin/env bash
set -euo pipefail

DEST="/mnt/backup/docs-$(date +%F).tar.gz.azpq"
RECIPIENT="VOTRE_EMPREINTE_PQ_ICI"

tar -czf /tmp/docs-backup.tar.gz "$HOME/Documents"
azrem-cli --profile "Default" pq encrypt --stream \
  -r "$RECIPIENT" \
  -i /tmp/docs-backup.tar.gz \
  -o "$DEST"
rm -f /tmp/docs-backup.tar.gz

echo "Sauvegarde post-quantique créée : $DEST"
```

---

## 7. Dépannage rapide

| Symptôme | Solution |
| --- | --- |
| `profile not found` | Vérifiez les noms/IDs disponibles avec `azrem-cli profiles`. |
| `no OpenPGP private signing key found` | Créez ou importez d’abord une clé privée OpenPGP dans **Azrem → Identités & clés**. |
| `git commit` échoue dans un terminal SSH | Exportez `export GPG_TTY=$(tty)` avant de commiter afin que Pinentry puisse s’afficher dans le terminal. |
| `passphrase required` | Définissez `AZREM_PASSPHRASE` ou passez `--passphrase-file <CHEMIN>` (`chmod 600`). |
