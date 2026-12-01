import { keyFr, keyEn, keyKab } from "./key-i18n";
import { organizationFr, organizationEn, organizationKab } from "./organization-i18n";
import { keyserverFr, keyserverEn, keyserverKab } from "./keyserver-i18n";
import { smartcardFr, smartcardEn, smartcardKab } from "./smartcard-i18n";
import { shamirFr, shamirEn, shamirKab } from "./shamir-i18n";
import { onboardingFr, onboardingEn, onboardingKab } from "./onboarding-i18n";
import { syncFr, syncEn, syncKab } from "./sync-i18n";
import { filesFr, filesEn, filesKab } from "./files-i18n";
import { editorFr, editorEn, editorKab } from "./editor-i18n";
import { workspaceFr, workspaceEn, workspaceKab } from "./workspace-i18n";
import { enginesFr, enginesEn, enginesKab } from "./engines-i18n";
import { editorEngineFr, editorEngineEn, editorEngineKab } from "./editor-engine-i18n";
import { treesFr, treesEn, treesKab } from "./tree-i18n";
import { mailAdvancedFr, mailAdvancedEn, mailAdvancedKab } from "./mail-advanced-i18n";
import { advancedKeysFr, advancedKeysEn, advancedKeysKab } from "./advanced-keys-i18n";
import { profilesLiveFr, profilesLiveEn, profilesLiveKab } from "./profiles-live-i18n";
import {appearanceFr,appearanceEn,appearanceKab} from "./appearance-i18n";
import {kabyleTerminology} from "./kabyle-terminology";
import {browserFr,browserEn,browserKab} from "./browser-i18n";

export type Language = "fr" | "en" | "kab";

const fr = {
  ...browserFr,
  ...appearanceFr,
  ...keyFr,
  ...organizationFr,
  ...keyserverFr,
  ...smartcardFr,
  ...shamirFr,
  ...onboardingFr,
  ...syncFr,
  ...filesFr,
  ...editorFr,
  ...workspaceFr,
  ...enginesFr,
  ...editorEngineFr,
  ...treesFr,
  ...mailAdvancedFr,
  ...advancedKeysFr,
  ...profilesLiveFr,
  tagline: "Vos clés. Vos messages. Votre langue.", workspace: "Espace de travail", identities: "Identités & clés",
  roadmap: "Le projet", local: "LOCAL · SANS TÉLÉMÉTRIE", language: "Langue", preview: "Aperçu navigateur : les opérations cryptographiques nécessitent l’application de bureau.",
  classic: "Compatible OpenPGP", pqMode: "Post-quantique", classicHint: "Le standard ouvert, avec GnuPG.", pqHint: "Un espace distinct, avec ML-KEM et ML-DSA.",
  workspaceTitle: "Un espace pour vos échanges privés", workspaceHint: "Choisissez vos clés, puis chiffrez ou signez un texte ou un fichier.",
  pqNotice: "Format Azrem PQ v2 · multi-destinataires (1–64) et chiffrement de fichiers en flux · ML-KEM-1024 / ML-DSA-87 ou ML-KEM-768 / ML-DSA-65 (rétrocompatible v1) · utilisez l’atelier Moteurs pour OpenPGP RFC 9980.",
  pgpNotice: "Trousseau Azrem isolé · RSA ou Ed25519 / cv25519 · vérifiez l’empreinte de vos correspondants avant de chiffrer.",
  recipients: "Destinataires", noKeys: "Aucune clé. Créez ou importez une identité dans « Identités & clés ».",
  signer: "Clé de signature / vérification", choose: "Choisir une clé", input: "Entrée", output: "Résultat", signature: "Signature détachée",
  inputHint: "Votre texte, ou un message chiffré à déchiffrer…", signatureHint: "Collez ici la signature à vérifier avec le texte original.",
  encrypt: "Chiffrer", decrypt: "Déchiffrer", sign: "Signer", verify: "Vérifier", text: "Texte", files: "Fichiers",
  filesHint: "Fichiers binaires jusqu’à 16 Mio. La destination doit être un nouveau fichier.", fileAction: "Opération", runFile: "Choisir et traiter un fichier",
  useOutput: "Utiliser comme entrée", clear: "Effacer les textes", saveOutput: "Enregistrer le résultat", saveHint: "Exporter via une opération fichier pour les contenus binaires.",
  keysTitle: "Vos identités, sous votre contrôle", keysHint: "Une empreinte identifie une clé. Une clé privée reste protégée par votre phrase secrète.",
  create: "Créer une identité", name: "Nom de l’identité", email: "Adresse courriel", password: "Phrase secrète", confirm: "Confirmer la phrase secrète", passwordHint: "Au moins 12 caractères. Conservez-la pour retrouver votre clé privée.",
  generate: "Créer les clés", importTitle: "Importer une clé", importHint: "Clé publique ou privée OpenPGP ASCII ou binaire (fichier), identité publique PQ ou clé privée PQ chiffrée.", importKey: "Importer le texte", importFile: "Importer un fichier",
  collection: "Trousseau", publicKey: "Publique", privateKey: "Privée disponible", exportKey: "Exporter la clé publique", backupKey: "Sauvegarder la clé privée chiffrée", exportSave: "Exporter dans un fichier",
  unlock: "Déverrouiller", lock: "Verrouiller la session PQ", locked: "Session PQ verrouillée", unlocked: "Clé PQ déverrouillée en mémoire", selectKey: "Clé sélectionnée", refresh: "Actualiser",
  busy: "Opération en cours…", ready: "Prêt", done: "Opération terminée", valid: "Signature cryptographiquement valide. Empreinte :", saved: "Fichier créé :", error: "L’opération a échoué", mismatch: "Les phrases secrètes ne correspondent pas.",
  requiredPassword: "Utilisez une phrase secrète d’au moins 12 caractères.", selectRecipient: "Sélectionnez un destinataire.", selectSigner: "Choisissez une clé de signature ou de vérification.", desktopNeeded: "Ouvrez Azrem dans l’application de bureau.",
  projectTitle: "Azrem, notre propre implémentation", projectHint: "Une application indépendante. Le kabyle dès le départ. Deux espaces cryptographiques clairement identifiés.",
  milestone1: "0.3 · Cycle de vie des clés", milestone1Text: "Détails des certificats, UID, expiration, sous-clés, révocation, suppression et changement de phrase secrète, en trois langues.",
  milestone2: "Ensuite · Confiance et organisation", milestone2Text: "Owner Trust, certifications, groupes, catégories, recherche, serveurs, cartes à puce, profils, lots et mode portable.",
  milestone3: "Interop · RFC 9980", milestone3Text: "L’extension OpenPGP post-quantique est publiée. Sa compatibilité sera ajoutée avec un moteur dédié et les vecteurs du standard.",
  translationNote: "Taqbaylit : première traduction en alphabet latin, à relire avec des locuteurs.", docs: "Architecture et matrice de fonctionnalités : dossier docs/ du projet.",
  trustNote: "Une signature valide prouve l’usage de la clé ; l’identité de la personne se confirme par son empreinte.",
  keyProfile: "Type et taille des clés", defaultProfile: "par défaut", keyParameters: "Paramètres des clés", signingKey: "Clé de signature", encryptionKey: "Clé de chiffrement", publicSize: "clé publique", bytes: "octets",
  sizeExplanation: "RSA 3072 : niveau classique de 128 bits ; RSA 4096 par défaut : marge supplémentaire. Ed25519/cv25519 : courbes fixes de 255 bits, niveau classique d’environ 128 bits. Les longueurs ne se comparent pas directement entre algorithmes. Validité à la création : 1 an, modifiable ensuite.",
  pqSizeExplanation: "Par défaut : X25519+FrodoKEM-1344-SHAKE (réseau non structuré recommandé ANSSI/BSI) + SLH-DSA-SHA2-256f (FIPS 205 hachage pur), catégorie NIST 5, sans dépendance aux réseaux structurés. Des profils HQC-256 (codes correcteurs) et ML-KEM/ML-DSA (messages plus compacts) sont également proposés. Chiffrement du contenu : clé symétrique 256 bits.",
  securityHorizon: "Horizon 2031 : choix évalués selon les recommandations disponibles en octobre 2026, à réexaminer avec les mises à jour. RSA et ECC ne résistent pas à un ordinateur quantique suffisamment puissant. Pour une conservation longue, privilégiez le profil PQ maximal. Il s’agit d’un objectif de sécurité, pas d’une garantie de cinq ans ni d’une certification de l’application.",
  encrypt_sign: "Chiffrer + signer", decrypt_verify: "Déchiffrer + vérifier", encrypt_symmetric: "Chiffrer par phrase secrète",
  pgpOptions: "Options OpenPGP", armorOutput: "Sorties de fichiers en ASCII (.asc)", signatureType: "Type de signature", detached: "Détachée", embedded: "Intégrée", clearSignature: "En clair (texte UTF-8)", extraSigners: "Co-signataires supplémentaires (multi-signatures)",
  passwordOptional: "Phrase secrète OpenPGP (facultative, sinon Pinentry)", symmetricConfirm: "Confirmation pour le chiffrement symétrique", symmetricPasswordHint: "Le chiffrement symétrique demande ici une phrase d’au moins 12 caractères et sa confirmation. Les textes sont toujours exportés en ASCII.",
  verifyMessageHint: "Placez le message signé intégré ou en clair dans Entrée, puis vérifiez-le.", expectedSigner: "Clé de signature / signataire attendu (facultatif pour vérifier)", privateSignerRequired: "Choisissez une clé privée de signature disponible.",
  exportPrivate: "Exporter la clé privée OpenPGP", exportMode: "Contenu de l’export privé", exportFull: "Complet", exportMinimal: "Minimal (certifications essentielles)", keyArmor: "Exporter les fichiers de clés en ASCII", importPassword: "Phrase secrète de la clé importée (facultative, sinon Pinentry)",
  importSummary: "Import : clés ajoutées / inchangées / privées ajoutées", verificationTitle: "Rapport de vérification", signatureValid: "Signature valide", signatureInvalid: "Signature incorrecte", signatureMissingKey: "Clé publique manquante", signatureError: "Signature non vérifiable", noSignatures: "Aucune signature détectée.",
  unverified: "Vérification non validée", contentWithheld: "Aucun contenu n’a été publié : toutes les signatures doivent être valides et le signataire attendu doit correspondre.", expectedMismatch: "La signature ne correspond pas au signataire attendu.",
  signingFingerprint: "Empreinte de signature", primaryFingerprint: "Empreinte du certificat", createdAt: "Création de la signature", expiresAt: "Expiration de la signature", publicAlgorithm: "Algorithme de clé", hashAlgorithm: "Algorithme de hachage", ownerTrust: "Confiance GnuPG",
  trustUndefined: "Non définie", trustNever: "Aucune", trustMarginal: "Marginale", trustFully: "Complète", trustUltimate: "Ultime", keyExpired: "Clé expirée", keyRevoked: "Clé révoquée", signatureExpired: "Signature expirée",
};

export type Messages = { [K in keyof typeof fr]: string };
const en: Messages = {
  ...browserEn,
  ...appearanceEn,
  ...keyEn,
  ...organizationEn,
  ...keyserverEn,
  ...smartcardEn,
  ...shamirEn,
  ...onboardingEn,
  ...syncEn,
  ...filesEn,
  ...editorEn,
  ...workspaceEn,
  ...enginesEn,
  ...editorEngineEn,
  ...treesEn,
  ...mailAdvancedEn,
  ...advancedKeysEn,
  ...profilesLiveEn,
  tagline: "Your keys. Your messages. Your language.", workspace: "Workspace", identities: "Identities & keys", roadmap: "The project", local: "LOCAL · NO TELEMETRY", language: "Language",
  preview: "Browser preview: cryptographic operations require the desktop application.", classic: "OpenPGP compatible", pqMode: "Post-quantum", classicHint: "The open standard, with GnuPG.", pqHint: "A distinct workspace, with ML-KEM and ML-DSA.",
  workspaceTitle: "A space for your private exchanges", workspaceHint: "Select your keys, then encrypt or sign a text or file.", pqNotice: "Azrem PQ v2 format · multi-recipient (1–64) and streaming file encryption · ML-KEM-1024 / ML-DSA-87 or ML-KEM-768 / ML-DSA-65 (v1 compatible) · use the Engines workspace for PQ OpenPGP.",
  pgpNotice: "Isolated Azrem keyring · RSA or Ed25519 / cv25519 · check your correspondents’ fingerprints before encrypting.", recipients: "Recipients", noKeys: "No keys yet. Create or import an identity in “Identities & keys”.", signer: "Signing / verification key", choose: "Choose a key", input: "Input", output: "Result", signature: "Detached signature",
  inputHint: "Your text, or an encrypted message to decrypt…", signatureHint: "Paste the signature here to verify against the original text.", encrypt: "Encrypt", decrypt: "Decrypt", sign: "Sign", verify: "Verify", text: "Text", files: "Files", filesHint: "Binary files up to 16 MiB. The destination must be a new file.", fileAction: "Operation", runFile: "Select and process a file",
  useOutput: "Use as input", clear: "Clear texts", saveOutput: "Save result", saveHint: "Use file operations to export binary content.", keysTitle: "Your identities, under your control", keysHint: "A fingerprint identifies a key. A private key stays protected by your passphrase.", create: "Create an identity", name: "Identity name", email: "Email address", password: "Passphrase", confirm: "Confirm passphrase", passwordHint: "At least 12 characters. Keep it to recover your private key.", generate: "Create keys",
  importTitle: "Import a key", importHint: "Public or private OpenPGP key in ASCII or binary (file), public PQ identity, or encrypted PQ private key.", importKey: "Import text", importFile: "Import a file", collection: "Keyring", publicKey: "Public", privateKey: "Private available", exportKey: "Export public key", backupKey: "Back up encrypted private key", exportSave: "Export to a file", unlock: "Unlock", lock: "Lock PQ session", locked: "PQ session locked", unlocked: "PQ key unlocked in memory", selectKey: "Selected key", refresh: "Refresh",
  busy: "Working…", ready: "Ready", done: "Operation completed", valid: "Cryptographically valid signature. Fingerprint:", saved: "File created:", error: "Operation failed", mismatch: "The passphrases do not match.", requiredPassword: "Use a passphrase of at least 12 characters.", selectRecipient: "Select a recipient.", selectSigner: "Choose a signing or verification key.", desktopNeeded: "Open Azrem in the desktop application.",
  projectTitle: "Azrem, our own implementation", projectHint: "An independent application. Kabyle from day one. Two clearly identified cryptographic workspaces.", milestone1: "0.3 · Key lifecycle", milestone1Text: "Certificate details, user IDs, expiry, subkeys, revocation, deletion and passphrase changes in three languages.", milestone2: "Next · Trust and organization", milestone2Text: "Owner Trust, certifications, groups, categories, search, servers, smart cards, profiles, batches and portable mode.", milestone3: "Interop · RFC 9980", milestone3Text: "The post-quantum OpenPGP extension is published. Compatibility will be added with a dedicated engine and standard test vectors.", translationNote: "Taqbaylit: initial Latin-script translation, to be reviewed with native speakers.", docs: "Architecture and feature matrix: the project’s docs/ directory.", trustNote: "A valid signature proves use of the key; confirm a person’s identity through their fingerprint.",
  keyProfile: "Key type and size", defaultProfile: "default", keyParameters: "Key parameters", signingKey: "Signing key", encryptionKey: "Encryption key", publicSize: "public key", bytes: "bytes",
  sizeExplanation: "RSA 3072: 128-bit classical security level; default RSA 4096: additional margin. Ed25519/cv25519: fixed 255-bit curves, approximately 128-bit classical security. Key lengths are not directly comparable across algorithms. Initial validity: 1 year, editable afterwards.",
  pqSizeExplanation: "Default: X25519+FrodoKEM-1344-SHAKE (unstructured lattice recommended by ANSSI/BSI) + SLH-DSA-SHA2-256f (FIPS 205 pure hash-based), NIST category 5, avoiding structured lattices. Code-based HQC-256 and compact ML-KEM/ML-DSA profiles are also available. Content encryption uses a 256-bit symmetric key.",
  securityHorizon: "2031 planning horizon: choices assessed against guidance available in October 2026, to be reviewed as updates arrive. RSA and ECC do not resist a sufficiently powerful quantum computer. For long-term storage, prefer the maximum PQ profile. This is a security target, not a five-year guarantee or application certification.",
  encrypt_sign: "Encrypt + sign", decrypt_verify: "Decrypt + verify", encrypt_symmetric: "Encrypt with passphrase",
  pgpOptions: "OpenPGP options", armorOutput: "ASCII file output (.asc)", signatureType: "Signature type", detached: "Detached", embedded: "Embedded", clearSignature: "Cleartext (UTF-8 text)", extraSigners: "Additional co-signers (multi-signature)",
  passwordOptional: "OpenPGP passphrase (optional, otherwise Pinentry)", symmetricConfirm: "Confirmation for symmetric encryption", symmetricPasswordHint: "Symmetric encryption needs a passphrase of at least 12 characters and confirmation here. Text output is always ASCII.",
  verifyMessageHint: "Place the embedded or clearsigned message in Input, then verify it.", expectedSigner: "Signing key / expected signer (optional for verification)", privateSignerRequired: "Choose an available private signing key.",
  exportPrivate: "Export OpenPGP private key", exportMode: "Private export content", exportFull: "Full", exportMinimal: "Minimal (essential certifications)", keyArmor: "Export key files as ASCII", importPassword: "Imported key passphrase (optional, otherwise Pinentry)",
  importSummary: "Import: keys added / unchanged / private keys added", verificationTitle: "Verification report", signatureValid: "Valid signature", signatureInvalid: "Incorrect signature", signatureMissingKey: "Public key missing", signatureError: "Cannot verify signature", noSignatures: "No signature found.",
  unverified: "Verification not accepted", contentWithheld: "No content was published: all signatures must be valid and the expected signer must match.", expectedMismatch: "The signature does not match the expected signer.",
  signingFingerprint: "Signing fingerprint", primaryFingerprint: "Certificate fingerprint", createdAt: "Signature created", expiresAt: "Signature expires", publicAlgorithm: "Key algorithm", hashAlgorithm: "Hash algorithm", ownerTrust: "GnuPG trust",
  trustUndefined: "Undefined", trustNever: "None", trustMarginal: "Marginal", trustFully: "Full", trustUltimate: "Ultimate", keyExpired: "Key expired", keyRevoked: "Key revoked", signatureExpired: "Signature expired",
};

const kab: Messages = {
  ...browserKab,
  ...appearanceKab,
  ...keyKab,
  ...organizationKab,
  ...keyserverKab,
  ...smartcardKab,
  ...shamirKab,
  ...onboardingKab,
  ...syncKab,
  ...filesKab,
  ...editorKab,
  ...workspaceKab,
  ...enginesKab,
  ...editorEngineKab,
  ...treesKab,
  ...mailAdvancedKab,
  ...advancedKeysKab,
  ...profilesLiveKab,
  tagline: "Tisura-k. Iznan-k. Tutlayt-ik.", workspace: "Amḍiq n umahil", identities: "Tamagit d tisura", roadmap: "Asenfar", local: "DEG USILKIM · ULAC AḌFAR", language: "Tutlayt",
  preview: "Taskant deg yiminig : awgelhen yesra asnas n tnarit.", classic: "OpenPGP yemṣadan", pqMode: "Deffir n kwantum", classicHint: "Alugen yeldin, s GnuPG.", pqHint: "Amḍiq iman-is, s ML-KEM d ML-DSA.",
  workspaceTitle: "Tallunt n yiznan s wudem n tbaḍnit", workspaceHint: "Fren tisura-k, syin wgelhen neɣ zmel aḍris neɣ afaylu.", pqNotice: "Amasal Azrem PQ v2 · aṭas n yinermasen (1–64) d uwgelhen n yifuyla s uzrig · ML-KEM-1024 / ML-DSA-87 neɣ ML-KEM-768 / ML-DSA-65 (yemṣada d v1) · seqdec tallunt n yimseddayen i OpenPGP PQ.", pgpNotice: "Tisura n Azrem iman-nsent · RSA neɣ Ed25519 / cv25519 · selken adriz n tisura n yimdanen send awgelhen.", recipients: "Inermasen", noKeys: "Ulac tisura. Rnu neɣ kter tamagit deg « Tamagit d tisura ».", signer: "Tasarut n uzmul / uselken", choose: "Fren tasarut", input: "Anekcum", output: "Agmuḍ", signature: "Azmul iman-is",
  inputHint: "Aḍris-ik, neɣ izen s uwgelhen…", signatureHint: "Senṭeḍ azmul dagi i uselken d uḍris aẓayan.", encrypt: "Wgelhen", decrypt: "Kkes awgelhen", sign: "Zmel", verify: "Selken", text: "Aḍris", files: "Ifuyla", filesHint: "Ifuyla alamma 16 Mio. Agmuḍ yesra afaylu amaynut.", fileAction: "Tamhelt", runFile: "Fren afaylu u sekker tamhelt",
  useOutput: "Err-it d anekcum", clear: "Sfeḍ iḍrisen", saveOutput: "Sekles agmuḍ", saveHint: "Seqdec timhal n yifuyla i usifeḍ n yigburen imisinen.", keysTitle: "Tamagit-ik, ddaw usenqed-ik", keysHint: "Adriz yeskanay tasarut. Tasarut tusligt tettwaḥrez s tefyirt-ik tuffirt.", create: "Rnu tamagit", name: "Isem n tmagit", email: "Tansa n imayl", password: "Tafyirt tuffirt", confirm: "Sentem tafyirt tuffirt", passwordHint: "Ma drus 12 n yisekkilen. Ḥrez-itt i tririt n tsarut tusligt.", generate: "Rnu tisura",
  importTitle: "Kter tasarut", importHint: "Tasarut OpenPGP tazayazt neɣ tusligt s ASCII neɣ amisin (afaylu), tamagit PQ tazayazt neɣ tasarut PQ tusligt s uwgelhen.", importKey: "Kter aḍris", importFile: "Kter afaylu", collection: "Agraw n tisura", publicKey: "Tazayazt", privateKey: "Tusligt tella", exportKey: "Sifeḍ tasarut tazayazt", backupKey: "Sekles tasarut tusligt s uwgelhen", exportSave: "Sifeḍ ɣer ufaylu", unlock: "Ldi", lock: "Mdel tiɣimit PQ", locked: "Tiɣimit PQ temdel", unlocked: "Tasarut PQ teldi deg tkatut", selectKey: "Tasarut yettwafernen", refresh: "Smiren",
  busy: "Tamhelt la tetteddu…", ready: "Yewjed", done: "Tamhelt tfukk", valid: "Azmul iṣeḥ s uwgelhen. Adriz:", saved: "Afaylu yettwarna:", error: "Tamhelt ur teddi ara", mismatch: "Tifyar tuffirin ur mṣadant ara.", requiredPassword: "Seqdec tafyirt tuffirt s 12 n yisekkilen neɣ ugar.", selectRecipient: "Fren anermas.", selectSigner: "Fren tasarut n uzmul neɣ uselken.", desktopNeeded: "Ldi Azrem deg usnas n tnarit.",
  projectTitle: "Azrem, asnas nneɣ", projectHint: "Asnas iman-is. Taqbaylit seg tazwara. Sin yimḍiqen n uwgelhen yettwafernen.", milestone1: "0.3 · Tudert n tisura", milestone1Text: "Talqayt n yiselkinen, timagitin UID, taggara, tisura tirnawin, abtal, tukksa d ubeddel n tefyirt tuffirt s kraḍ n tutlayin.", milestone2: "Syin · Laman d usuddes", milestone2Text: "Owner Trust, iselkinen, igrawen, taggayin, anadi, iqeddacen, tikarḍiwin, imaɣnuyen, ifuyla s ugraw d uskar aziraz.", milestone3: "Amṣada · RFC 9980", milestone3Text: "Asiɣzef OpenPGP deffir n kwantum yeffeɣ-d. Amṣada ad ternu s umsedday d yisefka n usekyed n ulugen.", translationNote: "Taqbaylit : tasuqilt tamezwarut s yisekkilen ilatiniyen, tesra aselken s yimsiwal.", docs: "Tasegda d umuɣ n tmahilin : akaram docs/ n usenfar.", trustNote: "Azmul iṣeḥ yeskanay aseqdec n tsarut ; tamagit n umdan tettwasentem s udriz-is.",
  keyProfile: "Anaw d teɣzi n tisura", defaultProfile: "s wudem amezwer", keyParameters: "Iɣewwaren n tisura", signingKey: "Tasarut n uzmul", encryptionKey: "Tasarut n uwgelhen", publicSize: "tasarut tazayazt", bytes: "iṭamḍanen",
  sizeExplanation: "RSA 3072 : aswir n tɣellist tamensayt n 128 bits ; RSA 4096 s wudem amezwer : tɣellist ugar. Ed25519/cv25519 : 255 bits, aswir n tɣellist tamensayt azal n 128 bits. Teɣzi ur tettwazmal ara srid gar ilugnen. Tanzagt deg usnulfu : yiwen useggas, tezmer ad tettwabeddel syin.",
  pqSizeExplanation: "S wudem amezwer : X25519+FrodoKEM-1344-SHAKE (iẓeḍwan ur nettwasuddes ara, iwellihen ANSSI/BSI) + SLH-DSA-SHA2-256f (FIPS 205 aḥsab kan), taggayt NIST 5. Tzemreḍ daɣen ad tferneḍ HQC-256 neɣ ML-KEM/ML-DSA. Awgelhen n ugbur : tasarut tamṣadant n 256 bits.",
  securityHorizon: "Alamma 2031 : ifran-a ttwaskeyden s yiwellihen yellan deg Tuber 2026, ad ttwalsen uselken s yileqman imaynuten. RSA d ECC ur ḥerzen ara mgal aselkim n kwantum iǧehden. I usekles ɣezzifen, fren iɣewwaren PQ imeqqranen. D iswi n tɣellist, mačči d aḍman n semmus n yiseggasen neɣ d aselkin n usnas.",
  encrypt_sign: "Wgelhen + zmel", decrypt_verify: "Kkes awgelhen + selken", encrypt_symmetric: "Wgelhen s tefyirt tuffirt",
  pgpOptions: "Iɣewwaren OpenPGP", armorOutput: "Ifuyla n ugmuḍ s ASCII (.asc)", signatureType: "Anaw n uzmul", detached: "Iman-is", embedded: "Yedda deg yizen", clearSignature: "S uḍris yeldin (UTF-8)", extraSigners: "Imazmalen imernanen (aṭas n yizmulen)",
  passwordOptional: "Tafyirt tuffirt OpenPGP (d afran, neɣ Pinentry)", symmetricConfirm: "Sentem i uwgelhen amṣadan", symmetricPasswordHint: "Awgelhen amṣadan yesra tafyirt tuffirt n 12 n yisekkilen neɣ ugar d usentem-is dagi. Iḍrisen ttwaṣifḍen s ASCII.",
  verifyMessageHint: "Err izen s uzmul deg Unekcum, syin selken-it.", expectedSigner: "Tasarut n uzmul / amezmal yettwarǧan (d afran i uselken)", privateSignerRequired: "Fren tasarut tusligt n uzmul yellan.",
  exportPrivate: "Sifeḍ tasarut tusligt OpenPGP", exportMode: "Agbur n usifeḍ uslig", exportFull: "Ummid", exportMinimal: "Adday (iselkinen igejdanen)", keyArmor: "Sifeḍ ifuyla n tisura s ASCII", importPassword: "Tafyirt tuffirt n tsarut yettwaktren (d afran, neɣ Pinentry)",
  importSummary: "Aktar : tisura yettwarnan / ur nbeddil / tisura tusligin yettwarnan", verificationTitle: "Aneqqis n uselken", signatureValid: "Azmul iṣeḥ", signatureInvalid: "Azmul ur iṣeḥ ara", signatureMissingKey: "Tasarut tazayazt txuṣṣ", signatureError: "Ur nezmir ara ad nselken azmul", noSignatures: "Ulac azmul yettwafen.",
  unverified: "Aselken ur yettwasentem ara", contentWithheld: "Ulac agbur yettwaṣifḍen : izmulen merra ilaq ad ṣaḥḥen, amezmal ilaq ad yemṣada d win yettwarǧan.", expectedMismatch: "Azmul ur yemṣada ara d umezmal yettwarǧan.",
  signingFingerprint: "Adriz n uzmul", primaryFingerprint: "Adriz n uselkin", createdAt: "Asnulfu n uzmul", expiresAt: "Taggara n uzmul", publicAlgorithm: "Alugen n tsarut", hashAlgorithm: "Alugen n uḥsab", ownerTrust: "Laman GnuPG",
  trustUndefined: "Ur yettwabder ara", trustNever: "Ulac", trustMarginal: "Drus", trustFully: "Ummid", trustUltimate: "Afellay", keyExpired: "Tasarut tfukk", keyRevoked: "Tasarut tettwabtal", signatureExpired: "Azmul ifukk",
  ...kabyleTerminology,
};

export const catalogs: Record<Language, Messages> = { fr, en, kab };
