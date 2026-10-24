export const keyserverFr = {
  keyservers: "Serveurs de clés", ksTitle: "Échanger des clés OpenPGP", ksHint: "Recherche, importation, publication et actualisation à votre demande.",
  ksServer: "Adresse du serveur HKP / HKPS", ksServerHelp: "Origine du serveur uniquement, par exemple https://keyserver.ubuntu.com. HKPS/HTTPS utilise TLS ; HKP/HTTP est en clair. Le serveur reçoit les recherches et les empreintes demandées.",
  ksQuery: "Nom, courriel ou empreinte à rechercher", ksSearch: "Rechercher sur le serveur", ksNoResults: "Aucun résultat sur ce serveur.", ksTruncated: "Résultats limités : précisez votre recherche.",
  ksResults: "Résultats du serveur", ksInspect: "Examiner avant importation", ksPreview: "Certificat reçu — non importé", ksPreviewHelp: "L’empreinte ci-dessous est calculée par GnuPG à partir de la clé reçue. Comparez-la par un canal indépendant : un résultat de serveur ne prouve pas l’identité de son titulaire.",
  ksImport: "Importer cette empreinte", ksLocal: "Clés locales à publier / actualiser", ksSelect: "Sélectionner pour le serveur", ksPublish: "Publier les clés publiques sélectionnées", ksRefresh: "Actualiser les clés sélectionnées",
  ksPublishHelp: "La publication transmet les clés publiques, leurs identités et certifications exportables, jamais les parties privées. Le serveur peut imposer une vérification de courriel ou filtrer des données. Une réponse acceptée ne garantit pas l’indexation.",
  ksRefreshHelp: "L’actualisation fusionne les UID, sous-clés, signatures et révocations reçues pour chaque empreinte exacte. Elle conserve les secrets et Owner Trust locaux. Jusqu’à 20 clés par opération ; rapport individuel en cas d’échec partiel.",
  ksReport: "Rapport du serveur", ksAccepted: "Requête acceptée", ksFailed: "Échec", ksPartial: "Opération avec échecs : consultez le rapport par clé.", ksDone: "Échange avec le serveur terminé", ksNeedKeys: "Sélectionnez entre 1 et 20 clés locales.", ksOpenpgpOnly: "Les serveurs HKP échangent des certificats OpenPGP. Cet écran n’est pas disponible pour les identités PQ au format Azrem.",
  ksQueryHelp: "Au moins 3 caractères. Certains serveurs exigent un courriel exact et ne fournissent pas de recherche par nom.", ksSelectedCount: "Clés sélectionnées", ksChanges: "Ajouts UID / sous-clés / signatures / révocations", ksEmptyQuery: "Saisissez au moins 3 caractères pour rechercher.",
};
type KeyserverMessages = { [K in keyof typeof keyserverFr]: string };
export const keyserverEn: KeyserverMessages = {
  keyservers: "Keyservers", ksTitle: "Exchange OpenPGP keys", ksHint: "Search, import, publish and refresh on demand.",
  ksServer: "HKP / HKPS server address", ksServerHelp: "Server origin only, e.g. https://keyserver.ubuntu.com. HKPS/HTTPS uses TLS; HKP/HTTP is plaintext. The server receives search terms and requested fingerprints.",
  ksQuery: "Name, email or fingerprint to search", ksSearch: "Search the server", ksNoResults: "No results on this server.", ksTruncated: "Results are limited: narrow your search.",
  ksResults: "Server results", ksInspect: "Inspect before importing", ksPreview: "Received certificate — not imported", ksPreviewHelp: "GnuPG calculates the fingerprint below from the received key. Compare it through an independent channel: a server result does not prove its owner's identity.",
  ksImport: "Import this fingerprint", ksLocal: "Local keys to publish / refresh", ksSelect: "Select for server operation", ksPublish: "Publish selected public keys", ksRefresh: "Refresh selected keys",
  ksPublishHelp: "Publishing sends public keys, their identities and exportable certifications, never private material. The server may require email verification or filter data. An accepted response does not guarantee indexing.",
  ksRefreshHelp: "Refresh merges received UIDs, subkeys, signatures and revocations for each exact fingerprint. Local secrets and Owner Trust are preserved. Up to 20 keys per operation; individual reports cover partial failures.",
  ksReport: "Server report", ksAccepted: "Request accepted", ksFailed: "Failed", ksPartial: "Operation had failures: see the per-key report.", ksDone: "Server exchange completed", ksNeedKeys: "Select between 1 and 20 local keys.", ksOpenpgpOnly: "HKP servers exchange OpenPGP certificates. This screen is unavailable for Azrem-format PQ identities.",
  ksQueryHelp: "At least 3 characters. Some servers require an exact email address and do not support name searches.", ksSelectedCount: "Selected keys", ksChanges: "Added UIDs / subkeys / signatures / revocations", ksEmptyQuery: "Enter at least 3 characters to search.",
};
export const keyserverKab: KeyserverMessages = {
  keyservers: "Iqeddacen n tisura", ksTitle: "Mmeslay s tisura OpenPGP", ksHint: "Nadi, kter, suffeɣ d usmiren s usuter-ik.",
  ksServer: "Tansa n uqeddac HKP / HKPS", ksServerHelp: "Tansa n uqeddac kan, am https://keyserver.ubuntu.com. HKPS/HTTPS s TLS ; HKP/HTTP war awgelhen. Aqeddac yettawi awalen n unadi d yidrazen yettwasutren.",
  ksQuery: "Isem, imayl neɣ adriz ara tnadiḍ", ksSearch: "Nadi deg uqeddac", ksNoResults: "Ulac igmaḍ deg uqeddac-a.", ksTruncated: "Igmaḍ sɛan talast : sefru anadi-ik.",
  ksResults: "Igmaḍ n uqeddac", ksInspect: "Wali uqbel aktar", ksPreview: "Aselkin yettwaṭṭef — ur yettwakter ara", ksPreviewHelp: "GnuPG i d-yesḥesben adriz-a seg tsarut yettwaṭṭfen. Senfel-it s wallal-nniḍen : agmuḍ n uqeddac ur iselkan ara tamagit n bab-is.",
  ksImport: "Kter adriz-a", ksLocal: "Tisura n uselkim i usuffeɣ / usmiren", ksSelect: "Fren i uqeddac", ksPublish: "Suffeɣ tisura tizayazin yettwafernen", ksRefresh: "Smiren tisura yettwafernen",
  ksPublishHelp: "Asuffeɣ yettazen tisura tizayazin, timagitin d yiselkinen ara yettwaṣifḍen, mačči iḥricen usligen. Aqeddac yezmer ad yesuter aselken n yimayl neɣ ad yesizdeg isefka. Aqbal ur yeḍmin ara asekles deg umatar.",
  ksRefreshHelp: "Asmiren yesdukkel UID, tisura tirnawin, izmulen d yibatalen i yal adriz usdid. Iḥricen usligen d Owner Trust n uselkim qqimen. Ar 20 n tisura i yal tamhelt ; aneqqis i yal tasarut ma yella tuccḍa.",
  ksReport: "Aneqqis n uqeddac", ksAccepted: "Asuter yettwaqbel", ksFailed: "Ur yeddi ara", ksPartial: "Llant tuccḍiwin : wali aneqqis n yal tasarut.", ksDone: "Ameslay d uqeddac ifuk", ksNeedKeys: "Fren seg 1 ar 20 n tisura n uselkim.", ksOpenpgpOnly: "Iqeddacen HKP ttmeslayen s yiselkinen OpenPGP. Agdil-a ulac-it i timagitin PQ s umasal Azrem.",
  ksQueryHelp: "Xerṣum 3 n yisekkilen. Kra n yiqeddacen suturen imayl usdid, ur nadin ara s yisem.", ksSelectedCount: "Tisura yettwafernen", ksChanges: "UID / tisura tirnawin / izmulen / ibatalen yettwarnan", ksEmptyQuery: "Sekcem xerṣum 3 n yisekkilen i unadi.",
};
