export const editorEngineFr = {
  editorEngine: "Moteur de ce document", editorEngineHelp: "Le moteur appartient à cet onglet. Un changement conserve le texte et la signature fournis, mais efface le résultat, le rapport et les sélections de clés.",
  editorNativeHelp: "rPGP : texte jusqu’à 16 Mio, document OpenPGP jusqu’à 32 Mio. Signature détachée uniquement ; chiffrement signé pris en charge. Groupes, signature claire/intégrée, chiffrement symétrique, fichiers en flux et PGP/MIME indisponibles avec ce moteur dans l’éditeur.",
  editorPrivateKey: "Clé privée de déchiffrement rPGP", editorNativeKeys: "Gérer les clés rPGP", editorUnsupported: "Opération indisponible avec ce moteur dans l’éditeur.",
};
type EditorEngineMessages = { [K in keyof typeof editorEngineFr]: string };
export const editorEngineEn: EditorEngineMessages = {
  editorEngine: "This document’s engine", editorEngineHelp: "The engine belongs to this tab. Switching preserves input text and signature, but clears output, report and key selections.",
  editorNativeHelp: "rPGP: up to 16 MiB content, 32 MiB OpenPGP documents. Detached signatures only; sign-and-encrypt supported. Groups, clear/embedded signing, symmetric encryption, streaming files and PGP/MIME are unavailable with this engine in the editor.",
  editorPrivateKey: "rPGP private decryption key", editorNativeKeys: "Manage rPGP keys", editorUnsupported: "Operation unavailable with this engine in the editor.",
};
export const editorEngineKab: EditorEngineMessages = {
  editorEngine: "Amsedday n yisemli-a", editorEngineHelp: "Yal iccer ɣur-s amsedday-is. Abeddel yeḥrez aḍris d uzmul n unekcum, maca yekkes agmuḍ, aneqqis d ufran n tsura.",
  editorNativeHelp: "rPGP : 16 Mio n ugbur, 32 Mio n yisemli OpenPGP. Azmul ilelli kan ; awgelhen s uzmul yella. Igrawen, azmul afrawan/usenṭeḍ, awgelhen amṣadan, ifuyla s usuddem d PGP/MIME ur llin ara s umsedday-a deg umaẓrag.",
  editorPrivateKey: "Tasarut tusligt rPGP i tukksa n uwgelhen", editorNativeKeys: "Sefrek tisura rPGP", editorUnsupported: "Tamhelt-a ur telli ara s umsedday-a deg umaẓrag.",
};
