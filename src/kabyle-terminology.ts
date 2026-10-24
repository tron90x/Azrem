import type {Messages} from "./i18n";
/** User-reviewed terminology shared by every screen. Publication to a server
 * and archive extraction are different operations and keep their own wording. */
export const kabyleTerminology={
  modulesRegister:"Sesten taskint n uzegrir",
  saveInput:"Sifeḍ anekcum",saveTextResult:"Sifeḍ agmuḍ",
  mailSave:"Sifeḍ EML",mailSaveAttachment:"Sifeḍ afaylu yeddan",mailReady:"Izen EML yewjed i usifeḍ",
  vaultExport:"Sifeḍ aferdis",profileExportFormat:"Amasal n usifeḍ n umaɣnu",keyPackageExport:"Sifeḍ tisura yettwacerḍen d KeyPackage",
  prefsArmor:"ASCII armor i yifuyla d usifeḍ n tsura",
  sopReport:"Sifeḍ asenqed JSON",engineExportKey:"Aselkin i usifeḍ",engineExportPublic:"Sifeḍ tazayazt",engineExportPrivate:"Sifeḍ tusligt yettwammesten",
  photoExport:"Sifeḍ tugna",subkeyExportTitle:"Sifeḍ tisura taddayin yettwafernen",subkeyExportPublic:"Sifeḍ afran azayaz",subkeyExportPrivate:"Sifeḍ lesrar yettwafernen",
  subkeyExportHelp:"Asifeḍ yeḥrez UID d tsarut tagejdant tazayazt. Tusligt tesɛa kan lesrar n tsura taddayin yettwafernen ; tagejdant tusligt tettwasemselsi s stub GnuPG war aselkin.",
  bulkExportPublic:"Sifeḍ iselkinen izayazen yettwacerḍen",bulkExportPrivate:"Sifeḍ iselkinen usligen yettwacerḍen",
  bulkKeyHelp:"1 ar 128 iselkinen. Asifeḍ ɣer ukaram war asemselsi ; tuccḍa ur tekkes ara igmaḍ-nniḍen. Seqdec Pinentry i tefyar yemgaraden.",
} satisfies Partial<Messages>;
