export const treesFr = {
  treeChoose: "Ajouter un dossier récursivement", archiveSource: "Ajouter un dossier à archiver", archive_create: "Créer une archive TAR / TAR.GZ", archive_extract: "Extraire une archive TAR / TAR.GZ", archiveGzip: "Compresser avec gzip (.tar.gz)",
  archivePlain: "Une archive n’est pas chiffrée et n’est pas authentifiée. Pour la protéger, chiffrez le fichier TAR/TAR.GZ créé ; déchiffrez et vérifiez avant d’extraire une archive reçue. Extraction dans un nouveau dossier, sans écrasement.",
  treeHelp: "Dossiers : arborescence relative et dossiers vides conservés sous le dossier de sortie. Liens et fichiers spéciaux refusés ; 256 fichiers par lot crypto. Archives : 10 000 entrées au plus, 16 Gio décompressés, profondeur 64.",
  fileInterrupted: "Interrompu — reprise disponible", fileResume: "Contrôler et reprendre le lot", fileResumeHelp: "Le journal du profil contient les chemins et empreintes, jamais les mots de passe. La reprise contrôle sources et résultats, puis relance uniquement les éléments restants. Ressaisissez la phrase si nécessaire (PQ Azrem : déverrouillez d’abord la clé). Une nouvelle exécution remplace le journal du dernier lot.",
};
type TreeMessages = { [K in keyof typeof treesFr]: string };
export const treesEn: TreeMessages = {
  treeChoose: "Add directory recursively", archiveSource: "Add directory to archive", archive_create: "Create TAR / TAR.GZ archive", archive_extract: "Extract TAR / TAR.GZ archive", archiveGzip: "Compress with gzip (.tar.gz)",
  archivePlain: "Archives are neither encrypted nor authenticated. Encrypt the resulting TAR/TAR.GZ file to protect it; decrypt and verify received archives before extracting. Extraction uses a new directory, without overwriting.",
  treeHelp: "Directories: relative paths and empty directories are preserved under the output folder. Links and special files refused; 256 files per crypto batch. Archives: up to 10,000 entries, 16 GiB expanded, depth 64.",
  fileInterrupted: "Interrupted — recovery available", fileResume: "Check and resume batch", fileResumeHelp: "The profile journal stores paths and digests, never passwords. Recovery checks inputs and outputs, then processes only remaining items. Re-enter a passphrase when needed (Azrem PQ: unlock the key first). Starting a new batch replaces the last batch journal.",
};
export const treesKab: TreeMessages = {
  treeChoose: "Rnu akaram d yikaramen-is", archiveSource: "Rnu akaram i uɣbar", archive_create: "Snulfu aɣbar TAR / TAR.GZ", archive_extract: "Suffeɣ aɣbar TAR / TAR.GZ", archiveGzip: "Ssed s gzip (.tar.gz)",
  archivePlain: "Aɣbar ur yettwawgelhen ara, ur yettwaselken ara. Wgelhen afaylu TAR/TAR.GZ i umesten-is ; kkes awgelhen u selken aɣbar yettwammasen uqbel usuffeɣ. Asuffeɣ deg ukaram amaynut, war asemselsi.",
  treeHelp: "Ikaramen : taɣessa d yikaramen ilmawen ttwasekelsen ddaw ukaram n usuffeɣ. Iseɣwan d yifuyla uzzigen ur ttwagbalen ara ; 256 ifuyla i yal agraw awgelhan. Iɣbaren : 10 000 n yinekcam, 16 Gio war tussda, talqayt 64.",
  fileInterrupted: "Yettwaḥbes — tella tuɣalin", fileResume: "Selken u kemmel agraw", fileResumeHelp: "Aɣmis n umaɣnu yeḥrez iberdan d yidrazen, mačči tifrat. Tuɣalin teselken inekcam d yigmaḍ, syin tkemmel ayen i d-yeqqimen. Ales tafyirt ma tesra (PQ Azrem : ldi tasarut uqbel). Agraw amaynut ad isemselsi aɣmis aneggaru.",
};
