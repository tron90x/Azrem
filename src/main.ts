import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {currentTheme,parseTheme,saveTheme,installMaterialInteractions,themeIds,usesCustomChrome,type ThemeId} from "./themes";
import {currentViewMode,isSimpleView,saveViewMode,SIMPLE_PAGES,type ViewMode} from "./view-mode";
import {windowChromeHtml,setWindowTheme,installWindowChrome} from "./window-chrome";
import {confirmThemed} from "./theme-dialog";
import {fontNoticeHtml} from "./font-notice";
import { version as appVersion } from "../package.json";
import { open, save } from "@tauri-apps/plugin-dialog";
import { catalogs, type Language } from "./i18n";
import { previewProfiles, parameterText, profileText, type KeyParameter, type GenerationProfile } from "./keys";
import { verificationHtml, type VerificationReport } from "./verification";
import { keyManagementHtml, type Certificate } from "./key-management";
import { smartcardHtml, type CardStatus } from "./smartcard";
import { initialShamirState, shamirHtml, type ShamirCombineResult, type ShamirSplitResult } from "./shamir";
import { buildPaperkeyDocument, paperkeyPreviewHtml, type PaperkeyData } from "./paperkey";
import { dismissOnboarding, isOnboardingDismissed, onboardingBannerHtml, onboardingWizardHtml } from "./onboarding";
import { initialSyncState, syncHtml, type SyncConfig, type SyncInspectReport, type SyncPushReport, type SyncTransport } from "./sync";
import { wireFingerprintComparison } from "./fingerprint-visual";
import { trustManagementHtml } from "./trust-management";
import { emptyFilter, filteredKeys, keyFilterHtml, trustOptions, type Key, type KeyFilter } from "./key-list";
import { emptyOrganization, organizationHtml, safeColor, type Organization, type GroupState, type Member } from "./organization";
import { initialKeyserverState, keyserversHtml, type SearchResult, type ServerReport, type VksUploadResult, type VksVerifyResult, type WkdPreviewResult } from "./keyservers";
import { baseName, fileJobHtml, fileQueueHtml, fileSuffix, jobActive, type FileItem, type JobSnapshot } from "./file-jobs";
import { documentBarHtml, documentTitle, newDocument as blankDocument, advanceDocumentSequence, type EditorDocument } from "./documents";
import { attachmentSaveName, effectiveMailHeaders, mailHtml, opaqueView, type Eml, type MimeView, type MailOptions, type Headers, type Attachment } from "./mail-editor";
import { emptyWorkspace, workspaceHtml, type Workspace, type BackupSummary } from "./workspace";
import { enginesHtml, engineKeys, newEngineState, type EngineCatalog } from "./engines";
import { extensionTaskHtml,extensionTaskActive,providerReady,privateProviderKeys,providerActions,type ExtensionTask } from "./extensions-panel";
import {sopId,sopDocumentReady,editorEngineHtml} from "./provider-documents";
import {selectedModuleAction,type ModuleResponse,type ModuleCapability} from "./application-modules";
import type {PackagePreview,Publisher} from "./module-packages";
import {browserBridgeHtml,bridgeDraft,draftClients,type BrowserBridgeStatus,type BrowserBridgeDraft} from "./browser-bridge";
import { advancedGenerationHtml, advancedBulkHtml, generationOutcomeHtml, keyBatchReportHtml, newAdvancedKeyState, previewAlgorithms, type KeyAlgorithm, type GenerationOutcome, type KeyBatchReport, type KeyUsage } from "./advanced-keys";
import { applicationHtml, lockedApplicationHtml, serializeSession, defaultPreferences, newVaultEditor, type ApplicationStatus, type Preferences, type EditorSession, type VaultEditor } from "./application-state";
import "./style.css";
import "@fontsource/roboto/latin-400.css";
import "@fontsource/roboto/latin-ext-400.css";
import "@fontsource/roboto/latin-500.css";
import "@fontsource/roboto/latin-ext-500.css";
import "@fontsource/roboto/latin-700.css";
import "@fontsource/roboto/latin-ext-700.css";
import "./material.css";
import "@fontsource/noto-sans/latin-400.css";
import "@fontsource/noto-sans/latin-ext-400.css";
import "@fontsource/noto-sans/latin-600.css";
import "@fontsource/noto-sans/latin-ext-600.css";
import "./fluent.css";
import "@fontsource/atkinson-hyperlegible/latin-400.css";
import "@fontsource/atkinson-hyperlegible/latin-ext-400.css";
import "@fontsource/atkinson-hyperlegible/latin-700.css";
import "@fontsource/atkinson-hyperlegible/latin-ext-700.css";
import "./high-contrast.css";
import "@fontsource/ibm-plex-sans/latin-400.css";
import "@fontsource/ibm-plex-sans/latin-ext-400.css";
import "@fontsource/ibm-plex-sans/latin-500.css";
import "@fontsource/ibm-plex-sans/latin-ext-500.css";
import "@fontsource/ibm-plex-sans/latin-600.css";
import "@fontsource/ibm-plex-sans/latin-ext-600.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "@fontsource/ibm-plex-mono/latin-ext-400.css";
import "./nord.css";
import "./djurdjura.css";
import "./pax-romana.css";
import "./window-chrome.css";

type Mode = "openpgp" | "pq";
type Action = "encrypt" | "decrypt" | "sign" | "verify" | "encrypt_sign" | "decrypt_verify" | "encrypt_symmetric";
type FileAction = Action | "archive_create" | "archive_extract";
type SignatureMode = "detached" | "embedded" | "clear";
type Snapshot = { advanced_key_algorithms?: KeyAlgorithm[]; generation_report?: GenerationOutcome; key_batch_report?: KeyBatchReport; openpgp: Key[]; pq: Key[]; unlocked: string | null; gpg_version: string; engine_error: string; generation_profiles?: Record<Mode, GenerationProfile[]>; import_report?: { imported: number; unchanged: number; secret_imported: number } | null; details?: Certificate | null; managed_fingerprint?: string; key_management?: { passphrase_change: boolean }; organization?: Organization; group_states?: GroupState[]; keyserver_report?: ServerReport; card_status?: CardStatus; workspace?: Workspace; created_profile?: string; restored_profile?: string };
type Operation = { action?:string;output?: string; verified?: boolean; fingerprint?: string; path?: string; written?: boolean; verification?: VerificationReport | null; pq?: boolean };

const app = document.querySelector<HTMLDivElement>("#app")!;
const desktop = isTauri();
document.documentElement.dataset.desktop=String(desktop);
let themeChanging=false;
let pendingTheme:ThemeId|null=null;
const savedLanguage = localStorage.getItem("azrem-language");
let language: Language = savedLanguage === "kab" || savedLanguage === "en" ? savedLanguage : "fr";
const savedMode = localStorage.getItem("azrem-mode");
let mode: Mode = savedMode === "openpgp" ? "openpgp" : "pq";
let page: "workspace" | "identities" | "organization" | "keyservers" | "workspaceProfiles" | "engines" | "roadmap" = "workspace";
let tab: "text" | "files" = "text";
let snapshot: Snapshot & { application?:ApplicationStatus } = { openpgp: [], pq: [], unlocked: null, gpg_version: "", engine_error: "" };
let applicationStatus:ApplicationStatus|null=null;
let initializingApplication=false;
let vaultEditor:VaultEditor=newVaultEditor();
let applicationEpoch=0, sessionGeneration=0, savedSessionGeneration=0;
let sessionTimer:ReturnType<typeof setTimeout>|null=null;
let sessionQueue:Promise<void>=Promise.resolve();
let restoringSession=false, sessionMessage="";
let profileExportFormat:"azbackup"|"gfp"="azbackup";
let packagePath="",packageKeyPath="";
let packagePreview:{digest:string;keys:Key[]}|null=null;
let browserStatus:BrowserBridgeStatus|null=null,browserDraft:BrowserBridgeDraft|null=null,browserWorking=false;
let recipients: string[] = [];
let recipientGroups: string[] = [];
let extraSigners: string[] = [];
let markedKeys: string[] = [];
let keyFilter: KeyFilter = emptyFilter();
let editingGroup = "";
let editingCategory = "";
const keyserverState = initialKeyserverState();
let cardStatus: CardStatus | null = null;
const shamirState = initialShamirState();
let paperkeyData: PaperkeyData | null = null;
let onboardingStep: number | null = null;
const syncState = initialSyncState();
let profileParent: string | null = null;
let backupPath = "";
let backupPreview: BackupSummary | null = null;
let backupReport: BackupSummary | null = null;
const engineState = newEngineState();
let extensionTask:ExtensionTask|null=null;
const advancedKeyState = newAdvancedKeyState();
const keyAlgorithms = () => snapshot.advanced_key_algorithms ?? previewAlgorithms;
let selected = "";
let selectedDetails: Certificate | null = null;
let signer = "";
let input = "";
let output = "";
let signature = "";
let keyOutput = "";
const documents: EditorDocument[] = [newDocument(mode)];
let activeDocumentId = documents[0].id;
const lastDocument: Partial<Record<Mode, number>> = { [mode]: activeDocumentId };
const activeDocument = () => documents.find(document => document.id === activeDocumentId)!;
function newDocument(space:EditorDocument["mode"],kind:EditorDocument["kind"]="text") {
  const result=blankDocument(space,kind);const prefs=applicationStatus?.preferences;
  if(prefs){result.engine=space==="openpgp"&&kind==="text"?prefs.default_engine:"gnupg";result.signatureMode=prefs.signature_mode;if(result.engine==="rpgp")result.signatureMode="detached";}
  return result;
}
let busy = false;
let signatureMode: SignatureMode = "detached";
let fileArmor = false;
let keyArmor = true;
let privateExportMode = "full";
let fileOperation: FileAction = "encrypt";
let fileDirectories: string[] = [];
let fileSourceRoots: string[] = [];
let archiveGzip = true;
const archiveTask = () => fileOperation === "archive_create" || fileOperation === "archive_extract";
const queueSuffix = () => fileOperation === "archive_create" ? archiveGzip ? ".tar.gz" : ".tar" : fileSuffix(mode, fileOperation, fileArmor, signatureMode);
let fileQueue: FileItem[] = [];
let outputFolder = "";
let fileJob: JobSnapshot | null = null;
let fileJobError = "";
let recoveredFileJob = false;
let verification: VerificationReport | null = null;
let pgpOptionsOpen = false;
const generationProfile: Record<Mode, string> = { openpgp: "rsa4096", pq: "x25519_frodokem1344_slhdsa_sha2_256f" };
let status: { key: "ready" | "done" | "valid" | "saved" | "error" | "unverified"; detail: string } = { key: "ready", detail: "" };

const escape = (value: string) => value.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const t = () => catalogs[language];
function ensureWindowChrome(){installWindowChrome(desktop,t,error=>setStatus("error",`${t().themeFailed} ${String(error)}`));}
function syncThemeControl(){const select=document.getElementById("theme-select") as HTMLSelectElement|null;if(select){select.value=pendingTheme??currentTheme();select.disabled=busy||initializingApplication||themeChanging;}}
async function changeTheme(theme:ThemeId){
  if(themeChanging)return;themeChanging=true;pendingTheme=theme;syncThemeControl();
  try{await setWindowTheme(theme,desktop);const saved=saveTheme(theme);if(usesCustomChrome(theme))ensureWindowChrome();if(!saved)setStatus("error",t().themeStorageFailed);}
  catch(error){setStatus("error",`${t().themeFailed} ${String(error)}`);}
  finally{themeChanging=false;pendingTheme=null;syncThemeControl();}
}
const nativeDocument = () => mode === "openpgp" && activeDocument().kind === "text" && activeDocument().engine === "rpgp";
const providerDocument=()=>mode==="openpgp"&&activeDocument().kind==="text"&&!!sopId(activeDocument());
const alternativeDocument=()=>nativeDocument()||providerDocument();
const nativeEditor = () => page === "workspace" && alternativeDocument();
const documentProviderReady=()=>sopDocumentReady(activeDocument(),engineState.catalog?.extensions.providers||[]);
const documentProvider=()=>engineState.catalog?.extensions.providers.find(p=>p.id===sopId(activeDocument()));
const editorEngineLabel=()=>providerDocument()?`SOP · ${engineState.catalog?.extensions.providers.find(p=>p.id===sopId(activeDocument()))?.name||sopId(activeDocument())}`:engineState.catalog?.rpgp.version||"rPGP / RFC 9980";
const keys = (): Key[] => nativeEditor() ? engineState.catalog?.rpgp.keys || [] : snapshot[mode];
const organizationData = () => snapshot.organization || emptyOrganization();
const categories = () => nativeEditor() ? [] : organizationData().categories.filter(c => c.mode === mode);
const visibleKeys = () => filteredKeys([...keys()], keyFilter, categories());
const groupStates = () => snapshot.group_states || [];
const visibleGroups = () => nativeEditor() || mode !== "openpgp" || !["all", "groups"].includes(keyFilter.category) || keyFilter.trust !== "all" ? [] : organizationData().groups.filter(g => !keyFilter.query.trim() || [g.name, g.email, g.comment].some(value => value.toLowerCase().includes(keyFilter.query.trim().toLowerCase())) || groupStates().find(s => s.id === g.id)?.fingerprints.some(fp => fp.toLowerCase().includes(keyFilter.query.replace(/\s/g, "").toLowerCase())));
const disabled = () => busy || extensionTaskActive(extensionTask) || !desktop || page==="workspace"&&providerDocument()&&!documentProviderReady() ? "disabled" : "";
const options = (value: string, list = keys()) => `<option value="">${t().choose}</option>` + list.map(k => `<option value="${escape(k.fingerprint)}" ${k.fingerprint === value ? "selected" : ""}>${escape(k.label)} · ${escape(k.fingerprint.slice(0, 12))}</option>`).join("");
const field = (id: string) => document.getElementById(id) as HTMLInputElement;
const profiles = () => snapshot.generation_profiles?.[mode] ?? previewProfiles[mode];
const workspaceData = () => snapshot.workspace || emptyWorkspace();
const actions = (): Action[] => providerDocument()?providerActions(documentProvider()) as Action[]:mode === "openpgp" ? ["encrypt", "decrypt", "sign", "verify", "encrypt_sign", "decrypt_verify", ...(!nativeEditor() ? ["encrypt_symmetric" as const] : [])] : ["encrypt", "decrypt", "sign", "verify"];
const textActions = () => activeDocument().im ? actions().filter(action => ["encrypt", "decrypt", "encrypt_sign", "decrypt_verify"].includes(action)) : actions();
const passwordValue = (id: string) => {
  const element = document.getElementById(id) as HTMLInputElement | null;
  const value = element?.value || null;
  if (element) element.value = "";
  return value;
};

function pgpOptions() {
  const m = t();
  if(providerDocument()){const allowed=privateProviderKeys(documentProvider());return `<p class="small">${m.sopDataPolicy}</p>${allowed.length?`<label for="editor-private-key">${m.editorPrivateKey}</label><select id="editor-private-key" ${busy?"disabled":""}>${options(activeDocument().privateKey,keys().filter(key=>key.secret&&allowed.includes(key.fingerprint)))}</select><label for="operation-password">${m.sopPrivatePhrase}</label><input id="operation-password" type="password" autocomplete="off" ${busy?"disabled":""}>`:""}<label class="checkbox-label"><input id="editor-require-pq" type="checkbox" ${activeDocument().requirePq?"checked":""} ${busy?"disabled":""}>${m.engineRequirePq}</label><p class="small">${m.enginePqHelp}</p><label class="checkbox-label"><input id="armor-output" type="checkbox" ${fileArmor?"checked":""} ${busy?"disabled":""}>${m.armorOutput}</label><p class="small">${m.sopStreamHelp}</p>`;}
  if (nativeEditor()) return `<p class="small">${m.editorNativeHelp}</p><label class="checkbox-label"><input id="editor-require-pq" type="checkbox" ${activeDocument().requirePq ? "checked" : ""} ${busy ? "disabled" : ""}>${m.engineRequirePq}</label><p class="small">${m.enginePqHelp}</p><label for="editor-private-key">${m.editorPrivateKey}</label><select id="editor-private-key" ${busy ? "disabled" : ""}>${options(activeDocument().privateKey, keys().filter(key => key.secret && key.encrypt))}</select><label for="operation-password">${m.enginePassword}</label><input id="operation-password" type="password" autocomplete="off" ${busy ? "disabled" : ""}>`;
  if (activeDocument().kind === "mail" && tab === "text") return `<label for="operation-password">${m.passwordOptional}</label><input id="operation-password" type="password" autocomplete="off" ${busy ? "disabled" : ""}>`;
  if (activeDocument().im) return `<label for="operation-password">${m.passwordOptional}</label><input id="operation-password" type="password" autocomplete="off" ${busy ? "disabled" : ""}>`;
  const signingKeys = keys().filter(k => k.secret && k.sign);
  const coSignersHtml = signingKeys.length > 1
    ? `<label>${m.extraSigners}</label><div class="metadata-members">${signingKeys.map(k => `<label class="metadata-member"><input class="extra-signer-check" type="checkbox" value="${escape(k.fingerprint)}" ${extraSigners.includes(k.fingerprint) ? "checked" : ""} ${busy ? "disabled" : ""}><span>${escape(k.label)}<code>${escape(k.fingerprint.slice(-16))}</code></span></label>`).join("")}</div>`
    : "";
  return `<details id="pgp-options" class="pgp-options" ${pgpOptionsOpen ? "open" : ""}><summary>${m.pgpOptions}</summary>
    <label for="signature-mode">${m.signatureType}</label><select id="signature-mode" ${busy ? "disabled" : ""}>${(["detached", "embedded", "clear"] as const).map(value => `<option value="${value}" ${signatureMode === value ? "selected" : ""}>${value === "clear" ? m.clearSignature : m[value]}</option>`).join("")}</select>
    ${coSignersHtml}
    <label class="checkbox-label"><input id="armor-output" type="checkbox" ${fileArmor ? "checked" : ""} ${busy ? "disabled" : ""}>${m.armorOutput}</label>
    <label for="operation-password">${m.passwordOptional}</label><input id="operation-password" type="password" autocomplete="off" ${busy ? "disabled" : ""}>
    <label for="symmetric-confirm">${m.symmetricConfirm}</label><input id="symmetric-confirm" type="password" autocomplete="off" ${busy ? "disabled" : ""}><p class="small">${m.symmetricPasswordHint}</p></details>`;
}

function parametersHtml(parameters: KeyParameter[]) {
  const m = t();
  return parameters.map(p => `<div class="key-parameter"><strong>${p.usage === "encrypt" ? m.encryptionKey : p.usage === "certify" ? m.usageCertify : p.usage === "authenticate" ? m.usageAuthenticate : p.usage === "adsk" ? m.keyRestricted : m.signingKey}</strong><span>${escape(parameterText(p, m))}</span></div>`).join("");
}

function generationSummary() {
  const profile = profiles().find(p => p.id === generationProfile[mode])!;
  return parametersHtml(profile.parameters);
}

function selectionHtml() {
  const m = t();
  const fingerprints = new Set(recipients);
  for (const id of recipientGroups) {
    const state = groupStates().find(s => s.id === id);
    if (state?.enabled) state.fingerprints.forEach(fp => fingerprints.add(fp));
  }
  return `<strong>${m.selectedRecipients}: ${fingerprints.size} / ${recipientGroups.length} ${m.groupsTitle}</strong><div>${recipientGroups.map(id => {
    const group = organizationData().groups.find(g => g.id === id); const state = groupStates().find(s => s.id === id);
    return `<p class="${state?.enabled ? "" : "verification-warning"}">${escape(group?.name || id)}${state?.enabled ? "" : ` · ${m.groupUnavailable}`} <button data-remove-group="${escape(id)}" class="quiet" ${busy ? "disabled" : ""}>${m.removeSelection}</button></p>`;
  }).join("")}</div><div class="selected-fingerprints">${[...fingerprints].map(fp => `<code>${escape(keys().find(k => k.fingerprint === fp)?.label || "")} · ${escape(fp)}${recipients.includes(fp) ? ` <button data-remove-recipient="${escape(fp)}" class="quiet" ${busy ? "disabled" : ""}>${m.removeSelection}</button>` : ""}</code>`).join("")}</div><button data-clear-recipients class="quiet" ${busy ? "disabled" : ""}>${m.clearRecipients}</button>`;
}

function refreshSelection() { const element = document.getElementById("recipient-summary"); if (element) element.innerHTML = selectionHtml(); }

function bulkActions() {
  const m = t();
  return `<div class="bulk-actions"><strong>${m.markedKeys}: ${markedKeys.length}</strong><div class="actions"><button id="mark-visible" class="quiet" ${busy ? "disabled" : ""}>${m.markVisible}</button><button id="unmark-all" class="quiet" ${busy ? "disabled" : ""}>${m.unmarkAll}</button></div>
    ${mode === "openpgp" ? `<label for="bulk-trust-level">${m.keyOwnerTrust}</label><select id="bulk-trust-level">${trustOptions("unknown", m)}</select><button id="bulk-trust" class="secondary" ${disabled()}>${m.bulkTrust}</button>` : ""}
    ${mode === "openpgp" ? advancedBulkHtml(m, disabled()) : ""}
    <label for="bulk-category">${m.bulkCategory}</label><select id="bulk-category">${categories().map(c => `<option value="${c.id}">${escape(c.name)}</option>`).join("")}</select><div class="actions"><button id="category-add-marked" class="secondary" ${disabled()}>${m.addToCategory}</button><button id="category-remove-marked" class="secondary" ${disabled()}>${m.removeFromCategory}</button></div></div>`;
}

function categoryBadges(key: Key) {
  return categories().filter(category => category.fingerprints.includes(key.fingerprint)).map(category => `<span class="badge category-badge"><span class="category-swatch" style="background-color:${safeColor(category.color)}"></span>${escape(category.name)}</span>`).join("");
}

function title(heading: string, hint: string) {
  return `<div class="page-heading"><span class="eyebrow">${mode === "pq" ? "POST-QUANTUM" : "OPENPGP"} / AZREM ${appVersion}</span><h1>${heading}</h1><p>${hint}</p></div>`;
}

function workspace() {
  const m = t();
  const simple = isSimpleView();
  const visibleTextActions = simple
    ? textActions().filter(a => ["encrypt", "decrypt", "sign", "verify"].includes(a))
    : textActions();
  return `${title(m.workspaceTitle, m.workspaceHint)}
    ${onboardingStep !== null ? onboardingWizardHtml(onboardingStep, keys().length > 0, m, !busy) : onboardingBannerHtml(m, !isOnboardingDismissed(), !busy)}
    ${simple ? "" : documentBarHtml(documents, activeDocument(), applicationStatus?{...m,documentMemory:applicationStatus.configured?`${m.appVault} · ${applicationStatus.preferences.autosave?m.prefsAutosave:m.sessionSave}`:m.sessionNeedsVault}:m, busy, desktop)}
    ${!simple && mode === "openpgp" && !providerDocument()&&activeDocument().kind === "text" && tab === "text" ? `<section class="panel"><label class="checkbox-label"><input id="editor-im" type="checkbox" ${activeDocument().im ? "checked" : ""} ${busy ? "disabled" : ""}>${m.editorIm}</label>${activeDocument().im ? `<p class="small">${m.editorImHelp}</p><p class="small">${m.editorImDefault}</p><label for="editor-im-phrase">${m.editorImPhrase}</label><input id="editor-im-phrase" type="password" autocomplete="off" ${busy ? "disabled" : ""}>` : ""}</section>` : ""}
    ${!simple && mode === "openpgp" && activeDocument().kind === "text" ? editorEngineHtml(activeDocument(),engineState.catalog?.extensions.providers||[],m,busy):""}
    <div class="notice ${mode === "pq" ? "quantum" : ""}">${mode === "pq" ? m.pqNotice : nativeEditor() ? escape(editorEngineLabel()) : m.pgpNotice}</div>
    <div class="workspace-grid"><section class="panel key-panel"><div class="panel-heading"><h2>${m.recipients}</h2><span class="count">${visibleKeys().length}/${keys().length}</span></div>
      ${simple ? "" : keyFilterHtml(keyFilter, categories(), m, mode === "openpgp" && !nativeEditor(), busy)}
      <div class="recipient-list">${visibleKeys().filter(k => k.encrypt).map(k => `<label class="recipient"><input class="recipient-check" type="checkbox" name="recipient" value="${k.fingerprint}" ${recipients.includes(k.fingerprint) ? "checked" : ""} ${busy ? "disabled" : ""}><span><strong>${escape(k.label)}</strong><code title="${k.fingerprint}">${k.fingerprint.slice(0, 16)}…</code></span></label>`).join("")}${simple ? "" : visibleGroups().map(g => { const state = groupStates().find(s => s.id === g.id); return `<label class="recipient recipient-group"><input class="group-check" type="checkbox" value="${g.id}" ${recipientGroups.includes(g.id) ? "checked" : ""} ${busy || !state?.enabled && !recipientGroups.includes(g.id) ? "disabled" : ""}><span><strong>${escape(g.name)}</strong><small>${state?.enabled ? `${m.groupRecipients}: ${state.fingerprints.length}` : m.groupDisabled}</small></span></label>`; }).join("")}${!visibleKeys().some(k => k.encrypt) && (simple || !visibleGroups().length) ? `<p class="empty">${keys().length ? m.noKeyMatches : m.noKeys}</p>` : ""}</div><div id="recipient-summary" class="recipient-summary">${selectionHtml()}</div>
      <div class="divider"></div><label for="signer">${mode === "openpgp" ? m.expectedSigner : m.signer}</label><select id="signer" ${busy ? "disabled" : ""}>${options(signer, mode === "openpgp" ? keys() : keys().filter(k => k.sign))}</select>
      ${mode === "pq" ? `<div class="session-indicator ${snapshot.unlocked ? "active" : ""}"><span class="dot"></span>${snapshot.unlocked ? m.unlocked : m.locked}</div>` : `<p class="small">${escape(nativeEditor() ? engineState.catalog?.rpgp.version || "rPGP" : snapshot.gpg_version || "GnuPG")}</p>`}
      <button class="quiet" id="go-keys" ${busy ? "disabled" : ""}>${nativeEditor() ? m.editorNativeKeys : m.identities} ↗</button>
      ${!simple && mode === "openpgp" ? pgpOptions() : `<details id="simple-symmetric-drawer" class="pgp-options"><summary>${m.simpleSymmetricTitle}</summary><p class="small">${m.simpleSymmetricHint}</p><label for="operation-password">${m.password}</label><input id="operation-password" type="password" autocomplete="off" ${busy ? "disabled" : ""}><label for="symmetric-confirm">${m.symmetricConfirm}</label><input id="symmetric-confirm" type="password" autocomplete="off" ${busy ? "disabled" : ""}>${tab === "text" ? `<div class="actions sync-actions"><button type="button" data-action="encrypt_symmetric" class="secondary" ${disabled()}>${m.encrypt_symmetric}</button></div>` : ""}</details>`}
    </section><section class="panel editor-panel"><div class="tabs" role="tablist"><button id="tab-text" role="tab" aria-selected="${tab === "text"}" class="${tab === "text" ? "active" : ""}" ${busy ? "disabled" : ""}>${activeDocument().kind === "mail" ? m.mailTab : m.text}</button><button id="tab-files" role="tab" aria-selected="${tab === "files"}" class="${tab === "files" ? "active" : ""}" ${busy || nativeDocument() || activeDocument().im ? "disabled" : ""} title="${nativeDocument() || activeDocument().im ? m.editorUnsupported : m.files}">${m.files}</button></div>
      ${tab === "text" ? activeDocument().kind === "mail" ? mailHtml(activeDocument().mail, m, language, disabled(), busy ? "disabled" : "") : `<div class="editor-body"><label for="input">${m.input}</label><textarea id="input" rows="8" placeholder="${m.inputHint}" spellcheck="false" ${busy ? "disabled" : ""}>${escape(input)}</textarea>
        <div class="actions">${visibleTextActions.map(action => `<button data-action="${action}" class="${action === "encrypt" ? "primary" : "secondary"}" ${disabled()}>${m[action]}</button>`).join("")}</div>
        ${activeDocument().im ? "" : mode === "pq" || signatureMode === "detached" ? `<label for="signature">${m.signature}</label><textarea id="signature" class="mono compact" rows="3" placeholder="${m.signatureHint}" spellcheck="false" ${busy ? "disabled" : ""}>${escape(signature)}</textarea>` : `<p class="small">${m.verifyMessageHint}</p>`}
        <div class="output-heading"><label for="output">${m.output}</label><button id="use-output" class="quiet" ${busy || !output ? "disabled" : ""}>${m.useOutput} ↑</button></div><textarea id="output" class="mono result" rows="6" readonly>${escape(output)}</textarea>
        <div class="actions"><button id="clear" class="quiet" ${busy ? "disabled" : ""}>${m.clear}</button><button id="save-document-input" class="quiet" ${disabled()}>${m.saveInput}</button><button id="save-document-output" class="quiet" ${disabled()}>${m.saveTextResult}</button></div></div>` : `<div class="file-workspace"><div class="file-mark">↗</div><h2>${m.files}</h2><p>${mode === "openpgp" ? m.filesOpenpgpHint : m.filesPqHint}</p><label for="file-action">${m.fileAction}</label><select id="file-action" ${busy ? "disabled" : ""}>${[...(simple ? actions().filter(a => ["encrypt", "decrypt", "sign", "verify", "encrypt_symmetric"].includes(a)) : actions()), ...(!simple && mode === "openpgp" ? ["archive_create" as const, "archive_extract" as const] : [])].map(a => `<option value="${a}" ${a === fileOperation ? "selected" : ""}>${m[a]}</option>`).join("")}</select>${archiveTask() ? `<p class="notice">${m.archivePlain}</p>` : ""}${fileOperation === "archive_create" ? `<label class="checkbox-label"><input id="archive-gzip" type="checkbox" ${archiveGzip ? "checked" : ""} ${busy ? "disabled" : ""}>${m.archiveGzip}</label>` : ""}<div id="file-queue-controls">${fileQueueHtml(fileQueue, outputFolder, detachedFileVerification(), fileOperation === "verify", m, disabled(), fileOperation === "archive_create", fileOperation === "archive_extract")}</div>${simple ? "" : `<p class="small">${m.treeHelp}</p><p class="small">${m.fileStagingHelp}</p><p class="small">${m.fileResumeHelp}</p>`}<div id="file-job">${fileJobHtml(fileJob, fileJobError, m, language)}</div></div>`}
    </section></div>${nativeEditor() && activeDocument().pq !== null ? `<p id="editor-pq-status" class="${activeDocument().pq ? "mail-verified" : "verification-warning"}">${activeDocument().pq ? m.enginePqYes : m.enginePqNo}</p>` : ""}${verificationHtml(verification, m, language)}<p class="footnote">${m.trustNote}</p>`;
}

function identities() {
  const m = t();
  const simple = isSimpleView();
  return `${title(m.keysTitle, m.keysHint)}<div class="identity-grid"><section class="panel"><h2>${m.create}</h2><form id="generate-form">
    <label for="name">${m.name}</label><input id="name" maxlength="150" required autocomplete="off" placeholder="Aɣurzil">
    ${mode === "openpgp" ? `<label for="email">${m.email}</label><input id="email" type="email" required autocomplete="off" placeholder="name@example.org">` : ""}
    ${!simple && mode === "openpgp" ? `<label class="checkbox-label"><input id="advanced-generation" type="checkbox" ${advancedKeyState.enabled ? "checked" : ""} ${disabled()}>${m.advancedGeneration}</label><div id="advanced-generation-panel">${advancedGenerationHtml(advancedKeyState, keyAlgorithms(), m, disabled())}</div>` : ""}<div id="simple-generation-settings" ${!simple && mode === "openpgp" && advancedKeyState.enabled ? "hidden" : ""}>
    <label for="key-profile">${m.keyProfile}</label><select id="key-profile" ${busy ? "disabled" : ""}>${profiles().map(p => `<option value="${p.id}" ${p.id === generationProfile[mode] ? "selected" : ""}>${escape(profileText(p, m))}</option>`).join("")}</select>
    ${simple ? "" : `<div id="generation-summary" class="key-parameters" aria-live="polite" aria-label="${m.keyParameters}">${generationSummary()}</div><p class="small">${mode === "pq" ? m.pqSizeExplanation : m.sizeExplanation}</p><details class="security-details"><summary>${m.keyParameters} · 2031</summary><p class="small">${m.securityHorizon}</p></details>`}
    </div>
    <label for="password">${m.password}</label><input id="password" type="password" required minlength="12" autocomplete="new-password"><label for="confirm">${m.confirm}</label><input id="confirm" type="password" required minlength="12" autocomplete="new-password"><p class="small">${m.passwordHint}</p><button class="primary" type="submit" ${disabled()}>${m.generate}</button></form>
    ${!simple && mode === "openpgp" ? generationOutcomeHtml(advancedKeyState.generation,m) : ""}</section><section class="panel"><h2>${m.importTitle}</h2><p class="small">${m.importHint}</p><textarea id="import-data" class="mono" rows="10" spellcheck="false" aria-label="${m.importTitle}"></textarea>${mode === "openpgp" ? `<label for="import-password">${m.importPassword}</label><input id="import-password" type="password" autocomplete="off">` : ""}<div class="actions"><button id="import-key" class="secondary" ${disabled()}>${m.importKey}</button><button id="import-file" class="secondary" ${disabled()}>${m.importFile}</button></div></section></div>
    <section class="panel collection"><div class="panel-heading"><h2>${m.collection}</h2><button id="refresh" class="quiet" ${disabled()}>↻ ${m.refresh}</button></div>
      ${simple ? "" : `${keyFilterHtml(keyFilter, categories(), m, mode === "openpgp", busy)}<p class="small">${m.visibleKeys}: ${visibleKeys().length}/${keys().length}</p>`}
      ${keys().length ? `<label for="selected-key">${m.selectKey}</label><select id="selected-key" ${busy ? "disabled" : ""}>${options(selected)}</select>
        ${simple ? "" : bulkActions()}<div class="key-cards">${visibleKeys().map(k => `<article class="key-card"><div>${simple ? "" : `<label class="checkbox-label"><input class="mark-key" type="checkbox" value="${escape(k.fingerprint)}" ${markedKeys.includes(k.fingerprint) ? "checked" : ""} ${busy ? "disabled" : ""}>${m.markKey}</label>`}<strong>${escape(k.label)}</strong><span class="badge">${k.secret ? m.privateKey : m.publicKey}</span>${simple ? "" : categoryBadges(k)}</div><code>${k.fingerprint}</code>${simple ? "" : `<button data-select-key="${escape(k.fingerprint)}" class="quiet" ${disabled()}>${m.manageRefresh}</button>`}${k.revoked || k.expired || k.disabled ? `<p class="verification-warning">${[k.revoked ? m.keyRevoked : "", k.expired ? m.keyExpired : "", k.disabled ? m.keyDisabled : ""].filter(Boolean).join(" · ")}</p>` : ""}${!simple && k.parameters?.length ? `<div class="key-parameters">${parametersHtml(k.parameters)}</div>` : ""}</article>`).join("") || `<p>${m.noKeyMatches}</p>`}</div>
        ${!simple && mode === "openpgp" ? `<div class="export-settings"><label for="export-mode">${m.exportMode}</label><select id="export-mode"><option value="full" ${privateExportMode === "full" ? "selected" : ""}>${m.exportFull}</option><option value="minimal" ${privateExportMode === "minimal" ? "selected" : ""}>${m.exportMinimal}</option></select><label class="checkbox-label"><input id="key-armor" type="checkbox" ${keyArmor ? "checked" : ""}>${m.keyArmor}</label><label for="export-password">${m.passwordOptional}</label><input id="export-password" type="password" autocomplete="off"></div>` : ""}
        <div class="actions"><button id="export-key" class="secondary" ${disabled()}>${m.exportKey}</button><button id="export-file" class="secondary" ${disabled()}>${m.exportSave}</button><button id="backup-key" class="secondary" ${disabled()}>${mode === "pq" ? m.backupKey : m.exportPrivate}</button><button id="export-paperkey" class="secondary" ${busy || !keyOutput ? "disabled" : ""}>${m.paperkeyBtn}</button></div>
        ${mode === "pq" ? `<div class="unlock-row"><label for="unlock-password">${m.password}</label><input id="unlock-password" type="password" autocomplete="off"><button id="unlock" class="secondary" ${disabled()}>${m.unlock}</button><button id="lock" class="quiet" ${disabled()}>${m.lock}</button></div><p class="session-indicator ${snapshot.unlocked ? "active" : ""}">${snapshot.unlocked ? `${m.unlocked} · ${snapshot.unlocked.slice(0, 16)}…` : m.locked}</p>` : ""}
        <label for="key-output">${m.output}</label><textarea id="key-output" class="mono result" rows="5" readonly>${escape(keyOutput)}</textarea>${paperkeyPreviewHtml(paperkeyData, m, desktop && !busy)}` : `<p class="empty">${m.noKeys}</p>`}
    </section>${!simple && mode === "openpgp" ? keyBatchReportHtml(advancedKeyState.batch,m) + keyManagementHtml(selectedDetails, m, language, desktop && !busy, snapshot.key_management?.passphrase_change !== false, keyArmor, profiles()) + trustManagementHtml(selectedDetails, keys(), m, desktop && !busy) + smartcardHtml(cardStatus, selectedDetails, m, language, desktop && !busy) : ""}`;
}

function roadmap() {
  const m = t();
  return `${title(m.projectTitle, m.projectHint)}<div class="milestones">${[1, 2, 3].map(n => `<section class="panel milestone"><span class="milestone-number">0${n}</span><h2>${m[`milestone${n}` as "milestone1"]}</h2><p>${m[`milestone${n}Text` as "milestone1Text"]}</p></section>`).join("")}</div><section class="panel project-notes"><h2>Taqbaylit · OpenPGP · PQ</h2><p>${m.translationNote}</p><p>${m.docs}</p><p class="small">Rust + Tauri 2 · GPL-3.0-or-later · Azrem ${appVersion}</p></section>`;
}

function render() {
  stashDocument();
  const m = t();
  const viewMode = currentViewMode();
  const simple = isSimpleView();
  if (simple && !SIMPLE_PAGES.has(page)) page = "workspace";
  document.documentElement.lang = language;
  const navEntries: readonly [typeof page, string][] = simple
    ? [["workspace", "▤"], ["identities", "◇"], ["keyservers", "⇄"]]
    : [["workspace", "▤"], ["identities", "◇"], ["organization", "◉"], ["keyservers", "⇄"], ["workspaceProfiles", "▣"], ["engines", "⚙"], ["roadmap", "◈"]];
  app.innerHTML = `<aside class="sidebar"><a class="brand" href="#" aria-label="Azrem"><img src="/azrem.svg" alt=""><span>Azrem<span class="brand-version">${appVersion} / DESKTOP</span></span></a><p class="tagline">${m.tagline}</p><nav>${navEntries.map(([item, icon]) => `<button data-page="${item}" class="nav-item ${page === item ? "active" : ""}" ${busy ? "disabled" : ""}><span class="nav-icon">${icon}</span>${m[item]}</button>`).join("")}</nav><div class="sidebar-bottom"><span class="local-badge"><span class="dot"></span>${m.local}</span><div class="view-mode-setting" title="${escape(m.viewHelp)}"><label>${m.viewMode}</label><div id="view-mode-switch" class="view-mode-switch" role="group" aria-label="${escape(m.viewMode)}"><button type="button" data-view-mode="simple" class="${viewMode === "simple" ? "active" : ""}" aria-pressed="${viewMode === "simple"}" ${busy ? "disabled" : ""}>${m.viewSimple}</button><button type="button" data-view-mode="advanced" class="${viewMode === "advanced" ? "active" : ""}" aria-pressed="${viewMode === "advanced"}" ${busy ? "disabled" : ""}>${m.viewAdvanced}</button></div></div><label for="language">${m.language}</label><select id="language" ${busy ? "disabled" : ""}><option value="fr" ${language === "fr" ? "selected" : ""}>Français</option><option value="en" ${language === "en" ? "selected" : ""}>English</option><option value="kab" ${language === "kab" ? "selected" : ""}>Taqbaylit</option></select><button type="button" id="open-onboarding" class="quiet sidebar-guide-btn" ${busy ? "disabled" : ""}>? ${escape(m.obOpenButton)}</button></div></aside>
    <div class="main"><header><div class="mode-switch" aria-label="PQ / OpenPGP"><button data-mode="pq" class="mode-button quantum ${mode === "pq" ? "active" : ""}" ${busy ? "disabled" : ""}><span class="mode-icon">✧</span><span><strong>${m.pqMode}</strong><small>${m.pqHint}</small></span></button><button data-mode="openpgp" class="mode-button ${mode === "openpgp" ? "active" : ""}" ${busy ? "disabled" : ""}><span class="mode-icon">◇</span><span><strong>${m.classic}</strong><small>${m.classicHint}</small></span></button></div><span class="profile-indicator" title="${escape(workspaceData().profiles.find(profile => profile.id === workspaceData().active_id)?.directory || "")}">${m.activeProfile}: <strong>${escape(workspaceData().profiles.find(profile => profile.id === workspaceData().active_id)?.name || "Default")}</strong></span><span class="header-label">${mode === "pq" ? "FRODOKEM / HQC / SLH-DSA" : "OPENPGP (COMPAT)"}</span></header>
    ${!desktop ? `<div class="preview" role="note">${m.preview}</div>` : ""}<main>${page === "workspace" ? workspace() : page === "identities" ? identities() : page === "organization" ? organizationHtml(organizationData(), groupStates(), keys(), mode, editingGroup, editingCategory, m, desktop && !busy) : page === "keyservers" ? keyserversHtml(keyserverState, keys(), markedKeys, mode === "openpgp", m, desktop && !busy) : page === "workspaceProfiles" ? workspaceHtml(workspaceData(), profileParent, backupPath, backupPreview, backupReport, m, language, desktop && !busy) + syncHtml(syncState, m, language, desktop && !busy) + applicationHtml(applicationStatus,vaultEditor,m,disabled(),snapshot.generation_profiles||previewProfiles) + interchangeHtml() + shamirHtml(shamirState, m, desktop && !busy) + paperkeyPreviewHtml(paperkeyData, m, desktop && !busy) : page === "engines" ? enginesHtml(engineState, m, language, desktop && !busy, mode === "openpgp") : roadmap()}</main>
    <footer><div id="status" class="status ${status.key === "error" ? "error" : status.key === "valid" ? "success" : status.key === "unverified" ? "warning" : ""}" role="status" aria-live="polite"><span class="dot"></span><span>${busy ? m.busy : `${m[status.key]} ${escape(status.detail)}`}</span></div><code>${mode === "pq" ? "AZREM PQ v2" : "OPENPGP"}</code></footer></div>`;
  let chrome=document.getElementById("window-chrome-host");if(!chrome){chrome=document.createElement("div");chrome.id="window-chrome-host";app.before(chrome);}chrome.innerHTML=windowChromeHtml(m,appVersion,desktop);
  const themeLabels:Record<ThemeId,string>={azrem:m.themeDefault,material:m.themeMaterial,fluent:m.themeFluent,"high-contrast":m.themeContrast,nord:m.themeNord,djurdjura:m.themeDjurdjura,"pax-romana":m.themePaxRomana};
  const appearance=document.createElement("div");appearance.className="appearance-setting";appearance.innerHTML=`<label for="theme-select">${m.theme}</label><select id="theme-select" title="${escape(m.themeHelp)}">${themeIds.map(id=>`<option value="${id}">${escape(themeLabels[id])}</option>`).join("")}</select>`;document.querySelector(".sidebar-bottom")!.append(appearance);
  if(page==="roadmap")document.querySelector("main")!.insertAdjacentHTML("beforeend",fontNoticeHtml(m));
  if(page==="workspaceProfiles"){const host=document.createElement("div");host.id="browser-bridge-host";document.querySelector("main")!.append(host);updateBrowserBridgePanel();}
  const taskHost=document.createElement("div");taskHost.id="extension-task-host";taskHost.innerHTML=extensionTaskHtml(extensionTask,m);document.querySelector(".main header")!.after(taskHost);
  document.querySelectorAll<HTMLButtonElement>("[data-page]").forEach(button=>{if(button.dataset.page===page)button.setAttribute("aria-current","page");});
  document.querySelectorAll<HTMLButtonElement>(".mode-button").forEach(button=>button.setAttribute("aria-pressed",String(button.classList.contains("active"))));
  if(page==="engines"&&fileJob){const host=document.createElement("div");host.id="file-job";host.innerHTML=fileJobHtml(fileJob,fileJobError,m,language);document.querySelector("main")!.append(host);}
  bind();
  if(extensionTaskActive(extensionTask))document.querySelectorAll<HTMLInputElement|HTMLButtonElement|HTMLSelectElement|HTMLTextAreaElement>(".main button,.main input,.main select,.main textarea").forEach(element=>{
    const documentTask=extensionTask?.document_id!=null,other=extensionTask?.document_id!==activeDocumentId;
    const allowed=element.id==="extension-task-cancel"||documentTask&&(element.matches("[data-document],#new-document,#duplicate-document,#document-name")||other&&element.matches("#input,#signature,#close-document"));
    element.disabled=!allowed;
  });
  if(applicationStatus?.locked && page!=="workspaceProfiles") {document.querySelector("main")!.innerHTML=lockedApplicationHtml(applicationStatus,m,disabled());bindApplicationControls();}
  document.documentElement.style.setProperty("--editor-font-size",`${applicationStatus?.preferences.editor_font_size||13}px`);
  if(applicationStatus?.configured){const indicator=document.createElement("span");indicator.id="session-save-status";indicator.className="small";document.querySelector("footer")?.append(indicator);}
  updateSessionMessage();
  if(initializingApplication)document.querySelectorAll<HTMLInputElement|HTMLSelectElement|HTMLTextAreaElement|HTMLButtonElement>(".main button,.main input,.main select,.main textarea,.sidebar button,#language").forEach(element=>{element.disabled=true;});
  syncThemeControl();
  if (nativeEditor()) document.querySelector(".header-label")!.textContent = providerDocument()?"SOP / OPENPGP":"rPGP / RFC 9980";
  if (page === "engines" && mode === "openpgp") {
    const label = document.querySelector(".header-label");
    if (label) label.textContent = engineState.selected === "rpgp" ? "rPGP / RFC 9980" : engineState.selected === "gnupg" ? "GNU PRIVACY GUARD" : "SOP / OPENPGP";
  }
}

function stashDocument() {
  Object.assign(activeDocument(), { input, output, signature, verification, recipients: [...recipients], groups: [...recipientGroups], signer, signatureMode, status: { ...status } });
}

function loadDocument(document: EditorDocument) {
  activeDocumentId = document.id; mode = document.mode; lastDocument[mode] = document.id;
  input = document.input; output = document.output; signature = document.signature; verification = document.verification;
  recipients = [...document.recipients]; recipientGroups = [...document.groups]; signer = document.signer; signatureMode = document.signatureMode; status = { ...document.status };
  scheduleSessionSave();
}

function selectDocument(id: number) {
  if (busy) return;
  const document = documents.find(document => document.id === id); if (!document) return;
  stashDocument(); loadDocument(document); keyFilter = emptyFilter(); tab = "text"; render();
}

function loadModeDocument(next: Mode): boolean {
  stashDocument();
  let document = documents.find(document => document.id === lastDocument[next]) || documents.find(document => document.mode === next);
  if (!document) { if (documents.length >= 16) { setStatus("error", t().documentLimit); return false; } document = newDocument(next); documents.push(document); }
  loadDocument(document); return true;
}

function markDocumentDirty() {
  const document = activeDocument(); document.dirty = true;
  const label = globalThis.document.querySelector(`[data-document-label="${document.id}"]`);
  if (label) label.textContent = `${documentTitle(document, t())} *`;
  scheduleSessionSave();
}

function addDocument(kind: EditorDocument["kind"], duplicate = false) {
  if (busy) return;
  if (documents.length >= 16) { setStatus("error", t().documentLimit); return; }
  stashDocument();
  const document = newDocument(mode, kind);
  if (duplicate) Object.assign(document, structuredClone(activeDocument()), { id: document.id, title: `${documentTitle(activeDocument(), t())} (2)`, dirty: true });
  documents.push(document); loadDocument(document); tab = "text"; render();
}

async function closeDocument() {
  if (busy) return;
  if(extensionTaskActive(extensionTask)&&extensionTask?.document_id===activeDocumentId)return;
  const current = activeDocument();
  const epoch=applicationEpoch;
  if (current.dirty && !await confirmThemed(t().closeUnsaved,t())) return;
  if(epoch!==applicationEpoch||!documents.includes(current))return;
  const index = documents.indexOf(current); documents.splice(index, 1);
  const next = documents.find(document => document.mode === mode) || newDocument(mode);
  if (!documents.includes(next)) documents.push(next);
  loadDocument(next); render();
}

async function openEditorDocuments(mail: boolean) {
  if (busy || !desktop) return;
  try {
    const chosen = await open({ multiple: true, directory: false });
    const paths = typeof chosen === "string" ? [chosen] : chosen || [];
    if (documents.length + paths.length > 16) { setStatus("error", t().documentLimit); return; }
    stashDocument();
    for (const path of paths) {
      const result = await request<Eml & { text: string }>({ kind: "mail", operation: { op: mail ? "open" : "open_text", path } });
      if (!result) break;
      const document = newDocument(mode, mail ? "mail" : "text"); document.title = baseName(path);
      if (mail) document.mail.source = result; else document.input = result.text;
      documents.push(document); loadDocument(document); tab = "text";
    }
  } catch (error) { setStatus("error", String(error)); }
  render();
}

async function saveEditorText(result: boolean) {
  const text = result ? output : input;
  try {
    const path = await save({ defaultPath: `${attachmentSaveName(documentTitle(activeDocument(), t()))}${result ? ".result.txt" : ".txt"}` }); if (!path) return;
    const saved = await request<Operation>({ kind: "mail", operation: { op: "save_text", text, path } });
    if (saved) { setStatus("saved", saved.path || ""); if (!result && !output && !signature) activeDocument().dirty = false; }
  } catch (error) { setStatus("error", String(error)); }
  render();
}

function mailDraftChanged() {
  activeDocument().mail.result = null; globalThis.document.getElementById("mail-result")?.replaceChildren(); markDocumentDirty(); setStatus("ready");
}

function mailKeysChanged() {
  if (activeDocument().kind !== "mail") return;
  const mail = activeDocument().mail;
  if (mail.source?.view.verification) { mail.source.view = opaqueView(mail.source.view); setStatus("ready"); render(); }
  else if (!mail.source) mailDraftChanged();
}

async function addMailAttachments() {
  try {
    const paths = await open({ multiple: true, directory: false }); const selected = typeof paths === "string" ? [paths] : paths || [];
    const mail = activeDocument().mail;
    if (mail.attachments.length + selected.length > 32) { setStatus("error", t().mailAttachmentLimit); return; }
    mail.attachments.push(...selected.map(path => ({ kind: "file" as const, path }))); if (selected.length) mailDraftChanged();
  } catch (error) { setStatus("error", String(error)); }
  render();
}

async function composeMail(protection: "plain" | "sign" | "encrypt" | "encrypt_sign") {
  if (mode !== "openpgp" || protection !== "plain" && !validateAction(protection)) return;
  const password = operationPassword("sign"); if (password === false) return;
  const mail = activeDocument().mail; mail.result = null;
  markDocumentDirty();
  if (mail.options.require_encryption && ["plain", "sign"].includes(protection)) { setStatus("error", t().mailKeepEncryption); return; }
  const result = await request<Eml>({ kind: "mail", operation: { op: "compose", headers: mail.headers, text: mail.text, attachments: mail.attachments, protection, recipients, groups: recipientGroups, signer, password, options: { ...mail.options, protected_headers: protection === "plain" ? "none" : mail.options.protected_headers } } });
  if (result) { mail.result = result; markDocumentDirty(); setStatus("done", t().mailReady); }
  render();
}

async function processMail(action: "verify" | "decrypt" | "decrypt_verify") {
  const source = activeDocument().mail.source; if (!source) return;
  const password = operationPassword("sign"); if (password === false) return;
  source.view = opaqueView(source.view);
  render();
  const result = await request<MimeView>({ kind: "mail", operation: { op: "process", eml_base64: source.eml_base64, action, expected: signer, password } });
  if (result) {
    source.view = result;
    if (result.verification && !result.verified) setStatus("unverified");
    else if (result.verified) setStatus("valid", result.verification?.signatures[0]?.primary_fingerprint || "");
    else setStatus("done");
  }
  render();
}

async function saveMail(result: boolean) {
  const mail = activeDocument().mail; const eml = result ? mail.result : mail.source; if (!eml) return;
  try {
    const path = await save({ defaultPath: `${attachmentSaveName(documentTitle(activeDocument(), t()))}.eml` }); if (!path) return;
    const saved = await request<Operation>({ kind: "mail", operation: { op: "save_eml", eml_base64: eml.eml_base64, path } });
    if (saved) { setStatus("saved", saved.path || ""); if (result) activeDocument().dirty = false; }
  } catch (error) { setStatus("error", String(error)); }
  render();
}

async function extractMailAttachment(index: number) {
  const view = activeDocument().mail.source?.view; const attachment = view?.released && view.attachments[index]; if (!attachment) return;
  try {
    const path = await save({ defaultPath: attachmentSaveName(attachment.name) }); if (!path) return;
    const result = await request<Operation>({ kind: "mail", operation: { op: "save_attachment", data_base64: attachment.data_base64, path } }); if (result) setStatus("saved", result.path || "");
  } catch (error) { setStatus("error", String(error)); }
  render();
}

function copyMailDraft() {
  const view = activeDocument().mail.source?.view; if (!view?.released || documents.length >= 16) { setStatus("error", t().documentLimit); return; }
  stashDocument(); const document = newDocument("openpgp", "mail"); document.dirty = true;
  document.mail.headers = effectiveMailHeaders(view); document.mail.text = view.text ?? view.html_source ?? "";
  document.mail.headers.message_id = ""; document.mail.headers.date = "";
  document.mail.options.require_encryption = view.encrypted || view.kind === "encrypted";
  document.mail.attachments = view.attachments.map(attachment => ({ kind: "data", name: attachmentSaveName(attachment.name), media_type: attachment.media_type, data_base64: attachment.data_base64, content_id: attachment.content_id }));
  documents.push(document); loadDocument(document); render();
}

async function respondMail(response: "reply" | "reply_all" | "forward_inline" | "forward_attachment") {
  const mail = activeDocument().mail; if (!mail.source || busy) return;
  if (documents.length >= 16) { setStatus("error", t().documentLimit); return; }
  const password = passwordValue("operation-password");
  const draft = await request<{ headers: Headers; text: string; attachments: Attachment[]; options: MailOptions }>({ kind: "mail", operation: { op: "respond", eml_base64: mail.source.eml_base64, response, identity: mail.replyIdentity, expected: signer, password } });
  if (draft) {
    stashDocument(); const document = newDocument("openpgp", "mail"); document.dirty = true; document.title = draft.headers.subject;
    document.mail.headers = draft.headers; document.mail.text = draft.text; document.mail.options = draft.options;
    document.mail.attachments = draft.attachments.map(attachment => ({ kind: "data", name: attachmentSaveName(attachment.name), media_type: attachment.media_type, data_base64: attachment.data_base64, content_id: attachment.content_id }));
    documents.push(document); loadDocument(document); render();
  } else render();
}

function setStatus(key: typeof status.key, detail = "") {
  status = { key, detail };
  const element = document.getElementById("status");
  if (element) { element.className = `status ${key === "error" ? "error" : key === "valid" ? "success" : key === "unverified" ? "warning" : ""}`; element.innerHTML = `<span class="dot"></span><span>${t()[key]} ${escape(detail)}</span>`; }
}

async function request<T>(payload: Record<string, unknown>): Promise<T | undefined> {
  if (!desktop) { setStatus("error", t().desktopNeeded); return; }
  const epoch=applicationEpoch;
  busy = true;
  document.querySelectorAll<HTMLButtonElement | HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement>("button, input, select, textarea").forEach(el => { el.disabled = true; });
  const statusElement = document.getElementById("status");
  if (statusElement) statusElement.textContent = t().busy;
  try {
    const result = await invoke<T>("azrem", { request: payload });
    if(epoch!==applicationEpoch && ["text","mail","engines"].includes(String(payload.kind)))return;
    setStatus("done");
    return result;
  } catch (error) { setStatus("error", String(error)); return undefined; }
  finally { busy = false; }
}

async function update(payload: Record<string, unknown>) {
  const next = await request<Snapshot>(payload);
  if (next) {
    adoptSnapshot(next);
    if (next.engine_error && mode === "openpgp") setStatus("error", next.engine_error);
    else if (next.import_report) setStatus("done", `${t().importSummary} : ${next.import_report.imported} / ${next.import_report.unchanged} / ${next.import_report.secret_imported}`);
    if (mode === "openpgp" && selected && next.details === undefined) {
      try {
        const details = await invoke<Certificate>("azrem", { request: { kind: "key_details", fingerprint: selected } });
        selectedDetails = details?.primary?.fingerprint === selected ? details : null;
      } catch { selectedDetails = null; }
    }
  }
  render();
}

function adoptSnapshot(next: Snapshot & {application?:ApplicationStatus}) {
  if (snapshot.workspace && next.workspace && snapshot.workspace.active_id !== next.workspace.active_id) resetProfileEditor();
  snapshot = next;
  if(next.application){const wasLocked=applicationStatus?.locked;applicationStatus=next.application;if(next.application.locked && !wasLocked)clearLockedEditor();}
  for (const space of ["openpgp", "pq"] as const) { const available = next.generation_profiles?.[space]; if (available?.length && !available.some(profile => profile.id === generationProfile[space])) generationProfile[space] = available.find(profile => profile.default)?.id || available[0].id; }
  if (next.advanced_key_algorithms?.length) {
    const available = next.advanced_key_algorithms;
    if (!available.some(algorithm => algorithm.id === advancedKeyState.primary_algorithm && algorithm.primary)) advancedKeyState.primary_algorithm = available.find(algorithm => algorithm.primary)?.id || "rsa4096";
    for (const subkey of advancedKeyState.subkeys) if (!available.some(algorithm => algorithm.id === subkey.algorithm)) { const fallback = available.find(algorithm => subkey.usages.every(usage => algorithm.usages.includes(usage))) || available[0]; subkey.algorithm = fallback.id; subkey.usages = subkey.usages.filter(usage => fallback.usages.includes(usage)); }
  }
  if (!alternativeDocument()) {
    recipients = recipients.filter(fp => next[mode].some(k => k.fingerprint === fp && k.encrypt));
    if (signer && !next[mode].some(k => k.fingerprint === signer)) signer = "";
  }
  if (selected && !next[mode].some(k => k.fingerprint === selected)) { selected = ""; selectedDetails = null; }
  markedKeys = markedKeys.filter(fp => next[mode].some(k => k.fingerprint === fp));
  if (editingGroup && !organizationData().groups.some(g => g.id === editingGroup)) editingGroup = "";
  if (editingCategory && !categories().some(c => c.id === editingCategory)) editingCategory = "";
  if (keyFilter.category.startsWith("category:") && !categories().some(c => `category:${c.id}` === keyFilter.category)) keyFilter.category = "all";
  if (next.details !== undefined) selectedDetails = next.details?.primary.fingerprint === selected ? next.details : null;
}

function resetProfileEditor() {
  const document = newDocument("openpgp"); documents.splice(0, documents.length, document); activeDocumentId = document.id;
  lastDocument.openpgp = document.id; delete lastDocument.pq; mode = "openpgp"; tab = "text";
  input = ""; output = ""; signature = ""; verification = null; keyOutput = ""; signer = ""; recipients = []; recipientGroups = []; extraSigners = [];
  selected = ""; selectedDetails = null; markedKeys = []; keyFilter = emptyFilter(); editingGroup = ""; editingCategory = "";
  fileQueue = []; fileDirectories = []; fileSourceRoots = []; archiveGzip = true; outputFolder = ""; fileJob = null; fileJobError = ""; recoveredFileJob = false; fileOperation = "encrypt"; signatureMode = "detached";
  backupPath = ""; backupPreview = null; backupReport = null; profileParent = null; Object.assign(keyserverState, initialKeyserverState()); cardStatus = null; Object.assign(shamirState, initialShamirState()); paperkeyData = null;
  Object.assign(engineState, newEngineState());
  extensionTask=null;
  Object.assign(advancedKeyState, newAdvancedKeyState());
  applicationEpoch++;applicationStatus=null;vaultEditor=newVaultEditor();sessionGeneration=0;savedSessionGeneration=0;sessionMessage="";if(sessionTimer)clearTimeout(sessionTimer);
  packagePath="";packageKeyPath="";packagePreview=null;profileExportFormat="azbackup";
  browserStatus=null;browserDraft=null;browserWorking=false;
}

function clearLockedEditor() {
  const value=applicationStatus,job=fileJob;resetProfileEditor();if(job&&jobActive(job))fileJob=job;applicationStatus=value;if(value)value.locked=true;sessionMessage="";
}
function applyProfilePreferences(p:Preferences) {
  language=p.language;keyArmor=p.armor;if(!fileQueue.length)fileArmor=p.armor;
  generationProfile.openpgp=p.openpgp_profile;generationProfile.pq=p.pq_profile;
  keyserverState.server=p.keyserver;document.documentElement.style.setProperty("--editor-font-size",`${p.editor_font_size}px`);
}
function updateSessionMessage() {
  for(const id of ["session-save-status","profile-session-status"]){const element=document.getElementById(id);if(element)element.textContent=sessionMessage;}
}
function updateBrowserBridgePanel(){
  const host=document.getElementById("browser-bridge-host");if(!host)return;
  if(browserStatus&&(!browserDraft||browserDraft.profile_id!==workspaceData().active_id))browserDraft=bridgeDraft(browserStatus,workspaceData().active_id);
  host.innerHTML=browserBridgeHtml(browserStatus,browserDraft,t(),desktop,!!applicationStatus?.locked,browserWorking);
  bindBrowserBridgeControls();
}
async function browserOperation(operation:Record<string,unknown>,reset=false){
  if(!desktop||browserWorking)return;const epoch=applicationEpoch;browserWorking=true;updateBrowserBridgePanel();
  try{const result=await invoke<BrowserBridgeStatus>("azrem",{request:{kind:"browser_bridge",operation}});if(epoch!==applicationEpoch)return;if(result?.policy?.grants&&typeof result.available==="boolean"){browserStatus=result;if(reset)browserDraft=bridgeDraft(result,workspaceData().active_id);}}
  catch(error){if(epoch===applicationEpoch)setStatus("error",String(error));}
  finally{if(epoch===applicationEpoch){browserWorking=false;updateBrowserBridgePanel();}}
}
async function loadBrowserBridge(){await browserOperation({op:"status"});}
function bindBrowserBridgeControls(){
  document.querySelectorAll<HTMLButtonElement>("[data-browser-approve],[data-browser-reject]").forEach(button=>button.addEventListener("click",()=>{const ticket=button.dataset.browserApprove||button.dataset.browserReject;if(!ticket)return;const input=document.getElementById(`browser-password-${ticket}`) as HTMLInputElement|null;const password=input?.value||"";if(input)input.value="";void browserOperation({op:"resolve_text",ticket,approve:!!button.dataset.browserApprove,password});}));
  on("browser-bridge-refresh","click",()=>{void loadBrowserBridge();});
  on("browser-bridge-enabled","change",()=>{if(browserDraft)browserDraft.enabled=field("browser-bridge-enabled").checked;});
  on("browser-firefox-ids","input",()=>{if(browserDraft)browserDraft.firefox=field("browser-firefox-ids").value;});
  on("browser-chrome-ids","input",()=>{if(browserDraft)browserDraft.chrome=field("browser-chrome-ids").value;});
  on("browser-bridge-save","click",()=>{if(!browserDraft||!browserStatus)return;const clients=draftClients(browserDraft);if(browserDraft.enabled&&!clients.length){setStatus("error",t().browserBridgeNeedClient);return;}void browserOperation({op:"configure",profile_id:browserDraft.profile_id,clients,expected_revision:browserStatus.policy.revision},true);});
  on("browser-bridge-revoke","click",()=>{if(browserStatus)void browserOperation({op:"revoke_all",expected_revision:browserStatus.policy.revision},true);});
}
function scheduleSessionSave() {
  if(restoringSession)return;sessionGeneration++;
  if(!applicationStatus?.configured||applicationStatus.locked)return;
  sessionMessage=t().sessionPending;updateSessionMessage();if(sessionTimer)clearTimeout(sessionTimer);
  if(applicationStatus.preferences.autosave)sessionTimer=setTimeout(()=>{void flushSession().catch(error=>{sessionMessage=`${t().sessionFailed}: ${String(error)}`;updateSessionMessage();});},1000);
}
function enqueueApplication<T>(task:()=>Promise<T>):Promise<T> {
  const result=sessionQueue.catch(()=>{}).then(task);sessionQueue=result.then(()=>{},()=>{});return result;
}
async function flushSession(force=false) {
  if(extensionTaskActive(extensionTask)&&extensionTask?.document_id==null&&!force)return;
  if(sessionTimer){clearTimeout(sessionTimer);sessionTimer=null;}
  if(!applicationStatus?.configured||applicationStatus.locked){if(force)throw new Error(t().sessionNeedsVault);return;}
  if(!force&&savedSessionGeneration>=sessionGeneration)return;
  stashDocument();const captured=serializeSession(documents,activeDocumentId,mode,tab),generation=sessionGeneration,epoch=applicationEpoch,profile_id=workspaceData().active_id;
  await enqueueApplication(async()=>{
    if(epoch!==applicationEpoch||profile_id!==workspaceData().active_id||!applicationStatus||applicationStatus.locked)return;
    const result=await invoke<ApplicationStatus>("azrem",{request:{kind:"application",profile_id,operation:{op:"save_session",session:captured,expected_revision:applicationStatus.revision}}});
    if(epoch!==applicationEpoch)return;applicationStatus=result;savedSessionGeneration=Math.max(savedSessionGeneration,generation);sessionMessage=t().sessionSaved;updateSessionMessage();
  });
}
async function restoreEditorSession() {
  if(!applicationStatus?.configured||applicationStatus.locked)return;
  const epoch=applicationEpoch,profile_id=workspaceData().active_id;
  const result=await enqueueApplication(()=>invoke<{revision:number;session:EditorSession|null}>("azrem",{request:{kind:"application",profile_id,operation:{op:"load_session"}}}));
  if(epoch!==applicationEpoch||!result.session)return;const saved=result.session;restoringSession=true;
  try {
    const restored:EditorDocument[]=[];
    for(const record of saved.documents){
      const value=newDocument(record.mode,record.kind);Object.assign(value,{id:record.id,engine:record.engine,providerBinding:record.provider_binding||null,title:record.title,dirty:record.dirty,input:record.input,output:record.output,signature:record.signature,recipients:record.recipients,groups:record.groups,signer:record.signer,signatureMode:record.signature_mode,requirePq:record.require_pq,privateKey:record.private_key,im:record.im,verification:null,pq:null,status:{key:"ready",detail:t().sessionRestored}});
      if(record.mail){const mail=record.mail;value.mail.headers=mail.headers;value.mail.text=mail.text;value.mail.options=mail.options;value.mail.replyIdentity=mail.reply_identity;value.mail.attachments=mail.attachments.map(attachment=>attachment.kind==="file"?{kind:"file",path:attachment.path||"",media_type:attachment.media_type||undefined,content_id:attachment.content_id}:{kind:"data",name:attachment.name||"attachment.bin",media_type:attachment.media_type||"application/octet-stream",data_base64:attachment.data_base64||"",content_id:attachment.content_id});
        for(const [field,raw] of [["source",mail.source_eml],["result",mail.result_eml]] as const){if(raw){try{const view=await invoke<MimeView>("azrem",{request:{kind:"mail",operation:{op:"process",eml_base64:raw,action:"inspect",expected:"",password:null}}});value.mail[field]={eml_base64:raw,view};}catch{value.status={key:"error",detail:t().sessionFailed};}}}
      }restored.push(value);
    }
    if(epoch!==applicationEpoch)return;advanceDocumentSequence(restored.map(document=>document.id));documents.splice(0,documents.length,...restored);const selected=restored.find(document=>document.id===saved.active_id)||restored[0];loadDocument(selected);tab=saved.tab;lastDocument.openpgp=restored.find(document=>document.mode==="openpgp")?.id;lastDocument.pq=restored.find(document=>document.mode==="pq")?.id;lastDocument[mode]=selected.id;sessionGeneration=0;savedSessionGeneration=0;applicationStatus.revision=result.revision;sessionMessage=t().sessionRestored;
  } finally {restoringSession=false;}
  if(nativeDocument())await loadEngines();await loadEditorCatalog();render();
}
async function initializeApplicationState() {
  initializingApplication=true;render();
  try{
  if(!snapshot.application){await loadEditorCatalog();render();return;}
  applicationStatus=snapshot.application;
  if(applicationStatus.locked){clearLockedEditor();render();return;}
  applyProfilePreferences(applicationStatus.preferences);
  if(applicationStatus.configured&&applicationStatus.preferences.restore_session&&applicationStatus.has_session)await restoreEditorSession();
  else if(documents.length===1&&!activeDocument().dirty&&!input&&!output){restoringSession=true;const fresh=newDocument(applicationStatus.preferences.default_mode);documents.splice(0,documents.length,fresh);loadDocument(fresh);restoringSession=false;if(nativeDocument())await loadEngines();}
  await loadEditorCatalog();render();
  }finally{initializingApplication=false;render();if(page==="workspaceProfiles"){void loadBrowserBridge();void loadSyncConfig();}}
}
async function applicationOperation(operation:Record<string,unknown>,restore=false) {
  if(!applicationStatus)return;
  try {
    if(!["unlock","create","lock"].includes(String(operation.op)))await flushSession();
    const profile_id=workspaceData().active_id,epoch=applicationEpoch;
    const result=await enqueueApplication(()=>request<ApplicationStatus>( {kind:"application",profile_id,operation:{...operation,...("expected_revision" in operation?{expected_revision:applicationStatus!.revision}:{})}}));
    if(epoch!==applicationEpoch||profile_id!==workspaceData().active_id)return;
    if(result){applicationStatus=result;applyProfilePreferences(result.preferences);if(operation.op==="put_note"&&!vaultEditor.id)vaultEditor.id=result.entries.at(-1)?.id||null;if(result.locked)clearLockedEditor();else if(restore&&result.preferences.restore_session&&result.has_session)await restoreEditorSession();}
  }catch(error){setStatus("error",String(error));}
  render();
}
function preferencesFromForm():Preferences {
  return {language:field("prefs-language").value as Preferences["language"],default_mode:field("prefs-mode").value as Preferences["default_mode"],default_engine:field("prefs-engine").value as Preferences["default_engine"],armor:field("prefs-armor").checked,signature_mode:field("prefs-signature").value as Preferences["signature_mode"],openpgp_profile:field("prefs-openpgp-profile").value,pq_profile:field("prefs-pq-profile").value,keyserver:field("prefs-keyserver").value,autosave:field("prefs-autosave").checked,restore_session:field("prefs-restore").checked,auto_lock_minutes:Number(field("prefs-idle").value),editor_font_size:Number(field("prefs-font").value)};
}
function bindApplicationControls() {
  on("vault-create","click",()=>{const password=passwordValue("vault-create-password")||"",confirmation=passwordValue("vault-create-confirm");if(password!==confirmation){setStatus("error",t().mismatch);return;}if([...password].length<12){setStatus("error",t().requiredPassword);return;}stashDocument();void applicationOperation({op:"create",password,preferences:applicationStatus?.preferences||defaultPreferences(),session:serializeSession(documents,activeDocumentId,mode,tab),expected_revision:applicationStatus?.revision||0});});
  on("vault-unlock","click",()=>{void applicationOperation({op:"unlock",password:passwordValue("vault-unlock-password")||""},true);});
  on("vault-lock","click",()=>{void(async()=>{try{await flushSession(true);await applicationOperation({op:"lock"});}catch(error){setStatus("error",String(error));}})();});
  on("profile-preferences-form","submit",event=>{event.preventDefault();void applicationOperation({op:"preferences",preferences:preferencesFromForm(),expected_revision:applicationStatus?.revision||0});});
  on("session-save-now","click",()=>{void flushSession(true).then(()=>render()).catch(error=>{setStatus("error",String(error));});});
  on("session-restore","click",async()=>{const epoch=applicationEpoch;if(sessionGeneration>savedSessionGeneration&&!await confirmThemed(t().sessionRestoreConfirm,t()))return;if(epoch!==applicationEpoch)return;if(sessionTimer)clearTimeout(sessionTimer);void restoreEditorSession().catch(error=>{setStatus("error",String(error));});});
  on("session-erase","click",()=>{void applicationOperation({op:"save_session",session:null,expected_revision:applicationStatus?.revision||0});});
  on("vault-new-note","click",()=>{vaultEditor=newVaultEditor();render();});
  on("vault-item-name","input",()=>{vaultEditor.name=field("vault-item-name").value;});
  on("vault-note-content","input",()=>{vaultEditor.content=field("vault-note-content").value;});
  on("vault-save-note","click",()=>{void applicationOperation({op:"put_note",id:vaultEditor.id,name:vaultEditor.name,content:vaultEditor.content,expected_revision:applicationStatus?.revision||0});});
  document.querySelectorAll<HTMLButtonElement>("[data-vault-read]").forEach(button=>button.addEventListener("click",()=>{void(async()=>{await flushSession();const epoch=applicationEpoch,profile_id=workspaceData().active_id;const result=await enqueueApplication(()=>request<{revision:number;entry:VaultEditor}>({kind:"application",profile_id,operation:{op:"read_entry",id:button.dataset.vaultRead}}));if(epoch!==applicationEpoch||profile_id!==workspaceData().active_id)return;if(result){vaultEditor=result.entry;if(applicationStatus)applicationStatus.revision=result.revision;}render();})().catch(error=>{setStatus("error",String(error));});}));
  on("vault-delete-item","click",async()=>{const id=vaultEditor.id,epoch=applicationEpoch;if(!id||!await confirmThemed(t().vaultDeleteConfirm,t()))return;if(epoch!==applicationEpoch||vaultEditor.id!==id)return;vaultEditor=newVaultEditor();void applicationOperation({op:"delete_entry",id,expected_revision:applicationStatus?.revision||0});});
  on("vault-add-file","click",()=>{void(async()=>{const path=await selectFile();if(path)await applicationOperation({op:"put_file",path,expected_revision:applicationStatus?.revision||0});})().catch(error=>{setStatus("error",String(error));});});
  on("vault-export-item","click",()=>{void(async()=>{if(!vaultEditor.id)throw new Error(t().vaultEntryMissing);const id=vaultEditor.id,profile_id=workspaceData().active_id;const path=await save({defaultPath:attachmentSaveName(vaultEditor.name)});if(path&&profile_id===workspaceData().active_id)await applicationOperation({op:"export_entry",id,path});})().catch(error=>{setStatus("error",String(error));});});
  on("vault-change-phrase","click",()=>{const current=passwordValue("vault-current-password")||"",password=passwordValue("vault-new-password")||"",confirmation=passwordValue("vault-new-confirm");if(password!==confirmation){setStatus("error",t().mismatch);return;}void applicationOperation({op:"change_phrase",current,password,expected_revision:applicationStatus?.revision||0});});
}

function interchangeHtml() {
  if(!applicationStatus||applicationStatus.locked)return "";const m=t(),disabledValue=disabled();
  return `<section class="panel workspace-panel"><h2>${m.profileExportFormat}</h2><select id="profile-export-format" ${disabledValue}><option value="azbackup" ${profileExportFormat==="azbackup"?"selected":""}>Azrem .azbackup</option><option value="gfp" ${profileExportFormat==="gfp"?"selected":""}>${m.gfpFormat}</option></select><p class="small">${m.gfpHelp}</p><h2>${m.keyPackageTitle}</h2><p>${m.keyPackageHelp}</p><p>${m.markedKeys}: ${markedKeys.length}</p><label class="checkbox-label"><input id="key-package-private" type="checkbox" ${disabledValue}>${m.keyPackagePrivate}</label><label for="key-package-pin">${m.keyPackagePin}</label><input id="key-package-pin" type="password" autocomplete="off" ${disabledValue}><label for="key-package-password">${m.passwordOptional}</label><input id="key-package-password" type="password" autocomplete="off" ${disabledValue}><button id="key-package-export" class="primary" ${disabledValue}>${m.keyPackageExport}</button><div class="actions"><button id="key-package-choose" class="secondary" ${disabledValue}>${m.keyPackageChoose}</button><button id="key-package-choose-key" class="secondary" ${disabledValue}>${m.keyPackageChooseKey}</button></div><code>${escape(packagePath)}</code><br><code>${escape(packageKeyPath)}</code><button id="key-package-inspect" class="secondary" ${disabledValue}>${m.keyPackageInspect}</button>${packagePreview?`<div id="key-package-preview">${packagePreview.keys.map(key=>`<p>${escape(key.label)} <code>${escape(key.fingerprint)}</code>${key.secret?` · ${m.privateKey}`:""}</p>`).join("")}<code>${escape(packagePreview.digest)}</code><button id="key-package-import" class="primary" ${disabledValue}>${m.keyPackageImport}</button></div>`:""}</section>`;
}
async function keyPackageOperation(action:"export"|"inspect"|"import") {
  const pin=passwordValue("key-package-pin")||"",key_password=passwordValue("key-package-password"),profile=workspaceData().active_id;
  try {
    if(action==="export"){
      if(!markedKeys.length||markedKeys.length>128){setStatus("error",t().bulkKeyLimit);return;}const fingerprints=[...markedKeys],privateKeys=field("key-package-private").checked;
      const path=await save({defaultPath:"Azrem-keys.gfpack"});if(!path)return;const key_path=await save({defaultPath:path.replace(/\.gfpack$/i,"")+".key"});if(!key_path)return;if(profile!==workspaceData().active_id)throw new Error(t().profileChanged);
      const result=await request<Operation>({kind:"workspace",operation:{op:"interchange",operation:{op:"export_key_package",path,key_path,pin,fingerprints,private:privateKeys,key_password}}});if(result)setStatus("saved",result.path||"");
    } else {
      if(!packagePath||!packageKeyPath)throw new Error(t().restoreChoose);
      const operation={op:action==="inspect"?"inspect_key_package":"import_key_package",path:packagePath,key_path:packageKeyPath,pin,...(action==="import"?{expected_digest:packagePreview?.digest,key_password}:{})};
      if(action==="inspect"){packagePreview=null;const result=await request<{digest:string;keys:Key[]}>({kind:"workspace",operation:{op:"interchange",operation}});if(result)packagePreview=result;}
      else {await workspaceOperation({op:"interchange",operation});packagePreview=null;}
    }
  }catch(error){setStatus("error",String(error));}render();
}

async function workspaceOperation(operation: Record<string, unknown>, switched = false, restored = false) {
  const next = await request<Snapshot>({ kind: "workspace", operation });
  if (next) { adoptSnapshot(next); if (restored) backupPreview = null; setStatus("done", restored ? t().restoreSaved : switched ? t().profileSwitched : t().profileSaved); }
  else { try { adoptSnapshot(await invoke<Snapshot>("azrem", { request: { kind: "workspace", operation: { op: "list" } } })); } catch { /* Keep the last known profile visible. */ } }
  if (next && switched) { try { fileJob = await invoke<JobSnapshot | null>("azrem", { request: { kind: "file_job_current" } }); } catch (error) { fileJobError = String(error); } }
  render();
}

async function switchProfile(id: string) {
  stashDocument();
  try{await flushSession();}catch(error){setStatus("error",String(error));return;}
  const hasContent = engineState.input || engineState.output || engineState.signature || documents.some(document => document.dirty || document.input || document.output || document.signature || document.mail.source || document.mail.text);
  const epoch=applicationEpoch;
  if (hasContent && !(applicationStatus?.configured&&!applicationStatus.locked&&applicationStatus.preferences.autosave) && !await confirmThemed(t().profileSwitchConfirm,t())) return;
  if(epoch!==applicationEpoch)return;
  await workspaceOperation({ op: "switch", id, expected_revision: workspaceData().revision }, true);
  await initializeApplicationState();
}

async function chooseProfileParent() {
  try { const path = await open({ directory: true, multiple: false }); if (typeof path === "string") profileParent = path; }
  catch (error) { setStatus("error", String(error)); }
  render();
}

async function attachProfile() {
  const name = field("attach-profile-name").value;
  try { const directory = await open({ directory: true, multiple: false }); if (typeof directory === "string") await workspaceOperation({ op: "attach", directory, name, expected_revision: workspaceData().revision }); }
  catch (error) { setStatus("error", String(error)); }
}

async function createProfileBackup() {
  const password = field("backup-password").value;
  if ([...password].length < 12) { setStatus("error", t().requiredPassword); return; }
  if (password !== field("backup-confirm").value) { setStatus("error", t().mismatch); return; }
  const include_private = field("backup-private").checked; const key_password = passwordValue("backup-key-password");const include_application=!!field("backup-application")?.checked;
  passwordValue("backup-password"); passwordValue("backup-confirm"); backupReport = null;
  try {
    if(include_application)await flushSession();
    const active = workspaceData().profiles.find(profile => profile.id === workspaceData().active_id);
    const profile=workspaceData().active_id;const path = await save({ defaultPath: `${attachmentSaveName(active?.name || "Azrem")}.${profileExportFormat}` }); if (!path) return;if(profile!==workspaceData().active_id)throw new Error(t().profileChanged);
    const operation=profileExportFormat==="gfp"?{op:"interchange",operation:{op:"export_gfp",path,include_private,include_application,password,key_password}}:{op:"backup",path,include_private,include_application,password,key_password};
    const result = await request<{ path: string; backup: BackupSummary }>({ kind: "workspace", operation });
    if (result) { backupReport = result.backup; setStatus("saved", `${t().backupSaved}: ${result.path}`); }
  } catch (error) { setStatus("error", String(error)); }
  render();
}

async function chooseBackup() {
  try { const path = await open({ multiple: false, directory: false }); if (typeof path === "string") { backupPath = path; backupPreview = null; } }
  catch (error) { setStatus("error", String(error)); }
  render();
}

async function inspectBackup() {
  if (!backupPath) { setStatus("error", t().backupNeedFile); return; }
  const password = passwordValue("restore-password"); if (!password) { setStatus("error", t().backupNeedPassword); return; }
  backupPreview = null;
  const operation=backupPath.toLowerCase().endsWith(".gfp")?{op:"interchange",operation:{op:"inspect_gfp",path:backupPath,password,key_password:passwordValue("restore-preview-key-password")}}:{op:"inspect_backup",path:backupPath,password};
  const result = await request<BackupSummary>({ kind: "workspace", operation });
  if (result) backupPreview = result;
  render();
}

async function restoreProfile() {
  if (!backupPreview || !backupPath) { setStatus("error", t().backupNeedFile); return; }
  const password = passwordValue("restore-password"); if (!password) { setStatus("error", t().backupNeedPassword); return; }
  const key_password = passwordValue("restore-key-password"); const name = field("restore-name").value;
  const vault_password=passwordValue("restore-vault-password");const fields={path:backupPath,password,key_password,vault_password,name,parent:profileParent,expected_digest:backupPreview.digest,expected_revision:workspaceData().revision};
  await workspaceOperation(backupPath.toLowerCase().endsWith(".gfp")?{op:"interchange",operation:{op:"import_gfp",...fields}}:{op:"restore",...fields},false,true);
}

async function engineRequest(operation: Record<string, unknown>, catalog = false) {
  const external=["register","recheck","diagnose","module"].includes(String(operation.op)) || ["text","file"].includes(String(operation.op)) && !["gnupg","rpgp"].includes(String((operation.settings as {engine:string})?.engine));
  const result = external?await startExtensionTask(operation):await request<EngineCatalog & Operation>({ kind: "engines", operation });
  if (result && catalog) {
    engineState.catalog = result;
    if(["recheck","private_access"].includes(String(operation.op))&&typeof operation.id==="string")delete engineState.privateKeys[operation.id];
    if (!["rpgp", "gnupg"].includes(engineState.selected) && !result.extensions.providers.some(provider => provider.id === engineState.selected && providerReady(provider))) resetEngineSelection("rpgp");
    const known = new Set(engineKeys(engineState).map(key => key.fingerprint));
    engineState.recipients = engineState.recipients.filter(id => known.has(id));
    if (!known.has(engineState.identity)) engineState.identity = "";
    if (!known.has(engineState.expected)) engineState.expected = "";
    if (!known.has(engineState.exportKey)) engineState.exportKey = "";
    if (operation.op === "import" && operation.engine === "gnupg") { try { adoptSnapshot(await invoke<Snapshot>("azrem", { request: { kind: "bootstrap" } })); } catch { /* The studio still has its fresh key list. */ } }
    setStatus("done", t().engineSaved);
  }
  return result;
}

function bindExtensionTaskControls(){
  on("extension-task-cancel","click",()=>{if(!extensionTask)return;void invoke<ExtensionTask>("azrem",{request:{kind:"extension_task_cancel",id:extensionTask.id}}).then(task=>{if(extensionTask?.id===task.id){extensionTask=task;updateExtensionTaskPanel();}}).catch(error=>setStatus("error",String(error)));});
  on("extension-task-dismiss","click",()=>{if(!extensionTaskActive(extensionTask)){extensionTask=null;updateExtensionTaskPanel();}});
}
function updateExtensionTaskPanel(){const host=document.getElementById("extension-task-host");if(host){host.innerHTML=extensionTaskHtml(extensionTask,t());bindExtensionTaskControls();}}
async function followExtensionTask(task:ExtensionTask,epoch:number):Promise<(EngineCatalog&Operation)|undefined>{
  while(extensionTaskActive(task)){
    if(epoch!==applicationEpoch)return;
    extensionTask=task;updateExtensionTaskPanel();
    await new Promise(resolve=>setTimeout(resolve,300));
    task=await invoke<ExtensionTask>("azrem",{request:{kind:"extension_task_status",id:task.id}});
  }
  if(epoch!==applicationEpoch)return;
  extensionTask=task;
  if(sessionGeneration>savedSessionGeneration)void flushSession().catch(error=>{sessionMessage=`${t().sessionFailed}: ${String(error)}`;updateSessionMessage();});
  if(task.state==="completed")return task.result as EngineCatalog&Operation;
  taskFailureStatus(task);
}
function taskFailureStatus(task:ExtensionTask){
  const value={key:task.state==="cancelled"?"ready" as const:"error" as const,detail:task.state==="cancelled"?t().sopCancelled:task.error||t().sopTaskFailed};
  if(task.document_id!=null){const owner=documents.find(d=>d.id===task.document_id);if(owner&&owner.engine===`sop:${task.provider_id}`&&owner.providerBinding===task.provider_binding){owner.status=value;if(owner.id===activeDocumentId)setStatus(value.key,value.detail);}}
  else setStatus(value.key,value.detail);
}
async function startExtensionTask(operation:Record<string,unknown>){
  if(extensionTaskActive(extensionTask)){setStatus("error",t().sopRunning);return;}
  try{
    await flushSession();const epoch=applicationEpoch,profile_id=workspaceData().active_id;
    extensionTask=await invoke<ExtensionTask>("azrem",{request:{kind:"extension_task_start",profile_id,operation}});
    render();return await followExtensionTask(extensionTask,epoch);
  }catch(error){if(operation.document_id!=null){const owner=documents.find(d=>d.id===operation.document_id);if(owner){owner.status={key:"error",detail:String(error)};if(owner.id===activeDocumentId)setStatus("error",String(error));}}else setStatus("error",String(error));return;}
}

function resetEngineSelection(selected: string) {
  engineState.selected = selected; engineState.recipients = []; engineState.identity = ""; engineState.expected = ""; engineState.exportKey = "";
  engineState.output = ""; engineState.signature = ""; engineState.verification = null; engineState.pq = null;
}

async function moduleOperation(operation:Record<string,unknown>,catalog=true){
  const result=await engineRequest({op:"module",operation},catalog);
  if(result&&["recheck","install_package","rollback","publisher"].includes(String(operation.op))){engineState.moduleUi.parameters=Object.create(null);engineState.moduleUi.result=null;}
  render();return result;
}
async function runApplicationModule(id:string){
  const entry=engineState.catalog?.modules?.modules.find(e=>e.manifest.id===id);if(!entry)return;
  stashDocument();const owner=activeDocument(),action=selectedModuleAction(entry,engineState.moduleUi),epoch=applicationEpoch;
  engineState.moduleUi.result=null;
  const result=await moduleOperation({op:"invoke",id,binding:entry.binding,action:action.id,parameters:engineState.moduleUi.parameters[`${id}:${action.id}`]||{},profile_id:workspaceData().active_id,document:action.context==="document"&&owner.kind==="text"?{id:owner.id,text:owner.input}:null,selection:action.requires.includes("selection_public")?engineState.recipients:[],selection_engine:engineState.selected==="gnupg"?"gnupg":"rpgp"},false);
  if(result&&epoch===applicationEpoch){engineState.moduleUi.result=result as unknown as ModuleResponse;render();}
}
async function applyModulePanel(index:number){
  const result=engineState.moduleUi.result,target=result?.module_result.target,panel=result?.module_result.output.panels[index],epoch=applicationEpoch;
  if(!target||!panel||panel.type!=="text"||!panel.apply_input)return;
  stashDocument();const owner=documents.find(d=>d.id===target.document_id),original=owner?.input;
  if(!owner||owner.kind!=="text"||target.profile_id!==workspaceData().active_id){setStatus("error",t().modulesStale);return;}
  const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(original))),b=>b.toString(16).padStart(2,"0")).join("");
  stashDocument();
  if(epoch!==applicationEpoch||engineState.moduleUi.result!==result||!documents.includes(owner)||owner.input!==original||digest!==target.input_sha256){setStatus("error",t().modulesStale);return;}
  owner.input=panel.text;owner.output="";owner.signature="";owner.verification=null;owner.pq=null;owner.dirty=true;owner.status={key:"ready",detail:""};
  if(owner.id===activeDocumentId)loadDocument(owner);scheduleSessionSave();engineState.moduleUi.result=null;render();
}
function bindApplicationModules(){
  on("module-package-browse","click",()=>{void(async()=>{try{const path=await selectFile();if(!path)return;const epoch=applicationEpoch;engineState.moduleUi.packages.preview=null;const result=await moduleOperation({op:"inspect_package",path},false);if(result&&epoch===applicationEpoch){const preview=(result as unknown as {package_preview:PackagePreview}).package_preview;engineState.moduleUi.packages={path,preview,publisherLabel:preview.manifest.name};render();}}catch(error){setStatus("error",String(error));}})();});
  on("module-publisher-label","input",()=>{engineState.moduleUi.packages.publisherLabel=field("module-publisher-label").value;});
  const authorize=(publisher:Pick<Publisher,"key"|"fingerprint"|"label">,enabled:boolean)=>moduleOperation({op:"publisher",...publisher,enabled,expected_revision:engineState.catalog?.modules?.publishers?.revision||0});
  on("module-publisher-trust","click",()=>{const ui=engineState.moduleUi.packages;if(ui.preview)void authorize({key:ui.preview.publisher_key,fingerprint:ui.preview.publisher_fingerprint,label:ui.publisherLabel},true);});
  document.querySelectorAll<HTMLButtonElement>("[data-publisher-toggle]").forEach(button=>button.addEventListener("click",()=>{const publisher=engineState.catalog?.modules?.publishers?.publishers.find(p=>p.fingerprint===button.dataset.publisherToggle);if(publisher)void authorize({key:publisher.key,fingerprint:publisher.fingerprint,label:publisher.label},!publisher.enabled);}));
  on("module-package-install","click",()=>{const ui=engineState.moduleUi.packages;if(ui.preview)void moduleOperation({op:"install_package",path:ui.path,expected_digest:ui.preview.package_sha256,expected_revision:engineState.catalog?.modules?.revision||0});});
  on("module-package-cleanup","click",()=>{void moduleOperation({op:"cleanup",expected_revision:engineState.catalog?.modules?.revision||0});});
  on("module-register","click",()=>{void(async()=>{try{const path=await selectFile();if(path)await moduleOperation({op:"register",path,expected_revision:engineState.catalog?.modules?.revision||0});}catch(error){setStatus("error",String(error));}})();});
  document.querySelectorAll<HTMLElement>("[data-module-card]").forEach(card=>{
    const id=card.dataset.moduleCard!,entry=engineState.catalog?.modules?.modules.find(e=>e.manifest.id===id);if(!entry)return;
    const action=selectedModuleAction(entry,engineState.moduleUi);
    card.querySelector<HTMLSelectElement>("[data-module-action]")?.addEventListener("change",event=>{engineState.moduleUi.actions[id]=(event.target as HTMLSelectElement).value;render();});
    card.querySelectorAll<HTMLInputElement|HTMLSelectElement|HTMLTextAreaElement>("[data-module-field]").forEach(element=>element.addEventListener("input",()=>{
      const field=action.fields.find(f=>f.id===element.dataset.moduleField);if(!field)return;
      const values=engineState.moduleUi.parameters[`${id}:${action.id}`]??=Object.create(null);values[field.id]=field.type==="boolean"?(element as HTMLInputElement).checked:field.type==="integer"?Number(element.value):element.value;
    }));
    for(const kind of ["enable","recheck","remove","save","revoke","run","rollback","isolation"] as const){
      card.querySelector<HTMLButtonElement>(`[data-module-${kind}]`)?.addEventListener("click",()=>{
        if(kind==="run"){void runApplicationModule(id);return;}
        const expected_revision=engineState.catalog?.modules?.revision||0;
        if(kind==="rollback"){void moduleOperation({op:"rollback",id,binding:entry.binding,expected_revision});return;}
        if(kind==="isolation"){void moduleOperation({op:"configure",id,binding:entry.binding,expected_revision,isolation:entry.isolation==="bubblewrap"?"none":"bubblewrap",enabled:false,grants:[],timeout_seconds:entry.timeout_seconds});return;}
        if(kind==="recheck"||kind==="remove"){void moduleOperation({op:kind,id,expected_revision});return;}
        const grants=kind==="revoke"?[]:kind==="save"?Array.from(card.querySelectorAll<HTMLInputElement>("[data-module-grant]:checked"),e=>e.dataset.moduleGrant as ModuleCapability):entry.grants;
        const timeout_seconds=kind==="save"?Number(card.querySelector<HTMLInputElement>("[data-module-timeout]")?.value):entry.timeout_seconds;
        void moduleOperation({op:"configure",id,binding:entry.binding,enabled:kind==="revoke"?false:kind==="enable"?!entry.enabled:entry.enabled,grants,timeout_seconds,expected_revision});
      });
    }
  });
  document.querySelectorAll<HTMLButtonElement>("[data-module-apply]").forEach(button=>button.addEventListener("click",()=>{void applyModulePanel(Number(button.dataset.moduleApply)).catch(error=>setStatus("error",String(error)));}));
}

function invalidateEngineVerification() {
  engineState.verification = null; engineState.pq = null; document.getElementById("engine-verification")?.remove(); document.getElementById("engine-pq-status")?.remove(); setStatus("ready");
}

async function loadEngines() {
  if (!desktop || mode !== "openpgp" || extensionTaskActive(extensionTask)) return;
  await engineRequest({ op: "list" }, true); render();
}
async function loadEditorCatalog(){
  if(!desktop||mode!=="openpgp"||applicationStatus?.locked||extensionTaskActive(extensionTask))return;
  const epoch=applicationEpoch;
  try{const catalog=await invoke<EngineCatalog>("azrem",{request:{kind:"engines",operation:{op:"list"}}});if(epoch===applicationEpoch&&catalog?.extensions?.providers&&catalog.rpgp?.keys)engineState.catalog=catalog;}catch{/* Missing providers must not select another engine. */}
}

async function changeEditorEngine() {
  if (busy || mode !== "openpgp" || activeDocument().kind !== "text") return;
  const engine = field("editor-engine").value;
  if (engine !== "gnupg" && engine !== "rpgp"&&!/^sop:[0-9a-f]{32}$/i.test(engine)) return;
  if (engine === activeDocument().engine) return;
  activeDocument().engine = engine as EditorDocument["engine"]; activeDocument().privateKey = "";
  activeDocument().providerBinding=engine.startsWith("sop:")?engineState.catalog?.extensions.providers.find(p=>p.id===engine.slice(4))?.binding||null:null;
  if(engine.startsWith("sop:")){activeDocument().im=false;if(!["encrypt","verify"].includes(fileOperation))fileOperation="encrypt";}
  recipients = []; recipientGroups = []; signer = ""; output = "";
  signatureMode = "detached"; keyFilter = emptyFilter(); tab = "text";
  updateFileDestinations();
  resetVerification(); setStatus("ready"); markDocumentDirty(); stashDocument(); render();
  if (engine === "rpgp") await loadEngines();
}

async function generateNativeKey() {
  const password = passwordValue("engine-password") || ""; const confirmation = passwordValue("engine-confirm");
  if ([...password].length < 12) { setStatus("error", t().requiredPassword); return; }
  if (password !== confirmation) { setStatus("error", t().mismatch); return; }
  await engineRequest({ op: "generate", profile: engineState.generation, uid: engineState.uid, password }, true); render();
}

async function importEngineKey() {
  const password = passwordValue("engine-password");
  try { const path = await selectFile(); if (path) await engineRequest({ op: "import", engine: engineState.selected, path, password }, true); }
  catch (error) { setStatus("error", String(error)); }
  render();
}

async function exportEngineKey(privateKey: boolean) {
  if (!engineState.exportKey) { setStatus("error", t().keySelectionNeeded); return; }
  const password = passwordValue("engine-password");
  try {
    const path = await save({ defaultPath: `${engineState.exportKey}${privateKey ? ".private" : ""}.${engineState.armor ? "asc" : "pgp"}` });
    if (path) { const result = await engineRequest({ op: "export", engine: engineState.selected, fingerprint: engineState.exportKey, private: privateKey, armor: engineState.armor, path, password }); if (result) setStatus("saved", result.path || ""); }
  } catch (error) { setStatus("error", String(error)); }
  render();
}

function engineSettings(action: string) {
  return { engine: engineState.selected,provider_binding:engineState.catalog?.extensions.providers.find(p=>p.id===engineState.selected)?.binding||null, action, recipients: [...engineState.recipients], private_key: engineState.identity, expected: engineState.expected, armor: engineState.armor, require_pq: engineState.requirePq };
}

async function runEngine(action: string, file: boolean) {
  if ((action === "encrypt" || action === "encrypt_sign") && !engineState.recipients.length) { setStatus("error", t().engineChooseRecipients); return; }
  if ((action === "sign" || action === "encrypt_sign" || engineState.selected !== "gnupg" && ["decrypt", "decrypt_verify"].includes(action)) && !engineState.identity) { setStatus("error", t().engineChoosePrivate); return; }
  const password = passwordValue("engine-password"); const settings = engineSettings(action);
  const input = engineState.input; const signature = engineState.signature;
  engineState.output = ""; engineState.verification = null; engineState.pq = null; render();
  try {
    let operation: Record<string, unknown>;
    if (file) {
      const source = await selectFile(); if (!source) return;
      const signaturePath = action === "verify" ? await selectFile() : null; if (action === "verify" && !signaturePath) return;
      const suffix = action === "sign" ? settings.armor ? ".sig.asc" : ".sig" : action === "encrypt" || action === "encrypt_sign" ? settings.armor ? ".asc" : ".pgp" : ".decrypted";
      const destination = action !== "verify" ? await save({ defaultPath: `${source}${suffix}` }) : null; if (action !== "verify" && !destination) return;
      if(!["gnupg","rpgp"].includes(settings.engine)){
        const provider=engineState.catalog?.extensions.providers.find(p=>p.id===settings.engine);
        if(!provider||!providerReady(provider)||!provider.binding){setStatus("error",t().sopDocumentUnavailable);return;}
        if(settings.require_pq){setStatus("error",t().enginePqHelp);return;}
        const privateOperation=!["encrypt","verify"].includes(action);
        busy=true;fileJobError="";fileJob=null;fileJob=await invoke<JobSnapshot>("azrem",{request:{kind:"file_job_start",batch:{operation:{task:"crypto",mode:"openpgp",action,provider:{id:provider.id,binding:provider.binding,require_pq:settings.require_pq,...(privateOperation?{private_key:settings.private_key}:{})},recipients:[...settings.recipients],groups:[],signer:settings.expected,options:{armor:settings.armor,signature_mode:"detached"}},files:[{source,signature:signaturePath,destination}],password:privateOperation?password:null}}});
        render();void pollFileJob(fileJob.id);return;
      }
      operation = { op: "file", settings, source, signature: signaturePath, destination, password };
    } else operation = { op: "text", settings, input, signature, password };
    const result = await engineRequest(operation);
    if (result) {
      engineState.output = result.output || "";
      if (action === "sign" && !file) engineState.signature = engineState.output;
      engineState.verification = result.verification || null; engineState.pq = result.pq ?? null;
      if (result.verification && !result.verification.all_valid) setStatus("unverified");
      else if (result.verification?.all_valid) setStatus("valid", result.verification.signatures[0]?.primary_fingerprint || "");
      else if (result.path) setStatus("saved", result.path);
      else setStatus("done");
    }
  } catch (error) { busy=false;setStatus("error", String(error)); }
  render();
}

async function registerExtension() {
  let argumentsValue: unknown; try { argumentsValue = JSON.parse(engineState.args); } catch { setStatus("error", t().engineArgsError); return; }
  if (!Array.isArray(argumentsValue) || argumentsValue.some(value => typeof value !== "string")) { setStatus("error", t().engineArgsError); return; }
  await engineRequest({ op: "register", name: engineState.extensionName, program: engineState.program, arguments: argumentsValue, expected_revision: engineState.catalog?.extensions.revision || 0 }, true); render();
}

async function runTrust(operation: Record<string, unknown>, password: string | null = null) {
  const next = await request<Snapshot>({ kind: "manage_trust", operation, password });
  if (next) {
    adoptSnapshot(next);
    if (selected && next.details === undefined) {
      try { selectedDetails = await invoke<Certificate>("azrem", { request: { kind: "key_details", fingerprint: selected } }); } catch { selectedDetails = null; }
    }
    setStatus("done", t().trustSaved);
  } else await resyncAfterManagementFailure();
  render();
}

async function organize(operation: Record<string, unknown>) {
  const next = await request<Snapshot>({ kind: "organize", expected_revision: organizationData().revision, operation });
  if (next) { adoptSnapshot(next); setStatus("done", t().organizationSaved); }
  else await resyncAfterManagementFailure();
  render();
}

function selectedValues(selector: string): string[] { return Array.from(document.querySelectorAll<HTMLInputElement>(`${selector}:checked`), input => input.value); }

async function updateMarkedCategory(remove: boolean) {
  if (!markedKeys.length) { setStatus("error", t().noMarkedKeys); return; }
  const category = categories().find(c => c.id === field("bulk-category").value);
  if (!category) { setStatus("error", t().keyUnknown); return; }
  const fingerprints = remove ? category.fingerprints.filter(fp => !markedKeys.includes(fp)) : [...new Set([...category.fingerprints, ...markedKeys])];
  await organize({ op: "put_category", id: category.id, mode: category.mode, name: category.name, color: category.color, fingerprints });
}

async function applyGroupTrust() {
  const next = await request<Snapshot>({ kind: "group_trust", group: editingGroup, level: field("group-trust-level").value });
  if (next) {
    adoptSnapshot(next);
    if (selected) {
      try { selectedDetails = await invoke<Certificate>("azrem", { request: { kind: "key_details", fingerprint: selected } }); } catch { selectedDetails = null; }
    }
    setStatus("done", t().trustSaved);
  } else await resyncAfterManagementFailure();
  render();
}

function clearKeyserverResults() {
  keyserverState.results = null; keyserverState.preview = null; keyserverState.report = null; keyserverState.vksUpload = null; keyserverState.vksVerify = null;
  for (const id of ["keyserver-results", "keyserver-preview", "keyserver-report", "vks-report"]) document.getElementById(id)?.replaceChildren();
}

function clearWkdPreview() {
  keyserverState.wkdPreview = null;
  document.getElementById("wkd-preview")?.replaceChildren();
}

async function searchWkd() {
  const email = keyserverState.wkdEmail.trim();
  if (!email.includes("@") || email.length < 3) { setStatus("error", t().wkdEmptyEmail); return; }
  clearWkdPreview();
  const result = await request<WkdPreviewResult>({ kind: "wkd_preview", email });
  if (result) keyserverState.wkdPreview = result;
  render();
}

async function importWkd() {
  if (mode !== "openpgp" || !keyserverState.wkdPreview) return;
  const { email, certificate } = keyserverState.wkdPreview;
  const next = await request<Snapshot>({ kind: "wkd_import", email, fingerprint: certificate.primary.fingerprint });
  if (next) {
    adoptSnapshot(next);
    keyserverState.wkdPreview = null;
    setStatus("done", `${t().importSummary}: ${next.import_report?.imported || 0} / ${next.import_report?.unchanged || 0} / ${next.import_report?.secret_imported || 0}`);
  } else await resyncAfterManagementFailure();
  render();
}

async function uploadVks() {
  if (mode !== "openpgp") return;
  if (markedKeys.length !== 1) { setStatus("error", t().vksNeedOneKey); return; }
  keyserverState.vksUpload = null; keyserverState.vksVerify = null;
  const result = await request<VksUploadResult>({ kind: "vks_upload", server: keyserverState.server, fingerprint: markedKeys[0] });
  if (result) { keyserverState.vksUpload = result; setStatus("done", t().ksDone); }
  render();
}

async function runSmartcard(operation: Record<string, unknown>, refreshKeyring = false) {
  if (mode !== "openpgp") return;
  const result = await request<Snapshot & { card_status?: CardStatus }>({ kind: "smartcard", operation });
  if (result) {
    if (result.card_status) cardStatus = result.card_status;
    if (refreshKeyring && result.openpgp) {
      adoptSnapshot(result);
      if (selected) {
        try { selectedDetails = await invoke<Certificate>("azrem", { request: { kind: "key_details", fingerprint: selected } }); } catch { selectedDetails = null; }
      }
    }
    if (operation.op !== "status") setStatus("done", t().scDone);
  }
  render();
}

async function verifyVks() {
  if (mode !== "openpgp" || !keyserverState.vksUpload) return;
  const addresses = selectedValues(".vks-verify-address");
  if (!addresses.length) { setStatus("error", t().vksNeedAddresses); return; }
  const result = await request<VksVerifyResult>({ kind: "vks_request_verify", server: keyserverState.vksUpload.server, token: keyserverState.vksUpload.token, addresses, locale: language });
  if (result) { keyserverState.vksVerify = result; setStatus("done", t().vksVerifySent); }
  render();
}

async function searchKeyserver() {
  if ([...keyserverState.query.trim()].length < 3) { setStatus("error", t().ksEmptyQuery); return; }
  clearKeyserverResults();
  const result = await request<SearchResult>({ kind: "keyserver_search", server: keyserverState.server, query: keyserverState.query });
  if (result) keyserverState.results = result;
  render();
}

async function previewKeyserver(reference: string) {
  keyserverState.preview = null;
  const result = await request<Certificate>({ kind: "keyserver_preview", server: keyserverState.server, reference });
  if (result) keyserverState.preview = result;
  render();
}

async function mutateKeyserver(kind: "keyserver_import" | "keyserver_publish" | "keyserver_refresh") {
  if (mode !== "openpgp") return;
  if (kind !== "keyserver_import" && (!markedKeys.length || markedKeys.length > 20)) { setStatus("error", t().ksNeedKeys); return; }
  const fingerprint = keyserverState.preview?.primary.fingerprint;
  if (kind === "keyserver_import" && !fingerprint) return;
  keyserverState.report = null;
  const next = await request<Snapshot>({ kind, server: keyserverState.server, ...(kind === "keyserver_import" ? { fingerprint } : { fingerprints: [...markedKeys] }) });
  if (next) {
    adoptSnapshot(next);
    keyserverState.report = next.keyserver_report || null;
    if (selected) {
      try { selectedDetails = await invoke<Certificate>("azrem", { request: { kind: "key_details", fingerprint: selected } }); } catch { selectedDetails = null; }
    }
    if (kind === "keyserver_import") { keyserverState.preview = null; setStatus("done", `${t().importSummary}: ${next.import_report?.imported || 0} / ${next.import_report?.unchanged || 0} / ${next.import_report?.secret_imported || 0}`); }
    else if (next.keyserver_report?.items.some(item => !item.success)) setStatus("error", t().ksPartial);
    else setStatus("done", t().ksDone);
  } else await resyncAfterManagementFailure();
  render();
}

async function loadDetails() {
  selectedDetails = null;
  if (mode !== "openpgp" || !selected) { render(); return; }
  const fingerprint = selected;
  const details = await request<Certificate>({ kind: "key_details", fingerprint });
  if (details?.primary?.fingerprint === selected) selectedDetails = details;
  render();
}

function confirmedChange(): boolean {
  if (!field("confirm-key-change").checked) { setStatus("error", t().confirmationNeeded); return false; }
  return true;
}

async function advancedKeyRequest(operation: Record<string, unknown>) {
  const next = await request<Snapshot & Operation>({ kind: "keys", operation });
  if (!next) await resyncAfterManagementFailure();
  else if (next.openpgp) {
    adoptSnapshot(next);
    if (next.managed_fingerprint && next.details) { selected = next.managed_fingerprint; selectedDetails = next.details; }
    if (next.generation_report) { advancedKeyState.generation = next.generation_report; setStatus(next.generation_report.complete ? "done" : "error", next.generation_report.complete ? next.generation_report.fingerprint : `${t().advancedGenerationPartial} ${next.generation_report.error || ""}`); }
    else if (next.key_batch_report) {
      advancedKeyState.batch = next.key_batch_report;
      if (selected) { try { selectedDetails = await invoke<Certificate>("azrem", { request: { kind: "key_details", fingerprint: selected } }); } catch { selectedDetails = null; } }
      setStatus(next.key_batch_report.failed ? "error" : "done", `${t().bulkKeySucceeded}: ${next.key_batch_report.succeeded} · ${t().bulkKeyFailed}: ${next.key_batch_report.failed}`);
    } else setStatus("done", t().keyChanged);
  } else if (next.path) setStatus("saved", next.path);
  render();
}

async function advancedKeyDialog(dialog: () => Promise<string | string[] | null>, operation: (path: string) => Record<string, unknown>) {
  if (busy || !desktop || mode !== "openpgp") return;
  busy = true; render();
  try { const path = await dialog(); if (typeof path === "string") await advancedKeyRequest(operation(path)); }
  catch (error) { setStatus("error", String(error)); }
  finally { busy = false; render(); }
}

function addPhoto() {
  if (!selectedDetails) return;
  const fingerprint = selected, password = passwordValue("management-password");
  void advancedKeyDialog(() => open({ multiple: false, directory: false, filters: [{ name: "JPEG", extensions: ["jpg", "jpeg"] }] }), path => ({ op: "add_photo", fingerprint, path, password }));
}
function exportPhoto() {
  const fingerprint = selected, uid_hash = field("photo-uid").value;
  void advancedKeyDialog(() => save({ defaultPath: `${fingerprint}.${uid_hash}.jpg` }), path => ({ op: "export_photo", fingerprint, uid_hash, path }));
}
function exportSubkeys(privateKey: boolean) {
  const targets = selectedValues(".subkey-export-check"); if (!targets.length) { setStatus("error", t().keySelectionNeeded); return; }
  const fingerprint = selected, password = passwordValue("management-password"), armor = field("subkey-armor").checked;
  void advancedKeyDialog(() => save({ defaultPath: `${fingerprint}.subkeys${privateKey ? ".secret" : ".public"}.${armor ? "asc" : "gpg"}` }), path => ({ op: "export_subkeys", fingerprint, targets, private: privateKey, armor, path, password }));
}
function managePhoto(action: "revoke" | "delete") {
  if (!confirmedChange()) return;
  void advancedKeyRequest({ op: "manage_photo", fingerprint: selected, uid_hash: field("photo-uid").value, action, confirmed: true, password: passwordValue("management-password") });
}
function exportMarkedKeys(privateKey: boolean) {
  if (markedKeys.length < 1 || markedKeys.length > 128) { setStatus("error", t().bulkKeyLimit); return; }
  const fingerprints = [...markedKeys], password = passwordValue("bulk-key-password"), armor = keyArmor, exportMode = privateExportMode;
  advancedKeyState.batch = null;
  void advancedKeyDialog(() => open({ directory: true, multiple: false }), directory => ({ op: "batch", action: { op: "export", fingerprints, directory, private: privateKey, armor, mode: exportMode }, password }));
}

function refreshAdvancedGeneration() {
  const panel = document.getElementById("advanced-generation-panel");
  if (!panel) return;
  panel.innerHTML = advancedGenerationHtml(advancedKeyState, keyAlgorithms(), t(), disabled()); bindAdvancedGeneration();
}
function bindAdvancedGeneration() {
  on("advanced-comment", "input", () => { advancedKeyState.comment = field("advanced-comment").value; });
  on("advanced-primary", "change", () => { advancedKeyState.primary_algorithm = field("advanced-primary").value; });
  on("advanced-primary-sign", "change", () => { advancedKeyState.primary_sign = field("advanced-primary-sign").checked; });
  on("advanced-primary-expiry", "input", () => { advancedKeyState.primary_expiry = field("advanced-primary-expiry").value; });
  on("advanced-add-subkey", "click", () => { if (advancedKeyState.subkeys.length >= 8) return; const algorithm = keyAlgorithms().find(algorithm => algorithm.id === "cv25519") || keyAlgorithms().find(algorithm => algorithm.usages.includes("encrypt")); if (!algorithm) return; advancedKeyState.subkeys.push({ algorithm: algorithm.id, usages: ["encrypt"], expiry: "1y" }); refreshAdvancedGeneration(); });
  document.querySelectorAll<HTMLButtonElement>("[data-advanced-remove]").forEach(button => button.addEventListener("click", () => { advancedKeyState.subkeys.splice(Number(button.dataset.advancedRemove), 1); refreshAdvancedGeneration(); }));
  document.querySelectorAll<HTMLSelectElement>("[data-advanced-algorithm]").forEach(element => element.addEventListener("change", () => {
    const subkey = advancedKeyState.subkeys[Number(element.dataset.advancedAlgorithm)], algorithm = keyAlgorithms().find(algorithm => algorithm.id === element.value)!;
    subkey.algorithm = algorithm.id; subkey.usages = subkey.usages.filter(usage => algorithm.usages.includes(usage)); if (!subkey.usages.length) subkey.usages = [algorithm.usages[0]]; refreshAdvancedGeneration();
  }));
  document.querySelectorAll<HTMLInputElement>("[data-advanced-expiry]").forEach(element => element.addEventListener("input", () => { advancedKeyState.subkeys[Number(element.dataset.advancedExpiry)].expiry = element.value; }));
  document.querySelectorAll<HTMLInputElement>("[data-advanced-usage]").forEach(element => element.addEventListener("change", () => {
    const subkey = advancedKeyState.subkeys[Number(element.dataset.advancedUsage)], usage = element.value as KeyUsage;
    if (!element.checked) subkey.usages = subkey.usages.filter(value => value !== usage);
    else if (!subkey.algorithm.startsWith("rsa") && usage === "encrypt") subkey.usages = [usage];
    else subkey.usages = [...new Set([...subkey.usages.filter(value => subkey.algorithm.startsWith("rsa") || value !== "encrypt"), usage])];
    refreshAdvancedGeneration();
  }));
}

async function resyncAfterManagementFailure() {
  try {
    const next = await invoke<Snapshot>("azrem", { request: { kind: "bootstrap" } });
    adoptSnapshot(next);
    if (selected) {
      const details = await invoke<Certificate>("azrem", { request: { kind: "key_details", fingerprint: selected } });
      selectedDetails = details?.primary?.fingerprint === selected ? details : null;
    }
  } catch { selectedDetails = null; }
}

async function manageKey(operation: Record<string, unknown>, destructive = false, newPassword: string | null = null) {
  if (mode !== "openpgp" || !selectedDetails || selectedDetails.primary.fingerprint !== selected) { setStatus("error", t().keySelectionNeeded); return; }
  if (destructive && !confirmedChange()) return;
  const fingerprint = selected;
  const password = passwordValue("management-password");
  const next = await request<Snapshot>({ kind: "manage_key", fingerprint, operation: { ...operation, ...(destructive ? { confirmed: true } : {}) }, password, new_password: newPassword });
  if (next) { adoptSnapshot(next); setStatus("done", t().keyChanged); }
  else await resyncAfterManagementFailure();
  render();
}

async function saveRevocation() {
  if (!selectedDetails) { setStatus("error", t().keySelectionNeeded); return; }
  const fingerprint = selected;
  const reason = Number(field("revocation-reason").value);
  const description = field("revocation-description").value;
  const password = passwordValue("management-password");
  try {
    const path = await save({ defaultPath: `${fingerprint}.rev` });
    if (!path) return;
    const result = await request<Operation>({ kind: "save_revocation", fingerprint, reason, description, path, password });
    if (result) setStatus("saved", result.path || "");
  } catch (error) { setStatus("error", String(error)); }
  render();
}

async function importRevocation() {
  if (!selectedDetails || !confirmedChange()) return;
  const fingerprint = selected;
  try {
    const path = await selectFile();
    if (!path) return;
    const next = await request<Snapshot>({ kind: "import_revocation", fingerprint, path, confirmed: true });
    if (next) { adoptSnapshot(next); setStatus("done", t().keyChanged); }
    else await resyncAfterManagementFailure();
  } catch (error) { setStatus("error", String(error)); }
  render();
}

function expiryValue(prefix: string): string {
  const choice = field(`${prefix}-expiry`).value;
  return choice === "custom" ? field(`${prefix}-date`).value : choice;
}

function validateAction(action: Action): boolean {
  if(providerDocument()){
    if(!documentProviderReady()){setStatus("error",t().sopDocumentUnavailable);return false;}
    if(!actions().includes(action)){setStatus("error",t().editorUnsupported);return false;}
    if(!["encrypt","verify"].includes(action)&&!privateProviderKeys(documentProvider()).includes(["sign","encrypt_sign"].includes(action)?signer:activeDocument().privateKey)){setStatus("error",t().sopPrivateDenied);return false;}
    if(["decrypt","decrypt_verify"].includes(action)&&!keys().some(key=>key.secret&&key.fingerprint===activeDocument().privateKey)){setStatus("error",t().engineChoosePrivate);return false;}
    if(activeDocument().requirePq){setStatus("error",t().enginePqHelp);return false;}
  }
  if (nativeEditor() && action === "encrypt_symmetric") { setStatus("error", t().editorUnsupported); return false; }
  if (nativeDocument() && ["decrypt", "decrypt_verify"].includes(action) && !keys().some(key => key.fingerprint === activeDocument().privateKey && key.secret && key.encrypt)) { setStatus("error", t().engineChoosePrivate); return false; }
  if ((action === "encrypt" || action === "encrypt_sign") && !recipients.length && !recipientGroups.length) { setStatus("error", t().selectRecipient); return false; }
  if ((action === "encrypt" || action === "encrypt_sign") && recipientGroups.some(id => !groupStates().some(s => s.id === id && s.enabled))) { setStatus("error", t().groupUnavailable); return false; }
  if ((action === "sign" || action === "encrypt_sign") && !keys().some(k => k.fingerprint === signer && k.secret && k.sign)) { setStatus("error", t().privateSignerRequired); return false; }
  if (action === "verify" && mode === "pq" && !signer) { setStatus("error", t().selectSigner); return false; }
  return true;
}

function operationPassword(action: Action): string | null | false {
  const value = (document.getElementById("operation-password") as HTMLInputElement | null)?.value || null;
  if (action === "encrypt_symmetric") {
    if (!value || [...value].length < 12) { setStatus("error", t().requiredPassword); return false; }
    if (value !== field("symmetric-confirm").value) { setStatus("error", t().mismatch); return false; }
  }
  passwordValue("operation-password"); passwordValue("symmetric-confirm");
  return value;
}

function resetVerification() {
  verification = null;
  activeDocument().pq = null;
  document.getElementById("editor-pq-status")?.remove();
  if (status.key === "valid" || status.key === "unverified") setStatus("ready");
  document.getElementById("verification-report")?.remove();
}

function report(result: Operation) {
  verification = result.verification || null;
  if (verification && !verification.all_valid) setStatus("unverified", verification.signatures.length ? "" : t().noSignatures);
  else if (result.verified) setStatus("valid", `${result.fingerprint || ""}${result.path ? ` · ${t().saved} ${result.path}` : ""}`);
  else if (result.path) setStatus("saved", result.path);
  else setStatus("done");
}

async function textAction(action: Action) {
  if (busy || activeDocument().kind !== "text") return;
  if (!validateAction(action)) return;
  if(providerDocument()){const password=operationPassword(action);if(password!==false)await providerTextAction(action,password);return;}
  const password = operationPassword(action);
  if (password === false) return;
  const im = !!activeDocument().im; const im_phrase = passwordValue("editor-im-phrase");
  resetVerification(); output = ""; field("output").value = "";
  markDocumentDirty();
  const result = await request<Operation>(nativeEditor()
    ? { kind: "engines", operation: { op: "text", settings: { engine: "rpgp", action, recipients: [...recipients], private_key: ["sign", "encrypt_sign"].includes(action) ? signer : activeDocument().privateKey, expected: signer, armor: true, require_pq: activeDocument().requirePq }, input, signature, password, im, im_phrase } }
    : { kind: "text", mode, action, input, signature, recipients, groups: recipientGroups, signer, ...(mode === "openpgp" && extraSigners.length && ["sign", "encrypt_sign"].includes(action) ? { signers: [...new Set([signer, ...extraSigners].filter(Boolean))] } : {}), password, options: { armor: true, signature_mode: signatureMode }, im, im_phrase });
  if (result) {
    output = result.output || "";
    if (action === "sign" && (mode === "pq" || signatureMode === "detached")) signature = output;
    report(result);
    if (nativeEditor()) {
      if (action === "decrypt_verify" && (!result.verification?.all_valid || !result.verification.content_released)) output = "";
      activeDocument().pq = result.pq ?? null;
      if (result.verification?.all_valid) setStatus("valid", result.verification.signatures[0]?.primary_fingerprint || "");
    }
    markDocumentDirty();
  }
  render();
}
function applyProviderDocumentResult(owner:EditorDocument,result:Operation){
  owner.output=result.output||"";owner.verification=result.verification||null;owner.pq=result.pq??false;owner.dirty=true;
  if(result.action==="sign")owner.signature=owner.output;
  owner.status=result.verification?{key:result.verification.all_valid?"valid":"unverified",detail:result.verification.signatures[0]?.primary_fingerprint||""}:{key:"done",detail:""};
  if(activeDocumentId===owner.id)loadDocument(owner);else scheduleSessionSave();
}
async function providerTextAction(action:Action,password:string|null){
  const owner=activeDocument(),epoch=applicationEpoch,binding=owner.providerBinding,engine=owner.engine;
  resetVerification();output="";markDocumentDirty();stashDocument();
  const privateOperation=!["encrypt","verify"].includes(action);
  const operation={op:"text",document_id:owner.id,settings:{engine:sopId(owner),provider_binding:binding,action,recipients:[...owner.recipients],private_key:privateOperation?(["sign","encrypt_sign"].includes(action)?owner.signer:owner.privateKey):"",expected:owner.signer,armor:true,require_pq:owner.requirePq},input:owner.input,signature:owner.signature,password:privateOperation?password:null,im:false,im_phrase:null};
  const result=await startExtensionTask(operation);
  if(epoch!==applicationEpoch||!documents.includes(owner)||owner.engine!==engine||owner.providerBinding!==binding)return;
  if(result)applyProviderDocumentResult(owner,{...result,action});
  render();
}

async function selectFile(): Promise<string | null> {
  const result = await open({ multiple: false, directory: false });
  return typeof result === "string" ? result : null;
}

const detachedFileVerification = () => fileOperation === "verify" && (mode === "pq" || signatureMode === "detached");

function updateFileDestinations() {
  for (const file of fileQueue) file.destination = fileOperation === "verify" || !outputFolder ? null : `${outputFolder.replace(/[\\/]$/, "")}/${file.relative || baseName(file.source)}${queueSuffix()}`;
}

async function chooseTree() {
  if (busy || !desktop) return;
  try {
    busy = true; render();
    const root = await open({ multiple: false, directory: true });
    if (typeof root !== "string") return;
    if (fileOperation === "archive_create") {
      if (!fileQueue.some(file => file.source === root)) fileQueue.push({ source: root, destination: null, signature: null });
    } else {
      const plan = await invoke<{ root: string; files: { source: string; relative: string }[]; directories: string[] }>("azrem", { request: { kind: "file_tree", root } });
      const additions = plan.files.filter(file => !fileQueue.some(queued => queued.source === file.source));
      if (fileQueue.length + additions.length > 256) throw new Error(t().batchLimit);
      fileQueue.push(...additions.map(file => ({ ...file, destination: null, signature: null })));
      fileDirectories = [...new Set([...fileDirectories, ...plan.directories])]; fileSourceRoots = [...new Set([...fileSourceRoots, plan.root])];
    }
    updateFileDestinations();
  } catch (error) { setStatus("error", String(error)); }
  finally { busy = false; render(); }
}

async function chooseFileInputs() {
  if (busy || !desktop) return;
  busy = true; render();
  try {
    const selected = await open({ multiple: true, directory: false });
    const sources = typeof selected === "string" ? [selected] : selected || [];
    const additions = sources.filter(source => !fileQueue.some(file => file.source === source));
    if (fileQueue.length + additions.length > 256) setStatus("error", t().batchLimit);
    else { fileQueue.push(...additions.map(source => ({ source, destination: fileOperation !== "verify" && outputFolder ? `${outputFolder.replace(/[\\/]$/, "")}/${baseName(source)}${queueSuffix()}` : null, signature: null }))); }
  } catch (error) { setStatus("error", String(error)); }
  finally { busy = false; render(); }
}

async function chooseFileOutputFolder() {
  if (busy || !desktop) return;
  busy = true; render();
  try { const folder = await open({ multiple: false, directory: true }); if (typeof folder === "string") { outputFolder = folder; updateFileDestinations(); } }
  catch (error) { setStatus("error", String(error)); }
  finally { busy = false; render(); }
}

async function chooseFilePath(index: number, signature: boolean) {
  if (busy || !desktop || !fileQueue[index]) return;
  const file = fileQueue[index]; busy = true; render();
  try {
    const path = signature ? await selectFile() : await save({ defaultPath: file.destination || `${file.source}${queueSuffix()}` });
    if (path) { if (signature) file.signature = path; else file.destination = path; }
  } catch (error) { setStatus("error", String(error)); }
  finally { busy = false; render(); }
}

function renderFileProgress() {
  const container = document.getElementById("file-job"); if (!container) return;
  const openDetails = Array.from(container.querySelectorAll<HTMLDetailsElement>("details[open][data-file-detail]"), element => element.dataset.fileDetail);
  container.innerHTML = fileJobHtml(fileJob, fileJobError, t(), language);
  container.querySelectorAll<HTMLDetailsElement>("details[data-file-detail]").forEach(element => { element.open = openDetails.includes(element.dataset.fileDetail); });
}

async function pollFileJob(id: number) {
  if (fileJob?.id !== id) return;
  try {
    const next = await invoke<JobSnapshot>("azrem", { request: { kind: "file_job_status", id } });
    if (fileJob?.id !== id) return;
    fileJob = next; fileJobError = "";
    if (!jobActive(next)) {
      busy = false;
      if (next.state === "cancelled") setStatus("done", t().fileCancelled);
      else if (next.state === "completed_with_errors" || next.state === "failed") setStatus("error", t().filePartial);
      else setStatus("done", t().fileJobComplete);
      if (recoveredFileJob) { recoveredFileJob = false; try { adoptSnapshot(await invoke<Snapshot>("azrem", { request: { kind: "bootstrap" } })); } catch { /* Job results remain available. */ } }
      await loadEditorCatalog();
      render(); return;
    }
  } catch (error) { fileJobError = String(error); }
  renderFileProgress();
  window.setTimeout(() => { void pollFileJob(id); }, fileJobError ? 1000 : 250);
}

async function cancelFileJob() {
  if (!fileJob || !jobActive(fileJob)) return;
  try { fileJob = await invoke<JobSnapshot>("azrem", { request: { kind: "file_job_cancel", id: fileJob.id } }); fileJobError = ""; }
  catch (error) { fileJobError = String(error); }
  renderFileProgress();
}

async function fileAction() {
  if (busy || !desktop) return;
  if (nativeDocument() || activeDocument().im) { setStatus("error", t().editorUnsupported); return; }
  const action = fileOperation;
  if (!fileQueue.length || fileQueue.length > 256) { setStatus("error", t().batchLimit); return; }
  if (!archiveTask() && !validateAction(action as Action)) return;
  if (action !== "verify" && fileQueue.some(file => !file.destination)) { setStatus("error", t().batchNeedDestination); return; }
  if (detachedFileVerification() && fileQueue.some(file => !file.signature)) { setStatus("error", t().batchNeedSignature); return; }
  const password = archiveTask() ? null : operationPassword(action as Action); if (password === false) return;
  const batch = { operation: { ...(providerDocument()?{provider:{id:sopId(activeDocument()),binding:activeDocument().providerBinding,require_pq:activeDocument().requirePq}}:{}),task: archiveTask() ? action : "crypto", mode, action: archiveTask() ? "encrypt" : action, recipients: archiveTask() ? [] : [...recipients], groups: archiveTask() ? [] : [...recipientGroups], signer: archiveTask() ? "" : signer, ...(mode === "openpgp" && !archiveTask() && extraSigners.length && ["sign", "encrypt_sign"].includes(action) ? { signers: [...new Set([signer, ...extraSigners].filter(Boolean))] } : {}), options: { armor: fileArmor, signature_mode: signatureMode } }, files: fileQueue.map(file => ({ source: file.source, destination: action === "verify" ? null : file.destination, signature: detachedFileVerification() ? file.signature : null })), password, output_root: fileDirectories.length ? outputFolder || null : null, directories: fileOperation === "verify" ? [] : [...fileDirectories], source_roots: [...fileSourceRoots] };
  if(archiveTask())delete batch.operation.provider;
  if(providerDocument()&&!archiveTask()){
    if(!["encrypt","verify"].includes(action))Object.assign(batch.operation.provider!,{private_key:["sign","encrypt_sign"].includes(action)?signer:activeDocument().privateKey});
    else batch.password=null;
  }
  resetVerification(); busy = true; fileJob = null; fileJobError = ""; setStatus("ready"); render();
  try { fileJob = await invoke<JobSnapshot>("azrem", { request: { kind: "file_job_start", batch } }); render(); void pollFileJob(fileJob.id); }
  catch (error) { busy = false; setStatus("error", String(error)); render(); }
}

async function resumeFileJob() {
  if (busy || !fileJob?.resumable) return;
  const password = passwordValue("operation-password");
  busy = true; render();
  try { fileJob = await invoke<JobSnapshot>("azrem", { request: { kind: "file_job_resume", id: fileJob.id, password } }); fileJobError = ""; recoveredFileJob = true; render(); void pollFileJob(fileJob.id); }
  catch (error) { busy = false; fileJobError = String(error); setStatus("error", String(error)); render(); }
}

async function initialize() {
  busy = true; render();
  try {
    const current=await invoke<ExtensionTask|null>("azrem",{request:{kind:"extension_task_current"}});
    if(current&&typeof current.id==="number"&&extensionTaskActive(current)){
      if(current.workspace)snapshot.workspace=current.workspace;
      extensionTask=current;busy=false;page="engines";render();
      const result=await followExtensionTask(current,applicationEpoch);
      if(result?.extensions)engineState.catalog=result;
      await initialize();
      if(current.operation==="module_invoke"&&result&&current.profile_id===workspaceData().active_id&&!applicationStatus?.locked){engineState.moduleUi.result=result as unknown as ModuleResponse;render();return;}
      if(current.document_id!=null){
        const owner=documents.find(d=>d.id===current.document_id);
        if(owner&&owner.engine===`sop:${current.provider_id}`&&owner.providerBinding===current.provider_binding){if(result)applyProviderDocumentResult(owner,result);else if(extensionTask)taskFailureStatus(extensionTask);render();}
      }else if(result&&!result.extensions&&current.provider_id&&["text","file"].includes(current.operation||"")){
        resetEngineSelection(current.provider_id);await loadEngines();
        if(engineState.selected===current.provider_id){engineState.output=result.output||"";engineState.verification=result.verification||null;engineState.pq=result.pq??null;render();}
      }
      return;
    }
  }catch{/* Older bridges have no external task supervisor. */}
  try {
    const current = await invoke<JobSnapshot | null>("azrem", { request: { kind: "file_job_current" } });
    if (current && typeof current.id === "number" && Array.isArray(current.files)) {
      if (current.workspace) snapshot.workspace = current.workspace;
      fileJob = current; loadModeDocument(current.mode); fileOperation = current.task && current.task !== "crypto" ? current.task : current.action as Action; tab = "files";
      if(current.engine?.startsWith("sop:")){activeDocument().engine=current.engine as EditorDocument["engine"];activeDocument().providerBinding=current.provider_binding||null;activeDocument().requirePq=false;}
      if (jobActive(current)) { recoveredFileJob = true; render(); void pollFileJob(current.id); return; }
    }
  } catch { /* Older desktop bridges can still supply their bootstrap snapshot. */ }
  busy = false;
  await update({ kind: "bootstrap" });
  await initializeApplicationState();
}

function installApplicationLifecycle() {
  if(!desktop)return;
  void listen<{profile_id:string}>("azrem-vault-locked",event=>{if(event.payload.profile_id===workspaceData().active_id&&applicationStatus&&!applicationStatus.locked){applicationStatus.locked=true;clearLockedEditor();render();}}).catch(()=>{});
  let lastTouch=0,touchPending=false;
  const checkLock=async(op:"touch"|"lock_status")=>{
    const profile_id=workspaceData().active_id,epoch=applicationEpoch;
    try {
      const result=await invoke<{locked:boolean}>("azrem",{request:{kind:"application",profile_id,operation:{op}}});
      if(epoch===applicationEpoch&&profile_id===workspaceData().active_id&&result.locked&&applicationStatus&&!applicationStatus.locked){applicationStatus.locked=true;clearLockedEditor();render();}
    }catch{/* A profile switch or a shutting-down bridge can invalidate a probe. */}
  };
  const touch=()=>{if(!applicationStatus?.configured||applicationStatus.locked||touchPending||Date.now()-lastTouch<10000)return;lastTouch=Date.now();touchPending=true;void checkLock("touch").finally(()=>{touchPending=false;});};
  for(const event of ["keydown","pointerdown","input"])document.addEventListener(event,touch,{passive:true});
  let stopped=false,timer:ReturnType<typeof setTimeout>;
  const poll=async()=>{
    if(applicationStatus?.configured&&!applicationStatus.locked)await checkLock("lock_status");
    if(!stopped)timer=setTimeout(()=>{void poll();},5000);
  };
  timer=setTimeout(()=>{void poll();},5000);
  window.addEventListener("pagehide",()=>{stopped=true;clearTimeout(timer);},{once:true});
  try {
    let allowClose=false,saving=false,savingSince=0;
    void getCurrentWindow().onCloseRequested(async event=>{
      // The Rust close guard cancels/joins active batches. Tauri's listener
      // ultimately uses destroy(), so it must not bypass that native guard.
      const job=await invoke<{running:boolean}>("azrem",{request:{kind:"file_job_running"}});
      if(job.running){event.preventDefault();return;}
      if(allowClose||!applicationStatus?.configured||applicationStatus.locked||!applicationStatus.preferences.autosave)return;
      event.preventDefault();
      if(saving){
        if(Date.now()-savingSince<2000)return;
        if(await confirmThemed(t().sessionClosePending,t())){allowClose=true;await getCurrentWindow().close();}
        return;
      }
      saving=true;savingSince=Date.now();
      try{await flushSession();allowClose=true;await getCurrentWindow().close();}
      catch(error){allowClose=false;setStatus("error",`${t().sessionFailed}: ${String(error)}`);}
      finally{saving=false;}
    }).catch(()=>{});
  }catch{/* Browser IPC mocks do not expose a native window. */}
}

async function exportKey(secret: boolean, toFile: boolean) {
  if (!selected) { setStatus("error", t().selectSigner); return; }
  if (secret && !keys().some(k => k.fingerprint === selected && k.secret)) { setStatus("error", t().privateSignerRequired); return; }
  const password = secret ? passwordValue("export-password") : null;
  try {
    if (toFile) {
      const extension = mode === "pq" ? secret ? "azkey" : "azpub" : `${secret ? "secret." : ""}${keyArmor ? "asc" : "gpg"}`;
      const path = await save({ defaultPath: `${selected}.${extension}` });
      if (!path) return;
      const result = await request<Operation>({ kind: "save_export", mode, fingerprint: selected, secret, path, armor: keyArmor, export_mode: secret ? privateExportMode : "full", password });
      if (result) setStatus("saved", result.path || "");
    } else {
      const result = await request<Operation>({ kind: "export", mode, fingerprint: selected, secret, export_mode: "full", password });
      if (result) keyOutput = result.output || "";
    }
  } catch (e) { setStatus("error", String(e)); }
  render();
}

function on(id: string, event: string, handler: (event: Event) => void) { document.getElementById(id)?.addEventListener(event, handler); }

async function loadSyncConfig() {
  if (!desktop) return;
  try {
    const res = await invoke<{ config: SyncConfig }>("azrem", { request: { kind: "sync", operation: { op: "get_config" } } });
    if (res?.config) { syncState.config = res.config; syncState.loaded = true; if (page === "workspaceProfiles") render(); }
  } catch { /* keep default sync state */ }
}

function bind() {
  on("open-onboarding", "click", () => { page = "workspace"; onboardingStep = 1; render(); });
  on("onboarding-open", "click", () => { onboardingStep = 1; render(); });
  on("onboarding-dismiss", "click", () => { dismissOnboarding(); onboardingStep = null; render(); });
  on("onboarding-close", "click", () => { dismissOnboarding(); onboardingStep = null; render(); });
  on("onboarding-prev", "click", () => { onboardingStep = Math.max(1, (onboardingStep || 1) - 1); render(); });
  on("onboarding-next", "click", () => { onboardingStep = Math.min(4, (onboardingStep || 1) + 1); render(); });
  on("onboarding-go-keys", "click", () => { onboardingStep = null; page = "identities"; render(); });
  on("onboarding-finish-simple", "click", () => { dismissOnboarding(); onboardingStep = null; saveViewMode("simple"); render(); });
  on("onboarding-finish-advanced", "click", () => { dismissOnboarding(); onboardingStep = null; saveViewMode("advanced"); render(); });
  on("sync-reload", "click", () => { void loadSyncConfig(); });
  on("sync-transport", "change", () => { syncState.config.transport = field("sync-transport").value as SyncTransport; syncState.inspect = null; render(); });
  on("sync-choose-folder", "click", () => { void (async () => {
    try {
      const chosen = await open({ directory: true, multiple: false });
      if (typeof chosen === "string") { syncState.config.folder_path = chosen; syncState.inspect = null; render(); }
    } catch (e) { setStatus("error", String(e)); }
  })(); });
  on("sync-config-form", "submit", event => {
    event.preventDefault();
    const transport = field("sync-transport").value as SyncTransport;
    const folder_path = (document.getElementById("sync-folder-path") as HTMLInputElement | null)?.value ?? syncState.config.folder_path;
    const webdav_url = (document.getElementById("sync-webdav-url") as HTMLInputElement | null)?.value ?? syncState.config.webdav_url;
    const webdav_username = (document.getElementById("sync-webdav-user") as HTMLInputElement | null)?.value ?? syncState.config.webdav_username;
    const device_name = field("sync-device-name").value;
    const include_private = field("sync-include-private").checked;
    const include_application = field("sync-include-app").checked;
    void (async () => {
      const res = await request<{ config: SyncConfig }>({ kind: "sync", operation: { op: "save_config", transport, folder_path, webdav_url, webdav_username, device_name, include_private, include_application } });
      if (res?.config) { syncState.config = res.config; syncState.loaded = true; syncState.inspect = null; setStatus("done", t().syncConfigSaved); }
      render();
    })();
  });
  on("sync-push", "click", () => {
    const sync_password = passwordValue("sync-passphrase") || "";
    if ([...sync_password].length < 12) { setStatus("error", t().requiredPassword); return; }
    const key_password = passwordValue("sync-key-password");
    const webdav_password = passwordValue("sync-webdav-password");
    const force = (document.getElementById("sync-force-push") as HTMLInputElement | null)?.checked ?? false;
    void (async () => {
      const res = await request<SyncPushReport>({ kind: "sync", operation: { op: "push", sync_password, key_password, webdav_password, force } });
      if (res) { syncState.config = res.config; syncState.lastPush = res; syncState.inspect = null; setStatus("done", t().syncPushed); }
      render();
    })();
  });
  on("sync-inspect", "click", () => {
    const sync_password = passwordValue("sync-passphrase") || "";
    if ([...sync_password].length < 12) { setStatus("error", t().requiredPassword); return; }
    const webdav_password = passwordValue("sync-webdav-password");
    void (async () => {
      const res = await request<SyncInspectReport>({ kind: "sync", operation: { op: "inspect", sync_password, webdav_password } });
      if (res) { syncState.inspect = res; setStatus("done", t().syncInspected); }
      render();
    })();
  });
  on("sync-pull", "click", () => {
    if (!syncState.inspect) return;
    const sync_password = passwordValue("sync-passphrase") || "";
    if ([...sync_password].length < 12) { setStatus("error", t().requiredPassword); return; }
    const key_password = passwordValue("sync-key-password");
    const webdav_password = passwordValue("sync-webdav-password");
    const name = field("sync-restore-name").value;
    const expected_digest = syncState.inspect.summary.digest;
    void (async () => {
      const next = await request<Snapshot & { sync_config?: SyncConfig }>({ kind: "sync", operation: { op: "pull", sync_password, key_password, webdav_password, expected_digest, name, parent: null, expected_revision: workspaceData().revision } });
      if (next) {
        adoptSnapshot(next);
        if (next.sync_config) syncState.config = next.sync_config;
        syncState.inspect = null;
        setStatus("done", t().syncPulled);
      }
      render();
    })();
  });
  on("theme-select","change",()=>{void changeTheme(parseTheme(field("theme-select").value));});
  bindApplicationModules();
  document.querySelectorAll<HTMLInputElement>(".sop-private-key").forEach(box=>box.addEventListener("change",()=>{const id=box.dataset.provider!,provider=engineState.catalog?.extensions.providers.find(p=>p.id===id),selected=engineState.privateKeys[id]??provider?.private_access?.keys??[];engineState.privateKeys[id]=box.checked?[...new Set([...selected,box.value])]:selected.filter(fp=>fp!==box.value);}));
  for(const kind of ["save","revoke"] as const)document.querySelectorAll<HTMLButtonElement>(`[data-extension-private-${kind}]`).forEach(button=>button.addEventListener("click",()=>{const id=button.dataset[kind==="save"?"extensionPrivateSave":"extensionPrivateRevoke"]!,provider=engineState.catalog?.extensions.providers.find(p=>p.id===id);void engineRequest({op:"private_access",id,binding:provider?.binding||"",keys:kind==="revoke"?[]:engineState.privateKeys[id]??provider?.private_access?.keys??[],expected_revision:engineState.catalog?.extensions.revision||0},true).then(()=>render());}));
  if(providerDocument()){const hint=document.querySelector<HTMLElement>(".file-workspace > p");if(hint)hint.textContent=t().sopStreamHelp;}
  if(providerDocument()){
    const provider=engineState.catalog?.extensions.providers.find(p=>p.id===sopId(activeDocument()));
    for(const action of ["encrypt","verify"] as const)if(provider?.capabilities?.[action]==="unsupported"){const button=document.querySelector<HTMLButtonElement>(`[data-action="${action}"]`);if(button)button.disabled=true;const option=document.querySelector<HTMLOptionElement>(`#file-action option[value="${action}"]`);if(option)option.disabled=true;}
    if(["encrypt","verify"].includes(fileOperation)&&provider?.capabilities?.[fileOperation as "encrypt"|"verify"]==="unsupported"){const run=document.getElementById("run-file") as HTMLButtonElement|null;if(run)run.disabled=true;}
  }
  on("editor-provider-bind","click",()=>{const provider=engineState.catalog?.extensions.providers.find(p=>p.id===sopId(activeDocument()));if(provider&&providerReady(provider)&&provider.binding){activeDocument().providerBinding=provider.binding;output="";resetVerification();markDocumentDirty();render();}});
  bindExtensionTaskControls();
  for(const option of Array.from(document.querySelectorAll<HTMLOptionElement>("#engine-select option"))){
    const provider=engineState.catalog?.extensions.providers.find(p=>p.id===option.value);if(provider&&!providerReady(provider))option.disabled=true;
  }
  const selectedProvider=engineState.catalog?.extensions.providers.find(p=>p.id===engineState.selected);
  const publicOnly=!["gnupg","rpgp"].includes(engineState.selected)&&!privateProviderKeys(selectedProvider).length;
  for(const element of Array.from(document.querySelectorAll<HTMLElement>('#engine-password,label[for="engine-password"]'))){element.hidden=publicOnly;}
  if(privateProviderKeys(selectedProvider).length){const label=document.querySelector<HTMLElement>('label[for="engine-password"]');if(label)label.textContent=t().sopPrivatePhrase;}
  for(const button of Array.from(document.querySelectorAll<HTMLButtonElement>("[data-engine-action]")))if(selectedProvider?.capabilities?.[button.dataset.engineAction as "encrypt"|"verify"]==="unsupported")button.disabled=true;
  for(const option of Array.from(document.querySelectorAll<HTMLOptionElement>("#engine-file-action option")))if(selectedProvider?.capabilities?.[option.value as "encrypt"|"verify"]==="unsupported")option.disabled=true;
  for(const op of ["recheck","diagnose"] as const)document.querySelectorAll<HTMLButtonElement>(`[data-extension-${op}]`).forEach(button=>button.addEventListener("click",()=>{const id=button.dataset[op==="recheck"?"extensionRecheck":"extensionDiagnose"];void engineRequest({op,id,expected_revision:engineState.catalog?.extensions.revision||0},true).then(()=>render());}));
  document.querySelectorAll<HTMLInputElement>("[data-extension-timeout]").forEach(input=>input.addEventListener("input",()=>{engineState.providerTimeouts[input.dataset.extensionTimeout!]=Number(input.value);}));
  document.querySelectorAll<HTMLButtonElement>("[data-extension-timeout-save]").forEach(button=>button.addEventListener("click",()=>{const id=button.dataset.extensionTimeoutSave!;void engineRequest({op:"timeout",id,seconds:Number(field(`extension-timeout-${id}`).value),expected_revision:engineState.catalog?.extensions.revision||0},true).then(()=>render());}));
  document.querySelectorAll<HTMLButtonElement>("[data-extension-report]").forEach(button=>button.addEventListener("click",()=>{void(async()=>{const id=button.dataset.extensionReport!;const path=await save({defaultPath:`extension-${id}.json`});if(path){const result=await engineRequest({op:"export_diagnostic",id,path});if(result)setStatus("saved",result.path||path);}render();})().catch(error=>setStatus("error",String(error)));}));
  bindApplicationControls();
  on("profile-export-format","change",()=>{profileExportFormat=field("profile-export-format").value as "azbackup"|"gfp";});
  on("key-package-export","click",()=>{void keyPackageOperation("export");});
  on("key-package-inspect","click",()=>{void keyPackageOperation("inspect");});
  on("key-package-import","click",()=>{void keyPackageOperation("import");});
  for(const [id,key]of [["key-package-choose",false],["key-package-choose-key",true]]as const)on(id,"click",()=>{void(async()=>{const path=await selectFile();if(path){if(key)packageKeyPath=path;else packagePath=path;packagePreview=null;render();}})().catch(error=>setStatus("error",String(error)));});
  bindAdvancedGeneration();
  on("advanced-generation", "change", () => { advancedKeyState.enabled = field("advanced-generation").checked; document.getElementById("simple-generation-settings")!.hidden = advancedKeyState.enabled; refreshAdvancedGeneration(); });
  on("photo-add", "click", addPhoto);
  on("photo-export", "click", exportPhoto);
  on("photo-revoke", "click", () => { managePhoto("revoke"); });
  on("photo-delete", "click", () => { managePhoto("delete"); });
  on("photo-uid", "change", () => { const photo = selectedDetails?.user_ids.find(uid => uid.hash === field("photo-uid").value)?.photo; const button = document.getElementById("photo-export") as HTMLButtonElement | null; if (button) button.disabled = busy || !desktop || !photo; });
  on("subkey-export-public", "click", () => { exportSubkeys(false); });
  on("subkey-export-private", "click", () => { exportSubkeys(true); });
  on("subkey-armor", "change", () => { keyArmor = field("subkey-armor").checked; if (field("key-armor")) field("key-armor").checked = keyArmor; });
  on("delete-subkey", "click", () => { void manageKey({ op: "delete_subkey", target: field("delete-subkey-target").value, scope: field("delete-subkey-scope").value }, true); });
  on("bulk-export-public", "click", () => { exportMarkedKeys(false); });
  on("bulk-export-private", "click", () => { exportMarkedKeys(true); });
  on("bulk-key-expiry-apply", "click", () => { if (markedKeys.length < 1 || markedKeys.length > 128) { setStatus("error", t().bulkKeyLimit); return; } advancedKeyState.batch = null; void advancedKeyRequest({ op: "batch", action: { op: "set_expiry", fingerprints: [...markedKeys], expiry: field("bulk-key-expiry").value, include_subkeys: field("bulk-include-subkeys").checked }, password: passwordValue("bulk-key-password") }); });
  on("editor-im", "change", () => { activeDocument().im = field("editor-im").checked; output = ""; resetVerification(); markDocumentDirty(); render(); });
  on("mail-response-identity", "input", () => { activeDocument().mail.replyIdentity = field("mail-response-identity").value; });
  document.querySelectorAll<HTMLButtonElement>("[data-mail-respond]").forEach(button => button.addEventListener("click", () => { void respondMail(button.dataset.mailRespond as "reply" | "reply_all" | "forward_inline" | "forward_attachment"); }));
  on("mail-hp", "change", () => { activeDocument().mail.options.protected_headers = field("mail-hp").value as MailOptions["protected_headers"]; mailDraftChanged(); render(); });
  on("mail-layout", "change", () => { activeDocument().mail.options.encryption_layout = field("mail-layout").value as MailOptions["encryption_layout"]; mailDraftChanged(); });
  on("mail-use-html", "change", () => { activeDocument().mail.options.html = field("mail-use-html").checked ? "" : null; mailDraftChanged(); render(); });
  on("mail-html-draft", "input", () => { activeDocument().mail.options.html = field("mail-html-draft").value; mailDraftChanged(); });
  for (const [id, name] of [["mail-cc", "cc"], ["mail-reply-to", "reply_to"], ["mail-in-reply-to", "in_reply_to"], ["mail-references", "references"]] as const) on(id, "input", () => { activeDocument().mail.headers[name] = field(id).value; mailDraftChanged(); });
  document.querySelectorAll<HTMLInputElement>("[data-mail-cid]").forEach(element => element.addEventListener("input", () => { const attachment = activeDocument().mail.attachments[Number(element.dataset.mailCid)]; attachment.content_id = element.value || null; if (attachment.kind === "file" && attachment.content_id) { const extension = attachment.path.split(".").at(-1)?.toLowerCase(); attachment.media_type = ({ png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp" } as Record<string,string>)[extension || ""] || "application/octet-stream"; } mailDraftChanged(); }));
  on("editor-engine", "change", () => { void changeEditorEngine(); });
  on("editor-refresh-engines", "click", () => { void loadEngines(); });
  on("editor-require-pq", "change", () => { activeDocument().requirePq = field("editor-require-pq").checked; resetVerification(); markDocumentDirty(); });
  on("editor-private-key", "change", () => { activeDocument().privateKey = field("editor-private-key").value; resetVerification(); markDocumentDirty(); });
  on("refresh-workspace", "click", () => { void workspaceOperation({ op: "list" }); });
  on("create-profile-form", "submit", event => { event.preventDefault(); void workspaceOperation({ op: "create", name: field("new-profile-name").value, parent: profileParent, expected_revision: workspaceData().revision }); });
  on("attach-profile-form", "submit", event => { event.preventDefault(); void attachProfile(); });
  on("profile-parent", "click", () => { void chooseProfileParent(); });
  on("profile-parent-clear", "click", () => { profileParent = null; render(); });
  document.querySelectorAll<HTMLButtonElement>("[data-profile-switch]").forEach(button => button.addEventListener("click", () => { void switchProfile(button.dataset.profileSwitch!); }));
  document.querySelectorAll<HTMLButtonElement>("[data-profile-rename]").forEach(button => button.addEventListener("click", () => { const id = button.dataset.profileRename!; void workspaceOperation({ op: "rename", id, name: field(`profile-name-${id}`).value, expected_revision: workspaceData().revision }); }));
  document.querySelectorAll<HTMLButtonElement>("[data-profile-remove]").forEach(button => button.addEventListener("click", () => { void workspaceOperation({ op: "remove", id: button.dataset.profileRemove, expected_revision: workspaceData().revision }); }));
  on("backup-form", "submit", event => { event.preventDefault(); void createProfileBackup(); });
  on("choose-backup", "click", () => { void chooseBackup(); });
  on("inspect-backup", "click", () => { void inspectBackup(); });
  on("restore-profile-form", "submit", event => { event.preventDefault(); void restoreProfile(); });
  document.querySelectorAll<HTMLButtonElement>("[data-page]").forEach(button => button.addEventListener("click", () => { page = button.dataset.page as typeof page; if (page === "workspace" && nativeDocument()) keyFilter = emptyFilter(); render(); if (page === "engines") void loadEngines();if(page==="workspaceProfiles"){void loadBrowserBridge();void loadSyncConfig();} }));
  document.querySelectorAll<HTMLButtonElement>("[data-view-mode]").forEach(button => button.addEventListener("click", () => {
    const next = button.dataset.viewMode as ViewMode;
    if (next === currentViewMode()) return;
    saveViewMode(next);
    if (next === "simple" && !SIMPLE_PAGES.has(page)) page = "workspace";
    render();
  }));
  document.querySelectorAll<HTMLButtonElement>("[data-mode]").forEach(button => button.addEventListener("click", () => {
    const next = button.dataset.mode as Mode;
    if (next !== mode) { if (!loadModeDocument(next)) return; try { localStorage.setItem("azrem-mode", next); } catch { /* ignore */ } markedKeys = []; keyFilter = emptyFilter(); editingGroup = ""; editingCategory = ""; selected = ""; selectedDetails = null; keyOutput = ""; fileOperation = "encrypt"; fileQueue = []; fileDirectories = []; fileSourceRoots = []; outputFolder = ""; fileJob = null; fileJobError = ""; }
    render();
  }));
  on("language", "change", () => { language = field("language").value as Language; if(applicationStatus&&!applicationStatus.locked){const preferences={...applicationStatus.preferences,language};void applicationOperation({op:"preferences",preferences,expected_revision:applicationStatus.revision});}else localStorage.setItem("azrem-language", language);render(); });
  on("refresh-engines", "click", () => { void loadEngines(); });
  on("engine-select", "change", () => { resetEngineSelection(field("engine-select").value); render(); });
  on("engine-require-pq", "change", () => { engineState.requirePq = field("engine-require-pq").checked; invalidateEngineVerification(); });
  on("engine-armor", "change", () => { engineState.armor = field("engine-armor").checked; });
  on("engine-uid", "input", () => { engineState.uid = field("engine-uid").value; });
  on("engine-generation", "change", () => { engineState.generation = field("engine-generation").value; });
  on("engine-generate", "click", () => { void generateNativeKey(); });
  on("engine-import", "click", () => { void importEngineKey(); });
  on("engine-export-key", "change", () => { engineState.exportKey = field("engine-export-key").value; });
  on("engine-export-public", "click", () => { void exportEngineKey(false); });
  on("engine-export-private", "click", () => { void exportEngineKey(true); });
  on("engine-identity", "change", () => { engineState.identity = field("engine-identity").value; });
  on("engine-expected", "change", () => { engineState.expected = field("engine-expected").value; invalidateEngineVerification(); });
  document.querySelectorAll<HTMLInputElement>(".engine-recipient").forEach(element => element.addEventListener("change", () => { engineState.recipients = element.checked ? [...new Set([...engineState.recipients, element.value])] : engineState.recipients.filter(id => id !== element.value); }));
  on("engine-input", "input", () => { engineState.input = field("engine-input").value; invalidateEngineVerification(); });
  on("engine-signature", "input", () => { engineState.signature = field("engine-signature").value; invalidateEngineVerification(); });
  document.querySelectorAll<HTMLButtonElement>("[data-engine-action]").forEach(button => button.addEventListener("click", () => { void runEngine(button.dataset.engineAction!, false); }));
  on("engine-run-file", "click", () => { void runEngine(field("engine-file-action").value, true); });
  on("engine-use-output", "click", () => { engineState.input = engineState.output; engineState.output = ""; engineState.verification = null; engineState.pq = null; render(); });
  on("extension-name", "input", () => { engineState.extensionName = field("extension-name").value; });
  on("extension-args", "input", () => { engineState.args = field("extension-args").value; });
  on("extension-browse", "click", () => { void (async () => { try { const path = await selectFile(); if (path) engineState.program = path; } catch (error) { setStatus("error", String(error)); } render(); })(); });
  on("extension-register", "click", () => { void registerExtension(); });
  document.querySelectorAll<HTMLButtonElement>("[data-extension-enable]").forEach(button => button.addEventListener("click", () => { const id = button.dataset.extensionEnable!; const provider = engineState.catalog?.extensions.providers.find(provider => provider.id === id); void (async () => { await engineRequest({ op: "enable", id, enabled: !provider?.enabled, expected_revision: engineState.catalog?.extensions.revision || 0 }, true); render(); })(); }));
  document.querySelectorAll<HTMLButtonElement>("[data-extension-remove]").forEach(button => button.addEventListener("click", () => { void (async () => { await engineRequest({ op: "remove", id: button.dataset.extensionRemove, expected_revision: engineState.catalog?.extensions.revision || 0 }, true); render(); })(); }));
  on("go-keys", "click", () => { const native = nativeEditor(); if (native) resetEngineSelection("rpgp"); page = native ? "engines" : "identities"; render(); if (page === "engines") void loadEngines(); });
  on("tab-text", "click", () => { tab = "text";scheduleSessionSave();render(); });
  on("tab-files", "click", () => { if (nativeDocument() || activeDocument().im) return; tab = "files";scheduleSessionSave();render(); });
  on("signer", "change", () => { signer = field("signer").value; resetVerification(); markDocumentDirty(); mailKeysChanged(); });
  on("document-tabs", "click", event => { const button = (event.target as Element).closest<HTMLButtonElement>("[data-document]"); if (button) selectDocument(Number(button.dataset.document)); });
  on("document-tabs", "keydown", event => {
    const key = (event as KeyboardEvent).key; if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(key) || busy) return;
    event.preventDefault(); const list = documents.filter(document => document.mode === mode); const index = list.indexOf(activeDocument());
    const target = key === "Home" ? list[0] : key === "End" ? list.at(-1)! : list[(index + (key === "ArrowLeft" ? -1 : 1) + list.length) % list.length];
    selectDocument(target.id); document.querySelector<HTMLButtonElement>(`[data-document="${target.id}"]`)?.focus();
  });
  on("document-name", "input", () => { activeDocument().title = field("document-name").value; markDocumentDirty(); });
  on("new-document", "click", () => { addDocument("text"); });
  on("new-mail", "click", () => { addDocument("mail"); });
  on("duplicate-document", "click", () => { addDocument(activeDocument().kind, true); });
  on("close-document", "click", closeDocument);
  on("open-text-document", "click", () => { void openEditorDocuments(false); });
  on("open-eml", "click", () => { void openEditorDocuments(true); });
  on("save-document-input", "click", () => { void saveEditorText(false); });
  on("save-document-output", "click", () => { void saveEditorText(true); });
  for (const name of ["from", "to", "subject"] as const) on(`mail-${name}`, "input", () => { activeDocument().mail.headers[name] = field(`mail-${name}`).value; mailDraftChanged(); });
  on("mail-body", "input", () => { activeDocument().mail.text = field("mail-body").value; mailDraftChanged(); });
  on("mail-add-attachments", "click", () => { void addMailAttachments(); });
  document.querySelectorAll<HTMLButtonElement>("[data-mail-remove]").forEach(button => button.addEventListener("click", () => { activeDocument().mail.attachments.splice(Number(button.dataset.mailRemove), 1); mailDraftChanged(); render(); }));
  document.querySelectorAll<HTMLButtonElement>("[data-mail-compose]").forEach(button => button.addEventListener("click", () => { void composeMail(button.dataset.mailCompose as "plain" | "sign" | "encrypt" | "encrypt_sign"); }));
  document.querySelectorAll<HTMLButtonElement>("[data-mail-read]").forEach(button => button.addEventListener("click", () => { void processMail(button.dataset.mailRead as "verify" | "decrypt" | "decrypt_verify"); }));
  document.querySelectorAll<HTMLButtonElement>("[data-mail-extract]").forEach(button => button.addEventListener("click", () => { void extractMailAttachment(Number(button.dataset.mailExtract)); }));
  on("mail-result", "click", event => { if ((event.target as Element).closest("#mail-save-result")) void saveMail(true); });
  on("mail-save-original", "click", () => { void saveMail(false); });
  on("mail-copy-draft", "click", copyMailDraft);
  on("selected-key", "change", () => { selected = field("selected-key").value; void loadDetails(); });
  on("reload-details", "click", () => { void loadDetails(); });
  on("owner-trust-form", "submit", event => { event.preventDefault(); void runTrust({ op: "set_owner_trust", fingerprints: [selected], level: field("owner-trust-level").value }); });
  on("check-certifications", "click", () => { void runTrust({ op: "check_certifications", fingerprint: selected }); });
  on("certification-form", "submit", event => {
    event.preventDefault();
    const certifier = field("certification-signer").value;
    if (keys().find(k => k.fingerprint === certifier)?.expired) { setStatus("error", t().keyExpired); return; }
    void runTrust({ op: "certify_uid", fingerprint: selected, uid_hash: field("certification-uid").value, signer: certifier,
      scope: field("certification-scope").value, level: Number(field("certification-level").value), expiry: field("certification-expiry").value }, passwordValue("certification-password"));
  });
  on("revoke-certification", "click", () => {
    if (!confirmedChange()) return;
    void runTrust({ op: "revoke_certification", fingerprint: selected, uid_hash: field("certification-uid").value, signer: field("certification-signer").value, confirmed: true }, passwordValue("certification-password"));
  });
  on("key-search", "input", () => {
    const input = field("key-search"); const caret = input.selectionStart; keyFilter.query = input.value; render();
    const replacement = field("key-search"); replacement.focus(); replacement.setSelectionRange(caret, caret);
  });
  on("key-search", "keydown", event => { if ((event as KeyboardEvent).key === "Escape") { keyFilter.query = ""; render(); field("key-search").focus(); } });
  on("key-filter", "change", () => { keyFilter.category = field("key-filter").value; render(); });
  on("key-sort", "change", () => { keyFilter.sort = field("key-sort").value; render(); });
  on("key-direction", "change", () => { keyFilter.direction = field("key-direction").value; render(); });
  on("trust-filter", "change", () => { keyFilter.trust = field("trust-filter").value; render(); });
  on("mark-visible", "click", () => { markedKeys = [...new Set([...markedKeys, ...visibleKeys().map(k => k.fingerprint)])]; render(); });
  on("unmark-all", "click", () => { markedKeys = []; render(); });
  document.querySelectorAll<HTMLInputElement>(".mark-key").forEach(element => element.addEventListener("change", () => { markedKeys = element.checked ? [...new Set([...markedKeys, element.value])] : markedKeys.filter(fp => fp !== element.value); render(); }));
  document.querySelectorAll<HTMLButtonElement>("[data-select-key]").forEach(element => element.addEventListener("click", () => { selected = element.dataset.selectKey!; void loadDetails(); }));
  on("bulk-trust", "click", () => { if (!markedKeys.length) { setStatus("error", t().noMarkedKeys); return; } void runTrust({ op: "set_owner_trust", fingerprints: markedKeys, level: field("bulk-trust-level").value }); });
  on("category-add-marked", "click", () => { void updateMarkedCategory(false); });
  on("category-remove-marked", "click", () => { void updateMarkedCategory(true); });
  on("new-group", "click", () => { editingGroup = ""; render(); });
  on("cancel-group", "click", () => { editingGroup = ""; render(); });
  on("new-category", "click", () => { editingCategory = ""; render(); });
  on("cancel-category", "click", () => { editingCategory = ""; render(); });
  document.querySelectorAll<HTMLButtonElement>("[data-edit-group]").forEach(element => element.addEventListener("click", () => { editingGroup = element.dataset.editGroup!; render(); document.getElementById("group-form")?.scrollIntoView(); }));
  document.querySelectorAll<HTMLButtonElement>("[data-delete-group]").forEach(element => element.addEventListener("click", () => { void organize({ op: "delete_group", id: element.dataset.deleteGroup }); }));
  document.querySelectorAll<HTMLButtonElement>("[data-edit-category]").forEach(element => element.addEventListener("click", () => { editingCategory = element.dataset.editCategory!; render(); document.getElementById("category-form")?.scrollIntoView(); }));
  document.querySelectorAll<HTMLButtonElement>("[data-delete-category]").forEach(element => element.addEventListener("click", () => { void organize({ op: "delete_category", id: element.dataset.deleteCategory }); }));
  document.querySelectorAll<HTMLButtonElement>("[data-category-up], [data-category-down]").forEach(element => element.addEventListener("click", () => { void organize({ op: "move_category", id: element.dataset.categoryUp || element.dataset.categoryDown, delta: element.dataset.categoryUp ? -1 : 1 }); }));
  on("group-form", "submit", event => {
    event.preventDefault();
    const members: Member[] = [...selectedValues(".group-member-key").map(fingerprint => ({ kind: "key" as const, fingerprint })), ...selectedValues(".group-member-group").map(id => ({ kind: "group" as const, id }))];
    void organize({ op: "put_group", id: editingGroup || null, name: field("group-name").value, email: field("group-email").value, comment: field("group-comment").value, members });
  });
  on("category-form", "submit", event => { event.preventDefault(); void organize({ op: "put_category", id: editingCategory || null, mode, name: field("category-name").value, color: field("category-color").value, fingerprints: selectedValues(".category-member") }); });
  on("apply-group-trust", "click", () => { void applyGroupTrust(); });
  on("keyserver-url", "input", () => { keyserverState.server = field("keyserver-url").value; clearKeyserverResults(); });
  on("keyserver-query", "input", () => { keyserverState.query = field("keyserver-query").value; clearKeyserverResults(); });
  on("keyserver-search-form", "submit", event => { event.preventDefault(); void searchKeyserver(); });
  document.querySelectorAll<HTMLButtonElement>("[data-keyserver-preview]").forEach(element => element.addEventListener("click", () => { void previewKeyserver(element.dataset.keyserverPreview!); }));
  document.querySelectorAll<HTMLInputElement>(".keyserver-local-key").forEach(element => element.addEventListener("change", () => {
    markedKeys = element.checked ? [...new Set([...markedKeys, element.value])] : markedKeys.filter(fp => fp !== element.value);
    const count = document.getElementById("keyserver-selected-count"); if (count) count.textContent = `${t().ksSelectedCount}: ${markedKeys.length}/20`;
  }));
  on("keyserver-import", "click", () => { void mutateKeyserver("keyserver_import"); });
  on("keyserver-publish", "click", () => { void mutateKeyserver("keyserver_publish"); });
  on("keyserver-refresh", "click", () => { void mutateKeyserver("keyserver_refresh"); });
  on("wkd-email", "input", () => { keyserverState.wkdEmail = field("wkd-email").value; clearWkdPreview(); });
  on("wkd-search-form", "submit", event => { event.preventDefault(); void searchWkd(); });
  on("wkd-import", "click", () => { void importWkd(); });
  on("vks-upload", "click", () => { void uploadVks(); });
  on("vks-verify-form", "submit", event => { event.preventDefault(); void verifyVks(); });
  on("smartcard-detect", "click", () => { void runSmartcard({ op: "status" }); });
  on("smartcard-switch-form", "submit", event => {
    event.preventDefault();
    void runSmartcard({ op: "select_card", serial: field("smartcard-select-card").value });
  });
  on("smartcard-touch-form", "submit", event => {
    event.preventDefault();
    const policy = field("sc-touch-policy").value;
    const confirmed = field("sc-touch-confirm").checked;
    if ((policy === "fixed" || policy === "cached_fixed") && !confirmed) {
      setStatus("error", t().confirmationNeeded);
      return;
    }
    void runSmartcard({ op: "set_touch_policy", slot: Number(field("sc-touch-slot").value), policy, confirmed });
  });
  on("smartcard-generate-form", "submit", event => {
    event.preventDefault();
    if (!field("sc-gen-confirm").checked) { setStatus("error", t().confirmationNeeded); return; }
    void runSmartcard({
      op: "generate_on_card",
      name: field("sc-gen-name").value.trim(),
      email: field("sc-gen-email").value.trim(),
      comment: "",
      expiry: field("sc-gen-expiry").value,
      backup_encryption_key: field("sc-gen-backup").checked,
      confirmed: true,
    }, true);
  });
  on("smartcard-fetch", "click", () => { void runSmartcard({ op: "fetch_public_key" }, true); });
  document.querySelectorAll<HTMLButtonElement>("[data-smartcard-pin]").forEach(element =>
    element.addEventListener("click", () => { void runSmartcard({ op: "change_pin", target: element.dataset.smartcardPin! }); }),
  );
  on("smartcard-transfer-form", "submit", event => {
    event.preventDefault();
    if (!selectedDetails) { setStatus("error", t().keySelectionNeeded); return; }
    if (!field("smartcard-transfer-confirm").checked) { setStatus("error", t().scTransferNeedConfirm); return; }
    const password = (document.getElementById("management-password") as HTMLInputElement | null)?.value || null;
    void runSmartcard({
      op: "key_to_card",
      primary_fingerprint: selectedDetails.primary.fingerprint,
      subkey_fingerprint: field("smartcard-transfer-part").value,
      slot: Number(field("smartcard-transfer-slot").value),
      confirmed: true,
      password,
    }, true);
  });
  on("smartcard-metadata-form", "submit", event => {
    event.preventDefault();
    const surname = field("sc-surname").value.trim();
    const given = field("sc-given").value.trim();
    void runSmartcard({
      op: "set_metadata",
      ...(surname || given ? { surname, given_name: given } : {}),
      url: field("sc-url").value.trim(),
      language: field("sc-lang").value.trim(),
      login: field("sc-login").value.trim(),
      force_signature_pin: field("sc-force-pin").checked,
    });
  });
  on("shamir-split-form", "submit", async event => {
    event.preventDefault();
    const secret = field("shamir-secret").value;
    if (!secret) { setStatus("error", t().ssssNeedSecret); return; }
    const threshold = Number(field("shamir-threshold").value);
    const total = Number(field("shamir-total").value);
    const label = field("shamir-label").value.trim();
    const result = await request<ShamirSplitResult>({ kind: "shamir", operation: { op: "split", secret, threshold, total, label } });
    if (result) { shamirState.splitResult = result; setStatus("done", t().ssssDone); }
    render();
  });
  on("shamir-combine-form", "submit", async event => {
    event.preventDefault();
    const shares = field("shamir-shares-input").value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    if (shares.length < 2) { setStatus("error", t().ssssNeedShares); return; }
    const result = await request<ShamirCombineResult>({ kind: "shamir", operation: { op: "combine", shares } });
    if (result) { shamirState.combineResult = result; setStatus("done", t().ssssRecovered); }
    render();
  });
  on("shamir-clear", "click", () => { Object.assign(shamirState, initialShamirState()); render(); });
  document.querySelectorAll<HTMLButtonElement>(".shamir-copy-share").forEach(button =>
    button.addEventListener("click", () => {
      const idx = Number(button.dataset.shareIndex);
      const share = shamirState.splitResult?.shares[idx];
      if (share) { void navigator.clipboard?.writeText(share); setStatus("done", t().ssssCopied); }
    }),
  );
  document.querySelectorAll<HTMLButtonElement>(".shamir-paperkey-share").forEach(button =>
    button.addEventListener("click", () => {
      const idx = Number(button.dataset.shareIndex);
      const split = shamirState.splitResult;
      const share = split?.shares[idx];
      if (split && share) {
        paperkeyData = { title: `${t().ssssShareLabel} ${idx + 1}/${split.total}${split.label ? ` — ${split.label}` : ""}`, content: share };
        render();
      }
    }),
  );
  on("export-paperkey", "click", () => {
    if (!keyOutput.trim()) { setStatus("error", t().paperkeyNeedOutput); return; }
    const key = keys().find(k => k.fingerprint === selected);
    paperkeyData = { title: key?.label || selected || "Azrem", fingerprint: selected || undefined, content: keyOutput };
    render();
  });
  on("paperkey-close", "click", () => { paperkeyData = null; render(); });
  on("paperkey-download", "click", () => {
    if (!paperkeyData) return;
    const html = buildPaperkeyDocument(paperkeyData, t());
    const safeName = paperkeyData.title.replace(/[^\w.-]+/g, "_").slice(0, 48) || "backup";
    const blob = new Blob([html], { type: "text/html;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `azrem-paperkey-${safeName}.html`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
  wireFingerprintComparison(t());
  on("add-uid-form", "submit", event => { event.preventDefault(); void manageKey({ op: "add_uid", name: field("uid-name").value, email: field("uid-email").value, comment: field("uid-comment").value }); });
  on("uid-primary", "click", () => { void manageKey({ op: "set_primary_uid", uid_hash: field("managed-uid").value }); });
  on("uid-revoke", "click", () => { void manageKey({ op: "revoke_uid", uid_hash: field("managed-uid").value }, true); });
  on("uid-delete", "click", () => { void manageKey({ op: "delete_uid", uid_hash: field("managed-uid").value }, true); });
  on("expiry-form", "submit", event => { event.preventDefault(); void manageKey({ op: "set_expiry", target: field("expiry-target").value || null, expiry: expiryValue("key") }); });
  on("subkey-form", "submit", event => { event.preventDefault(); void manageKey({ op: "add_subkey", algorithm: field("subkey-algorithm").value, usage: field("subkey-usage").value, expiry: expiryValue("subkey") }); });
  on("revoke-target", "click", () => {
    const target = field("revocation-target").value;
    void manageKey({ op: target ? "revoke_subkey" : "revoke_key", ...(target ? { target } : {}), reason: Number(field("revocation-reason").value), description: field("revocation-description").value }, true);
  });
  on("delete-key", "click", () => { void manageKey({ op: "delete_key", scope: field("delete-scope").value }, true); });
  on("save-revocation", "click", () => { void saveRevocation(); });
  on("import-revocation", "click", () => { void importRevocation(); });
  on("passphrase-form", "submit", event => {
    event.preventDefault();
    const password = field("management-new-password").value;
    if (password !== field("management-confirm-password").value) { setStatus("error", t().mismatch); return; }
    if ([...password].length < 12) { setStatus("error", t().requiredPassword); return; }
    const target = field("passphrase-target").value || null;
    passwordValue("management-new-password"); passwordValue("management-confirm-password");
    void manageKey({ op: "change_passphrase", target }, false, password);
  });
  on("pgp-options", "toggle", () => { const element = document.getElementById("pgp-options") as HTMLDetailsElement | null; if (element) pgpOptionsOpen = element.open; });
  on("signature-mode", "change", () => { signatureMode = field("signature-mode").value as SignatureMode; updateFileDestinations(); resetVerification(); render(); });
  on("armor-output", "change", () => { fileArmor = field("armor-output").checked; updateFileDestinations(); if (tab === "files") render(); });
  on("file-action", "change", () => { const previous = fileOperation; fileOperation = field("file-action").value as FileAction; if (previous !== fileOperation && ([previous, fileOperation].some(action => action.startsWith("archive_")))) { fileQueue = []; fileDirectories = []; fileSourceRoots = []; } updateFileDestinations(); render(); });
  on("archive-gzip", "change", () => { archiveGzip = field("archive-gzip").checked; updateFileDestinations(); render(); });
  on("choose-tree", "click", () => { void chooseTree(); });
  on("choose-files", "click", () => { void chooseFileInputs(); });
  on("choose-output-folder", "click", () => { void chooseFileOutputFolder(); });
  on("clear-file-queue", "click", () => { fileQueue = []; fileDirectories = []; fileSourceRoots = []; render(); });
  on("file-queue-controls", "click", event => {
    const button = (event.target as Element).closest<HTMLButtonElement>("button"); if (!button || busy) return;
    if (button.dataset.fileRemove !== undefined) { fileQueue.splice(Number(button.dataset.fileRemove), 1); render(); }
    if (button.dataset.fileSignature !== undefined) void chooseFilePath(Number(button.dataset.fileSignature), true);
    if (button.dataset.fileDestination !== undefined) void chooseFilePath(Number(button.dataset.fileDestination), false);
  });
  on("file-job", "click", event => { if ((event.target as Element).closest("#cancel-file-job")) void cancelFileJob(); if ((event.target as Element).closest("#resume-file-job")) void resumeFileJob(); });
  on("key-armor", "change", () => { keyArmor = field("key-armor").checked; });
  on("export-mode", "change", () => { privateExportMode = field("export-mode").value; });
  on("key-profile", "change", () => {
    generationProfile[mode] = field("key-profile").value;
    document.getElementById("generation-summary")!.innerHTML = generationSummary();
  });
  document.querySelectorAll<HTMLInputElement>(".recipient-check").forEach(element => element.addEventListener("change", () => { recipients = element.checked ? [...new Set([...recipients, element.value])] : recipients.filter(fp => fp !== element.value); markDocumentDirty(); mailKeysChanged(); refreshSelection(); }));
  document.querySelectorAll<HTMLInputElement>(".group-check").forEach(element => element.addEventListener("change", () => { recipientGroups = element.checked ? [...new Set([...recipientGroups, element.value])] : recipientGroups.filter(id => id !== element.value); markDocumentDirty(); mailKeysChanged(); refreshSelection(); }));
  document.querySelectorAll<HTMLInputElement>(".extra-signer-check").forEach(element => element.addEventListener("change", () => { extraSigners = element.checked ? [...new Set([...extraSigners, element.value])] : extraSigners.filter(fp => fp !== element.value); }));
  on("recipient-summary", "click", event => {
    const button = (event.target as Element).closest<HTMLButtonElement>("button"); if (!button) return;
    if (button.hasAttribute("data-clear-recipients")) { recipients = []; recipientGroups = []; }
    if (button.dataset.removeGroup) recipientGroups = recipientGroups.filter(id => id !== button.dataset.removeGroup);
    if (button.dataset.removeRecipient) recipients = recipients.filter(fp => fp !== button.dataset.removeRecipient);
    markDocumentDirty(); mailKeysChanged();
    render();
  });
  on("input", "input", () => { input = field("input").value; resetVerification(); markDocumentDirty(); });
  on("signature", "input", () => { signature = field("signature").value; resetVerification(); markDocumentDirty(); });
  document.querySelectorAll<HTMLButtonElement>("[data-action]").forEach(button => button.addEventListener("click", () => { void textAction(button.dataset.action as Action); }));
  on("clear", "click", () => { input = ""; output = ""; signature = ""; resetVerification(); markDocumentDirty(); status = { key: "ready", detail: "" }; render(); });
  on("use-output", "click", () => { input = output; output = ""; resetVerification(); markDocumentDirty(); render(); });
  on("run-file", "click", () => { void fileAction(); });
  on("refresh", "click", () => { void update({ kind: "bootstrap" }); });
  on("generate-form", "submit", event => {
    event.preventDefault();
    const password = field("password").value;
    if (password !== field("confirm").value) { setStatus("error", t().mismatch); return; }
    if ([...password].length < 12) { setStatus("error", t().requiredPassword); return; }
    const label = field("name").value;
    const email = mode === "openpgp" ? field("email").value : "";
    field("password").value = ""; field("confirm").value = "";
    if (mode === "openpgp" && advancedKeyState.enabled) {
      advancedKeyState.generation = null;
      void advancedKeyRequest({ op: "generate", plan: { name: label, email, comment: advancedKeyState.comment, primary_algorithm: advancedKeyState.primary_algorithm, primary_sign: advancedKeyState.primary_sign, primary_expiry: advancedKeyState.primary_expiry, subkeys: structuredClone(advancedKeyState.subkeys) }, password }); return;
    }
    void update({ kind: "generate", mode, label, email, password, profile: generationProfile[mode] });
  });
  on("import-key", "click", () => { const data = field("import-data").value; field("import-data").value = ""; const password = passwordValue("import-password"); void update({ kind: "import", mode, data, password }); });
  on("import-file", "click", () => { void (async () => {
    try { const password = passwordValue("import-password"); const path = await selectFile(); if (path) await update({ kind: "import_file", mode, path, password }); }
    catch (e) { setStatus("error", String(e)); }
  })(); });
  on("export-key", "click", () => { void exportKey(false, false); });
  on("export-file", "click", () => { void exportKey(false, true); });
  on("backup-key", "click", () => { void exportKey(true, true); });
  on("unlock", "click", () => { const password = field("unlock-password").value; field("unlock-password").value = ""; void update({ kind: "unlock", fingerprint: selected, password }); });
  on("lock", "click", () => { void update({ kind: "lock" }); });
}

render();
installMaterialInteractions();
if(usesCustomChrome(currentTheme())){ensureWindowChrome();void setWindowTheme(currentTheme(),desktop).catch(error=>setStatus("error",`${t().themeFailed} ${String(error)}`));}
document.addEventListener("keydown", event => { if (!busy && !initializingApplication && !document.querySelector("dialog[open]") && (event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "f" && document.getElementById("key-search")) { event.preventDefault(); field("key-search").focus(); } });
document.addEventListener("keydown", event => {
   if (busy || initializingApplication || document.querySelector("dialog[open]") || extensionTaskActive(extensionTask)&&extensionTask?.document_id==null || page !== "workspace" || !(event.ctrlKey || event.metaKey)) return;
  const key = event.key.toLowerCase();
  if (key === "t") { event.preventDefault(); addDocument("text"); }
  if (key === "w") { event.preventDefault(); closeDocument(); }
  if (key === "o" && desktop) { event.preventDefault(); void openEditorDocuments(activeDocument().kind === "mail"); }
  if (key === "s" && desktop && tab === "text") { event.preventDefault(); if (activeDocument().kind === "mail") void saveMail(Boolean(activeDocument().mail.result)); else void saveEditorText(false); }
});
if (desktop) void initialize().then(installApplicationLifecycle);
