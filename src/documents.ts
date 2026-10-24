import type { Messages } from "./i18n";
import type { VerificationReport } from "./verification";
import { escapeHtml as escape } from "./key-list";
import { newMailState, type MailState } from "./mail-editor";

export type EditorDocument = { im?: boolean; engine: "gnupg" | "rpgp" | `sop:${string}`; providerBinding:string|null; requirePq: boolean; privateKey: string; pq: boolean | null; id: number; mode: "openpgp" | "pq"; kind: "text" | "mail"; title: string; dirty: boolean; input: string; output: string; signature: string; recipients: string[]; groups: string[]; signer: string; signatureMode: "detached" | "embedded" | "clear"; verification: VerificationReport | null; status: { key: "ready" | "done" | "valid" | "saved" | "error" | "unverified"; detail: string }; mail: MailState };
let sequence = 0;
export function advanceDocumentSequence(ids: number[]) { sequence=Math.max(sequence,...ids); }
export const newDocument = (mode: EditorDocument["mode"], kind: EditorDocument["kind"] = "text"): EditorDocument => ({ engine: "gnupg",providerBinding:null, requirePq: true, privateKey: "", pq: null, id: ++sequence, mode, kind, title: "", dirty: false, input: "", output: "", signature: "", recipients: [], groups: [], signer: "", signatureMode: "detached", verification: null, status: { key: "ready", detail: "" }, mail: newMailState() });
export const documentTitle = (document: EditorDocument, m: Messages) => document.title || `${document.kind === "mail" ? m.mailTab : m.untitled} ${document.id}`;

export function documentBarHtml(documents: EditorDocument[], active: EditorDocument, m: Messages, busy: boolean, desktop: boolean) {
  return `<section class="document-bar"><div id="document-tabs" class="document-tabs" role="tablist" aria-label="${m.documents}">${documents.filter(document => document.mode === active.mode).map(document => `<button role="tab" data-document="${document.id}" aria-selected="${active.id === document.id}" class="${active.id === document.id ? "active" : ""}" ${busy ? "disabled" : ""}><span data-document-label="${document.id}">${escape(documentTitle(document, m))}${document.dirty ? " *" : ""}</span></button>`).join("")}</div>
    <div class="actions"><button id="new-document" class="quiet" ${busy ? "disabled" : ""}>+ ${m.newDocument}</button>${active.mode === "openpgp" ? `<button id="new-mail" class="quiet" ${busy ? "disabled" : ""}>+ ${m.newMail}</button><button id="open-eml" class="secondary" ${busy || !desktop ? "disabled" : ""}>${m.openEml}</button>` : ""}<button id="open-text-document" class="secondary" ${busy || !desktop ? "disabled" : ""}>${m.openText}</button><button id="duplicate-document" class="quiet" ${busy ? "disabled" : ""}>${m.duplicateDocument}</button><button id="close-document" class="quiet" ${busy ? "disabled" : ""}>${m.closeDocument}</button></div>
    <label for="document-name">${m.documentName}</label><input id="document-name" value="${escape(active.title)}" placeholder="${escape(documentTitle(active, m))}" maxlength="80" ${busy ? "disabled" : ""}><p class="small">${m.documentMemory}</p></section>`;
}
