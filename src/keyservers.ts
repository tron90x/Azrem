import type { Messages } from "./i18n";
import { fingerprintVerificationHtml } from "./fingerprint-visual";
import type { Key } from "./key-list";
import type { Certificate } from "./key-management";
import { escapeHtml as escape } from "./key-list";

export type ImportReport = { imported: number; unchanged: number; secret_imported: number; new_user_ids?: number; new_subkeys?: number; new_signatures?: number; new_revocations?: number };
export type SearchResult = { server: string; truncated: boolean; keys: { reference: string; algorithm: number | null; bits: number | null; created_at: number | null; expires_at: number | null; revoked: boolean; expired: boolean; uids: string[] }[] };
export type ServerReport = { server: string; operation: "publish" | "refresh"; items: { fingerprint: string; success: boolean; import_report: ImportReport | null; error: string | null }[] };
export type WkdPreviewResult = { email: string; method: string; url: string; certificate: Certificate };
export type VksAddressStatus = { address: string; status: string };
export type VksUploadResult = { server: string; fingerprint: string; token: string; statuses: VksAddressStatus[] };
export type VksVerifyResult = { server: string; fingerprint: string; statuses: VksAddressStatus[] };
export type KeyserverState = { server: string; query: string; results: SearchResult | null; preview: Certificate | null; report: ServerReport | null; wkdEmail: string; wkdPreview: WkdPreviewResult | null; vksUpload: VksUploadResult | null; vksVerify: VksVerifyResult | null };
export const initialKeyserverState = (): KeyserverState => ({ server: "https://keyserver.ubuntu.com", query: "", results: null, preview: null, report: null, wkdEmail: "", wkdPreview: null, vksUpload: null, vksVerify: null });

function vksStatusLabel(status: string, m: Messages) {
  if (status === "published") return m.vksStatusPublished;
  if (status === "unpublished") return m.vksStatusUnpublished;
  if (status === "pending") return m.vksStatusPending;
  if (status === "revoked") return m.vksStatusRevoked;
  return escape(status);
}

export function keyserversHtml(state: KeyserverState, keys: Key[], selected: string[], pgp: boolean, m: Messages, enabled: boolean) {
  const disabled = enabled ? "" : "disabled";
  const preview = state.preview;
  const result = state.results;
  const report = state.report;
  const wkd = state.wkdPreview;
  const vks = state.vksUpload;
  const vksVerify = state.vksVerify;
  const vksStatuses = vksVerify ? vksVerify.statuses : (vks ? vks.statuses : []);
  return `<div class="page-heading"><span class="eyebrow">AZREM / OPENPGP</span><h1>${m.ksTitle}</h1><p>${m.ksHint}</p></div>${!pgp ? `<p class="notice">${m.ksOpenpgpOnly}</p>` : `
    <section class="panel"><label for="keyserver-url">${m.ksServer}</label><input id="keyserver-url" list="keyserver-presets" value="${escape(state.server)}" maxlength="2048" ${disabled}><datalist id="keyserver-presets"><option value="https://keyserver.ubuntu.com"><option value="https://keys.openpgp.org"></datalist><p class="small">${m.ksServerHelp}</p>
      <form id="keyserver-search-form"><label for="keyserver-query">${m.ksQuery}</label><input id="keyserver-query" value="${escape(state.query)}" minlength="3" maxlength="254" required ${disabled}><p class="small">${m.ksQueryHelp}</p><button type="submit" class="primary" ${disabled}>${m.ksSearch}</button></form></section>
    <div id="keyserver-results">${result ? `<section class="panel keyserver-section"><h2>${m.ksResults}</h2><code>${escape(result.server)}</code>${result.truncated ? `<p class="verification-warning">${m.ksTruncated}</p>` : ""}<div class="metadata-cards">${result.keys.map(key => `<article class="metadata-card"><code>${escape(key.reference)}</code>${key.uids.map(uid => `<p>${escape(uid)}</p>`).join("")}${key.revoked || key.expired ? `<p class="verification-warning">${key.revoked ? m.keyRevoked : m.keyExpired}</p>` : ""}<p>OpenPGP #${key.algorithm ?? "?"} · ${key.bits ?? "?"} bits</p><button data-keyserver-preview="${escape(key.reference)}" class="secondary" ${disabled}>${m.ksInspect}</button></article>`).join("") || `<p>${m.ksNoResults}</p>`}</div></section>` : ""}</div>
    <div id="keyserver-preview">${preview ? `<section class="panel keyserver-section"><h2>${m.ksPreview}</h2><p>${m.ksPreviewHelp}</p><code class="keyserver-fingerprint">${escape(preview.primary.fingerprint)}</code>${preview.user_ids.filter(uid => !uid.attribute).map(uid => `<p>${escape(uid.label)}</p>`).join("")}${preview.primary.revoked || preview.primary.expired ? `<p class="verification-warning">${preview.primary.revoked ? m.keyRevoked : m.keyExpired}</p>` : ""}${fingerprintVerificationHtml(preview.primary.fingerprint, m, "ks-fp")}<button id="keyserver-import" class="primary" ${disabled}>${m.ksImport}</button></section>` : ""}</div>
    <section class="panel keyserver-section"><h2>${m.wkdTitle}</h2><form id="wkd-search-form"><label for="wkd-email">${m.wkdEmail}</label><input id="wkd-email" type="email" value="${escape(state.wkdEmail)}" maxlength="254" required ${disabled}><p class="small">${m.wkdHelp}</p><button type="submit" class="primary" ${disabled}>${m.wkdSearch}</button></form></section>
    <div id="wkd-preview">${wkd ? `<section class="panel keyserver-section"><h2>${m.wkdPreview}</h2><p>${m.ksPreviewHelp}</p><p class="small">${m.wkdMethod}: <code>${escape(wkd.method)}</code> · <code>${escape(wkd.url)}</code></p><code class="wkd-fingerprint">${escape(wkd.certificate.primary.fingerprint)}</code>${wkd.certificate.user_ids.filter(uid => !uid.attribute).map(uid => `<p>${escape(uid.label)}</p>`).join("")}${wkd.certificate.primary.revoked || wkd.certificate.primary.expired ? `<p class="verification-warning">${wkd.certificate.primary.revoked ? m.keyRevoked : m.keyExpired}</p>` : ""}${fingerprintVerificationHtml(wkd.certificate.primary.fingerprint, m, "wkd-fp")}<button id="wkd-import" class="primary" ${disabled}>${m.wkdImport}</button></section>` : ""}</div>
    <section class="panel keyserver-section"><h2>${m.ksLocal}</h2><p class="small">${m.ksPublishHelp}</p><p class="small">${m.ksRefreshHelp}</p><p class="small">${m.vksHelp}</p><strong id="keyserver-selected-count">${m.ksSelectedCount}: ${selected.length}/20</strong><div class="metadata-members">${keys.map(key => `<label class="metadata-member"><input class="keyserver-local-key" type="checkbox" value="${escape(key.fingerprint)}" ${selected.includes(key.fingerprint) ? "checked" : ""} ${disabled}><span>${m.ksSelect} · ${escape(key.label)}<code>${escape(key.fingerprint)}</code></span></label>`).join("")}</div><div class="actions"><button id="keyserver-publish" class="secondary" ${disabled}>${m.ksPublish}</button><button id="keyserver-refresh" class="secondary" ${disabled}>${m.ksRefresh}</button><button id="vks-upload" class="secondary" ${disabled}>${m.vksUpload}</button></div></section>
    <div id="vks-report">${vks ? `<section class="panel keyserver-section"><h2>${m.vksTitle}</h2><code>${escape(vks.server)}</code> · <code class="vks-fingerprint">${escape(vks.fingerprint)}</code><form id="vks-verify-form"><div class="metadata-members">${vksStatuses.map(item => `<label class="metadata-member"><input class="vks-verify-address" type="checkbox" value="${escape(item.address)}" ${item.status === "unpublished" ? "checked" : "disabled"} ${disabled}><span>${escape(item.address)} — <strong>${vksStatusLabel(item.status, m)}</strong></span></label>`).join("")}</div>${vksStatuses.some(item => item.status === "unpublished") ? `<button type="submit" class="primary" ${disabled}>${m.vksVerify}</button>` : ""}</form></section>` : ""}</div>
    <div id="keyserver-report">${report ? `<section class="panel keyserver-section"><h2>${m.ksReport} · ${report.operation === "publish" ? m.ksPublish : m.ksRefresh}</h2><code>${escape(report.server)}</code>${report.items.map(item => `<article class="metadata-card"><code>${escape(item.fingerprint)}</code><p class="${item.success ? "" : "verification-warning"}">${item.success ? m.ksAccepted : `${m.ksFailed}: ${escape(item.error || "")}`}</p>${item.import_report ? `<p>${m.importSummary}: ${item.import_report.imported} / ${item.import_report.unchanged} / ${item.import_report.secret_imported}</p><p>${m.ksChanges}: ${item.import_report.new_user_ids || 0} / ${item.import_report.new_subkeys || 0} / ${item.import_report.new_signatures || 0} / ${item.import_report.new_revocations || 0}</p>` : ""}</article>`).join("")}</section>` : ""}</div>`}`;
}
