import type { Messages } from "./i18n";
import { escapeHtml as escape } from "./key-list";

export type ShamirSplitResult = {
  set_id: string;
  threshold: number;
  total: number;
  label: string;
  shares: string[];
};

export type ShamirCombineResult = {
  set_id: string;
  label: string;
  threshold: number;
  total: number;
  used_indices: number[];
  secret: string;
};

export type ShamirState = {
  splitResult: ShamirSplitResult | null;
  combineResult: ShamirCombineResult | null;
};

export const initialShamirState = (): ShamirState => ({
  splitResult: null,
  combineResult: null,
});

export function shamirHtml(state: ShamirState, m: Messages, enabled: boolean): string {
  const disabled = enabled ? "" : "disabled";
  const split = state.splitResult;
  const combined = state.combineResult;
  return `<section class="panel shamir-panel" id="shamir-panel">
    <div class="panel-heading"><h2>${m.ssssTitle}</h2>${split || combined ? `<button id="shamir-clear" class="quiet" ${disabled}>${m.ssssClear}</button>` : ""}</div>
    <p class="small">${m.ssssHint}</p>
    <div class="management-grid">
      <form id="shamir-split-form" class="management-form">
        <h3>${m.ssssSplitTitle}</h3>
        <label for="shamir-secret">${m.ssssSecret}</label>
        <textarea id="shamir-secret" class="mono" rows="4" spellcheck="false" required ${disabled}></textarea>
        <label for="shamir-label">${m.ssssLabel}</label>
        <input id="shamir-label" maxlength="120" ${disabled}>
        <label for="shamir-threshold">${m.ssssThreshold}</label>
        <input id="shamir-threshold" type="number" min="2" max="16" value="3" required ${disabled}>
        <label for="shamir-total">${m.ssssTotal}</label>
        <input id="shamir-total" type="number" min="2" max="16" value="5" required ${disabled}>
        <button type="submit" class="primary" ${disabled}>${m.ssssSplitBtn}</button>
      </form>
      <form id="shamir-combine-form" class="management-form">
        <h3>${m.ssssCombineTitle}</h3>
        <label for="shamir-shares-input">${m.ssssCombineInput}</label>
        <textarea id="shamir-shares-input" class="mono" rows="7" spellcheck="false" required ${disabled}></textarea>
        <button type="submit" class="secondary" ${disabled}>${m.ssssCombineBtn}</button>
      </form>
    </div>
    ${split ? `<div id="shamir-shares-output" class="metadata-cards">${split.shares.map((share, idx) => `<article class="metadata-card"><strong>${m.ssssShareLabel} ${idx + 1}/${split.total} (${m.ssssThreshold}: ${split.threshold})${split.label ? ` · ${escape(split.label)}` : ""}</strong><textarea class="mono compact" rows="3" readonly>${escape(share)}</textarea><div class="actions"><button type="button" class="quiet shamir-copy-share" data-share-index="${idx}" ${disabled}>${m.ssssCopyShare}</button><button type="button" class="quiet shamir-paperkey-share" data-share-index="${idx}" ${disabled}>${m.paperkeyBtn}</button></div></article>`).join("")}</div>` : ""}
    ${combined ? `<div id="shamir-combine-output" class="notice"><p><strong>✓ ${m.ssssRecovered}</strong>${combined.label ? ` · ${escape(combined.label)}` : ""} (${m.ssssUsedShares}: ${combined.used_indices.join(", ")})</p><textarea id="shamir-recovered-secret" class="mono result" rows="4" readonly>${escape(combined.secret)}</textarea></div>` : ""}
  </section>`;
}
