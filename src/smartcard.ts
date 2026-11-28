import type { Language, Messages } from "./i18n";
import { localParts, type Certificate } from "./key-management";
import { escapeHtml as escape } from "./key-list";

export type CardSlot = {
  slot: number;
  role: string;
  fingerprint: string | null;
  created_at: number | null;
  keygrip: string | null;
  attributes: string | null;
  touch_policy?: string | null;
};

export type CardStatus = {
  present: boolean;
  reader: string | null;
  serial: string | null;
  available_serials?: string[];
  application_type: string | null;
  application_version: string | null;
  manufacturer: string | null;
  cardholder_name: string | null;
  language: string | null;
  url: string | null;
  login: string | null;
  force_signature_pin: boolean;
  pin_retries: [number, number, number];
  signature_counter: number;
  slots: CardSlot[];
  message: string | null;
};

export function smartcardHtml(
  status: CardStatus | null,
  certificate: Certificate | null,
  m: Messages,
  language: Language,
  enabled: boolean,
): string {
  const disabled = enabled ? "" : "disabled";
  const row = (label: string, value: string) => `<div><dt>${label}</dt><dd>${value}</dd></div>`;
  const date = (timestamp: number | null) =>
    timestamp ? escape(new Date(timestamp * 1000).toLocaleString(language)) : "—";
  const slotTitle = (slot: number) =>
    slot === 1 ? m.scSlotSign : slot === 2 ? m.scSlotEncrypt : m.scSlotAuth;
  const transferable = certificate ? localParts(certificate) : [];

  if (!status) {
    return `<section class="panel smartcard-panel" id="smartcard-panel"><div class="panel-heading"><h2>${m.scTitle}</h2><button id="smartcard-detect" class="secondary" ${disabled}>${m.scDetect}</button></div><p class="small">${m.scHint}</p></section>`;
  }

  if (!status.present) {
    return `<section class="panel smartcard-panel" id="smartcard-panel"><div class="panel-heading"><h2>${m.scTitle}</h2><button id="smartcard-detect" class="secondary" ${disabled}>${m.scDetect}</button></div><p class="small">${m.scHint}</p><p class="notice">${m.scAbsent}${status.message ? ` (${escape(status.message)})` : ""}</p></section>`;
  }

  const lowPin = status.pin_retries[0] <= 1 || status.pin_retries[2] <= 1;
  const serials = status.available_serials?.length ? status.available_serials : status.serial ? [status.serial] : [];
  return `<section class="panel smartcard-panel" id="smartcard-panel">
    <div class="panel-heading"><h2>${m.scTitle}</h2><button id="smartcard-detect" class="secondary" ${disabled}>${m.scDetect}</button></div>
    <p class="small">${m.scHint}</p>
    ${serials.length > 1 ? `<form id="smartcard-switch-form" class="management-form"><label for="smartcard-select-card">${m.scMultiCard} (${serials.length})</label><select id="smartcard-select-card" ${disabled}>${serials.map(s => `<option value="${escape(s)}" ${s === status.serial ? "selected" : ""}>${escape(s)}</option>`).join("")}</select><button type="submit" class="secondary" ${disabled}>${m.scSwitchCard}</button></form>` : ""}
    <dl class="material-details">
      ${row(m.scManufacturer, escape(status.manufacturer || "—"))}
      ${row(m.scSerial, `<code>${escape(status.serial || "—")}</code>`)}
      ${row(m.scVersion, `${escape(status.application_type || "OpenPGP")} ${escape(status.application_version || "")}`.trim())}
      ${row(m.scReader, escape(status.reader || "—"))}
      ${row(m.scHolder, escape(status.cardholder_name || "—"))}
      ${row(m.scUrl, status.url ? `<code>${escape(status.url)}</code>` : "—")}
      ${row(m.scSigCount, String(status.signature_counter))}
      ${row(m.scPinRetries, `<strong>${status.pin_retries.join(" / ")}</strong>`)}
    </dl>
    ${lowPin ? `<p class="verification-warning">${m.scPinLowWarning}</p>` : ""}
    <h3>${m.scSlotsTitle}</h3>
    <div class="metadata-cards">${status.slots.map(slot => `<article class="metadata-card" data-card-slot="${slot.slot}"><strong>${slotTitle(slot.slot)}</strong>${slot.fingerprint ? `<code>${escape(slot.fingerprint)}</code><p class="small">${m.keyCreated}: ${date(slot.created_at)}</p>` : `<p class="small">${m.scSlotEmpty}</p>`}${slot.attributes ? `<p class="small">${escape(slot.attributes)}</p>` : ""}${slot.touch_policy ? `<p class="small">${m.scTouchPolicy}: <code>${escape(slot.touch_policy)}</code></p>` : ""}</article>`).join("")}</div>
    <div class="actions">
      <button id="smartcard-fetch" class="secondary" ${disabled}>${m.scFetchPublic}</button>
      <button data-smartcard-pin="user" class="secondary" ${disabled}>${m.scChangeUserPin}</button>
      <button data-smartcard-pin="admin" class="secondary" ${disabled}>${m.scChangeAdminPin}</button>
      <button data-smartcard-pin="unblock" class="secondary" ${disabled}>${m.scUnblockPin}</button>
    </div>
    <div class="management-grid">
      <form id="smartcard-touch-form" class="management-form">
        <h3>${m.scTouchTitle}</h3>
        <p class="small">${m.scTouchHelp}</p>
        <label for="sc-touch-slot">${m.scTransferSlot}</label>
        <select id="sc-touch-slot" ${disabled}><option value="1">${m.scSlotSign}</option><option value="2">${m.scSlotEncrypt}</option><option value="3">${m.scSlotAuth}</option></select>
        <label for="sc-touch-policy">${m.scTouchPolicy}</label>
        <select id="sc-touch-policy" ${disabled}><option value="on">${m.scTouchOn}</option><option value="cached">${m.scTouchCached}</option><option value="off">${m.scTouchOff}</option><option value="fixed">${m.scTouchFixed}</option><option value="cached_fixed">${m.scTouchCachedFixed}</option></select>
        <label class="checkbox-label"><input id="sc-touch-confirm" type="checkbox" ${disabled}>${m.scTouchConfirm}</label>
        <button type="submit" class="secondary" ${disabled}>${m.scTouchApply}</button>
      </form>
      <form id="smartcard-generate-form" class="management-form">
        <h3>${m.scGenerateTitle}</h3>
        <p class="small">${m.scGenerateHelp}</p>
        <label for="sc-gen-name">${m.name}</label><input id="sc-gen-name" maxlength="150" required ${disabled}>
        <label for="sc-gen-email">${m.email}</label><input id="sc-gen-email" type="email" maxlength="254" required ${disabled}>
        <label for="sc-gen-expiry">${m.expiryPreset}</label>
        <select id="sc-gen-expiry" ${disabled}><option value="2y">2y</option><option value="1y">1y</option><option value="3y">3y</option><option value="5y">5y</option><option value="0">${m.expiryNever}</option></select>
        <label class="checkbox-label"><input id="sc-gen-backup" type="checkbox" ${disabled}>${m.scGenerateBackup}</label>
        <label class="checkbox-label"><input id="sc-gen-confirm" type="checkbox" ${disabled}>${m.scGenerateConfirm}</label>
        <button type="submit" class="primary" ${disabled}>${m.scGenerateBtn}</button>
      </form>
      <form id="smartcard-transfer-form" class="management-form">
        <h3>${m.scTransferTitle}</h3>
        <p class="small">${m.scTransferHelp}</p>
        ${transferable.length ? `<label for="smartcard-transfer-part">${m.scTransferSelectKey}</label><select id="smartcard-transfer-part" ${disabled}>${transferable.map(part => `<option value="${escape(part.fingerprint)}">${part.fingerprint === certificate?.primary.fingerprint ? m.keyPrimary : m.keySubkeys} · ${escape(part.algorithm)} · ${escape(part.fingerprint.slice(-16))}</option>`).join("")}</select>
        <label for="smartcard-transfer-slot">${m.scTransferSlot}</label><select id="smartcard-transfer-slot" ${disabled}><option value="1">${m.scSlotSign}</option><option value="2">${m.scSlotEncrypt}</option><option value="3">${m.scSlotAuth}</option></select>
        <label class="checkbox-label"><input id="smartcard-transfer-confirm" type="checkbox" ${disabled}>${m.scTransferConfirm}</label>
        <button type="submit" class="secondary" ${disabled}>${m.scTransferButton}</button>` : `<p class="small">${m.scTransferNoLocal}</p>`}
      </form>
      <form id="smartcard-metadata-form" class="management-form">
        <h3>${m.scMetadataTitle}</h3>
        <label for="sc-surname">${m.scSurname}</label><input id="sc-surname" maxlength="39" ${disabled}>
        <label for="sc-given">${m.scGivenName}</label><input id="sc-given" maxlength="39" ${disabled}>
        <label for="sc-url">${m.scUrl}</label><input id="sc-url" maxlength="254" value="${escape(status.url || "")}" ${disabled}>
        <label for="sc-lang">${m.scLang}</label><input id="sc-lang" maxlength="8" value="${escape(status.language || "")}" ${disabled}>
        <label for="sc-login">${m.scLogin}</label><input id="sc-login" maxlength="64" value="${escape(status.login || "")}" ${disabled}>
        <label class="checkbox-label"><input id="sc-force-pin" type="checkbox" ${status.force_signature_pin ? "checked" : ""} ${disabled}>${m.scForcePin}</label>
        <button type="submit" class="secondary" ${disabled}>${m.scSaveMetadata}</button>
      </form>
    </div>
  </section>`;
}
