import type { Messages } from "./i18n";
import type { Certificate } from "./key-management";
import type { Key } from "./key-list";
import { escapeHtml as escape, trustLevel, trustOptions } from "./key-list";
import { wotGraphHtml } from "./wot-graph";

export function trustManagementHtml(certificate: Certificate | null, keys: Key[], m: Messages, enabled: boolean): string {
  if (!certificate) return "";
  const disabled = enabled ? "" : "disabled";
  const signers = keys.filter(key => key.certify && key.fingerprint !== certificate.primary.fingerprint);
  const targetUsable = !certificate.primary.revoked && !certificate.primary.expired && !certificate.primary.disabled && certificate.primary.validity !== "i";
  return `<section class="panel trust-management" id="trust-management"><h2>${m.trustTitle}</h2><p class="small">${m.ownerTrustHelp}</p>
    <form id="owner-trust-form"><label for="owner-trust-level">${m.keyOwnerTrust}</label><select id="owner-trust-level" ${disabled}>${trustOptions(trustLevel(certificate.owner_trust), m)}</select><button type="submit" class="secondary" ${disabled}>${m.setOwnerTrust}</button></form>
    <button id="check-certifications" class="secondary" ${disabled}>${m.checkCertifications}</button>
    ${wotGraphHtml(certificate, keys, m)}
    <form id="certification-form"><h3>${m.certifyUid}</h3><p class="small">${m.certificationHelp}</p><label for="certification-uid">${m.certificationUid}</label><select id="certification-uid" ${disabled}>${certificate.user_ids.filter(u => !u.revoked && !u.attribute).map(u => `<option value="${escape(u.hash)}">${escape(u.label)}</option>`).join("")}</select>
    <label for="certification-signer">${m.certifier}</label><select id="certification-signer" required ${disabled}><option value="">${m.choose}</option>${signers.map(k => `<option value="${escape(k.fingerprint)}">${escape(k.label)} · ${escape(k.fingerprint)}${k.expired ? ` · ${m.keyExpired}` : ""}</option>`).join("")}</select>${!signers.length ? `<p>${m.noCertifier}</p>` : ""}
    <label for="certification-scope">${m.certificationScope}</label><select id="certification-scope" ${disabled}><option value="local">${m.localCertification}</option><option value="exportable">${m.exportableCertification}</option></select>
    <label for="certification-level">${m.certificationLevel}</label><select id="certification-level" ${disabled}>${[m.certLevel0, m.certLevel1, m.certLevel2, m.certLevel3].map((label, i) => `<option value="${i}">${label}</option>`).join("")}</select>
    <label for="certification-expiry">${m.certificationExpiry}</label><select id="certification-expiry" ${disabled}><option value="1y">1y</option><option value="2y">2y</option><option value="5y">5y</option><option value="0">${m.expiryNever}</option></select>
    <label for="certification-password">${m.certificationPassword}</label><input id="certification-password" type="password" autocomplete="off" ${disabled}>
    <div class="actions"><button type="submit" class="primary" ${enabled && targetUsable && signers.length ? "" : "disabled"}>${m.certifyUid}</button><button type="button" id="revoke-certification" class="secondary" ${enabled && targetUsable && signers.length ? "" : "disabled"}>${m.revokeCertification}</button></div></form></section>`;
}
