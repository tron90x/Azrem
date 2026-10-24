import type { Messages, Language } from "./i18n";

export type SignatureReport = {
  status: "valid" | "invalid" | "missing_key" | "error";
  key_id: string | null;
  fingerprint: string | null;
  primary_fingerprint: string | null;
  identity: string | null;
  created_at: number | null;
  expires_at: number | null;
  public_key_algorithm: number | null;
  hash_algorithm: number | null;
  trust: string | null;
  key_expired: boolean;
  key_revoked: boolean;
  signature_expired: boolean;
};

export type VerificationReport = {
  signatures: SignatureReport[];
  all_valid: boolean;
  expected_signer: string | null;
  expected_signer_matches: boolean | null;
  decryption_ok: boolean;
  content_released: boolean;
};

const escape = (value: string) => value.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

export function verificationHtml(report: VerificationReport | null, m: Messages, language: Language, id = "verification-report"): string {
  if (!report) return "";
  const date = (timestamp: number | null) => {
    if (timestamp === null) return "—";
    const value = new Date(timestamp * 1000);
    return Number.isFinite(value.getTime()) ? value.toLocaleString(language) : "?";
  };
  const hashes: Record<number, string> = { 1: "MD5", 2: "SHA-1", 8: "SHA-256", 9: "SHA-384", 10: "SHA-512", 11: "SHA-224", 12: "SHA3-256", 14: "SHA3-512" };
  const algorithms: Record<number, string> = { 1: "RSA", 3: "RSA", 17: "DSA", 19: "ECDSA", 22: "EdDSA", 27: "Ed25519", 28: "Ed448" };
  const trust: Record<string, string> = { undefined: m.trustUndefined, never: m.trustNever, marginal: m.trustMarginal, fully: m.trustFully, ultimate: m.trustUltimate };
  const statuses = { valid: m.signatureValid, invalid: m.signatureInvalid, missing_key: m.signatureMissingKey, error: m.signatureError };
  const row = (label: string, value: string | null | undefined) => `<div><dt>${label}</dt><dd>${escape(value || "—")}</dd></div>`;
  return `<section id="${escape(id)}" class="panel verification-report ${report.all_valid ? "accepted" : "rejected"}" aria-label="${m.verificationTitle}"><h2>${m.verificationTitle}</h2>
    ${!report.signatures.length ? `<p>${m.noSignatures}</p>` : ""}
    ${report.expected_signer_matches === false ? `<p class="verification-warning">${m.expectedMismatch} <code>${escape(report.expected_signer || "")}</code></p>` : ""}
    ${report.decryption_ok && !report.content_released ? `<p class="verification-warning">${m.contentWithheld}</p>` : ""}
    ${report.signatures.map((s, i) => `<article class="signature-card ${s.status}"><h3>${i + 1}. ${statuses[s.status]}</h3><p>${escape(s.identity || s.key_id || "")}</p>
      <div class="signature-flags">${[s.key_expired ? m.keyExpired : "", s.key_revoked ? m.keyRevoked : "", s.signature_expired ? m.signatureExpired : ""].filter(Boolean).map(flag => `<span>${flag}</span>`).join("")}</div>
      <dl>${row(m.signingFingerprint, s.fingerprint)}${row(m.primaryFingerprint, s.primary_fingerprint)}${row(m.createdAt, date(s.created_at))}${row(m.expiresAt, date(s.expires_at))}${row(m.publicAlgorithm, s.public_key_algorithm === null ? null : algorithms[s.public_key_algorithm] || `OpenPGP #${s.public_key_algorithm}`)}${row(m.hashAlgorithm, s.hash_algorithm === null ? null : hashes[s.hash_algorithm] || `OpenPGP #${s.hash_algorithm}`)}${row(m.ownerTrust, trust[s.trust || "undefined"] || s.trust)}</dl></article>`).join("")}
    <p class="small">${m.trustNote}</p></section>`;
}
