import type { Messages } from "./i18n";
import type { Certificate, UserId } from "./key-management";
import { escapeHtml as escape, type Key } from "./key-list";

type WotEdge = {
  signerId: string;
  signerLabel: string;
  signerOwnerTrust: string;
  inKeyring: boolean;
  uidLabel: string;
  local: boolean;
  level: string;
  status: "valid" | "unchecked" | "revoked" | "invalid" | "missing";
  statusLabel: string;
};

function trustLabel(code: string, m: Messages): string {
  return ({
    u: m.trustUltimate,
    f: m.trustFully,
    m: m.trustMarginal,
    n: m.trustNever,
  } as Record<string, string>)[code] || m.trustUndefined;
}

function validityExplanation(code: string, m: Messages): string {
  return ({
    u: m.wotValidityUltimate,
    f: m.wotValidityFull,
    m: m.wotValidityMarginal,
    n: m.wotValidityNever,
    r: m.keyRevoked,
    e: m.keyExpired,
    d: m.keyDisabled,
  } as Record<string, string>)[code] || m.wotValidityUnknown;
}

function certLevelLabel(signatureClass: string, m: Messages): string {
  const prefix = signatureClass.slice(0, 2);
  if (prefix === "10") return m.certLevel0;
  if (prefix === "11") return m.certLevel1;
  if (prefix === "12") return m.certLevel2;
  if (prefix === "13") return m.certLevel3;
  return signatureClass || "—";
}

function truncate(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

function classifyEdge(
  certificate: Certificate,
  sig: UserId["certifications"][number],
  m: Messages,
): { status: WotEdge["status"]; label: string } {
  if (sig.revocation || sig.revoked) return { status: "revoked", label: m.keyRevoked };
  if (sig.expires_at && sig.expires_at <= Date.now() / 1000) {
    return { status: "invalid", label: m.signatureExpired };
  }
  if (!certificate.certifications_checked || !sig.checked) {
    return { status: "unchecked", label: m.keyCertUnchecked };
  }
  if (sig.validity === "!") return { status: "valid", label: m.signatureValid };
  if (sig.validity === "?") return { status: "missing", label: m.signatureMissingKey };
  return { status: "invalid", label: m.signatureInvalid };
}

export function wotGraphHtml(certificate: Certificate, keys: Key[], m: Messages): string {
  const primaryFpr = certificate.primary.fingerprint.toUpperCase();
  const primaryKeyId = certificate.primary.key_id.toUpperCase();
  const keyMap = new Map<string, Key>();
  for (const key of keys) {
    keyMap.set(key.fingerprint.toUpperCase(), key);
    keyMap.set(key.fingerprint.slice(-16).toUpperCase(), key);
  }

  const edges: WotEdge[] = [];
  for (const uid of certificate.user_ids) {
    if (uid.attribute) continue;
    for (const sig of uid.certifications) {
      const signerRef = (sig.signer_fingerprint || sig.signer_key_id).toUpperCase();
      if (signerRef === primaryFpr || signerRef === primaryKeyId) continue;
      const localKey = keyMap.get(signerRef) || keyMap.get(sig.signer_key_id.toUpperCase());
      const { status, label } = classifyEdge(certificate, sig, m);
      edges.push({
        signerId: signerRef,
        signerLabel: localKey?.label || sig.identity || signerRef.slice(-16),
        signerOwnerTrust: localKey?.owner_trust || "-",
        inKeyring: Boolean(localKey),
        uidLabel: uid.label,
        local: sig.signature_class.toLowerCase().endsWith("l"),
        level: certLevelLabel(sig.signature_class, m),
        status,
        statusLabel: label,
      });
    }
  }

  const validTrusted = edges.filter(
    e => e.status === "valid" && (e.signerOwnerTrust === "u" || e.signerOwnerTrust === "f"),
  ).length;
  const validMarginal = edges.filter(
    e => e.status === "valid" && e.signerOwnerTrust === "m",
  ).length;
  const uncheckedCount = edges.filter(e => e.status === "unchecked").length;

  const targetLabel =
    certificate.user_ids.find(u => !u.attribute && u.primary)?.label ||
    certificate.user_ids.find(u => !u.attribute)?.label ||
    primaryKeyId;

  let summary = "";
  if (!edges.length) {
    summary = m.wotNoThirdParty;
  } else if (validTrusted > 0) {
    summary = `${m.wotTrustedChain} (${validTrusted})`;
  } else if (validMarginal > 0) {
    summary = `${m.wotMarginalChain} (${validMarginal})`;
  } else if (uncheckedCount > 0) {
    summary = m.wotNeedCheck;
  } else {
    summary = m.wotUntrustedChain;
  }

  // Group edges by unique signer for clean SVG layout
  const uniqueSigners = new Map<string, WotEdge>();
  for (const edge of edges) {
    const existing = uniqueSigners.get(edge.signerId);
    if (!existing || (existing.status !== "valid" && edge.status === "valid")) {
      uniqueSigners.set(edge.signerId, edge);
    }
  }
  const nodes = [...uniqueSigners.values()].slice(0, 12);
  const rowHeight = 62;
  const svgHeight = Math.max(110, nodes.length * rowHeight + 24);
  const targetY = Math.round(svgHeight / 2);

  const svgMarkup = nodes.length
    ? `<svg class="wot-svg" role="img" aria-label="${escape(m.wotTitle)}" viewBox="0 0 640 ${svgHeight}" width="100%" height="${svgHeight}">
      <defs>
        <marker id="wot-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
          <path d="M0,1 L9,5 L0,9 z" fill="currentColor"/>
        </marker>
      </defs>
      ${nodes
        .map((node, index) => {
          const y = 36 + index * rowHeight;
          const dash =
            node.status === "valid"
              ? ""
              : node.status === "unchecked"
                ? ' stroke-dasharray="5,4"'
                : ' stroke-dasharray="2,3"';
          const edgeClass =
            node.status === "valid"
              ? "wot-edge-valid"
              : node.status === "revoked" || node.status === "invalid"
                ? "wot-edge-bad"
                : "wot-edge-neutral";
          const trustText = node.inKeyring
            ? trustLabel(node.signerOwnerTrust, m)
            : m.wotMissingCertifier;
          return `<g class="wot-node-group">
            <path class="wot-edge ${edgeClass}" d="M 250 ${y} C 325 ${y}, 335 ${targetY}, 402 ${targetY}" fill="none" stroke-width="2"${dash} marker-end="url(#wot-arrow)"/>
            <rect class="wot-node" x="12" y="${y - 22}" width="236" height="44" rx="6"/>
            <text class="wot-label" x="22" y="${y - 4}">${escape(truncate(node.signerLabel, 28))}</text>
            <text class="wot-sub" x="22" y="${y + 13}">${escape(trustText)} · ${escape(node.statusLabel)}</text>
          </g>`;
        })
        .join("")}
      <g class="wot-target-group">
        <rect class="wot-node wot-node-target" x="406" y="${targetY - 28}" width="222" height="56" rx="8"/>
        <text class="wot-label" x="418" y="${targetY - 6}">${escape(truncate(targetLabel, 26))}</text>
        <text class="wot-sub" x="418" y="${targetY + 12}">${escape(primaryKeyId)} · ${escape(validityExplanation(certificate.primary.validity, m))}</text>
      </g>
    </svg>`
    : "";

  return `<section class="wot-section" id="wot-graph">
    <h3>${m.wotTitle}</h3>
    <p class="small"><strong>${escape(validityExplanation(certificate.primary.validity, m))}</strong> — ${escape(summary)}</p>
    ${svgMarkup}
    ${edges.length ? `<ul class="wot-paths">${edges.map(edge => `<li class="wot-path-item"><strong>${escape(edge.signerLabel)}</strong> (${escape(edge.inKeyring ? trustLabel(edge.signerOwnerTrust, m) : m.wotMissingCertifier)}) → <span>${escape(edge.uidLabel)}</span> · <code>${escape(edge.local ? m.localCertification : m.exportableCertification)}</code> · <span class="${edge.status === "valid" ? "fingerprint-match" : edge.status === "revoked" || edge.status === "invalid" ? "verification-warning" : ""}">${escape(edge.statusLabel)}</span></li>`).join("")}</ul>` : ""}
  </section>`;
}
