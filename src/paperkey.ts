import type { Messages } from "./i18n";
import { formatFingerprintGroups, qrSvg } from "./fingerprint-visual";
import { escapeHtml as escape } from "./key-list";

export type PaperkeyData = {
  title: string;
  fingerprint?: string;
  content: string;
};

/** CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF) for per-line typo detection on paper. */
export function crc16Ccitt(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let crc = 0xffff;
  for (const byte of bytes) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) {
      crc = (crc & 0x8000) ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
    }
  }
  return crc.toString(16).toUpperCase().padStart(4, "0");
}

export function formatChecksummedLines(text: string, width = 64): string[] {
  const normalized = text.replace(/\r\n?/g, "\n");
  const wrapped: string[] = [];
  for (const rawLine of normalized.split("\n")) {
    if (rawLine.length === 0) {
      wrapped.push("");
      continue;
    }
    for (let i = 0; i < rawLine.length; i += width) {
      wrapped.push(rawLine.slice(i, i + width));
    }
  }
  return wrapped.map((line, idx) => {
    const num = String(idx + 1).padStart(3, "0");
    return `${num} | ${line.padEnd(width, " ")} | ${crc16Ccitt(line)}`;
  });
}

export function paperkeyQrChunks(content: string, maxChunks = 36): { index: number; total: number; svg: string }[] {
  const normalized = content.replace(/\r\n?/g, "\n");
  const chunkSize = 72; // Fits safely inside QR Version 6 EC-M (106 bytes) with AZPK1 header
  const parts: string[] = [];
  for (let i = 0; i < normalized.length; i += chunkSize) {
    parts.push(normalized.slice(i, i + chunkSize));
  }
  if (parts.length === 0 || parts.length > maxChunks) return [];
  const total = parts.length;
  return parts.map((chunk, i) => {
    const payload = `AZPK1:${i + 1}/${total}:${chunk}`;
    return {
      index: i + 1,
      total,
      svg: qrSvg(payload, `Paperkey QR ${i + 1}/${total}`),
    };
  });
}

export function buildPaperkeyDocument(data: PaperkeyData, m: Messages): string {
  const lines = formatChecksummedLines(data.content);
  const qrChunks = paperkeyQrChunks(data.content);
  const overallCrc = crc16Ccitt(data.content.replace(/\r\n?/g, "\n"));
  const dateStr = new Date().toISOString().slice(0, 10);
  const fpBlocks = data.fingerprint ? formatFingerprintGroups(data.fingerprint).join(" ") : "";

  return `<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<title>Azrem Paperkey — ${escape(data.title)}</title>
<style>
  body { font-family: ui-sans-serif, system-ui, sans-serif; color: #111; background: #fff; margin: 24px; line-height: 1.45; }
  h1 { font-size: 20px; margin: 0 0 6px; }
  .meta { font-size: 12px; color: #333; margin: 0 0 12px; }
  .warn { border: 2px solid #111; padding: 10px 12px; font-size: 12px; font-weight: 600; margin: 0 0 16px; }
  .fp { font-family: ui-monospace, monospace; font-size: 13px; font-weight: 700; letter-spacing: .5px; margin: 0 0 14px; }
  .qr-grid { display: flex; flex-wrap: wrap; gap: 12px; margin: 0 0 18px; }
  .qr-item { border: 1px solid #bbb; padding: 6px; text-align: center; page-break-inside: avoid; }
  .qr-item svg { width: 120px; height: 120px; display: block; }
  .qr-item span { font-family: ui-monospace, monospace; font-size: 11px; }
  pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 10.5px; line-height: 1.35; border: 1px solid #999; padding: 12px; white-space: pre; overflow-x: auto; }
  @media print { body { margin: 10mm; } .no-print { display: none; } }
</style>
</head>
<body>
  <h1>Azrem — ${escape(m.paperkeyTitle)}: ${escape(data.title)}</h1>
  <p class="meta">${escape(dateStr)} · CRC-16: <strong>${overallCrc}</strong> · ${lines.length} ${escape(m.paperkeyLines)}</p>
  ${fpBlocks ? `<p class="fp">${escape(fpBlocks)}</p>` : ""}
  <div class="warn">${escape(m.paperkeyWarning)}</div>
  ${qrChunks.length ? `<div class="qr-grid">${qrChunks.map(q => `<div class="qr-item">${q.svg}<span>QR ${q.index}/${q.total}</span></div>`).join("")}</div>` : ""}
  <pre>${escape(lines.join("\n"))}</pre>
</body>
</html>`;
}

export function paperkeyPreviewHtml(data: PaperkeyData | null, m: Messages, enabled: boolean): string {
  if (!data) return "";
  const disabled = enabled ? "" : "disabled";
  const lines = formatChecksummedLines(data.content);
  const qrChunks = paperkeyQrChunks(data.content);
  const overallCrc = crc16Ccitt(data.content.replace(/\r\n?/g, "\n"));
  return `<section class="panel paperkey-preview" id="paperkey-preview">
    <div class="panel-heading"><h2>${m.paperkeyTitle} · ${escape(data.title)}</h2><button id="paperkey-close" class="quiet" ${disabled}>${m.cancelEdit}</button></div>
    <p class="verification-warning">${m.paperkeyWarning}</p>
    <p class="small">CRC-16: <code>${overallCrc}</code> · ${lines.length} ${m.paperkeyLines}${qrChunks.length ? ` · ${qrChunks.length} QR` : ""}</p>
    ${qrChunks.length ? `<div class="fingerprint-visual-grid paperkey-qr-grid">${qrChunks.map(q => `<div class="fingerprint-qr-box">${q.svg}<code class="small">QR ${q.index}/${q.total}</code></div>`).join("")}</div>` : ""}
    <pre class="fingerprint-randomart paperkey-lines">${escape(lines.join("\n"))}</pre>
    <div class="actions">
      <button id="paperkey-download" class="primary" ${disabled}>${m.paperkeyDownload}</button>
    </div>
  </section>`;
}
