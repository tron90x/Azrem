import type { Messages } from "./i18n";

const escapeHtml = (value: string) =>
  value.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

export function normalizeFingerprint(value: string): string {
  return value
    .trim()
    .replace(/^openpgp4fpr:/i, "")
    .replace(/^0x/i, "")
    .replace(/[\s:-]+/g, "")
    .toUpperCase();
}

export function formatFingerprintGroups(fingerprint: string): string[] {
  const clean = normalizeFingerprint(fingerprint);
  const groups: string[] = [];
  for (let i = 0; i < clean.length; i += 4) groups.push(clean.slice(i, i + 4));
  return groups;
}

export function fingerprintRandomart(fingerprint: string): string {
  const clean = normalizeFingerprint(fingerprint);
  const bytes: number[] = [];
  for (let i = 0; i + 1 < clean.length; i += 2) {
    const parsed = parseInt(clean.slice(i, i + 2), 16);
    if (!Number.isNaN(parsed)) bytes.push(parsed);
  }
  const width = 17;
  const height = 9;
  const board = Array.from({ length: height }, () => Array<number>(width).fill(0));
  let x = Math.floor(width / 2);
  let y = Math.floor(height / 2);
  const startX = x;
  const startY = y;
  for (const byte of bytes) {
    for (let step = 0; step < 4; step++) {
      const pair = (byte >> (step * 2)) & 0x03;
      x = Math.max(0, Math.min(width - 1, x + ((pair & 1) ? 1 : -1)));
      y = Math.max(0, Math.min(height - 1, y + ((pair & 2) ? 1 : -1)));
      if (board[y][x] < 14) board[y][x]++;
    }
  }
  const symbols = " .o+=*BOX@%&#/^";
  const rows = [`+${"-".repeat(width)}+`];
  for (let row = 0; row < height; row++) {
    let line = "|";
    for (let col = 0; col < width; col++) {
      if (col === startX && row === startY) line += "S";
      else if (col === x && row === y) line += "E";
      else line += symbols[board[row][col]] || "^";
    }
    rows.push(`${line}|`);
  }
  rows.push(`+${"-".repeat(width)}+`);
  return rows.join("\n");
}

// --- Pure TypeScript ISO/IEC 18004 QR Code encoder (Byte mode, EC Level M, Versions 1..6) ---

type QrVersionSpec = {
  version: number;
  size: number;
  dataCodewords: number;
  ecPerBlock: number;
  blocks: number;
  align: number[];
};

// Standard ISO/IEC 18004 Table 9 for Error Correction Level M (Versions 1..6)
const QR_VERSIONS_M: QrVersionSpec[] = [
  { version: 1, size: 21, dataCodewords: 16, ecPerBlock: 10, blocks: 1, align: [] },
  { version: 2, size: 25, dataCodewords: 28, ecPerBlock: 16, blocks: 1, align: [6, 18] },
  { version: 3, size: 29, dataCodewords: 44, ecPerBlock: 26, blocks: 1, align: [6, 22] },
  { version: 4, size: 33, dataCodewords: 64, ecPerBlock: 18, blocks: 2, align: [6, 26] },
  { version: 5, size: 37, dataCodewords: 86, ecPerBlock: 24, blocks: 2, align: [6, 30] },
  { version: 6, size: 41, dataCodewords: 108, ecPerBlock: 16, blocks: 4, align: [6, 34] },
];

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a: number, b: number): number {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1]);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1);
    const factor = GF_EXP[i];
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], factor);
    }
    poly = next;
  }
  return poly;
}

function rsRemainder(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGenerator(ecCount);
  const rem = new Uint8Array(ecCount);
  for (const byte of data) {
    const factor = byte ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) rem[j] ^= gfMul(gen[j + 1], factor);
    }
  }
  return rem;
}

function formatBitsM(mask: number): number {
  // EC Level M = 0b00
  const data = (0b00 << 3) | (mask & 0x07);
  let rem = data << 10;
  for (let i = 14; i >= 10; i--) {
    if ((rem >> i) & 1) rem ^= 0x537 << (i - 10);
  }
  return ((data << 10) | rem) ^ 0x5412;
}

function maskPredicate(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
  }
}

export function encodeQrMatrix(text: string): boolean[][] {
  const bytes = new TextEncoder().encode(text);
  const spec = QR_VERSIONS_M.find(v => bytes.length + 2 <= v.dataCodewords);
  if (!spec) throw new Error("QR payload exceeds version 6 capacity");

  // Build bit stream: Byte mode (0100), 8-bit length, payload, terminator, padding
  const bits: number[] = [];
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) bits.push((val >> i) & 1);
  };
  pushBits(0b0100, 4);
  pushBits(bytes.length, 8);
  for (const b of bytes) pushBits(b, 8);
  const maxBits = spec.dataCodewords * 8;
  pushBits(0, Math.min(4, maxBits - bits.length));
  while (bits.length % 8 !== 0) bits.push(0);
  const padBytes = [0xec, 0x11];
  let padIdx = 0;
  while (bits.length < maxBits) {
    pushBits(padBytes[padIdx % 2], 8);
    padIdx++;
  }

  const data = new Uint8Array(spec.dataCodewords);
  for (let i = 0; i < data.length; i++) {
    let b = 0;
    for (let j = 0; j < 8; j++) b = (b << 1) | bits[i * 8 + j];
    data[i] = b;
  }

  // Split into equal blocks (Versions 1..6 EC-M all divide evenly!)
  const blockSize = spec.dataCodewords / spec.blocks;
  const dataBlocks: Uint8Array[] = [];
  const ecBlocks: Uint8Array[] = [];
  for (let b = 0; b < spec.blocks; b++) {
    const slice = data.subarray(b * blockSize, (b + 1) * blockSize);
    dataBlocks.push(slice);
    ecBlocks.push(rsRemainder(slice, spec.ecPerBlock));
  }

  const codewords: number[] = [];
  for (let i = 0; i < blockSize; i++) {
    for (const blk of dataBlocks) codewords.push(blk[i]);
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const blk of ecBlocks) codewords.push(blk[i]);
  }

  const size = spec.size;
  const isFunc = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const base = Array.from({ length: size }, () => Array<boolean>(size).fill(false));
  const setFunc = (r: number, c: number, dark: boolean) => {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      base[r][c] = dark;
      isFunc[r][c] = true;
    }
  };

  // Finder patterns + separators
  const drawFinder = (top: number, left: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const dist = Math.max(Math.abs(dr - 3), Math.abs(dc - 3));
        const dark = dist !== 2 && dist !== 4;
        setFunc(top + dr, left + dc, dark);
      }
    }
  };
  drawFinder(0, 0);
  drawFinder(0, size - 7);
  drawFinder(size - 7, 0);

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    setFunc(6, i, i % 2 === 0);
    setFunc(i, 6, i % 2 === 0);
  }

  // Alignment patterns
  for (const r of spec.align) {
    for (const c of spec.align) {
      if (isFunc[r][c]) continue;
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          setFunc(r + dr, c + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
        }
      }
    }
  }

  // Dark module & reserve format info areas
  setFunc(size - 8, 8, true);
  for (let i = 0; i < 9; i++) {
    if (i !== 6) {
      setFunc(8, i, false);
      setFunc(i, 8, false);
    }
  }
  for (let i = 0; i < 8; i++) {
    setFunc(8, size - 1 - i, false);
    setFunc(size - 1 - i, 8, false);
  }

  // Place data bits
  const allBits: number[] = [];
  for (const cw of codewords) {
    for (let i = 7; i >= 0; i--) allBits.push((cw >> i) & 1);
  }
  let bitIdx = 0;
  let upward = true;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step;
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx;
        if (!isFunc[r][c]) {
          base[r][c] = bitIdx < allBits.length ? allBits[bitIdx++] === 1 : false;
        }
      }
    }
    upward = !upward;
  }

  // Choose best mask (minimum penalty)
  let bestMask = 0;
  let bestScore = Infinity;
  let bestMatrix = base;
  for (let mask = 0; mask < 8; mask++) {
    const m = base.map((row, r) =>
      row.map((val, c) => (isFunc[r][c] ? val : val !== maskPredicate(mask, r, c))),
    );
    const fmt = formatBitsM(mask);
    for (let i = 0; i < 6; i++) m[8][i] = ((fmt >> (14 - i)) & 1) === 1;
    m[8][7] = ((fmt >> 8) & 1) === 1;
    m[8][8] = ((fmt >> 7) & 1) === 1;
    m[7][8] = ((fmt >> 6) & 1) === 1;
    for (let i = 0; i < 6; i++) m[5 - i][8] = ((fmt >> (5 - i)) & 1) === 1;
    for (let i = 0; i < 8; i++) m[8][size - 1 - i] = ((fmt >> i) & 1) === 1;
    for (let i = 0; i < 7; i++) m[size - 7 + i][8] = ((fmt >> (14 - i)) & 1) === 1;

    let score = 0;
    let darkCount = 0;
    for (let r = 0; r < size; r++) {
      let runLen = 1;
      for (let c = 0; c < size; c++) {
        if (m[r][c]) darkCount++;
        if (c > 0) {
          if (m[r][c] === m[r][c - 1]) {
            runLen++;
            if (runLen === 5) score += 3;
            else if (runLen > 5) score += 1;
          } else runLen = 1;
        }
        if (r > 0 && c > 0 && m[r][c] === m[r - 1][c] && m[r][c] === m[r][c - 1] && m[r][c] === m[r - 1][c - 1]) {
          score += 3;
        }
      }
    }
    const pct = Math.abs((darkCount * 100) / (size * size) - 50);
    score += Math.floor(pct / 5) * 10;
    if (score < bestScore) {
      bestScore = score;
      bestMask = mask;
      bestMatrix = m;
    }
  }
  void bestMask;
  return bestMatrix;
}

export function qrSvg(payload: string, ariaLabel: string): string {
  const matrix = encodeQrMatrix(payload);
  const quiet = 4;
  const total = matrix.length + quiet * 2;
  const paths: string[] = [];
  for (let r = 0; r < matrix.length; r++) {
    for (let c = 0; c < matrix.length; c++) {
      if (matrix[r][c]) paths.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
    }
  }
  return `<svg class="fingerprint-qr" role="img" aria-label="${escapeHtml(ariaLabel)}" viewBox="0 0 ${total} ${total}" width="148" height="148" shape-rendering="crispEdges"><rect width="${total}" height="${total}" fill="#ffffff"/><path d="${paths.join("")}" fill="#000000"/></svg>`;
}

export function fingerprintVerificationHtml(fingerprint: string, m: Messages, idPrefix = "fp"): string {
  const clean = normalizeFingerprint(fingerprint);
  if (!clean) return "";
  const uri = `OPENPGP4FPR:${clean}`;
  const groups = formatFingerprintGroups(clean);
  const art = fingerprintRandomart(clean);
  return `<section class="fingerprint-verify" data-fingerprint-verify="${escapeHtml(clean)}">
    <h4>${m.fpVerifyTitle}</h4>
    <p class="small">${m.fpVerifyHelp}</p>
    <div class="fingerprint-visual-grid">
      <div class="fingerprint-qr-box">${qrSvg(uri, `${m.fpQrLabel}: ${clean}`)}<code class="small">${escapeHtml(uri)}</code></div>
      <div class="fingerprint-visual-details">
        <div class="fingerprint-blocks" aria-label="${m.fpBlocksLabel}">${groups.map(group => `<span class="fingerprint-block">${escapeHtml(group)}</span>`).join("")}</div>
        <pre class="fingerprint-randomart" aria-label="${m.fpRandomartLabel}">${escapeHtml(art)}</pre>
      </div>
    </div>
    <div class="fingerprint-compare-row">
      <label for="${escapeHtml(idPrefix)}-compare">${m.fpCompareLabel}</label>
      <input id="${escapeHtml(idPrefix)}-compare" class="fingerprint-compare-input" data-expected-fingerprint="${escapeHtml(clean)}" placeholder="${escapeHtml(m.fpComparePlaceholder)}" autocomplete="off" spellcheck="false">
      <p class="fingerprint-compare-status" aria-live="polite"></p>
    </div>
  </section>`;
}

export function wireFingerprintComparison(m: Messages) {
  document.querySelectorAll<HTMLInputElement>(".fingerprint-compare-input").forEach(input => {
    input.addEventListener("input", () => {
      const expected = normalizeFingerprint(input.dataset.expectedFingerprint || "");
      const entered = normalizeFingerprint(input.value);
      const status = input.parentElement?.querySelector<HTMLElement>(".fingerprint-compare-status");
      if (!status) return;
      if (!entered) {
        status.textContent = "";
        status.className = "fingerprint-compare-status";
        return;
      }
      if (entered === expected) {
        status.textContent = `✓ ${m.fpCompareMatch}`;
        status.className = "fingerprint-compare-status fingerprint-match";
      } else {
        status.textContent = `✗ ${m.fpCompareMismatch}`;
        status.className = "fingerprint-compare-status verification-warning";
      }
    });
  });
}
