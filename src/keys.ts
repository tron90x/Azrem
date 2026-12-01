import type { Messages } from "./i18n";

export type KeyParameter = { usage: string; algorithm: string; bits: number | null; public_bytes: number | null; nist_category: number | null };
export type GenerationProfile = { id: string; default: boolean; parameters: KeyParameter[] };

const classic = (usage: string, algorithm: string, bits: number): KeyParameter => ({ usage, algorithm, bits, public_bytes: null, nist_category: null });
const pq = (usage: string, algorithm: string, public_bytes: number, nist_category: number): KeyParameter => ({ usage, algorithm, bits: null, public_bytes, nist_category });

// Browser preview only. The desktop gets its supported profiles and sizes from Rust.
export const previewProfiles: Record<"openpgp" | "pq", GenerationProfile[]> = {
  openpgp: [
    { id: "rsa4096", default: true, parameters: [classic("sign", "RSA", 4096), classic("encrypt", "RSA", 4096)] },
    { id: "rsa3072", default: false, parameters: [classic("sign", "RSA", 3072), classic("encrypt", "RSA", 3072)] },
    { id: "curve25519", default: false, parameters: [classic("sign", "Ed25519", 255), classic("encrypt", "cv25519", 255)] },
    { id: "curve448", default: false, parameters: [classic("sign", "Ed448", 448), classic("encrypt", "cv448", 448)] },
    ...[["nistp256", 256], ["nistp384", 384], ["nistp521", 521], ["brainpoolP256r1", 256], ["brainpoolP384r1", 384], ["brainpoolP512r1", 512], ["secp256k1", 256]].map(([id, bits]) => ({ id: String(id), default: false, parameters: [classic("sign", String(id), Number(bits)), classic("encrypt", String(id), Number(bits))] })),
  ],
  pq: [
    { id: "x25519_frodokem1344_slhdsa_sha2_256f", default: true, parameters: [pq("sign", "SLH-DSA-SHA2-256f", 64, 5), pq("encrypt", "X25519+FrodoKEM-1344-SHAKE", 21552, 5)] },
    { id: "x25519_hqc256_slhdsa_sha2_256f", default: false, parameters: [pq("sign", "SLH-DSA-SHA2-256f", 64, 5), pq("encrypt", "X25519+HQC-256", 7277, 5)] },
    { id: "x25519_mlkem1024_ed25519_mldsa87", default: false, parameters: [pq("sign", "Ed25519+ML-DSA-87", 2624, 5), pq("encrypt", "X25519+ML-KEM-1024", 1600, 5)] },
    { id: "x25519_mlkem1024_slhdsa_sha2_256f", default: false, parameters: [pq("sign", "SLH-DSA-SHA2-256f", 64, 5), pq("encrypt", "X25519+ML-KEM-1024", 1600, 5)] },
    { id: "mlkem1024_mldsa87", default: false, parameters: [pq("sign", "ML-DSA-87", 2592, 5), pq("encrypt", "ML-KEM-1024", 1568, 5)] },
    { id: "mlkem768_mldsa65", default: false, parameters: [pq("sign", "ML-DSA-65", 1952, 3), pq("encrypt", "ML-KEM-768", 1184, 3)] },
  ],
};

export function parameterText(p: KeyParameter, m: Messages): string {
  if (p.public_bytes !== null) return `${p.algorithm} · ${m.publicSize} : ${p.public_bytes} ${m.bytes} (${p.public_bytes * 8} bits) · NIST ${p.nist_category}`;
  return `${p.algorithm} · ${p.bits ?? "?"} bits`;
}

export function profileText(profile: GenerationProfile, m: Messages): string {
  const signing = profile.parameters.find(p => p.usage === "sign")!;
  const encryption = profile.parameters.find(p => p.usage === "encrypt")!;
  const label = signing.algorithm === encryption.algorithm ? `${signing.algorithm} — ${signing.bits} bits` : `${encryption.algorithm} + ${signing.algorithm}`;
  return `${label}${profile.default ? ` (${m.defaultProfile})` : ""}`;
}
