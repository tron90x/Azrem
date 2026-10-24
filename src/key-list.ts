import type { KeyParameter } from "./keys";
import type { Messages } from "./i18n";
import type { Category } from "./organization";

export type Key = { fingerprint: string; label: string; secret: boolean; encrypt: boolean; sign: boolean; certify?: boolean; parameters?: KeyParameter[];
  created_at?: number | null; expires_at?: number | null; revoked?: boolean; expired?: boolean; disabled?: boolean; owner_trust?: string; validity?: string; uids?: string[]; expiring_soon?: boolean; missing_primary?: boolean };
export type KeyFilter = { query: string; category: string; sort: string; direction: string; trust: string };
export const emptyFilter = (): KeyFilter => ({ query: "", category: "all", sort: "name", direction: "asc", trust: "all" });
export const escapeHtml = (value: string) => value.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

export function matchesSearch(key: Key, query: string): boolean {
  const text = query.trim().toLowerCase();
  const compact = text.replace(/\s/g, "");
  return !text || [key.label, ...(key.uids || [])].some(value => value.toLowerCase().includes(text)) || key.fingerprint.toLowerCase().includes(compact);
}

export function filteredKeys(keys: Key[], filter: KeyFilter, categories: Category[]): Key[] {
  const custom = categories.find(c => `category:${c.id}` === filter.category);
  const now = Date.now() / 1000;
  const values = keys.filter(key => {
    if (!matchesSearch(key, filter.query)) return false;
    if (filter.trust !== "all" && (filter.trust === "q" ? !["q", "-", "", undefined].includes(key.owner_trust) : key.owner_trust !== filter.trust)) return false;
    if (custom) return custom.fingerprints.some(fp => fp.toLowerCase() === key.fingerprint.toLowerCase());
    switch (filter.category) {
      case "private": return key.secret;
      case "public": return !key.secret;
      case "expiring": return key.expiring_soon ?? Boolean(key.expires_at && key.expires_at > now && key.expires_at <= now + 30 * 86400);
      case "expired": return Boolean(key.expired);
      case "revoked": return Boolean(key.revoked);
      case "disabled": return Boolean(key.disabled);
      case "missing_primary": return Boolean(key.missing_primary);
      case "groups": return false;
      default: return true;
    }
  });
  return values.sort((a, b) => {
    const comparison = filter.sort === "fingerprint" ? a.fingerprint.localeCompare(b.fingerprint) : filter.sort === "expiry" ? (a.expires_at ?? Infinity) - (b.expires_at ?? Infinity) : filter.sort === "created" ? (a.created_at ?? 0) - (b.created_at ?? 0) : a.label.localeCompare(b.label);
    return (Number.isNaN(comparison) || comparison === 0 ? a.fingerprint.localeCompare(b.fingerprint) : comparison) * (filter.direction === "desc" ? -1 : 1);
  });
}

export function trustOptions(current: string, m: Messages): string {
  return [["unknown", m.trustUndefined], ["never", m.trustNever], ["marginal", m.trustMarginal], ["full", m.trustFully], ["ultimate", m.trustUltimate]].map(([value, label]) => `<option value="${value}" ${current === value ? "selected" : ""}>${label}</option>`).join("");
}
export const trustLevel = (code: string) => ({ n: "never", m: "marginal", f: "full", u: "ultimate" })[code] || "unknown";

export function keyFilterHtml(filter: KeyFilter, categories: Category[], m: Messages, pgp: boolean, disabled: boolean): string {
  const options = [["all", m.allKeys], ["private", m.privateKeys], ["public", m.publicKeys], ...(pgp ? [["expiring", m.expiringKeys], ["expired", m.expiredKeys], ["revoked", m.revokedKeys], ["disabled", m.disabledKeys], ["missing_primary", m.missingPrimaryKeys], ["groups", m.groupsFilter]] : [])];
  return `<div class="key-filter"><label for="key-search">${m.searchKeys}</label><input id="key-search" type="search" value="${escapeHtml(filter.query)}" autocomplete="off" ${disabled ? "disabled" : ""}>
    <label for="key-filter">${m.keyFilter}</label><select id="key-filter" ${disabled ? "disabled" : ""}>${[...options, ...categories.map(c => [`category:${c.id}`, c.name])].map(([value, label]) => `<option value="${value}" ${filter.category === value ? "selected" : ""}>${escapeHtml(label)}</option>`).join("")}</select>
    <div class="filter-sort"><label for="key-sort">${m.sortKeys}</label><select id="key-sort" ${disabled ? "disabled" : ""}>${[["name", m.sortName], ["fingerprint", m.sortFingerprint], ["expiry", m.sortExpiry], ["created", m.sortCreated]].map(([value, label]) => `<option value="${value}" ${filter.sort === value ? "selected" : ""}>${label}</option>`).join("")}</select><label for="key-direction">${m.sortDirection}</label><select id="key-direction" ${disabled ? "disabled" : ""}><option value="asc" ${filter.direction === "asc" ? "selected" : ""}>${m.ascending}</option><option value="desc" ${filter.direction === "desc" ? "selected" : ""}>${m.descending}</option></select></div>
    ${pgp ? `<label for="trust-filter">${m.trustFilter}</label><select id="trust-filter" ${disabled ? "disabled" : ""}><option value="all">${m.anyTrust}</option>${[["q", m.trustUndefined], ["n", m.trustNever], ["m", m.trustMarginal], ["f", m.trustFully], ["u", m.trustUltimate]].map(([value, label]) => `<option value="${value}" ${filter.trust === value ? "selected" : ""}>${label}</option>`).join("")}</select>` : ""}</div>`;
}
