import type { Language, Messages } from "./i18n";
import { escapeHtml as escape } from "./key-list";
import type { BackupSummary } from "./workspace";

export type SyncTransport = "folder" | "webdav";

export type SyncConfig = {
  transport: SyncTransport;
  folder_path: string;
  webdav_url: string;
  webdav_username: string;
  device_id: string;
  device_name: string;
  include_private: boolean;
  include_application: boolean;
  sequence: number;
  last_sync_at: number | null;
  last_sync_digest: string | null;
  last_sync_device: string | null;
};

export type SyncEnvelopeMeta = {
  device_id: string;
  device_name: string;
  profile_name: string;
  sequence: number;
  updated_at: number;
  payload_digest: string;
  size_bytes: number;
};

export type ConflictState = "first_sync" | "up_to_date" | "remote_newer" | "conflict";

export type SyncInspectReport = {
  remote: SyncEnvelopeMeta;
  summary: BackupSummary;
  conflict: ConflictState;
};

export type SyncPushReport = {
  config: SyncConfig;
  remote: SyncEnvelopeMeta;
  summary: BackupSummary;
};

export type SyncState = {
  config: SyncConfig;
  loaded: boolean;
  inspect: SyncInspectReport | null;
  lastPush: SyncPushReport | null;
};

export function initialSyncState(): SyncState {
  return {
    config: {
      transport: "folder",
      folder_path: "",
      webdav_url: "",
      webdav_username: "",
      device_id: "",
      device_name: "Azrem-Device",
      include_private: true,
      include_application: true,
      sequence: 0,
      last_sync_at: null,
      last_sync_digest: null,
      last_sync_device: null,
    },
    loaded: false,
    inspect: null,
    lastPush: null,
  };
}

function formatDate(unix: number | null, language: Language, fallback: string): string {
  if (!unix) return fallback;
  try {
    return new Intl.DateTimeFormat(language === "kab" ? "fr" : language, {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(new Date(unix * 1000));
  } catch {
    return new Date(unix * 1000).toISOString();
  }
}

function conflictLabel(state: ConflictState, m: Messages): { text: string; cls: string } {
  if (state === "up_to_date") return { text: m.syncConflictUpToDate, cls: "fingerprint-match" };
  if (state === "conflict") return { text: m.syncConflictDetected, cls: "verification-warning" };
  if (state === "remote_newer") return { text: m.syncConflictRemoteNewer, cls: "" };
  return { text: m.syncConflictFirst, cls: "" };
}

export function syncHtml(
  state: SyncState,
  m: Messages,
  language: Language,
  enabled: boolean,
): string {
  const disabled = enabled ? "" : "disabled";
  const cfg = state.config;
  const lastDate = formatDate(cfg.last_sync_at, language, m.syncStatusNever);

  const inspectBlock = state.inspect
    ? (() => {
        const badge = conflictLabel(state.inspect.conflict, m);
        const r = state.inspect.remote;
        const s = state.inspect.summary;
        const defaultName = `${r.profile_name || "Azrem"} (sync)`;
        return `<div id="sync-inspect-result" class="metadata-card">
          <div class="metadata-head">
            <strong>${escape(r.profile_name)} · ${escape(r.device_name)}</strong>
            <span class="badge ${badge.cls}">${escape(badge.text)}</span>
          </div>
          <p class="small">${escape(m.syncStatusLast)}: ${escape(formatDate(r.updated_at, language, "-"))} · ${escape(m.syncStatusSeq)} #${r.sequence} · ${Math.max(1, Math.round(r.size_bytes / 1024))} KiB</p>
          <p class="small">OpenPGP: ${s.openpgp} (${s.openpgp_private}) · PQ: ${s.pq} (${s.pq_private}) · ${escape(m.groupsTitle)}: ${s.groups} · ${escape(m.categoriesTitle)}: ${s.categories}</p>
          <p class="small"><code>${escape(s.digest.slice(0, 24))}…</code></p>
          <label for="sync-restore-name">${escape(m.syncRestoreName)}</label>
          <input id="sync-restore-name" value="${escape(defaultName)}" ${disabled}>
          <button type="button" id="sync-pull" class="primary" ${disabled}>${escape(m.syncPullButton)}</button>
        </div>`;
      })()
    : "";

  return `<section class="panel workspace-panel" id="sync-panel">
    <div class="panel-heading">
      <h2>${escape(m.syncTitle)}</h2>
      <button type="button" id="sync-reload" class="quiet" ${disabled}>${escape(m.syncReloadConfig)}</button>
    </div>
    <p class="small">${escape(m.syncHelp)}</p>
    <p class="small"><strong>${escape(m.syncStatusLast)}:</strong> ${escape(lastDate)}${cfg.last_sync_device ? ` · ${escape(m.syncStatusDevice)}: ${escape(cfg.last_sync_device)}` : ""}${cfg.sequence ? ` · ${escape(m.syncStatusSeq)} #${cfg.sequence}` : ""}</p>

    <form id="sync-config-form">
      <label for="sync-transport">${escape(m.syncTransport)}</label>
      <select id="sync-transport" ${disabled}>
        <option value="folder" ${cfg.transport === "folder" ? "selected" : ""}>${escape(m.syncTransportFolder)}</option>
        <option value="webdav" ${cfg.transport === "webdav" ? "selected" : ""}>${escape(m.syncTransportWebdav)}</option>
      </select>

      ${cfg.transport === "folder" ? `
        <label for="sync-folder-path">${escape(m.syncFolder)}</label>
        <div class="actions">
          <input id="sync-folder-path" value="${escape(cfg.folder_path)}" placeholder="/home/user/Sync/Azrem" ${disabled}>
          <button type="button" id="sync-choose-folder" class="secondary" ${disabled}>${escape(m.syncChooseFolder)}</button>
        </div>
      ` : `
        <label for="sync-webdav-url">${escape(m.syncWebdavUrl)}</label>
        <input id="sync-webdav-url" type="url" value="${escape(cfg.webdav_url)}" placeholder="https://cloud.example/remote.php/dav/files/alice/Azrem" ${disabled}>
        <label for="sync-webdav-user">${escape(m.syncWebdavUser)}</label>
        <input id="sync-webdav-user" value="${escape(cfg.webdav_username)}" autocomplete="username" ${disabled}>
      `}

      <label for="sync-device-name">${escape(m.syncDeviceName)}</label>
      <input id="sync-device-name" value="${escape(cfg.device_name)}" maxlength="64" ${disabled}>

      <label class="checkbox-label"><input id="sync-include-private" type="checkbox" ${cfg.include_private ? "checked" : ""} ${disabled}>${escape(m.syncIncludePrivate)}</label>
      <label class="checkbox-label"><input id="sync-include-app" type="checkbox" ${cfg.include_application ? "checked" : ""} ${disabled}>${escape(m.syncIncludeApp)}</label>
      <button type="submit" class="secondary" ${disabled}>${escape(m.syncSaveConfig)}</button>
    </form>

    <div class="divider"></div>
    <label for="sync-passphrase">${escape(m.syncPassphrase)}</label>
    <input id="sync-passphrase" type="password" autocomplete="off" ${disabled}>
    ${cfg.transport === "webdav" ? `<label for="sync-webdav-password">${escape(m.syncWebdavPassword)}</label><input id="sync-webdav-password" type="password" autocomplete="off" ${disabled}>` : ""}
    <label for="sync-key-password">${escape(m.syncKeyPassword)}</label>
    <input id="sync-key-password" type="password" autocomplete="off" ${disabled}>

    <div class="actions sync-actions">
      <button type="button" id="sync-push" class="primary" ${disabled}>${escape(m.syncPushButton)}</button>
      <button type="button" id="sync-inspect" class="secondary" ${disabled}>${escape(m.syncInspectButton)}</button>
    </div>
    <label class="checkbox-label"><input id="sync-force-push" type="checkbox" ${disabled}>${escape(m.syncForcePush)}</label>

    ${inspectBlock}
  </section>`;
}
