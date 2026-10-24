import type { Messages } from "./i18n";
import type { EngineState } from "./engines";
import type { Workspace } from "./workspace";
import { escapeHtml as escape } from "./key-list";

export type Capability = "unknown" | "detected" | "verified" | "failed" | "unsupported";
export type SopProvider = {
  id: string; name: string; program: string; arguments: string[]; enabled: boolean; version: string;
  announced_sop_spec?: string | null; health?: string;
  binding?:string|null;
  identity?: { executable: { sha256: string }; arguments_sha256: string } | null;
  capabilities?: { encrypt: Capability; verify: Capability;sign?:Capability;decrypt?:Capability };
  private_access?:{binding:string;keys:string[]}|null;
  diagnostic?: { checked_at: number; encrypt: boolean; verify: boolean; rejects_tampering: boolean; suite: string; errors?:string[] } | null;
  timeout_seconds?: number;
};
export type ExtensionTask = {
  id: number; profile_id: string; workspace?: Workspace; state: string;
  operation?:string; provider_id?:string|null;
  document_id?:number|null; provider_binding?:string|null;
  progress: { stage: string; input_bytes: number; sent_bytes: number; output_bytes: number; elapsed_ms: number;units_done?:number;units_total?:number };
  result: Record<string, unknown> | null; error: string | null;
};
export const extensionTaskActive = (task: ExtensionTask | null) => !!task && ["running", "cancelling"].includes(task.state);
export const providerReady = (provider: SopProvider) => provider.enabled && (!provider.health || provider.health === "ready");
export const privateProviderKeys=(provider:SopProvider|undefined)=>provider&&providerReady(provider)&&provider.private_access?.binding===provider.binding?(provider.private_access?.keys||[]):[];
export const providerActions=(provider:SopProvider|undefined)=>["encrypt","verify",...(privateProviderKeys(provider).length?[...(provider?.capabilities?.sign!=="unsupported"?["sign"]:[]),...(provider?.capabilities?.encrypt!=="unsupported"?["encrypt_sign"]:[]),...(provider?.capabilities?.decrypt!=="unsupported"?["decrypt","decrypt_verify"]:[])]:[])];

export function extensionTaskHtml(task: ExtensionTask | null, m: Messages): string {
  if (!task) return "";
  const state: Record<string, string> = { running: m.sopRunning, cancelling: m.sopCancelling, completed: m.sopCompleted, cancelled: m.sopCancelled, failed: m.sopTaskFailed };
  const p = task.progress;
  return `<section id="extension-task" class="panel extension-task" aria-live="polite">
    <strong>${m.sopTask} · ${state[task.state] || escape(task.state)}</strong>
    ${task.operation?`<code>${escape(task.operation)}${task.provider_id?` · ${escape(task.provider_id)}`:""}</code>`:""}
    <p>${escape(p.stage)} · ${(p.elapsed_ms / 1000).toFixed(1)} s</p>
    ${p.units_total?`<progress max="${p.units_total}" value="${p.units_done||0}" aria-label="${m.modulesAction}"></progress><span>${p.units_done||0}/${p.units_total}</span>`:""}
    <p class="small">${m.sopBytes}: ${p.sent_bytes}/${p.input_bytes} · ${p.output_bytes}</p>
    ${extensionTaskActive(task) ? `<progress aria-label="${m.sopTask}"></progress><button id="extension-task-cancel" class="secondary" ${task.state === "cancelling" ? "disabled" : ""}>${m.sopCancel}</button>` : `<button id="extension-task-dismiss" class="quiet">${m.sopDismiss}</button>`}
    ${task.error ? `<p class="status error">${escape(task.error)}</p>` : ""}
  </section>`;
}

function providerCard(p: SopProvider, state: EngineState, m: Messages, disabled: string): string {
  const capability: Record<Capability, string> = { unknown: m.sopUnknown, detected: m.sopDetected, verified: m.sopVerified, failed: m.sopFailed, unsupported: m.sopUnsupported };
  const health: Record<string, string> = { ready: m.sopReady, needs_recheck: m.sopNeedsRecheck, changed: m.sopChanged, unavailable: m.sopUnavailable };
  const unavailable = p.health && p.health !== "ready";
  const checked=p.diagnostic?new Date(p.diagnostic.checked_at*1000):null;
  const checkedAt=checked&&Number.isFinite(checked.getTime())?checked.toISOString():"?";
  return `<article class="metadata-card">
    <strong>${escape(p.name)}</strong><code>${escape(p.program)}</code>
    <p>${m.sopAnnounced}: ${escape(p.version)}</p>
    <p>${m.sopProtocol}: ${p.announced_sop_spec ? escape(p.announced_sop_spec) : m.sopUnknown}</p>
    <p>${health[p.health || "ready"] || escape(p.health || "")}</p>
    ${p.identity ? `<p class="small">${m.sopIdentity}</p><code>${escape(p.identity.executable.sha256)}</code>` : ""}
    <h3>${m.sopCapabilities}</h3>
    <p>${m.encrypt}: ${capability[p.capabilities?.encrypt || "unknown"]}<br>${m.verify}: ${capability[p.capabilities?.verify || "unknown"]}<br>${m.sign}: ${capability[p.capabilities?.sign||"unknown"]}<br>${m.decrypt}: ${capability[p.capabilities?.decrypt||"unknown"]}</p>
    ${p.diagnostic ? `<p class="small">${escape(checkedAt)} · ${escape(p.diagnostic.suite)}</p><p>${m.sopTamper}: ${p.diagnostic.rejects_tampering ? m.sopVerified : m.sopFailed}</p>${p.diagnostic.errors?.length?`<code>${escape(p.diagnostic.errors.join(", "))}</code>`:""}` : ""}
    <div class="actions">
      <button data-extension-enable="${p.id}" class="secondary" ${disabled || (!p.enabled && unavailable ? "disabled" : "")}>${p.enabled ? m.engineDisable : m.engineEnable}</button>
      <button data-extension-recheck="${p.id}" class="secondary" ${disabled}>${m.sopRecheck}</button>
      <button data-extension-diagnose="${p.id}" class="secondary" ${disabled || (unavailable ? "disabled" : "")}>${m.sopDiagnose}</button>
      <button data-extension-report="${p.id}" class="quiet" ${disabled}>${m.sopReport}</button>
      <button data-extension-remove="${p.id}" class="quiet" ${disabled}>${m.engineRemove}</button>
    </div>
    <label for="extension-timeout-${p.id}">${m.sopTimeout}</label>
    <input id="extension-timeout-${p.id}" data-extension-timeout="${p.id}" type="number" min="5" max="600" value="${state.providerTimeouts[p.id] ?? p.timeout_seconds ?? 120}" ${disabled}>
    <button data-extension-timeout-save="${p.id}" class="secondary" ${disabled}>${m.sopSaveTimeout}</button>
    <h3>${m.sopPrivateAccess}</h3><p class="small">${m.sopPrivateScope}</p>
    ${(state.catalog?.rpgp.keys||[]).filter(key=>key.secret).map(key=>`<label class="checkbox-label"><input class="sop-private-key" type="checkbox" data-provider="${p.id}" value="${key.fingerprint}" ${(state.privateKeys[p.id]??p.private_access?.keys??[]).includes(key.fingerprint)?"checked":""} ${disabled}><span>${escape(key.label)} · ${escape(key.fingerprint)}</span></label>`).join("")}
    <div class="actions"><button data-extension-private-save="${p.id}" class="secondary" ${disabled||(!p.enabled||unavailable?"disabled":"")}>${m.sopGrantPrivate}</button><button data-extension-private-revoke="${p.id}" class="quiet" ${disabled||(!p.private_access?"disabled":"")}>${m.sopRevokePrivate}</button></div>
    <p class="small">${m.sopGrantedKeys}: ${privateProviderKeys(p).length}</p>
  </article>`;
}

export function extensionsPanelHtml(state: EngineState, m: Messages, disabled: string): string {
  return `<section class="panel workspace-panel">
    <h2>${m.engineRegistry}</h2><p class="small">${m.sopScope}</p><p class="small">${m.sopDataPolicy}</p>
    <div class="metadata-cards">${(state.catalog?.extensions.providers || []).map(p => providerCard(p, state, m, disabled)).join("")}</div>
    <label for="extension-name">${m.engineExtensionName}</label><input id="extension-name" value="${escape(state.extensionName)}" maxlength="100" ${disabled}>
    <label for="extension-program">${m.engineProgram}</label><input id="extension-program" value="${escape(state.program)}" readonly ${disabled}>
    <button id="extension-browse" class="secondary" ${disabled}>${m.engineBrowse}</button>
    <label for="extension-args">${m.engineArguments}</label><textarea id="extension-args" rows="3" ${disabled}>${escape(state.args)}</textarea>
    <button id="extension-register" class="primary" ${disabled}>${m.sopRegister}</button>
  </section>`;
}
