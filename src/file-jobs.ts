import type { Language, Messages } from "./i18n";
import { escapeHtml as escape } from "./key-list";
import { verificationHtml, type VerificationReport } from "./verification";

export type FileItem = { source: string; destination: string | null; signature: string | null; relative?: string };
export type JobState = "pending" | "running" | "cancelling" | "completed" | "completed_with_errors" | "unverified" | "failed" | "cancelled" | "interrupted";
export type JobSnapshot = { id: number; engine?:string;provider_binding?:string|null;task?: "crypto" | "archive_create" | "archive_extract"; resumable?: boolean; mode: "openpgp" | "pq"; action: string; state: JobState; total_bytes: number; processed_bytes: number; workspace?: import("./workspace").Workspace; files: { source: string; destination: string | null; state: JobState; progress: { input_bytes: number; total_bytes: number; output_bytes: number; phase: "reading" | "processing" | "publishing" }; outcome: { path: string | null; written: boolean; verified: boolean; fingerprint: string | null; verification: VerificationReport | null } | null; error: string | null }[] };
export const jobActive = (job: JobSnapshot) => ["pending", "running", "cancelling"].includes(job.state);
export const baseName = (path: string) => path.split(/[\\/]/).at(-1) || "file";

export function fileSuffix(mode: string, action: string, armor: boolean, signatureMode: string) {
  if (action === "archive_create") return ".tar.gz";
  if (action === "archive_extract") return ".extracted";
  if (["encrypt", "encrypt_sign", "encrypt_symmetric"].includes(action)) return mode === "pq" ? ".azpq" : armor ? ".asc" : ".gpg";
  if (action === "sign") return mode === "pq" ? ".azsig" : signatureMode === "clear" ? ".signed.asc" : signatureMode === "detached" ? armor ? ".sig.asc" : ".sig" : armor ? ".signed.asc" : ".signed.gpg";
  return ".decrypted";
}

export function fileQueueHtml(files: FileItem[], folder: string, detached: boolean, verify: boolean, m: Messages, disabled: string, archiveCreate = false, archiveExtract = false) {
  return `<div class="actions">${!archiveCreate ? `<button id="choose-files" class="secondary" ${disabled}>${m.batchChoose}</button>` : ""}${!archiveExtract ? `<button id="choose-tree" class="secondary" ${disabled}>${archiveCreate ? m.archiveSource : m.treeChoose}</button>` : ""}${!verify ? `<button id="choose-output-folder" class="secondary" ${disabled}>${m.batchFolder}</button>` : ""}<button id="clear-file-queue" class="quiet" ${disabled}>${m.batchClear}</button></div>
    ${!verify ? `<p>${m.fileOutputFolder}: <code>${escape(folder || m.fileEmptyFolder)}</code></p>` : ""}${detached ? `<p class="small">${m.filePairingHelp}</p>` : ""}
    <div class="file-queue">${files.map((file, index) => `<article class="file-queue-item"><strong>${m.batchSource}</strong><code>${escape(file.source)}</code>${!verify ? `<span>${m.batchDestination}</span><code>${escape(file.destination || "—")}</code><button data-file-destination="${index}" class="quiet" ${disabled}>${m.batchChangeDestination}</button>` : ""}${detached ? `<code>${escape(file.signature || "—")}</code><button data-file-signature="${index}" class="secondary" ${disabled}>${m.batchSignature}</button>` : ""}<button data-file-remove="${index}" class="quiet" ${disabled}>${m.batchRemove}</button></article>`).join("") || `<p>${m.batchNoFiles}</p>`}</div><button id="run-file" class="primary" ${disabled}>${m.batchStart}</button>`;
}

export function fileJobHtml(job: JobSnapshot | null, error: string, m: Messages, language: Language) {
  if (!job) return "";
  const states: Record<JobState, string> = { interrupted: m.fileInterrupted, pending: m.filePending, running: m.fileRunning, cancelling: m.fileCancelling, completed: m.fileCompleted, completed_with_errors: m.filePartial, unverified: m.fileUnverified, failed: m.fileFailed, cancelled: m.fileStateCancelled };
  const phases = { reading: m.fileReading, processing: m.fileProcessing, publishing: m.filePublishing };
  const done = job.files.filter(file => ["completed", "unverified", "failed"].includes(file.state)).length;
  const bytes = (value: number) => `${new Intl.NumberFormat(language).format(value)} B`;
  return `<section class="panel file-job-report"><h2>${m.fileJobTitle} · ${states[job.state]}${job.task && job.task !== "crypto" ? ` · ${m[job.task]}` : ""}</h2>${job.engine?.startsWith("sop:")?`<p>${m.sopBatchEngine}: <code>${escape(job.engine)}</code></p>`:""}${job.resumable && !jobActive(job) ? `<p class="small">${m.fileResumeHelp}</p><button id="resume-file-job" class="secondary">${m.fileResume}</button>` : ""}<p>${m.fileProcessed}: ${done}/${job.files.length}</p><label for="batch-progress">${m.fileBytesRead}: ${bytes(job.processed_bytes)} / ${bytes(job.total_bytes)}</label><progress id="batch-progress" max="${Math.max(1, job.total_bytes)}" value="${job.total_bytes ? Math.min(job.total_bytes, job.processed_bytes) : job.state === "completed" ? 1 : 0}"></progress>
    ${jobActive(job) ? `<button id="cancel-file-job" class="secondary" ${job.state === "cancelling" ? "disabled" : ""}>${job.state === "cancelling" ? m.fileCancelling : m.fileCancel}</button><p class="small">${m.fileCancelHelp}</p>` : ""}${job.state === "cancelled" ? `<p>${m.fileCancelled}</p>` : ""}${error ? `<p class="verification-warning">${m.filePollingError} ${escape(error)}</p>` : ""}
    ${job.files.map((file, index) => `<article class="file-job-item ${file.state}"><h3>${index + 1}. ${escape(baseName(file.source))} · ${states[file.state]}</h3><code>${escape(file.source)}</code>${file.state === "running" ? `<p>${phases[file.progress.phase]}</p>` : ""}<progress aria-label="${m.fileBytesRead} ${index + 1}" max="${Math.max(1, file.progress.total_bytes)}" value="${file.progress.total_bytes ? Math.min(file.progress.input_bytes, file.progress.total_bytes) : file.state === "completed" ? 1 : 0}"></progress><p>${m.fileBytesRead}: ${bytes(file.progress.input_bytes)} / ${bytes(file.progress.total_bytes)} · ${m.fileBytesWritten}: ${bytes(file.progress.output_bytes)}</p>${file.outcome?.written ? `<p>${m.saved} <code>${escape(file.outcome.path || "")}</code></p>` : ""}${file.error ? `<p class="verification-warning">${escape(file.error)}</p>` : ""}${file.outcome?.verification ? `<details data-file-detail="${index}"><summary>${m.fileReport}</summary>${verificationHtml(file.outcome.verification, m, language, `file-verification-${index}`)}</details>` : ""}</article>`).join("")}</section>`;
}
