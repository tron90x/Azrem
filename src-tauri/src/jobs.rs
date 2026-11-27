use super::{invalid, Action, Mode, Store};
use azrem_core::{
    files::{self, Control, Outcome, Phase, Progress},
    openpgp::Options,
    Error, Result,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use zeroize::Zeroizing;
mod journal;
use journal::Journal;

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Task {
    #[default]
    Crypto,
    ArchiveCreate,
    ArchiveExtract,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<ProviderSelection>,
    #[serde(default)]
    pub task: Task,
    pub mode: Mode,
    pub action: Action,
    pub recipients: Vec<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    pub signer: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signers: Vec<String>,
    #[serde(default)]
    pub options: Options,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProviderSelection {
    pub id: String,
    pub binding: String,
    #[serde(default)]
    pub require_pq: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
}
impl Settings {
    pub fn engine(&self) -> String {
        self.provider
            .as_ref()
            .map_or_else(|| "gnupg".into(), |p| format!("sop:{}", p.id))
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileItem {
    pub source: PathBuf,
    pub destination: Option<PathBuf>,
    pub signature: Option<PathBuf>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BatchRequest {
    pub operation: Settings,
    pub files: Vec<FileItem>,
    #[serde(default, skip_serializing)]
    pub password: Option<String>,
    #[serde(default)]
    pub output_root: Option<PathBuf>,
    #[serde(default)]
    pub directories: Vec<PathBuf>,
    #[serde(default)]
    pub source_roots: Vec<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum State {
    Pending,
    Running,
    Cancelling,
    Completed,
    CompletedWithErrors,
    Unverified,
    Failed,
    Cancelled,
    Interrupted,
}

impl State {
    pub fn finished(self) -> bool {
        !matches!(self, Self::Pending | Self::Running | Self::Cancelling)
    }
}

#[derive(Clone, Serialize)]
pub(super) struct ItemStatus {
    pub source: PathBuf,
    pub destination: Option<PathBuf>,
    pub state: State,
    pub progress: Progress,
    pub outcome: Option<Outcome>,
    pub error: Option<String>,
}

#[derive(Clone, Serialize)]
pub(super) struct Snapshot {
    pub engine: String,
    pub provider_binding: Option<String>,
    pub task: Task,
    pub resumable: bool,
    pub id: u64,
    pub action: Action,
    pub mode: Mode,
    pub state: State,
    pub files: Vec<ItemStatus>,
    pub total_bytes: u64,
    pub processed_bytes: u64,
}

struct Job {
    control: Control,
    snapshot: Mutex<Snapshot>,
    journal: Mutex<Journal>,
    journal_path: PathBuf,
}

impl Job {
    fn attach_observers(job: &Arc<Self>) {
        let weak = Arc::downgrade(job);
        job.control
            .set_publication_observer(Box::new(move |source, destination| {
                weak.upgrade()
                    .ok_or_else(|| invalid("file job dropped"))?
                    .prepare_publication(source, destination)
            }));
        let weak = Arc::downgrade(job);
        job.control
            .set_staging_observer(Box::new(move |source, destination| {
                let job = weak.upgrade().ok_or_else(|| invalid("file job dropped"))?;
                let mut journal = job.journal.lock().map_err(|_| invalid("journal lock"))?;
                journal.register_staging(source, destination)?;
                journal.save(&job.journal_path)
            }));
    }
    fn update(&self, change: impl FnOnce(&mut Snapshot)) {
        let mut snapshot = self
            .snapshot
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        change(&mut snapshot);
        snapshot.total_bytes = snapshot.files.iter().fold(0u64, |sum, file| {
            sum.saturating_add(file.progress.total_bytes)
        });
        snapshot.processed_bytes = snapshot.files.iter().fold(0u64, |sum, file| {
            sum.saturating_add(file.progress.input_bytes)
        });
    }
    fn snapshot(&self) -> Snapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    fn run(&self, store: Arc<Store>, mut request: BatchRequest) {
        let password = request.password.take().map(Zeroizing::new);
        for (index, file) in request.files.iter().enumerate() {
            if self.snapshot().files[index].state == State::Completed {
                continue;
            }
            if self.control.is_cancelled() {
                break;
            }
            self.update(|snapshot| snapshot.files[index].state = State::Running);
            let result = (|| {
                self.journal
                    .lock()
                    .map_err(|_| invalid("journal lock"))?
                    .check_input(index, &self.control)?;
                // Waiting for a key operation must remain cancellable as well.
                let _operation = loop {
                    self.control.check()?;
                    match store.operations.try_lock() {
                        Ok(guard) => break guard,
                        Err(std::sync::TryLockError::WouldBlock) => {
                            std::thread::sleep(Duration::from_millis(25))
                        }
                        Err(_) => return Err(invalid("operation lock failed")),
                    }
                };
                self.control.check()?;
                if request.operation.task != Task::Crypto {
                    let destination = file
                        .destination
                        .as_deref()
                        .ok_or_else(|| invalid("archive destination"))?;
                    let progress = |progress| {
                        self.update(|snapshot| snapshot.files[index].progress = progress)
                    };
                    match request.operation.task {
                        Task::ArchiveCreate => azrem_core::trees::create(
                            &file.source,
                            destination,
                            &self.control,
                            progress,
                        )?,
                        Task::ArchiveExtract => azrem_core::trees::extract(
                            &file.source,
                            destination,
                            &self.control,
                            progress,
                        )?,
                        Task::Crypto => unreachable!(),
                    }
                    return Ok(Outcome {
                        path: Some(destination.to_owned()),
                        written: true,
                        verified: false,
                        fingerprint: None,
                        verification: None,
                    });
                }
                let outcome = store.process_file(
                    &request.operation,
                    file,
                    password.as_deref().map(String::as_str),
                    &self.control,
                    |progress| self.update(|snapshot| snapshot.files[index].progress = progress),
                )?;
                if matches!(request.operation.action, Action::Verify) {
                    self.journal
                        .lock()
                        .map_err(|_| invalid("journal lock"))?
                        .check_input(index, &self.control)?;
                }
                Ok(outcome)
            })();
            self.update(|snapshot| {
                let item = &mut snapshot.files[index];
                match result {
                    Ok(outcome) => {
                        item.state = if outcome
                            .verification
                            .as_ref()
                            .is_some_and(|report| !report.all_valid)
                        {
                            State::Unverified
                        } else {
                            State::Completed
                        };
                        item.outcome = Some(outcome);
                    }
                    Err(_) if self.control.is_cancelled() => item.state = State::Cancelled,
                    Err(error) => {
                        item.state = State::Failed;
                        item.error = Some(error.to_string());
                    }
                }
            });
            let state = self.snapshot().files[index].state;
            if let Err(error) = self.checkpoint(index, state) {
                self.update(|snapshot| {
                    snapshot.files[index].state = State::Failed;
                    snapshot.files[index].error = Some(error.to_string());
                });
                self.control.cancel();
                break;
            }
        }
        let mut final_state = State::Completed;
        self.update(|snapshot| {
            for item in &mut snapshot.files {
                if matches!(item.state, State::Pending | State::Running) {
                    item.state = State::Cancelled;
                }
            }
            final_state = if snapshot
                .files
                .iter()
                .any(|file| file.state == State::Cancelled)
            {
                State::Cancelled
            } else if snapshot
                .files
                .iter()
                .any(|file| matches!(file.state, State::Failed | State::Unverified))
            {
                State::CompletedWithErrors
            } else {
                State::Completed
            };
        });
        let mut journal = self
            .journal
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        journal.state = final_state;
        let saved = journal.save(&self.journal_path);
        drop(journal);
        if let Err(error) = saved {
            self.update(|snapshot| {
                snapshot.state = State::Failed;
                snapshot.resumable = true;
                snapshot.files[0].error = Some(error.to_string());
            });
        } else {
            self.update(|snapshot| {
                snapshot.state = final_state;
                snapshot.resumable = final_state != State::Completed;
            });
        }
    }

    fn checkpoint(&self, index: usize, state: State) -> Result<()> {
        let mut journal = self.journal.lock().map_err(|_| invalid("journal lock"))?;
        journal.records[index].state = state;
        journal.save(&self.journal_path)
    }

    fn prepare_publication(
        &self,
        source: &std::path::Path,
        destination: &std::path::Path,
    ) -> Result<()> {
        let mut journal = self.journal.lock().map_err(|_| invalid("journal lock"))?;
        let index = journal
            .batch
            .files
            .iter()
            .position(|file| file.destination.as_deref() == Some(destination))
            .ok_or_else(|| invalid("unregistered publication"))?;
        journal.check_input(index, &self.control)?;
        journal.records[index].output =
            Some(azrem_core::trees::fingerprint(source, &self.control)?);
        journal.save(&self.journal_path)
    }
}

#[derive(Default)]
pub(super) struct Jobs {
    sequence: AtomicU64,
    current: Mutex<Option<Arc<Job>>>,
}

impl Jobs {
    pub fn clear_finished(&self) -> Result<()> {
        let mut current = self
            .current
            .lock()
            .map_err(|_| invalid("job lock failed"))?;
        if current
            .as_ref()
            .is_some_and(|job| !job.snapshot().state.finished())
        {
            return Err(invalid("a file batch is active"));
        }
        *current = None;
        Ok(())
    }
    pub fn current(&self) -> Option<Snapshot> {
        self.current
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .map(|job| job.snapshot())
    }
    pub fn recover(&self, store: &Store) -> Result<Option<Snapshot>> {
        let mut slot = self.current.lock().map_err(|_| invalid("job lock"))?;
        if slot.is_none() {
            if let Some(journal) = Journal::load(&store.root.join("file-job.json"))? {
                self.sequence.fetch_max(journal.id, Ordering::Relaxed);
                *slot = Some(Arc::new(Job {
                    control: Control::default(),
                    snapshot: Mutex::new(journal.snapshot()),
                    journal: Mutex::new(journal),
                    journal_path: store.root.join("file-job.json"),
                }));
            }
        }
        Ok(slot.as_ref().map(|job| job.snapshot()))
    }
    pub fn resume(&self, store: Arc<Store>, id: u64, password: Option<String>) -> Result<Snapshot> {
        let job = self.job(id)?;
        if !job.snapshot().state.finished() || !job.snapshot().resumable {
            return Err(invalid("batch is not resumable"));
        }
        if job.journal_path != store.root.join("file-job.json") {
            return Err(invalid("batch belongs to a different profile"));
        }
        let mut journal =
            Journal::load(&job.journal_path)?.ok_or_else(|| invalid("missing batch journal"))?;
        if journal.batch.operation.provider.is_some()
            && password.is_some()
            && matches!(
                journal.batch.operation.action,
                Action::Encrypt | Action::Verify
            )
        {
            return Err(invalid("SOP resume does not accept a private passphrase"));
        }
        store.validate_provider_batch(&journal.batch)?;
        journal.clean_staging()?;
        let completed = journal.completed()?;
        prepare_directories(&journal.batch)?;
        let files = preflight_with_completed(&journal.batch, &completed)?;
        for (record, completed) in journal.records.iter_mut().zip(&completed) {
            if *completed {
                record.state = State::Completed;
            }
        }
        journal.state = State::Running;
        journal.save(&job.journal_path)?;
        let mut request = journal.batch.clone();
        request.password = password;
        if request
            .password
            .as_ref()
            .is_some_and(|value| value.contains(['\r', '\n']))
        {
            return Err(invalid("passphrase cannot contain line breaks"));
        }
        let resumed = Arc::new(Job {
            control: Control::default(),
            snapshot: Mutex::new(Snapshot {
                engine: request.operation.engine(),
                provider_binding: request
                    .operation
                    .provider
                    .as_ref()
                    .map(|p| p.binding.clone()),
                id,
                task: request.operation.task,
                resumable: false,
                action: request.operation.action,
                mode: request.operation.mode,
                state: State::Running,
                total_bytes: files.iter().map(|file| file.progress.total_bytes).sum(),
                processed_bytes: files.iter().map(|file| file.progress.input_bytes).sum(),
                files,
            }),
            journal: Mutex::new(journal),
            journal_path: job.journal_path.clone(),
        });
        Job::attach_observers(&resumed);
        let mut slot = self.current.lock().map_err(|_| invalid("job lock"))?;
        if slot
            .as_ref()
            .is_some_and(|job| !job.snapshot().state.finished())
        {
            return Err(invalid("a batch is active"));
        }
        let worker = Arc::clone(&resumed);
        std::thread::Builder::new()
            .name("azrem-resumed-batch".into())
            .spawn(move || {
                if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    worker.run(store, request)
                }))
                .is_err()
                {
                    worker.update(|snapshot| {
                        snapshot.state = State::Failed;
                        snapshot.resumable = true;
                    });
                }
            })?;
        let snapshot = resumed.snapshot();
        *slot = Some(resumed);
        Ok(snapshot)
    }
    pub fn shutdown(&self) {
        if let Some(job) = self.current() {
            let _ = self.cancel(job.id);
            while self
                .status(job.id)
                .is_ok_and(|snapshot| !snapshot.state.finished())
            {
                std::thread::sleep(Duration::from_millis(25));
            }
        }
    }
    pub fn start(&self, store: Arc<Store>, mut request: BatchRequest) -> Result<Snapshot> {
        store.validate_provider_batch(&request)?;
        let password = request.password.as_deref();
        if password.is_some_and(|value| value.contains(['\r', '\n'])) {
            return Err(invalid("passphrase cannot contain line breaks"));
        }
        let mut slot = self
            .current
            .lock()
            .map_err(|_| invalid("job lock failed"))?;
        if slot
            .as_ref()
            .is_some_and(|job| !job.snapshot().state.finished())
        {
            return Err(invalid("a file batch is already active"));
        }
        if request.operation.task == Task::Crypto
            && matches!(request.operation.mode, Mode::Openpgp)
            && !request.operation.groups.is_empty()
            && matches!(
                request.operation.action,
                Action::Encrypt | Action::EncryptSign
            )
        {
            let _guard = store
                .operations
                .try_lock()
                .map_err(|_| invalid("operation lock"))?;
            request.operation.recipients =
                azrem_core::organization::load(&store.root.join("organization.json"))?.recipients(
                    &request.operation.recipients,
                    &request.operation.groups,
                    &store.gpg()?.keys()?,
                )?;
            request.operation.groups.clear();
        }
        prepare_directories(&request)?;
        let files = preflight(&request)?;
        for file in &mut request.files {
            file.source = file.source.canonicalize()?;
            file.signature = file
                .signature
                .as_ref()
                .map(|path| path.canonicalize())
                .transpose()?;
            if let Some(destination) = file.destination.as_mut() {
                *destination = files::destination_parent(destination).canonicalize()?.join(
                    destination
                        .file_name()
                        .ok_or_else(|| invalid("destination"))?,
                );
            }
        }
        let id = self.sequence.fetch_add(1, Ordering::Relaxed) + 1;
        if let Some(previous) = Journal::load(&store.root.join("file-job.json"))? {
            previous.clean_staging()?;
        }
        let journal = Journal::new(id, &request)?;
        journal.save(&store.root.join("file-job.json"))?;
        let job = Arc::new(Job {
            control: Control::default(),
            journal: Mutex::new(journal),
            journal_path: store.root.join("file-job.json"),
            snapshot: Mutex::new(Snapshot {
                engine: request.operation.engine(),
                provider_binding: request
                    .operation
                    .provider
                    .as_ref()
                    .map(|p| p.binding.clone()),
                id,
                task: request.operation.task,
                resumable: false,
                action: request.operation.action,
                mode: request.operation.mode,
                state: State::Running,
                total_bytes: files.iter().map(|file| file.progress.total_bytes).sum(),
                processed_bytes: 0,
                files,
            }),
        });
        Job::attach_observers(&job);
        let worker = Arc::clone(&job);
        std::thread::Builder::new()
            .name("azrem-file-batch".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    worker.run(store, request)
                }));
                if result.is_err() {
                    worker.update(|snapshot| {
                        snapshot.state = State::Failed;
                        for item in &mut snapshot.files {
                            if !item.state.finished() {
                                item.state = State::Failed;
                                item.error = Some("file worker failed".into());
                            }
                        }
                    });
                }
            })?;
        let snapshot = job.snapshot();
        *slot = Some(job);
        Ok(snapshot)
    }

    fn job(&self, id: u64) -> Result<Arc<Job>> {
        self.current
            .lock()
            .map_err(|_| invalid("job lock failed"))?
            .as_ref()
            .filter(|job| job.snapshot().id == id)
            .cloned()
            .ok_or_else(|| invalid("file batch not found"))
    }
    pub fn status(&self, id: u64) -> Result<Snapshot> {
        Ok(self.job(id)?.snapshot())
    }
    pub fn cancel(&self, id: u64) -> Result<Snapshot> {
        let job = self.job(id)?;
        if !job.snapshot().state.finished() {
            job.control.cancel();
            job.update(|snapshot| {
                if !snapshot.state.finished() {
                    snapshot.state = State::Cancelling;
                }
            });
        }
        Ok(job.snapshot())
    }
}

fn preflight(request: &BatchRequest) -> Result<Vec<ItemStatus>> {
    preflight_with_completed(request, &[])
}

fn prepare_directories(request: &BatchRequest) -> Result<()> {
    if request.directories.len() > azrem_core::trees::MAX_ENTRIES {
        return Err(Error::TooLarge);
    }
    if let Some(root) = &request.output_root {
        let canonical_root = root.canonicalize()?;
        for source in &request.source_roots {
            if canonical_root.starts_with(source.canonicalize()?) {
                return Err(invalid("output root must be outside the source trees"));
            }
        }
        azrem_core::trees::directories(root, &request.directories)?;
        let canonical = root.canonicalize()?;
        for file in &request.files {
            if let Some(destination) = &file.destination {
                let suffix = destination
                    .strip_prefix(root)
                    .map_err(|_| invalid("tree output must stay under the output root"))?;
                azrem_core::trees::relative(suffix)?;
                if let Some(parent) = suffix.parent().filter(|path| !path.as_os_str().is_empty()) {
                    azrem_core::trees::directories(root, &[parent.to_owned()])?;
                }
                if !files::destination_parent(destination)
                    .canonicalize()?
                    .starts_with(&canonical)
                {
                    return Err(invalid("output escapes root"));
                }
            }
        }
    } else if !request.directories.is_empty() {
        return Err(invalid("directory plan requires an output root"));
    }
    Ok(())
}

fn preflight_with_completed(request: &BatchRequest, completed: &[bool]) -> Result<Vec<ItemStatus>> {
    if request.files.is_empty() || request.files.len() > 256 {
        return Err(invalid("select between 1 and 256 regular files"));
    }
    if request.operation.task != Task::Crypto
        && (!matches!(request.operation.mode, Mode::Openpgp)
            || !request.operation.groups.is_empty()
            || !request.operation.recipients.is_empty()
            || !request.operation.signer.is_empty())
    {
        return Err(invalid(
            "archives are unencrypted tasks without cryptographic selections",
        ));
    }
    if matches!(request.operation.mode, Mode::Pq)
        && (!request.operation.groups.is_empty()
            || matches!(
                request.operation.action,
                Action::EncryptSign | Action::DecryptVerify | Action::EncryptSymmetric
            ))
    {
        return Err(invalid("unsupported PQ file operation"));
    }
    let detached = request.operation.task == Task::Crypto
        && matches!(request.operation.action, Action::Verify)
        && (matches!(request.operation.mode, Mode::Pq)
            || matches!(
                request.operation.options.signature_mode,
                azrem_core::openpgp::SignatureMode::Detached
            ));
    let mut destinations = BTreeSet::new();
    let mut inputs = BTreeSet::new();
    let mut statuses = Vec::new();
    let mut total = 0u64;
    for (index, item) in request.files.iter().enumerate() {
        let metadata = item.source.symlink_metadata()?;
        if !(metadata.is_file()
            || request.operation.task == Task::ArchiveCreate && metadata.is_dir())
        {
            return Err(invalid("batch sources must be regular files"));
        }
        inputs.insert(item.source.canonicalize()?);
        total = total
            .checked_add(metadata.len())
            .ok_or_else(|| invalid("batch byte count overflow"))?;
        if detached {
            let signature = item
                .signature
                .as_ref()
                .ok_or_else(|| invalid("select a signature for every file"))?;
            if !signature.symlink_metadata()?.is_file() {
                return Err(invalid("signature must be a regular file"));
            }
            inputs.insert(signature.canonicalize()?);
        }
        if request.operation.task == Task::Crypto
            && matches!(request.operation.action, Action::Verify)
        {
            if item.destination.is_some() {
                return Err(invalid("verification has no destination file"));
            }
        } else {
            let destination = item
                .destination
                .as_ref()
                .ok_or_else(|| invalid("select a destination for every file"))?;
            if !completed.get(index).copied().unwrap_or(false) {
                files::check_destination(destination)?;
            }
            if request.operation.task == Task::ArchiveCreate
                && files::destination_parent(destination)
                    .canonicalize()?
                    .starts_with(item.source.canonicalize()?)
            {
                return Err(invalid(
                    "archive destination must be outside the source tree",
                ));
            }
            let normalized = files::destination_parent(destination).canonicalize()?.join(
                destination
                    .file_name()
                    .ok_or_else(|| invalid("destination filename"))?,
            );
            if !destinations.insert(normalized) {
                return Err(invalid("two batch files have the same destination"));
            }
        }
        statuses.push(ItemStatus {
            source: item.source.clone(),
            destination: item.destination.clone(),
            state: if completed.get(index).copied().unwrap_or(false) {
                State::Completed
            } else {
                State::Pending
            },
            progress: Progress {
                input_bytes: if completed.get(index).copied().unwrap_or(false) {
                    metadata.len()
                } else {
                    0
                },
                total_bytes: metadata.len(),
                output_bytes: 0,
                phase: Phase::Reading,
            },
            outcome: None,
            error: None,
        });
    }
    if !destinations.is_disjoint(&inputs) {
        return Err(invalid(
            "a destination overlaps a batch source or signature",
        ));
    }
    Ok(statuses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use azrem_core::openpgp::{Profile, SignatureMode};
    use std::time::Instant;

    struct Fixture {
        directory: tempfile::TempDir,
        store: Arc<Store>,
        fingerprint: String,
    }
    impl Fixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            azrem_core::private_directory(&directory.path().join("pq")).unwrap();
            let store = Arc::new(Store {
                application: Mutex::new(Default::default()),
                root: directory.path().to_owned(),
                unlocked: Mutex::new(None),
                operations: Mutex::new(()),
            });
            store
                .gpg()
                .unwrap()
                .generate(
                    "Batch Test",
                    "batch@example.invalid",
                    "long batch test passphrase",
                    Profile::Curve25519,
                )
                .unwrap();
            let fingerprint = store.gpg().unwrap().keys().unwrap()[0].fingerprint.clone();
            Self {
                directory,
                store,
                fingerprint,
            }
        }
        fn path(&self, name: &str) -> PathBuf {
            self.directory.path().join(name)
        }
        fn request(&self, action: Action, files: Vec<FileItem>) -> BatchRequest {
            BatchRequest {
                output_root: None,
                directories: Vec::new(),
                source_roots: Vec::new(),
                operation: Settings {
                    provider: None,
                    task: Task::Crypto,
                    mode: Mode::Openpgp,
                    action,
                    recipients: vec![self.fingerprint.clone()],
                    groups: Vec::new(),
                    signer: String::new(),
                    signers: Vec::new(),
                    options: Options {
                        armor: false,
                        signature_mode: SignatureMode::Embedded,
                    },
                },
                files,
                password: Some("long batch test passphrase".into()),
            }
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::process::Command::new("gpgconf")
                .arg("--homedir")
                .arg(self.directory.path().join("gnupg"))
                .args(["--kill", "gpg-agent"])
                .status();
        }
    }
    fn item(source: PathBuf, destination: PathBuf) -> FileItem {
        FileItem {
            source,
            destination: Some(destination),
            signature: None,
        }
    }
    fn wait(jobs: &Jobs, id: u64) -> Snapshot {
        let start = Instant::now();
        loop {
            let snapshot = jobs.status(id).unwrap();
            if snapshot.state.finished() {
                return snapshot;
            }
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "batch did not finish"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn recursive_plan_encrypts_nested_files_and_preserves_empty_directories() {
        let fixture = Fixture::new();
        let source = fixture.path("source tree");
        std::fs::create_dir_all(source.join("nested/empty")).unwrap();
        std::fs::write(source.join("nested/écrit.bin"), [0, 255, 6]).unwrap();
        let plan = fixture
            .store
            .handle(
                serde_json::from_value(serde_json::json!({ "kind": "file_tree", "root": source }))
                    .unwrap(),
            )
            .unwrap();
        let output = fixture.path("output");
        std::fs::create_dir(&output).unwrap();
        let mut request = fixture.request(
            Action::Encrypt,
            plan["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|file| {
                    item(
                        PathBuf::from(file["source"].as_str().unwrap()),
                        output.join(format!("{}.gpg", file["relative"].as_str().unwrap())),
                    )
                })
                .collect(),
        );
        request.output_root = Some(output.clone());
        request.directories = serde_json::from_value(plan["directories"].clone()).unwrap();
        request.source_roots = vec![source.clone()];
        let jobs = Jobs::default();
        let started = jobs
            .start(Arc::clone(&fixture.store), request.clone())
            .unwrap();
        assert!(wait(&jobs, started.id).state == State::Completed);
        assert!(output.join("source tree/nested/empty").is_dir());
        assert_eq!(
            fixture
                .store
                .gpg()
                .unwrap()
                .decrypt_with_password(
                    &std::fs::read(output.join("source tree/nested/écrit.bin.gpg")).unwrap(),
                    Some("long batch test passphrase")
                )
                .unwrap()
                .as_slice(),
            [0, 255, 6]
        );
        let journal = std::fs::read_to_string(fixture.path("file-job.json")).unwrap();
        assert!(!journal.contains("long batch test passphrase"));
        request.output_root = Some(source.clone());
        request.files[0].destination = Some(source.join("new/output.gpg"));
        assert!(jobs.start(Arc::clone(&fixture.store), request).is_err());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", source.join("link")).unwrap();
            assert!(fixture
                .store
                .handle(
                    serde_json::from_value(
                        serde_json::json!({ "kind": "file_tree", "root": source })
                    )
                    .unwrap()
                )
                .is_err());
        }
    }

    fn archive_request(root: &std::path::Path) -> BatchRequest {
        BatchRequest {
            operation: Settings {
                provider: None,
                task: Task::ArchiveCreate,
                mode: Mode::Openpgp,
                action: Action::Encrypt,
                recipients: Vec::new(),
                groups: Vec::new(),
                signer: String::new(),
                signers: Vec::new(),
                options: Options::default(),
            },
            files: vec![
                item(root.join("first"), root.join("first.tar.gz")),
                item(root.join("second"), root.join("second.tar.gz")),
            ],
            password: None,
            output_root: None,
            directories: Vec::new(),
            source_roots: Vec::new(),
        }
    }

    // Spawned by the recovery test, then killed without destructors at the publication boundary.
    #[test]
    fn crash_worker() {
        let Some(root) = std::env::var_os("AZREM_TEST_CRASH_ROOT") else {
            return;
        };
        let root = PathBuf::from(root);
        let store = Arc::new(Store {
            application: Mutex::new(Default::default()),
            root: root.clone(),
            unlocked: Mutex::new(None),
            operations: Mutex::new(()),
        });
        let lock = store.operations.lock().unwrap();
        let jobs = Jobs::default();
        let started = jobs
            .start(Arc::clone(&store), archive_request(&root))
            .unwrap();
        let job = jobs.job(started.id).unwrap();
        let weak = Arc::downgrade(&job);
        job.control
            .set_publication_observer(Box::new(move |source, destination| {
                weak.upgrade()
                    .unwrap()
                    .prepare_publication(source, destination)?;
                if destination
                    .file_name()
                    .is_some_and(|name| name == "second.tar.gz")
                {
                    std::fs::write(root.join("kill-now"), b"prepared")?;
                    loop {
                        std::thread::sleep(Duration::from_secs(1));
                    }
                }
                Ok(())
            }));
        drop(lock);
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    #[test]
    fn killed_process_recovers_skips_completed_and_refuses_changed_inputs_or_outputs() {
        let fixture = Fixture::new();
        for folder in ["first", "second"] {
            std::fs::create_dir(fixture.path(folder)).unwrap();
            std::fs::write(fixture.path(folder).join("payload"), b"archive payload").unwrap();
        }
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "jobs::tests::crash_worker", "--nocapture"])
            .env("AZREM_TEST_CRASH_ROOT", fixture.directory.path())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !fixture.path("kill-now").exists() {
            if child.try_wait().unwrap().is_some() {
                panic!("crash worker exited early");
            }
            if start.elapsed() > Duration::from_secs(30) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("crash worker timeout");
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(fixture.path("first.tar.gz").exists());
        assert!(!fixture.path("second.tar.gz").exists());
        let original = std::fs::read(fixture.path("first.tar.gz")).unwrap();
        let journal: serde_json::Value =
            serde_json::from_slice(&std::fs::read(fixture.path("file-job.json")).unwrap()).unwrap();
        let staging = PathBuf::from(
            journal["records"][1]["staging"][0]["path"]
                .as_str()
                .unwrap(),
        );
        assert!(staging.exists());
        let restarted = Jobs::default();
        let recovered = restarted.recover(&fixture.store).unwrap().unwrap();
        assert!(recovered.state == State::Interrupted && recovered.resumable);
        std::fs::write(fixture.path("first.tar.gz"), b"changed output").unwrap();
        assert!(restarted
            .resume(Arc::clone(&fixture.store), recovered.id, None)
            .is_err());
        assert!(!staging.exists());
        std::fs::write(fixture.path("first.tar.gz"), &original).unwrap();
        std::fs::write(fixture.path("second/payload"), b"changed source").unwrap();
        assert!(restarted
            .resume(Arc::clone(&fixture.store), recovered.id, None)
            .is_err());
        std::fs::write(fixture.path("second/payload"), b"archive payload").unwrap();
        let resumed = restarted
            .resume(Arc::clone(&fixture.store), recovered.id, None)
            .unwrap();
        let finished = wait(&restarted, resumed.id);
        assert!(finished.state == State::Completed);
        assert_eq!(
            std::fs::read(fixture.path("first.tar.gz")).unwrap(),
            original
        );
        assert!(finished.files[0].outcome.is_none());
        assert!(finished.files[1].outcome.as_ref().unwrap().written);
        let next_restart = Jobs::default();
        assert!(
            !next_restart
                .recover(&fixture.store)
                .unwrap()
                .unwrap()
                .resumable
        );
    }

    #[test]
    fn publication_before_checkpoint_is_adopted_only_when_its_digest_matches() {
        let fixture = Fixture::new();
        for folder in ["first", "second"] {
            std::fs::create_dir(fixture.path(folder)).unwrap();
            std::fs::write(fixture.path(folder).join("payload"), b"data").unwrap();
        }
        let request = archive_request(fixture.directory.path());
        let mut journal = Journal::new(37, &request).unwrap();
        for (index, file) in request.files.iter().enumerate() {
            let destination = file.destination.as_deref().unwrap();
            azrem_core::trees::create(&file.source, destination, &Control::default(), |_| {})
                .unwrap();
            journal.records[index].output =
                Some(azrem_core::trees::fingerprint(destination, &Control::default()).unwrap());
        }
        journal.save(&fixture.path("file-job.json")).unwrap();
        let jobs = Jobs::default();
        jobs.recover(&fixture.store).unwrap();
        let resumed = jobs.resume(Arc::clone(&fixture.store), 37, None).unwrap();
        let finished = wait(&jobs, resumed.id);
        assert!(finished.state == State::Completed);
        assert!(finished.files.iter().all(|file| file.outcome.is_none()));
    }

    #[test]
    fn batch_partial_failures_continue_and_unverified_plaintext_is_withheld() {
        let fixture = Fixture::new();
        let jobs = Jobs::default();
        let encrypted = fixture.path("good.gpg");
        let bad = fixture.path("bad.gpg");
        std::fs::write(
            &encrypted,
            fixture
                .store
                .gpg()
                .unwrap()
                .encrypt(
                    std::slice::from_ref(&fixture.fingerprint),
                    b"batch plaintext",
                )
                .unwrap(),
        )
        .unwrap();
        std::fs::write(&bad, b"not encrypted").unwrap();
        let files = vec![
            item(encrypted.clone(), fixture.path("first")),
            item(bad, fixture.path("failed")),
            item(encrypted.clone(), fixture.path("third")),
        ];
        let started = jobs
            .start(
                Arc::clone(&fixture.store),
                fixture.request(Action::Decrypt, files),
            )
            .unwrap();
        let result = wait(&jobs, started.id);
        assert!(result.state == State::CompletedWithErrors);
        assert!(
            result.files[0].state == State::Completed
                && result.files[1].state == State::Failed
                && result.files[2].state == State::Completed
        );
        assert_eq!(
            std::fs::read(fixture.path("first")).unwrap(),
            b"batch plaintext"
        );
        assert_eq!(
            std::fs::read(fixture.path("third")).unwrap(),
            b"batch plaintext"
        );
        assert!(!fixture.path("failed").exists());
        assert!(!serde_json::to_string(&result)
            .unwrap()
            .contains("long batch test passphrase"));
        let result = jobs
            .start(
                Arc::clone(&fixture.store),
                fixture.request(
                    Action::DecryptVerify,
                    vec![item(encrypted, fixture.path("not-authenticated"))],
                ),
            )
            .unwrap();
        let result = wait(&jobs, result.id);
        assert!(
            result.files[0].state == State::Unverified
                && !fixture.path("not-authenticated").exists()
        );
        assert!(!result.files[0].outcome.as_ref().unwrap().written);
    }

    #[test]
    fn batch_cancellation_bypasses_operation_lock_and_preserves_completed_files() {
        let fixture = Fixture::new();
        let jobs = Jobs::default();
        let input = fixture.path("input");
        std::fs::write(&input, b"first result").unwrap();
        let operation = fixture.store.operations.lock().unwrap();
        let started = jobs
            .start(
                Arc::clone(&fixture.store),
                fixture.request(
                    Action::Encrypt,
                    vec![item(input.clone(), fixture.path("waiting"))],
                ),
            )
            .unwrap();
        assert!(jobs
            .start(
                Arc::clone(&fixture.store),
                fixture.request(
                    Action::Encrypt,
                    vec![item(input.clone(), fixture.path("second-active"))]
                )
            )
            .is_err());
        jobs.cancel(started.id).unwrap();
        assert!(wait(&jobs, started.id).state == State::Cancelled);
        assert!(!fixture.path("waiting").exists());
        drop(operation);
        let large = fixture.path("large");
        std::fs::File::create(&large)
            .unwrap()
            .set_len(64 * 1024 * 1024)
            .unwrap();
        let started = jobs
            .start(
                Arc::clone(&fixture.store),
                fixture.request(
                    Action::Encrypt,
                    vec![
                        item(input.clone(), fixture.path("completed.gpg")),
                        item(large, fixture.path("cancelled.gpg")),
                        item(input, fixture.path("never.gpg")),
                    ],
                ),
            )
            .unwrap();
        let start = Instant::now();
        loop {
            if jobs.status(started.id).unwrap().files[0].state == State::Completed {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(1));
        }
        jobs.cancel(started.id).unwrap();
        let result = wait(&jobs, started.id);
        assert!(result.state == State::Cancelled && result.files[0].state == State::Completed);
        assert!(
            result.files[1].state == State::Cancelled && result.files[2].state == State::Cancelled
        );
        assert!(
            fixture.path("completed.gpg").exists()
                && !fixture.path("cancelled.gpg").exists()
                && !fixture.path("never.gpg").exists()
        );
        let encrypted = std::fs::read(fixture.path("completed.gpg")).unwrap();
        assert_eq!(
            fixture
                .store
                .gpg()
                .unwrap()
                .decrypt_with_password(&encrypted, Some("long batch test passphrase"))
                .unwrap()
                .as_slice(),
            b"first result"
        );
    }

    #[test]
    fn batch_preflight_rejects_collisions_existing_outputs_and_missing_signature() {
        let fixture = Fixture::new();
        let jobs = Jobs::default();
        let source = fixture.path("input");
        std::fs::write(&source, b"preserve me").unwrap();
        let destination = fixture.path("duplicate");
        assert!(jobs
            .start(
                Arc::clone(&fixture.store),
                fixture.request(
                    Action::Encrypt,
                    vec![
                        item(source.clone(), destination.clone()),
                        item(source.clone(), destination.clone())
                    ]
                )
            )
            .is_err());
        assert!(!destination.exists() && jobs.current().is_none());
        assert!(jobs
            .start(
                Arc::clone(&fixture.store),
                fixture.request(Action::Encrypt, vec![item(source.clone(), source.clone())])
            )
            .is_err());
        let mut request = fixture.request(
            Action::Verify,
            vec![FileItem {
                source: source.clone(),
                destination: None,
                signature: None,
            }],
        );
        request.operation.options.signature_mode = SignatureMode::Detached;
        assert!(jobs.start(Arc::clone(&fixture.store), request).is_err());
        assert_eq!(std::fs::read(source).unwrap(), b"preserve me");
    }
}
