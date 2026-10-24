use super::*;
use std::{io::Write, path::Path};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Record {
    pub source: String,
    pub signature: Option<String>,
    pub output: Option<String>,
    pub state: State,
    pub staging: Vec<Staging>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Staging {
    path: PathBuf,
    device: u64,
    inode: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Journal {
    version: u32,
    pub id: u64,
    pub batch: BatchRequest,
    pub records: Vec<Record>,
    pub state: State,
}
impl Journal {
    pub fn new(id: u64, batch: &BatchRequest) -> Result<Self> {
        let control = Control::default();
        let records = batch
            .files
            .iter()
            .map(|file| {
                Ok(Record {
                    source: azrem_core::trees::fingerprint(&file.source, &control)?,
                    signature: file
                        .signature
                        .as_ref()
                        .map(|path| azrem_core::trees::fingerprint(path, &control))
                        .transpose()?,
                    output: None,
                    state: State::Pending,
                    staging: Vec::new(),
                })
            })
            .collect::<Result<_>>()?;
        // Serialize the public plan: password is skip_serializing, so it is
        // never cloned into the persistent journal's intermediate structures.
        let mut batch: BatchRequest = serde_json::from_value(serde_json::to_value(batch)?)?;
        batch.password = None;
        Ok(Self {
            version: if batch.operation.provider.is_some() {
                2
            } else {
                1
            },
            id,
            batch,
            records,
            state: State::Running,
        })
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > 8 * 1024 * 1024 {
            return Err(Error::TooLarge);
        }
        if path
            .symlink_metadata()
            .is_ok_and(|metadata| !metadata.is_file())
        {
            return Err(invalid("job journal is not a regular file"));
        }
        let parent = files::destination_parent(path);
        let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
        temporary.write_all(&bytes)?;
        temporary.as_file().sync_all()?;
        temporary.persist(path).map_err(|error| error.error)?;
        std::fs::File::open(parent)?.sync_all()?;
        Ok(())
    }
    pub fn load(path: &Path) -> Result<Option<Self>> {
        match path.symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => return Err(invalid("job journal is not a regular file")),
            Err(error) => return Err(error.into()),
        }
        let mut journal: Self =
            serde_json::from_slice(&azrem_core::read_limited(path, 8 * 1024 * 1024)?)?;
        if ![1, 2].contains(&journal.version)
            || (journal.version == 2) != journal.batch.operation.provider.is_some()
            || journal.batch.files.is_empty()
            || journal.batch.files.len() > 256
            || journal.records.len() != journal.batch.files.len()
        {
            return Err(invalid("invalid file job journal"));
        }
        journal.batch.password = None;
        Ok(Some(journal))
    }
    pub fn check_input(&self, index: usize, control: &Control) -> Result<()> {
        let file = &self.batch.files[index];
        let record = &self.records[index];
        if azrem_core::trees::fingerprint(&file.source, control)? != record.source
            || file
                .signature
                .as_ref()
                .map(|path| azrem_core::trees::fingerprint(path, control))
                .transpose()?
                != record.signature
        {
            return Err(invalid(
                "source or signature changed since the batch was prepared; start a new batch",
            ));
        }
        Ok(())
    }
    pub fn register_staging(&mut self, source: &Path, destination: &Path) -> Result<()> {
        let index = self
            .batch
            .files
            .iter()
            .position(|file| file.destination.as_deref() == Some(destination))
            .ok_or_else(|| invalid("unregistered staging destination"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = source.symlink_metadata()?;
            self.records[index].staging.push(Staging {
                path: source.to_owned(),
                device: metadata.dev(),
                inode: metadata.ino(),
            });
        }
        #[cfg(not(unix))]
        {
            let _ = (index, source);
        }
        Ok(())
    }
    pub fn clean_staging(&self) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            for (file, record) in self.batch.files.iter().zip(&self.records) {
                let Some(destination) = &file.destination else {
                    continue;
                };
                let parent = files::destination_parent(destination);
                match parent.canonicalize() {
                    Ok(actual) if actual == parent => {}
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    _ => return Err(invalid("staging parent changed")),
                }
                for stage in &record.staging {
                    if stage.path.parent() != Some(parent)
                        || !stage
                            .path
                            .file_name()
                            .is_some_and(|name| name.to_string_lossy().starts_with(".azrem-stage-"))
                    {
                        return Err(invalid("invalid staging path in journal"));
                    }
                    match stage.path.symlink_metadata() {
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        Err(error) => return Err(error.into()),
                        Ok(metadata)
                            if metadata.dev() == stage.device && metadata.ino() == stage.inode =>
                        {
                            if metadata.is_dir() {
                                std::fs::remove_dir_all(&stage.path)?;
                            } else {
                                std::fs::remove_file(&stage.path)?;
                            }
                        }
                        Ok(_) => return Err(invalid("staging identity changed; cleanup refused")),
                    }
                }
            }
        }
        Ok(())
    }
    pub fn completed(&self) -> Result<Vec<bool>> {
        let control = Control::default();
        self.batch
            .files
            .iter()
            .enumerate()
            .map(|(index, file)| {
                self.check_input(index, &control)?;
                if let Some(path) = file.destination.as_ref() {
                    if path.symlink_metadata().is_ok() {
                        let actual = azrem_core::trees::fingerprint(path, &control)?;
                        if self.records[index].output.as_ref() != Some(&actual) {
                            return Err(invalid(
                                "existing output differs from the journal; overwrite refused",
                            ));
                        }
                        return Ok(true);
                    }
                }
                Ok(false)
            })
            .collect()
    }
    pub fn snapshot(&self) -> Snapshot {
        let completed = matches!(self.state, State::Completed);
        let files: Vec<_> = self
            .batch
            .files
            .iter()
            .zip(&self.records)
            .map(|(file, record)| {
                let bytes = file
                    .source
                    .metadata()
                    .map(|metadata| metadata.len())
                    .unwrap_or(0);
                ItemStatus {
                    source: file.source.clone(),
                    destination: file.destination.clone(),
                    state: if completed || record.state == State::Completed {
                        record.state
                    } else {
                        State::Interrupted
                    },
                    progress: Progress {
                        input_bytes: 0,
                        output_bytes: 0,
                        total_bytes: bytes,
                        phase: Phase::Reading,
                    },
                    outcome: None,
                    error: None,
                }
            })
            .collect();
        Snapshot {
            engine: self.batch.operation.engine(),
            provider_binding: self
                .batch
                .operation
                .provider
                .as_ref()
                .map(|p| p.binding.clone()),
            id: self.id,
            task: self.batch.operation.task,
            resumable: !completed,
            mode: self.batch.operation.mode,
            action: self.batch.operation.action,
            state: if completed {
                State::Completed
            } else {
                State::Interrupted
            },
            total_bytes: files.iter().map(|file| file.progress.total_bytes).sum(),
            processed_bytes: 0,
            files,
        }
    }
}
