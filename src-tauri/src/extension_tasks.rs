use super::{engines, invalid, profiles, Result};
use azrem_core::extensions::{Control, Progress};
use serde::Serialize;
use serde_json::Value;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};

#[derive(Clone, Serialize)]
pub(super) struct Snapshot {
    pub id: u64,
    pub profile_id: String,
    pub operation: String,
    pub provider_id: Option<String>,
    pub document_id: Option<u64>,
    pub provider_binding: Option<String>,
    pub workspace: Value,
    pub state: String,
    pub progress: Progress,
    pub result: Option<Value>,
    pub error: Option<String>,
}
struct Task {
    control: Control,
    snapshot: Mutex<Snapshot>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}
#[derive(Default)]
pub(super) struct Tasks {
    next: AtomicU64,
    current: Mutex<Option<Arc<Task>>>,
}
fn active(state: &str) -> bool {
    matches!(state, "running" | "cancelling")
}
fn cancellable_lock<'a, T>(
    mutex: &'a Mutex<T>,
    control: &Control,
) -> Result<std::sync::MutexGuard<'a, T>> {
    loop {
        control.check()?;
        match mutex.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::sleep(std::time::Duration::from_millis(10))
            }
            Err(_) => return Err(invalid("extension operation lock")),
        }
    }
}
impl Tasks {
    pub fn running(&self) -> bool {
        self.current
            .lock()
            .ok()
            .and_then(|t| t.clone())
            .is_some_and(|t| t.snapshot.lock().is_ok_and(|s| active(&s.state)))
    }
    pub fn current(&self) -> Option<Snapshot> {
        let task = self.current.lock().ok()?.clone()?;
        let mut snapshot = task.snapshot.lock().ok()?.clone();
        snapshot.progress = task.control.progress();
        Some(snapshot)
    }
    pub fn status(&self, id: u64) -> Result<Snapshot> {
        self.current()
            .filter(|s| s.id == id)
            .ok_or_else(|| invalid("extension task not found"))
    }
    pub fn cancel(&self, id: u64) -> Result<Snapshot> {
        let task = self
            .current
            .lock()
            .map_err(|_| invalid("extension task lock"))?
            .clone()
            .ok_or_else(|| invalid("extension task not found"))?;
        {
            let mut snapshot = task
                .snapshot
                .lock()
                .map_err(|_| invalid("extension task state"))?;
            if snapshot.id != id {
                return Err(invalid("extension task changed"));
            }
            if active(&snapshot.state) && task.control.cancel() {
                snapshot.state = "cancelling".into();
            }
        }
        self.status(id)
    }
    pub fn start(
        &self,
        profiles: Arc<profiles::Profiles>,
        profile_id: String,
        operation: engines::Request,
    ) -> Result<Snapshot> {
        if !operation.external() {
            return Err(invalid(
                "only external provider operations use this task API",
            ));
        }
        let mut current = self
            .current
            .lock()
            .map_err(|_| invalid("extension task lock"))?;
        if current
            .as_ref()
            .is_some_and(|t| t.snapshot.lock().is_ok_and(|s| active(&s.state)))
        {
            return Err(invalid("an extension task is already running"));
        }
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let workspace = profiles.metadata()?;
        let (operation_kind, provider_id) = operation.task_context();
        let document_id = operation.document_id();
        let provider_binding = operation.provider_binding();
        let task = Arc::new(Task {
            control: Control::default(),
            snapshot: Mutex::new(Snapshot {
                id,
                profile_id: profile_id.clone(),
                operation: operation_kind.into(),
                provider_id,
                document_id,
                provider_binding,
                workspace,
                state: "running".into(),
                progress: Progress::default(),
                result: None,
                error: None,
            }),
            worker: Mutex::new(None),
        });
        let worker_task = task.clone();
        let worker = std::thread::spawn(move || {
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                || -> Result<Value> {
                    worker_task.control.check()?;
                    let _access = cancellable_lock(&profiles.access, &worker_task.control)?;
                    if profiles.metadata()?["active_id"] != profile_id {
                        return Err(invalid("profile changed before extension task"));
                    }
                    if matches!(&operation,engines::Request::Module{operation}if operation.profile_id().is_some_and(|id|id!=profile_id))
                    {
                        return Err(invalid("module context belongs to another profile"));
                    }
                    let store = profiles.active()?;
                    let _operation = cancellable_lock(&store.operations, &worker_task.control)?;
                    store.expire_application()?;
                    if store.application_locked()? {
                        return Err(invalid("application vault is locked"));
                    }
                    let result = store.engines_controlled(operation, &worker_task.control);
                    if let Ok(mut live) = store.application.lock() {
                        live.touch();
                    }
                    result
                },
            ));
            if let Ok(mut snapshot) = worker_task.snapshot.lock() {
                if worker_task.control.cancelled() {
                    snapshot.state = "cancelled".into();
                } else {
                    match outcome {
                        Ok(Ok(value)) => match worker_task.control.commit(|| Ok(value)) {
                            Ok(value) => {
                                snapshot.state = "completed".into();
                                snapshot.result = Some(value);
                            }
                            Err(_) => snapshot.state = "cancelled".into(),
                        },
                        Ok(Err(error)) => {
                            snapshot.state = "failed".into();
                            snapshot.error = Some(error.to_string());
                        }
                        Err(_) => {
                            snapshot.state = "failed".into();
                            snapshot.error = Some("extension worker failed".into());
                        }
                    }
                }
            }
        });
        *task
            .worker
            .lock()
            .map_err(|_| invalid("extension worker lock"))? = Some(worker);
        *current = Some(task.clone());
        drop(current);
        self.status(id)
    }
    pub fn shutdown(&self) {
        let task = self.current.lock().ok().and_then(|t| t.clone());
        if let Some(task) = task {
            task.control.cancel();
            if let Some(worker) = task.worker.lock().ok().and_then(|mut w| w.take()) {
                let _ = worker.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        path::Path,
        time::{Duration, Instant},
    };
    fn operation(name: &str, script: &Path) -> engines::Request {
        serde_json::from_value(serde_json::json!({"op":"register","name":name,"program":"/usr/bin/python3","arguments":[script],"expected_revision":0})).unwrap()
    }
    fn finish(tasks: &Tasks, id: u64) -> Snapshot {
        let start = Instant::now();
        loop {
            let state = tasks.status(id).unwrap();
            if !active(&state.state) {
                return state;
            }
            // Registration may run four five-second probes, then refresh the
            // catalog. This wait must cover that contract under suite load.
            assert!(
                start.elapsed() < Duration::from_secs(45),
                "task {}: {} / {} ({:?})",
                id,
                state.state,
                state.progress.stage,
                state.error
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    #[test]
    fn cancellation_and_shutdown_bypass_workspace_lock_without_registering_a_provider() {
        let root = tempfile::tempdir().unwrap();
        let profiles =
            Arc::new(profiles::Profiles::open(root.path().join("data"), false, None).unwrap());
        let script = root.path().join("slow.py");
        std::fs::write(&script, "import time\ntime.sleep(60)\n").unwrap();
        let tasks = Tasks::default();
        let application = profiles.application_store("default").unwrap();
        application.application(serde_json::from_value(serde_json::json!({"op":"create","password":"parallel session test phrase","preferences":azrem_core::application::Preferences::default(),"session":null,"expected_revision":0})).unwrap()).unwrap();
        let access = profiles.access.lock().unwrap();
        let started = tasks
            .start(
                profiles.clone(),
                "default".into(),
                operation("Slow", &script),
            )
            .unwrap();
        assert!(tasks.running());
        let saved = profiles
            .application_store("default")
            .unwrap()
            .application(
                serde_json::from_value(
                    serde_json::json!({"op":"save_session","session":null,"expected_revision":1}),
                )
                .unwrap(),
            )
            .unwrap();
        assert_eq!(saved["revision"], 2);
        assert!(profiles.application_store("wrong-profile").is_err());
        assert!(tasks
            .start(
                profiles.clone(),
                "default".into(),
                operation("Second", &script)
            )
            .is_err());
        let time = Instant::now();
        tasks.cancel(started.id).unwrap();
        tasks.shutdown();
        assert!(time.elapsed() < Duration::from_secs(3));
        assert_eq!(tasks.status(started.id).unwrap().state, "cancelled");
        assert!(!root.path().join("data/extensions.json").exists());
        drop(access);
    }
    #[test]
    fn registration_and_recheck_are_profile_bound_and_do_not_enable_or_run_diagnostics() {
        let root = tempfile::tempdir().unwrap();
        let profiles =
            Arc::new(profiles::Profiles::open(root.path().join("data"), false, None).unwrap());
        let script = root.path().join("sop.py");
        std::fs::write(&script, "import sys\nprint('encrypt verify fixture SOP')\n").unwrap();
        let tasks = Tasks::default();
        let started = tasks
            .start(
                profiles.clone(),
                "default".into(),
                operation("Fixture", &script),
            )
            .unwrap();
        let completed = finish(&tasks, started.id);
        assert_eq!(completed.state, "completed", "{:?}", completed.error);
        let registry =
            azrem_core::extensions::Registry::load(&root.path().join("data/extensions.json"))
                .unwrap();
        assert!(!registry.providers[0].enabled);
        assert!(registry.providers[0].diagnostic.is_none());
        let id = registry.providers[0].id.clone();
        let recheck = serde_json::from_value(
            serde_json::json!({"op":"recheck","id":id,"expected_revision":1}),
        )
        .unwrap();
        let started = tasks
            .start(profiles.clone(), "default".into(), recheck)
            .unwrap();
        assert_eq!(finish(&tasks, started.id).state, "completed");
        let wrong = tasks
            .start(
                profiles.clone(),
                "another-profile".into(),
                operation("Wrong", &script),
            )
            .unwrap();
        assert_eq!(finish(&tasks, wrong.id).state, "failed");
        let registry =
            azrem_core::extensions::Registry::load(&root.path().join("data/extensions.json"))
                .unwrap();
        assert_eq!(registry.providers[0].id, id);
        assert_eq!(registry.revision, 2);
        tasks.shutdown();
    }
}
