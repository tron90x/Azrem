//! Desktop-owned authorization. Browser messages never enter the Tauri Request API.
use super::{extension_tasks, invalid, profiles, Jobs};
use azrem_browser_bridge::{
    self as wire, Client, Code, Data, Engine, Operation, Policy, PublicKey, PublicProfile, Reply,
};
use azrem_core::Result;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
mod actions;
#[cfg(all(test, target_os = "linux"))]
mod tests;
#[cfg(all(test, target_os = "linux"))]
mod tests_actions;

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Status,
    ResolveText {
        ticket: String,
        approve: bool,
        password: String,
    },
    Configure {
        profile_id: String,
        clients: Vec<Client>,
        expected_revision: u64,
    },
    RevokeAll {
        expected_revision: u64,
    },
}
struct State {
    policy: Policy,
    configuration_error: bool,
    runtime_error: bool,
}
pub(super) struct Bridge {
    root: PathBuf,
    profiles: Arc<profiles::Profiles>,
    jobs: Arc<Jobs>,
    extensions: Arc<extension_tasks::Tasks>,
    state: Mutex<State>,
    stopped: AtomicBool,
    pending: Mutex<Vec<actions::Job>>,
    running: AtomicUsize,
    #[cfg(target_os = "linux")]
    runtime: Mutex<Option<wire::Server>>,
}
impl Bridge {
    pub fn start(
        profiles: Arc<profiles::Profiles>,
        jobs: Arc<Jobs>,
        extensions: Arc<extension_tasks::Tasks>,
    ) -> Arc<Self> {
        let root = profiles.base_directory().to_owned();
        let loaded = Policy::load(&root.join(wire::POLICY_FILE));
        let configuration_error = loaded.is_err();
        let bridge = Arc::new(Self {
            root,
            profiles,
            jobs,
            extensions,
            state: Mutex::new(State {
                policy: loaded.unwrap_or_default(),
                configuration_error,
                runtime_error: false,
            }),
            stopped: AtomicBool::new(false),
            pending: Mutex::new(Vec::new()),
            running: AtomicUsize::new(0),
            #[cfg(target_os = "linux")]
            runtime: Mutex::new(None),
        });
        #[cfg(target_os = "linux")]
        {
            if !configuration_error {
                let weak = Arc::downgrade(&bridge);
                let server = wire::Server::start(
                    &bridge.root,
                    Arc::new(move |client, request| {
                        weak.upgrade()
                            .map(|b| b.answer(client, request))
                            .unwrap_or_else(|| {
                                Reply::failure(Some(request), Code::BridgeUnavailable)
                            })
                    }),
                );
                match server {
                    Ok(server) => {
                        let enabled = !bridge.state.lock().unwrap().policy.grants.is_empty();
                        let failed = enabled && server.publish().is_err();
                        *bridge.runtime.lock().unwrap() = Some(server);
                        bridge.state.lock().unwrap().runtime_error = failed;
                    }
                    Err(_) => bridge.state.lock().unwrap().runtime_error = true,
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            bridge.state.lock().unwrap().runtime_error = true;
        }
        bridge
    }
    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::Release);
        if let Ok(mut pending) = self.pending.lock() {
            for job in pending.iter() {
                job.control.cancel();
            }
            pending.clear();
        }
        #[cfg(target_os = "linux")]
        {
            if let Ok(mut runtime) = self.runtime.lock() {
                if let Some(mut server) = runtime.take() {
                    server.shutdown();
                }
            }
        }
        while self.running.load(Ordering::Acquire) > 0 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }
    pub fn running(&self) -> bool {
        self.running.load(Ordering::Acquire) > 0
    }
    fn snapshot(&self) -> Result<Value> {
        let pending = self.pending_snapshot()?;
        let state = self
            .state
            .lock()
            .map_err(|_| invalid("browser bridge state"))?;
        Ok(
            json!({"api_version":wire::API_VERSION,"available":!state.configuration_error&&!state.runtime_error&&!self.stopped.load(Ordering::Acquire),"error":if state.configuration_error{Some("configuration_unavailable")}else if state.runtime_error{Some("transport_unavailable")}else{None},"policy":state.policy,"host_name":wire::HOST_NAME,"endpoint_file":self.root.join(wire::ENDPOINT_FILE),"private_operations":true,"pending":pending}),
        )
    }
    pub fn handle(&self, request: Request) -> Result<Value> {
        if matches!(request, Request::Status) {
            return self.snapshot();
        }
        match request {
            Request::ResolveText {
                ticket,
                approve,
                password,
            } => {
                self.resolve_text(&ticket, approve, zeroize::Zeroizing::new(password))?;
            }
            Request::Configure {
                profile_id,
                clients,
                expected_revision,
            } => {
                let _access = self
                    .profiles
                    .access
                    .try_lock()
                    .map_err(|_| invalid("another operation is active"))?;
                if self.profiles.metadata()?["active_id"] != profile_id {
                    return Err(invalid("profile changed before browser authorization"));
                }
                let store = self.profiles.active()?;
                store.expire_application()?;
                if store.application_locked()? {
                    return Err(invalid(
                        "unlock the application vault before authorizing a browser",
                    ));
                }
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| invalid("browser bridge state"))?;
                if state.configuration_error {
                    return Err(invalid(
                        "browser bridge configuration is invalid; existing file preserved",
                    ));
                }
                if state.runtime_error {
                    return Err(invalid("browser bridge transport is unavailable"));
                }
                let mut next = state.policy.clone();
                next.replace_profile(&profile_id, clients, expected_revision)
                    .map_err(|_| {
                        invalid("browser identifiers, policy limit or revision invalid")
                    })?;
                next.save(&self.root.join(wire::POLICY_FILE))
                    .map_err(|_| invalid("browser bridge policy could not be saved"))?;
                state.policy = next;
                self.cancel_all_text();
                #[cfg(target_os = "linux")]
                {
                    let runtime = self
                        .runtime
                        .lock()
                        .map_err(|_| invalid("browser bridge transport"))?;
                    let server = runtime
                        .as_ref()
                        .ok_or_else(|| invalid("browser bridge transport unavailable"))?;
                    let publication = if state.policy.grants.is_empty() {
                        server.unpublish()
                    } else {
                        server.publish()
                    };
                    if publication.is_err() {
                        state.runtime_error = true;
                        return Err(invalid(
                            "browser authorization saved but endpoint publication failed",
                        ));
                    }
                }
            }
            Request::RevokeAll { expected_revision } => {
                // Revocation bypasses profile/crypto locks, including an ongoing read.
                let mut state = self
                    .state
                    .lock()
                    .map_err(|_| invalid("browser bridge state"))?;
                if state.configuration_error {
                    return Err(invalid(
                        "browser bridge configuration is invalid; existing file preserved",
                    ));
                }
                let mut next = state.policy.clone();
                next.revoke_all(expected_revision)
                    .map_err(|_| invalid("browser bridge revision changed; refresh"))?;
                next.save(&self.root.join(wire::POLICY_FILE))
                    .map_err(|_| invalid("browser bridge revocation could not be saved"))?;
                state.policy = next;
                self.cancel_all_text();
                #[cfg(target_os = "linux")]
                {
                    if let Ok(runtime) = self.runtime.lock() {
                        if let Some(server) = runtime.as_ref() {
                            let _ = server.unpublish();
                        }
                    }
                }
            }
            Request::Status => unreachable!(),
        }
        self.snapshot()
    }
    fn answer(&self, client: &Client, request: &wire::Request) -> Reply {
        let result = (|| -> std::result::Result<Data, Code> {
            request.validate()?;
            client.validate().map_err(|_| Code::ClientNotAuthorized)?;
            if self.stopped.load(Ordering::Acquire) {
                return Err(Code::BridgeUnavailable);
            }
            let policy = {
                let state = self.state.lock().map_err(|_| Code::BackendUnavailable)?;
                if state.configuration_error || state.runtime_error {
                    return Err(Code::BridgeUnavailable);
                }
                state.policy.clone()
            };
            if policy.grants.is_empty() {
                return Err(Code::BridgeDisabled);
            }
            if !policy.permits_client(client) {
                return Err(Code::ClientNotAuthorized);
            }
            if matches!(request.operation, Operation::Hello {}) {
                return Ok(Data::Hello {
                    host: wire::HOST_NAME.into(),
                    app_version: env!("CARGO_PKG_VERSION").into(),
                    operations: vec![
                        "hello".into(),
                        "status".into(),
                        "list_profiles".into(),
                        "list_keys".into(),
                        "propose_text".into(),
                        "text_result".into(),
                        "cancel_text".into(),
                    ],
                    max_request_bytes: wire::MAX_REQUEST,
                    max_response_bytes: wire::MAX_RESPONSE,
                    private_operations: true,
                });
            }
            let _access = self.profiles.access.try_lock().map_err(|_| Code::Busy)?;
            let metadata = self
                .profiles
                .metadata()
                .map_err(|_| Code::BackendUnavailable)?;
            let active = metadata["active_id"]
                .as_str()
                .ok_or(Code::BackendUnavailable)?;
            let store = self
                .profiles
                .active()
                .map_err(|_| Code::BackendUnavailable)?;
            store
                .expire_application()
                .map_err(|_| Code::BackendUnavailable)?;
            let locked = store
                .application_locked()
                .map_err(|_| Code::BackendUnavailable)?;
            let authorized = policy.permits(client, active);
            let data = if matches!(request.operation, Operation::Status {}) {
                Data::Status {
                    active_profile_id: authorized.then(|| active.into()),
                    catalog_authorized: authorized && !locked,
                    locked: locked || !authorized,
                }
            } else {
                if !authorized {
                    return Err(Code::ProfileNotAuthorized);
                }
                if locked {
                    return Err(Code::VaultLocked);
                }
                if self.extensions.running()
                    || self.jobs.current().is_some_and(|j| !j.state.finished())
                {
                    return Err(Code::Busy);
                }
                match &request.operation {
                    Operation::ProposeText { request } => {
                        if request.profile_id != active {
                            return Err(Code::ProfileNotActive);
                        }
                        self.propose_text(client, request, policy.revision)?
                    }
                    Operation::TextResult { ticket } => {
                        self.text_result(client, ticket, active, policy.revision, false)?
                    }
                    Operation::CancelText { ticket } => {
                        self.text_result(client, ticket, active, policy.revision, true)?
                    }
                    Operation::ListProfiles {} => {
                        let profiles = metadata["profiles"]
                            .as_array()
                            .ok_or(Code::BackendUnavailable)?
                            .iter()
                            .filter(|p| {
                                p["id"]
                                    .as_str()
                                    .is_some_and(|id| policy.permits(client, id))
                            })
                            .map(|p| PublicProfile {
                                id: p["id"].as_str().unwrap_or_default().into(),
                                name: wire::clipped(p["name"].as_str().unwrap_or_default(), 256),
                                active: p["id"] == active,
                                available: p["available"].as_bool().unwrap_or(false),
                            })
                            .collect();
                        Data::Profiles {
                            active_profile_id: active.into(),
                            profiles,
                        }
                    }
                    Operation::ListKeys {
                        profile_id,
                        engine,
                        offset,
                        limit,
                    } => {
                        if !policy.permits(client, profile_id) {
                            return Err(Code::ProfileNotAuthorized);
                        }
                        if profile_id != active {
                            return Err(Code::ProfileNotActive);
                        }
                        let _operation = store.operations.try_lock().map_err(|_| Code::Busy)?;
                        let keys =
                            public_keys(&store, *engine).map_err(|_| Code::BackendUnavailable)?;
                        let total = keys.len();
                        let keys = keys
                            .into_iter()
                            .skip(*offset as usize)
                            .take(*limit as usize)
                            .collect();
                        Data::Keys {
                            profile_id: profile_id.clone(),
                            engine: *engine,
                            total,
                            offset: *offset,
                            keys,
                        }
                    }
                    _ => return Err(Code::InvalidRequest),
                }
            };
            let current = self.state.lock().map_err(|_| Code::BackendUnavailable)?;
            if self.stopped.load(Ordering::Acquire)
                || current.policy.revision != policy.revision
                || !current.policy.permits_client(client)
            {
                return Err(Code::ClientNotAuthorized);
            }
            Ok(data)
        })();
        match result {
            Ok(data) => Reply::success(request, data),
            Err(code) => Reply::failure(Some(request), code),
        }
    }
}
fn public_keys(store: &super::Store, engine: Engine) -> Result<Vec<PublicKey>> {
    match engine {
        Engine::Gnupg => Ok(store
            .gpg()?
            .keys_with_control(&azrem_core::extensions::Control::default())?
            .into_iter()
            .map(|key| {
                let usable = !key.revoked && !key.expired && !key.disabled;
                PublicKey {
                    fingerprint: key.fingerprint,
                    label: wire::clipped(&key.label, 1024),
                    algorithms: key
                        .parameters
                        .iter()
                        .take(8)
                        .map(|p| wire::clipped(&p.algorithm, 96))
                        .collect(),
                    has_private_key: key.secret,
                    can_encrypt: key.encrypt && usable,
                    can_sign: key.sign && key.secret && usable,
                    usable,
                    revoked: key.revoked,
                    expired: key.expired,
                }
            })
            .collect()),
        Engine::Rpgp => Ok(azrem_core::rpgp::Rpgp::new(store.root.join("rpgp"))?
            .keys()?
            .into_iter()
            .map(|key| PublicKey {
                fingerprint: key.fingerprint,
                label: wire::clipped(&key.label, 1024),
                algorithms: key
                    .algorithms
                    .iter()
                    .take(8)
                    .map(|a| wire::clipped(&format!("{}: {}", a.id, a.name), 96))
                    .collect(),
                has_private_key: key.secret,
                can_encrypt: key.encrypt && key.valid,
                can_sign: key.sign && key.secret && key.valid,
                usable: key.valid,
                revoked: key.revoked,
                expired: key.expired,
            })
            .collect()),
    }
}
