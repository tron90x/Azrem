use super::*;
use azrem_core::{extensions::Control, openpgp::BrowserText, rpgp};
use rand::{rngs::OsRng, RngCore};
use std::time::{Duration, Instant};
use wire::{TextAction, TextRequest};
use zeroize::{Zeroize, Zeroizing};

pub(super) struct Job {
    ticket: String,
    client: Client,
    revision: u64,
    request: TextRequest,
    created: Instant,
    pub control: Arc<Control>,
    state: &'static str,
    output: Option<Data>,
}
impl Drop for Job {
    fn drop(&mut self) {
        if let Some(Data::TextJob {
            text, signature, ..
        }) = &mut self.output
        {
            if let Some(s) = text {
                s.zeroize();
            }
            if let Some(s) = signature {
                s.zeroize();
            }
        }
    }
}
fn prune(jobs: &mut Vec<Job>) {
    jobs.retain(|j| {
        if j.created.elapsed() > Duration::from_secs(180) {
            j.control.cancel();
            false
        } else {
            true
        }
    });
}
struct Running<'a>(&'a AtomicUsize);
impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}
impl Bridge {
    pub(super) fn cancel_all_text(&self) {
        if let Ok(mut jobs) = self.pending.lock() {
            for job in jobs.iter() {
                job.control.cancel();
            }
            jobs.clear();
        }
    }
    pub(super) fn pending_snapshot(&self) -> Result<Value> {
        let Ok(_access) = self.profiles.access.try_lock() else {
            return Ok(json!([]));
        };
        let store = self.profiles.active()?;
        store.expire_application()?;
        let locked = store.application_locked()?;
        let active = self.profiles.metadata()?["active_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let mut jobs = self
            .pending
            .lock()
            .map_err(|_| invalid("browser requests"))?;
        prune(&mut jobs);
        jobs.retain(|job| {
            if locked || job.request.profile_id != active {
                job.control.cancel();
                false
            } else {
                true
            }
        });
        Ok(json!(jobs
            .iter()
            .filter(|j| j.state == "awaiting_approval")
            .map(|j| json!({"ticket":j.ticket,"client":j.client,"request":j.request}))
            .collect::<Vec<_>>()))
    }
    pub(super) fn propose_text(
        &self,
        client: &Client,
        request: &TextRequest,
        revision: u64,
    ) -> std::result::Result<Data, Code> {
        request.validate()?;
        let mut jobs = self.pending.lock().map_err(|_| Code::BackendUnavailable)?;
        prune(&mut jobs);
        if jobs.len() >= 4 || jobs.iter().any(|j| j.client == *client) {
            return Err(Code::Busy);
        }
        let mut random = [0u8; 32];
        OsRng.fill_bytes(&mut random);
        let ticket = random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        jobs.push(Job {
            ticket: ticket.clone(),
            client: client.clone(),
            revision,
            request: request.clone(),
            created: Instant::now(),
            control: Arc::new(Control::default()),
            state: "awaiting_approval",
            output: None,
        });
        Ok(job_data(&ticket, "awaiting_approval", None))
    }
    pub(super) fn text_result(
        &self,
        client: &Client,
        ticket: &str,
        active: &str,
        revision: u64,
        cancel: bool,
    ) -> std::result::Result<Data, Code> {
        let mut jobs = self.pending.lock().map_err(|_| Code::BackendUnavailable)?;
        prune(&mut jobs);
        let index = jobs
            .iter()
            .position(|j| {
                j.ticket == ticket
                    && j.client == *client
                    && j.revision == revision
                    && j.request.profile_id == active
            })
            .ok_or(Code::RequestExpired)?;
        if cancel {
            jobs[index].control.cancel();
            jobs.remove(index);
            return Ok(job_data(ticket, "cancelled", Some(Code::RequestRejected)));
        }
        // Completed results are delivered once; a reconnect cannot replay plaintext.
        if jobs[index].output.is_some() {
            return Ok(jobs.remove(index).output.take().unwrap());
        }
        Ok(job_data(ticket, jobs[index].state, None))
    }
    pub(super) fn resolve_text(
        &self,
        ticket: &str,
        approve: bool,
        password: Zeroizing<String>,
    ) -> Result<()> {
        if !wire::valid_ticket(ticket) || password.len() > 4096 {
            return Err(invalid("browser approval input"));
        }
        let (request, client, revision, control) = {
            let mut jobs = self
                .pending
                .lock()
                .map_err(|_| invalid("browser requests"))?;
            prune(&mut jobs);
            let job = jobs
                .iter_mut()
                .find(|j| j.ticket == ticket && j.state == "awaiting_approval")
                .ok_or_else(|| invalid("browser request expired"))?;
            if !approve {
                job.state = "rejected";
                job.output = Some(job_data(ticket, "rejected", Some(Code::RequestRejected)));
                job.request.text.zeroize();
                job.request.signature.zeroize();
                return Ok(());
            }
            job.state = "running";
            self.running.fetch_add(1, Ordering::AcqRel);
            (
                job.request.clone(),
                job.client.clone(),
                job.revision,
                job.control.clone(),
            )
        };
        let _running = Running(&self.running);
        let result = (|| -> std::result::Result<Data, Code> {
            let _access = self.profiles.access.try_lock().map_err(|_| Code::Busy)?;
            let metadata = self
                .profiles
                .metadata()
                .map_err(|_| Code::BackendUnavailable)?;
            if metadata["active_id"] != request.profile_id {
                return Err(Code::ProfileNotActive);
            }
            self.check_text_policy(&client, &request.profile_id, revision)?;
            let store = self
                .profiles
                .active()
                .map_err(|_| Code::BackendUnavailable)?;
            store
                .expire_application()
                .map_err(|_| Code::BackendUnavailable)?;
            if store
                .application_locked()
                .map_err(|_| Code::BackendUnavailable)?
            {
                return Err(Code::VaultLocked);
            }
            if self.extensions.running() || self.jobs.current().is_some_and(|j| !j.state.finished())
            {
                return Err(Code::Busy);
            }
            let _operation = store.operations.try_lock().map_err(|_| Code::Busy)?;
            let keys = public_keys(&store, request.engine).map_err(|_| Code::BackendUnavailable)?;
            for recipient in &request.recipients {
                if !keys.iter().any(|k| {
                    k.fingerprint.eq_ignore_ascii_case(recipient)
                        && k.usable
                        && k.can_encrypt
                        && !k.expired
                        && !k.revoked
                }) {
                    return Err(Code::CryptoFailed);
                }
            }
            if !request.identity.is_empty()
                && !keys.iter().any(|k| {
                    k.fingerprint.eq_ignore_ascii_case(&request.identity)
                        && k.usable
                        && k.has_private_key
                        && !k.expired
                        && !k.revoked
                        && (if request.action == TextAction::Decrypt {
                            k.can_encrypt
                        } else {
                            k.can_sign
                        })
                })
            {
                return Err(Code::CryptoFailed);
            }
            let mut output =
                operate(&store, &request, &password, &control).map_err(|_| Code::CryptoFailed)?;
            // Authorization, vault expiry and cancellation are checked again before release.
            store
                .expire_application()
                .map_err(|_| Code::BackendUnavailable)?;
            if store
                .application_locked()
                .map_err(|_| Code::BackendUnavailable)?
            {
                return Err(Code::VaultLocked);
            }
            self.check_text_policy(&client, &request.profile_id, revision)?;
            if control.cancelled() {
                return Err(Code::RequestRejected);
            }
            if let Data::TextJob { ticket: out, .. } = &mut output {
                *out = ticket.into();
            }
            Ok(output)
        })();
        let mut jobs = self
            .pending
            .lock()
            .map_err(|_| invalid("browser requests"))?;
        prune(&mut jobs);
        if let Some(job) = jobs.iter_mut().find(|j| j.ticket == ticket) {
            job.state = "done";
            job.request.text.zeroize();
            job.request.signature.zeroize();
            job.output = Some(result.unwrap_or_else(|code| job_data(ticket, "failed", Some(code))));
        }
        Ok(())
    }
    fn check_text_policy(
        &self,
        client: &Client,
        profile: &str,
        revision: u64,
    ) -> std::result::Result<(), Code> {
        let state = self.state.lock().map_err(|_| Code::BackendUnavailable)?;
        if self.stopped.load(Ordering::Acquire)
            || state.policy.revision != revision
            || !state.policy.permits(client, profile)
        {
            return Err(Code::ClientNotAuthorized);
        }
        Ok(())
    }
}
fn job_data(ticket: &str, state: &str, error: Option<Code>) -> Data {
    Data::TextJob {
        ticket: ticket.into(),
        state: state.into(),
        text: None,
        signature: None,
        verified: None,
        signers: vec![],
        error,
    }
}
fn operate(
    store: &super::super::Store,
    request: &TextRequest,
    password: &str,
    control: &Control,
) -> Result<Data> {
    control.check()?;
    let (data, verified, signers) = match request.engine {
        Engine::Gnupg => {
            use azrem_core::files::Action;
            let action = match request.action {
                TextAction::Encrypt => Action::Encrypt,
                TextAction::EncryptSign => Action::EncryptSign,
                TextAction::Sign => Action::Sign,
                TextAction::Decrypt => Action::Decrypt,
                TextAction::Verify => Action::Verify,
            };
            let result = store.gpg()?.browser_text(
                BrowserText {
                    action,
                    input: request.text.as_bytes(),
                    signature: request.signature.as_bytes(),
                    recipients: &request.recipients,
                    identity: &request.identity,
                    expected: &request.expected,
                    password,
                },
                control,
            )?;
            let verified =
                (!result.report.signatures.is_empty()).then_some(result.report.all_valid);
            let signers = result
                .report
                .signatures
                .iter()
                .filter_map(|s| {
                    s.primary_fingerprint
                        .clone()
                        .or_else(|| s.fingerprint.clone())
                })
                .take(32)
                .collect();
            (result.data, verified, signers)
        }
        Engine::Rpgp => {
            let native = rpgp::Rpgp::new(store.root.join("rpgp"))?;
            let action = match request.action {
                TextAction::Encrypt => rpgp::Action::Encrypt,
                TextAction::EncryptSign => rpgp::Action::EncryptSign,
                TextAction::Sign => rpgp::Action::Sign,
                TextAction::Decrypt => rpgp::Action::DecryptVerify,
                TextAction::Verify => rpgp::Action::Verify,
            };
            let run = |action| {
                native.operate(rpgp::Operation {
                    action,
                    input: request.text.as_bytes(),
                    signature: request.signature.as_bytes(),
                    recipients: &request.recipients,
                    private_key: &request.identity,
                    expected: &request.expected,
                    password: Some(password),
                    armor: true,
                    require_pq: request.require_pq,
                })
            };
            let mut result = run(action)?;
            let verified = if let Some(report) = &result.verification {
                if request.action == TextAction::Decrypt
                    && report.signatures.is_empty()
                    && request.expected.is_empty()
                {
                    result = run(rpgp::Action::Decrypt)?;
                    None
                } else if !report.all_valid {
                    return Err(invalid("browser signature verification failed"));
                } else {
                    Some(true)
                }
            } else {
                None
            };
            let signers = result
                .verification
                .as_ref()
                .map(|r| {
                    r.signatures
                        .iter()
                        .filter_map(|s| {
                            s.primary_fingerprint
                                .clone()
                                .or_else(|| s.fingerprint.clone())
                        })
                        .take(32)
                        .collect()
                })
                .unwrap_or_default();
            (result.data, verified, signers)
        }
    };
    control.check()?;
    if data.len() > 262144 {
        return Err(invalid("browser output limit"));
    }
    let output = String::from_utf8(data.to_vec())
        .map_err(|_| invalid("browser output must be UTF-8 text"))?;
    Ok(Data::TextJob {
        ticket: String::new(),
        state: "done".into(),
        text: if request.action == TextAction::Sign {
            None
        } else if request.action == TextAction::Verify {
            Some(request.text.clone())
        } else {
            Some(output.clone())
        },
        signature: if request.action == TextAction::Sign {
            Some(output)
        } else {
            None
        },
        verified,
        signers,
        error: None,
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{authorize, client, fixture};
    use super::*;
    #[test]
    fn expired_or_locked_requests_cannot_be_approved_or_release_content() {
        let (_root, bridge) = fixture();
        authorize(&bridge, "default", 0);
        let request = TextRequest {
            profile_id: "default".into(),
            engine: Engine::Gnupg,
            action: TextAction::Encrypt,
            origin: "https://example.invalid".into(),
            text: "ephemeral browser input".into(),
            signature: String::new(),
            recipients: vec!["A".repeat(40)],
            identity: String::new(),
            expected: String::new(),
            require_pq: false,
        };
        bridge.propose_text(&client(), &request, 1).unwrap();
        let ticket = {
            let mut jobs = bridge.pending.lock().unwrap();
            jobs[0].created = Instant::now() - Duration::from_secs(181);
            jobs[0].ticket.clone()
        };
        assert!(bridge
            .handle(Request::ResolveText {
                ticket,
                approve: true,
                password: String::new()
            })
            .is_err());
        assert!(bridge.pending.lock().unwrap().is_empty());
        bridge.propose_text(&client(), &request, 1).unwrap();
        let store = bridge.profiles.active().unwrap();
        store.application(serde_json::from_value(json!({"op":"create","password":"browser fixture vault phrase","preferences":azrem_core::application::Preferences::default(),"session":null,"expected_revision":0})).unwrap()).unwrap();
        store
            .application(serde_json::from_value(json!({"op":"lock"})).unwrap())
            .unwrap();
        assert!(bridge
            .pending_snapshot()
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty());
        assert!(bridge.pending.lock().unwrap().is_empty());
        bridge.shutdown();
    }
}
