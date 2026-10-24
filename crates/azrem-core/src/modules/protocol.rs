use super::*;
use std::{
    cell::RefCell,
    io::{Read, Write},
    rc::Rc,
    time::Duration,
};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub id: u64,
    pub text: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKey {
    pub fingerprint: String,
    pub user_ids: Vec<String>,
    pub algorithm: String,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub profile_id: String,
    pub profile_name: String,
    pub document: Option<Document>,
    pub selection: Vec<PublicKey>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub profile_id: String,
    pub document_id: u64,
    pub input_sha256: String,
}
pub(super) struct Prepared {
    wire: Value,
    target: Option<Target>,
}
impl Context {
    pub(super) fn filtered(self, action: &Action) -> Result<Prepared> {
        if !identifier(&self.profile_id, 128)
            || !text(&self.profile_name, 160)
            || self
                .document
                .as_ref()
                .is_some_and(|d| !text(&d.text, MAX_CONTEXT))
            || self.selection.len() > 128
            || self.selection.iter().any(|k| {
                !identifier(&k.fingerprint, 128)
                    || !text(&k.algorithm, 120)
                    || k.user_ids.len() > 32
                    || k.user_ids.iter().any(|s| !text(s, 1024))
            })
        {
            return Err(failure("invalid_context"));
        }
        if action.context == ActionContext::Document && self.document.is_none()
            || action.context == ActionContext::Keys && self.selection.is_empty()
        {
            return Err(failure("missing_context"));
        }
        let target = self
            .document
            .as_ref()
            .filter(|_| action.context == ActionContext::Document)
            .map(|d| Target {
                profile_id: self.profile_id.clone(),
                document_id: d.id,
                input_sha256: format!("{:x}", Sha256::digest(d.text.as_bytes())),
            });
        let mut wire = Map::new();
        if action.requires.contains(&Capability::DocumentRead) {
            let doc = self.document.ok_or_else(|| failure("missing_document"))?;
            wire.insert("document".into(), serde_json::to_value(doc)?);
        }
        if action.requires.contains(&Capability::SelectionPublic) {
            wire.insert("selection".into(), serde_json::to_value(self.selection)?);
        }
        if action.requires.contains(&Capability::ProfileInfo) {
            wire.insert(
                "profile".into(),
                serde_json::json!({"id":self.profile_id,"name":self.profile_name}),
            );
        }
        Ok(Prepared {
            wire: wire.into(),
            target,
        })
    }
}
#[derive(Clone, Deserialize, Serialize)]
pub struct RunResult {
    pub output: Output,
    pub target: Option<Target>,
}
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Event {
    Hello {
        api_version: u32,
        module_id: String,
        version: String,
        actions: Vec<String>,
    },
    Progress {
        request_id: String,
        phase: String,
        done: u64,
        total: u64,
    },
    Result {
        request_id: String,
        output: Output,
    },
    Error {
        request_id: String,
        code: String,
    },
}
struct State<'a> {
    entry: &'a Entry,
    action: Option<&'a Action>,
    control: &'a Control,
    hello: bool,
    result: Option<Output>,
    error: Option<String>,
    events: usize,
    last: Option<(String, u64, u64)>,
}
impl State<'_> {
    fn event(&mut self, line: &[u8]) -> Result<()> {
        self.events += 1;
        if self.events > 4096 || self.result.is_some() || self.error.is_some() {
            return Err(failure("unexpected_event"));
        }
        let event: Event = serde_json::from_slice(line).map_err(|_| failure("malformed_event"))?;
        match event {
            Event::Hello {
                api_version,
                module_id,
                version,
                actions,
            } => {
                let expected: Vec<_> = self
                    .entry
                    .manifest
                    .actions
                    .iter()
                    .map(|a| a.id.as_str())
                    .collect();
                if self.hello
                    || api_version != API_VERSION
                    || module_id != self.entry.manifest.id
                    || version != self.entry.manifest.version
                    || actions.iter().map(String::as_str).collect::<Vec<_>>() != expected
                {
                    return Err(failure("negotiation_failed"));
                }
                self.hello = true;
            }
            Event::Progress {
                request_id,
                phase,
                done,
                total,
            } => {
                if !self.hello
                    || self.action.is_none()
                    || request_id != "invoke"
                    || !identifier(&phase, 48)
                    || total == 0
                    || total > 1_000_000_000_000
                    || done > total
                    || self
                        .last
                        .as_ref()
                        .is_some_and(|(p, d, t)| p == &phase && (total != *t || done < *d))
                {
                    return Err(failure("invalid_progress"));
                }
                self.control
                    .module_progress(&format!("module_{phase}"), done, total);
                self.last = Some((phase, done, total));
            }
            Event::Result { request_id, output } => {
                let action = self
                    .action
                    .filter(|_| self.hello && request_id == "invoke")
                    .ok_or_else(|| failure("unexpected_result"))?;
                output.validate(action)?;
                self.result = Some(output);
            }
            Event::Error { request_id, code } => {
                if !self.hello
                    || self.action.is_none()
                    || request_id != "invoke"
                    || !identifier(&code, 64)
                {
                    return Err(failure("invalid_error"));
                }
                self.error = Some(code);
            }
        }
        Ok(())
    }
}
struct Input<'a> {
    state: Rc<RefCell<State<'a>>>,
    hello: std::io::Cursor<Vec<u8>>,
    invoke: std::io::Cursor<Vec<u8>>,
}
impl Read for Input<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.hello.position() < (self.hello.get_ref().len() as u64) {
            return self.hello.read(buffer);
        }
        if self.invoke.get_ref().is_empty() {
            return Ok(0);
        }
        if !self.state.borrow().hello {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        self.invoke.read(buffer)
    }
}
struct Events<'a> {
    state: Rc<RefCell<State<'a>>>,
    pending: Vec<u8>,
}
impl Write for Events<'_> {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        for part in buffer.split_inclusive(|b| *b == b'\n') {
            if self.pending.len() + part.len() > 2 * 1024 * 1024 {
                return Err(std::io::Error::other("module API: event_limit"));
            }
            self.pending.extend_from_slice(part);
            if self.pending.last() == Some(&b'\n') {
                let line = &self.pending[..self.pending.len() - 1];
                self.state
                    .borrow_mut()
                    .event(line)
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                self.pending.clear();
            }
        }
        Ok(buffer.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn line(value: Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&value)?;
    bytes.push(b'\n');
    Ok(bytes)
}
pub(super) fn execute(
    entry: &Entry,
    invocation: Option<(&Action, Map<String, Value>, Prepared)>,
    control: &Control,
) -> Result<Option<RunResult>> {
    entry.verify()?;
    control.check()?;
    control.stage("module_negotiation");
    let hello = line(
        serde_json::json!({"type":"hello","api_versions":[API_VERSION],"module_id":entry.manifest.id}),
    )?;
    let (action, invoke, target) = match invocation {
        Some((action, parameters, context)) => (
            Some(action),
            line(
                serde_json::json!({"type":"invoke","request_id":"invoke","api_version":API_VERSION,"action":action.id,"parameters":parameters,"context":context.wire}),
            )?,
            context.target,
        ),
        None => (None, vec![], None),
    };
    if invoke.len() > MAX_CONTEXT + 128 * 1024 {
        return Err(Error::TooLarge);
    }
    let total = (hello.len() + invoke.len()) as u64;
    let state = Rc::new(RefCell::new(State {
        entry,
        action,
        control,
        hello: false,
        result: None,
        error: None,
        events: 0,
        last: None,
    }));
    let mut input = Input {
        state: state.clone(),
        hello: std::io::Cursor::new(hello),
        invoke: std::io::Cursor::new(invoke),
    };
    let mut output = Events {
        state: state.clone(),
        pending: vec![],
    };
    let work = tempfile::tempdir()?;
    let network = action.is_some_and(|a| a.requires.contains(&Capability::Network))
        && entry.grants.contains(&Capability::Network);
    let command = super::sandbox::command(entry, work.path(), network)?;
    let started = std::time::Instant::now();
    super::super::extensions::supervisor::pump(
        command,
        &mut input,
        &mut output,
        total,
        8 * 1024 * 1024,
        Duration::from_secs(if action.is_some() {
            entry.timeout_seconds
        } else {
            5
        }),
        &|| {
            control.check()?;
            if !state.borrow().hello && started.elapsed() > Duration::from_secs(5) {
                return Err(failure("negotiation_timeout"));
            }
            Ok(())
        },
        &mut |_, _| {},
    )?;
    if !output.pending.is_empty() {
        return Err(failure("unterminated_event"));
    }
    let mut state = state.borrow_mut();
    if !state.hello {
        return Err(failure("missing_hello"));
    }
    if let Some(code) = state.error.take() {
        return Err(failure(&format!("remote_error:{code}")));
    }
    match (action, state.result.take()) {
        (None, None) => Ok(None),
        (Some(_), Some(output)) => Ok(Some(RunResult { output, target })),
        _ => Err(failure("missing_result")),
    }
}
