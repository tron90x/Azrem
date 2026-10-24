use super::invalid;
use crate::Result;
use serde::Serialize;
use std::{
    io::{Read, Write},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone, Default, Serialize)]
pub struct Progress {
    pub stage: String,
    pub input_bytes: usize,
    pub sent_bytes: usize,
    pub output_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub units_done: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub units_total: Option<u64>,
    pub elapsed_ms: u64,
}
pub struct Control {
    cancelled: AtomicBool,
    committed: AtomicBool,
    publication: Mutex<()>,
    progress: Mutex<Progress>,
    started: Instant,
}
impl Default for Control {
    fn default() -> Self {
        Self {
            cancelled: AtomicBool::new(false),
            committed: AtomicBool::new(false),
            publication: Mutex::new(()),
            progress: Mutex::new(Progress::default()),
            started: Instant::now(),
        }
    }
}
impl Control {
    pub fn cancel(&self) -> bool {
        let Ok(_guard) = self.publication.lock() else {
            return false;
        };
        if self.committed.load(Ordering::SeqCst) {
            return false;
        }
        self.cancelled.store(true, Ordering::SeqCst);
        true
    }
    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
    pub fn check(&self) -> Result<()> {
        if self.cancelled() {
            Err(invalid("cancelled"))
        } else {
            Ok(())
        }
    }
    pub fn commit<T>(&self, action: impl FnOnce() -> Result<T>) -> Result<T> {
        let _guard = self
            .publication
            .lock()
            .map_err(|_| invalid("publication lock"))?;
        self.check()?;
        let value = action()?;
        self.committed.store(true, Ordering::SeqCst);
        Ok(value)
    }
    pub fn stage(&self, stage: &str) {
        if let Ok(mut progress) = self.progress.lock() {
            progress.stage = stage.into();
        }
    }
    pub(crate) fn module_progress(&self, phase: &str, done: u64, total: u64) {
        if let Ok(mut p) = self.progress.lock() {
            p.stage = phase.into();
            p.units_done = Some(done);
            p.units_total = Some(total);
        }
    }
    pub fn progress(&self) -> Progress {
        let mut value = self.progress.lock().map(|p| p.clone()).unwrap_or_default();
        value.elapsed_ms = self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        value
    }
    fn bytes(&self, input: usize, sent: usize, output: usize) {
        if let Ok(mut value) = self.progress.lock() {
            value.input_bytes = input;
            value.sent_bytes = sent;
            value.output_bytes = output;
        }
    }
}
struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            libc::kill(-(self.0.id() as i32), libc::SIGKILL);
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[cfg(unix)]
fn nonblocking(pipe: &impl std::os::fd::AsRawFd) -> Result<()> {
    let fd = pipe.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

pub(crate) fn run(
    command: Command,
    input: &[u8],
    limit: usize,
    timeout: Duration,
    control: &Control,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::new());
    let mut reader = std::io::Cursor::new(input);
    pump(
        command,
        &mut reader,
        &mut *data,
        input.len() as u64,
        limit as u64,
        timeout,
        &|| control.check(),
        &mut |sent, output| control.bytes(input.len(), sent as usize, output as usize),
    )?;
    Ok(data)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pump(
    mut command: Command,
    input: &mut dyn Read,
    output: &mut dyn Write,
    total: u64,
    limit: u64,
    timeout: Duration,
    check: &dyn Fn() -> Result<()>,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<u64> {
    #[cfg(not(unix))]
    {
        let _ = (
            &mut command,
            input,
            output,
            total,
            limit,
            timeout,
            check,
            progress,
        );
        Err(invalid("process supervision requires Unix"))
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        check()?;
        command.process_group(0);
        let mut process = Process(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?,
        );
        let mut stdin = Some(process.0.stdin.take().ok_or_else(|| invalid("stdin"))?);
        let mut stdout = process.0.stdout.take().ok_or_else(|| invalid("stdout"))?;
        let mut stderr = process.0.stderr.take().ok_or_else(|| invalid("stderr"))?;
        nonblocking(stdin.as_ref().unwrap())?;
        nonblocking(&stdout)?;
        nonblocking(&stderr)?;
        let start = Instant::now();
        let mut announced = Instant::now();
        let mut incoming = Zeroizing::new([0; 65536]);
        let mut buffer = Zeroizing::new([0; 65536]);
        let (mut begin, mut end, mut eof) = (0, 0, false);
        let (mut sent, mut received, mut errors) = (0u64, 0u64, 0usize);
        let (mut output_eof, mut error_eof) = (false, false);
        let mut ended = None;
        progress(0, 0);
        let status = loop {
            check()?;
            if start.elapsed() >= timeout {
                return Err(invalid("timeout"));
            }
            let mut moved = false;
            if begin == end && !eof && stdin.is_some() {
                match input.read(&mut *incoming) {
                    Ok(n) => {
                        end = n;
                        eof = n == 0;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => end = 0,
                    Err(e) => return Err(e.into()),
                }
                begin = 0;
            }
            if begin == end && eof {
                stdin = None;
            }
            if let Some(pipe) = stdin.as_mut() {
                match pipe.write(&incoming[begin..end]) {
                    Ok(count) => {
                        begin += count;
                        sent = sent
                            .checked_add(count as u64)
                            .ok_or_else(|| invalid("input byte overflow"))?;
                        moved |= count > 0;
                        if sent > total {
                            return Err(invalid("input changed while streaming"));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => stdin = None,
                    Err(e) => return Err(e.into()),
                }
            }
            for _ in 0..8 {
                match stdout.read(&mut *buffer) {
                    Ok(0) => {
                        output_eof = true;
                        break;
                    }
                    Ok(count) => {
                        received = received
                            .checked_add(count as u64)
                            .ok_or_else(|| invalid("output byte overflow"))?;
                        if received > limit {
                            return Err(crate::Error::TooLarge);
                        }
                        output.write_all(&buffer[..count])?;
                        moved = true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.into()),
                }
            }
            for _ in 0..4 {
                match stderr.read(&mut *buffer) {
                    Ok(0) => {
                        error_eof = true;
                        break;
                    }
                    Ok(count) => {
                        errors = errors.saturating_add(count);
                        moved = true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => return Err(e.into()),
                }
            }
            if errors > 1024 * 1024 {
                return Err(invalid("diagnostic output limit"));
            }
            if announced.elapsed() >= Duration::from_millis(100) {
                progress(sent, received);
                announced = Instant::now();
            }
            if ended.is_none() {
                if let Some(status) = process.0.try_wait()? {
                    unsafe {
                        libc::kill(-(process.0.id() as i32), libc::SIGKILL);
                    }
                    ended = Some((status, Instant::now()));
                }
            }
            if let Some((status, time)) = ended {
                if output_eof && error_eof {
                    break status;
                }
                if time.elapsed() > Duration::from_millis(100) {
                    return Err(invalid("descendants retained output pipes"));
                }
            }
            if moved {
                std::thread::yield_now();
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        };
        progress(sent, received);
        if !status.success() {
            return Err(invalid(&format!(
                "exit code {} (provider diagnostics omitted)",
                status.code().map_or("signal".into(), |n| n.to_string())
            )));
        }
        if sent != total || !eof {
            return Err(invalid("incomplete input"));
        }
        check()?;
        Ok(received)
    }
}
