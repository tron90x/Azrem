use crate::*;
use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    io::Read,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub kind: String,
    pub api_version: u32,
    pub socket: PathBuf,
    pub token: String,
}
impl Drop for Endpoint {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}
impl Endpoint {
    pub fn validate(&self) -> Result<()> {
        if self.kind != "azrem-browser-endpoint"
            || self.api_version != API_VERSION
            || !self.socket.is_absolute()
            || self.token.len() != 64
            || !self.token.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Configuration);
        }
        Ok(())
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    token: String,
    client: Client,
    request: Request,
}
impl Drop for Envelope {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}
type Handler = Arc<dyn Fn(&Client, &Request) -> Reply + Send + Sync>;
fn owned_directory(path: &Path) -> Result<()> {
    let m = path.symlink_metadata()?;
    if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.permissions().mode() & 0o077 != 0 {
        return Err(Error::Permissions);
    }
    Ok(())
}
fn same_user(stream: &UnixStream) -> bool {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut len,
        ) == 0
            && credentials.uid == libc::geteuid()
    }
}
fn connect_until(path: &Path, deadline: Instant) -> Result<UnixStream> {
    use std::os::{fd::FromRawFd, unix::ffi::OsStrExt};
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
        return Err(Error::Configuration);
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in address.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            0,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    loop {
        if Instant::now() >= deadline {
            return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
        }
        let length = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
            as libc::socklen_t;
        let result =
            unsafe { libc::connect(fd, (&address as *const libc::sockaddr_un).cast(), length) };
        if result == 0 {
            break;
        }
        let error = std::io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EISCONN) => break,
            Some(libc::EAGAIN) => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Some(libc::EINPROGRESS) | Some(libc::EALREADY) => {
                let mut p = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let left = deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(i32::MAX as u128) as i32;
                let ready = unsafe { libc::poll(&mut p, 1, left) };
                if ready <= 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::TimedOut).into());
                }
                if let Some(e) = stream.take_error()? {
                    return Err(e.into());
                }
                break;
            }
            _ => return Err(error.into()),
        }
    }
    stream.set_nonblocking(false)?;
    Ok(stream)
}
fn read_exact_until(stream: &mut UnixStream, buffer: &mut [u8], deadline: Instant) -> Result<()> {
    let mut position = 0;
    while position < buffer.len() {
        let left = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::TimedOut))?;
        stream.set_read_timeout(Some(left))?;
        match stream.read(&mut buffer[position..]) {
            Ok(0) => return Err(Error::Frame),
            Ok(n) => position += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
fn read_until<T: DeserializeOwned>(
    stream: &mut UnixStream,
    maximum: usize,
    deadline: Instant,
) -> Result<T> {
    let mut header = [0; 4];
    read_exact_until(stream, &mut header, deadline)?;
    let size = u32::from_ne_bytes(header) as usize;
    if size == 0 {
        return Err(Error::Frame);
    }
    if size > maximum {
        return Err(Error::TooLarge);
    }
    let mut data = vec![0; size];
    read_exact_until(stream, &mut data, deadline)?;
    Ok(serde_json::from_slice(&data)?)
}
fn handle(mut stream: UnixStream, token: &str, handler: &Handler, stop: &AtomicBool) {
    if !same_user(&stream) {
        return;
    }
    let mut response = (|| -> Result<Reply> {
        let envelope: Envelope = read_until(
            &mut stream,
            MAX_REQUEST + 1024,
            Instant::now() + Duration::from_secs(5),
        )?;
        if stop.load(Ordering::Acquire) {
            return Ok(Reply::failure(
                Some(&envelope.request),
                Code::BridgeUnavailable,
            ));
        }
        if envelope.token.len() != token.len()
            || !bool::from(envelope.token.as_bytes().ct_eq(token.as_bytes()))
        {
            return Ok(Reply::failure(
                Some(&envelope.request),
                Code::InvalidCredentials,
            ));
        }
        if envelope.client.validate().is_err() {
            return Ok(Reply::failure(
                Some(&envelope.request),
                Code::ClientNotAuthorized,
            ));
        }
        if let Err(code) = envelope.request.validate() {
            return Ok(Reply::failure(Some(&envelope.request), code));
        }
        Ok(handler(&envelope.client, &envelope.request))
    })()
    .unwrap_or_else(|_| Reply::failure(None, Code::InvalidRequest));
    if stop.load(Ordering::Acquire) {
        response = Reply::failure(None, Code::BridgeUnavailable);
    }
    if stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .is_err()
    {
        return;
    }
    if matches!(
        write_frame(&mut stream, &response, MAX_RESPONSE),
        Err(Error::TooLarge)
    ) {
        let _ = write_frame(
            &mut stream,
            &Reply::failure(None, Code::ResponseTooLarge),
            MAX_RESPONSE,
        );
    }
}
/// Socket lifetime belongs to the running application, not the browser host.
/// No discovery file is published until the desktop explicitly enables access.
pub struct Server {
    endpoint: Endpoint,
    path: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    _directory: tempfile::TempDir,
}
impl Server {
    pub fn start(root: &Path, handler: Handler) -> Result<Self> {
        owned_directory(root)?;
        let parent = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| owned_directory(p).is_ok())
            .unwrap_or_else(std::env::temp_dir);
        let directory = tempfile::Builder::new()
            .prefix("azrem-browser-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)?;
        owned_directory(directory.path())?;
        let socket = directory.path().join("bridge.sock");
        let listener = UnixListener::bind(&socket)?;
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let mut bytes = [0; 32];
        OsRng.fill_bytes(&mut bytes);
        let token = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        bytes.zeroize();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let endpoint = Endpoint {
            kind: "azrem-browser-endpoint".into(),
            api_version: API_VERSION,
            socket,
            token,
        };
        let credentials = endpoint.clone();
        let active = Arc::new(AtomicUsize::new(0));
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if active.load(Ordering::Acquire) >= 4 {
                            drop(stream);
                            continue;
                        }
                        active.fetch_add(1, Ordering::AcqRel);
                        let counter = active.clone();
                        let secret = credentials.clone();
                        let handler = handler.clone();
                        let stop = stopping.clone();
                        std::thread::spawn(move || {
                            struct Count(Arc<AtomicUsize>);
                            impl Drop for Count {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::AcqRel);
                                }
                            }
                            let _count = Count(counter);
                            handle(stream, &secret.token, &handler, &stop);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            endpoint,
            path: root.join(ENDPOINT_FILE),
            stop,
            thread: Some(thread),
            _directory: directory,
        })
    }
    pub fn publish(&self) -> Result<()> {
        self.endpoint.validate()?;
        write_private_json(&self.path, &self.endpoint, 4096)
    }
    pub fn unpublish(&self) -> Result<()> {
        match read_private_json::<Endpoint>(&self.path, 4096) {
            Ok(e)
                if e.socket == self.endpoint.socket
                    && bool::from(e.token.as_bytes().ct_eq(self.endpoint.token.as_bytes())) =>
            {
                std::fs::remove_file(&self.path)?
            }
            Ok(_) => return Err(Error::Permissions),
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(())
    }
    pub fn endpoint_file(&self) -> &Path {
        &self.path
    }
    pub fn shutdown(&mut self) {
        let _ = self.unpublish();
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.shutdown();
    }
}
pub fn forward(endpoint_file: &Path, client: &Client, request: &Request) -> Result<Reply> {
    client.validate()?;
    owned_directory(endpoint_file.parent().ok_or(Error::Configuration)?)?;
    let endpoint: Endpoint = read_private_json(endpoint_file, 4096)?;
    endpoint.validate()?;
    owned_directory(endpoint.socket.parent().ok_or(Error::Configuration)?)?;
    let metadata = endpoint.socket.symlink_metadata()?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Permissions);
    }
    let mut stream = connect_until(&endpoint.socket, Instant::now() + Duration::from_secs(2))?;
    if !same_user(&stream) {
        return Err(Error::Permissions);
    }
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    write_frame(
        &mut stream,
        &Envelope {
            token: endpoint.token.clone(),
            client: client.clone(),
            request: request.clone(),
        },
        MAX_REQUEST + 1024,
    )?;
    let reply: Reply = read_until(
        &mut stream,
        MAX_RESPONSE,
        Instant::now() + Duration::from_secs(8),
    )?;
    if request.validate().is_ok() && !reply.validate(request) {
        return Err(Error::Frame);
    }
    Ok(reply)
}
