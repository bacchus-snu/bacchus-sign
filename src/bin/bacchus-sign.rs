use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use libsystemd::daemon::{notify as sd_notify, NotifyState};
use listenfd::ListenFd;
use log::{debug, error, info};
use std::io::{self, Read};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;
use zeroize::Zeroizing;

const MAX_CONNECTIONS: usize = 128;
const MAX_REQUEST_BYTES: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const TIMESTAMP_BYTES: usize = 20;

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("systemd error")]
    Systemd(#[from] libsystemd::errors::SdError),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("Failed to load keypair {}: {error}", .path.to_string_lossy())]
    Keypair {
        path: PathBuf,
        #[source]
        error: io::Error,
    },
    #[error("The Ed25519 public key does not match the keypair")]
    InvalidKeypair,
    #[error("cannot find listen socket, run with systemd socket activation")]
    ListenSocketNotFound,
}

async fn run(listener: StdUnixListener) -> Result<(), Error> {
    let keypath = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/etc/bacchus/keypair/tweetnacl"));
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    sd_notify(false, &[NotifyState::Status(String::from("Loading keys"))])?;
    let key = {
        let mut keypair = Zeroizing::new([0u8; 64]);
        std::fs::File::open(&keypath)
            .and_then(|mut file| file.read_exact(&mut *keypair))
            .map_err(|error| Error::Keypair { path: keypath, error })?;
        Arc::new(SigningKey::from_keypair_bytes(&keypair).map_err(|_| Error::InvalidKeypair)?)
    };

    listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(listener)?;
    sd_notify(
        false,
        &[
            NotifyState::Ready,
            NotifyState::Status(String::from("Listening for connections")),
        ],
    )?;
    info!("Start accepting connections");

    let mut workers = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = sigterm.recv() => break,
            result = workers.join_next(), if !workers.is_empty() => {
                match result {
                    Some(Ok(Err(error))) => debug!("Signing request failed: {error}"),
                    Some(Err(error)) => error!("Signing worker failed: {error}"),
                    _ => {}
                }
            }
            result = listener.accept(), if workers.len() < MAX_CONNECTIONS => {
                let (connection, _) = result?;
                let key = Arc::clone(&key);
                workers.spawn(async move {
                    tokio::time::timeout(REQUEST_TIMEOUT, sign_request(connection, &key)).await?
                });
            }
        }
    }

    sd_notify(
        false,
        &[
            NotifyState::Stopping,
            NotifyState::Status(String::from("Terminating")),
        ],
    )?;
    workers.shutdown().await;
    info!("SIGTERM received, terminating");
    Ok(())
}

async fn sign_request(mut connection: UnixStream, key: &SigningKey) -> io::Result<()> {
    // Reserve space for the decimal u64 timestamp before reading the request.
    let mut message = Zeroizing::new(vec![0; TIMESTAMP_BYTES + MAX_REQUEST_BYTES + 1]);
    let mut end = TIMESTAMP_BYTES;
    while end < message.len() {
        let count = connection.read(&mut message[end..]).await?;
        if count == 0 {
            break;
        }
        end += count;
    }
    if end - TIMESTAMP_BYTES > MAX_REQUEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Signing request exceeds size limit",
        ));
    }

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs()
        .to_string();
    let start = TIMESTAMP_BYTES - timestamp.len();
    message[start..TIMESTAMP_BYTES].copy_from_slice(timestamp.as_bytes());
    let signature = key.sign(&message[start..end]);
    drop(message);

    let mut reply = STANDARD.encode(key.verifying_key().as_bytes());
    reply.push('\n');
    reply.push_str(&timestamp);
    reply.push('\n');
    STANDARD.encode_string(signature.to_bytes(), &mut reply);
    reply.push('\n');
    connection.write_all(reply.as_bytes()).await?;
    connection.shutdown().await
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    sd_notify(false, &[NotifyState::Status(String::from("Setting up syslog"))])?;
    let formatter = syslog::Formatter3164 {
        facility: syslog::Facility::LOG_USER,
        hostname: None,
        process: String::from("bacchus-sign"),
        pid: 0,
    };
    let logger = syslog::unix(formatter)?;
    log::set_boxed_logger(Box::new(syslog::BasicLogger::new(logger)))?;
    log::set_max_level(log::LevelFilter::Info);

    let mut sockets = ListenFd::from_env();
    let listener = (0..sockets.len())
        .find_map(|index| sockets.take_unix_listener(index).ok().flatten())
        .ok_or(Error::ListenSocketNotFound)?;
    let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    if let Err(error) = runtime.block_on(run(listener)) {
        error!("Main loop exited unsuccessfully: {error}. Details: {error:?}");
        let errno = match &error {
            Error::Io(error) | Error::Keypair { error, .. } => error.raw_os_error(),
            Error::ListenSocketNotFound => Some(2),
            Error::Systemd(_) | Error::InvalidKeypair => None,
        };
        if let Some(errno) = errno {
            sd_notify(false, &[NotifyState::Errno(errno as u8)])?;
        }
        sd_notify(false, &[NotifyState::Status(error.to_string())])?;
        return Err(error.into());
    }

    sd_notify(false, &[NotifyState::Status(String::from("Terminated"))])?;
    Ok(())
}
