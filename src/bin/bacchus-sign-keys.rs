use base64::{engine::general_purpose::STANDARD, Engine as _};
use clap::Parser;
use ed25519_dalek::SigningKey;
use log::{error, info};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use zeroize::Zeroizing;

#[derive(Debug, Parser)]
#[command(version, about)]
enum Command {
    Generate(GenerateOptions),
    Pubkey(PubkeyOptions),
}

#[derive(Debug, Parser)]
/// Generate a keypair.
struct GenerateOptions {
    #[arg(short = 'f', long)]
    /// Overwrite if keypair already exists
    overwrite: bool,
    #[arg(value_name = "PATH", default_value = "/etc/bacchus/keypair")]
    /// Directory to write keypair into
    path: PathBuf,
}

#[derive(Debug, Parser)]
/// Print base64 encoded public key.
struct PubkeyOptions {
    #[arg(value_name = "PATH", default_value = "/etc/bacchus/keypair")]
    /// Directory to read public key from
    path: PathBuf,
}

#[derive(Debug, thiserror::Error)]
enum Error {
    #[error("getrandom error: {0}")]
    Getrandom(#[from] #[source] getrandom::Error),
    #[error("Failed to open keypair: {0}")]
    Keypair(#[source] std::io::Error),
    #[error("I/O error: {0}")]
    Io(#[from] #[source] std::io::Error),
}

fn generate(options: GenerateOptions) -> Result<(), Error> {
    let GenerateOptions { overwrite, path } = options;

    info!("Generating keypair");
    let signing_key = {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed)?;
        SigningKey::from_bytes(&seed)
    };
    let keypair = Zeroizing::new(signing_key.to_keypair_bytes());

    info!("Writing keypair to {}", path.to_string_lossy());

    let mut open_options = OpenOptions::new();
    open_options
        .write(true)
        .create(true)
        .truncate(true)
        .create_new(!overwrite);

    let secret_key_path = path.join("tweetnacl");
    let public_key_path = path.join("tweetnacl.pub");

    std::fs::create_dir_all(path).map_err(Error::Keypair)?;

    let mut secret_key = open_options
        .mode(0o600)
        .open(secret_key_path)
        .map_err(Error::Keypair)?;
    secret_key.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    secret_key.write_all(&*keypair)?;
    secret_key.sync_all()?;

    let mut public_key = open_options
        .mode(0o644)
        .open(public_key_path)
        .map_err(Error::Keypair)?;
    public_key.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    public_key.write_all(signing_key.verifying_key().as_bytes())?;
    public_key.sync_all()?;

    Ok(())
}

fn pubkey(options: PubkeyOptions) -> Result<(), Error> {
    let PubkeyOptions { path } = options;

    let public_key_path = path.join("tweetnacl.pub");
    info!("Opening public key {}", public_key_path.to_string_lossy());

    let mut pk = [0u8; 32];
    let mut public_key = File::open(public_key_path).map_err(Error::Keypair)?;
    public_key.read_exact(&mut pk)?;
    println!("{}", STANDARD.encode(pk));

    Ok(())
}

fn main() {
    env_logger::init();

    let command = Command::parse();
    let result = match command {
        Command::Generate(opts) => generate(opts),
        Command::Pubkey(opts) => pubkey(opts),
    };

    if let Err(e) = result {
        error!("{}", e);
        std::process::exit(1);
    }
}
