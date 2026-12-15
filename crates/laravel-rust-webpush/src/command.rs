use std::{
    fs,
    io::{self, Write},
    path::Path,
};

use laravel::console::{Console, clap, command};
use zeroize::Zeroizing;

use crate::{GeneratedVapidKeys, WebPushConfig, generate_vapid_keys};

const CONFIRM: &str = "Generate and overwrite VAPID keys?";

/// PHP's webpush:vapid command. Run with --show to display a new pair or
/// --force to write a new pair without prompting.
#[derive(Debug, clap::Parser)]
#[command(name = "webpush:vapid", about = "Generate VAPID keys.")]
pub struct VapidKeysGenerateCommand {
    /// Display the keys without updating the environment file.
    #[arg(long)]
    show: bool,
    /// Write even when keys exist or the application runs in production.
    #[arg(long)]
    force: bool,
}

#[command]
impl VapidKeysGenerateCommand {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        if self.show {
            let keys = generate_vapid_keys()?;
            console.line(format!("VAPID_PUBLIC_KEY={}", keys.public_key));
            let private = Zeroizing::new(format!("VAPID_PRIVATE_KEY={}", keys.private_key.as_str()));
            console.line(private.as_str());
            return Ok(0);
        }

        let config = laravel::config();
        let path = config.app.base_path.join(".env");
        if !self.force {
            let settings = config.section::<WebPushConfig>();
            let configured = settings
                .vapid_public_key
                .as_ref()
                .is_some_and(|key| !key.is_empty());
            let source = read_env_file(&path)?;
            let in_file =
                dotenvy::from_read_iter(source.trim_start_matches('\u{feff}').as_bytes()).any(|entry| {
                    entry.is_ok_and(|(key, value)| {
                        let value = Zeroizing::new(value);
                        key == "VAPID_PUBLIC_KEY" && !value.is_empty()
                    })
                });
            if (configured || in_file || config.app.env.is_production())
                && !console.confirm(CONFIRM).default(false).await?
            {
                return Ok(1);
            }
        }

        write_vapid_keys_to_env_file(&path, &generate_vapid_keys()?)?;
        console.line("VAPID keys set successfully.");
        Ok(0)
    }
}

/// Update PHP's VAPID key assignments, preserving other dotenv entries.
/// The replacement is atomic and uses mode 0600 on Unix.
fn write_vapid_keys_to_env_file(path: &Path, keys: &GeneratedVapidKeys) -> laravel::Result<()> {
    let source = read_env_file(path)?;
    let mut file = tempfile::NamedTempFile::new_in(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    let newline = if source.contains("\r\n") { "\r\n" } else { "\n" };
    let mut remaining = source.strip_prefix('\u{feff}').unwrap_or(&source);
    let mut ends_with_newline = true;
    let mut wrote_public = false;
    let mut wrote_private = false;
    if source.starts_with('\u{feff}') {
        write!(file, "\u{feff}")?;
    }
    while !remaining.is_empty() {
        let line_length = |text: &str| text.find('\n').map_or(text.len(), |offset| offset + 1);
        let mut end = line_length(remaining);
        // Locate whole dotenv entries, including unrelated multiline values.
        while dotenv_assignment(&remaining[..end]).is_err() && end < remaining.len() {
            end += line_length(&remaining[end..]);
        }
        let (logical, tail) = remaining.split_at(end);
        remaining = tail;
        let assignment = dotenv_assignment(logical)?;
        if assignment.as_deref() == Some("VAPID_PUBLIC_KEY") {
            if !wrote_public {
                write!(file, "VAPID_PUBLIC_KEY={}{newline}", keys.public_key)?;
                wrote_public = true;
            }
        } else if assignment.as_deref() == Some("VAPID_PRIVATE_KEY") {
            if !wrote_private {
                write!(file, "VAPID_PRIVATE_KEY={}{newline}", keys.private_key.as_str())?;
                wrote_private = true;
            }
        } else {
            file.write_all(logical.as_bytes())?;
            ends_with_newline = logical.ends_with('\n');
            continue;
        }
        ends_with_newline = true;
    }
    if (!wrote_public || !wrote_private) && !ends_with_newline {
        file.write_all(newline.as_bytes())?;
    }
    if !wrote_public {
        write!(file, "VAPID_PUBLIC_KEY={}{newline}", keys.public_key)?;
    }
    if !wrote_private {
        write!(file, "VAPID_PRIVATE_KEY={}{newline}", keys.private_key.as_str())?;
    }
    file.as_file().sync_all()?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

fn read_env_file(path: &Path) -> laravel::Result<Zeroizing<String>> {
    match fs::read_to_string(path) {
        Ok(source) => Ok(Zeroizing::new(source)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Zeroizing::default()),
        Err(error) => Err(error.into()),
    }
}

fn dotenv_assignment(entry: &str) -> laravel::Result<Option<String>> {
    match dotenvy::from_read_iter(entry.as_bytes()).next() {
        Some(Ok((key, value))) => {
            drop(Zeroizing::new(value));
            Ok(Some(key))
        }
        Some(Err(_)) => Err(laravel::Error::msg("cannot parse an assignment in .env")),
        None => Ok(None),
    }
}
