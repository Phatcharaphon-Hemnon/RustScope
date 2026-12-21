use ring::pbkdf2;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::num::NonZeroU32;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn token() -> String {
    Uuid::new_v4().simple().to_string()
}

pub fn account_name(value: &str) -> bool {
    if !label(value) || value.starts_with('.') {
        return false;
    }
    if cfg!(windows) {
        let stem = value
            .split('.')
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        let numbered_device = stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|suffix| {
                matches!(
                    suffix,
                    "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            });
        return !value.ends_with('.')
            && !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            && !numbered_device;
    }
    true
}

pub fn account_exists(dir: &Path, user: &str) -> bool {
    if !account_name(user) {
        return false;
    }
    let account = dir.join("accounts").join(user);
    #[cfg(windows)]
    {
        let Ok(canonical) = fs::canonicalize(&account) else {
            return false;
        };
        if canonical.file_name() != Some(std::ffi::OsStr::new(user)) {
            return false;
        }
    }
    account.is_file()
}

pub fn label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && value
            .chars()
            .all(|c| c.is_alphanumeric() || "-_.".contains(c))
}

fn digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

pub fn state_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(path)
}

pub fn add_account(dir: &Path, user: &str) -> anyhow::Result<()> {
    anyhow::ensure!(account_name(user), "invalid account name");
    let key = token();
    save_account(dir, user, &digest(&key))?;
    println!("{key}");
    Ok(())
}

pub fn create_account(dir: &Path, user: &str, password: &str) -> anyhow::Result<()> {
    anyhow::ensure!(account_name(user), "Invalid account name");
    anyhow::ensure!(
        password.len() <= 256 && password.chars().count() >= 12,
        "Use a password with at least 12 characters and at most 256 bytes"
    );
    register(dir, user, password)?;
    Ok(())
}

const PASSWORD_ROUNDS: NonZeroU32 = match NonZeroU32::new(600_000) {
    Some(rounds) => rounds,
    None => panic!("password iteration count must be nonzero"),
};

fn register(dir: &Path, user: &str, password: &str) -> std::io::Result<()> {
    let salt = Uuid::new_v4();
    let mut hash = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        PASSWORD_ROUNDS,
        salt.as_bytes(),
        password.as_bytes(),
        &mut hash,
    );
    save_account(
        dir,
        user,
        &format!("{}:{}", salt.simple(), hex::encode(hash)),
    )
}

fn save_account(dir: &Path, user: &str, hash: &str) -> std::io::Result<()> {
    let accounts = dir.join("accounts");
    state_dir(&accounts)?;
    let pending = accounts.join(format!(".{}", token()));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = options.open(&pending)?;
    // Publish the completed credential without overwriting an existing account.
    let written = file
        .write_all(hash.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| fs::hard_link(&pending, accounts.join(user)));
    let _ = fs::remove_file(pending);
    result
}

fn verified_password(saved: &str, password: &str) -> bool {
    let Some((salt, hash)) = saved.split_once(':') else {
        // CLI accounts use generated, high-entropy tokens.
        let password = password.trim();
        return password.len() == 32 && saved == digest(password);
    };
    let (Ok(salt), Ok(hash)) = (Uuid::parse_str(salt), hex::decode(hash)) else {
        return false;
    };
    hash.len() == 32
        && pbkdf2::verify(
            pbkdf2::PBKDF2_HMAC_SHA256,
            PASSWORD_ROUNDS,
            salt.as_bytes(),
            password.as_bytes(),
            &hash,
        )
        .is_ok()
}

pub fn authenticate(dir: &Path, user: &str, password: &str) -> bool {
    password.len() <= 256
        && account_exists(dir, user)
        && fs::read_to_string(dir.join("accounts").join(user))
            .is_ok_and(|saved| verified_password(&saved, password))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_password_accounts_still_authenticate() -> std::io::Result<()> {
        let dir = std::env::temp_dir().join(token());
        state_dir(&dir)?;
        register(&dir, "legacy-account", "legacy fixture password")?;
        assert!(authenticate(
            &dir,
            "legacy-account",
            "legacy fixture password"
        ));
        assert!(!authenticate(&dir, "legacy-account", "wrong password"));
        fs::remove_dir_all(dir)?;
        Ok(())
    }
}
