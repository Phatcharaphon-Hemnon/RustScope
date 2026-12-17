use anyhow::{Context, Result, anyhow, ensure};
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    ffi::OsString,
    fs::{File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

pub(super) fn key_path(path: &Path) -> PathBuf {
    let mut sidecar = OsString::from(path.as_os_str());
    sidecar.push(".key");
    PathBuf::from(sidecar)
}

pub(super) fn key(db: &Path) -> Result<LessSafeKey> {
    let path = key_path(db);
    let mut bytes = [0u8; 32];
    match File::open(&path) {
        Ok(file) => {
            let metadata = file.metadata()?;
            ensure!(metadata.is_file(), "invalid storage encryption key file");
            #[cfg(unix)]
            {
                ensure!(
                    metadata.len() == 32 && metadata.permissions().mode() & 0o077 == 0,
                    "invalid storage encryption key file: {}",
                    path.display()
                );
                (&file).read_exact(&mut bytes)?;
            }
            #[cfg(windows)]
            {
                let mut protected = Vec::new();
                file.take(4097).read_to_end(&mut protected)?;
                ensure!(
                    protected.len() <= 4096,
                    "invalid storage encryption key file"
                );
                let key = if protected.len() == bytes.len() {
                    ensure!(
                        db.is_file(),
                        "a Linux key requires its existing SQLite database"
                    );
                    let wrapped = windows_key(&mut protected, true)?;
                    publish_key(&path, &wrapped, true)?;
                    protected
                } else {
                    windows_key(&mut protected, false)?
                };
                ensure!(
                    key.len() == bytes.len(),
                    "invalid storage encryption key length"
                );
                bytes.copy_from_slice(&key);
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {
            ensure!(
                !db.try_exists()?,
                "storage encryption key is missing: {}",
                path.display()
            );
            SystemRandom::new()
                .fill(&mut bytes)
                .map_err(|_| anyhow!("storage encryption key generation failed"))?;
            #[cfg(unix)]
            publish_key(&path, &bytes, false)?;
            #[cfg(windows)]
            publish_key(&path, &windows_key(&mut bytes, true)?, false)?;
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("opening storage encryption key: {}", path.display()));
        }
    }
    Ok(LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &bytes)
            .map_err(|_| anyhow!("invalid storage encryption key"))?,
    ))
}

fn publish_key(path: &Path, bytes: &[u8], replace: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let pending = path.with_extension(format!("key.{}.tmp", crate::auth::token()));
    let mut file = options
        .open(&pending)
        .with_context(|| format!("creating storage encryption key: {}", path.display()))?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    // Keep the previous key in place until the complete replacement reaches disk.
    let published = written.and_then(|()| {
        if replace {
            std::fs::rename(&pending, path)
        } else {
            std::fs::hard_link(&pending, path)
        }
    });
    let _ = std::fs::remove_file(&pending);
    published?;
    #[cfg(unix)]
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(windows)]
fn windows_key(bytes: &mut [u8], protect: bool) -> Result<Vec<u8>> {
    use std::{
        ptr::{null, null_mut},
        slice,
    };
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
        },
    };
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len().try_into()?,
        pbData: bytes.as_mut_ptr(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    // DPAPI binds the sidecar to the Windows user running RustScope.
    let success = unsafe {
        if protect {
            CryptProtectData(
                &input,
                null(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &input,
                null_mut(),
                null(),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        }
    };
    if success == 0 {
        return Err(std::io::Error::last_os_error())
            .context("Windows could not protect or open the state key");
    }
    if output.pbData.is_null() {
        return Err(anyhow!("Windows returned an empty state key"));
    }
    let key = unsafe {
        let data = slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(output.pbData.cast());
        data
    };
    Ok(key)
}

pub(super) fn seal(key: &LessSafeKey, field: &str, id: &str, value: &str) -> Result<String> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce)
        .map_err(|_| anyhow!("storage encryption nonce generation failed"))?;
    let mut encrypted = value.as_bytes().to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(format!("{field}:{id}")),
        &mut encrypted,
    )
    .map_err(|_| anyhow!("storage encryption failed"))?;
    Ok(format!("{}{}", hex::encode(nonce), hex::encode(encrypted)))
}

pub(super) fn open(key: &LessSafeKey, field: &str, id: &str, value: &str) -> Result<String> {
    let mut sealed = hex::decode(value).map_err(|_| anyhow!("invalid encrypted storage field"))?;
    let (nonce, encrypted) = sealed
        .split_at_mut_checked(NONCE_LEN)
        .ok_or_else(|| anyhow!("invalid encrypted storage field"))?;
    let nonce = Nonce::try_assume_unique_for_key(nonce)
        .map_err(|_| anyhow!("invalid encrypted storage nonce"))?;
    let plaintext = key
        .open_in_place(nonce, Aad::from(format!("{field}:{id}")), encrypted)
        .map_err(|_| anyhow!("storage decryption failed; check the encryption key"))?;
    Ok(std::str::from_utf8(plaintext)?.to_owned())
}

#[cfg(all(test, windows))]
mod tests {
    use super::{key, key_path, open, seal};
    use anyhow::Result;
    use std::fs;

    #[test]
    fn imported_linux_key_keeps_existing_ciphertext_readable() -> Result<()> {
        let directory =
            std::env::temp_dir().join(format!("rustscope-key-{}", crate::auth::token()));
        fs::create_dir(&directory)?;
        let db = directory.join("rustscope.sqlite");
        let sidecar = key_path(&db);
        let raw = [7_u8; 32];
        fs::write(&sidecar, raw)?;
        assert!(key(&db).is_err());
        assert_eq!(fs::read(&sidecar)?, raw);
        fs::write(&db, [])?;

        let original = ring::aead::LessSafeKey::new(
            ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &raw)
                .map_err(|_| anyhow::anyhow!("invalid test key"))?,
        );
        let ciphertext = seal(&original, "project", "example", "https://example.test")?;
        let imported = key(&db)?;
        assert_ne!(fs::read(&sidecar)?, raw);
        assert_eq!(
            open(&imported, "project", "example", &ciphertext)?,
            "https://example.test"
        );
        assert_eq!(
            open(&key(&db)?, "project", "example", &ciphertext)?,
            "https://example.test"
        );
        fs::remove_dir_all(directory)?;
        Ok(())
    }
}
