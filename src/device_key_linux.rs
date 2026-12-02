//! Linux device key (experimental): software ECDSA P-256 key in a per-user file, reported as
//! `software` protection. Any process running as the same user (or root) can read it; this is
//! weaker than TPM/Secure Enclave and the server must treat it as software-protected.

use crate::attestation::{p256_spki, DeviceKey, KeyProtection, NoKey};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const KEY_FILE: &str = "device-key";

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    NoHome,
    Io(ErrorKind),
    /// Existing path has the wrong type, owner or mode. Never repaired or regenerated: a loosened
    /// key may already have been copied.
    InsecurePermissions(PathBuf),
    Corrupt,
}

struct FileKey {
    key: SigningKey,
}

impl DeviceKey for FileKey {
    fn protection(&self) -> KeyProtection {
        KeyProtection::Software
    }

    fn public_key_spki(&self) -> Option<Vec<u8>> {
        let point = self.key.verifying_key().to_encoded_point(false);
        p256_spki(point.as_bytes().get(1..)?)
    }

    fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
        let signature: Signature = self.key.try_sign(message).ok()?;
        Some(signature.to_der().as_bytes().to_vec())
    }
}

fn key_dir() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|h| h.join(".local/share"))
        })?;
    Some(base.join("kalvium/safeagent"))
}

fn io(error: std::io::Error) -> KeyError {
    KeyError::Io(error.kind())
}

/// Owner must be `uid`, mode exactly `mode`, and the path must not be a symlink.
fn check(path: &Path, uid: u32, mode: u32, want_dir: bool) -> Result<(), KeyError> {
    let meta = fs::symlink_metadata(path).map_err(io)?;
    let right_type = if want_dir {
        meta.file_type().is_dir()
    } else {
        meta.file_type().is_file()
    };
    if !right_type || meta.uid() != uid || meta.mode() & 0o7777 != mode {
        return Err(KeyError::InsecurePermissions(path.to_path_buf()));
    }
    Ok(())
}

fn read_key(path: &Path) -> Result<SigningKey, KeyError> {
    let mut bytes = Vec::with_capacity(32);
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(io)?
        .take(33)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() != 32 {
        return Err(KeyError::Corrupt);
    }
    SigningKey::from_slice(&bytes).map_err(|_| KeyError::Corrupt)
}

pub(crate) fn open_in(dir: &Path, uid: u32) -> Result<SigningKey, KeyError> {
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                fs::create_dir_all(parent).map_err(io)?;
            }
            match DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
                Err(e) => return Err(io(e)),
            }
        }
        Err(e) => return Err(io(e)),
        Ok(_) => {}
    }
    check(dir, uid, 0o700, true)?;
    let path = dir.join(KEY_FILE);
    match fs::symlink_metadata(&path) {
        Ok(_) => {
            check(&path, uid, 0o600, false)?;
            return read_key(&path);
        }
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(io(e)),
        Err(_) => {}
    }
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let temp = dir.join(format!(".{KEY_FILE}.{}.tmp", std::process::id()));
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)
        .and_then(|mut f| {
            f.write_all(&key.to_bytes())?;
            f.sync_all()
        });
    // hard_link, not rename: never replaces a key another process created concurrently.
    let linked = written.and_then(|()| fs::hard_link(&temp, &path));
    let _ = fs::remove_file(&temp);
    match linked {
        Ok(()) => {
            check(&path, uid, 0o600, false)?;
            Ok(key)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            check(&path, uid, 0o600, false)?;
            read_key(&path)
        }
        Err(e) => Err(io(e)),
    }
}

pub fn open_device_key() -> Box<dyn DeviceKey> {
    let uid = unsafe { libc::geteuid() };
    match key_dir()
        .ok_or(KeyError::NoHome)
        .and_then(|dir| open_in(&dir, uid))
    {
        Ok(key) => Box::new(FileKey { key }),
        Err(error) => {
            eprintln!("safeagent: Linux device key unavailable: {error:?}");
            Box::new(NoKey)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Verifier, VerifyingKey};
    use std::os::unix::fs::PermissionsExt;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "safeagent-key-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn uid() -> u32 {
        unsafe { libc::geteuid() }
    }

    #[test]
    fn creates_with_strict_modes_reuses_and_verifies() {
        let root = temp_dir("create");
        let dir = root.join("kalvium/safeagent");
        let key = FileKey {
            key: open_in(&dir, uid()).unwrap(),
        };
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(dir.join(KEY_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let again = open_in(&dir, uid()).unwrap();
        assert_eq!(again.to_bytes(), key.key.to_bytes());
        let spki = key.public_key_spki().unwrap();
        assert_eq!(spki.len(), 91);
        assert_eq!(key.protection(), KeyProtection::Software);
        let message = b"kalvium safeagent linux signing check";
        let der = key.sign(message).unwrap();
        let verifier = VerifyingKey::from_sec1_bytes(&[&[4u8][..], &spki[27..]].concat()).unwrap();
        verifier
            .verify(message, &Signature::from_der(&der).unwrap())
            .unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn wrong_permissions_are_rejected_not_repaired() {
        let root = temp_dir("perms");
        let dir = root.join("safeagent");
        let original = open_in(&dir, uid()).unwrap().to_bytes();
        let file = dir.join(KEY_FILE);

        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            open_in(&dir, uid()),
            Err(KeyError::InsecurePermissions(file.clone()))
        );
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o644
        );
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();

        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(
            open_in(&dir, uid()),
            Err(KeyError::InsecurePermissions(dir.clone()))
        );
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        assert_eq!(
            open_in(&dir, uid().wrapping_add(1)),
            Err(KeyError::InsecurePermissions(dir.clone()))
        );
        assert_eq!(open_in(&dir, uid()).unwrap().to_bytes(), original);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn symlinked_or_corrupt_key_is_rejected() {
        let root = temp_dir("link");
        let dir = root.join("safeagent");
        DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let target = root.join("elsewhere");
        fs::write(&target, [1u8; 32]).unwrap();
        std::os::unix::fs::symlink(&target, dir.join(KEY_FILE)).unwrap();
        assert!(matches!(
            open_in(&dir, uid()),
            Err(KeyError::InsecurePermissions(_))
        ));
        fs::remove_file(dir.join(KEY_FILE)).unwrap();
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join(KEY_FILE))
            .unwrap()
            .write_all(&[1u8; 5])
            .unwrap();
        assert_eq!(open_in(&dir, uid()), Err(KeyError::Corrupt));
        fs::remove_dir_all(root).unwrap();
    }
}
