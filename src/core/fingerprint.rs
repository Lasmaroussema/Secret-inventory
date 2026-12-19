//! Keyed fingerprinting and fingerprint-key management.
//!
//! SSI never stores secret values. Correlation relies on HMAC-SHA256 fingerprints
//! computed with a random key that is generated locally and never exported. Two
//! fingerprints are only comparable when they were produced with the same key,
//! so every fingerprint is tied to a `key_id` in the database.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::models::common::ts;
use crate::util::sha256_hex;

pub const KEY_FILE: &str = "fingerprint.key.json";
pub const FINGERPRINT_PREFIX: &str = "hmac-sha256:";

type HmacSha256 = Hmac<Sha256>;

/// Computes keyed fingerprints and the derived identifiers of the inventory.
pub struct Fingerprinter {
    key: Zeroizing<Vec<u8>>,
    key_id: String,
}

impl Fingerprinter {
    pub fn new(key: Vec<u8>) -> Result<Self> {
        if key.len() < 16 {
            return Err(Error::Other(
                "fingerprint key is too short (expected at least 16 bytes)".to_string(),
            ));
        }
        let key_id = sha256_hex(&key)[..16].to_string();
        Ok(Fingerprinter {
            key: Zeroizing::new(key),
            key_id,
        })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    fn mac(&self, domain: &[u8], data: &[u8]) -> Vec<u8> {
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("HMAC accepts any key length");
        mac.update(domain);
        mac.update(&[0]);
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    }

    /// Fingerprint of a secret value. Equal values produce equal fingerprints.
    pub fn fingerprint_value(&self, secret: &[u8]) -> String {
        format!(
            "{FINGERPRINT_PREFIX}{}",
            hex::encode(self.mac(b"value", secret))
        )
    }

    /// Fingerprint of a resource locator, used when the value was not read.
    pub fn fingerprint_resource(&self, locator: &str) -> String {
        format!(
            "{FINGERPRINT_PREFIX}{}",
            hex::encode(self.mac(b"resource", locator.as_bytes()))
        )
    }

    /// Stable public identifier of a logical credential, derived from its fingerprint.
    pub fn credential_id(&self, fingerprint: &str) -> String {
        format!(
            "cred_{}",
            &hex::encode(self.mac(b"credential-id", fingerprint.as_bytes()))[..16]
        )
    }

    /// Locators that identify one resource across scans for the same key.
    pub fn resource_locator(
        provider: &str,
        resource_type: &str,
        resource_id: &str,
        location: &str,
        field: Option<&str>,
    ) -> String {
        format!(
            "{provider}|{resource_type}|{resource_id}|{location}|{}",
            field.unwrap_or("")
        )
    }
}

/// Stable, unkeyed identity of a physical location. It hashes only location
/// metadata (provider, resource, path, field), never a secret value.
pub fn occurrence_key(
    provider: &str,
    resource_type: &str,
    resource_id: &str,
    location: &str,
    field: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ssi-occurrence-v1");
    for part in [
        provider,
        resource_type,
        resource_id,
        location,
        field.unwrap_or(""),
    ] {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    format!("occ_{}", &hex::encode(hasher.finalize())[..32])
}

/// The fingerprint key file: `{"version", "key_id", "created_at", "key"}`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyFile {
    pub version: u32,
    pub key_id: String,
    pub created_at: String,
    /// Base64-encoded random key.
    key: String,
}

pub fn key_path(data_dir: &Path) -> PathBuf {
    data_dir.join(KEY_FILE)
}

pub fn generate_key() -> Vec<u8> {
    rand::random::<[u8; 32]>().to_vec()
}

/// Load the fingerprint key. Errors when it does not exist.
pub fn load(data_dir: &Path) -> Result<Fingerprinter> {
    read_key_file(&key_path(data_dir))
}

/// Load the fingerprint key, creating it on first use. Returns the key and
/// whether it was just created.
pub fn load_or_create(data_dir: &Path) -> Result<(Fingerprinter, bool)> {
    let path = key_path(data_dir);
    match read_key_file(&path) {
        Ok(fingerprinter) => Ok((fingerprinter, false)),
        // `read_key_file` reports a missing file as NotInitialized.
        Err(Error::NotInitialized(_)) => {
            fs::create_dir_all(data_dir)?;
            let key_file = new_key_file()?;
            write_key_file(&path, &key_file)?;
            Ok((Fingerprinter::new(BASE64.decode(&key_file.key)?)?, true))
        }
        Err(error) => Err(error),
    }
}

/// Replace the fingerprint key. The previous key file is kept as a backup next to
/// the new one; fingerprints from before the rotation cannot be correlated with
/// later ones, so a full rescan is required.
pub fn rotate(data_dir: &Path) -> Result<(Fingerprinter, PathBuf)> {
    let path = key_path(data_dir);
    let previous = fs::read(&path).map_err(|error| {
        Error::NotInitialized(format!("cannot read {}: {error}", path.display()))
    })?;
    let stamp = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let backup = path.with_file_name(format!("{KEY_FILE}.bak-{stamp}"));
    write_private(&backup, &previous)?;
    let key_file = new_key_file()?;
    write_key_file(&path, &key_file)?;
    Ok((Fingerprinter::new(BASE64.decode(&key_file.key)?)?, backup))
}

/// A warning when the key file is readable by other users (POSIX only).
pub fn permission_warning(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path).ok()?.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Some(format!(
                "{} is readable by other users (mode {:o}); run `chmod 600 {}`",
                path.display(),
                mode,
                path.display()
            ));
        }
    }
    let _ = path;
    None
}

fn new_key_file() -> Result<KeyFile> {
    let key = generate_key();
    let key_file = KeyFile {
        version: 1,
        key_id: sha256_hex(&key)[..16].to_string(),
        created_at: ts(&Utc::now()),
        key: BASE64.encode(&key),
    };
    let mut key = key;
    key.zeroize();
    Ok(key_file)
}

fn read_key_file(path: &Path) -> Result<Fingerprinter> {
    let text = fs::read_to_string(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            Error::NotInitialized(format!("no fingerprint key in {}", path.display()))
        } else {
            Error::Io(error)
        }
    })?;
    let key_file: KeyFile = serde_json::from_str(&text)
        .map_err(|_| Error::Other(format!("{} is not a valid SSI key file", path.display())))?;
    if key_file.version != 1 {
        return Err(Error::Other(format!(
            "{} has unsupported key file version {}",
            path.display(),
            key_file.version
        )));
    }
    let key = Zeroizing::new(BASE64.decode(&key_file.key)?);
    let fingerprinter = Fingerprinter::new(key.to_vec())?;
    if fingerprinter.key_id() != key_file.key_id {
        return Err(Error::Other(format!(
            "{} is corrupt: key id does not match its key",
            path.display()
        )));
    }
    Ok(fingerprinter)
}

fn write_key_file(path: &Path, key_file: &KeyFile) -> Result<()> {
    let json = Zeroizing::new(serde_json::to_string_pretty(key_file)?);
    write_private(path, json.as_bytes())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fingerprinter() -> Fingerprinter {
        Fingerprinter::new(vec![7u8; 32]).unwrap()
    }

    #[test]
    fn value_fingerprints_are_deterministic_and_prefixed() {
        let fp = fingerprinter();
        let first = fp.fingerprint_value(b"hunter2");
        assert_eq!(first, fp.fingerprint_value(b"hunter2"));
        assert!(first.starts_with("hmac-sha256:"));
        assert_eq!(first.len(), "hmac-sha256:".len() + 64);
        assert_ne!(first, fp.fingerprint_value(b"hunter3"));
    }

    #[test]
    fn fingerprints_depend_on_the_key() {
        let a = Fingerprinter::new(vec![1u8; 32]).unwrap();
        let b = Fingerprinter::new(vec![2u8; 32]).unwrap();
        assert_ne!(a.fingerprint_value(b"x"), b.fingerprint_value(b"x"));
        assert_ne!(a.key_id(), b.key_id());
    }

    #[test]
    fn value_and_resource_domains_never_collide() {
        let fp = fingerprinter();
        assert_ne!(fp.fingerprint_value(b"loc"), fp.fingerprint_resource("loc"));
    }

    #[test]
    fn occurrence_key_ignores_secret_and_tracks_location() {
        let a = occurrence_key("filesystem", "dotenv", "a/.env", "a/.env:1", Some("K"));
        let b = occurrence_key("filesystem", "dotenv", "a/.env", "a/.env:1", Some("K"));
        let c = occurrence_key("filesystem", "dotenv", "a/.env", "a/.env:2", Some("K"));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("occ_") && a.len() == 4 + 32);
    }

    #[test]
    fn key_round_trip_and_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let (fp, created) = load_or_create(dir.path()).unwrap();
        assert!(created);
        let (again, created_again) = load_or_create(dir.path()).unwrap();
        assert!(!created_again);
        assert_eq!(fp.key_id(), again.key_id());
        let (rotated, backup) = rotate(dir.path()).unwrap();
        assert_ne!(rotated.key_id(), fp.key_id());
        assert!(backup.exists());
        let text = std::fs::read_to_string(key_path(dir.path())).unwrap();
        assert!(text.contains(rotated.key_id()));
    }
}
