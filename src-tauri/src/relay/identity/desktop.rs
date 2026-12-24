//! Only Relay uses this service. The legacy service (`codeg`) is never
//! consulted, not even to check whether an old credential exists.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use sha2::{Digest, Sha256};

use super::SecretBackend;

/// The same service/account boundary as `keyring_store::*_secret_in`.
/// Tests share one fake keychain across multiple profiles and restarts.
pub(crate) trait Keychain: Send + Sync + 'static {
    fn get(&self, service: &str, account: &str) -> Result<Option<String>, String>;
    fn set(&self, service: &str, account: &str, value: &str) -> Result<(), String>;
    fn delete(&self, service: &str, account: &str) -> Result<(), String>;
}

pub(super) struct OsKeychain;

impl Keychain for OsKeychain {
    fn get(&self, service: &str, account: &str) -> Result<Option<String>, String> {
        crate::keyring_store::get_secret_in(service, account)
    }

    fn set(&self, service: &str, account: &str, value: &str) -> Result<(), String> {
        crate::keyring_store::set_secret_in(service, account, value)
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), String> {
        crate::keyring_store::delete_secret_in(service, account)
    }
}

pub(crate) struct DesktopBackend<K> {
    keychain: K,
    identifier: String,
    data_dir: PathBuf,
    database: &'static str,
    service: OnceLock<String>,
}

impl<K> DesktopBackend<K> {
    pub(crate) fn new(
        keychain: K,
        identifier: &str,
        data_dir: &Path,
        database: &'static str,
    ) -> Self {
        Self {
            keychain,
            identifier: identifier.to_owned(),
            data_dir: data_dir.to_owned(),
            database,
            service: OnceLock::new(),
        }
    }

    /// Called on the blocking pool after the database is open. Resolve aliases
    /// once, pin the result and never switch to a fallback on an I/O error.
    /// Include the filename: the dev and installed databases share a directory.
    fn service(&self) -> Result<&str, String> {
        if let Some(service) = self.service.get() {
            return Ok(service);
        }
        let dir = self
            .data_dir
            .canonicalize()
            .map_err(|_| "cannot resolve the relay data directory".to_string())?;
        let path = dir.join(self.database);
        // Use a specified encoding across Rust versions, without lossy substitution.
        #[cfg(windows)]
        let hash = {
            use std::os::windows::ffi::OsStrExt;
            let bytes: Vec<_> = path
                .as_os_str()
                .encode_wide()
                .flat_map(u16::to_le_bytes)
                .collect();
            Sha256::digest(bytes)
        };
        #[cfg(unix)]
        let hash = {
            use std::os::unix::ffi::OsStrExt;
            Sha256::digest(path.as_os_str().as_bytes())
        };
        Ok(self
            .service
            .get_or_init(|| format!("{}.relay.{hash:x}", self.identifier)))
    }
}

impl<K: Keychain> SecretBackend for DesktopBackend<K> {
    fn get(&self, name: &str) -> Result<Option<String>, String> {
        self.keychain
            .get(self.service()?, &format!("secret:{name}"))
    }

    fn set(&self, name: &str, value: &str) -> Result<(), String> {
        self.keychain
            .set(self.service()?, &format!("secret:{name}"), value)
    }

    fn delete(&self, name: &str) -> Result<(), String> {
        self.keychain
            .delete(self.service()?, &format!("secret:{name}"))
    }
}
