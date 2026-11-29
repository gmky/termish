use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use russh::keys::{HashAlg, PublicKey, PublicKeyOrCertificate};

use crate::error::{Result, SshError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyInfo {
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub openssh_key: String,
}

impl HostKeyInfo {
    pub fn from_presented(presented: &PublicKeyOrCertificate) -> Result<Self> {
        let public_key = presented.public_key();
        Self::from_public_key(&public_key)
    }

    pub fn from_public_key(public_key: &PublicKey) -> Result<Self> {
        let openssh_key = public_key
            .to_openssh()
            .map_err(|e| SshError::KnownHosts(format!("failed to encode public key: {e}")))?;
        let key_type = openssh_key
            .split_whitespace()
            .next()
            .unwrap_or("unknown")
            .to_owned();
        let fingerprint_sha256 = public_key.fingerprint(HashAlg::Sha256).to_string();

        Ok(Self {
            key_type,
            fingerprint_sha256,
            openssh_key,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnownHostsStatus {
    Trusted,
    Unknown(HostKeyInfo),
    Changed {
        expected_fingerprint_sha256: String,
        presented: HostKeyInfo,
    },
}

/// OpenSSH-compatible `known_hosts` verifier and persistence store.
#[derive(Debug, Clone)]
pub struct KnownHostsStore {
    path: PathBuf,
}

impl KnownHostsStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn default_path() -> Option<PathBuf> {
        let home = std::env::var_os("HOME").map(PathBuf::from)?;
        Some(home.join(".ssh").join("known_hosts"))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Formats the canonical OpenSSH host specifier (`host` for port 22, `[host]:port` otherwise).
    pub fn format_host_spec(hostname: &str, port: u16) -> String {
        if port == 22 {
            hostname.to_owned()
        } else {
            format!("[{hostname}]:{port}")
        }
    }

    /// Checks a presented server public key against entries stored in `known_hosts`.
    pub fn verify(
        &self,
        hostname: &str,
        port: u16,
        presented: &PublicKeyOrCertificate,
    ) -> Result<KnownHostsStatus> {
        let info = HostKeyInfo::from_presented(presented)?;
        self.verify_key_info(hostname, port, &info)
    }

    pub fn verify_key_info(
        &self,
        hostname: &str,
        port: u16,
        presented: &HostKeyInfo,
    ) -> Result<KnownHostsStatus> {
        if !self.path.exists() {
            return Ok(KnownHostsStatus::Unknown(presented.clone()));
        }

        let content = fs::read_to_string(&self.path).map_err(|e| {
            SshError::KnownHosts(format!(
                "failed to read known_hosts '{}': {e}",
                self.path.display()
            ))
        })?;

        let target_spec = Self::format_host_spec(hostname, port);
        let mut mismatched_fingerprint: Option<String> = None;

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            let mut parts = line.split_whitespace();
            let Some(hosts_field) = parts.next() else {
                continue;
            };
            // Skip `@revoked` / `@cert-authority` markers for plain host key lookup.
            if hosts_field.starts_with('@') {
                continue;
            }
            let Some(key_type) = parts.next() else {
                continue;
            };
            let Some(key_base64) = parts.next() else {
                continue;
            };

            let host_matches = hosts_field.split(',').any(|entry| {
                entry.eq_ignore_ascii_case(&target_spec)
                    || (port == 22 && entry.eq_ignore_ascii_case(hostname))
            });

            if !host_matches {
                continue;
            }

            let candidate_openssh = format!("{key_type} {key_base64}");
            if let Ok(stored_key) = PublicKey::from_openssh(&candidate_openssh) {
                let stored_fp = stored_key.fingerprint(HashAlg::Sha256).to_string();
                if stored_fp == presented.fingerprint_sha256 {
                    return Ok(KnownHostsStatus::Trusted);
                }
                if mismatched_fingerprint.is_none() {
                    mismatched_fingerprint = Some(stored_fp);
                }
            }
        }

        if let Some(expected_fp) = mismatched_fingerprint {
            Ok(KnownHostsStatus::Changed {
                expected_fingerprint_sha256: expected_fp,
                presented: presented.clone(),
            })
        } else {
            Ok(KnownHostsStatus::Unknown(presented.clone()))
        }
    }

    /// Appends the presented server key to `known_hosts`, creating parent directories if needed.
    pub fn trust_and_save(&self, hostname: &str, port: u16, presented: &HostKeyInfo) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                SshError::KnownHosts(format!(
                    "failed to create directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| {
                SshError::KnownHosts(format!(
                    "failed to open known_hosts '{}': {e}",
                    self.path.display()
                ))
            })?;

        let host_spec = Self::format_host_spec(hostname, port);
        // Strip any trailing comment from `openssh_key` (`<type> <base64> [comment]`).
        let mut tokens = presented.openssh_key.split_whitespace();
        let key_type = tokens.next().unwrap_or(&presented.key_type);
        let key_b64 = tokens.next().unwrap_or("");
        writeln!(file, "{host_spec} {key_type} {key_b64}").map_err(|e| {
            SshError::KnownHosts(format!(
                "failed to write known_hosts '{}': {e}",
                self.path.display()
            ))
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use russh::keys::{Algorithm, PrivateKey};
    use tempfile::tempdir;

    use super::*;

    fn random_key_info() -> HostKeyInfo {
        let key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
        HostKeyInfo::from_public_key(key.public_key()).unwrap()
    }

    #[test]
    fn formats_host_spec_for_default_and_custom_ports() {
        assert_eq!(
            KnownHostsStore::format_host_spec("bastion.example.com", 22),
            "bastion.example.com"
        );
        assert_eq!(
            KnownHostsStore::format_host_spec("bastion.example.com", 2222),
            "[bastion.example.com]:2222"
        );
    }

    #[test]
    fn unknown_then_trust_and_save_then_detects_key_change() {
        let dir = tempdir().unwrap();
        let store = KnownHostsStore::new(dir.path().join("known_hosts"));

        let key1 = random_key_info();
        let key2 = random_key_info();

        // Initially unknown
        let status = store
            .verify_key_info("prod.example.com", 2222, &key1)
            .unwrap();
        assert_eq!(status, KnownHostsStatus::Unknown(key1.clone()));

        // Persist and verify trusted
        store
            .trust_and_save("prod.example.com", 2222, &key1)
            .unwrap();
        let status = store
            .verify_key_info("prod.example.com", 2222, &key1)
            .unwrap();
        assert_eq!(status, KnownHostsStatus::Trusted);

        // Different port should still be unknown
        let other_port = store
            .verify_key_info("prod.example.com", 22, &key1)
            .unwrap();
        assert!(matches!(other_port, KnownHostsStatus::Unknown(_)));

        // Different key on same host+port must flag Changed (MITM warning)
        let changed = store
            .verify_key_info("prod.example.com", 2222, &key2)
            .unwrap();
        assert_eq!(
            changed,
            KnownHostsStatus::Changed {
                expected_fingerprint_sha256: key1.fingerprint_sha256,
                presented: key2,
            }
        );
    }

    #[test]
    fn matches_comma_separated_host_patterns() {
        let dir = tempdir().unwrap();
        let kh_path = dir.path().join("known_hosts");
        let key = random_key_info();
        let mut tokens = key.openssh_key.split_whitespace();
        let ktype = tokens.next().unwrap();
        let kb64 = tokens.next().unwrap();
        fs::write(
            &kh_path,
            format!("bastion.internal,10.0.0.5 {ktype} {kb64}\n"),
        )
        .unwrap();

        let store = KnownHostsStore::new(kh_path);
        assert_eq!(
            store.verify_key_info("10.0.0.5", 22, &key).unwrap(),
            KnownHostsStatus::Trusted
        );
    }
}
