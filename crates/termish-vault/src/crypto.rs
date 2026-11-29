use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, VaultError};

pub const DEK_LEN: usize = 32;
pub const SALT_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
const DEK_WRAP_AAD: &[u8] = b"termish-vault-dek-v1";

/// Argon2id tuning parameters persisted in `vault_meta`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// OWASP-aligned interactive desktop default (64 MiB, 3 iterations, 1 lane).
    pub const fn interactive_default() -> Self {
        Self {
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
        }
    }

    /// Lightweight parameters strictly for fast deterministic unit tests.
    #[cfg(test)]
    pub const fn fast_for_tests() -> Self {
        Self {
            memory_kib: 1024,
            iterations: 1,
            parallelism: 1,
        }
    }
}

/// 256-bit symmetric key automatically zeroized from memory when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey([u8; DEK_LEN]);

impl VaultKey {
    pub fn from_bytes(bytes: [u8; DEK_LEN]) -> Self {
        Self(bytes)
    }

    pub fn generate() -> Result<Self> {
        Ok(Self(generate_random_bytes::<DEK_LEN>()?))
    }

    pub fn as_bytes(&self) -> &[u8; DEK_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultKey([REDACTED])")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedBlob {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

pub fn generate_random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| VaultError::Crypto(format!("OS CSPRNG failed: {e}")))?;
    Ok(buf)
}

/// Derives a 256-bit Key Encryption Key (KEK) from a master password using Argon2id.
pub fn derive_kek(
    master_password: &SecretString,
    salt: &[u8],
    params: KdfParams,
) -> Result<VaultKey> {
    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(DEK_LEN),
    )
    .map_err(|e| VaultError::Crypto(format!("invalid Argon2 parameters: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut out = [0u8; DEK_LEN];
    argon2
        .hash_password_into(master_password.expose_secret().as_bytes(), salt, &mut out)
        .map_err(|e| VaultError::Crypto(format!("Argon2id derivation failed: {e}")))?;
    Ok(VaultKey::from_bytes(out))
}

/// Wraps the random 256-bit DEK using the master-password-derived KEK.
pub fn wrap_dek(kek: &VaultKey, dek: &VaultKey) -> Result<EncryptedBlob> {
    encrypt_raw(kek, dek.as_bytes(), DEK_WRAP_AAD)
}

/// Unwraps the DEK using the KEK; fails with `VaultError::Crypto` if the password is wrong.
pub fn unwrap_dek(kek: &VaultKey, wrapped: &EncryptedBlob) -> Result<VaultKey> {
    let raw = decrypt_raw(kek, wrapped, DEK_WRAP_AAD)?;
    if raw.len() != DEK_LEN {
        return Err(VaultError::Crypto(format!(
            "unwrapped DEK has unexpected length {}",
            raw.len()
        )));
    }
    let mut key_bytes = [0u8; DEK_LEN];
    key_bytes.copy_from_slice(&raw);
    Ok(VaultKey::from_bytes(key_bytes))
}

fn build_record_aad(item_id: Uuid, item_type: &str, schema_version: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + item_type.len() + 8);
    aad.extend_from_slice(item_id.as_bytes());
    aad.push(b':');
    aad.extend_from_slice(item_type.as_bytes());
    aad.push(b':');
    aad.extend_from_slice(&schema_version.to_be_bytes());
    aad
}

/// Encrypts a vault entity with XChaCha20-Poly1305 binding `(item_id, item_type, schema_version)` as AAD.
pub fn encrypt_record(
    dek: &VaultKey,
    item_id: Uuid,
    item_type: &str,
    schema_version: u32,
    plaintext: &[u8],
) -> Result<EncryptedBlob> {
    let aad = build_record_aad(item_id, item_type, schema_version);
    encrypt_raw(dek, plaintext, &aad)
}

/// Decrypts and authenticates a vault entity, returning zeroizing plaintext bytes.
pub fn decrypt_record(
    dek: &VaultKey,
    item_id: Uuid,
    item_type: &str,
    schema_version: u32,
    blob: &EncryptedBlob,
) -> Result<Zeroizing<Vec<u8>>> {
    let aad = build_record_aad(item_id, item_type, schema_version);
    decrypt_raw(dek, blob, &aad)
}

fn encrypt_raw(key: &VaultKey, plaintext: &[u8], aad: &[u8]) -> Result<EncryptedBlob> {
    let nonce = generate_random_bytes::<NONCE_LEN>()?;
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| VaultError::Crypto("XChaCha20-Poly1305 encryption failed".into()))?;
    Ok(EncryptedBlob { nonce, ciphertext })
}

fn decrypt_raw(key: &VaultKey, blob: &EncryptedBlob, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&blob.nonce),
            Payload {
                msg: &blob.ciphertext,
                aad,
            },
        )
        .map_err(|_| {
            VaultError::Crypto("decryption failed: invalid key or tampered ciphertext".into())
        })?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_dek_wrap_unwrap_and_wrong_password_rejection() {
        let salt = generate_random_bytes::<SALT_LEN>().unwrap();
        let params = KdfParams::fast_for_tests();
        let dek = VaultKey::generate().unwrap();

        let kek_good = derive_kek(&SecretString::from("correct horse battery"), &salt, params)
            .expect("derive good kek");
        let kek_bad = derive_kek(&SecretString::from("wrong password"), &salt, params)
            .expect("derive bad kek");

        let wrapped = wrap_dek(&kek_good, &dek).expect("wrap dek");
        let unwrapped = unwrap_dek(&kek_good, &wrapped).expect("unwrap dek");
        assert_eq!(unwrapped.as_bytes(), dek.as_bytes());

        assert!(unwrap_dek(&kek_bad, &wrapped).is_err());
    }

    #[test]
    fn record_aead_detects_ciphertext_and_aad_tampering() {
        let dek = VaultKey::generate().unwrap();
        let id = Uuid::new_v4();
        let other_id = Uuid::new_v4();
        let plaintext = br#"{"name":"prod-db","secret":"top-secret"}"#;

        let blob = encrypt_record(&dek, id, "host", 1, plaintext).unwrap();
        let blob2 = encrypt_record(&dek, id, "host", 1, plaintext).unwrap();
        // Random nonces must differ on every encryption
        assert_ne!(blob.nonce, blob2.nonce);

        let recovered = decrypt_record(&dek, id, "host", 1, &blob).unwrap();
        assert_eq!(recovered.as_slice(), plaintext);

        // Swapping item_id, item_type, or schema_version must fail authentication
        assert!(decrypt_record(&dek, other_id, "host", 1, &blob).is_err());
        assert!(decrypt_record(&dek, id, "credential", 1, &blob).is_err());
        assert!(decrypt_record(&dek, id, "host", 2, &blob).is_err());

        // Single bit flip in ciphertext must fail authentication
        let mut tampered = blob.clone();
        tampered.ciphertext[0] ^= 0x01;
        assert!(decrypt_record(&dek, id, "host", 1, &tampered).is_err());
    }
}
