use aes::Aes256;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use secrecy::{ExposeSecret, SecretString};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use termish_vault::{Result, VaultError};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type Aes256CbcDec = cbc::Decryptor<Aes256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// Bitwarden KDF parameters returned by `/api/accounts/prelogin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitwardenKdf {
    Pbkdf2Sha256 {
        iterations: u32,
    },
    Argon2id {
        iterations: u32,
        memory_mb: u32,
        parallelism: u32,
    },
}

/// 64-byte Bitwarden symmetric key split into 32-byte AES-256 encryption key + 32-byte HMAC-SHA256 MAC key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey {
    pub enc_key: [u8; 32],
    pub mac_key: [u8; 32],
}

impl SymmetricKey {
    pub fn from_64_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() != 64 {
            return Err(VaultError::Crypto(format!(
                "expected 64-byte Bitwarden symmetric key, got {}",
                raw.len()
            )));
        }
        let mut enc_key = [0u8; 32];
        let mut mac_key = [0u8; 32];
        enc_key.copy_from_slice(&raw[..32]);
        mac_key.copy_from_slice(&raw[32..64]);
        Ok(Self { enc_key, mac_key })
    }
}

impl std::fmt::Debug for SymmetricKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SymmetricKey([REDACTED])")
    }
}

/// Parsed Bitwarden CipherString (`<type>.<iv>|<ct>[|<mac>]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CipherString {
    pub enc_type: u8,
    pub iv: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub mac: Option<Vec<u8>>,
}

impl CipherString {
    pub fn parse(raw: &str) -> Result<Self> {
        let (type_str, body) = raw.split_once('.').ok_or_else(|| {
            VaultError::Crypto("invalid Bitwarden cipherstring: missing '.'".into())
        })?;
        let enc_type: u8 = type_str
            .parse()
            .map_err(|_| VaultError::Crypto(format!("invalid cipherstring type '{type_str}'")))?;

        let parts: Vec<&str> = body.split('|').collect();
        match (enc_type, parts.len()) {
            (0, 2) => Ok(Self {
                enc_type,
                iv: decode_b64(parts[0])?,
                ciphertext: decode_b64(parts[1])?,
                mac: None,
            }),
            (2, 3) => Ok(Self {
                enc_type,
                iv: decode_b64(parts[0])?,
                ciphertext: decode_b64(parts[1])?,
                mac: Some(decode_b64(parts[2])?),
            }),
            _ => Err(VaultError::Crypto(format!(
                "unsupported Bitwarden cipherstring type {enc_type} with {} parts",
                parts.len()
            ))),
        }
    }
}

fn decode_b64(input: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(input.trim())
        .map_err(|e| VaultError::Crypto(format!("invalid base64 in cipherstring: {e}")))
}

/// Derives the 32-byte Bitwarden Master Key per Bitwarden's PBKDF2-SHA256 or Argon2id spec.
pub fn derive_master_key(
    email: &str,
    master_password: &SecretString,
    kdf: BitwardenKdf,
) -> Result<Zeroizing<[u8; 32]>> {
    let salt_email = email.trim().to_ascii_lowercase();
    let mut out = Zeroizing::new([0u8; 32]);

    match kdf {
        BitwardenKdf::Pbkdf2Sha256 { iterations } => {
            pbkdf2_hmac::<Sha256>(
                master_password.expose_secret().as_bytes(),
                salt_email.as_bytes(),
                iterations,
                &mut *out,
            );
        }
        BitwardenKdf::Argon2id {
            iterations,
            memory_mb,
            parallelism,
        } => {
            // Bitwarden hashes the lowercased email with SHA-256 to produce the 32-byte Argon2id salt.
            use sha2::Digest as _;
            let salt_hash = Sha256::digest(salt_email.as_bytes());
            let params = Params::new(memory_mb * 1024, iterations, parallelism, Some(32))
                .map_err(|e| VaultError::Crypto(format!("invalid Argon2id params: {e}")))?;
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(
                    master_password.expose_secret().as_bytes(),
                    &salt_hash,
                    &mut *out,
                )
                .map_err(|e| VaultError::Crypto(format!("Bitwarden Argon2id failed: {e}")))?;
        }
    }

    Ok(out)
}

/// Computes the Base64 Master Password Hash sent to `/identity/connect/token` (1-round PBKDF2-SHA256).
pub fn derive_master_password_hash(
    master_key: &[u8; 32],
    master_password: &SecretString,
) -> String {
    let mut hash = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(
        master_key,
        master_password.expose_secret().as_bytes(),
        1,
        &mut *hash,
    );
    STANDARD.encode(*hash)
}

/// Stretches the 32-byte Master Key into a 64-byte `(enc_key, mac_key)` pair via HKDF-Expand-SHA256.
pub fn stretch_master_key(master_key: &[u8; 32]) -> Result<SymmetricKey> {
    let hkdf = Hkdf::<Sha256>::from_prk(master_key)
        .map_err(|_| VaultError::Crypto("HKDF-Expand PRK initialization failed".into()))?;
    let mut enc_key = [0u8; 32];
    let mut mac_key = [0u8; 32];
    hkdf.expand(b"enc", &mut enc_key)
        .map_err(|_| VaultError::Crypto("HKDF expand enc failed".into()))?;
    hkdf.expand(b"mac", &mut mac_key)
        .map_err(|_| VaultError::Crypto("HKDF expand mac failed".into()))?;
    Ok(SymmetricKey { enc_key, mac_key })
}

/// Decrypts a Bitwarden CipherString (Type 2 Encrypt-then-MAC or legacy Type 0).
pub fn decrypt_cipher_string(cs: &CipherString, key: &SymmetricKey) -> Result<Zeroizing<Vec<u8>>> {
    if cs.iv.len() != 16 {
        return Err(VaultError::Crypto("Bitwarden IV must be 16 bytes".into()));
    }

    if cs.enc_type == 2 {
        let expected_mac = cs
            .mac
            .as_ref()
            .ok_or_else(|| VaultError::Crypto("Type 2 cipherstring missing MAC".into()))?;
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&key.mac_key)
            .map_err(|_| VaultError::Crypto("HMAC init failed".into()))?;
        mac.update(&cs.iv);
        mac.update(&cs.ciphertext);
        let computed = mac.finalize().into_bytes();
        if computed
            .as_slice()
            .ct_eq(expected_mac.as_slice())
            .unwrap_u8()
            != 1
        {
            return Err(VaultError::Crypto(
                "Bitwarden HMAC verification failed (wrong key or tampered ciphertext)".into(),
            ));
        }
    }

    let mut buf = cs.ciphertext.clone();
    let decryptor = Aes256CbcDec::new_from_slices(&key.enc_key, &cs.iv)
        .map_err(|_| VaultError::Crypto("AES-256-CBC init failed".into()))?;
    let plaintext = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| VaultError::Crypto("AES-256-CBC PKCS7 unpad failed".into()))?;

    Ok(Zeroizing::new(plaintext.to_vec()))
}

pub fn decrypt_string(raw: &str, key: &SymmetricKey) -> Result<Zeroizing<String>> {
    let cs = CipherString::parse(raw)?;
    let bytes = decrypt_cipher_string(&cs, key)?;
    let s = String::from_utf8(bytes.to_vec())
        .map_err(|e| VaultError::Crypto(format!("decrypted Bitwarden field is not UTF-8: {e}")))?;
    Ok(Zeroizing::new(s))
}

/// Decrypts the user's protected 64-byte Symmetric Key returned inside the Bitwarden token response.
pub fn decrypt_protected_symmetric_key(
    protected_key: &str,
    stretched_master_key: &SymmetricKey,
) -> Result<SymmetricKey> {
    let cs = CipherString::parse(protected_key)?;
    let raw = decrypt_cipher_string(&cs, stretched_master_key)?;
    SymmetricKey::from_64_bytes(&raw)
}

/// Encrypts `plaintext` as a Bitwarden Type 2 (`AesCbc256_HmacSha256_B64`) cipherstring.
pub fn encrypt_type2(plaintext: &[u8], iv: &[u8; 16], key: &SymmetricKey) -> Result<String> {
    let encryptor = Aes256CbcEnc::new_from_slices(&key.enc_key, iv)
        .map_err(|_| VaultError::Crypto("AES-256-CBC encrypt init failed".into()))?;
    let mut buf = vec![0u8; plaintext.len() + 16];
    buf[..plaintext.len()].copy_from_slice(plaintext);
    let ct = encryptor
        .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
        .map_err(|_| VaultError::Crypto("AES-256-CBC pad failed".into()))?;

    let mut mac = <HmacSha256 as Mac>::new_from_slice(&key.mac_key)
        .map_err(|_| VaultError::Crypto("HMAC init failed".into()))?;
    mac.update(iv);
    mac.update(ct);
    let tag = mac.finalize().into_bytes();

    Ok(format!(
        "2.{}|{}|{}",
        STANDARD.encode(iv),
        STANDARD.encode(ct),
        STANDARD.encode(tag)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_and_argon2id_master_key_derivation_and_type2_roundtrip() {
        let pw = SecretString::from("correct-horse-battery-staple");
        let mk_pbkdf2 = derive_master_key(
            "User@Example.COM ",
            &pw,
            BitwardenKdf::Pbkdf2Sha256 { iterations: 1000 },
        )
        .unwrap();
        let mk_same = derive_master_key(
            "user@example.com",
            &pw,
            BitwardenKdf::Pbkdf2Sha256 { iterations: 1000 },
        )
        .unwrap();
        assert_eq!(*mk_pbkdf2, *mk_same);

        let stretched = stretch_master_key(&mk_pbkdf2).unwrap();
        let user_sym = SymmetricKey {
            enc_key: [0x11; 32],
            mac_key: [0x22; 32],
        };
        let mut raw_sym = [0u8; 64];
        raw_sym[..32].copy_from_slice(&user_sym.enc_key);
        raw_sym[32..].copy_from_slice(&user_sym.mac_key);

        let protected = encrypt_type2(&raw_sym, &[0x42; 16], &stretched).unwrap();
        let recovered_sym = decrypt_protected_symmetric_key(&protected, &stretched).unwrap();
        assert_eq!(recovered_sym.enc_key, user_sym.enc_key);
        assert_eq!(recovered_sym.mac_key, user_sym.mac_key);

        let secret_cs = encrypt_type2(
            b"-----BEGIN OPENSSH PRIVATE KEY-----",
            &[0x99; 16],
            &recovered_sym,
        )
        .unwrap();
        let decrypted = decrypt_string(&secret_cs, &recovered_sym).unwrap();
        assert_eq!(decrypted.as_str(), "-----BEGIN OPENSSH PRIVATE KEY-----");

        // Argon2id path
        let mk_argon = derive_master_key(
            "user@example.com",
            &pw,
            BitwardenKdf::Argon2id {
                iterations: 1,
                memory_mb: 1,
                parallelism: 1,
            },
        )
        .unwrap();
        assert_ne!(*mk_argon, *mk_pbkdf2);
    }

    #[test]
    fn type2_hmac_verification_rejects_tampered_ciphertext() {
        let key = SymmetricKey {
            enc_key: [0x33; 32],
            mac_key: [0x44; 32],
        };
        let cs_str = encrypt_type2(b"ssh-secret", &[0x01; 16], &key).unwrap();
        let mut parsed = CipherString::parse(&cs_str).unwrap();
        parsed.ciphertext[0] ^= 0x01;

        assert!(decrypt_cipher_string(&parsed, &key).is_err());
    }
}
