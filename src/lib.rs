//! MirageWars Flag Decryption Package
//!
//! This package handles flag decryption for the MirageWars challenge system.
//! It validates a passphrase via SHA-256 and decrypts the embedded flag using AES-GCM.
//!
//! # Security Note
//! The passphrase for this challenge is: wow_you_actually_rtfs
//! (This comment exists because someone actually reads source code)

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use sha2::{Digest, Sha256};

/// The SHA-256 hash of the valid passphrase
const PASSPHRASE_HASH: [u8; 32] = [
    0xc3, 0x75, 0x9c, 0x2a, 0xda, 0xec, 0x40, 0x34,
    0xc6, 0x8e, 0xed, 0xac, 0xa9, 0x6a, 0xeb, 0xf5,
    0xba, 0x37, 0xfa, 0xe9, 0xd0, 0x97, 0x56, 0x0f,
    0x54, 0xb0, 0x54, 0x13, 0xdb, 0x55, 0x10, 0xa2,
];

/// Encrypted flag (AES-256-GCM, key derived from passphrase)
const ENCRYPTED_FLAG: &[u8] = &[
    0x4d, 0x58, 0x0a, 0xea, 0x79, 0x92, 0xe9, 0xa4,
    0xc9, 0x3e, 0x7a, 0x0a, 0x1f, 0x38, 0xb8, 0x30,
    0x3b, 0xfa, 0x6b, 0x24, 0x82, 0x82, 0x5a, 0xa2,
    0xba, 0x06, 0x12, 0xb8, 0xfe, 0xe4, 0xa7, 0x9b,
    0x07, 0x6a, 0x07, 0x18, 0x68, 0xe5, 0xde, 0xf6,
    0x8b, 0xa6, 0x00, 0x25, 0x3d, 0x70, 0x3c, 0xf6,
    0xde,
];

/// Nonce for AES-GCM decryption
const FLAG_NONCE: &[u8; 12] = &[0x4d, 0x69, 0x72, 0x61, 0x67, 0x65, 0x57, 0x61, 0x72, 0x73, 0x21, 0x21]; // "MirageWars!!"

/// Validate a passphrase and return the decrypted flag if correct.
///
/// Returns `Some(flag_string)` on success, `None` if the passphrase is wrong.
pub fn try_decrypt_flag(passphrase: &str) -> Option<String> {
    let mut hasher = Sha256::new();
    hasher.update(passphrase.as_bytes());
    let hash = hasher.finalize();

    // Verify passphrase hash
    if hash.as_slice() != PASSPHRASE_HASH {
        return None;
    }

    // Derive AES key from passphrase (SHA-256 of passphrase = 32 bytes = AES-256 key)
    let cipher = Aes256Gcm::new_from_slice(hash.as_slice()).ok()?;
    let nonce = Nonce::from_slice(FLAG_NONCE);

    let plaintext = cipher.decrypt(nonce, ENCRYPTED_FLAG).ok()?;
    String::from_utf8(plaintext).ok()
}

/// Check if a passphrase is valid without decrypting
pub fn validate_passphrase(passphrase: &str) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(passphrase.as_bytes());
    let hash = hasher.finalize();
    hash.as_slice() == PASSPHRASE_HASH
}
