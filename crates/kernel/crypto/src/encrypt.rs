//! Encrypt-then-MAC to type 2 cipherstrings (`bitwarden-contracts.md` section 21.14).
//!
//! Pure: the IV is an input, so this module draws no random bytes. The caller owns where the IV
//! comes from and never reuses one under the same key.

use aes::Aes256;
use cbc::Encryptor;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tyr_cipherstring::{BLOCK_LEN, CipherString, IV_LEN, MAC_LEN};
use zeroize::Zeroizing;

/// Pad with PKCS#7, encrypt with AES-256-CBC, then MAC the IV followed by the ciphertext.
///
/// Both keys are 32 bytes: the typed keys of this crate split a 64-byte pair, so the lengths are
/// right by construction.
pub fn encrypt(
    encryption_key: &[u8; 32],
    mac_key: &[u8; 32],
    iv: &[u8; IV_LEN],
    plaintext: &[u8],
) -> CipherString {
    // One whole block is always added: 16 * (floor(n / 16) + 1) bytes. The buffer holds the
    // plaintext during the encryption, so it zeroizes on drop (`TM-MEM-12`).
    let padded_len = (plaintext.len() / BLOCK_LEN + 1) * BLOCK_LEN;
    let mut buffer = Zeroizing::new(vec![0_u8; padded_len]);
    buffer[..plaintext.len()].copy_from_slice(plaintext);
    let Ok(encryptor) = Encryptor::<Aes256>::new_from_slices(encryption_key, iv) else {
        unreachable!("a 32-byte key and a 16-byte IV are valid for AES-256-CBC")
    };
    let Ok(ciphertext) = encryptor.encrypt_padded::<Pkcs7>(&mut buffer, plaintext.len()) else {
        unreachable!("the buffer holds the padded length")
    };
    let ciphertext = ciphertext.to_vec();

    let Ok(mut mac) = <Hmac<Sha256> as KeyInit>::new_from_slice(mac_key) else {
        unreachable!("HMAC accepts a key of any length")
    };
    mac.update(iv);
    mac.update(&ciphertext);
    let mac: [u8; MAC_LEN] = mac.finalize().into_bytes().into();

    let Ok(cipherstring) = CipherString::from_parts(*iv, ciphertext, mac) else {
        unreachable!("the ciphertext is a non-zero multiple of 16 bytes")
    };
    cipherstring
}
