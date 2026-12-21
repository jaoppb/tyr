//! Encrypt then decrypt, for any key, IV and plaintext (`bitwarden-contracts.md` section 21.14).

use proptest::prelude::*;
use tyr_crypto::{DecryptError, ItemKey, UserKey};

fn config() -> ProptestConfig {
    // No regression file is written into the tree.
    ProptestConfig {
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

fn key_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 64)
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn a_field_decrypts_to_what_was_encrypted_under_the_user_key(
        key in key_bytes(),
        iv in any::<[u8; 16]>(),
        plaintext in prop::collection::vec(any::<u8>(), 0..400),
    ) {
        let key = UserKey::from_bytes(&key).expect("64 bytes");
        let cipherstring = key.encrypt_field(&plaintext, &iv);
        prop_assert_eq!(cipherstring.iv(), &iv);
        prop_assert_eq!(cipherstring.ciphertext().len(), 16 * (plaintext.len() / 16 + 1));
        let decrypted = key.decrypt_field(&cipherstring).expect("own output decrypts");
        prop_assert_eq!(decrypted.expose_bytes(), plaintext.as_slice());
        let reparsed = cipherstring.to_wire().parse().expect("the wire form parses");
        prop_assert!(cipherstring == reparsed);
    }

    #[test]
    fn a_field_decrypts_to_what_was_encrypted_under_the_item_key(
        key in key_bytes(),
        iv in any::<[u8; 16]>(),
        plaintext in prop::collection::vec(any::<u8>(), 0..400),
    ) {
        let key = ItemKey::from_bytes(&key).expect("64 bytes");
        let cipherstring = key.encrypt_field(&plaintext, &iv);
        prop_assert_eq!(cipherstring.ciphertext().len(), 16 * (plaintext.len() / 16 + 1));
        let decrypted = key.decrypt_field(&cipherstring).expect("own output decrypts");
        prop_assert_eq!(decrypted.expose_bytes(), plaintext.as_slice());
    }

    #[test]
    fn a_wrapped_item_key_unwraps_to_itself(
        user in key_bytes(),
        item in key_bytes(),
        iv in any::<[u8; 16]>(),
    ) {
        let user = UserKey::from_bytes(&user).expect("64 bytes");
        let item = ItemKey::from_bytes(&item).expect("64 bytes");
        let wrapped = user.wrap_item_key(&item, &iv);
        prop_assert_eq!(wrapped.ciphertext().len(), 80);
        let unwrapped = user.unwrap_item_key(&wrapped).expect("own output unwraps");
        prop_assert!(unwrapped.ct_eq(&item));
    }

    #[test]
    fn another_key_refuses_it_by_mac(
        key in key_bytes(),
        other in key_bytes(),
        iv in any::<[u8; 16]>(),
        plaintext in prop::collection::vec(any::<u8>(), 0..100),
    ) {
        prop_assume!(key != other);
        let key = UserKey::from_bytes(&key).expect("64 bytes");
        let other = UserKey::from_bytes(&other).expect("64 bytes");
        let cipherstring = key.encrypt_field(&plaintext, &iv);
        prop_assert!(matches!(
            other.decrypt_field(&cipherstring),
            Err(DecryptError::MacMismatch)
        ));
    }
}
