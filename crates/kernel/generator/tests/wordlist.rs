//! The embedded word list is the file eff.org serves (`data/PROVENANCE.md`).

use std::collections::HashSet;
use std::fmt::Write;

use sha2::{Digest, Sha256};

const FILE: &[u8] = include_bytes!("../data/eff_large_wordlist.txt");
const SHA256: &str = "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e";

#[test]
fn the_file_is_the_pinned_one() {
    let mut digest = String::new();
    for byte in Sha256::digest(FILE) {
        write!(digest, "{byte:02x}").unwrap();
    }
    assert_eq!(digest, SHA256);
}

#[test]
fn it_has_7776_unique_words() {
    let words = tyr_generator::words();
    assert_eq!(words.len(), 7776);
    assert_eq!(words.iter().collect::<HashSet<_>>().len(), 7776);
    assert!(words.iter().all(|w| !w.is_empty() && w.is_ascii()));
    assert_eq!(words.first(), Some(&"abacus"));
    assert_eq!(words.last(), Some(&"zoom"));
}
