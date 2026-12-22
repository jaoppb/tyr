//! The generator against scripted and real byte sources.

use tyr_generator::{
    ByteSource, GeneratorError, PassphraseOptions, PasswordOptions, SourceFailed,
    generate_passphrase, generate_password, words,
};

/// Hands out the scripted bytes, then fails.
struct Script {
    bytes: Vec<u8>,
    at: usize,
}

impl Script {
    fn new(bytes: &[u8]) -> Self {
        Self {
            bytes: bytes.to_vec(),
            at: 0,
        }
    }
}

impl ByteSource for Script {
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), SourceFailed> {
        for slot in buffer {
            *slot = *self.bytes.get(self.at).ok_or(SourceFailed)?;
            self.at += 1;
        }
        Ok(())
    }
}

/// A cheap deterministic stream, for the properties that need many draws.
struct Lcg(u64);

impl ByteSource for Lcg {
    fn fill(&mut self, buffer: &mut [u8]) -> Result<(), SourceFailed> {
        for slot in buffer {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *slot = u8::try_from((self.0 >> 33) & 0xff).unwrap();
        }
        Ok(())
    }
}

const fn digits_only(length: usize) -> PasswordOptions {
    PasswordOptions {
        length,
        lowercase: false,
        uppercase: false,
        digits: true,
        symbols: false,
    }
}

#[test]
fn a_password_is_drawn_by_rejection_and_shuffled_exactly() {
    // Three digits: 7, (12 rejected: not below 10), 3, 9. Then the shuffle: index 2 draws
    // below(3) from 5 & 3 = 1, index 1 draws below(2) from 0.
    let mut source = Script::new(&[0, 7, 0, 12, 0, 3, 0, 9, 0, 5, 0, 0]);
    let value = generate_password(&digits_only(3), &mut source).unwrap();
    assert_eq!(value.as_str(), "973");
}

#[test]
fn a_passphrase_is_drawn_by_rejection_with_the_exact_words() {
    // 13 bits: 0x1fff (8191) and 7776 are rejected, 0 and 7775 are the first and last words.
    let mut source = Script::new(&[0x1f, 0xff, 0x1e, 0x60, 0, 0, 0x1e, 0x5f, 0x1f, 0xff, 0, 1]);
    let options = PassphraseOptions {
        words: 3,
        ..PassphraseOptions::default()
    };
    let value = generate_passphrase(&options, &mut source).unwrap();
    let list = words();
    assert_eq!(
        value.as_str(),
        format!("{}-{}-{}", list[0], list[7775], list[1])
    );
}

#[test]
fn a_failing_source_gives_no_value() {
    let mut source = Script::new(&[0, 7, 0, 3]);
    assert_eq!(
        generate_password(&digits_only(3), &mut source).unwrap_err(),
        GeneratorError::Source(SourceFailed)
    );
    let mut empty = Script::new(&[]);
    assert_eq!(
        generate_passphrase(&PassphraseOptions::default(), &mut empty).unwrap_err(),
        GeneratorError::Source(SourceFailed)
    );
}

#[test]
fn every_enabled_class_appears_the_documented_number_of_times() {
    let mut source = Lcg(1);
    for length in 4..=128 {
        let value = generate_password(
            &PasswordOptions {
                length,
                ..PasswordOptions::default()
            },
            &mut source,
        )
        .unwrap();
        assert_eq!(value.len(), length);
        let need = (length / 4).min(3);
        let count = |f: fn(&char) -> bool| value.chars().filter(f).count();
        assert!(count(char::is_ascii_lowercase) >= need, "{length}");
        assert!(count(char::is_ascii_uppercase) >= need, "{length}");
        assert!(count(char::is_ascii_digit) >= need, "{length}");
        assert!(
            count(|c| "!@#$%^&*".contains(*c)) >= need,
            "{length}: {}",
            value.as_str()
        );
    }
}

#[test]
fn a_disabled_class_never_appears() {
    let mut source = Lcg(2);
    let value = generate_password(
        &PasswordOptions {
            length: 128,
            symbols: false,
            digits: false,
            ..PasswordOptions::default()
        },
        &mut source,
    )
    .unwrap();
    assert!(value.chars().all(|c| c.is_ascii_alphabetic()));
}

#[test]
fn positions_are_spread_out() {
    // The guaranteed characters are placed first; the shuffle must move them everywhere.
    let mut seen = [false; 8];
    let mut source = Lcg(3);
    for _ in 0..200 {
        let value = generate_password(
            &PasswordOptions {
                length: 8,
                lowercase: true,
                uppercase: false,
                digits: true,
                symbols: false,
            },
            &mut source,
        )
        .unwrap();
        for (at, c) in value.chars().enumerate() {
            if c.is_ascii_digit() {
                seen[at] = true;
            }
        }
    }
    assert!(seen.iter().all(|s| *s));
}

#[test]
fn unsatisfiable_requests_are_errors() {
    let mut source = Lcg(4);
    let none = PasswordOptions {
        lowercase: false,
        uppercase: false,
        digits: false,
        symbols: false,
        ..PasswordOptions::default()
    };
    assert_eq!(
        generate_password(&none, &mut source).unwrap_err(),
        GeneratorError::NoClass
    );
    for length in 0..4 {
        assert_eq!(
            generate_password(
                &PasswordOptions {
                    length,
                    ..PasswordOptions::default()
                },
                &mut source
            )
            .unwrap_err(),
            GeneratorError::TooShort
        );
    }
    assert!(
        generate_password(
            &PasswordOptions {
                length: 4,
                ..PasswordOptions::default()
            },
            &mut source
        )
        .is_ok()
    );
    assert_eq!(
        generate_password(
            &PasswordOptions {
                length: 129,
                ..PasswordOptions::default()
            },
            &mut source
        )
        .unwrap_err(),
        GeneratorError::OutOfRange
    );
    assert!(
        generate_password(
            &PasswordOptions {
                length: 128,
                ..PasswordOptions::default()
            },
            &mut source
        )
        .is_ok()
    );
}

#[test]
fn passphrase_options_apply_and_the_word_count_is_enforced() {
    let mut source = Lcg(5);
    let value = generate_passphrase(
        &PassphraseOptions {
            words: 4,
            separator: "::".to_owned(),
            capitalize: true,
            include_digit: true,
        },
        &mut source,
    )
    .unwrap();
    let parts: Vec<&str> = value.split("::").collect();
    assert_eq!(parts.len(), 4);
    assert!(
        parts
            .iter()
            .all(|p| p.chars().next().unwrap().is_ascii_uppercase())
    );
    assert_eq!(value.chars().filter(char::is_ascii_digit).count(), 1);
    let empty = generate_passphrase(
        &PassphraseOptions {
            separator: String::new(),
            words: 3,
            ..PassphraseOptions::default()
        },
        &mut source,
    )
    .unwrap();
    assert!(empty.chars().all(|c| c.is_ascii_lowercase()));
    for words in [0, 2, 21] {
        assert_eq!(
            generate_passphrase(
                &PassphraseOptions {
                    words,
                    ..PassphraseOptions::default()
                },
                &mut source
            )
            .unwrap_err(),
            GeneratorError::OutOfRange
        );
    }
    for words in [3, 20] {
        assert!(
            generate_passphrase(
                &PassphraseOptions {
                    words,
                    ..PassphraseOptions::default()
                },
                &mut source
            )
            .is_ok()
        );
    }
}

#[test]
fn the_defaults_are_the_documented_ones() {
    let mut source = Lcg(6);
    assert_eq!(
        generate_password(&PasswordOptions::default(), &mut source)
            .unwrap()
            .len(),
        20
    );
    assert_eq!(
        generate_passphrase(&PassphraseOptions::default(), &mut source)
            .unwrap()
            .matches('-')
            .count(),
        5
    );
}
