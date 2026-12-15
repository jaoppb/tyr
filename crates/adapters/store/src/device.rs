//! Device identifiers (`TM-ASSET-2`): 16 bytes from the OS random source, formatted as a
//! version 4 UUID. Nothing from hardware, nothing from `rbw`.

use tyr_identity::DeviceIds;
use tyr_identity_domain::DeviceId;

/// The OS random source as Identity's device-identifier port.
#[derive(Debug, Default, Clone, Copy)]
pub struct RandomDeviceIds;

/// Format 16 bytes as a lower-case version 4 (variant 1) UUID.
fn uuid_v4(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let mut text = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        text.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
    }
    text
}

impl DeviceIds for RandomDeviceIds {
    /// # Panics
    ///
    /// When the OS random source fails, which leaves nothing safe to continue with; the CLI's
    /// panic hook reports it as an internal error.
    fn generate(&mut self) -> DeviceId {
        let mut bytes = [0_u8; 16];
        getrandom::fill(&mut bytes).expect("the OS random source failed");
        DeviceId::parse(&uuid_v4(bytes)).expect("a version 4 UUID is a device identifier")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_and_variant_bits_are_set() {
        assert_eq!(uuid_v4([0xff; 16]), "ffffffff-ffff-4fff-bfff-ffffffffffff");
        assert_eq!(uuid_v4([0; 16]), "00000000-0000-4000-8000-000000000000");
    }

    #[test]
    fn generated_identifiers_are_version_4_and_differ() {
        let mut ids = RandomDeviceIds;
        let first = ids.generate();
        let second = ids.generate();
        assert_ne!(first, second);
        for id in [first, second] {
            let text = id.as_str();
            assert_eq!(text.len(), 36);
            assert_eq!(text.as_bytes()[14], b'4');
            assert!(matches!(text.as_bytes()[19], b'8' | b'9' | b'a' | b'b'));
            assert_eq!(text, text.to_ascii_lowercase());
        }
    }
}
