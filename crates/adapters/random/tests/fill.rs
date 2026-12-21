//! The OS source fills a buffer and does not repeat itself.

use tyr_random::fill;

#[test]
fn fills_a_buffer() {
    let mut buffer = [0_u8; 64];
    fill(&mut buffer).expect("the OS source works");
    // 64 zero bytes by chance: 2^-512.
    assert_ne!(buffer, [0_u8; 64]);
}

#[test]
fn two_fills_differ() {
    let mut first = [0_u8; 32];
    let mut second = [0_u8; 32];
    fill(&mut first).expect("fill");
    fill(&mut second).expect("fill");
    assert_ne!(first, second);
}

#[test]
fn an_empty_buffer_is_filled() {
    fill(&mut []).expect("nothing to fill");
}

#[test]
fn the_error_names_no_os_text() {
    let shown = tyr_random::RandomError.to_string();
    assert!(!shown.contains("errno") && !shown.contains("os error"));
}
