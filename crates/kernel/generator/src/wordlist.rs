//! The EFF large word list, embedded (`data/PROVENANCE.md`).

use std::sync::OnceLock;

const TEXT: &str = include_str!("../data/eff_large_wordlist.txt");

/// The words of the EFF large list, in file order: the text after the tab of each line.
pub fn words() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        TEXT.lines()
            .filter_map(|line| line.split_once('\t').map(|(_, word)| word))
            .collect()
    })
}
