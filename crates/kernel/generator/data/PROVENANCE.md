# The EFF large word list

- File: `eff_large_wordlist.txt`, byte for byte as served, 7776 lines of `<five dice digits><TAB><word>`.
- Source: <https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt>, downloaded from eff.org
  on 2026-12-21 (never from a reference repository: `AGENTS.md`, reference rule).
- SHA-256: `addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e`. The test
  `crates/kernel/generator/tests/wordlist.rs` checks it, and that the list has 7776 unique words.
- Licence: Creative Commons Attribution 3.0 United States (CC BY 3.0 US), by the Electronic
  Frontier Foundation (see <https://www.eff.org/copyright>). Reviewed: redistribution and
  embedding in an MIT-licensed binary are allowed on condition of attribution, which the
  `README.md` carries (section "Third-party material"); the release archive ships `README.md`.
  The list is unmodified.
