//! The URI match rules of `bitwarden-contracts.md` section 19, on plain text.
//!
//! Pure: no I/O, no clock and no `tyr-*` dependency. The caller decrypts the stored URI; this crate
//! only compares two texts under one [`Rule`]. Nothing is logged and no error carries text: a text
//! that cannot be read, or a pattern that does not compile, simply does not match.

use regex::RegexBuilder;
use url::{Host, Url};

/// The longest compiled size of a stored pattern, in bytes. A larger pattern never matches.
const PATTERN_SIZE_LIMIT: usize = 1 << 20;

/// The domain whose URIs do not match the host below (`bitwarden-contracts.md` section 19.2).
const EXCEPTION_DOMAIN: &str = "google.com";
/// The host, with its port, that `EXCEPTION_DOMAIN` does not match.
const EXCEPTION_HOST: &str = "script.google.com";

/// How a stored URI is compared with the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// 0: the registrable domains are equal.
    Domain,
    /// 1: the hosts (with a non-default port) are equal.
    Host,
    /// 2: the target starts with the stored text.
    StartsWith,
    /// 3: the two texts are equal.
    Exact,
    /// 4: the stored text, as a pattern, is found in the target, ignoring case.
    RegularExpression,
    /// 5: nothing matches.
    Never,
    /// A number outside 0 to 5: nothing matches.
    Unknown,
}

impl Rule {
    /// The rule of a number of the wire (`bitwarden-contracts.md` section 19.1).
    #[must_use]
    pub const fn from_number(number: u8) -> Self {
        match number {
            0 => Self::Domain,
            1 => Self::Host,
            2 => Self::StartsWith,
            3 => Self::Exact,
            4 => Self::RegularExpression,
            5 => Self::Never,
            _ => Self::Unknown,
        }
    }
}

/// Whether `stored` matches `target` under `rule`. An empty text on either side never matches.
#[must_use]
pub fn matches(rule: Rule, stored: &str, target: &str) -> bool {
    if stored.is_empty() || target.is_empty() {
        return false;
    }
    match rule {
        Rule::Domain => matches_domain(stored, target),
        Rule::Host => matches_host(stored, target),
        Rule::StartsWith => target.starts_with(stored),
        Rule::Exact => target == stored,
        Rule::RegularExpression => matches_pattern(stored, target),
        Rule::Never | Rule::Unknown => false,
    }
}

fn matches_pattern(pattern: &str, target: &str) -> bool {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .size_limit(PATTERN_SIZE_LIMIT)
        .build()
        .is_ok_and(|regex| regex.is_match(target))
}

/// Read `text` as a URL: trimmed, as is when it has `://`, with `http://` in front when it has a
/// dot and no `://`, otherwise not at all.
fn read_url(text: &str) -> Option<Url> {
    let text = text.trim();
    let candidate = if text.contains("://") {
        text.to_owned()
    } else if text.contains('.') {
        format!("http://{text}")
    } else {
        return None;
    };
    // A text that is not a URL is an answer ("no match"), not an error to report.
    // arch-lint: allow(no-silent-result-drop)
    Url::parse(&candidate).ok()
}

/// The host of `text`, with its port when it is not the default one of the scheme.
fn host_of(text: &str) -> Option<String> {
    let url = read_url(text)?;
    let host = url.host_str().filter(|host| !host.is_empty())?;
    Some(
        url.port()
            .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}")),
    )
}

fn matches_host(stored: &str, target: &str) -> bool {
    match (host_of(stored), host_of(target)) {
        (Some(stored), Some(target)) => stored == target,
        _ => false,
    }
}

/// The registrable domain of `text`, or the host itself for `localhost` and an IP address.
fn domain_of(text: &str) -> Option<String> {
    let text = text.trim();
    if text.starts_with("data:") || text.starts_with("about:") {
        return None;
    }
    let url = read_url(text)?;
    match url.host()? {
        Host::Ipv4(address) => Some(address.to_string()),
        Host::Ipv6(address) => Some(address.to_string()),
        Host::Domain(name) => {
            let name = name.to_ascii_lowercase();
            let name = name.trim_end_matches('.');
            if name == "localhost" {
                return Some(name.to_owned());
            }
            psl::domain_str(name).map(str::to_owned)
        }
    }
}

fn matches_domain(stored: &str, target: &str) -> bool {
    let (Some(stored_domain), Some(target_domain)) = (domain_of(stored), domain_of(target)) else {
        return false;
    };
    if stored_domain != target_domain {
        return false;
    }
    !(stored_domain == EXCEPTION_DOMAIN && host_of(target).as_deref() == Some(EXCEPTION_HOST))
}

#[cfg(test)]
mod tests;
