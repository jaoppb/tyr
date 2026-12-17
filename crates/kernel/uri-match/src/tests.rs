use super::{Rule, matches};

fn yes(rule: Rule, stored: &str, target: &str) {
    assert!(
        matches(rule, stored, target),
        "{rule:?}: {stored} / {target}"
    );
}

fn no(rule: Rule, stored: &str, target: &str) {
    assert!(
        !matches(rule, stored, target),
        "{rule:?}: {stored} / {target}"
    );
}

#[test]
fn the_numbers_map_to_the_rules() {
    let rules: Vec<Rule> = (0..=6).map(Rule::from_number).collect();
    assert_eq!(
        rules,
        [
            Rule::Domain,
            Rule::Host,
            Rule::StartsWith,
            Rule::Exact,
            Rule::RegularExpression,
            Rule::Never,
            Rule::Unknown,
        ]
    );
    assert_eq!(Rule::from_number(255), Rule::Unknown);
}

#[test]
fn an_empty_text_never_matches() {
    for rule in [
        Rule::Domain,
        Rule::Host,
        Rule::StartsWith,
        Rule::Exact,
        Rule::RegularExpression,
    ] {
        no(rule, "", "https://example.com");
        no(rule, "https://example.com", "");
    }
}

#[test]
fn never_and_an_unknown_number_match_nothing() {
    no(Rule::Never, "https://example.com", "https://example.com");
    no(Rule::Unknown, "https://example.com", "https://example.com");
}

#[test]
fn domain_ignores_scheme_path_port_and_subdomain() {
    yes(Rule::Domain, "https://example.com", "https://example.com");
    yes(
        Rule::Domain,
        "https://example.com/login",
        "http://www.example.com:8080/a?b=c",
    );
    yes(
        Rule::Domain,
        "https://a.b.example.com",
        "https://example.com",
    );
    no(Rule::Domain, "https://example.com", "https://example.org");
    no(
        Rule::Domain,
        "https://example.com",
        "https://notexample.com",
    );
}

#[test]
fn domain_uses_the_public_suffix_list_with_its_private_section() {
    yes(
        Rule::Domain,
        "https://www.example.co.uk",
        "https://shop.example.co.uk/x",
    );
    no(Rule::Domain, "https://example.co.uk", "https://other.co.uk");
    no(Rule::Domain, "https://a.github.io", "https://b.github.io");
    yes(
        Rule::Domain,
        "https://a.github.io",
        "https://www.a.github.io/x",
    );
}

#[test]
fn a_public_suffix_alone_has_no_domain() {
    no(Rule::Domain, "https://co.uk", "https://co.uk");
    no(Rule::Domain, "https://github.io", "https://github.io");
}

#[test]
fn localhost_and_addresses_are_their_own_domain() {
    yes(Rule::Domain, "http://localhost:3000", "http://localhost/x");
    no(Rule::Domain, "http://localhost", "http://example.com");
    yes(
        Rule::Domain,
        "http://192.168.0.1/a",
        "https://192.168.0.1:8443",
    );
    no(Rule::Domain, "http://192.168.0.1", "http://192.168.0.2");
    yes(Rule::Domain, "http://[::1]:80/a", "http://[::1]/b");
}

#[test]
fn a_bare_host_is_read_as_http_only_with_a_dot() {
    yes(Rule::Domain, "example.com", "https://www.example.com/login");
    yes(Rule::Domain, "https://example.com", "example.com/a");
    no(Rule::Domain, "example", "example");
    no(Rule::Host, "example", "example");
}

#[test]
fn domain_compares_unicode_and_punycode_names_as_one() {
    yes(Rule::Domain, "https://测试.com", "https://xn--0zwm56d.com");
    yes(
        Rule::Domain,
        "https://xn--0zwm56d.com",
        "https://www.测试.com/a",
    );
}

#[test]
fn domain_is_case_insensitive_on_the_host() {
    yes(Rule::Domain, "https://EXAMPLE.com", "https://example.COM");
}

#[test]
fn data_and_about_texts_have_no_domain() {
    no(
        Rule::Domain,
        "data:text/plain,example.com",
        "data:text/plain,example.com",
    );
    no(Rule::Domain, "about:blank", "about:blank");
}

#[test]
fn the_google_exception_keeps_script_google_com_apart() {
    yes(
        Rule::Domain,
        "https://google.com",
        "https://accounts.google.com",
    );
    no(
        Rule::Domain,
        "https://google.com",
        "https://script.google.com/home",
    );
    // The exception follows the reference: it is keyed on the domain, so a URI saved for
    // script.google.com does not match its own host by base domain either.
    no(
        Rule::Domain,
        "https://script.google.com",
        "https://script.google.com/home",
    );
    no(
        Rule::Domain,
        "https://script.google.com:8443",
        "https://script.google.com/home",
    );
    yes(
        Rule::Domain,
        "https://www.google.com",
        "https://mail.google.com",
    );
}

#[test]
fn host_compares_the_host_with_a_non_default_port() {
    yes(
        Rule::Host,
        "https://example.com/a",
        "https://example.com/b?c",
    );
    no(Rule::Host, "https://example.com", "https://www.example.com");
    yes(
        Rule::Host,
        "https://example.com:443/a",
        "https://example.com",
    );
    yes(Rule::Host, "http://example.com:80", "http://example.com");
    no(
        Rule::Host,
        "https://example.com:8443",
        "https://example.com",
    );
    yes(
        Rule::Host,
        "https://example.com:8443/x",
        "https://example.com:8443",
    );
    yes(Rule::Host, "https://Example.COM", "https://example.com");
}

#[test]
fn host_needs_a_host_on_both_sides() {
    no(Rule::Host, "file:///tmp/x", "file:///tmp/x");
    no(Rule::Host, "not a url", "https://example.com");
}

#[test]
fn starts_with_and_exact_compare_the_raw_text() {
    yes(
        Rule::StartsWith,
        "https://example.com/a",
        "https://example.com/a/b",
    );
    no(
        Rule::StartsWith,
        "https://example.com/a",
        "https://example.com",
    );
    no(
        Rule::StartsWith,
        "HTTPS://example.com",
        "https://example.com/a",
    );
    yes(
        Rule::Exact,
        "https://example.com/a",
        "https://example.com/a",
    );
    no(
        Rule::Exact,
        "https://example.com/a",
        "https://example.com/a/",
    );
    no(
        Rule::Exact,
        "https://example.com/a",
        "HTTPS://example.com/a",
    );
    no(
        Rule::StartsWith,
        " https://example.com",
        "https://example.com",
    );
}

#[test]
fn a_pattern_is_searched_anywhere_ignoring_case() {
    yes(
        Rule::RegularExpression,
        r"example\.com",
        "https://www.EXAMPLE.com/a",
    );
    yes(
        Rule::RegularExpression,
        r"^https://[a-z]+\.example\.com/",
        "https://www.example.com/x",
    );
    no(
        Rule::RegularExpression,
        r"^https://[a-z]+\.example\.com/",
        "http://www.example.com/x",
    );
}

#[test]
fn an_invalid_or_javascript_only_pattern_never_matches() {
    no(Rule::RegularExpression, "(unclosed", "(unclosed");
    no(Rule::RegularExpression, r"foo(?=bar)", "foobar");
    no(Rule::RegularExpression, r"(a)\1", "aa");
}

#[test]
fn a_pattern_over_the_size_limit_never_matches() {
    no(Rule::RegularExpression, r"[a-z]{1000}{1000}", "a");
}
