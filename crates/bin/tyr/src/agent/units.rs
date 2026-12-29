//! The unit files `tyr agent install` writes: the shipped templates, filled, with a line that
//! says whether a file was edited since (`cli-surface.md` section 3.31).

use std::path::Path;

/// The systemd service.
pub const SERVICE: &str = "tyr-agent.service";
/// The systemd socket.
pub const SOCKET: &str = "tyr-agent.socket";
/// The launchd label.
pub const LABEL: &str = "io.github.jaoppb.tyr-agent";
/// The launchd property list.
pub const PLIST: &str = "io.github.jaoppb.tyr-agent.plist";

const SERVICE_TEMPLATE: &str = include_str!("../../../../../units/systemd/tyr-agent.service");
const SOCKET_TEMPLATE: &str = include_str!("../../../../../units/systemd/tyr-agent.socket");
const PLIST_TEMPLATE: &str =
    include_str!("../../../../../units/launchd/io.github.jaoppb.tyr-agent.plist");

/// The mark of the hash line.
const MARK: &str = "tyr-agent-install: ";

/// What a unit is filled with.
#[derive(Debug, Clone, Copy)]
pub struct Values<'a> {
    /// The absolute path of `tyr-agent`.
    pub agent: &'a str,
    /// The socket path (launchd only).
    pub socket: &'a str,
    /// The variables the unit's agent is given.
    pub environment: &'a [(&'static str, String)],
}

/// Whether a value can be written into a unit at all.
pub fn writable(value: &str) -> bool {
    !value.chars().any(char::is_control)
}

/// A value inside double quotes of a unit file: `\` and `"` escaped, `%` doubled.
fn quoted(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
}

fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The systemd service and socket.
pub fn systemd(values: Values<'_>) -> [(&'static str, String); 2] {
    let environment: Vec<String> = values
        .environment
        .iter()
        .map(|(name, value)| format!("Environment=\"{name}={}\"", quoted(value)))
        .collect();
    let service = fill(SERVICE_TEMPLATE, "# @ENVIRONMENT@", &environment.join("\n"))
        // `ExecStart` also expands `$`.
        .replace("@TYR_AGENT@", &quoted(values.agent).replace('$', "$$"));
    [
        (SERVICE, stamped(&service, 0, "# ", "")),
        (SOCKET, stamped(SOCKET_TEMPLATE, 0, "# ", "")),
    ]
}

/// The launchd property list.
pub fn launchd(values: Values<'_>) -> [(&'static str, String); 1] {
    let environment: Vec<String> = values
        .environment
        .iter()
        .map(|(name, value)| format!("<key>{name}</key>\n    <string>{}</string>", xml(value)))
        .collect();
    let plist = fill(
        PLIST_TEMPLATE,
        "<!-- @ENVIRONMENT@ -->",
        &environment.join("\n    "),
    )
    // The comment of the template names no placeholder: a path with `--` would end it.
    .replace("@TYR_AGENT@", &xml(values.agent))
    .replace("@SOCKET@", &xml(values.socket));
    // The XML declaration stays first.
    [(PLIST, stamped(&plist, 1, "<!-- ", " -->"))]
}

/// Put `lines` where the line of `marker` is, or drop that line when there are none.
fn fill(template: &str, marker: &str, lines: &str) -> String {
    let mut out = String::new();
    for line in template.lines() {
        if line.trim() == marker {
            if !lines.is_empty() {
                let indent = &line[..line.len() - line.trim_start().len()];
                out.push_str(indent);
                out.push_str(lines);
                out.push('\n');
            }
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// FNV-1a: it tells an edit, and guards against nothing else.
fn hash(body: &str) -> u64 {
    body.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// `body` with the hash line as line number `at`.
fn stamped(body: &str, at: usize, open: &str, close: &str) -> String {
    let line = format!("{open}{MARK}{:016x}{close}\n", hash(body));
    let split = body
        .split_inclusive('\n')
        .take(at)
        .map(str::len)
        .sum::<usize>();
    format!("{}{line}{}", &body[..split], &body[split..])
}

/// Whether `content` is a file this wrote and nobody changed since.
pub fn untouched(content: &str) -> bool {
    let mut stated = None;
    let mut body = String::new();
    for line in content.split_inclusive('\n') {
        match line.split_once(MARK) {
            Some((_, rest)) if stated.is_none() => {
                stated = rest.split_whitespace().next();
            }
            _ => body.push_str(line),
        }
    }
    stated.is_some_and(|stated| stated == format!("{:016x}", hash(&body)))
}

/// The path to write for an agent that lives under `/nix/store`: the first profile link that
/// resolves to it. A path elsewhere is written as it is; `None` when no profile has it.
pub fn stable_path(
    agent: &Path,
    links: &[std::path::PathBuf],
    resolve: impl Fn(&Path) -> Option<std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    if !agent.starts_with("/nix/store") {
        return Some(agent.to_owned());
    }
    links
        .iter()
        .find(|link| resolve(link).as_deref() == Some(agent))
        .cloned()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn values<'a>(environment: &'a [(&'static str, String)]) -> Values<'a> {
        Values {
            agent: "/opt/t y/%n/$x/tyr-agent",
            socket: "/Users/u/<a>&/agent.sock",
            environment,
        }
    }

    #[test]
    fn a_written_unit_is_untouched_until_it_is_edited() {
        let environment = [("XDG_STATE_HOME", "/s".to_owned())];
        for (name, content) in systemd(values(&environment))
            .into_iter()
            .chain(launchd(values(&environment)))
        {
            assert!(untouched(&content), "{name}");
            assert!(!content.contains("@TYR_AGENT@"), "{name}");
            assert!(!content.contains("@SOCKET@"), "{name}");
            assert!(!content.contains("@ENVIRONMENT@"), "{name}");
            assert!(!untouched(&format!("{content}\n# mine\n")), "{name}");
        }
        assert!(!untouched(SERVICE_TEMPLATE), "a file tyr did not write");
    }

    /// `--` may not appear inside an XML comment, so no value is written into one.
    #[test]
    fn a_path_with_two_hyphens_reaches_no_comment_of_the_plist() {
        let environment = [("XDG_STATE_HOME", "/s--state".to_owned())];
        let [(_, plist)] = launchd(Values {
            agent: "/opt/a--b/tyr-agent",
            socket: "/Users/u--v/agent.sock",
            environment: &environment,
        });
        assert!(plist.contains("<string>/opt/a--b/tyr-agent</string>"));
        for comment in plist.split("<!--").skip(1) {
            let (inside, _) = comment.split_once("-->").unwrap();
            assert!(!inside.contains("--"), "{inside}");
        }
    }

    #[test]
    fn values_are_escaped_for_their_file() {
        let environment = [("XDG_STATE_HOME", "/a \"b\" %h".to_owned())];
        let [(_, service), _] = systemd(values(&environment));
        assert!(service.contains("ExecStart=\"/opt/t y/%%n/$$x/tyr-agent\""));
        assert!(service.contains("Environment=\"XDG_STATE_HOME=/a \\\"b\\\" %%h\""));
        let [(_, plist)] = launchd(values(&environment));
        assert!(plist.starts_with("<?xml"));
        assert!(plist.contains("<string>/Users/u/&lt;a&gt;&amp;/agent.sock</string>"));
        assert!(plist.contains("<key>XDG_STATE_HOME</key>"));
    }

    #[test]
    fn a_store_path_is_written_as_the_profile_link_that_resolves_to_it() {
        let store = Path::new("/nix/store/abc-tyr/bin/tyr-agent");
        let links = [PathBuf::from("/a"), PathBuf::from("/b")];
        let resolve = |link: &Path| (link == Path::new("/b")).then(|| store.to_owned());
        assert_eq!(
            stable_path(store, &links, resolve),
            Some(PathBuf::from("/b"))
        );
        assert_eq!(stable_path(store, &links, |_| None), None);
        let plain = Path::new("/usr/bin/tyr-agent");
        assert_eq!(stable_path(plain, &links, |_| None), Some(plain.to_owned()));
    }
}
