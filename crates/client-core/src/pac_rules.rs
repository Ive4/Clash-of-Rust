//! Compiles the supported AutoProxy syntax to data used by the preview and PAC.
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::Serialize;

const MAX_INPUT: usize = 1024 * 1024;
const MAX_PATTERN: usize = 1024;
const HEADER: &str = "[AutoProxy 0.2.9]";
const BLOGSPOT_EXPRESSION: &str = r"/^https?:\/\/[^\/]+blogspot\.(.*)/";
const GOOGLE_EXPRESSION: &str =
    r"/^https?:\/\/(?=.*?(2x3|ni5|j5o))[a-z0-9.-]+\.xn--ngstr-lra8j\.com$";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Direct,
    Proxy,
}

#[derive(Debug, Serialize)]
pub struct Rules {
    exceptions: Vec<Rule>,
    proxies: Vec<Rule>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Rule {
    Domain {
        domain: String,
        tail: String,
        end: bool,
    },
    Url {
        pattern: String,
        anchored: bool,
        end: bool,
    },
    Blogspot,
    Google,
}

impl Rules {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_INPUT, "PAC input exceeds 1 MiB");
        let decoded;
        let input = if bytes.starts_with(b"[") || bytes.starts_with(b"\xef\xbb\xbf") {
            bytes
        } else {
            let folded: Vec<_> = bytes
                .iter()
                .copied()
                .filter(|byte| !byte.is_ascii_whitespace())
                .collect();
            decoded = STANDARD
                .decode(folded)
                .context("Invalid AutoProxy Base64")?;
            decoded.as_slice()
        };
        ensure!(input.len() <= MAX_INPUT, "Decoded PAC input exceeds 1 MiB");
        let text = std::str::from_utf8(input)
            .context("AutoProxy input must be UTF-8")?
            .trim_start_matches('\u{feff}');
        let mut lines = text.lines();
        ensure!(
            lines.next().map(str::trim) == Some(HEADER),
            "Invalid AutoProxy header on line 1"
        );
        let mut rules = Self {
            exceptions: Vec::new(),
            proxies: Vec::new(),
        };
        for (index, line) in lines.enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('!') {
                continue;
            }
            let (body, destination) = match line.strip_prefix("@@") {
                Some(body) => (body, &mut rules.exceptions),
                None => (line, &mut rules.proxies),
            };
            let rule = Rule::parse(body)
                .with_context(|| format!("Unsupported AutoProxy rule on line {}", index + 2))?;
            destination.push(rule);
        }
        Ok(rules)
    }

    /// Returns the total number of filters and the number of exception filters.
    pub fn counts(&self) -> (usize, usize) {
        (
            self.exceptions.len() + self.proxies.len(),
            self.exceptions.len(),
        )
    }

    pub fn decide(&self, url: &str, host: &str) -> Decision {
        let host = host.to_ascii_lowercase();
        let host = host.strip_suffix('.').unwrap_or(&host);
        if is_local(host) {
            return Decision::Direct;
        }
        let url = url.to_ascii_lowercase();
        let (authority, path, tail) = url_parts(&url);
        let matches = |rule: &Rule| rule.matches(&url, host, authority, path, tail);
        if !self.exceptions.iter().any(matches) && self.proxies.iter().any(matches) {
            Decision::Proxy
        } else {
            Decision::Direct
        }
    }

    pub fn render(&self, mixed_port: u16) -> Result<String> {
        ensure!(mixed_port != 0, "Invalid PAC proxy port");
        let rules = serde_json::to_string(self)?;
        Ok(format!(
            "var corPacRules = {rules};\nvar corPacProxy = \"PROXY 127.0.0.1:{mixed_port}\";\n{PAC_JS}"
        ))
    }
}

impl Rule {
    fn parse(body: &str) -> Result<Self> {
        match body {
            BLOGSPOT_EXPRESSION => return Ok(Self::Blogspot),
            GOOGLE_EXPRESSION => return Ok(Self::Google),
            _ => {}
        }
        ensure!(body.len() <= MAX_PATTERN && !body.starts_with('/'));
        let (domain_anchor, anchored, body) = if let Some(body) = body.strip_prefix("||") {
            (true, true, body)
        } else if let Some(body) = body.strip_prefix('|') {
            (false, true, body)
        } else {
            (false, false, body)
        };
        let end = body.ends_with('|');
        let body = body.strip_suffix('|').unwrap_or(body);
        ensure!(
            body.bytes().any(|byte| byte.is_ascii_alphanumeric())
                && body.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b"-._~:/?[]@!&()*+,;=%#^".contains(&byte)
                })
                && !body.contains("##")
                && !body.contains("#@#")
                && !body.contains("#?#")
        );
        let pattern = body.to_ascii_lowercase();
        if domain_anchor {
            let tail_start = pattern
                .find(['/', ':', '?', '#', '^'])
                .unwrap_or(pattern.len());
            let (domain, tail) = pattern.split_at(tail_start);
            ensure!(
                domain.bytes().any(|byte| byte.is_ascii_alphanumeric())
                    && domain
                        .bytes()
                        .all(|byte| { byte.is_ascii_alphanumeric() || b"-._*".contains(&byte) })
            );
            Ok(Self::Domain {
                domain: domain.to_owned(),
                tail: tail.to_owned(),
                end,
            })
        } else {
            if anchored && !pattern.starts_with("http://") && !pattern.starts_with("https://") {
                bail!("Expected an HTTP or HTTPS URL prefix");
            }
            Ok(Self::Url {
                pattern,
                anchored,
                end,
            })
        }
    }

    fn matches(
        &self,
        url: &str,
        host: &str,
        authority: Option<&str>,
        path: &str,
        tail: &str,
    ) -> bool {
        match self {
            Self::Domain {
                domain,
                tail: pattern,
                end,
            } => {
                let text = if pattern.is_empty() || pattern.starts_with([':', '^']) {
                    tail
                } else {
                    path
                };
                domain_matches(host, domain)
                    && ((!end && pattern.is_empty())
                        || (authority.is_some() && pattern_matches(text, pattern, true, *end)))
            }
            Self::Url {
                pattern,
                anchored,
                end,
            } => pattern_matches(url, pattern, *anchored, *end),
            Self::Blogspot => authority.is_some_and(|authority| {
                authority.len() <= 253
                    && authority.rfind("blogspot.").is_some_and(|index| index > 0)
            }),
            Self::Google => {
                tail.is_empty()
                    && authority.is_some_and(|authority| {
                        authority.len() <= 253
                            && authority.strip_suffix(".xn--ngstr-lra8j.com").is_some_and(
                                |prefix| {
                                    !prefix.is_empty()
                                        && prefix.bytes().all(|byte| {
                                            byte.is_ascii_alphanumeric() || b".-".contains(&byte)
                                        })
                                        && ["2x3", "ni5", "j5o"]
                                            .iter()
                                            .any(|token| prefix.contains(token))
                                },
                            )
                    })
            }
        }
    }
}

fn is_local(host: &str) -> bool {
    host == "::1"
        || host == "[::1]"
        || !host.contains(['.', ':'])
        || host.ends_with(".localhost")
        || host.strip_prefix("127.").is_some_and(|tail| {
            let mut parts = tail.split('.');
            (0..3).all(|_| {
                parts.next().is_some_and(|part| {
                    (1..=3).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit())
                })
            }) && parts.next().is_none()
        })
}

// Domain paths follow the port, while port and separator rules start immediately after the host.
fn url_parts(url: &str) -> (Option<&str>, &str, &str) {
    let Some(after_scheme) = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
    else {
        return (None, "", "");
    };
    let end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let (authority, path) = after_scheme.split_at(end);
    let address_start = authority.rfind('@').map_or(0, |index| index + 1);
    let tail_start = authority[address_start..]
        .find(':')
        .map_or(end, |index| address_start + index);
    (Some(authority), path, &after_scheme[tail_start..])
}

fn domain_matches(host: &str, domain: &str) -> bool {
    if !domain.contains('*') {
        return host == domain
            || host
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.'));
    }
    host.len() <= 253
        && std::iter::once(host)
            .chain(host.match_indices('.').map(|(index, _)| &host[index + 1..]))
            .any(|suffix| pattern_matches(suffix, domain, true, true))
}

/// Matches an ASCII pattern with a single retry point for the most recent wildcard.
/// A separator consumes one character, or matches the end of the supplied text.
fn pattern_matches(text: &str, pattern: &str, anchored: bool, end: bool) -> bool {
    if !pattern.contains(['*', '^']) {
        return match (anchored, end) {
            (true, true) => text == pattern,
            (true, false) => text.starts_with(pattern),
            (false, true) => text.ends_with(pattern),
            (false, false) => text.contains(pattern),
        };
    }
    let pattern = pattern.as_bytes();
    let mut offset = 0;
    let mut index = 0;
    let mut retry = (!anchored).then_some((0, 0));
    loop {
        match pattern.get(index) {
            None if !end || offset == text.len() => return true,
            Some(b'*') => {
                index += 1;
                retry = Some((offset, index));
                continue;
            }
            Some(b'^') if offset == text.len() => {
                index += 1;
                continue;
            }
            Some(&token) => {
                if let Some(character) = text[offset..].chars().next()
                    && ((token == b'^' && !is_non_separator(character))
                        || char::from(token) == character)
                {
                    offset += character.len_utf8();
                    index += 1;
                    continue;
                }
            }
            None => {}
        }
        let Some((next, restart)) = retry else {
            return false;
        };
        let Some(character) = text[next..].chars().next() else {
            return false;
        };
        offset = next + character.len_utf8();
        index = restart;
        retry = Some((offset, restart));
    }
}

fn is_non_separator(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.' | '%')
}

const PAC_JS: &str = r#"
function corPacFold(text) {
    return text.replace(/[A-Z]/g, function (letter) { return letter.toLowerCase(); });
}
function corPacStep(text, offset) {
    var first = text.charCodeAt(offset);
    var second = text.charCodeAt(offset + 1);
    return first >= 0xD800 && first <= 0xDBFF && second >= 0xDC00 && second <= 0xDFFF ? 2 : 1;
}
function corPacPattern(text, pattern, anchored, end) {
    if (pattern.indexOf("*") < 0 && pattern.indexOf("^") < 0) {
        if (anchored) return end ? text === pattern : text.indexOf(pattern) === 0;
        if (end) return text.length >= pattern.length && text.slice(text.length - pattern.length) === pattern;
        return text.indexOf(pattern) >= 0;
    }
    var offset = 0, index = 0, next = anchored ? -1 : 0, restart = 0;
    while (true) {
        var token = pattern.charAt(index);
        if (!token && (!end || offset === text.length)) return true;
        if (token === "*") {
            index++;
            next = offset;
            restart = index;
            continue;
        }
        if (token === "^" && offset === text.length) {
            index++;
            continue;
        }
        var character = text.charAt(offset);
        if (token && character && (token === "^" ? !/[a-z0-9_\-.%]/.test(character) : token === character)) {
            offset += corPacStep(text, offset);
            index++;
            continue;
        }
        if (next < 0 || next === text.length) return false;
        next += corPacStep(text, next);
        offset = next;
        index = restart;
    }
}
function corPacDomain(host, domain) {
    if (domain.indexOf("*") < 0) {
        return host === domain ||
            (host.length > domain.length && host.slice(host.length - domain.length - 1) === "." + domain);
    }
    if (host.length > 253) return false;
    var start = 0;
    while (true) {
        if (corPacPattern(host.slice(start), domain, true, true)) return true;
        var dot = host.indexOf(".", start);
        if (dot < 0) return false;
        start = dot + 1;
    }
}
function corPacMatch(rule, url, host, authority, path, tail) {
    if (rule.kind === "url") return corPacPattern(url, rule.pattern, rule.anchored, rule.end);
    if (rule.kind === "domain") {
        if (!corPacDomain(host, rule.domain)) return false;
        if (!rule.end && !rule.tail) return true;
        if (authority === null) return false;
        var text = !rule.tail || /^[\^:]/.test(rule.tail) ? tail : path;
        return corPacPattern(text, rule.tail, true, rule.end);
    }
    if (authority === null || authority.length > 253) return false;
    if (rule.kind === "blogspot") return authority.lastIndexOf("blogspot.") > 0;
    return !tail && /^[a-z0-9.\-]+\.xn--ngstr-lra8j\.com$/.test(authority) &&
        /2x3|ni5|j5o/.test(authority);
}
function FindProxyForURL(url, host) {
    host = corPacFold(host).replace(/\.$/, "");
    if (host === "::1" || host === "[::1]" ||
        (host.indexOf(":") < 0 && host.indexOf(".") < 0) ||
        host.slice(-10) === ".localhost" || /^127(?:\.[0-9]{1,3}){3}$/.test(host)) return "DIRECT";
    url = corPacFold(url);
    var parts = /^https?:\/\/([^\/?#]*)([\s\S]*)$/.exec(url);
    var authority = parts ? parts[1] : null;
    var path = parts ? parts[2] : "";
    var port = authority === null ? -1 : authority.indexOf(":", authority.lastIndexOf("@") + 1);
    var tail = port < 0 ? path : authority.slice(port) + path;
    var i;
    for (i = 0; i < corPacRules.exceptions.length; i++) {
        if (corPacMatch(corPacRules.exceptions[i], url, host, authority, path, tail)) return "DIRECT";
    }
    for (i = 0; i < corPacRules.proxies.length; i++) {
        if (corPacMatch(corPacRules.proxies[i], url, host, authority, path, tail)) return corPacProxy;
    }
    return "DIRECT";
}
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{env, fs, process::Command};

    const FIXTURE: &str = r#"[AutoProxy 0.2.9]
! Source comment
||example.test
@@||local.example.test
||localhost^
||example.net^
||addons.test/firefox/*/example.xpi|
||port.test:8080^
|http://cdn*.assets.test/
needle.test
/^https?:\/\/[^\/]+blogspot\.(.*)/
@@/^https?:\/\/(?=.*?(2x3|ni5|j5o))[a-z0-9.-]+\.xn--ngstr-lra8j\.com$
||xn--ngstr-lra8j.com
"#;

    const CASES: &[(&str, &str, Decision)] = &[
        (
            "http://sub.example.test/",
            "sub.example.test",
            Decision::Proxy,
        ),
        (
            "http://local.example.test/",
            "local.example.test",
            Decision::Direct,
        ),
        (
            "http://fakeexample.test/",
            "fakeexample.test",
            Decision::Direct,
        ),
        (
            "http://example.test.invalid/",
            "example.test.invalid",
            Decision::Direct,
        ),
        ("http://example.test./", "EXAMPLE.TEST.", Decision::Proxy),
        ("http://printer/needle.test", "printer", Decision::Direct),
        (
            "http://node.localhost/needle.test",
            "node.localhost",
            Decision::Direct,
        ),
        (
            "http://127.00.01.1/needle.test",
            "127.00.01.1",
            Decision::Direct,
        ),
        ("http://[::1]/needle.test", "[::1]", Decision::Direct),
        ("http://localhost/", "localhost", Decision::Direct),
        ("http://port.test:8080/a", "port.test", Decision::Proxy),
        ("http://port.test:8081/a", "port.test", Decision::Direct),
        (
            "http://other.test/a/needle.test",
            "other.test",
            Decision::Proxy,
        ),
        ("http://example.net:81/a", "example.net", Decision::Proxy),
        ("https://addons.test/", "addons.test", Decision::Direct),
        (
            "https://addons.test/firefox/2/example.xpi",
            "addons.test",
            Decision::Proxy,
        ),
        (
            "http://addons.test/firefox/2/example.xpi?later",
            "addons.test",
            Decision::Direct,
        ),
        (
            "http://cdn-1.assets.test/a",
            "cdn-1.assets.test",
            Decision::Proxy,
        ),
        (
            "http://unrelated.test/?http://cdn.assets.test/",
            "unrelated.test",
            Decision::Direct,
        ),
        (
            "https://abcblogspot.test/",
            "abcblogspot.test",
            Decision::Proxy,
        ),
        ("https://blogspot.test/", "blogspot.test", Decision::Direct),
        (
            "https://test.net/abcblogspot.test/",
            "test.net",
            Decision::Direct,
        ),
        (
            "https://ni5.xn--ngstr-lra8j.com",
            "ni5.xn--ngstr-lra8j.com",
            Decision::Direct,
        ),
        (
            "https://ni5.xn--ngstr-lra8j.com/",
            "ni5.xn--ngstr-lra8j.com",
            Decision::Proxy,
        ),
        (
            "https://abc.xn--ngstr-lra8j.com",
            "abc.xn--ngstr-lra8j.com",
            Decision::Proxy,
        ),
    ];

    #[test]
    fn autoproxy_encodings_and_size_limits() -> anyhow::Result<()> {
        let bom = format!("\u{feff}{FIXTURE}");
        let folded = STANDARD.encode(&bom);
        let folded = folded
            .as_bytes()
            .chunks(16)
            .map(std::str::from_utf8)
            .collect::<Result<Vec<_>, _>>()?
            .join("\r\n \t");
        for bytes in [FIXTURE.as_bytes(), bom.as_bytes(), folded.as_bytes()] {
            assert_eq!(Rules::parse(bytes)?.counts(), (11, 2));
        }
        assert!(Rules::parse(b"[anything]\n||example.test").is_err());
        assert!(Rules::parse(b"[AutoProxy 0.2.9]garbage\n||example.test").is_err());
        assert!(Rules::parse(&[0xff]).is_err());
        let mut capped = b"[AutoProxy 0.2.9]\n||example.test\n!".to_vec();
        capped.resize(1024 * 1024, b'x');
        assert_eq!(Rules::parse(&capped)?.counts(), (1, 0));
        capped.push(b'x');
        assert!(Rules::parse(&capped).is_err());
        assert!(Rules::parse(STANDARD.encode(&capped).as_bytes()).is_err());
        let mut folded_at_limit = folded.into_bytes();
        folded_at_limit.resize(1024 * 1024, b' ');
        assert_eq!(Rules::parse(&folded_at_limit)?.counts(), (11, 2));
        folded_at_limit.push(b' ');
        assert!(Rules::parse(&folded_at_limit).is_err());

        for invalid in [
            "/(a+)+$/",
            "||example.test$script",
            "||",
            "||evil.test'\",eval(1)",
            "****",
        ] {
            let input = format!("[AutoProxy 0.2.9]\n! comment\n{invalid}\n");
            assert!(
                Rules::parse(input.as_bytes())
                    .unwrap_err()
                    .to_string()
                    .contains('3'),
                "{invalid}"
            );
        }
        let oversized_pattern = format!("[AutoProxy 0.2.9]\n{}", "a".repeat(1024 * 32));
        assert!(Rules::parse(oversized_pattern.as_bytes()).is_err());
        Ok(())
    }

    #[test]
    fn exceptions_win_and_patterns_respect_boundaries() -> anyhow::Result<()> {
        let rules = Rules::parse(FIXTURE.as_bytes())?;
        for &(url, host, expected) in CASES {
            assert_eq!(rules.decide(url, host), expected, "{url} {host}");
        }
        let rules =
            Rules::parse(b"[AutoProxy 0.2.9]\n||*.sample.test\n|https://boundary.test/p^|")?;
        assert_eq!(
            rules.decide("https://sample.test/", "sample.test"),
            Decision::Direct
        );
        assert_eq!(
            rules.decide("https://sub.sample.test/", "sub.sample.test"),
            Decision::Proxy
        );
        assert_eq!(
            rules.decide("https://boundary.test/p", "boundary.test"),
            Decision::Proxy
        );
        assert_eq!(
            rules.decide("https://boundary.test/p?", "boundary.test"),
            Decision::Proxy
        );
        assert_eq!(
            rules.decide("https://boundary.test/p_", "boundary.test"),
            Decision::Direct
        );
        Ok(())
    }

    #[test]
    fn pac_generated_js_agrees_with_preview() -> anyhow::Result<()> {
        let rules = Rules::parse(FIXTURE.as_bytes())?;
        let script = rules.render(7890)?;
        assert!(script.contains("function FindProxyForURL"));
        assert!(rules.render(0).is_err());
        if let Some(node) = env::var_os("COR_PAC_NODE") {
            run_node(&node, &rules, CASES)?;
            println!("Node executed {} synthetic cases", CASES.len());
        }
        Ok(())
    }

    fn run_node(
        node: &std::ffi::OsStr,
        rules: &Rules,
        cases: &[(&str, &str, Decision)],
    ) -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let script = rules.render(7890)?;
        fs::write(temp.path().join("proxy.pac"), script)?;
        let scenarios: Vec<_> = cases
            .iter()
            .map(|&(url, host, expected)| {
                assert_eq!(rules.decide(url, host), expected, "{url} {host}");
                let response = match expected {
                    Decision::Direct => "DIRECT",
                    Decision::Proxy => "PROXY 127.0.0.1:7890",
                };
                (url, host, response)
            })
            .collect();
        fs::write(
            temp.path().join("cases.json"),
            serde_json::to_string(&scenarios)?,
        )?;
        fs::write(
            temp.path().join("run.cjs"),
            r#"
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const context = vm.createContext({
    isPlainHostName: host => !host.includes("."),
    dnsDomainIs: (host, domain) => host.endsWith(domain),
});
vm.runInContext(fs.readFileSync("proxy.pac", "utf8"), context, {timeout: 2000});
for (const [url, host, expected] of JSON.parse(fs.readFileSync("cases.json", "utf8"))) {
    Object.assign(context, {url, host});
    assert.equal(vm.runInContext("FindProxyForURL(url, host)", context, {timeout: 2000}), expected, url);
}
"#,
        )?;
        let output = Command::new(node)
            .arg("run.cjs")
            .current_dir(temp.path())
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[test]
    fn frozen_list_is_accepted() -> anyhow::Result<()> {
        if let Some(path) = env::var_os("COR_PAC_GFWLIST_FIXTURE") {
            let rules = Rules::parse(&fs::read(path)?)?;
            assert_eq!(rules.counts(), (4_468, 33));
            if let Some(node) = env::var_os("COR_PAC_NODE") {
                run_node(
                    &node,
                    &rules,
                    &[
                        (
                            "http://www.aolnews.com/",
                            "www.aolnews.com",
                            Decision::Proxy,
                        ),
                        (
                            "https://fonts.gstatic.com/",
                            "fonts.gstatic.com",
                            Decision::Direct,
                        ),
                        (
                            "https://addons.mozilla.org/",
                            "addons.mozilla.org",
                            Decision::Direct,
                        ),
                        (
                            "https://addons.mozilla.org/firefox/downloads/file/1/ublock_origin-2.xpi",
                            "addons.mozilla.org",
                            Decision::Proxy,
                        ),
                    ],
                )?;
                println!("Node executed 4 frozen-list cases");
            }
            println!("Frozen list parsed: {:?}", rules.counts());
        }
        Ok(())
    }
}
