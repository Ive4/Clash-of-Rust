//! Compiles PAC subscriptions to data used by the preview and PAC.
mod domain;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use domain::DomainRules;
use serde::{Deserialize, Serialize};

const MAX_INPUT: usize = 1024 * 1024;
const HEADER: &str = "[AutoProxy 0.2.9]";
const BLOGSPOT_EXPRESSION: &str = r"/^https?:\/\/[^\/]+blogspot\.(.*)/";
const GOOGLE_EXPRESSION: &str =
    r"/^https?:\/\/(?=.*?(2x3|ni5|j5o))[a-z0-9.-]+\.xn--ngstr-lra8j\.com$";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Direct,
    Proxy,
}

#[derive(Debug)]
pub struct Rules(CompiledRules);

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum CompiledRules {
    AutoProxy(AutoProxyRules),
    Domains(DomainRules),
}

#[derive(Debug, Default, Serialize)]
struct AutoProxyRules {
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
        if let Ok(text) = std::str::from_utf8(bytes) {
            let text = text.trim_start_matches('\u{feff}');
            if DomainRules::recognizes(text) {
                return Ok(Self(CompiledRules::Domains(DomainRules::parse(text)?)));
            }
        }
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
        let mut rules = AutoProxyRules::default();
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
        Ok(Self(CompiledRules::AutoProxy(rules)))
    }

    /// Returns the total number of filters and the number of exception filters.
    pub fn counts(&self) -> (usize, usize) {
        match &self.0 {
            CompiledRules::AutoProxy(rules) => (
                rules.exceptions.len() + rules.proxies.len(),
                rules.exceptions.len(),
            ),
            CompiledRules::Domains(rules) => (rules.len(), 0),
        }
    }

    pub fn decide(&self, url: &str, host: &str) -> Decision {
        let host = host.to_ascii_lowercase();
        let host = host.strip_suffix('.').unwrap_or(&host);
        if is_local(host) {
            return Decision::Direct;
        }
        let proxied = match &self.0 {
            CompiledRules::AutoProxy(rules) => {
                let url = url.to_ascii_lowercase();
                let (authority, path, tail) = url_parts(&url);
                let matches = |rule: &Rule| rule.matches(&url, host, authority, path, tail);
                !rules.exceptions.iter().any(matches) && rules.proxies.iter().any(matches)
            }
            CompiledRules::Domains(rules) => rules.matches(host),
        };
        if proxied {
            Decision::Proxy
        } else {
            Decision::Direct
        }
    }

    pub fn render(&self, mixed_port: u16) -> Result<String> {
        ensure!(mixed_port != 0, "Invalid PAC proxy port");
        let rules = serde_json::to_string(&self.0)?;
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
        ensure!(!body.starts_with('/'));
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
            Self::Blogspot => authority
                .and_then(authority_hostname)
                .is_some_and(|hostname| hostname.rfind("blogspot.").is_some_and(|index| index > 0)),
            Self::Google => {
                path.is_empty()
                    && authority.is_some_and(|authority| {
                        authority_hostname(authority) == Some(authority)
                            && authority.strip_suffix(".xn--ngstr-lra8j.com").is_some_and(
                                |prefix| {
                                    ["2x3", "ni5", "j5o"]
                                        .iter()
                                        .any(|token| prefix.contains(token))
                                },
                            )
                    })
            }
        }
    }
}

/// Evaluate the same local-host bypass as the built-in desktop PAC script.
pub fn builtin_decision(host: &str) -> Decision {
    let host = host.to_ascii_lowercase();
    if is_local(host.strip_suffix('.').unwrap_or(&host)) {
        Decision::Direct
    } else {
        Decision::Proxy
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

// The two fixed expression shapes target DNS names in the supplied HTTP(S) URL.
fn authority_hostname(authority: &str) -> Option<&str> {
    let address = authority.rsplit('@').next()?;
    let hostname = if let Some((hostname, port)) = address.split_once(':') {
        if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        hostname
    } else {
        address
    };
    let hostname = hostname.strip_suffix('.').unwrap_or(hostname);
    (!hostname.is_empty()
        && hostname.len() <= 253
        && hostname
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte)))
    .then_some(hostname)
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

// A wildcard can absorb any gap. The earliest match of each chunk leaves the
// most text available for the next one. An end anchor applies to the last chunk.
fn pattern_matches(text: &str, pattern: &str, anchored: bool, end: bool) -> bool {
    let mut chunks = pattern.split('*').peekable();
    let mut remaining = text;
    let mut anchored = anchored;
    while let Some(chunk) = chunks.next() {
        let Some(offset) =
            find_chunk_end(remaining, chunk, anchored, end && chunks.peek().is_none())
        else {
            return false;
        };
        remaining = &remaining[offset..];
        anchored = false;
    }
    true
}

fn find_chunk_end(text: &str, chunk: &str, anchored: bool, end: bool) -> Option<usize> {
    if !chunk.contains('^') {
        if anchored {
            return (text.starts_with(chunk) && (!end || text.len() == chunk.len()))
                .then_some(chunk.len());
        }
        if end {
            return text.ends_with(chunk).then_some(text.len());
        }
        return text.find(chunk).map(|start| start + chunk.len());
    }
    if anchored {
        let consumed = match_separator_chunk(text, chunk)?;
        return (!end || consumed == text.len()).then_some(consumed);
    }
    search_separator_chunk(text, chunk, end)
}

fn search_separator_chunk(text: &str, chunk: &str, end: bool) -> Option<usize> {
    let required_len = chunk.trim_end_matches('^').len();
    let longest_literal = chunk.split('^').max_by_key(|literal| literal.len())?;
    if text.len() < required_len || !text.contains(longest_literal) {
        return None;
    }

    // Bit i represents a match of tokens 0..=i ending at the current character.
    // Shift the prior words, insert a new start, then mask against this character.
    // Only live words can advance or carry. Word zero can also start a new match.
    // Visit words in order so a carry and the adjacent word can merge in place.
    let mut masks: [Vec<(usize, u32)>; 128] = std::array::from_fn(|_| Vec::new());
    for (index, token) in chunk.bytes().enumerate() {
        let (word, bit) = (index / 32, 1 << (index % 32));
        let mask = &mut masks[usize::from(token)];
        if let Some((previous, bits)) = mask.last_mut()
            && *previous == word
        {
            *bits |= bit;
        } else {
            mask.push((word, bit));
        }
    }
    let last = chunk.len() - 1;
    let mut previous = Vec::new();
    let mut current = Vec::new();
    for (offset, character) in text.char_indices() {
        let literal = if character.is_ascii() && character != '^' {
            &masks[character as usize][..]
        } else {
            &[]
        };
        let separator = if is_non_separator(character) {
            &[]
        } else {
            &masks[usize::from(b'^')][..]
        };
        let mask = |word| mask_word(literal, word) | mask_word(separator, word);
        current.clear();
        retain_word(&mut current, 0, mask(0) & 1);
        for &(word, bits) in &previous {
            retain_word(&mut current, word, (bits << 1) & mask(word));
            if bits & (1u32 << 31) != 0 {
                retain_word(&mut current, word + 1, mask(word + 1) & 1);
            }
        }
        std::mem::swap(&mut previous, &mut current);
        if !end
            && previous
                .last()
                .is_some_and(|&(word, bits)| word == last / 32 && bits & (1 << (last % 32)) != 0)
        {
            return Some(offset + character.len_utf8());
        }
    }
    // At EOF, trailing separators can match without consuming a character.
    if required_len == 0 {
        return Some(text.len());
    }
    let first = required_len - 1;
    previous
        .iter()
        .any(|&(word, bits)| word > first / 32 || (word == first / 32 && bits >> (first % 32) != 0))
        .then_some(text.len())
}

fn mask_word(mask: &[(usize, u32)], word: usize) -> u32 {
    mask.binary_search_by_key(&word, |&(index, _)| index)
        .map_or(0, |index| mask[index].1)
}

fn retain_word(words: &mut Vec<(usize, u32)>, word: usize, bits: u32) {
    if bits == 0 {
        return;
    }
    if let Some((previous_word, previous_bits)) = words.last_mut()
        && *previous_word == word
    {
        *previous_bits |= bits;
    } else {
        words.push((word, bits));
    }
}

fn match_separator_chunk(text: &str, chunk: &str) -> Option<usize> {
    let mut literals = chunk.split('^');
    let mut remaining = text.strip_prefix(literals.next()?)?;
    for literal in literals {
        if let Some(character) = remaining.chars().next() {
            if is_non_separator(character) {
                return None;
            }
            remaining = &remaining[character.len_utf8()..];
        }
        remaining = remaining.strip_prefix(literal)?;
    }
    Some(text.len() - remaining.len())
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
function corPacSeparatorEnd(text, start, literals) {
    var offset = start;
    for (var i = 0; i < literals.length; i++) {
        if (i > 0 && offset < text.length) {
            if (/[a-z0-9_\-.%]/.test(text.charAt(offset))) return -1;
            offset += corPacStep(text, offset);
        }
        var literal = literals[i];
        if (text.substr(offset, literal.length) !== literal) return -1;
        offset += literal.length;
    }
    return offset;
}
function corPacChunkEnd(text, offset, chunk, anchored, end) {
    if (chunk.indexOf("^") < 0) {
        if (anchored) {
            return text.substr(offset, chunk.length) === chunk &&
                (!end || offset + chunk.length === text.length) ? offset + chunk.length : -1;
        }
        if (end) {
            var suffix = text.length - chunk.length;
            return suffix >= offset && text.slice(suffix) === chunk ? text.length : -1;
        }
        var found = text.indexOf(chunk, offset);
        return found < 0 ? -1 : found + chunk.length;
    }
    var literals = chunk.split("^");
    if (anchored) {
        var fixed = corPacSeparatorEnd(text, offset, literals);
        return !end || fixed === text.length ? fixed : -1;
    }
    return corPacSearchSeparator(text, offset, chunk, literals, end);
}
function corPacRetainWord(words, word, bits) {
    if (!bits) return;
    var last = words.length - 1;
    if (words[last - 1] === word) words[last] |= bits;
    else words.push(word, bits);
}
function corPacSearchSeparator(text, offset, chunk, literals, end) {
    var required = "";
    for (var i = 0; i < literals.length; i++) {
        if (literals[i].length > required.length) required = literals[i];
    }
    var needed = chunk.length;
    while (needed > 0 && chunk.charAt(needed - 1) === "^") needed--;
    if (text.length - offset < needed || text.indexOf(required, offset) < 0) return -1;

    var masks = [];
    for (var j = 0; j < chunk.length; j++) {
        var token = chunk.charCodeAt(j), word = j >>> 5, bit = 1 << (j & 31);
        var mask = masks[token] || (masks[token] = []);
        mask[word] = (mask[word] || 0) | bit;
    }
    var previous = [], current = [], empty = [];
    var last = chunk.length - 1;
    while (offset < text.length) {
        var character = text.charAt(offset), code = text.charCodeAt(offset);
        var literal = code !== 94 && masks[code] || empty;
        var separator = /[a-z0-9_\-.%]/.test(character) ? empty : masks[94];
        current.length = 0;
        corPacRetainWord(current, 0, (literal[0] | separator[0]) & 1);
        for (var k = 0; k < previous.length; k += 2) {
            var live = previous[k], bits = previous[k + 1];
            corPacRetainWord(current, live, (bits << 1) & (literal[live] | separator[live]));
            if (bits >>> 31) {
                var carry = live + 1;
                corPacRetainWord(current, carry, (literal[carry] | separator[carry]) & 1);
            }
        }
        var old = previous;
        previous = current;
        current = old;
        offset += corPacStep(text, offset);
        var length = previous.length;
        if (!end && previous[length - 2] === (last >>> 5) &&
                (previous[length - 1] & (1 << (last & 31)))) {
            return offset;
        }
    }
    if (!needed) return text.length;
    var first = needed - 1, firstWord = first >>> 5;
    for (var p = 0; p < previous.length; p += 2) {
        var active = previous[p];
        if (active > firstWord || (active === firstWord && (previous[p + 1] >>> (first & 31)))) {
            return text.length;
        }
    }
    return -1;
}
function corPacPattern(text, pattern, anchored, end) {
    var chunks = pattern.split("*");
    var offset = 0;
    for (var i = 0; i < chunks.length; i++) {
        offset = corPacChunkEnd(text, offset, chunks[i], anchored && i === 0, end && i === chunks.length - 1);
        if (offset < 0) return false;
    }
    return true;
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
function corPacHostname(authority) {
    if (authority === null) return null;
    var address = authority.slice(authority.lastIndexOf("@") + 1);
    var colon = address.indexOf(":");
    if (colon >= 0) {
        var port = address.slice(colon + 1);
        if (!port || /[^0-9]/.test(port)) return null;
        address = address.slice(0, colon);
    }
    var hostname = address.charAt(address.length - 1) === "." ? address.slice(0, -1) : address;
    return hostname && hostname.length <= 253 && !/[^a-z0-9.-]/.test(hostname) ? hostname : null;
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
    var hostname = corPacHostname(authority);
    if (hostname === null) return false;
    if (rule.kind === "blogspot") return hostname.lastIndexOf("blogspot.") > 0;
    return !path && hostname === authority && /\.xn--ngstr-lra8j\.com$/.test(hostname) &&
        /2x3|ni5|j5o/.test(hostname);
}
function corPacSortedContains(entries, host) {
    var lo = 0, hi = entries.length;
    while (lo < hi) {
        var mid = Math.floor((lo + hi) / 2);
        if (entries[mid] === host) return true;
        if (entries[mid] < host) lo = mid + 1;
        else hi = mid;
    }
    return false;
}
function corPacDomainListMatches(host, domains) {
    if (corPacSortedContains(domains.exact, host)) return true;
    while (true) {
        if (corPacSortedContains(domains.suffixes, host)) return true;
        var dot = host.indexOf(".");
        if (dot < 0) return false;
        host = host.slice(dot + 1);
    }
}
function FindProxyForURL(url, host) {
    host = corPacFold(host).replace(/\.$/, "");
    if (host === "::1" || host === "[::1]" ||
        (host.indexOf(":") < 0 && host.indexOf(".") < 0) ||
        host.slice(-10) === ".localhost" || /^127(?:\.[0-9]{1,3}){3}$/.test(host)) return "DIRECT";
    if (corPacRules.suffixes) return corPacDomainListMatches(host, corPacRules) ? corPacProxy : "DIRECT";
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
        Ok(())
    }

    #[test]
    fn long_wildcard_near_misses_finish_in_pac() -> anyhow::Result<()> {
        let mut list = format!("{HEADER}\n");
        for index in 0..25 {
            list.push_str(&format!("*{}{index:02}*\n", "a".repeat(998)));
        }
        let rules = Rules::parse(list.as_bytes())?;
        let miss = format!("https://example.test/{}", "a".repeat(8192));
        let hit = format!("{miss}24");
        let cases = [
            (miss.as_str(), "example.test", Decision::Direct),
            (hit.as_str(), "example.test", Decision::Proxy),
        ];
        for &(url, host, expected) in &cases {
            assert_eq!(rules.decide(url, host), expected);
        }
        if let Some(node) = env::var_os("COR_PAC_NODE") {
            run_node(&node, &rules, &cases)?;
            println!("Node checked 25 long near-miss rules and a positive match");
        }
        Ok(())
    }

    #[test]
    fn mixed_separator_near_misses_finish_in_pac() -> anyhow::Result<()> {
        let mut list = format!("{HEADER}\n");
        let repeated = "a^".repeat(498);
        let markers = (0..25)
            .map(|index| format!("{index:02}"))
            .collect::<Vec<_>>();
        for marker in &markers {
            list.push_str(&format!("*{repeated}{marker}*\n"));
        }
        let miss = format!(
            "https://example.test/{}c/b/{}",
            "a/".repeat(4085),
            markers.join("/")
        );
        let hit = format!("{miss}/{}24", "a/".repeat(498));
        let cases = [
            (miss.as_str(), "example.test", Decision::Direct),
            (hit.as_str(), "example.test", Decision::Proxy),
        ];
        let rules = Rules::parse(list.as_bytes())?;
        if let Some(node) = env::var_os("COR_PAC_NODE") {
            run_node(&node, &rules, &cases)?;
            println!("Node checked 25 mixed-separator near misses and a positive match");
        }
        for &(url, host, expected) in &cases {
            assert_eq!(rules.decide(url, host), expected);
        }
        Ok(())
    }

    #[test]
    fn mixed_separator_long_patterns_skip_inactive_words() -> anyhow::Result<()> {
        let mut list = format!("{HEADER}\n");
        let repeated = "a^".repeat(4000);
        let markers = (0..25)
            .map(|index| format!("{index:02}"))
            .collect::<Vec<_>>();
        for marker in &markers {
            list.push_str(&format!("*{repeated}{marker}*\n"));
        }
        let suffix = markers.join("/");
        let inactive = format!("https://example.test/{}c/b/{suffix}", "b/".repeat(4085));
        let short_lived = format!("https://example.test/{}c/b/{suffix}", "a/b/".repeat(2042));
        let carry_then_fail = format!("{}b/", "a/".repeat(17)).repeat(227);
        let carried = format!("https://example.test/{carry_then_fail}c/b/{suffix}");
        let hit = format!("https://example.test/{}24", "a/".repeat(4000));
        let cases = [
            (inactive.as_str(), "example.test", Decision::Direct),
            (short_lived.as_str(), "example.test", Decision::Direct),
            (carried.as_str(), "example.test", Decision::Direct),
            (hit.as_str(), "example.test", Decision::Proxy),
        ];
        let rules = Rules::parse(list.as_bytes())?;
        if let Some(node) = env::var_os("COR_PAC_NODE") {
            run_node(&node, &rules, &cases)?;
            println!("Node checked inactive, short-lived, carried and complete mixed prefixes");
        }
        for &(url, host, expected) in &cases {
            assert_eq!(rules.decide(url, host), expected);
        }
        Ok(())
    }

    #[test]
    fn patterns_can_exceed_one_kibibyte() -> anyhow::Result<()> {
        let path = "a".repeat(4096);
        let list = format!(
            "{HEADER}\n||example.test/{path}^*end|\n|https://mixed.test/*middle^end|\n|https://mixed.test/*finish^|\n"
        );
        let rules = Rules::parse(list.as_bytes())?;
        let hit = format!("https://sub.example.test/{path}/part/end");
        let wrong_separator = format!("https://sub.example.test/{path}_part/end");
        let wrong_boundary = format!("https://fakeexample.test/{path}/part/end");
        let wrong_end = format!("{hit}ing");
        let cases = [
            (hit.as_str(), "sub.example.test", Decision::Proxy),
            (
                wrong_separator.as_str(),
                "sub.example.test",
                Decision::Direct,
            ),
            (
                wrong_boundary.as_str(),
                "fakeexample.test",
                Decision::Direct,
            ),
            (wrong_end.as_str(), "sub.example.test", Decision::Direct),
            (
                "https://mixed.test/middle.end/middle/end",
                "mixed.test",
                Decision::Proxy,
            ),
            (
                "https://mixed.test/middle💡end",
                "mixed.test",
                Decision::Proxy,
            ),
            (
                "https://mixed.test/middle%20end",
                "mixed.test",
                Decision::Direct,
            ),
            ("https://mixed.test/finish", "mixed.test", Decision::Proxy),
            ("https://mixed.test/finish/", "mixed.test", Decision::Proxy),
            (
                "https://mixed.test/finish__",
                "mixed.test",
                Decision::Direct,
            ),
        ];
        for &(url, host, expected) in &cases {
            assert_eq!(rules.decide(url, host), expected);
        }
        if let Some(node) = env::var_os("COR_PAC_NODE") {
            run_node(&node, &rules, &cases)?;
            println!(
                "Node checked {} long-pattern and separator cases",
                cases.len()
            );
        }
        Ok(())
    }

    #[test]
    fn mixed_separators_cross_words_and_accept_eof() -> anyhow::Result<()> {
        let repeated = "a^".repeat(16);
        let list = format!(
            "{HEADER}\n|https://example.test/*{repeated}end|\n|https://optional.test/*mark{}|\n",
            "^".repeat(65)
        );
        let rules = Rules::parse(list.as_bytes())?;
        let hit = format!("https://example.test/first/{}end", "a/".repeat(16));
        let miss = hit.replace("a/end", "a_end");
        let complete = format!("https://optional.test/mark{}", "/".repeat(65));
        let longer = format!("{complete}/");
        let cases = [
            (hit.as_str(), "example.test", Decision::Proxy),
            (miss.as_str(), "example.test", Decision::Direct),
            (
                "https://optional.test/mark",
                "optional.test",
                Decision::Proxy,
            ),
            (
                "https://optional.test/mark/💡",
                "optional.test",
                Decision::Proxy,
            ),
            (
                "https://optional.test/mark/x",
                "optional.test",
                Decision::Direct,
            ),
            (complete.as_str(), "optional.test", Decision::Proxy),
            (longer.as_str(), "optional.test", Decision::Direct),
        ];
        for &(url, host, expected) in &cases {
            assert_eq!(rules.decide(url, host), expected);
        }
        if let Some(node) = env::var_os("COR_PAC_NODE") {
            run_node(&node, &rules, &cases)?;
            println!(
                "Node checked {} cross-word and nullable separator cases",
                cases.len()
            );
        }
        Ok(())
    }

    #[test]
    fn frozen_expressions_use_the_actual_hostname() -> anyhow::Result<()> {
        let rules = Rules::parse(FIXTURE.as_bytes())?;
        let unicode_user = format!("http://{}blogspot.test@real.test/", "é".repeat(130));
        let cases = [
            (unicode_user.as_str(), "real.test", Decision::Direct),
            (
                "https://éablogspot.test/",
                "éablogspot.test",
                Decision::Direct,
            ),
            (
                "http://ablogspot.test@real.test/",
                "real.test",
                Decision::Direct,
            ),
            (
                "http://real.test?q=ablogspot.test",
                "real.test",
                Decision::Direct,
            ),
            (
                "http://real.test#abcblogspot.test",
                "real.test",
                Decision::Direct,
            ),
            (
                "http://real.test:81/path/ablogspot.test",
                "real.test",
                Decision::Direct,
            ),
            (
                "https://user@ablogspot.test:81/",
                "ablogspot.test",
                Decision::Proxy,
            ),
            (
                "https://user@ni5.xn--ngstr-lra8j.com",
                "ni5.xn--ngstr-lra8j.com",
                Decision::Proxy,
            ),
            (
                "https://ni5.xn--ngstr-lra8j.com:81",
                "ni5.xn--ngstr-lra8j.com",
                Decision::Proxy,
            ),
            (
                "https://ni5.xn--ngstr-lra8j.com?#",
                "ni5.xn--ngstr-lra8j.com",
                Decision::Proxy,
            ),
        ];
        for &(url, host, expected) in &cases {
            assert_eq!(rules.decide(url, host), expected, "{url}");
        }
        if let Some(node) = env::var_os("COR_PAC_NODE") {
            run_node(&node, &rules, &cases)?;
            println!(
                "Node checked {} hostname and URL delimiter cases",
                cases.len()
            );
        }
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
    fn clash_domain_payload_keeps_exact_and_suffix_semantics() -> Result<()> {
        let raw = "\u{feff}# Domain provider\n---\npayload:\n  - 'one.example.test'\n  - '+.two.example.test'\n  - '+.TWO.EXAMPLE.TEST.'\n  - '+.localhost'\n";
        let rules = Rules::parse(raw.as_bytes())?;
        assert_eq!(rules.counts(), (3, 0));
        let cases = [
            (
                "https://one.example.test/",
                "ONE.EXAMPLE.TEST.",
                Decision::Proxy,
            ),
            (
                "https://sub.one.example.test/",
                "sub.one.example.test",
                Decision::Direct,
            ),
            (
                "https://two.example.test/",
                "two.example.test",
                Decision::Proxy,
            ),
            (
                "https://a.b.two.example.test/",
                "a.b.two.example.test",
                Decision::Proxy,
            ),
            (
                "https://not-two.example.test/",
                "not-two.example.test",
                Decision::Direct,
            ),
            (
                "https://two.example.test.evil.test/",
                "two.example.test.evil.test",
                Decision::Direct,
            ),
            ("https://a.localhost/", "a.localhost", Decision::Direct),
        ];
        for (url, host, expected) in cases {
            assert_eq!(rules.decide(url, host), expected, "{host}");
        }
        if let Some(node) = env::var_os("COR_PAC_NODE") {
            run_node(&node, &rules, &cases)?;
        }
        Ok(())
    }

    #[test]
    fn clash_domain_payload_rejects_data_outside_the_supported_subset() {
        for input in [
            "payload: []",
            "payload: [null]",
            "payload: ['+.']",
            "payload: ['*.example.test']",
            "payload: ['.example.test']",
            "payload: ['DOMAIN-SUFFIX,example.test']",
            "payload: ['192.0.2.0/24']",
            "payload: ['https://example.test/path']",
            "payload: [example.test]\nproxies: []",
        ] {
            assert!(Rules::parse(input.as_bytes()).is_err(), "{input}");
        }
    }

    #[test]
    fn loyalsoldier_fixture_fits_the_browser_script_limit() -> Result<()> {
        let Some(path) = env::var_os("COR_PAC_LOYALSOLDIER_FIXTURE") else {
            return Ok(());
        };
        let input = fs::read(path)?;
        let rules = Rules::parse(&input)?;
        let script_len = rules.render(u16::MAX)?.len();
        let (count, exceptions) = rules.counts();
        assert!(count > 20_000);
        assert_eq!(exceptions, 0);
        assert!(script_len <= 1024 * 1024);
        println!(
            "Loyalsoldier: {count} entries, {} input bytes, {script_len} PAC bytes",
            input.len()
        );
        let cases = [
            ("https://cursor.com/", "cursor.com", Decision::Proxy),
            ("https://www.figma.com/", "www.figma.com", Decision::Proxy),
            ("https://example.test/", "example.test", Decision::Direct),
        ];
        for (url, host, expected) in cases {
            assert_eq!(rules.decide(url, host), expected, "{host}");
        }
        if let Some(node) = env::var_os("COR_PAC_NODE") {
            run_node(&node, &rules, &cases)?;
        }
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
