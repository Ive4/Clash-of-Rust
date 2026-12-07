use base64::{Engine, engine::general_purpose};
use regex::Regex;
use reqwest::header::{CONTENT_DISPOSITION, HeaderMap};
use std::sync::LazyLock;
use yaml_serde::{Mapping, Value};

pub(super) fn from_document(raw: &str, document: &Mapping) -> Option<String> {
    document
        .get("profile-title")
        .and_then(Value::as_str)
        .and_then(profile_title)
        .or_else(|| {
            raw.trim_start_matches('\u{feff}')
                .lines()
                .take(10)
                .filter_map(|line| line.strip_prefix('#'))
                .filter_map(|comment| comment.split_once(':'))
                .filter(|(key, _)| key.trim().eq_ignore_ascii_case("profile-title"))
                .find_map(|(_, title)| profile_title(title))
        })
        .or_else(|| {
            document
                .get("name")
                .and_then(Value::as_str)
                .and_then(usable_title)
        })
}

pub(super) fn from_headers(headers: &HeaderMap) -> Option<String> {
    headers
        .get("profile-title")
        .and_then(|value| str::from_utf8(value.as_bytes()).ok())
        .and_then(profile_title)
        .or_else(|| {
            let value = headers.get(CONTENT_DISPOSITION)?;
            disposition_title(str::from_utf8(value.as_bytes()).ok()?)
        })
}

fn profile_title(value: &str) -> Option<String> {
    let value = value.trim();
    if let Some(encoded) = value.strip_prefix("base64:") {
        let encoded = encoded.trim();
        let decoded = general_purpose::STANDARD
            .decode(encoded)
            .or_else(|_| general_purpose::STANDARD_NO_PAD.decode(encoded))
            .ok()?;
        usable_title(str::from_utf8(&decoded).ok()?)
    } else {
        usable_title(value)
    }
}

fn disposition_title(value: &str) -> Option<String> {
    static PARAMETERS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#";\s*([^\s=;]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;"]*))"#).unwrap()
    });
    let mut filename = None;
    for parameter in PARAMETERS.captures_iter(value) {
        let key = &parameter[1];
        let value = parameter.get(2).or_else(|| parameter.get(3))?.as_str();
        if key.eq_ignore_ascii_case("filename*") {
            if let Some(title) = extended_filename(value.trim())
                .as_deref()
                .and_then(filename_title)
            {
                return Some(title);
            }
        } else if key.eq_ignore_ascii_case("filename") && filename.is_none() {
            filename = filename_title(&value.replace(r#"\""#, "\""));
        }
    }
    filename
}

fn extended_filename(value: &str) -> Option<String> {
    let (charset, rest) = value.split_once('\'')?;
    let (_, encoded) = rest.split_once('\'')?;
    if !charset.eq_ignore_ascii_case("utf-8") {
        return None;
    }
    let mut decoded = Vec::with_capacity(encoded.len());
    let mut bytes = encoded.bytes();
    while let Some(byte) = bytes.next() {
        decoded.push(if byte == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)? as u8;
            let low = char::from(bytes.next()?).to_digit(16)? as u8;
            high << 4 | low
        } else {
            byte
        });
    }
    String::from_utf8(decoded).ok()
}

fn filename_title(value: &str) -> Option<String> {
    let basename = value.rsplit(['/', '\\']).next()?.trim();
    let stem = match basename.rsplit_once('.') {
        Some((stem, ext))
            if ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml") =>
        {
            stem
        }
        _ => basename,
    };
    usable_title(stem).filter(|title| !matches!(title.as_str(), "." | ".."))
}

fn usable_title(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty() && !value.chars().any(char::is_control)).then(|| value.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_metadata_prefers_valid_titles_and_utf8_filenames() {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_DISPOSITION,
            r#"attachment; filename="fallback; 1.yml"; FILENAME*=UTF-8'zh'%E6%B5%8B%E8%AF%95+.YAML"#
                .parse()
                .unwrap(),
        );
        assert_eq!(from_headers(&headers).as_deref(), Some("测试+"));

        headers.insert("profile-title", "base64:5rWL6K+V".parse().unwrap());
        assert_eq!(from_headers(&headers).as_deref(), Some("测试"));
        headers.insert("profile-title", "Provider title".parse().unwrap());
        assert_eq!(from_headers(&headers).as_deref(), Some("Provider title"));

        headers.insert("profile-title", "base64:G10=".parse().unwrap());
        headers.insert(
            CONTENT_DISPOSITION,
            r#"attachment; filename="fallback; 1.yml"; filename*=UTF-8''bad%OO"#
                .parse()
                .unwrap(),
        );
        assert_eq!(from_headers(&headers).as_deref(), Some("fallback; 1"));
        headers.remove(CONTENT_DISPOSITION);
        assert_eq!(from_headers(&headers), None);
    }
}
