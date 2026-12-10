//! Fetch and install import plugins directly from GitHub repositories
//! (`owner/repo`, `owner/repo@ref`, `owner/repo/subdir@ref`, or GitHub tree URLs).

use super::{
    manifest::{MAX_PLUGIN_BYTES, PluginManifest},
    store::InstalledPlugin,
};
use crate::{
    config::Store,
    network::{Route, request_error},
};
use anyhow::{Context, Result, bail, ensure};
use reqwest::Url;
use std::{path::Path, time::Duration};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GitHubPluginSpec {
    pub owner: String,
    pub repo: String,
    pub git_ref: Option<String>,
    pub subdir: Option<String>,
}

impl GitHubPluginSpec {
    pub fn display_source(&self) -> String {
        let mut out = format!("{}/{}", self.owner, self.repo);
        if let Some(subdir) = &self.subdir {
            out.push('/');
            out.push_str(subdir);
        }
        if let Some(git_ref) = &self.git_ref {
            out.push('@');
            out.push_str(git_ref);
        }
        out
    }

    fn raw_url(&self, git_ref: &str, filename: &str) -> Result<Url> {
        let prefix = match &self.subdir {
            Some(sub) => format!("{sub}/"),
            None => String::new(),
        };
        let raw = format!(
            "https://raw.githubusercontent.com/{}/{}/{}/{}{}",
            self.owner, self.repo, git_ref, prefix, filename
        );
        Url::parse(&raw).context("无法构造 GitHub 原始文件地址")
    }
}

fn valid_github_segment(segment: &str) -> bool {
    !segment.is_empty()
        && segment.len() <= 100
        && segment != "."
        && segment != ".."
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_subdir(subdir: &str) -> bool {
    !subdir.is_empty() && subdir.len() <= 200 && subdir.split('/').all(valid_github_segment)
}

fn valid_git_ref(git_ref: &str) -> bool {
    !git_ref.is_empty()
        && git_ref.len() <= 128
        && !git_ref.contains("..")
        && !git_ref.starts_with('/')
        && !git_ref.ends_with('/')
        && git_ref
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
}

/// Parse `owner/repo`, `owner/repo@ref`, `owner/repo/subdir@ref`, or
/// `https://github.com/owner/repo[/tree/ref[/subdir]]`.
/// Returns `None` if the input looks like a local path rather than a GitHub reference.
pub fn parse_github_spec(input: &str) -> Result<Option<GitHubPluginSpec>> {
    let trimmed = input.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(None);
    }

    // Full GitHub URL form
    if let Ok(url) = Url::parse(trimmed) {
        if matches!(url.scheme(), "http" | "https") {
            let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
            if host != "github.com" && host != "www.github.com" {
                bail!("暂仅支持 GitHub 仓库地址（github.com）或 owner/repo 格式");
            }
            let segments: Vec<&str> = url
                .path_segments()
                .map(|s| s.filter(|part| !part.is_empty()).collect())
                .unwrap_or_default();
            ensure!(
                segments.len() >= 2,
                "GitHub 地址格式无效，应为 https://github.com/owner/repo"
            );
            let owner = segments[0];
            let repo = segments[1].trim_end_matches(".git");
            ensure!(
                valid_github_segment(owner) && valid_github_segment(repo),
                "GitHub 仓库名称无效"
            );
            let (git_ref, subdir) = if segments.len() >= 4 && segments[2] == "tree" {
                let git_ref = segments[3];
                ensure!(valid_git_ref(git_ref), "GitHub 分支或标签名无效");
                let subdir = if segments.len() > 4 {
                    let sub = segments[4..].join("/");
                    ensure!(valid_subdir(&sub), "GitHub 子目录路径无效");
                    Some(sub)
                } else {
                    None
                };
                (Some(git_ref.to_owned()), subdir)
            } else if segments.len() == 2 {
                (None, None)
            } else {
                bail!("不支持的 GitHub 路径格式，请使用 owner/repo 或 /tree/<分支>/<子目录>");
            };
            return Ok(Some(GitHubPluginSpec {
                owner: owner.to_owned(),
                repo: repo.to_owned(),
                git_ref,
                subdir,
            }));
        }
        // Windows drive letters like C:\... parse as URL with 1-char scheme; treat as local path.
        if url.scheme().len() > 1 {
            return Ok(None);
        }
    }

    // Local path heuristics: Windows drive, backslashes, leading dot/slash, or existing directory.
    if trimmed.contains('\\')
        || trimmed.starts_with('/')
        || trimmed.starts_with('.')
        || trimmed.starts_with('~')
        || (trimmed.len() >= 2 && trimmed.as_bytes()[1] == b':')
        || Path::new(trimmed).exists()
    {
        return Ok(None);
    }

    // Shorthand: owner/repo[/subdir][@ref]
    let (path_part, git_ref) = match trimmed.split_once('@') {
        Some((left, right)) => {
            ensure!(valid_git_ref(right), "GitHub 分支或标签名无效：{right}");
            (left, Some(right.to_owned()))
        }
        None => (trimmed, None),
    };
    let parts: Vec<&str> = path_part.split('/').collect();
    if parts.len() < 2 {
        return Ok(None);
    }
    let owner = parts[0];
    let repo = parts[1].trim_end_matches(".git");
    if !valid_github_segment(owner) || !valid_github_segment(repo) {
        return Ok(None);
    }
    let subdir = if parts.len() > 2 {
        let sub = parts[2..].join("/");
        ensure!(valid_subdir(&sub), "GitHub 子目录路径无效：{sub}");
        Some(sub)
    } else {
        None
    };

    Ok(Some(GitHubPluginSpec {
        owner: owner.to_owned(),
        repo: repo.to_owned(),
        git_ref,
        subdir,
    }))
}

async fn download_raw_file(url: &Url, routes: &[Route]) -> Result<Option<Vec<u8>>> {
    let routes = if routes.is_empty() {
        vec![Route {
            label: "直连",
            proxy: None,
        }]
    } else {
        routes.to_vec()
    };

    let mut errors = Vec::new();
    for route in &routes {
        let client = route
            .apply(
                crate::network::client_builder()
                    .https_only(true)
                    .connect_timeout(Duration::from_secs(6))
                    .read_timeout(Duration::from_secs(15))
                    .timeout(Duration::from_secs(30)),
            )?
            .build()
            .context("无法创建 GitHub 插件下载客户端")?;

        match client.get(url.clone()).send().await {
            Ok(mut resp) => {
                if resp.status() == reqwest::StatusCode::NOT_FOUND {
                    return Ok(None);
                }
                if !resp.status().is_success() {
                    errors.push(format!("{}：HTTP {}", route.label, resp.status().as_u16()));
                    continue;
                }
                let mut bytes = Vec::new();
                while let Some(chunk) = resp
                    .chunk()
                    .await
                    .map_err(|err| request_error(err, "读取 GitHub 插件文件失败"))?
                {
                    ensure!(
                        bytes.len().saturating_add(chunk.len()) <= MAX_PLUGIN_BYTES,
                        "GitHub 插件文件超过 1 MiB 限制"
                    );
                    bytes.extend_from_slice(&chunk);
                }
                return Ok(Some(bytes));
            }
            Err(err) => {
                let msg = request_error(err, "连接 GitHub 失败");
                errors.push(format!("{}：{msg}", route.label));
            }
        }
    }
    bail!("下载失败（{}）", errors.join("；"))
}

pub async fn install_import_plugin_from_github(
    store: &Store,
    spec: &GitHubPluginSpec,
    routes: &[Route],
) -> Result<InstalledPlugin> {
    let candidate_refs: Vec<&str> = match spec.git_ref.as_deref() {
        Some(explicit) => vec![explicit],
        None => vec!["main", "master"],
    };

    let mut resolved: Option<(&str, Vec<u8>)> = None;
    for git_ref in &candidate_refs {
        let manifest_url = spec.raw_url(git_ref, "manifest.json")?;
        if let Some(bytes) = download_raw_file(&manifest_url, routes).await? {
            resolved = Some((git_ref, bytes));
            break;
        }
    }

    let (git_ref, manifest_bytes) = resolved.with_context(|| {
        format!(
            "在 GitHub 仓库 {} 中未找到 manifest.json（已尝试分支：{}）",
            spec.display_source(),
            candidate_refs.join(" / ")
        )
    })?;

    let manifest = PluginManifest::parse_json(&manifest_bytes)?;
    let entry_url = spec.raw_url(git_ref, &manifest.entry)?;
    let entry_bytes = download_raw_file(&entry_url, routes)
        .await?
        .with_context(|| {
            format!(
                "在 GitHub 仓库 {}（分支 {}）中未找到入口脚本 {}",
                spec.display_source(),
                git_ref,
                manifest.entry
            )
        })?;

    store.install_import_plugin_bytes(&manifest_bytes, &entry_bytes)
}

/// Install an import plugin from either a GitHub reference (`owner/repo`,
/// `owner/repo/subdir@branch`, `https://github.com/owner/repo`) or a local directory.
pub async fn install_import_plugin_from_source(
    store: &Store,
    source: &str,
    routes: &[Route],
) -> Result<InstalledPlugin> {
    let trimmed = source.trim();
    ensure!(
        !trimmed.is_empty(),
        "请输入 GitHub 仓库（如 ive4/Clash-Plugins）或本地插件目录"
    );
    if let Some(spec) = parse_github_spec(trimmed)? {
        install_import_plugin_from_github(store, &spec, routes).await
    } else {
        store.install_import_plugin(Path::new(trimmed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_shorthand_subdir_ref_and_url() {
        assert_eq!(
            parse_github_spec("ive4/Clash-Plugins").unwrap(),
            Some(GitHubPluginSpec {
                owner: "ive4".into(),
                repo: "Clash-Plugins".into(),
                git_ref: None,
                subdir: None,
            })
        );
        assert_eq!(
            parse_github_spec("ive4/Clash-Plugins/nextin@v1.0.0").unwrap(),
            Some(GitHubPluginSpec {
                owner: "ive4".into(),
                repo: "Clash-Plugins".into(),
                git_ref: Some("v1.0.0".into()),
                subdir: Some("nextin".into()),
            })
        );
        assert_eq!(
            parse_github_spec("https://github.com/ive4/Clash-Plugins/tree/main/plugins/nextin")
                .unwrap(),
            Some(GitHubPluginSpec {
                owner: "ive4".into(),
                repo: "Clash-Plugins".into(),
                git_ref: Some("main".into()),
                subdir: Some("plugins/nextin".into()),
            })
        );
        assert_eq!(parse_github_spec("D:\\plugins\\nextin").unwrap(), None);
        assert_eq!(parse_github_spec("./local-plugin").unwrap(), None);
    }
}
