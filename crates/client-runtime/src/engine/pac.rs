//! A loopback-only endpoint for the desktop's proxy auto-configuration script.
use super::pac_subscription::Snapshot;
use anyhow::{Context, Result, ensure};
use std::{net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

const PATH: &str = "/proxy.pac";
const REQUEST_LIMIT: u64 = 8192;
const CLIENT_LIMIT: usize = 16;

pub(super) struct Server {
    url: String,
    revision: String,
    script: Arc<str>,
    snapshot: Snapshot,
    task: JoinHandle<()>,
}

impl Server {
    pub(super) fn start(script: String, revision: &str) -> Result<Self> {
        ensure!(
            !revision.is_empty() && revision.bytes().all(|byte| byte.is_ascii_alphanumeric()),
            "PAC 版本无效"
        );
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .context("无法启动本机 PAC 服务")?;
        let authority = listener.local_addr()?.to_string();
        let path = format!("/{revision}{PATH}");
        let url = format!("http://{authority}{path}");
        listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(listener)?;
        let script: Arc<str> = Arc::from(script);
        let task = tokio::spawn(serve(
            listener,
            Arc::from(authority),
            Arc::from(path),
            script.clone(),
        ));
        Ok(Self {
            url,
            revision: revision.into(),
            script,
            snapshot: Snapshot::default(),
            task,
        })
    }

    pub(super) async fn start_ready(
        script: String,
        revision: &str,
        snapshot: Snapshot,
    ) -> Result<Self> {
        let mut server = Self::start(script, revision)?;
        server.verify().await?;
        server.set_snapshot(snapshot);
        Ok(server)
    }

    pub(super) fn url(&self) -> &str {
        &self.url
    }

    pub(super) fn set_snapshot(&mut self, snapshot: Snapshot) {
        self.snapshot = snapshot;
    }

    pub(super) async fn verify(&self) -> Result<()> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()?;
        let bytes = client
            .get(self.url())
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        ensure!(
            bytes.as_ref() == self.script.as_bytes(),
            "本机 PAC 服务内容不匹配"
        );
        Ok(())
    }

    pub(super) fn running(&self) -> bool {
        !self.task.is_finished()
    }
}

/// Keep both endpoints alive while native settings can still refer to either.
#[derive(Default)]
pub(super) struct Servers {
    active: Option<Server>,
    retained: Option<Server>,
}

impl Servers {
    #[cfg(test)]
    pub(super) fn has_retained(&self) -> bool {
        self.retained.is_some()
    }

    fn find(&self, url: &str) -> Option<&Server> {
        [self.active.as_ref(), self.retained.as_ref()]
            .into_iter()
            .flatten()
            .find(|server| server.running() && server.url() == url)
    }

    pub(super) fn contains(&self, url: &str) -> bool {
        self.find(url).is_some()
    }

    pub(super) fn matches(&self, url: &str, revision: &str) -> bool {
        self.find(url)
            .is_some_and(|server| server.revision == revision)
    }

    pub(super) fn snapshot(&self, url: &str) -> Option<&Snapshot> {
        self.find(url).map(|server| &server.snapshot)
    }

    pub(super) fn select(&mut self, url: &str) -> Result<()> {
        ensure!(self.contains(url), "当前 PAC 服务已不可用");
        if self
            .active
            .as_ref()
            .is_none_or(|server| server.url() != url)
        {
            std::mem::swap(&mut self.active, &mut self.retained);
        }
        Ok(())
    }

    pub(super) fn commit_snapshot(&mut self, url: &str, snapshot: Snapshot) {
        if self.select(url).is_ok()
            && let Some(active) = self.active.as_mut()
        {
            active.set_snapshot(snapshot);
        }
    }

    pub(super) fn start(&mut self, server: Server) {
        self.active = Some(server);
    }

    pub(super) fn retain(&mut self, server: Server) {
        self.retained = Some(server);
    }

    pub(super) fn replace(
        &mut self,
        candidate: Server,
        mut apply: impl FnMut(&str, &str) -> Result<()>,
        publish: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let previous = self.active.as_ref().context("当前 PAC 服务已不可用")?;
        self.retained = Some(candidate);
        let candidate = self.retained.as_ref().unwrap();
        apply(previous.url(), candidate.url())?;
        if let Err(error) = publish() {
            return match apply(candidate.url(), previous.url()) {
                Ok(()) => {
                    self.retained = None;
                    Err(error)
                }
                Err(restore) => Err(error.context(format!("恢复原 PAC 地址失败：{restore:#}"))),
            };
        }
        self.active = self.retained.take();
        Ok(())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) fn builtin_script(mixed_port: u16) -> Result<String> {
    ensure!(mixed_port != 0, "代理端口无效");
    Ok(format!(
        r#"function FindProxyForURL(url, host) {{
    host = host.toLowerCase().replace(/\.$/, "");
    if (host == "::1" || host == "[::1]" ||
        (host.indexOf(":") < 0 && isPlainHostName(host)) ||
        dnsDomainIs(host, ".localhost") || /^127(?:\.[0-9]{{1,3}}){{3}}$/.test(host)) {{
        return "DIRECT";
    }}
    return "PROXY 127.0.0.1:{mixed_port}";
}}
"#
    ))
}

async fn serve(listener: TcpListener, authority: Arc<str>, path: Arc<str>, script: Arc<str>) {
    let response: Arc<str> = Arc::from(format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n\
         Cache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
        script.len(),
        script
    ));
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            incoming = listener.accept(), if clients.len() < CLIENT_LIMIT => {
                let Ok((stream, _)) = incoming else { break };
                let authority = Arc::clone(&authority);
                let response = Arc::clone(&response);
                let path = Arc::clone(&path);
                clients.spawn(async move {
                    let _ = timeout(Duration::from_secs(3), reply(stream, &authority, &path, &response)).await;
                });
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
        }
    }
}

async fn reply(
    mut stream: TcpStream,
    authority: &str,
    path: &str,
    response: &str,
) -> std::io::Result<()> {
    let valid = {
        let mut request = BufReader::new((&mut stream).take(REQUEST_LIMIT));
        let mut line = String::new();
        request.read_line(&mut line).await?;
        let mut parts = line.split_ascii_whitespace();
        let get = parts.next() == Some("GET") && parts.next() == Some(path);
        let version = parts.next();
        let mut host_matches = version == Some("HTTP/1.0");
        let get = get && matches!(version, Some("HTTP/1.0" | "HTTP/1.1")) && parts.next().is_none();

        let mut got_host = false;
        loop {
            line.clear();
            if request.read_line(&mut line).await? == 0 {
                return Ok(());
            }
            if line == "\r\n" {
                break get && host_matches;
            }
            if let Some((key, value)) = line.split_once(':')
                && key.eq_ignore_ascii_case("Host")
            {
                // Only the URL registered with the OS may retrieve this script.
                host_matches = !got_host && value.trim() == authority;
                got_host = true;
            }
        }
    };
    let response = if valid {
        response
    } else {
        "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    };
    stream.write_all(response.as_bytes()).await
}

/// A port restart keeps the PAC lease and listeners outside the core process lifecycle.
pub(super) trait CoreRestart {
    async fn stop_core(&mut self) -> Result<()>;
    fn configure(&mut self, settings: &crate::config::Settings) -> Result<()>;
    async fn start_core(&mut self) -> Result<()>;
    fn switch_pac(&mut self) -> Result<()>;
}

pub(super) async fn restart_core_preserving_pac(
    restart: &mut impl CoreRestart,
    original: &crate::config::Settings,
    requested: &crate::config::Settings,
) -> Result<()> {
    restart.stop_core().await?;
    let result = async {
        restart.configure(requested)?;
        restart.start_core().await?;
        restart.switch_pac()
    }
    .await;
    if let Err(error) = result {
        restart
            .stop_core()
            .await
            .context("设置应用失败，停止新内核失败")?;
        restart.configure(original)?;
        restart
            .start_core()
            .await
            .context("设置已恢复，但旧内核重新启动失败")?;
        return Err(error.context("设置应用失败，已恢复旧端口与内核运行状态"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn serves_only_the_pac_path_and_addresses_the_current_mixed_port() {
        let server = Server::start(builtin_script(7897).unwrap(), "builtin").unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let response = client.get(server.url()).send().await.unwrap();
        assert!(response.status().is_success());
        assert_eq!(
            response.headers()["content-type"],
            "application/x-ns-proxy-autoconfig"
        );
        let script = response.text().await.unwrap();
        assert!(script.contains("function FindProxyForURL"));
        assert!(script.contains(r#"return "PROXY 127.0.0.1:7897";"#));
        assert!(!script.contains("7890"));
        assert_eq!(
            client
                .get(server.url().replace(PATH, "/other"))
                .send()
                .await
                .unwrap()
                .status(),
            reqwest::StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn pac_native_switch_port_restart_keeps_old_endpoint_on_core_or_native_failure() {
        use crate::config::Settings;

        struct Restart {
            servers: Servers,
            candidate: Option<Server>,
            old_url: String,
            client: reqwest::Client,
            configured: u16,
            started: Vec<u16>,
            fail_core: bool,
            fail_native: bool,
            switched: bool,
        }

        impl CoreRestart for Restart {
            async fn stop_core(&mut self) -> Result<()> {
                let script = self
                    .client
                    .get(&self.old_url)
                    .send()
                    .await?
                    .error_for_status()?
                    .text()
                    .await?;
                assert!(script.contains("PROXY 127.0.0.1:17890"));
                Ok(())
            }

            fn configure(&mut self, settings: &Settings) -> Result<()> {
                self.configured = settings.mixed_port;
                Ok(())
            }

            async fn start_core(&mut self) -> Result<()> {
                self.started.push(self.configured);
                if self.fail_core && self.configured == 17891 {
                    anyhow::bail!("fixture replacement core failed");
                }
                assert!(self.servers.contains(&self.old_url));
                Ok(())
            }

            fn switch_pac(&mut self) -> Result<()> {
                assert_eq!(self.started.as_slice(), [17891]);
                let result = self.servers.replace(
                    self.candidate.take().unwrap(),
                    |old, _| {
                        assert_eq!(old, self.old_url);
                        ensure!(!self.fail_native, "fixture native rejection");
                        Ok(())
                    },
                    || Ok(()),
                );
                self.switched = result.is_ok();
                result
            }
        }

        let before = Settings {
            mixed_port: 17890,
            ..Settings::default()
        };
        let after = Settings {
            mixed_port: 17891,
            ..before.clone()
        };
        for (fail_core, fail_native) in [(false, false), (true, false), (false, true)] {
            let old =
                Server::start_ready(builtin_script(17890).unwrap(), "old", Snapshot::default())
                    .await
                    .unwrap();
            let candidate =
                Server::start_ready(builtin_script(17891).unwrap(), "next", Snapshot::default())
                    .await
                    .unwrap();
            let client = reqwest::Client::builder().no_proxy().build().unwrap();
            let candidate_url = candidate.url().to_owned();
            let old_url = old.url().to_owned();
            let mut servers = Servers::default();
            servers.start(old);
            let mut restart = Restart {
                servers,
                candidate: Some(candidate),
                old_url,
                client,
                configured: 17890,
                started: vec![],
                fail_core,
                fail_native,
                switched: false,
            };
            let result = restart_core_preserving_pac(&mut restart, &before, &after).await;
            if fail_core || fail_native {
                assert!(result.is_err());
                assert_eq!(restart.configured, 17890);
                assert_eq!(restart.started, [17891, 17890]);
                assert!(restart.servers.contains(&restart.old_url));
                assert!(!restart.switched);
            } else {
                assert!(result.is_ok());
                assert!(!restart.servers.contains(&restart.old_url));
                assert!(restart.servers.contains(&candidate_url));
                assert!(restart.switched);
            }
        }
    }

    #[tokio::test]
    async fn pac_native_switch_prepare_serves_exact_script_before_returning() {
        let script = builtin_script(17897).unwrap();
        let ready = Server::start_ready(script.clone(), "fixture", Snapshot::default())
            .await
            .unwrap();
        let read = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(ready.url())
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(read, script);
        assert!(read.contains("PROXY 127.0.0.1:17897"));
    }

    #[tokio::test]
    async fn pac_native_switch_preserves_old_url_on_rejection() {
        let original = builtin_script(7890).unwrap();
        let old = Server::start(original.clone(), "old").unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let body = |url: String| {
            let client = client.clone();
            async move { client.get(url).send().await.unwrap().text().await.unwrap() }
        };
        let mut servers = Servers {
            active: Some(old),
            ..Default::default()
        };
        let old_url = servers.active.as_ref().unwrap().url().to_owned();

        let next = builtin_script(7891).unwrap();
        let candidate = Server::start(next.clone(), "new").unwrap();
        candidate.verify().await.unwrap();
        let candidate_url = candidate.url().to_owned();
        assert_eq!(body(candidate_url.clone()).await, next);
        let result = servers.replace(
            candidate,
            |old, new| {
                assert_eq!(old, old_url);
                assert_eq!(new, candidate_url);
                anyhow::bail!("native fixture rejected the replacement")
            },
            || panic!("rejected PAC replacement was published"),
        );
        assert!(result.is_err());
        assert_eq!(body(old_url.clone()).await, original);
        assert!(servers.matches(&old_url, "old"));

        let newer = Server::start(next.clone(), "new").unwrap();
        newer.verify().await.unwrap();
        let newer_url = newer.url().to_owned();
        let mut current = old_url.clone();
        let mut applied = vec![];
        let result = servers.replace(
            newer,
            |old, new| {
                assert_eq!(old, current);
                current = new.to_owned();
                applied.push(new.to_owned());
                Ok(())
            },
            || anyhow::bail!("PAC fixture rejected publication"),
        );
        assert!(result.is_err());
        assert_eq!(applied, [newer_url, old_url.clone()]);
        assert_eq!(body(old_url.clone()).await, original);

        let retained = Server::start(next.clone(), "new").unwrap();
        let retained_url = retained.url().to_owned();
        let result = servers.replace(
            retained,
            |old, new| {
                if new == old_url {
                    anyhow::bail!("PAC fixture rejected reverse replacement");
                }
                assert_eq!(old, old_url);
                current = new.to_owned();
                Ok(())
            },
            || anyhow::bail!("PAC fixture rejected publication"),
        );
        assert!(result.is_err());
        assert_eq!(current, retained_url);
        assert_eq!(body(retained_url.clone()).await, next);
        assert_eq!(body(old_url.clone()).await, original);

        servers.select(&current).unwrap();
        assert!(servers.matches(&retained_url, "new"));
        let final_server = Server::start(original.clone(), "old").unwrap();
        let final_url = final_server.url().to_owned();
        servers
            .replace(
                final_server,
                |old, new| {
                    assert_eq!(old, current);
                    current = new.to_owned();
                    Ok(())
                },
                || Ok(()),
            )
            .unwrap();
        assert_eq!(current, final_url);
        assert_eq!(body(final_url.clone()).await, original);
        assert!(servers.matches(&final_url, "old"));
        assert!(!servers.contains(&retained_url));
        drop(servers);
        assert!(
            reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap()
                .get(final_url)
                .send()
                .await
                .is_err()
        );
    }
}
