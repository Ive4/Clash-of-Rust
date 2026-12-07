//! A loopback-only endpoint for the desktop's proxy auto-configuration script.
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
    task: JoinHandle<()>,
}

impl Server {
    pub(super) fn start(mixed_port: u16) -> Result<Self> {
        ensure!(mixed_port != 0, "代理端口无效");
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .context("无法启动本机 PAC 服务")?;
        let authority = listener.local_addr()?.to_string();
        let url = format!("http://{authority}{PATH}");
        listener.set_nonblocking(true)?;
        let listener = TcpListener::from_std(listener)?;
        let task = tokio::spawn(serve(listener, Arc::from(authority), mixed_port));
        Ok(Self { url, task })
    }

    pub(super) fn url(&self) -> &str {
        &self.url
    }

    pub(super) fn running(&self) -> bool {
        !self.task.is_finished()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn script(mixed_port: u16) -> String {
    format!(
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
    )
}

async fn serve(listener: TcpListener, authority: Arc<str>, mixed_port: u16) {
    let script = script(mixed_port);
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
                clients.spawn(async move {
                    let _ = timeout(Duration::from_secs(3), reply(stream, &authority, &response)).await;
                });
            }
            _ = clients.join_next(), if !clients.is_empty() => {}
        }
    }
}

async fn reply(mut stream: TcpStream, authority: &str, response: &str) -> std::io::Result<()> {
    let valid = {
        let mut request = BufReader::new((&mut stream).take(REQUEST_LIMIT));
        let mut line = String::new();
        request.read_line(&mut line).await?;
        let mut parts = line.split_ascii_whitespace();
        let get = parts.next() == Some("GET") && parts.next() == Some(PATH);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn serves_only_the_pac_path_and_addresses_the_current_mixed_port() {
        let server = Server::start(7897).unwrap();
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
}
