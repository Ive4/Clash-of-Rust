use super::*;
use crate::config::backup::{PortableProfile, PortableSnapshot, write_zip};
use std::{future::Future, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpListener,
};

struct Request {
    head: String,
    body: Vec<u8>,
}

async fn serve(
    handler: impl FnOnce(Request) -> (String, Vec<u8>) + Send + 'static,
) -> (Url, impl Future<Output = ()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::new(&mut socket);
        let mut head = String::new();
        loop {
            let mut line = String::new();
            assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            head.push_str(&line);
        }
        let length = head
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse().unwrap())
            })
            .unwrap_or(0);
        let mut body = vec![0; length];
        reader.read_exact(&mut body).await.unwrap();
        let (headers, response) = handler(Request { head, body });
        let response_head = format!(
            "HTTP/1.1 {headers}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            response.len()
        );
        socket.write_all(response_head.as_bytes()).await.unwrap();
        socket.write_all(&response).await.unwrap();
    });
    (url, async move {
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    })
}

fn archive(directory: &Path) -> PathBuf {
    let path = directory.join("original.zip");
    let snapshot = PortableSnapshot {
        profiles: vec![PortableProfile {
            profile_id: uuid::Uuid::from_u128(1).to_string(),
            name: "Fixture".into(),
            remote_url: None,
            source_yaml: "proxies: [{name: fixture, type: socks5, server: 192.0.2.1, port: 1080, password: node-password-fixture}]\nrules: ['MATCH,fixture']\n".into(),
            rules: None,
        }],
        settings: None,
        global_override: None,
    };
    write_zip(std::fs::File::create(&path).unwrap(), &snapshot).unwrap();
    path
}

fn snippet_auth(passphrase: &str) -> BackupAuth {
    BackupAuth::Snippet {
        token: SecretString::from("fixture-service-token"),
        passphrase: SecretString::from(passphrase.to_owned()),
    }
}

#[tokio::test]
async fn cloud_backup_uploads_encrypted_archive_and_keeps_receipt_on_failure() {
    let directory = tempfile::tempdir().unwrap();
    let path = archive(directory.path());
    let original = std::fs::read(&path).unwrap();
    for destination in [
        BackupDestination::GithubGist,
        BackupDestination::GiteeSnippet,
    ] {
        let gitee = matches!(destination, BackupDestination::GiteeSnippet);
        let (sent, mut received) = tokio::sync::mpsc::channel(1);
        let (endpoint, upload) = serve(move |request| {
            let head = request.head.to_ascii_lowercase();
            assert!(head.starts_with("post /gists http/1.1\r\n"));
            assert!(!String::from_utf8_lossy(&request.body).contains("node-password-fixture"));
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["public"], false);
            if gitee {
                assert_eq!(body["access_token"], "fixture-service-token");
                assert!(!head.contains("authorization:"));
            } else {
                assert!(head.contains("authorization: bearer fixture-service-token"));
                assert!(body.get("access_token").is_none());
            }
            let content = body["files"][SNIPPET_FILE]["content"].as_str().unwrap();
            sent.try_send(content.to_owned()).unwrap();
            (
                "201 Created".into(),
                b"{\"id\":\"fixture123\",\"public\":false}".to_vec(),
            )
        })
        .await;
        let mut remote = Remote::fixture(endpoint);
        let receipt = remote
            .upload(
                &destination,
                &path,
                snippet_auth("fixture-only encryption passphrase"),
            )
            .await
            .unwrap();
        upload.await;
        let content = received.recv().await.unwrap();
        let body = serde_json::json!({
            "id": "fixture123", "public": false,
            "files": {(SNIPPET_FILE): {"truncated": false, "content": content}},
        });
        for passphrase in [
            "incorrect encryption passphrase",
            "fixture-only encryption passphrase",
        ] {
            let body = body.clone();
            let (endpoint, download) =
                serve(move |request| {
                    let head = request.head.to_ascii_lowercase();
                    if gitee {
                        assert!(head.starts_with(
                            "get /gists/fixture123?access_token=fixture-service-token "
                        ));
                    } else {
                        assert!(head.starts_with("get /gists/fixture123 "));
                        assert!(head.contains("authorization: bearer fixture-service-token"));
                    }
                    ("200 OK".into(), serde_json::to_vec(&body).unwrap())
                })
                .await;
            remote = Remote::fixture(endpoint);
            let restored = directory.path().join(format!("copy-{gitee}.zip"));
            let result = remote
                .download(&receipt, &restored, snippet_auth(passphrase))
                .await;
            download.await;
            if passphrase.starts_with("incorrect") {
                assert!(result.is_err());
                assert!(!restored.exists());
                assert_eq!(receipt.object_id, "fixture123");
            } else {
                result.unwrap();
                assert_eq!(std::fs::read(&restored).unwrap(), original);
            }
        }
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }
}

#[tokio::test]
async fn webdav_creates_new_archive_and_strips_credentials_on_cross_origin_read() {
    let directory = tempfile::tempdir().unwrap();
    let path = archive(directory.path());
    let bytes = std::fs::read(&path).unwrap();
    let expected = bytes.clone();
    let (endpoint, upload) = serve(move |request| {
        let head = request.head.to_ascii_lowercase();
        assert!(head.starts_with("put /backup.zip "));
        assert!(head.contains("authorization: basic "));
        assert!(head.contains("if-none-match: *"));
        assert_eq!(request.body, expected);
        ("201 Created".into(), Vec::new())
    })
    .await;
    let credentials = || BackupAuth::WebDav {
        username: "fixture".into(),
        password: SecretString::from("fixture-password"),
    };
    let remote = Remote::fixture(endpoint.clone());
    let destination = BackupDestination::WebDav {
        file: endpoint.join("backup.zip").unwrap(),
    };
    let receipt = remote
        .upload(&destination, &path, credentials())
        .await
        .unwrap();
    upload.await;
    let returned = bytes.clone();
    let (other, finished) = serve(move |request| {
        let head = request.head.to_ascii_lowercase();
        assert!(head.starts_with("get /data.zip "));
        assert!(!head.contains("authorization:"));
        ("200 OK".into(), returned)
    })
    .await;
    let target = other.join("data.zip").unwrap();
    let (redirect, provider) = serve(move |request| {
        assert!(
            request
                .head
                .to_ascii_lowercase()
                .contains("authorization: basic ")
        );
        (format!("302 Found\r\nLocation: {target}"), Vec::new())
    })
    .await;
    let receipt = BackupReceipt {
        destination: BackupDestination::WebDav {
            file: redirect.join("backup.zip").unwrap(),
        },
        ..receipt
    };
    let output = directory.path().join("restored.zip");
    remote
        .download(&receipt, &output, credentials())
        .await
        .unwrap();
    provider.await;
    finished.await;
    assert_eq!(std::fs::read(output).unwrap(), bytes);
}

#[tokio::test]
async fn invalid_snippet_ids_and_foreign_raw_urls_are_rejected_before_download() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("untouched.zip");
    let destination = BackupDestination::GithubGist;
    let invalid_id = BackupReceipt {
        destination: destination.clone(),
        object_id: "a/../b".into(),
    };
    let error = Remote::new()
        .unwrap()
        .download(&invalid_id, &path, snippet_auth("fixture passphrase"))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "代码片段 ID 无效");

    let (endpoint, sent) = serve(move |request| {
        assert!(request.head.starts_with("GET /gists/fixture123 "));
        let response = serde_json::json!({
            "id": "fixture123", "public": false,
            "files": {(SNIPPET_FILE): {
                "truncated": true, "raw_url": "https://foreign.example.test/fixture123/backup.age"
            }},
        });
        ("200 OK".into(), serde_json::to_vec(&response).unwrap())
    })
    .await;
    let receipt = BackupReceipt {
        destination,
        object_id: "fixture123".into(),
    };
    let error = Remote::fixture(endpoint)
        .download(&receipt, &path, snippet_auth("fixture passphrase"))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), REMOTE_FORMAT);
    sent.await;
    assert!(!path.exists());
}

#[tokio::test]
async fn webdav_rejects_truncated_archive_and_timeout_without_replacing_local_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = archive(directory.path());
    let original = std::fs::read(&path).unwrap();
    let (endpoint, sent) = serve(|_| ("200 OK".into(), b"not a ZIP".to_vec())).await;
    let receipt = BackupReceipt {
        destination: BackupDestination::WebDav {
            file: endpoint.join("backup.zip").unwrap(),
        },
        object_id: String::new(),
    };
    let credentials = || BackupAuth::WebDav {
        username: "fixture".into(),
        password: SecretString::from("fixture-password"),
    };
    let remote = Remote::fixture(endpoint);
    let error = remote
        .download(&receipt, &path, credentials())
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), REMOTE_FORMAT);
    sent.await;
    assert_eq!(std::fs::read(&path).unwrap(), original);

    let stalled = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = Url::parse(&format!("http://{}/", stalled.local_addr().unwrap())).unwrap();
    let receipt = BackupReceipt {
        destination: BackupDestination::WebDav {
            file: endpoint.join("backup.zip").unwrap(),
        },
        object_id: String::new(),
    };
    let mut remote = Remote::fixture(endpoint);
    remote.client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(100))
        .build()
        .unwrap();
    let accepting = tokio::spawn(async move {
        let (connection, _) = stalled.accept().await.unwrap();
        std::future::pending::<()>().await;
        drop(connection);
    });
    let error = remote
        .download(&receipt, &path, credentials())
        .await
        .unwrap_err();
    accepting.abort();
    assert_eq!(error.to_string(), REMOTE_ERROR);
    assert_eq!(std::fs::read(&path).unwrap(), original);
}
