use crate::{connection_detail, messages};
use anyhow::{Result, ensure};
use clash_mobile_runtime::core::{
    api::{
        Api, ConnectionDiagnostic, ConnectionOutcome, DnsCacheRecord, HistoryPage, HistoryQuery,
        RecordedConnection,
    },
    config::Language,
    connection,
    model::contains_query,
};
use std::time::Duration;

const PAGE_LIMIT: u16 = 128;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum View {
    #[default]
    Live,
    Recent,
    Failed,
    Dns,
}

impl View {
    #[cfg(target_os = "android")]
    pub(crate) fn from_index(index: i32) -> Self {
        match index {
            1 => Self::Recent,
            2 => Self::Failed,
            3 => Self::Dns,
            _ => Self::Live,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) revision: i32,
    pub(crate) view: View,
    pub(crate) search: String,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) enum Status {
    #[default]
    Checking,
    Unavailable,
    Unsupported,
    Disabled,
    Enabled(String),
}

impl Status {
    fn from_page(page: &HistoryPage) -> Self {
        match page.enabled {
            Some(true) => Self::Enabled(page.epoch.clone()),
            Some(false) => Self::Disabled,
            None => Self::Unsupported,
        }
    }
}

#[derive(Default)]
pub(crate) struct Sample {
    pub(crate) status: Status,
    pub(crate) records: Vec<RecordedConnection>,
    pub(crate) active: Option<Option<ConnectionDiagnostic>>,
    dns: Vec<DnsCacheRecord>,
}

impl Sample {
    pub(crate) fn rows(&self, language: Language) -> Vec<Row> {
        let unknown = messages::connection_diagnostic_unknown(language);
        self.records
            .iter()
            .map(|record| {
                let diagnostic = record.diagnostic.as_ref();
                let header = connection::name(&record.connection);
                Row {
                    id: record.connection.id.to_string(),
                    title: if header.is_empty() { unknown } else { header }.into(),
                    detail: diagnostic
                        .map_or(unknown, |value| {
                            connection_detail::outcome_label(value.outcome, language)
                        })
                        .into(),
                    meta: diagnostic
                        .and_then(|value| value.outbound.as_deref())
                        .filter(|outbound| !outbound.is_empty())
                        .unwrap_or(unknown)
                        .into(),
                }
            })
            .chain(self.dns.iter().map(|record| {
                let answers = record
                    .ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                let ttl = messages::connection_diagnostic_dns_ttl(language, record.ttl);
                Row {
                    id: String::new(),
                    title: record.name.clone(),
                    detail: if answers.is_empty() {
                        messages::connection_diagnostic_no_dns_answer(language).into()
                    } else {
                        answers
                    },
                    meta: record
                        .from_server
                        .as_deref()
                        .filter(|server| !server.is_empty())
                        .map_or_else(|| ttl.clone(), |server| format!("{server} · {ttl}")),
                }
            }))
            .collect()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) detail: String,
    pub(crate) meta: String,
}

pub(crate) async fn read(api: &Api, request: &Request, active: Option<&str>) -> Sample {
    tokio::time::timeout(Duration::from_secs(3), load(api, request, active))
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or_else(|| Sample {
            status: Status::Unavailable,
            ..Sample::default()
        })
}

async fn load(api: &Api, request: &Request, active: Option<&str>) -> Result<Sample> {
    let records = matches!(request.view, View::Recent | View::Failed);
    let Some(mut page) = api
        .connection_history(HistoryQuery {
            before: None,
            limit: if records { PAGE_LIMIT } else { 1 },
        })
        .await?
    else {
        return Ok(Sample {
            status: Status::Unsupported,
            ..Sample::default()
        });
    };
    let mut sample = Sample {
        status: Status::from_page(&page),
        ..Sample::default()
    };
    if !matches!(sample.status, Status::Enabled(_)) {
        return Ok(sample);
    }
    if records {
        if let Some(before) = page.next_before {
            let Some(next) = api
                .connection_history(HistoryQuery {
                    before: Some(before),
                    limit: PAGE_LIMIT,
                })
                .await?
            else {
                return Ok(Sample {
                    status: Status::Unsupported,
                    ..Sample::default()
                });
            };
            let status = Status::from_page(&next);
            if status != sample.status {
                return Ok(Sample {
                    status,
                    ..Sample::default()
                });
            }
            page.entries
                .extend(next.entries.into_iter().filter(|entry| entry.seq < before));
        }
        let search = request.search.trim().to_lowercase();
        sample.records = page
            .entries
            .into_iter()
            .filter(|record| record_matches(record, request.view, &search))
            .collect();
    } else if request.view == View::Dns {
        let search = request.search.trim();
        sample.dns = api
            .dns_cache((!search.is_empty()).then_some(search), PAGE_LIMIT)
            .await?;
    } else if let Some(id) = active {
        sample.active = Some(api.connection_diagnostic(id).await?);
    }
    Ok(sample)
}

fn record_matches(record: &RecordedConnection, view: View, search: &str) -> bool {
    let notes = record.diagnostic.as_ref();
    let failed = notes.is_some_and(|value| {
        matches!(
            value.outcome,
            ConnectionOutcome::Rejected
                | ConnectionOutcome::RouteFailed
                | ConnectionOutcome::DialFailed
                | ConnectionOutcome::RelayFailed
        )
    });
    if view == View::Failed && !failed {
        return false;
    }
    let connection = &record.connection;
    [
        connection.metadata.host.as_ref(),
        connection.metadata.sniff_host.as_str(),
        connection.metadata.process.as_str(),
        connection.metadata.destination_ip.as_ref(),
        connection.rule.as_str(),
        connection.rule_payload.as_str(),
        &connection.metadata.network.to_string(),
        notes
            .and_then(|value| value.policy.as_deref())
            .unwrap_or_default(),
        notes
            .and_then(|value| value.outbound.as_deref())
            .unwrap_or_default(),
    ]
    .into_iter()
    .any(|value| contains_query(value, search))
}

pub(crate) async fn set_enabled(api: &Api, enabled: bool) -> Result<()> {
    if tokio::time::timeout(Duration::from_secs(2), api.set_request_diagnostics(enabled))
        .await
        .is_ok_and(|result| result.is_ok_and(|actual| actual == enabled))
    {
        return Ok(());
    }
    let page = api
        .connection_history(HistoryQuery {
            before: None,
            limit: 1,
        })
        .await?;
    ensure!(
        page.and_then(|page| page.enabled) == Some(enabled),
        "Meow did not confirm the request diagnostics switch"
    );
    Ok(())
}

#[cfg(any(target_os = "android", all(test, feature = "mobile-ui-tests")))]
pub(crate) mod ui {
    #[cfg(target_os = "android")]
    use crate::android::{AndroidWindow, MobileView};
    #[cfg(not(target_os = "android"))]
    use crate::test_ui::{AndroidWindow, MobileView};
    use slint::ComponentHandle;

    pub(crate) fn should_publish(ui: &AndroidWindow, revision: i32) -> bool {
        ui.get_current_page() == crate::connection_detail::CONNECTIONS_PAGE
            && ui.global::<MobileView>().get_request_diagnostics_revision() == revision
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clash_mobile_runtime::core::{api::Connections, config::Settings};
    use serde_json::{Value, json};
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
        task::JoinHandle,
    };

    struct Response(&'static str, &'static str, Value);

    async fn controller(responses: Vec<Response>) -> (Api, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Api::new(&Settings {
            controller_port: listener.local_addr().unwrap().port(),
            secret: "fixture".into(),
            ..Settings::default()
        })
        .unwrap();
        let server = tokio::spawn(async move {
            for Response(request, status, body) in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line.trim_end(), request);
                let mut authenticated = false;
                let mut length = 0;
                loop {
                    line.clear();
                    assert_ne!(reader.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    let header = line.trim_end().to_ascii_lowercase();
                    authenticated |= header == "authorization: bearer fixture";
                    if let Some(value) = header.strip_prefix("content-length: ") {
                        length = value.parse().unwrap();
                    }
                }
                assert!(authenticated);
                if request.starts_with("PATCH") {
                    let mut payload = vec![0; length];
                    reader.read_exact(&mut payload).await.unwrap();
                    let payload: Value = serde_json::from_slice(&payload).unwrap();
                    assert_eq!(payload, json!({ "enabled": body["requested"] }));
                }
                let body = if status == "204 No Content" {
                    String::new()
                } else {
                    body.to_string()
                };
                stream.write_all(format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()
                ).as_bytes()).await.unwrap();
            }
        });
        (api, server)
    }

    const EPOCH: &str = "00000000-0000-0000-0000-000000000001";
    const NEXT_EPOCH: &str = "00000000-0000-0000-0000-000000000002";

    fn page(epoch: &str, enabled: bool, entries: Vec<Value>, before: Option<u64>) -> Value {
        json!({"epoch":epoch, "enabled":enabled, "entries":entries, "next_before":before})
    }

    fn entries(sequences: impl Iterator<Item = u64>) -> Vec<Value> {
        sequences
            .map(|seq| {
                json!({
                    "seq": seq,
                    "connection": {
                        "id": seq.to_string(),
                        "metadata": {"process": "fixture.app", "network":"udp"},
                        "diagnostic": {"outcome": if seq == 1 { "cancelled" } else { "dialFailed" },
                            "outbound":"fixture-node"}
                    }
                })
            })
            .collect()
    }

    #[tokio::test]
    async fn legacy_history_preserves_live_review_and_close() {
        let (api, server) = controller(vec![
            Response(
                "GET /connections/history?limit=1 HTTP/1.1",
                "400 Bad Request",
                json!({"message":"Body invalid"}),
            ),
            Response(
                "GET /connections HTTP/1.1",
                "200 OK",
                json!({"connections":[{"id":"live"}]}),
            ),
            Response(
                "DELETE /connections/live HTTP/1.1",
                "204 No Content",
                Value::Null,
            ),
        ])
        .await;
        assert_eq!(
            read(&api, &Request::default(), None).await.status,
            Status::Unsupported
        );
        let current: Connections = api.get("connections").await.unwrap();
        assert_eq!(current.connections[0].id.as_ref(), "live");
        api.close_connection(&current.connections[0].id)
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn history_loads_at_most_two_pages_and_drops_rows_if_epoch_changes_between_them() {
        let (api, server) = controller(vec![
            Response(
                "GET /connections/history?limit=128 HTTP/1.1",
                "200 OK",
                page(EPOCH, true, entries((129..=256).rev()), Some(129)),
            ),
            Response(
                "GET /connections/history?limit=128&before=129 HTTP/1.1",
                "200 OK",
                page(EPOCH, true, entries((1..=128).rev()), None),
            ),
            Response(
                "GET /connections/history?limit=128 HTTP/1.1",
                "200 OK",
                page(EPOCH, true, entries((129..=256).rev()), Some(129)),
            ),
            Response(
                "GET /connections/history?limit=128&before=129 HTTP/1.1",
                "200 OK",
                page(NEXT_EPOCH, true, entries((1..=128).rev()), None),
            ),
        ])
        .await;
        let request = Request {
            view: View::Recent,
            ..Request::default()
        };
        let recent = read(&api, &request, None).await;
        assert_eq!(recent.status, Status::Enabled(EPOCH.into()));
        assert_eq!(recent.records.len(), 256);
        assert_eq!(recent.records[0].seq, 256);
        assert_eq!(recent.records[255].seq, 1);
        let changed = read(&api, &request, None).await;
        assert_eq!(changed.status, Status::Enabled(NEXT_EPOCH.into()));
        assert!(changed.records.is_empty());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn results_follow_confirmed_session_switch_and_keep_dns_cache_separate() {
        let (api, server) = controller(vec![
            Response("GET /connections/history?limit=1 HTTP/1.1", "200 OK", page(EPOCH, false, vec![], None)),
            Response("PATCH /connections/history HTTP/1.1", "200 OK", json!({"requested":true, "enabled":true, "epoch":NEXT_EPOCH})),
            Response("GET /connections/history?limit=128 HTTP/1.1", "200 OK", page(NEXT_EPOCH, true, entries((1..=2).rev()), None)),
            Response("GET /connections/history?limit=1 HTTP/1.1", "200 OK", page(NEXT_EPOCH, true, vec![], None)),
            Response("GET /dns/results?limit=128&search=fixture.test HTTP/1.1", "200 OK",
                json!([{"name":"fixture.test", "ips":["192.0.2.2"], "ttl":5, "from_server":"resolver.test"}])),
            Response("GET /connections/history?limit=1 HTTP/1.1", "200 OK", page(NEXT_EPOCH, true, vec![], None)),
            Response("GET /connections/live HTTP/1.1", "200 OK",
                json!({"id":"live", "diagnostic":{"outcome":"connected", "outbound":"live-node", "dns":null}})),
            Response("PATCH /connections/history HTTP/1.1", "503 Service Unavailable", json!({"requested":false})),
            Response("GET /connections/history?limit=1 HTTP/1.1", "200 OK", page(EPOCH, false, vec![], None)),
            Response("GET /connections/history?limit=1 HTTP/1.1", "200 OK", page(EPOCH, false, vec![], None)),
        ]).await;
        let dns = Request {
            view: View::Dns,
            search: "fixture.test".into(),
            ..Request::default()
        };
        assert_eq!(read(&api, &dns, None).await.status, Status::Disabled);
        set_enabled(&api, true).await.unwrap();
        let failed = Request {
            view: View::Failed,
            search: "FIXTURE.APP".into(),
            ..Request::default()
        };
        let failed = read(&api, &failed, None).await.rows(Language::English);
        assert_eq!(failed.len(), 1);
        assert_eq!(failed[0].id, "2");
        assert_eq!(failed[0].meta, "fixture-node");
        let cache = read(&api, &dns, None).await.rows(Language::English);
        assert_eq!(cache.len(), 1);
        assert!(cache[0].id.is_empty());
        assert_eq!(cache[0].detail, "192.0.2.2");
        assert_eq!(cache[0].meta, "resolver.test · TTL 5 s");
        let active = read(&api, &Request::default(), Some("live"))
            .await
            .active
            .unwrap()
            .unwrap();
        assert_eq!(active.outbound.as_deref(), Some("live-node"));
        assert!(active.dns.is_none());
        set_enabled(&api, false).await.unwrap();
        assert!(
            read(&api, &dns, None)
                .await
                .rows(Language::English)
                .is_empty()
        );
        server.await.unwrap();
    }
}

#[cfg(target_os = "android")]
pub(crate) async fn suspend(api: &Api) -> Result<()> {
    let page = api
        .connection_history(HistoryQuery {
            before: None,
            limit: 1,
        })
        .await?;
    if page.and_then(|page| page.enabled) == Some(true) {
        set_enabled(api, false).await?;
    }
    Ok(())
}
