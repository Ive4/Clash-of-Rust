use super::{Connection, Connections, TextScope};
use serde::Deserialize;

pub const CONNECTION_PREVIEW_LIMIT: usize = 4;

pub struct ConnectionPreview {
    pub connections: Connections,
    pub count: usize,
}

pub(super) fn sample<'de, D, Row, const LIMIT: usize>(
    deserializer: D,
) -> Result<(usize, Vec<Row>), D::Error>
where
    D: serde::Deserializer<'de>,
    Row: Deserialize<'de>,
{
    struct Visitor<Row, const LIMIT: usize>(std::marker::PhantomData<Row>);
    impl<'de, Row: Deserialize<'de>, const LIMIT: usize> serde::de::Visitor<'de>
        for Visitor<Row, LIMIT>
    {
        type Value = (usize, Vec<Row>);
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a connection array or null")
        }
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok((0, Vec::new()))
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut sequence: A,
        ) -> Result<Self::Value, A::Error> {
            let mut count = 0;
            let mut rows = Vec::with_capacity(LIMIT);
            while rows.len() < LIMIT {
                let Some(row) = sequence.next_element::<Row>()? else {
                    return Ok((count, rows));
                };
                rows.push(row);
                count += 1;
            }
            while sequence.next_element::<serde::de::IgnoredAny>()?.is_some() {
                count += 1;
            }
            Ok((count, rows))
        }
    }
    deserializer.deserialize_any(Visitor::<Row, LIMIT>(std::marker::PhantomData))
}

impl<'de> Deserialize<'de> for ConnectionPreview {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let _scope = TextScope::new();
        #[derive(Deserialize)]
        struct Document {
            #[serde(rename = "uploadTotal", default)]
            upload: u64,
            #[serde(rename = "downloadTotal", default)]
            download: u64,
            #[serde(rename = "connectionCount", default)]
            connection_count: Option<usize>,
            #[serde(
                rename = "connections",
                default,
                deserialize_with = "sample::<_, Connection, CONNECTION_PREVIEW_LIMIT>"
            )]
            sample: (usize, Vec<Connection>),
        }
        let document = Document::deserialize(deserializer)?;
        Ok(Self {
            connections: Connections {
                upload_total: document.upload,
                download_total: document.download,
                connections: document.sample.1,
            },
            count: document.connection_count.unwrap_or(document.sample.0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_retains_four_rows_and_counts_the_rest_without_decoding_metadata() {
        let mut rows: Vec<_> = (0..CONNECTION_PREVIEW_LIMIT)
            .map(|index| serde_json::json!({"id":index.to_string(),"metadata":{"host":"sample.test"}}))
            .collect();
        rows.extend((0..512).map(|_| serde_json::json!({"metadata":"ignored tail metadata"})));
        let preview: ConnectionPreview = serde_json::from_value(serde_json::json!({
            "uploadTotal":42,"downloadTotal":73,"connections":rows
        }))
        .unwrap();
        assert_eq!(preview.count, 512 + CONNECTION_PREVIEW_LIMIT);
        assert_eq!(
            preview.connections.connections.len(),
            CONNECTION_PREVIEW_LIMIT
        );
        assert_eq!(preview.connections.upload_total, 42);
        assert_eq!(preview.connections.download_total, 73);
        assert_eq!(preview.connections.connections[0].id.as_ref(), "0");
    }

    #[test]
    fn preview_prefers_server_connection_count_when_limited() {
        let preview: ConnectionPreview = serde_json::from_value(serde_json::json!({
            "uploadTotal": 100,
            "downloadTotal": 200,
            "connectionCount": 95,
            "connections": [
                {"id": "0", "metadata": {"host": "a.test"}},
                {"id": "1", "metadata": {"host": "b.test"}}
            ]
        }))
        .unwrap();
        assert_eq!(preview.count, 95);
        assert_eq!(preview.connections.connections.len(), 2);
        assert_eq!(preview.connections.upload_total, 100);
        assert_eq!(preview.connections.download_total, 200);
    }

    #[test]
    fn idle_core_accepts_missing_null_or_empty_connections() {
        for text in ["{}", r#"{"connections":null}"#, r#"{"connections":[]}"#] {
            let preview: ConnectionPreview = serde_json::from_str(text).unwrap();
            assert_eq!(preview.count, 0);
            assert!(preview.connections.connections.is_empty());
        }
    }

    #[test]
    fn reads_numeric_ports_and_unresolved_addresses_in_connection_views() {
        let wire = r#"{"connections":[
            {"id":"new","metadata":{"host":"sample.test","destinationPort":443,"destinationIP":null}},
            {"id":"existing","metadata":{"destinationPort":"8443","destinationIP":"192.0.2.1"}}
        ]}"#;
        let preview: ConnectionPreview = serde_json::from_str(wire).unwrap();
        let full: Connections = serde_json::from_str(wire).unwrap();
        for connections in [&preview.connections, &full] {
            let first = &connections.connections[0].metadata;
            let second = &connections.connections[1].metadata;
            assert_eq!(first.destination_port.as_str(), "443");
            assert!(first.destination_ip.is_empty());
            assert_eq!(second.destination_port.as_str(), "8443");
            assert_eq!(second.destination_ip.as_ref(), "192.0.2.1");
        }
        assert_eq!(preview.count, 2);
    }
}
