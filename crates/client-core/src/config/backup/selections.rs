use crate::api::{Api, Proxies, Proxy};
use anyhow::Result;
use std::fmt;

/// An in-memory selection bound to the current restore, outside the archive.
pub struct BackupSelection {
    group: String,
    kind: String,
    node: String,
}

impl BackupSelection {
    pub async fn capture(api: &Api) -> Result<Vec<Self>> {
        let proxies: Proxies = api.get("proxies").await?;
        Ok(proxies
            .proxies
            .iter()
            .filter_map(|(group, proxy)| {
                let node = manual_selection(proxy);
                (!node.is_empty()).then(|| Self {
                    group: group.to_string(),
                    kind: proxy.kind.to_string(),
                    node: node.to_owned(),
                })
            })
            .collect())
    }

    /// Skip incompatible choices after a changed configuration. A rollback
    /// requires every known previous selection to be restored.
    pub async fn replay(api: &Api, selections: &[Self], restoring: bool) -> Result<()> {
        if selections.is_empty() {
            return Ok(());
        }
        let proxies: Proxies = api.get("proxies").await?;
        let mut failure = None;
        for selection in selections {
            let group = proxies
                .proxies
                .get(selection.group.as_str())
                .filter(|proxy| {
                    proxy.kind.as_str() == selection.kind
                        && proxy.all.iter().any(|node| node.as_str() == selection.node)
                });
            let result = match group {
                Some(proxy) if manual_selection(proxy) != selection.node => {
                    api.select(&selection.group, &selection.node).await
                }
                None if restoring => Err(UnavailableBackupSelection.into()),
                _ => Ok(()),
            };
            if let Err(error) = result {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

#[derive(Debug)]
pub struct UnavailableBackupSelection;

impl fmt::Display for UnavailableBackupSelection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("未能找到恢复前所选的节点")
    }
}

impl std::error::Error for UnavailableBackupSelection {}

fn manual_selection(proxy: &Proxy) -> &str {
    match proxy.kind.as_str() {
        "Selector" => proxy.now.as_str(),
        "URLTest" | "Auto" | "Fallback" => proxy.fixed.as_str(),
        _ => "",
    }
}
