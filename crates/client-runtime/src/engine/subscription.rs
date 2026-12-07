use anyhow::Result;
use clash_client_core::subscription::DownloadedSubscription;
use reqwest::Url;

pub(crate) async fn download(
    url: &Url,
    port: Option<crate::network::DownloadPorts>,
) -> Result<DownloadedSubscription> {
    clash_client_core::subscription::download_routes(
        url,
        &crate::network::available_routes(port, url.scheme()),
    )
    .await
}
