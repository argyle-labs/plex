//! `media` seam facet: Plex serves (`ServedBy`) movies and TV. The trait carries
//! no instance param, so each call resolves the first enabled endpoint by name.

use plugin_toolkit::media::{
    MediaBackend, MediaCapability, MediaError, MediaMutation, MediaScanRequest, MediaType,
    MediaUrl, Scope,
};

use crate::endpoint::{endpoint_db, make_client, EndpointRow};
use crate::Client;

#[derive(Debug, Clone, Copy)]
pub struct PlexMedia {
    media_type: MediaType,
}

impl PlexMedia {
    pub fn new(media_type: MediaType) -> Self {
        Self { media_type }
    }
}

fn first_enabled() -> Result<EndpointRow, MediaError> {
    endpoint_db::list()
        .map_err(|e| MediaError::Transport(format!("read endpoints: {e}")))?
        .into_iter()
        .filter(|r| r.enabled)
        .min_by(|a, b| a.name.cmp(&b.name))
        .ok_or_else(|| MediaError::NotFound("no enabled plex endpoint".into()))
}

fn client() -> Result<Client, MediaError> {
    make_client(&first_enabled()?.name).map_err(|e| MediaError::Transport(format!("{e:#}")))
}

/// A library scope refreshes that section; every other scope widens to all
/// sections, since Plex rescans by section rather than by item or path.
pub async fn scan_sections(
    client: &Client,
    req: &MediaScanRequest,
) -> Result<MediaMutation, MediaError> {
    let section = match &req.scope {
        Scope::Library(key) => Some(key.as_str()),
        _ => None,
    };
    let target = section.unwrap_or("all");
    if req.dry_run {
        return Ok(MediaMutation {
            ok: true,
            message: Some(format!("would refresh library section {target}")),
        });
    }
    client
        .refresh(section)
        .await
        .map_err(|e| MediaError::Transport(e.to_string()))?;
    Ok(MediaMutation {
        ok: true,
        message: Some(format!("refreshed library section {target}")),
    })
}

#[plugin_toolkit::orca_async]
impl MediaBackend for PlexMedia {
    fn name(&self) -> &str {
        "plex"
    }
    fn media_type(&self) -> MediaType {
        self.media_type
    }
    fn capabilities(&self) -> Vec<MediaCapability> {
        vec![
            MediaCapability::ServedBy,
            MediaCapability::Url,
            MediaCapability::Scan,
        ]
    }
    fn endpoint(&self) -> String {
        String::new()
    }

    async fn url(&self) -> Result<MediaUrl, MediaError> {
        Ok(MediaUrl {
            primary: first_enabled()?.base_url,
            alternates: Vec::new(),
        })
    }

    async fn scan(&self, req: &MediaScanRequest) -> Result<MediaMutation, MediaError> {
        scan_sections(&client()?, req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Config;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn facet_serves_its_media_type() {
        let m = PlexMedia::new(MediaType::Movies);
        assert_eq!(m.name(), "plex");
        assert_eq!(m.media_type(), MediaType::Movies);
        assert!(m.capabilities().contains(&MediaCapability::Scan));
    }

    #[tokio::test]
    async fn library_scope_refreshes_only_that_section() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/library/sections/3/refresh"))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&server)
            .await;
        let client = Client::new(Config::new(server.uri(), "tok"));
        let req = MediaScanRequest {
            scope: Scope::Library("3".into()),
            dry_run: false,
        };
        assert!(scan_sections(&client, &req).await.unwrap().ok);
    }

    #[tokio::test]
    async fn dry_run_scan_makes_no_request() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let client = Client::new(Config::new(server.uri(), "tok"));
        let req = MediaScanRequest {
            scope: Scope::All,
            dry_run: true,
        };
        assert!(scan_sections(&client, &req).await.unwrap().ok);
    }
}
