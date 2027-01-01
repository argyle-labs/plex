use plugin_toolkit::media::{
    Capability, MediaBackend, MediaError, MediaItem, MediaType, MediaUrl,
};

use crate::instance::{self, Plex};

#[derive(Debug, Clone, Copy)]
pub struct PlexMedia(pub MediaType);

impl PlexMedia {
    fn section_kind(&self) -> &'static str {
        match self.0 {
            MediaType::Tv => "show",
            MediaType::Music => "artist",
            _ => "movie",
        }
    }

    fn instances() -> Result<Vec<Plex>, MediaError> {
        let all = instance::all().map_err(|e| MediaError::Transport(format!("{e:#}")))?;
        if all.is_empty() {
            return Err(MediaError::NotFound("no enabled plex instance".into()));
        }
        Ok(all)
    }
}

#[plugin_toolkit::prelude::orca::seam]
impl MediaBackend for PlexMedia {
    fn name(&self) -> &str {
        "plex"
    }

    fn media_type(&self) -> MediaType {
        self.0
    }

    fn capabilities(&self) -> Vec<Capability> {
        vec![Capability::ServedBy, Capability::Url, Capability::List]
    }

    fn endpoint(&self) -> String {
        String::new()
    }

    async fn url(&self) -> Result<MediaUrl, MediaError> {
        let mut urls = Self::instances()?
            .into_iter()
            .map(|p| p.config.base_url);
        let primary = urls.next().unwrap_or_default();
        Ok(MediaUrl {
            primary,
            alternates: urls.collect(),
        })
    }

    async fn list(&self) -> Result<Vec<MediaItem>, MediaError> {
        let mut out = Vec::new();
        for plex in Self::instances()? {
            let sections = plex
                .client()
                .libraries()
                .await
                .map_err(|e| MediaError::Transport(e.to_string()))?;
            out.extend(
                sections
                    .into_iter()
                    .filter(|s| s.kind.as_deref() == Some(self.section_kind()))
                    .map(|s| MediaItem {
                        id: format!("{}:{}", plex.name, s.key.unwrap_or_default()),
                        title: s.title.unwrap_or_default(),
                        status: None,
                        path: s.locations.into_iter().next(),
                    }),
            );
        }
        Ok(out)
    }
}
