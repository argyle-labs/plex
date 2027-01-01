
pub mod client;
pub mod presence;

pub use presence::{PresenceStatus, ServerPresence};

use crate::PlexError;
use client::PlexTvClient;

pub const DEFAULT_THRESHOLD_SECS: i64 = 600;

pub async fn probe(token: String, threshold_secs: i64) -> Result<Vec<ServerPresence>, PlexError> {
    let raws = PlexTvClient::new(token).resources().await?;
    let now = plugin_toolkit::time::now().unix_seconds();
    Ok(raws
        .into_iter()
        .filter(|r| r.owned)
        .map(|r| {
            let age = r.last_seen_at.map(|ls| now - ls);
            ServerPresence {
                name: r.name,
                client_identifier: r.client_identifier,
                product: r.product,
                owned: r.owned,
                presence: r.presence,
                last_seen_at: r.last_seen_at,
                last_seen_age_secs: age,
                status: PresenceStatus::for_age(age, threshold_secs),
            }
        })
        .collect())
}

