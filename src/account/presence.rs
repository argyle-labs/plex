
use plugin_toolkit::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "snake_case")]
pub enum PresenceStatus {
    Fresh,
    Stale,
    Unknown,
}

impl PresenceStatus {
    pub fn for_age(age_secs: Option<i64>, threshold_secs: i64) -> Self {
        match age_secs {
            Some(a) if a <= threshold_secs => Self::Fresh,
            Some(_) => Self::Stale,
            None => Self::Unknown,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct ServerPresence {
    pub name: Option<String>,
    pub client_identifier: Option<String>,
    pub product: Option<String>,
    pub owned: bool,
    pub presence: bool,
    pub last_seen_at: Option<i64>,
    pub last_seen_age_secs: Option<i64>,
    pub status: PresenceStatus,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_fresh_stale_unknown() {
        assert_eq!(
            PresenceStatus::for_age(Some(300), 600),
            PresenceStatus::Fresh
        );
        assert_eq!(
            PresenceStatus::for_age(Some(72_000), 600),
            PresenceStatus::Stale
        );
        assert_eq!(PresenceStatus::for_age(None, 600), PresenceStatus::Unknown);
        assert_eq!(
            PresenceStatus::for_age(Some(600), 600),
            PresenceStatus::Fresh
        );
    }
}
