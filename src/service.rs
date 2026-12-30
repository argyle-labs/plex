use plugin_toolkit::contract::backup::{BackupSpec, BackupStrategy};
use plugin_toolkit::service::{Runtime, ServiceBackend, ServiceCapability};

pub const PROVIDER: &str = "plex";
pub const PORT: u16 = 32400;
const CONFIG: &str = "/config";
const SERVER_DIR: &str = "/config/Library/Application Support/Plex Media Server";
const REGENERATED: [&str; 4] = ["Cache", "Codecs", "Crash Reports", "Logs"];

/// `service` seam facet. Deploy stays with [`crate::lifecycle`] until the
/// deploy spec can express GPU passthrough, so this facet carries only the
/// state orca's generic backup and restore snapshot.
#[derive(Debug, Clone, Copy, Default)]
pub struct PlexBackend;

impl ServiceBackend for PlexBackend {
    fn provider(&self) -> &str {
        PROVIDER
    }

    fn runtimes(&self) -> Vec<Runtime> {
        vec![Runtime::Docker, Runtime::Podman]
    }

    fn capabilities(&self) -> Vec<ServiceCapability> {
        vec![ServiceCapability::Backup, ServiceCapability::Restore]
    }

    fn default_port(&self) -> u16 {
        PORT
    }

    fn data_paths(&self) -> Vec<String> {
        vec![CONFIG.to_string()]
    }

    fn backup_spec(&self) -> BackupSpec {
        BackupSpec {
            include: self.data_paths(),
            exclude: REGENERATED
                .map(|dir| format!("{SERVER_DIR}/{dir}"))
                .to_vec(),
            strategies: vec![BackupStrategy::Paths],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declares_backup_and_restore_only() {
        assert_eq!(PlexBackend.provider(), "plex");
        assert_eq!(PlexBackend.default_port(), 32400);
        assert_eq!(
            PlexBackend.capabilities(),
            vec![ServiceCapability::Backup, ServiceCapability::Restore]
        );
    }

    #[test]
    fn backup_skips_regenerated_trees() {
        let spec = PlexBackend.backup_spec();
        assert_eq!(spec.include, vec!["/config".to_string()]);
        assert_eq!(spec.exclude.len(), 4);
        assert_eq!(spec.exclude[0], format!("{SERVER_DIR}/Cache"));
        assert_eq!(spec.strategies, vec![BackupStrategy::Paths]);
    }
}
