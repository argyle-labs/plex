use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::prelude::Routes;
use plugin_toolkit::service::{Runtime, ServiceBackend, ServiceError, ServiceStatus};

use crate::instance;

#[derive(Debug, Clone, Copy)]
pub struct PlexService;

impl ServiceBackend for PlexService {
    fn provider(&self) -> &str {
        "plex"
    }

    fn runtimes(&self) -> Vec<Runtime> {
        vec![Runtime::Lxc, Runtime::Docker]
    }

    fn default_port(&self) -> u16 {
        32400
    }

    fn data_paths(&self) -> Vec<String> {
        vec![instance::DEFAULT_DATA_DIR.to_owned()]
    }

    fn status<'a>(
        &'a self,
        instance: &'a str,
        _routes: &'a Routes,
    ) -> BoxFuture<'a, Result<ServiceStatus, ServiceError>> {
        Box::pin(async move {
            let plex = instance::named(instance).map_err(|e| ServiceError::NotFound(format!("{e:#}")))?;
            Ok(match plex.client().server_info().await {
                Ok(info) => ServiceStatus {
                    healthy: true,
                    detail: format!(
                        "{} {}",
                        info.friendly_name.unwrap_or_default(),
                        info.version.unwrap_or_default()
                    )
                    .trim()
                    .to_owned(),
                    info: Default::default(),
                },
                Err(e) => ServiceStatus {
                    healthy: false,
                    detail: e.to_string(),
                    info: Default::default(),
                },
            })
        })
    }
}
