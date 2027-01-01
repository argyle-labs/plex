use plugin_toolkit::anyhow::{anyhow, bail, Result};
use plugin_toolkit::contract::config::OrcaEnv;
use plugin_toolkit::instances::{instances, InstanceConfig, PluginInstance};
use plugin_toolkit::prelude::orca;
use plugin_toolkit::secrets::get_required;
use plugin_toolkit::tool_manifest::minimal_ctx;

use crate::guest_exec::Guest;
use crate::{Client, Config};

pub const DEFAULT_DATA_DIR: &str =
    "/var/lib/plexmediaserver/Library/Application Support/Plex Media Server";

#[orca::object(copy, eq, default, rename_all = "lowercase")]
pub enum Runtime {
    #[default]
    Lxc,
    Docker,
}

#[orca::object]
pub struct PlexInstance {
    pub base_url: String,
    #[orca(default)]
    pub runtime: Runtime,
    #[orca(optional)]
    pub target: Option<String>,
    #[orca(optional)]
    pub data_dir: Option<String>,
    #[orca(default)]
    pub server_ips: Vec<String>,
}

impl InstanceConfig for PlexInstance {
    const PLUGIN: &'static str = "plex";
}

pub struct Plex {
    pub name: String,
    pub config: PlexInstance,
    pub token: String,
}

impl Plex {
    pub fn client(&self) -> Client {
        Client::new(Config::new(&self.config.base_url, &self.token))
    }

    pub fn data_dir(&self) -> &str {
        self.config.data_dir.as_deref().unwrap_or(DEFAULT_DATA_DIR)
    }

    pub fn guest(&self) -> Result<Option<Guest>> {
        self.config
            .target
            .as_deref()
            .map(|t| Guest::parse(self.config.runtime, t))
            .transpose()
    }

    pub fn require_guest(&self) -> Result<Guest> {
        self.guest()?
            .ok_or_else(|| anyhow!("instance `{}` has no guest target", self.name))
    }
}

fn connect(instance: PluginInstance<PlexInstance>) -> Result<Plex> {
    let decl = instance
        .secrets
        .get("token")
        .ok_or_else(|| anyhow!("instance `{}` has no `token` secret", instance.name))?;
    let token = get_required(&decl.path.to_string())?
        .expose_secret()
        .clone();
    Ok(Plex {
        name: instance.name,
        config: instance.config,
        token,
    })
}

pub fn all() -> Result<Vec<Plex>> {
    let mut ctx = minimal_ctx(OrcaEnv::default());
    ctx.set_plugin_principal(PlexInstance::PLUGIN);
    let mut found: Vec<_> = instances::<PlexInstance>(&ctx)?
        .into_iter()
        .filter(|i| i.enabled)
        .collect();
    found.sort_by(|a, b| a.name.cmp(&b.name));
    found.into_iter().map(connect).collect()
}

pub fn named(name: &str) -> Result<Plex> {
    let Some(plex) = all()?.into_iter().find(|p| p.name == name) else {
        bail!("no enabled plex instance `{name}`");
    };
    Ok(plex)
}
