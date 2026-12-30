//! Plex deployment lifecycle: provision, channel-aware version bump, and
//! service restart, driving the host's container runtime (`pct` for Proxmox
//! LXC, `docker` for Compose) through `plugin_toolkit::process::Command`. The
//! bootstrap scripts in `scripts/` + `lxc/` are the payload these functions
//! orchestrate. Backup and restore ride the `service` seam
//! ([`crate::service::PlexBackend`]).

use crate::guest_exec::{exec, Guest, GuestOp, ServiceAction};

use plugin_toolkit::lifecycle::{run, stdout_string, timestamp};
use plugin_toolkit::prelude::*;
use plugin_toolkit::process::Command;

/// Where a Plex instance is deployed — selects which runtime the lifecycle
/// tools drive.
#[derive(
    Debug,
    Clone,
    Copy,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
    plugin_toolkit::clap::ValueEnum,
    Default,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "lowercase")]
pub enum Runtime {
    /// Proxmox LXC, driven via `pct`.
    #[default]
    Lxc,
    /// Docker / Compose, driven via `docker`.
    Docker,
}

/// Release channel for [`plex_update`]. Maps to an image/package version.
#[derive(
    Clone,
    Copy,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
    plugin_toolkit::clap::ValueEnum,
    Default,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "lowercase")]
pub enum Channel {
    /// Newest published public Plex release.
    #[default]
    Latest,
    /// Plex Pass beta channel.
    Beta,
    /// Pinned public stable line.
    Stable,
}

impl Channel {
    /// The container image tag this channel resolves to. Plex publishes
    /// `latest`, `beta`, and `public` tags on `plexinc/pms-docker`.
    fn image_tag(self) -> &'static str {
        match self {
            Channel::Latest => "latest",
            Channel::Beta => "beta",
            Channel::Stable => "public",
        }
    }
}

/// Run a command, capturing output, and map a non-zero exit to an error that
/// carries stderr — the lifecycle tools surface the runtime's own message
/// rather than a bare exit code.
// ═══════════════════════════════════════════════════════════════════════════
// install — provision an LXC or Compose deployment
// ═══════════════════════════════════════════════════════════════════════════

#[derive(
    plugin_toolkit::clap::Args,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct PlexInstallArgs {
    /// Where to deploy: `lxc` (Proxmox) or `docker` (Compose).
    #[arg(long, value_enum, default_value_t = Runtime::Lxc)]
    #[serde(default)]
    pub runtime: Runtime,
    /// LXC vmid (LXC runtime only). Required when `runtime=lxc`.
    #[arg(long)]
    #[serde(default)]
    pub vmid: Option<u32>,
    /// Host path for the persistent `/config` volume.
    #[arg(long, default_value = "/opt/plex/config")]
    #[serde(default = "default_config_path")]
    pub config_path: String,
    /// Host path to the media library, mounted read-only.
    #[arg(long)]
    #[serde(default)]
    pub media_path: Option<String>,
    /// Skip GPU passthrough (software-transcode-only minimal deploy).
    #[arg(long)]
    #[serde(default)]
    pub no_gpu: bool,
    /// Path to the bootstrap `provision.sh` (LXC) or `compose.yml` (Docker).
    /// Defaults to the repo-relative asset; override for a non-standard layout.
    #[arg(long)]
    #[serde(default)]
    pub bootstrap_path: Option<String>,
}

fn default_config_path() -> String {
    "/opt/plex/config".to_string()
}

#[derive(
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
#[derive(Debug)]
pub struct PlexInstallOutput {
    /// True when the provisioning command completed successfully.
    pub provisioned: bool,
    /// The runtime the deployment targeted.
    pub runtime: Runtime,
    /// Combined stdout from the provisioning step.
    pub log: String,
}

pub async fn plex_install(args: PlexInstallArgs) -> Result<PlexInstallOutput> {
    let output = match args.runtime {
        Runtime::Lxc => {
            let vmid = args.vmid.context("`vmid` is required when runtime=lxc")?;
            let script = args
                .bootstrap_path
                .clone()
                .unwrap_or_else(|| "lxc/provision.sh".to_string());
            let mut cmd = Command::new("bash")
                .arg(&script)
                .arg(vmid.to_string())
                .arg("--config")
                .arg(&args.config_path);
            if let Some(media) = &args.media_path {
                cmd = cmd.arg("--media").arg(media);
            }
            if args.no_gpu {
                cmd = cmd.arg("--no-gpu");
            }
            run(cmd).await?
        }
        Runtime::Docker => {
            let compose = args
                .bootstrap_path
                .clone()
                .unwrap_or_else(|| "compose.yml".to_string());
            run(Command::new("docker")
                .arg("compose")
                .arg("-f")
                .arg(&compose)
                .arg("up")
                .arg("-d"))
            .await?
        }
    };
    Ok(PlexInstallOutput {
        provisioned: true,
        runtime: args.runtime,
        log: stdout_string(&output),
    })
}

async fn update_lxc(guest: &Guest, tag: &str) -> Result<PlexUpdateOutput> {
    let mut log = crate::apt_repo::repair(guest, false).await?;
    log.push_str(
        &exec(guest, GuestOp::AptUpgradePlex)
            .await?
            .checked("upgrade plexmediaserver")?,
    );
    let version = exec(guest, GuestOp::PlexVersion)
        .await?
        .checked("read plexmediaserver version")?
        .trim()
        .to_string();
    if version.is_empty() {
        bail!("plexmediaserver is not installed after upgrade");
    }
    Ok(PlexUpdateOutput {
        updated: true,
        image_tag: tag.to_string(),
        log,
        version: Some(version),
    })
}

// ═══════════════════════════════════════════════════════════════════════════
// update — channel-aware image/version bump
// ═══════════════════════════════════════════════════════════════════════════

#[derive(
    plugin_toolkit::clap::Args,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct PlexUpdateArgs {
    /// Where the instance runs: `lxc` or `docker`.
    #[arg(long, value_enum, default_value_t = Runtime::Lxc)]
    #[serde(default)]
    pub runtime: Runtime,
    /// Release channel to move to. `latest` / `beta` / `stable`.
    #[arg(long, value_enum, default_value_t = Channel::Latest)]
    #[serde(default)]
    pub channel: Channel,
    /// LXC vmid (LXC runtime only).
    #[arg(long)]
    #[serde(default)]
    pub vmid: Option<u32>,
    /// Compose file (Docker runtime only).
    #[arg(long, default_value = "compose.yml")]
    #[serde(default = "default_compose")]
    pub compose_file: String,
}

fn default_compose() -> String {
    "compose.yml".to_string()
}

#[derive(
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
#[derive(Debug)]
pub struct PlexUpdateOutput {
    /// True when the update command completed.
    pub updated: bool,
    /// Image tag the channel resolved to.
    pub image_tag: String,
    /// Combined stdout from the update step.
    pub log: String,
    /// Installed plexmediaserver package version after the upgrade (LXC only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

pub async fn plex_update(args: PlexUpdateArgs) -> Result<PlexUpdateOutput> {
    let tag = args.channel.image_tag();
    let output = match args.runtime {
        Runtime::Docker => {
            let image = format!("plexinc/pms-docker:{tag}");
            run(Command::new("docker").arg("pull").arg(&image)).await?;
            run(Command::new("docker")
                .arg("compose")
                .arg("-f")
                .arg(&args.compose_file)
                .arg("up")
                .arg("-d"))
            .await?
        }
        Runtime::Lxc => {
            let vmid = args.vmid.context("`vmid` is required when runtime=lxc")?;
            return update_lxc(&Guest::Lxc(vmid), tag).await;
        }
    };
    Ok(PlexUpdateOutput {
        updated: true,
        image_tag: tag.to_string(),
        log: stdout_string(&output),
        version: None,
    })
}

// ═══════════════════════════════════════════════════════════════════════════
// restart — TIER-2 SELF-HEAL: bounce the Plex service in its guest
//
// The remediation rung above the tier-1 re-announce nudge (`discover`).
// When a server stays `stale` after the nudge, restarting plexmediaserver
// forces a fresh plex.tv announce.
//
// Mesh-independent BY CONSTRUCTION: this drives the guest through the host's own
// `pct exec` / `docker` via process exec — NOT through an orca mesh call. During
// the 2026-07-22 mimir incident orca's lxc adapter on thor returned zero
// containers and thor DNS was a trap; a host-local `pct exec` sidesteps both.
// The verb is deliberately a bare action — the "restart only after N stale
// probes" policy lives in the caller/orchestration, not baked in here.
// ═══════════════════════════════════════════════════════════════════════════

#[derive(
    plugin_toolkit::clap::Args,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct PlexRestartArgs {
    /// Where the instance runs: `lxc` or `docker`.
    #[arg(long, value_enum, default_value_t = Runtime::Lxc)]
    #[serde(default)]
    pub runtime: Runtime,
    /// LXC vmid (LXC runtime only). Required when `runtime=lxc`.
    #[arg(long)]
    #[serde(default)]
    pub vmid: Option<u32>,
    /// Docker container name (Docker runtime only).
    #[arg(long, default_value = "plex")]
    #[serde(default = "default_container")]
    pub container: String,
}

fn default_container() -> String {
    "plex".to_string()
}

#[derive(
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
#[derive(Debug)]
pub struct PlexRestartOutput {
    /// True when the restart command completed successfully.
    pub restarted: bool,
    /// The runtime the restart targeted.
    pub runtime: Runtime,
    /// Combined stdout from the restart step.
    pub log: String,
}

pub async fn restart_service(args: PlexRestartArgs) -> Result<PlexRestartOutput> {
    // Validate before spawning so a misconfigured call fails cleanly rather than
    // shelling out with a missing vmid.
    if matches!(args.runtime, Runtime::Lxc) && args.vmid.is_none() {
        bail!("`vmid` is required when runtime=lxc");
    }
    let output = match args.runtime {
        Runtime::Lxc => {
            let vmid = args.vmid.expect("vmid presence checked above");
            crate::storage::service(&Guest::Lxc(vmid), ServiceAction::Restart).await?;
            return Ok(PlexRestartOutput {
                restarted: true,
                runtime: args.runtime,
                log: String::new(),
            });
        }
        Runtime::Docker => run(Command::new("docker").arg("restart").arg(&args.container)).await?,
    };
    Ok(PlexRestartOutput {
        restarted: true,
        runtime: args.runtime,
        log: stdout_string(&output),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_maps_to_image_tag() {
        assert_eq!(Channel::Latest.image_tag(), "latest");
        assert_eq!(Channel::Beta.image_tag(), "beta");
        assert_eq!(Channel::Stable.image_tag(), "public");
    }

    #[tokio::test]
    async fn restart_lxc_requires_vmid() {
        let args = PlexRestartArgs {
            runtime: Runtime::Lxc,
            vmid: None,
            container: "plex".to_string(),
        };
        let err = restart_service(args).await.unwrap_err();
        assert!(err.to_string().contains("vmid` is required"), "{err}");
    }
}
