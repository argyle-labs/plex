//! Plex deployment lifecycle tool surface.
//!
//! Net-new over the diagnosis surface: these `#[orca_tool]`s own the full
//! deploy lifecycle of a Plex instance — provision, version bump, and config
//! backup/restore — driving the host's container runtime (`pct` for Proxmox
//! LXC, `docker` for Compose) and `tar` for the `/config` volume through
//! `tokio::process::Command`. There is no parallel shell glue: the bootstrap
//! scripts in `scripts/` + `lxc/` are the curl-bootstrap payload these tools
//! orchestrate, and every capability is reachable as an orca tool.
//!
//! Imports flow through `plugin_toolkit::prelude::*` only — the toolkit is the
//! single gateway. Process exec uses the toolkit's re-exported `tokio`.
#![allow(clippy::disallowed_types)]

use crate::guest_exec::{exec, ExecOutput, Guest, GuestOp, ServiceAction};
use std::path::Path;

use plugin_toolkit::prelude::*;
use tokio::process::Command;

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

/// Release channel for `plex.update`. Maps to an image/package version.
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
async fn run(cmd: &mut Command) -> Result<ExecOutput> {
    let output: ExecOutput = cmd
        .output()
        .await
        .with_context(|| "failed to spawn command".to_string())?
        .into();
    if !output.success {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("command failed ({}): {}", output.status, stderr.trim());
    }
    Ok(output)
}

// ═══════════════════════════════════════════════════════════════════════════
// plex.install — provision an LXC or Compose deployment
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

#[orca_tool(
    id = "01a267c1-ed5d-7881-a78b-371917461ae7",
    domain = "plex",
    verb = "install",
    description = "**Provision a Plex deployment.** On `lxc`, runs the Proxmox `provision.sh` bootstrap (create CT, GPU passthrough, install, start). On `docker`, brings up the Compose stack. GPU passthrough is wired by default; pass `no_gpu` for a software-only minimal install."
)]
async fn plex_install(args: PlexInstallArgs, _ctx: &ToolCtx) -> Result<PlexInstallOutput> {
    let output = match args.runtime {
        Runtime::Lxc => {
            let vmid = args.vmid.context("`vmid` is required when runtime=lxc")?;
            let script = args
                .bootstrap_path
                .clone()
                .unwrap_or_else(|| "lxc/provision.sh".to_string());
            let mut cmd = Command::new("bash");
            cmd.arg(&script).arg(vmid.to_string());
            cmd.arg("--config").arg(&args.config_path);
            if let Some(media) = &args.media_path {
                cmd.arg("--media").arg(media);
            }
            if args.no_gpu {
                cmd.arg("--no-gpu");
            }
            run(&mut cmd).await?
        }
        Runtime::Docker => {
            let compose = args
                .bootstrap_path
                .clone()
                .unwrap_or_else(|| "compose.yml".to_string());
            let mut cmd = Command::new("docker");
            cmd.arg("compose")
                .arg("-f")
                .arg(&compose)
                .arg("up")
                .arg("-d");
            run(&mut cmd).await?
        }
    };
    Ok(PlexInstallOutput {
        provisioned: true,
        runtime: args.runtime,
        log: String::from_utf8_lossy(&output.stdout).into_owned(),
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
// plex.update — channel-aware image/version bump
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

#[orca_tool(
    id = "01a267c1-ed5d-7c85-8d29-876b9eac8153",
    description = "**Update a Plex deployment** to the head of a release channel. On `docker`, re-pulls the channel image tag and recreates the container. On `lxc`, runs the apt source repair, the in-CT package upgrade, and reads back the installed version.",
    domain = "plex",
    verb = "update",
    tool_calls = ["proxmox.guest.label.audit"]
)]
async fn plex_update(args: PlexUpdateArgs, _ctx: &ToolCtx) -> Result<PlexUpdateOutput> {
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
        log: String::from_utf8_lossy(&output.stdout).into_owned(),
        version: None,
    })
}

// ═══════════════════════════════════════════════════════════════════════════
// plex.restart — TIER-2 SELF-HEAL: bounce the Plex service in its guest
//
// The remediation rung above the tier-1 re-announce nudge (`plex.discover`).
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

#[orca_tool(
    id = "01a267c1-ed5d-789c-a2a5-a853a2489be2",
    description = "**Restart the Plex service in its guest (tier-2 self-heal).** On `lxc`, runs `systemctl restart plexmediaserver` inside the CT via `pct exec`. On `docker`, restarts the container. Forces a fresh plex.tv announce when the tier-1 nudge (`plex.discover`) is not enough. Runs host-local — no orca mesh dependency.",
    domain = "plex",
    verb = "restart",
    tool_calls = ["proxmox.guest.label.audit"]
)]
async fn plex_restart(args: PlexRestartArgs, _ctx: &ToolCtx) -> Result<PlexRestartOutput> {
    restart_service(args).await
}

/// Restart logic, independent of the tool context so it is directly testable.
/// `pub(crate)` so the remediation orchestrator can invoke tier-2 directly.
pub(crate) async fn restart_service(args: PlexRestartArgs) -> Result<PlexRestartOutput> {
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
        log: String::from_utf8_lossy(&output.stdout).into_owned(),
    })
}

// ═══════════════════════════════════════════════════════════════════════════
// plex.backup — tar the /config volume to a destination
// ═══════════════════════════════════════════════════════════════════════════

#[derive(
    plugin_toolkit::clap::Args,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct PlexBackupArgs {
    /// Host path of the Plex `/config` volume to archive.
    #[arg(long, default_value = "/opt/plex/config")]
    #[serde(default = "default_config_path")]
    pub config_path: String,
    /// Directory to write the `.tar.gz` into. Created if missing.
    #[arg(long)]
    pub destination: String,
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
pub struct PlexBackupOutput {
    /// Absolute path of the archive written.
    pub archive: String,
}

#[orca_tool(
    id = "01a267c1-ed5d-7314-ac2e-12b70ec2465b",
    domain = "plex",
    verb = "backup",
    description = "**Back up the Plex `/config` volume** to a `.tar.gz` in the destination directory. The Plex-regenerated `Cache/`, `Crash Reports/`, and `Logs/` trees are excluded — only durable Preferences/metadata/databases is archived."
)]
async fn plex_backup(args: PlexBackupArgs, _ctx: &ToolCtx) -> Result<PlexBackupOutput> {
    backup_config(&args).await
}

/// Archive logic, independent of the tool context so it is directly testable.
async fn backup_config(args: &PlexBackupArgs) -> Result<PlexBackupOutput> {
    let config = Path::new(&args.config_path);
    if !config.is_dir() {
        bail!("config path '{}' is not a directory", args.config_path);
    }
    run(Command::new("mkdir").arg("-p").arg(&args.destination)).await?;

    let stamp = now_stamp();
    let archive = format!(
        "{}/plex-config-{}.tar.gz",
        args.destination.trim_end_matches('/'),
        stamp
    );

    run(Command::new("tar")
        .arg("-czf")
        .arg(&archive)
        .arg("--exclude=./Cache")
        .arg("--exclude=./Crash Reports")
        .arg("--exclude=./Logs")
        .arg("-C")
        .arg(&args.config_path)
        .arg("."))
    .await?;

    Ok(PlexBackupOutput { archive })
}

// ═══════════════════════════════════════════════════════════════════════════
// plex.restore — restore the /config volume from a tarball
// ═══════════════════════════════════════════════════════════════════════════

#[derive(
    plugin_toolkit::clap::Args,
    plugin_toolkit::serde::Serialize,
    plugin_toolkit::serde::Deserialize,
    plugin_toolkit::schemars::JsonSchema,
)]
#[serde(crate = "plugin_toolkit::serde")]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct PlexRestoreArgs {
    /// The backup tarball to restore from.
    #[arg(long = "from")]
    pub from: String,
    /// Host path of the `/config` volume to restore into. Created if missing.
    #[arg(long, default_value = "/opt/plex/config")]
    #[serde(default = "default_config_path")]
    pub config_path: String,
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
pub struct PlexRestoreOutput {
    /// True when extraction completed.
    pub restored: bool,
    /// Where the config was restored to.
    pub config_path: String,
}

#[orca_tool(
    id = "01a267c1-ed5d-7fc5-8d39-820233f41933",
    domain = "plex",
    verb = "restore",
    description = "**Restore the Plex `/config` volume** from a `.tar.gz` produced by `plex.backup`. The service should be stopped before restoring; this tool only extracts the archive over the config directory."
)]
async fn plex_restore(args: PlexRestoreArgs, _ctx: &ToolCtx) -> Result<PlexRestoreOutput> {
    restore_config(args).await
}

/// Extraction logic, independent of the tool context so it is directly testable.
async fn restore_config(args: PlexRestoreArgs) -> Result<PlexRestoreOutput> {
    if !Path::new(&args.from).is_file() {
        bail!("backup tarball '{}' not found", args.from);
    }
    run(Command::new("mkdir").arg("-p").arg(&args.config_path)).await?;
    run(Command::new("tar")
        .arg("-xzf")
        .arg(&args.from)
        .arg("-C")
        .arg(&args.config_path))
    .await?;
    Ok(PlexRestoreOutput {
        restored: true,
        config_path: args.config_path,
    })
}

/// UTC timestamp `YYYYMMDD-HHMMSS` for archive names, via the orca core datetime
/// seam (`plugin_toolkit::time::Timestamp`) — no direct `chrono`.
fn now_stamp() -> String {
    plugin_toolkit::time::Timestamp::now().compact()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lxc_guest_op_callers_declare_the_proxmox_label_audit_tool_call() {
        use plugin_toolkit::contract::OrcaToolDef;
        assert_eq!(PlexUpdate::TOOL_CALLS, ["proxmox.guest.label.audit"]);
        assert_eq!(PlexRestart::TOOL_CALLS, ["proxmox.guest.label.audit"]);
    }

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

    #[tokio::test]
    async fn backup_rejects_missing_config_dir() {
        let args = PlexBackupArgs {
            config_path: "/nonexistent/plex/config/path".to_string(),
            destination: "/tmp/plex-test-dest".to_string(),
        };
        let err = backup_config(&args).await.unwrap_err();
        assert!(err.to_string().contains("not a directory"), "{err}");
    }

    #[tokio::test]
    async fn restore_rejects_missing_tarball() {
        let args = PlexRestoreArgs {
            from: "/nonexistent/backup.tar.gz".to_string(),
            config_path: "/tmp/plex-test-restore".to_string(),
        };
        let err = restore_config(args).await.unwrap_err();
        assert!(err.to_string().contains("not found"), "{err}");
    }

    #[tokio::test]
    async fn backup_then_restore_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("config");
        std::fs::create_dir_all(config.join("Databases")).unwrap();
        std::fs::write(config.join("Preferences.xml"), b"<Preferences/>").unwrap();
        std::fs::write(
            config
                .join("Databases")
                .join("com.plexapp.plugins.library.db"),
            b"sqlite",
        )
        .unwrap();
        // Cache must be excluded
        std::fs::create_dir_all(config.join("Cache")).unwrap();
        std::fs::write(config.join("Cache").join("junk"), b"x").unwrap();

        let dest = tmp.path().join("backups");
        let out = backup_config(&PlexBackupArgs {
            config_path: config.to_string_lossy().into_owned(),
            destination: dest.to_string_lossy().into_owned(),
        })
        .await
        .unwrap();
        assert!(Path::new(&out.archive).is_file());

        let restore_target = tmp.path().join("restored");
        restore_config(PlexRestoreArgs {
            from: out.archive.clone(),
            config_path: restore_target.to_string_lossy().into_owned(),
        })
        .await
        .unwrap();

        assert!(restore_target.join("Preferences.xml").is_file());
        assert!(restore_target
            .join("Databases")
            .join("com.plexapp.plugins.library.db")
            .is_file());
        // Cache was excluded from the archive
        assert!(!restore_target.join("Cache").exists());
    }
}
