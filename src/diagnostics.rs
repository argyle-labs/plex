use plugin_toolkit::contract::diagnostics::{
    finding, DiagnoseArgs, DiagnosticsProvider, Finding, FindingKind, Severity,
};
use plugin_toolkit::contract::{BoxFuture, JsonAny};
use plugin_toolkit::prelude::*;

use crate::account::{self, PresenceStatus};
use crate::instance::{self, Plex};
use crate::{security, storage};

const TRANSCODE: &str = "transcode-software-fallback";
const PRESENCE: &str = "presence-stale";
const STORAGE: &str = "storage";
const SECURITY: &str = "security";
const UNREACHABLE: &str = "unreachable";

#[derive(Debug, Clone, Copy)]
pub struct PlexDiagnostics;

fn repair(tool: &str, plex: &Plex) -> Remediation {
    Remediation::Automatic {
        tool: tool.to_owned(),
        args: JsonAny(json!({ "instance": plex.name })),
    }
}

fn restart_steps(plex: &Plex) -> ManualSteps {
    ManualSteps::new("a stale plex.tv announce clears when the server re-registers").step(
        "Restart Plex Media Server",
        format!("restart the `{}` workload and re-run diagnose", plex.name),
    )
}

async fn transcode(plex: &Plex) -> Result<Vec<Finding>> {
    let sessions = plex.client().transcode_health().await?;
    let fallback: Vec<_> = sessions.iter().filter(|s| s.software_fallback).collect();
    if fallback.is_empty() {
        return Ok(Vec::new());
    }
    let titles = fallback
        .iter()
        .filter_map(|s| s.title.as_deref())
        .collect::<Vec<_>>()
        .join(", ");
    Ok(vec![finding(
        TRANSCODE,
        &plex.name,
        Severity::Warn,
        format!(
            "{} session(s) transcode video on the CPU instead of the hardware pipeline",
            fallback.len()
        ),
        titles,
    )])
}

async fn presence(plex: &Plex) -> Result<Vec<Finding>> {
    let servers = account::probe(plex.token.clone(), account::DEFAULT_THRESHOLD_SECS).await?;
    Ok(servers
        .into_iter()
        .filter(|s| s.status == PresenceStatus::Stale)
        .map(|s| {
            let server = s.name.clone().unwrap_or_else(|| plex.name.clone());
            finding(
                PRESENCE,
                server,
                Severity::Crit,
                "plex.tv announce is stale; players cannot see the server",
                format!("last seen {}s ago", s.last_seen_age_secs.unwrap_or_default()),
            )
            .fix(restart_steps(plex))
        })
        .collect())
}

async fn storage(plex: &Plex) -> Result<Vec<Finding>> {
    let Some(guest) = plex.guest()? else {
        return Ok(Vec::new());
    };
    let report = storage::check(&guest, plex.data_dir()).await?;
    Ok(report
        .issues
        .into_iter()
        .map(|i| {
            let severity = match i.severity {
                storage::Severity::Critical => Severity::Crit,
                storage::Severity::Warning => Severity::Warn,
            };
            let f = finding(STORAGE, &plex.name, severity, i.kind, i.detail);
            if i.rewrite.is_some() {
                f.fix(repair("plex.storage_repair", plex))
            } else {
                f
            }
        })
        .collect())
}

async fn audit(plex: &Plex) -> Result<Vec<Finding>> {
    let report = security::audit(plex).await?;
    Ok(report
        .findings
        .into_iter()
        .filter_map(|f| {
            let severity = match f.severity {
                security::Severity::Critical => Severity::Crit,
                security::Severity::Warning => Severity::Warn,
                security::Severity::Info | security::Severity::Unchecked => return None,
            };
            Some(
                finding(SECURITY, &plex.name, severity, f.kind, f.detail)
                    .fix(repair("plex.security_harden", plex)),
            )
        })
        .collect())
}

fn unreachable(plex: &Plex, check: &str, e: &plugin_toolkit::anyhow::Error) -> Finding {
    finding(
        UNREACHABLE,
        &plex.name,
        Severity::Warn,
        format!("{check} check failed"),
        format!("{e:#}"),
    )
}

async fn diagnose_one(plex: &Plex) -> Vec<Finding> {
    let mut out = Vec::new();
    for (check, result) in [
        ("transcode", transcode(plex).await),
        ("presence", presence(plex).await),
        ("storage", storage(plex).await),
        ("security", audit(plex).await),
    ] {
        match result {
            Ok(found) => out.extend(found),
            Err(e) => out.push(unreachable(plex, check, &e)),
        }
    }
    out
}

impl DiagnosticsProvider for PlexDiagnostics {
    fn name(&self) -> &str {
        "plex"
    }

    fn kinds(&self) -> Vec<FindingKind> {
        [TRANSCODE, PRESENCE, STORAGE, SECURITY, UNREACHABLE]
            .into_iter()
            .map(FindingKind::from)
            .collect()
    }

    fn diagnose(&self, _args: DiagnoseArgs) -> BoxFuture<'_, Result<Vec<Finding>>> {
        Box::pin(async {
            let mut out = Vec::new();
            for plex in instance::all()? {
                out.extend(diagnose_one(&plex).await);
            }
            Ok(out)
        })
    }
}
