#![allow(clippy::disallowed_types)]

use plugin_toolkit::prelude::*;

use crate::guest_exec::{exec, Guest, GuestOp, PlexDb, ServiceAction, SqlQuery};
use crate::instance;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct DriftRewrite {
    pub from_root: String,
    pub to_root: String,
    pub occurrences: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    Warning,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct StorageIssue {
    pub kind: String,
    pub severity: Severity,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rewrite: Option<DriftRewrite>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct StorageReport {
    pub healthy: bool,
    pub library_roots: Vec<String>,
    pub mount_targets: Vec<String>,
    pub issues: Vec<StorageIssue>,
}

fn segments(path: &str) -> Vec<&str> {
    path.trim_start_matches("file://")
        .split('/')
        .filter(|s| !s.is_empty())
        .collect()
}

fn is_under(path: &str, root: &str) -> bool {
    let (p, r) = (segments(path), segments(root));
    r.len() <= p.len() && p[..r.len()] == r[..]
}

fn infer_rewrite(offending: &str, authoritative: &[String]) -> Option<(String, String)> {
    let off = segments(offending);
    let mut best: Option<(usize, String)> = None;
    for a in authoritative {
        let a_segs = segments(a);
        let Some((last, prefix)) = a_segs.split_last() else {
            continue;
        };
        if prefix.is_empty() {
            continue;
        }
        let Some(i) = off.iter().position(|s| s == last) else {
            continue;
        };
        if i == 0 {
            continue; // offending starts at the library folder ⇒ from_root "/"
        }
        if best.as_ref().is_none_or(|(bi, _)| i < *bi) {
            best = Some((i, format!("/{}", prefix.join("/"))));
        }
    }
    let (i, to_root) = best?;
    let from_root = format!("/{}", off[..i].join("/"));
    if from_root == to_root {
        return None;
    }
    Some((from_root, to_root))
}

pub fn plan_rewrites(offending: &[String], authoritative: &[String]) -> Vec<DriftRewrite> {
    let mut acc: Vec<DriftRewrite> = Vec::new();
    for path in offending {
        let Some((from_root, to_root)) = infer_rewrite(path, authoritative) else {
            continue;
        };
        if let Some(existing) = acc
            .iter_mut()
            .find(|r| r.from_root == from_root && r.to_root == to_root)
        {
            existing.occurrences += 1;
        } else {
            acc.push(DriftRewrite {
                from_root,
                to_root,
                occurrences: 1,
            });
        }
    }
    acc.sort_by(|a, b| {
        b.from_root
            .len()
            .cmp(&a.from_root.len())
            .then_with(|| a.from_root.cmp(&b.from_root))
    });
    acc
}

pub fn classify(
    library_roots: Vec<String>,
    mount_targets: Vec<String>,
    offending_sample: &[String],
) -> StorageReport {
    let mut issues = Vec::new();

    for root in &library_roots {
        if !mount_targets.iter().any(|m| is_under(root, m)) {
            issues.push(StorageIssue {
                kind: "mount_missing".to_string(),
                severity: Severity::Critical,
                detail: format!(
                    "library root '{root}' is not backed by any live mount ({})",
                    if mount_targets.is_empty() {
                        "no mounts observed".to_string()
                    } else {
                        mount_targets.join(", ")
                    }
                ),
                rewrite: None,
            });
        }
    }

    for rw in plan_rewrites(offending_sample, &library_roots) {
        issues.push(StorageIssue {
            kind: "path_drift".to_string(),
            severity: Severity::Critical,
            detail: format!(
                "stored paths under '{}' should be '{}' ({}+ sampled)",
                rw.from_root, rw.to_root, rw.occurrences
            ),
            rewrite: Some(rw),
        });
    }

    StorageReport {
        healthy: issues.is_empty(),
        library_roots,
        mount_targets,
        issues,
    }
}

pub(crate) async fn service(guest: &Guest, action: ServiceAction) -> Result<()> {
    exec(guest, GuestOp::Service { action })
        .await?
        .checked("systemctl plexmediaserver")?;
    Ok(())
}

async fn plex_sql(guest: &Guest, data_dir: &str, query: SqlQuery) -> Result<String> {
    exec(
        guest,
        GuestOp::Sql {
            data_dir: data_dir.to_string(),
            db: PlexDb::Library,
            query,
        },
    )
    .await?
    .checked("Plex SQLite")
}

fn lines(out: &str) -> Vec<String> {
    let mut seen = Vec::new();
    for l in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if !seen.iter().any(|s| s == l) {
            seen.push(l.to_string());
        }
    }
    seen
}

pub(crate) fn not_under_clause(col: &str, roots: &[String], prefix: &str) -> String {
    roots
        .iter()
        .map(|r| {
            let p = format!("{prefix}{}/", sql_escape(r));
            format!("substr({col},1,length('{p}')) <> '{p}'")
        })
        .collect::<Vec<_>>()
        .join(" AND ")
}

fn sql_escape(s: &str) -> String {
    s.replace('\'', "''")
}

pub(crate) async fn check(guest: &Guest, data_dir: &str) -> Result<StorageReport> {
    let mount_targets = match exec(guest, GuestOp::StorageProbe).await {
        Ok(out) => lines(&out.checked("findmnt").unwrap_or_default()),
        Err(_) => Vec::new(),
    };

    let roots = lines(&plex_sql(guest, data_dir, SqlQuery::LibraryRoots).await?);

    let mut offending = Vec::new();
    if !roots.is_empty() {
        offending.extend(lines(
            &plex_sql(
                guest,
                data_dir,
                SqlQuery::OffendingParts {
                    roots: roots.clone(),
                },
            )
            .await?,
        ));
        offending.extend(lines(
            &plex_sql(
                guest,
                data_dir,
                SqlQuery::OffendingStreams {
                    roots: roots.clone(),
                },
            )
            .await?,
        ));
    }

    Ok(classify(roots, mount_targets, &offending))
}

#[orca::object(args)]
pub struct PlexStorageRepairArgs {
    pub instance: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Debug)]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct PlexStorageRepairOutput {
    pub applied: bool,
    pub rewrites: Vec<DriftRewrite>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
}

#[orca::tool(
    id = "01a267c1-ed5c-7cd1-822f-09e74eaf0437",
    description = "**Remediate storage drift.** Recomputes the plan via `storage_check`, then (with `apply`) stops Plex, backs up the library DB, rewrites the three path-bearing columns (`media_parts.file`, `media_streams.url`, `section_locations.root_path`) for each drifted root, and restarts. Dry-run by default.",
    domain = "plex",
    verb = "storage_repair",
    role = "admin",
    core_planned = false,
    dry_run_aware = true,
    tool_calls = ["proxmox.guest.label.audit"]
)]
async fn plex_storage_repair(
    args: PlexStorageRepairArgs,
    ctx: &ToolCtx,
) -> Result<PlexStorageRepairOutput> {
    let plex = instance::named(&args.instance)?;
    let guest = plex.require_guest()?;
    let data_dir = plex.data_dir();
    let report = check(&guest, data_dir).await?;
    let rewrites: Vec<DriftRewrite> = report
        .issues
        .into_iter()
        .filter_map(|i| i.rewrite)
        .collect();

    if ctx.dry_run() || rewrites.is_empty() {
        return Ok(PlexStorageRepairOutput {
            applied: false,
            rewrites,
            backup: None,
        });
    }

    service(&guest, ServiceAction::Stop).await?;

    let backup = exec(
        &guest,
        GuestOp::DbBackup {
            data_dir: data_dir.to_string(),
            db: PlexDb::Library,
        },
    )
    .await?
    .checked("back up library DB")?
    .trim()
    .to_string();

    for rw in &rewrites {
        plex_sql(
            &guest,
            data_dir,
            SqlQuery::RewriteRoot {
                from_root: rw.from_root.clone(),
                to_root: rw.to_root.clone(),
            },
        )
        .await
        .with_context(|| format!("apply rewrite {} -> {}", rw.from_root, rw.to_root))?;
    }

    service(&guest, ServiceAction::Start).await?;

    Ok(PlexStorageRepairOutput {
        applied: true,
        rewrites,
        backup: Some(backup),
    })
}

pub(crate) fn repair_sql(rw: &DriftRewrite) -> String {
    let (from, to) = (sql_escape(&rw.from_root), sql_escape(&rw.to_root));
    [
        ("media_parts", "file", ""),
        ("media_streams", "url", "file://"),
        ("section_locations", "root_path", ""),
    ]
    .iter()
    .map(|(table, col, scheme)| {
        let (f, t) = (format!("{scheme}{from}/"), format!("{scheme}{to}/"));
        format!(
            "UPDATE {table} SET {col} = '{t}' || substr({col}, length('{f}')+1) WHERE substr({col},1,length('{f}')) = '{f}';"
        )
    })
    .collect::<Vec<_>>()
    .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lxc_guest_op_callers_declare_the_proxmox_label_audit_tool_call() {
        use plugin_toolkit::contract::OrcaToolDef;
        assert_eq!(PlexStorageRepair::TOOL_CALLS, ["proxmox.guest.label.audit"]);
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn is_under_is_segment_aligned() {
        assert!(is_under("/mnt/data/media/movies", "/mnt/data"));
        assert!(is_under("/mnt/data", "/mnt/data"));
        assert!(!is_under("/mnt/database/x", "/mnt/data"));
        assert!(!is_under("/data/movies", "/mnt/data"));
    }

    #[test]
    fn infers_legacy_data_root() {
        let auth = s(&["/mnt/data/media/movies", "/mnt/data/media/tv"]);
        let got = infer_rewrite("/data/movies/Film/f.mkv", &auth);
        assert_eq!(got, Some(("/data".into(), "/mnt/data/media".into())));
    }

    #[test]
    fn infers_from_subtitle_url_with_scheme() {
        let auth = s(&["/mnt/data/media/tv"]);
        let got = infer_rewrite("file:///data/tv/Show/S01/e.en.srt", &auth);
        assert_eq!(got, Some(("/data".into(), "/mnt/data/media".into())));
    }

    #[test]
    fn infers_doubled_media_root() {
        let auth = s(&["/mnt/data/media/movies"]);
        let got = infer_rewrite("/mnt/media/media/movies/F/f.mkv", &auth);
        assert_eq!(
            got,
            Some(("/mnt/media/media".into(), "/mnt/data/media".into()))
        );
    }

    #[test]
    fn no_rewrite_when_already_authoritative() {
        let auth = s(&["/mnt/data/media/movies"]);
        assert_eq!(infer_rewrite("/mnt/data/media/movies/F/f.mkv", &auth), None);
    }

    #[test]
    fn no_rewrite_when_offending_starts_at_library_folder() {
        let auth = s(&["/mnt/data/media/movies"]);
        assert_eq!(infer_rewrite("/movies/Film/f.mkv", &auth), None);
    }

    #[test]
    fn no_rewrite_when_no_library_folder_matches() {
        let auth = s(&["/mnt/data/media/movies", "/mnt/data/media/tv"]);
        assert_eq!(infer_rewrite("/somewhere/else/x.mkv", &auth), None);
    }

    #[test]
    fn plan_dedupes_and_counts() {
        let auth = s(&["/mnt/data/media/movies", "/mnt/data/media/tv"]);
        let offending = s(&[
            "/data/movies/A/a.mkv",
            "/data/tv/B/b.mkv",
            "file:///data/tv/B/b.en.srt",
        ]);
        let plan = plan_rewrites(&offending, &auth);
        assert_eq!(plan.len(), 1, "all map to one /data -> /mnt/data/media");
        assert_eq!(plan[0].from_root, "/data");
        assert_eq!(plan[0].to_root, "/mnt/data/media");
        assert_eq!(plan[0].occurrences, 3);
    }

    #[test]
    fn classify_flags_drift_and_missing_mount() {
        let roots = s(&["/mnt/data/media/movies"]);
        let mounts = s(&["/mnt/data"]);
        let offending = s(&["/data/movies/A/a.mkv"]);
        let report = classify(roots, mounts, &offending);
        assert!(!report.healthy);
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].kind, "path_drift");
        assert_eq!(
            report.issues[0].rewrite.as_ref().unwrap().from_root,
            "/data"
        );
    }

    #[test]
    fn classify_flags_missing_mount_when_root_unbacked() {
        let report = classify(s(&["/mnt/data/media/movies"]), s(&["/mnt/backups"]), &[]);
        assert!(!report.healthy);
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].kind, "mount_missing");
    }

    #[test]
    fn classify_healthy_when_aligned() {
        let report = classify(s(&["/mnt/data/media/movies"]), s(&["/mnt/data"]), &[]);
        assert!(report.healthy);
        assert!(report.issues.is_empty());
    }

    #[test]
    fn repair_sql_anchors_and_covers_three_columns() {
        let rw = DriftRewrite {
            from_root: "/data".into(),
            to_root: "/mnt/data/media".into(),
            occurrences: 1,
        };
        let sql = repair_sql(&rw);
        assert!(sql.contains(
            "UPDATE media_parts SET file = '/mnt/data/media/' || substr(file, length('/data/')+1) WHERE substr(file,1,length('/data/')) = '/data/';"
        ));
        assert!(sql.contains(
            "UPDATE media_streams SET url = 'file:///mnt/data/media/' || substr(url, length('file:///data/')+1) WHERE substr(url,1,length('file:///data/')) = 'file:///data/';"
        ));
        assert!(sql.contains("UPDATE section_locations SET root_path"));
        assert!(!sql.contains("LIKE"));
        assert!(!sql.contains("replace("));
    }

    #[test]
    fn lines_trims_and_dedupes() {
        assert_eq!(lines("  /a \n\n/a\n/b\n"), s(&["/a", "/b"]));
    }
}
