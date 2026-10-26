#![allow(clippy::disallowed_types)]

use std::collections::{BTreeMap, BTreeSet};

use plugin_toolkit::contract::security::{
    ScanReport, ScanRequest, ScannedFinding, SecurityScanner, Severity,
};
use plugin_toolkit::contract::BoxFuture;
use plugin_toolkit::prelude::*;

use crate::apt_repo::valid_target;
use crate::guest_exec::{
    exec, fetch_label_audit, local_node, ExecOutput, Guest, GuestOp, LabelAudit,
};
use crate::lifecycle::{self, PlexRestartArgs, Runtime};
use crate::security::{
    classify_codecs, classify_line, client_of, is_non_wan_ip, list_codec_entries, list_logs,
    grep_logs, scrub_tokens, split_addr, suspicious_prefs, version_below, CodecEntry, LogScan,
    DEFAULT_DATA_DIR, MIN_PATCHED_VERSION,
};

pub const SCANNER_NAME: &str = "plex-integrity";
pub const SCAN_INTERVAL_SECS: i64 = 86_400;

const DOCKER_DATA_DIR: &str = "/config/Library/Application Support/Plex Media Server";
const PLEX_EXE_PREFIX: &str = "/usr/lib/plexmediaserver/";
const EXPECTED_PORTS: &[u16] = &[
    22, 68, 1900, 3005, 5353, 8324, 32400, 32410, 32412, 32413, 32414, 32469,
];
const OUTBOUND_PORTS: &[u16] = &[53, 80, 123, 443, 853];
const UNIT_ALLOWLIST: &[&str] = &[
    "/etc/systemd/system/plexmediaserver.service.d/limits.conf",
    "/etc/systemd/system/plexmediaserver.service.d/gpu.conf",
    "/etc/systemd/system/container-getty@1.service.d/override.conf",
    "/etc/systemd/system/console-getty.service.d/override.conf",
];
const NO_LOGIN_SHELLS: &[&str] = &["nologin", "false", "sync", "halt", "shutdown"];
const SURVEY_SECTIONS: &[&str] = &["users", "preload", "cron", "units", "proc", "net", "all"];
const CERT_EXPIRY_HIGH_SECS: i64 = 14 * 86_400;
const CERT_EXPIRY_MEDIUM_SECS: i64 = 30 * 86_400;
const SSRF_FOLLOW_UPS: &[&str] = &[
    "rotate the Plex owner token: sign out all devices at plex.tv (Account > Authorized Devices) and change the account password",
    "restart Plex Media Server so no loaded attacker library survives in memory",
];

const SCOPE_PACKAGE: &str = "plex-package";
const SCOPE_VERSION: &str = "plexmediaserver";
const SCOPE_PREFS: &str = "plex-prefs";
const SCOPE_PORT: &str = "plex-port-mapping";
const SCOPE_NATIVE: &str = "plex-native";
const SCOPE_BASELINE: &str = "plex-codec-baseline";
const SCOPE_LOGS: &str = "plex-logs";
const SCOPE_REACH: &str = "plex-reachability";
const SCOPE_CERT_FILES: &str = "plex-cert-files";
const SCOPE_CERT_CHAIN: &str = "plex-cert-chain";
const SCOPE_HOST: &str = "plex-host";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct CheckOutcome {
    pub check: String,
    pub ran: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct LogWindow {
    pub start_epoch: Option<i64>,
    pub end_epoch: Option<i64>,
    pub now_epoch: i64,
    pub covers_interval: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct IntegrityReport {
    pub unit_id: String,
    pub complete: bool,
    pub findings: Vec<ScannedFinding>,
    pub coverage: Vec<String>,
    pub checks: Vec<CheckOutcome>,
    pub log_window: Option<LogWindow>,
    pub peers_checked: Vec<String>,
    pub unbaselined_codec_dirs: Vec<String>,
    pub follow_ups: Vec<String>,
}

impl IntegrityReport {
    pub fn scan_report(&self) -> ScanReport {
        ScanReport {
            findings: self.findings.clone(),
            complete: self.complete,
            coverage: Some(self.coverage.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyEntry {
    pub flags: String,
    pub conffile: bool,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeEntry {
    pub symlink: bool,
    pub sha256: Option<String>,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecDigest {
    pub dir: String,
    pub file: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct PeerDigests {
    pub unit_id: String,
    pub digests: Vec<CodecDigest>,
}

#[derive(Debug, Clone, Default)]
pub struct PeerBaseline {
    pub peers: Vec<PeerDigests>,
    pub failed: Vec<String>,
}

pub struct Raw {
    pub data_dir: String,
    pub version: Result<String>,
    pub dpkg: Result<ExecOutput>,
    pub prefs: Result<String>,
    pub codecs: Result<Vec<CodecEntry>>,
    pub native: Result<String>,
    pub window: Result<String>,
    pub logs: Result<Option<LogScan>>,
    pub reachability: Result<ExecOutput>,
    pub certs: Result<String>,
    pub tls: Result<String>,
    pub survey: Result<String>,
    pub baseline: PeerBaseline,
    pub expected_wan_port: Option<u16>,
}

struct Checked {
    findings: Vec<ScannedFinding>,
    gaps: Vec<String>,
}

impl Checked {
    fn new() -> Self {
        Self {
            findings: Vec::new(),
            gaps: Vec::new(),
        }
    }

    fn gap(reason: impl Into<String>) -> Self {
        Self {
            findings: Vec::new(),
            gaps: vec![reason.into()],
        }
    }
}

struct Collector {
    findings: Vec<ScannedFinding>,
    checks: Vec<CheckOutcome>,
    coverage: Vec<String>,
}

impl Collector {
    fn settle(&mut self, name: &str, scope: Option<&str>, checked: Checked) {
        self.findings.extend(checked.findings);
        if checked.gaps.is_empty() {
            self.checks.push(CheckOutcome {
                check: name.to_string(),
                ran: true,
                detail: None,
            });
            if let Some(s) = scope {
                self.coverage.push(s.to_string());
            }
        } else {
            self.checks.push(CheckOutcome {
                check: name.to_string(),
                ran: false,
                detail: Some(checked.gaps.join("; ")),
            });
        }
    }
}

fn note(id: String, severity: Severity, scope: &str, title: String) -> ScannedFinding {
    ScannedFinding {
        id,
        severity,
        title: Some(title),
        package: Some(scope.to_string()),
        file: None,
        installed_version: None,
        fixed_version: None,
    }
}

fn with_file(mut finding: ScannedFinding, file: impl Into<String>) -> ScannedFinding {
    finding.file = Some(file.into());
    finding
}

fn short(value: &str) -> String {
    let scrubbed = scrub_tokens(value);
    if scrubbed.chars().count() > 200 {
        format!("{}...", scrubbed.chars().take(200).collect::<String>())
    } else {
        scrubbed
    }
}

fn pref<'a>(prefs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    prefs
        .iter()
        .find(|(id, _)| id == name)
        .map(|(_, v)| v.as_str())
}

fn rel_parts<'a>(data_dir: &str, path: &'a str) -> Option<(&'a str, &'a str)> {
    let prefix = format!("{}/", data_dir.trim_end_matches('/'));
    path.strip_prefix(&prefix)?.split_once('/')
}

pub fn parse_verify(out: &str) -> Vec<VerifyEntry> {
    out.lines()
        .filter_map(|line| {
            let (flags, rest) = line.trim_end().split_once(char::is_whitespace)?;
            let valid_flags = flags == "missing"
                || (flags.len() == 9 && flags.chars().all(|c| "?.5SMDLUGTP".contains(c)));
            if !valid_flags {
                return None;
            }
            let rest = rest.trim_start();
            let (conffile, path) = match rest.strip_prefix("c ") {
                Some(p) => (true, p.trim_start()),
                None => (false, rest),
            };
            path.starts_with('/').then(|| VerifyEntry {
                flags: flags.to_string(),
                conffile,
                path: path.to_string(),
            })
        })
        .collect()
}

fn check_package(dpkg: &Result<ExecOutput>) -> Checked {
    let out = match dpkg {
        Ok(o) => o,
        Err(e) => return Checked::gap(format!("dpkg --verify did not run: {e:#}")),
    };
    if !matches!(out.code, Some(0 | 1)) {
        return Checked::gap(format!(
            "dpkg --verify exited {:?}: {}",
            out.code,
            scrub_tokens(String::from_utf8_lossy(&out.stderr).trim())
        ));
    }
    let mut checked = Checked::new();
    for e in parse_verify(&out.stdout_string()) {
        let (id, severity, what) = if e.conffile {
            (
                "ORCA-PLEX-PKG-CONFFILE",
                Severity::Medium,
                "modified configuration file",
            )
        } else {
            (
                "ORCA-PLEX-PKG-MODIFIED",
                Severity::Critical,
                "differs from the plexmediaserver package",
            )
        };
        let finding = note(
            format!("{id}:{}", e.path),
            severity,
            SCOPE_PACKAGE,
            format!("{} {what} ({})", e.path, e.flags),
        );
        checked.findings.push(with_file(finding, e.path.clone()));
    }
    checked
}

fn check_version(version: &Result<String>) -> Checked {
    let v = match version {
        Ok(v) if !v.trim().is_empty() => v.trim(),
        Ok(_) => return Checked::gap("plexmediaserver version is empty"),
        Err(e) => return Checked::gap(format!("plexmediaserver version unreadable: {e:#}")),
    };
    let mut checked = Checked::new();
    if version_below(v, MIN_PATCHED_VERSION) {
        checked.findings.push(ScannedFinding {
            installed_version: Some(v.to_string()),
            fixed_version: Some(MIN_PATCHED_VERSION.to_string()),
            ..note(
                "ORCA-PLEX-VERSION-UNPATCHED".to_string(),
                Severity::Critical,
                SCOPE_VERSION,
                format!(
                    "Plex {v} is below {MIN_PATCHED_VERSION}, the build after the exploited 1.42.2.10156 (companion-proxy SSRF chain)"
                ),
            )
        });
    }
    checked
}

fn xml_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let Some(end) = tail.find(';') else {
            out.push_str(tail);
            return out;
        };
        let decoded = match &tail[1..end] {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            n => n
                .strip_prefix('#')
                .and_then(|d| match d.strip_prefix('x') {
                    Some(h) => u32::from_str_radix(h, 16).ok(),
                    None => d.parse().ok(),
                })
                .and_then(char::from_u32),
        };
        match decoded {
            Some(c) => {
                out.push(c);
                rest = &tail[end + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

pub fn parse_prefs(out: &str) -> Result<Vec<(String, String)>, String> {
    let mut prefs = Vec::new();
    let mut ended = false;
    for line in out.lines() {
        if line == "end" {
            ended = true;
            continue;
        }
        let Some((name, rest)) = line.trim_start().split_once("=\"") else {
            continue;
        };
        let Some(value) = rest.strip_suffix('"') else {
            continue;
        };
        prefs.push((name.to_string(), xml_unescape(value)));
    }
    if !ended {
        return Err("Preferences.xml listing was truncated".to_string());
    }
    Ok(prefs)
}

fn network_prefix(mask: &str) -> Option<u32> {
    if let Ok(n) = mask.parse::<u32>() {
        return (n <= 128).then_some(n);
    }
    let bits = u32::from(mask.parse::<std::net::Ipv4Addr>().ok()?);
    (bits.leading_ones() + bits.trailing_zeros() == 32).then_some(bits.leading_ones())
}

pub fn networks_widened(value: &str) -> Option<String> {
    for entry in value.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let (addr, mask) = entry.split_once('/').unwrap_or((entry, ""));
        let Ok(ip) = addr.parse::<std::net::IpAddr>() else {
            return Some(format!("{entry} is not an IP network"));
        };
        let prefix = if mask.is_empty() {
            Some(if ip.is_ipv4() { 32 } else { 128 })
        } else {
            network_prefix(mask)
        };
        let Some(prefix) = prefix else {
            return Some(format!("{entry} has an unreadable mask"));
        };
        let floor = if ip.is_ipv4() { 8 } else { 16 };
        if prefix < floor {
            return Some(format!("{entry} covers a very large range"));
        }
        if !is_non_wan_ip(addr) {
            return Some(format!("{entry} is a public network"));
        }
    }
    None
}

fn check_prefs(data_dir: &str, prefs: &Result<Vec<(String, String)>, String>) -> Checked {
    let prefs = match prefs {
        Ok(p) => p,
        Err(e) => return Checked::gap(format!("Preferences.xml unreadable: {e}")),
    };
    let file = format!("{}/Preferences.xml", data_dir.trim_end_matches('/'));
    let mut checked = Checked::new();
    for (id, value) in suspicious_prefs(prefs) {
        checked.findings.push(with_file(
            note(
                format!("ORCA-PLEX-PREF-SUSPICIOUS:{id}"),
                Severity::Critical,
                SCOPE_PREFS,
                format!("{id} = {}", short(&value)),
            ),
            file.clone(),
        ));
    }
    if let Some(reason) = pref(prefs, "allowedNetworks").and_then(networks_widened) {
        checked.findings.push(with_file(
            note(
                "ORCA-PLEX-PREF-ALLOWEDNETWORKS".to_string(),
                Severity::High,
                SCOPE_PREFS,
                format!("allowedNetworks admits unauthenticated clients beyond the LAN: {reason}"),
            ),
            file.clone(),
        ));
    }
    if let Some(value) = pref(prefs, "customConnections").filter(|v| !v.trim().is_empty()) {
        checked.findings.push(with_file(
            note(
                "ORCA-PLEX-PREF-CUSTOMCONNECTIONS".to_string(),
                Severity::Medium,
                SCOPE_PREFS,
                format!("customConnections advertises {}", short(value)),
            ),
            file,
        ));
    }
    checked
}

fn check_port_mapping(
    prefs: &Result<Vec<(String, String)>, String>,
    expected: Option<u16>,
) -> Checked {
    let Some(expected) = expected else {
        return Checked::new();
    };
    let prefs = match prefs {
        Ok(p) => p,
        Err(e) => return Checked::gap(format!("Preferences.xml unreadable: {e}")),
    };
    let mut checked = Checked::new();
    let manual = pref(prefs, "ManualPortMappingMode").map(str::trim) == Some("1");
    let port = pref(prefs, "ManualPortMappingPort").and_then(|p| p.trim().parse::<u16>().ok());
    let mismatch = if !manual {
        Some(format!(
            "manual port mapping is off but the declared forward is {expected}"
        ))
    } else if port != Some(expected) {
        Some(format!(
            "ManualPortMappingPort is {} but the declared forward is {expected}",
            port.map_or_else(|| "unset".to_string(), |p| p.to_string())
        ))
    } else {
        None
    };
    if let Some(title) = mismatch {
        checked.findings.push(note(
            "ORCA-PLEX-PORT-MAPPING".to_string(),
            Severity::High,
            SCOPE_PORT,
            title,
        ));
    }
    checked.gaps.push(format!(
        "WAN reachability of forwarded port {expected} cannot be tested from the guest"
    ));
    checked
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn parse_native(out: &str) -> Result<Vec<NativeEntry>, String> {
    let mut entries = Vec::new();
    let mut ended = false;
    for line in out.lines() {
        if line == "end" {
            ended = true;
            continue;
        }
        let mut f = line.splitn(4, '\t');
        let (Some(kind), Some(_magic), Some(sha), Some(path)) = (f.next(), f.next(), f.next(), f.next())
        else {
            continue;
        };
        entries.push(NativeEntry {
            symlink: kind == "l",
            sha256: is_hex64(sha).then(|| sha.to_ascii_lowercase()),
            path: path.to_string(),
        });
    }
    if !ended {
        return Err("native code scan output was truncated".to_string());
    }
    Ok(entries)
}

fn check_native(
    data_dir: &str,
    codecs: &Result<Vec<CodecEntry>>,
    native: &Result<Vec<NativeEntry>, String>,
    prefs: Option<&[(String, String)]>,
) -> Checked {
    let entries = match codecs {
        Ok(e) => e,
        Err(e) => return Checked::gap(format!("Codecs listing failed: {e:#}")),
    };
    let native = match native {
        Ok(n) => n,
        Err(e) => return Checked::gap(format!("native code scan failed: {e}")),
    };
    let mut checked = Checked::new();
    let empty: Vec<(String, String)> = Vec::new();
    let prefs = match prefs {
        Some(p) => p,
        None => {
            checked
                .gaps
                .push("Preferences.xml unreadable; pref references to Codecs files not checked".to_string());
            empty.as_slice()
        }
    };
    let codecs_dir = format!("{}/Codecs", data_dir.trim_end_matches('/'));
    for s in classify_codecs(&codecs_dir, entries, prefs) {
        let severity = if s.severity == crate::security::Severity::Critical {
            Severity::Critical
        } else {
            Severity::Medium
        };
        checked.findings.push(with_file(
            note(
                format!("ORCA-PLEX-CODEC-SUSPECT:{}", s.path),
                severity,
                SCOPE_NATIVE,
                format!("{} ({})", s.path, s.reasons.join(", ")),
            ),
            s.path.clone(),
        ));
    }
    let mut unreadable = 0usize;
    for e in native {
        if !e.symlink && e.sha256.is_none() {
            unreadable += 1;
        }
        let Some((sub, rest)) = rel_parts(data_dir, &e.path) else {
            continue;
        };
        let base = rest.rsplit('/').next().unwrap_or(rest);
        if base.starts_with("zz") && base.contains(".so") {
            checked.findings.push(with_file(
                note(
                    format!("ORCA-PLEX-NATIVE-ZZ:{}", e.path),
                    Severity::Critical,
                    SCOPE_NATIVE,
                    format!("{} matches the zz*.so payload naming", e.path),
                ),
                e.path.clone(),
            ));
        } else if matches!(sub, "Drivers" | "Plug-ins") {
            checked.findings.push(with_file(
                note(
                    format!("ORCA-PLEX-NATIVE-UNEXPECTED:{}", e.path),
                    Severity::High,
                    SCOPE_NATIVE,
                    format!("{} is native code under {sub}", e.path),
                ),
                e.path.clone(),
            ));
        }
    }
    if unreadable > 0 {
        checked
            .gaps
            .push(format!("{unreadable} native files could not be hashed"));
    }
    checked
}

pub fn local_digests(data_dir: &str, native: &[NativeEntry]) -> Vec<CodecDigest> {
    native
        .iter()
        .filter(|e| !e.symlink)
        .filter_map(|e| {
            let sha256 = e.sha256.clone()?;
            let (sub, rest) = rel_parts(data_dir, &e.path)?;
            if sub != "Codecs" {
                return None;
            }
            let (dir, file) = rest.split_once('/')?;
            Some(CodecDigest {
                dir: dir.to_string(),
                file: file.to_string(),
                sha256,
            })
        })
        .collect()
}

fn check_baseline(
    data_dir: &str,
    native: &Result<Vec<NativeEntry>, String>,
    baseline: &PeerBaseline,
) -> (Checked, Vec<String>) {
    let native = match native {
        Ok(n) => n,
        Err(e) => {
            return (
                Checked::gap(format!("native code scan failed: {e}")),
                Vec::new(),
            )
        }
    };
    let mut checked = Checked::new();
    for f in &baseline.failed {
        checked.gaps.push(format!("peer baseline unavailable: {f}"));
    }
    if baseline.peers.is_empty() {
        checked
            .gaps
            .push("no peer Plex server answered; Codecs hashes have no baseline".to_string());
        return (checked, Vec::new());
    }
    let local = local_digests(data_dir, native);
    for d in &local {
        let differing: Vec<&str> = baseline
            .peers
            .iter()
            .filter(|p| {
                p.digests.iter().any(|x| {
                    x.dir == d.dir && x.file == d.file && !x.sha256.eq_ignore_ascii_case(&d.sha256)
                })
            })
            .map(|p| p.unit_id.as_str())
            .collect();
        if !differing.is_empty() {
            let path = format!("{}/Codecs/{}/{}", data_dir.trim_end_matches('/'), d.dir, d.file);
            checked.findings.push(with_file(
                note(
                    format!("ORCA-PLEX-CODEC-MISMATCH:{}/{}", d.dir, d.file),
                    Severity::Critical,
                    SCOPE_BASELINE,
                    format!(
                        "{}/{} sha256 differs from the same codec directory on {}",
                        d.dir,
                        d.file,
                        differing.join(", ")
                    ),
                ),
                path,
            ));
        }
    }
    let unbaselined: BTreeSet<String> = local
        .iter()
        .filter(|d| {
            !baseline
                .peers
                .iter()
                .any(|p| p.digests.iter().any(|x| x.dir == d.dir))
        })
        .map(|d| d.dir.clone())
        .collect();
    (checked, unbaselined.into_iter().collect())
}

pub fn parse_window(out: &str, interval_secs: i64) -> Result<LogWindow, String> {
    let mut now = None;
    let mut firsts: Vec<Option<i64>> = Vec::new();
    let mut lasts: Vec<Option<i64>> = Vec::new();
    let mut ended = false;
    for line in out.lines() {
        let mut f = line.split('\t');
        match f.next() {
            Some("now") => now = f.next().and_then(|v| v.parse::<i64>().ok()),
            Some("log") => {
                firsts.push(f.next().and_then(|v| v.parse::<i64>().ok()));
                lasts.push(f.next().and_then(|v| v.parse::<i64>().ok()));
            }
            Some("end") => ended = true,
            _ => {}
        }
    }
    if !ended {
        return Err("log window output was truncated".to_string());
    }
    let Some(now_epoch) = now else {
        return Err("guest clock unreadable".to_string());
    };
    let start_epoch = if !firsts.is_empty() && firsts.iter().all(Option::is_some) {
        firsts.iter().flatten().min().copied()
    } else {
        None
    };
    let end_epoch = lasts.iter().flatten().max().copied();
    Ok(LogWindow {
        start_epoch,
        end_epoch,
        now_epoch,
        covers_interval: start_epoch.is_some_and(|s| now_epoch - s >= interval_secs),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogHit {
    pub ip: String,
    pub kind: &'static str,
    pub status: Option<u16>,
}

struct Pending {
    ip: String,
    wan: Option<bool>,
    kind: Option<&'static str>,
    status: Option<u16>,
}

fn bracket_addr<'a>(line: &'a str, marker: &str) -> Option<(&'a str, &'a str)> {
    let start = line.find(marker)? + marker.len();
    let rest = &line[start..];
    let end = rest.find(']')?;
    Some((
        rest[..end].split(" (").next().unwrap_or(""),
        &rest[end + 1..],
    ))
}

fn request_id(line: &str) -> Option<&str> {
    let i = line.find("live) #")?;
    line[i + 6..].split_whitespace().next()
}

fn is_loopback_addr(ip: &str) -> bool {
    let ip = ip.to_ascii_lowercase();
    ip.starts_with("127.") || ip == "::1" || ip == "localhost" || ip.starts_with("::ffff:127.")
}

pub fn analyze_logs(out: &str) -> Vec<LogHit> {
    let mut pending: BTreeMap<String, Pending> = BTreeMap::new();
    for line in out.lines() {
        let (marker, completed) = if line.contains("Request: [") {
            ("Request: [", false)
        } else if line.contains("Completed: [") {
            ("Completed: [", true)
        } else {
            continue;
        };
        let Some((addr, tail)) = bracket_addr(line, marker) else {
            continue;
        };
        let tail = tail.trim_start();
        let (status, call) = if completed {
            let (st, rest) = tail.split_once(' ').unwrap_or((tail, ""));
            (st.parse::<u16>().ok(), rest)
        } else {
            (None, tail)
        };
        let key = match request_id(line) {
            Some(id) => format!("{addr}|{id}"),
            None => format!(
                "{addr}|{}",
                call.split_whitespace().take(2).collect::<Vec<_>>().join(" ")
            ),
        };
        let ip = split_addr(addr);
        let tag_wan = if completed { None } else { client_of(line).1 };
        let wan_guess = tag_wan.unwrap_or_else(|| !is_non_wan_ip(&ip));
        let kind = classify_line(&line.to_ascii_lowercase(), wan_guess, &[]).map(|(k, _)| k);
        let p = pending.entry(key).or_insert_with(|| Pending {
            ip: ip.clone(),
            wan: None,
            kind: None,
            status: None,
        });
        if let Some(w) = tag_wan {
            p.wan = Some(w);
        } else if p.wan.is_none() {
            p.wan = Some(wan_guess);
        }
        if p.kind.is_none() {
            p.kind = kind;
        }
        if status.is_some() {
            p.status = status;
        }
    }
    pending
        .into_values()
        .filter_map(|p| {
            let kind = p.kind?;
            let relevant = p.wan.unwrap_or(false) || is_loopback_addr(&p.ip);
            relevant.then_some(LogHit {
                ip: p.ip,
                kind,
                status: p.status,
            })
        })
        .collect()
}

fn kind_label(kind: &str) -> &'static str {
    match kind {
        "timeline_subscribe_callback" => "TIMELINE-SSRF",
        "get_result_from_network" => "GETRESULTFROMNETWORK",
        "leak_path" => "LEAK-PATH",
        "plexscan_player" => "PLEXSCAN",
        "tkn_marker" => "TKN-MARKER",
        "transcoder_pref_write" => "TRANSCODER-PREF-WRITE",
        "resource_read" => "RESOURCE-READ",
        "dump_yuv" => "DUMP-YUV",
        "companion_player" => "COMPANION-PLAYER",
        _ => "OTHER",
    }
}

#[derive(Default)]
struct Tally {
    ok: usize,
    failed: usize,
    unknown: usize,
}

fn check_logs(
    window: &Result<String>,
    logs: &Result<Option<LogScan>>,
    interval_secs: i64,
) -> (Checked, Option<LogWindow>) {
    let mut checked = Checked::new();
    let parsed = window
        .as_ref()
        .map_err(|e| format!("{e:#}"))
        .and_then(|w| parse_window(w, interval_secs));
    let log_window = match parsed {
        Ok(w) => {
            if !w.covers_interval {
                checked.gaps.push(match w.start_epoch {
                    Some(s) => format!(
                        "oldest request log starts {}s ago, short of the {interval_secs}s scan interval",
                        w.now_epoch - s
                    ),
                    None => "start of the oldest request log is unknown".to_string(),
                });
            }
            Some(w)
        }
        Err(e) => {
            checked.gaps.push(format!("log window unreadable: {e}"));
            None
        }
    };
    match logs {
        Err(e) => checked.gaps.push(format!("log scan failed: {e:#}")),
        Ok(None) => checked
            .gaps
            .push("Plex logs not found or not readable".to_string()),
        Ok(Some(scan)) => {
            if scan.partial {
                checked
                    .gaps
                    .push("some Plex logs were unreadable".to_string());
            }
            let mut tally: BTreeMap<(String, &'static str), Tally> = BTreeMap::new();
            for hit in analyze_logs(&scan.output) {
                let t = tally.entry((hit.ip, hit.kind)).or_default();
                match hit.status {
                    Some(200..=299) => t.ok += 1,
                    Some(_) => t.failed += 1,
                    None => t.unknown += 1,
                }
            }
            let mut unknown = 0usize;
            for ((ip, kind), t) in &tally {
                unknown += t.unknown;
                let label = kind_label(kind);
                let (id, severity) = if t.ok > 0 {
                    (
                        format!("ORCA-PLEX-LOG-EXPLOITED:{label}:{ip}"),
                        Severity::Critical,
                    )
                } else {
                    (
                        format!("ORCA-PLEX-LOG-ATTEMPT:{label}:{ip}"),
                        Severity::Low,
                    )
                };
                checked.findings.push(note(
                    id,
                    severity,
                    SCOPE_LOGS,
                    format!(
                        "{label} requests from {ip}: {} succeeded, {} failed, {} with no recorded outcome",
                        t.ok, t.failed, t.unknown
                    ),
                ));
            }
            if unknown > 0 {
                checked.gaps.push(format!(
                    "{unknown} matching requests have no Completed line, so their outcome is unknown"
                ));
            }
        }
    }
    (checked, log_window)
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReachEvidence {
    pub last_state: Option<String>,
    pub last_timestamp: Option<String>,
    pub last_reachable: Option<bool>,
    pub ssl_problems: usize,
    pub ssl_after_state: bool,
}

pub fn analyze_reachability(out: &str) -> ReachEvidence {
    let mut ev = ReachEvidence::default();
    for line in out.lines() {
        let lower = line.to_ascii_lowercase();
        let timestamp = line
            .split_once(" [")
            .map(|(t, _)| t.trim().to_string())
            .filter(|t| !t.is_empty());
        if lower.contains("ssl certificate problem") {
            ev.ssl_problems += 1;
            ev.ssl_after_state = true;
        } else if lower.contains("reachable") {
            ev.last_reachable = Some(!(lower.contains("not reachable") || lower.contains("unreachable")));
            ev.last_state = Some(short(line.trim()));
            ev.last_timestamp = timestamp;
            ev.ssl_after_state = false;
        }
    }
    ev
}

fn check_reachability(res: &Result<ExecOutput>) -> Checked {
    let out = match res {
        Ok(o) => o,
        Err(e) => return Checked::gap(format!("reachability log scan failed: {e:#}")),
    };
    if !matches!(out.code, Some(0 | 1)) {
        return Checked::gap(format!(
            "reachability log scan exited {:?}: the current log was unreadable",
            out.code
        ));
    }
    let ev = analyze_reachability(&out.stdout_string());
    if ev.last_state.is_none() && ev.ssl_problems == 0 {
        return Checked::gap("the current Plex log holds no reachability state");
    }
    let mut checked = Checked::new();
    if ev.last_reachable == Some(false) || ev.ssl_after_state {
        let state = ev.last_state.as_deref().unwrap_or("no mapping state logged");
        let at = ev.last_timestamp.as_deref().unwrap_or("unknown time");
        checked.findings.push(note(
            "ORCA-PLEX-REACHABILITY".to_string(),
            Severity::High,
            SCOPE_REACH,
            format!(
                "remote access is not reachable: last state at {at}: {state}; {} SSL certificate problem lines in the current log",
                ev.ssl_problems
            ),
        ));
    }
    checked
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertFiles {
    pub cache_present: bool,
    pub v2: Option<u64>,
    pub legacy: Option<u64>,
}

pub fn parse_certs(out: &str) -> Result<CertFiles, String> {
    let mut files = CertFiles {
        cache_present: false,
        v2: None,
        legacy: None,
    };
    let mut ended = false;
    for line in out.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f.as_slice() {
            ["cache", state] => files.cache_present = *state == "present",
            ["cert", name, size, _mtime] => {
                let size = size.parse::<u64>().ok();
                match *name {
                    "cert-v2.p12" => files.v2 = size,
                    "certificate.p12" => files.legacy = size,
                    _ => {}
                }
            }
            ["end"] => ended = true,
            _ => {}
        }
    }
    if !ended {
        return Err("certificate listing was truncated".to_string());
    }
    Ok(files)
}

fn check_cert_files(res: &Result<String>) -> Checked {
    let files = match res
        .as_ref()
        .map_err(|e| format!("{e:#}"))
        .and_then(|s| parse_certs(s))
    {
        Ok(f) => f,
        Err(e) => return Checked::gap(format!("certificate files unreadable: {e}")),
    };
    let mut checked = Checked::new();
    match (files.v2, files.legacy) {
        (Some(_), _) => {}
        (None, Some(size)) => checked.findings.push(note(
            "ORCA-PLEX-CERT-LEGACY".to_string(),
            Severity::High,
            SCOPE_CERT_FILES,
            format!(
                "only the legacy Cache/certificate.p12 ({size} bytes) exists; cert-v2.p12 is missing, so the served chain has no intermediate and remote access cannot be reached"
            ),
        )),
        (None, None) => checked.findings.push(note(
            "ORCA-PLEX-CERT-MISSING".to_string(),
            Severity::Medium,
            SCOPE_CERT_FILES,
            if files.cache_present {
                "Cache/cert-v2.p12 does not exist".to_string()
            } else {
                "the Cache directory does not exist, so there is no cert-v2.p12".to_string()
            },
        )),
    }
    checked
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsProbe {
    pub host: String,
    pub verify_code: u32,
    pub verify_text: String,
    pub sent: Option<usize>,
    pub not_after: Option<i64>,
    pub now: Option<i64>,
}

pub fn parse_tls(out: &str) -> Result<TlsProbe, String> {
    let mut host = String::new();
    let mut verify: Option<(u32, String)> = None;
    let mut sent = None;
    let mut not_after = None;
    let mut now = None;
    let mut ended = false;
    for line in out.lines() {
        let f: Vec<&str> = line.splitn(3, '\t').collect();
        match f.as_slice() {
            ["tls", "host", v] => host = v.to_string(),
            ["tls", "verify", v] => {
                let digits: String = v.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(code) = digits.parse::<u32>() {
                    let text = v[digits.len()..]
                        .trim()
                        .trim_start_matches('(')
                        .trim_end_matches(')')
                        .to_string();
                    verify = Some((code, text));
                }
            }
            ["tls", "sent", v] => sent = v.trim().parse().ok(),
            ["tls", "notafter", v] => not_after = v.trim().parse().ok(),
            ["tls", "now", v] => now = v.trim().parse().ok(),
            ["end"] => ended = true,
            _ => {}
        }
    }
    if !ended {
        return Err("TLS probe output was truncated".to_string());
    }
    let Some((verify_code, verify_text)) = verify else {
        return Err("TLS probe reported no verify result".to_string());
    };
    Ok(TlsProbe {
        host,
        verify_code,
        verify_text,
        sent,
        not_after,
        now,
    })
}

fn check_tls(res: &Result<String>) -> Checked {
    let probe = match res
        .as_ref()
        .map_err(|e| format!("{e:#}"))
        .and_then(|s| parse_tls(s))
    {
        Ok(p) => p,
        Err(e) => return Checked::gap(format!("TLS handshake could not be verified: {e}")),
    };
    let mut checked = Checked::new();
    if probe.verify_code != 0 {
        checked.findings.push(note(
            "ORCA-PLEX-CERT-CHAIN".to_string(),
            Severity::High,
            SCOPE_CERT_CHAIN,
            format!(
                "TLS verification of {} against the system CA store failed: {} ({})",
                probe.host, probe.verify_text, probe.verify_code
            ),
        ));
    } else if probe.sent.is_some_and(|n| n < 2) {
        checked.findings.push(note(
            "ORCA-PLEX-CERT-CHAIN".to_string(),
            Severity::High,
            SCOPE_CERT_CHAIN,
            format!(
                "{} serves only the leaf certificate; the intermediate is missing",
                probe.host
            ),
        ));
    }
    if probe.sent.is_none() {
        checked
            .gaps
            .push("the number of certificates the server sends is unknown (openssl missing)".to_string());
    }
    match (probe.not_after, probe.now) {
        (Some(not_after), Some(now)) => {
            let left = not_after - now;
            let severity = if left < CERT_EXPIRY_HIGH_SECS {
                Some(Severity::High)
            } else if left < CERT_EXPIRY_MEDIUM_SECS {
                Some(Severity::Medium)
            } else {
                None
            };
            if let Some(severity) = severity {
                let when = if left <= 0 {
                    format!("expired {} days ago", (-left) / 86_400)
                } else {
                    format!("expires in {} days", left / 86_400)
                };
                checked.findings.push(note(
                    "ORCA-PLEX-CERT-EXPIRY".to_string(),
                    severity,
                    SCOPE_CERT_CHAIN,
                    format!("the {} certificate {when}", probe.host),
                ));
            }
        }
        _ => checked
            .gaps
            .push("certificate expiry unreadable (openssl missing)".to_string()),
    }
    checked
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurveyUser {
    pub name: String,
    pub uid: String,
    pub shell: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurveyFile {
    pub owned: bool,
    pub suspicious: bool,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SurveyProc {
    pub uid: u32,
    pub preload: bool,
    pub exe: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sock {
    pub proto: String,
    pub local_ip: String,
    pub local_port: u16,
    pub peer_ip: String,
    pub peer_port: u16,
    pub process: String,
}

#[derive(Debug, Default)]
pub struct Survey {
    pub owner: Option<(String, u32)>,
    pub users: Vec<SurveyUser>,
    pub akeys: Vec<(String, String, u64)>,
    pub preload: Option<String>,
    pub cron: Vec<SurveyFile>,
    pub units: Vec<SurveyFile>,
    pub procs: Vec<SurveyProc>,
    pub listeners: Vec<Sock>,
    pub conns: Vec<Sock>,
    pub ended: BTreeSet<String>,
}

fn split_endpoint(s: &str) -> Option<(String, u16)> {
    let (addr, port) = s.rsplit_once(':')?;
    let port = port.parse().ok()?;
    let addr = addr.trim_start_matches('[').trim_end_matches(']');
    let addr = addr.split('%').next().unwrap_or(addr);
    Some((addr.to_string(), port))
}

fn parse_listener(rest: &str) -> Option<Sock> {
    let f: Vec<&str> = rest.split_whitespace().collect();
    if f.len() < 6 {
        return None;
    }
    let (local_ip, local_port) = split_endpoint(f[4])?;
    let (peer_ip, peer_port) = split_endpoint(f[5]).unwrap_or_default();
    Some(Sock {
        proto: f[0].to_string(),
        local_ip,
        local_port,
        peer_ip,
        peer_port,
        process: f[6..].join(" "),
    })
}

fn parse_conn(rest: &str) -> Option<Sock> {
    let f: Vec<&str> = rest.split_whitespace().collect();
    if f.len() < 4 {
        return None;
    }
    let (local_ip, local_port) = split_endpoint(f[2])?;
    let (peer_ip, peer_port) = split_endpoint(f[3])?;
    Some(Sock {
        proto: "tcp".to_string(),
        local_ip,
        local_port,
        peer_ip,
        peer_port,
        process: f[4..].join(" "),
    })
}

fn parse_survey_file(rest: &str) -> Option<SurveyFile> {
    let mut f = rest.splitn(3, '\t');
    let owned = f.next()? == "pkg";
    let suspicious = f.next()? == "1";
    Some(SurveyFile {
        owned,
        suspicious,
        path: f.next()?.to_string(),
    })
}

pub fn parse_survey(out: &str) -> Survey {
    let mut s = Survey::default();
    for line in out.lines() {
        let Some((kind, rest)) = line.split_once('\t') else {
            continue;
        };
        match kind {
            "owner" => {
                if let Some((name, uid)) = rest.split_once('\t') {
                    if let Ok(uid) = uid.parse() {
                        s.owner = Some((name.to_string(), uid));
                    }
                }
            }
            "user" => {
                let mut f = rest.splitn(4, '\t');
                if let (Some(name), Some(uid), Some(shell)) = (f.next(), f.next(), f.next()) {
                    s.users.push(SurveyUser {
                        name: name.to_string(),
                        uid: uid.to_string(),
                        shell: shell.to_string(),
                    });
                }
            }
            "akeys" => {
                if let Some((head, count)) = rest.rsplit_once('\t') {
                    if let (Some((user, path)), Ok(count)) =
                        (head.split_once('\t'), count.trim().parse())
                    {
                        s.akeys.push((user.to_string(), path.to_string(), count));
                    }
                }
            }
            "preload" => s.preload = Some(rest.trim().to_string()),
            "cron" => s.cron.extend(parse_survey_file(rest)),
            "unit" => s.units.extend(parse_survey_file(rest)),
            "proc" => {
                let mut f = rest.splitn(4, '\t');
                if let (Some(_pid), Some(uid), Some(pre), Some(exe)) =
                    (f.next(), f.next(), f.next(), f.next())
                {
                    if let Ok(uid) = uid.parse() {
                        s.procs.push(SurveyProc {
                            uid,
                            preload: pre == "1",
                            exe: exe.to_string(),
                        });
                    }
                }
            }
            "listen" => s.listeners.extend(parse_listener(rest)),
            "conn" => s.conns.extend(parse_conn(rest)),
            "end" => {
                s.ended.insert(rest.trim().to_string());
            }
            _ => {}
        }
    }
    s
}

fn login_shell(shell: &str) -> bool {
    let base = shell.rsplit('/').next().unwrap_or(shell);
    shell.is_empty() || !NO_LOGIN_SHELLS.contains(&base)
}

fn check_host(res: &Result<String>) -> Checked {
    let out = match res {
        Ok(o) => o,
        Err(e) => return Checked::gap(format!("host survey failed: {e:#}")),
    };
    let s = parse_survey(out);
    let mut checked = Checked::new();
    for section in SURVEY_SECTIONS {
        if !s.ended.contains(*section) {
            checked.gaps.push(if *section == "net" {
                "ss (iproute2) is unavailable or failed; listeners and outbound connections were not checked".to_string()
            } else {
                format!("host survey section {section} is missing")
            });
        }
    }
    let Some((owner_name, owner_uid)) = s.owner.clone() else {
        checked
            .gaps
            .push("host survey did not report the Plex user".to_string());
        return checked;
    };
    let mut found: BTreeMap<String, ScannedFinding> = BTreeMap::new();
    let mut add = |f: ScannedFinding| {
        found.entry(f.id.clone()).or_insert(f);
    };

    if let Some(content) = s.preload.as_deref().filter(|c| !c.is_empty()) {
        add(note(
            "ORCA-PLEX-HOST-LDPRELOAD".to_string(),
            Severity::Critical,
            SCOPE_HOST,
            format!("/etc/ld.so.preload is set: {}", short(content)),
        ));
    }
    for u in &s.users {
        if u.uid == "0" && u.name != "root" {
            add(note(
                format!("ORCA-PLEX-HOST-UID0:{}", u.name),
                Severity::Critical,
                SCOPE_HOST,
                format!("account {} has uid 0", u.name),
            ));
        }
        if u.name != "root" && u.name != owner_name && login_shell(&u.shell) {
            add(note(
                format!("ORCA-PLEX-HOST-LOGIN-USER:{}", u.name),
                Severity::Medium,
                SCOPE_HOST,
                format!("account {} can log in ({})", u.name, u.shell),
            ));
        }
    }
    for (user, path, count) in &s.akeys {
        if *count == 0 {
            continue;
        }
        let (id, severity) = if *user == owner_name {
            ("ORCA-PLEX-HOST-AKEYS-PLEX", Severity::Critical)
        } else {
            ("ORCA-PLEX-HOST-AKEYS", Severity::Low)
        };
        add(with_file(
            note(
                format!("{id}:{path}"),
                severity,
                SCOPE_HOST,
                format!("{path} authorizes {count} SSH keys for {user}"),
            ),
            path.clone(),
        ));
    }
    for c in s.cron.iter().filter(|c| !c.owned) {
        add(with_file(
            note(
                format!("ORCA-PLEX-HOST-CRON:{}", c.path),
                if c.suspicious {
                    Severity::High
                } else {
                    Severity::Medium
                },
                SCOPE_HOST,
                format!("{} is a cron entry no package owns", c.path),
            ),
            c.path.clone(),
        ));
    }
    for u in s.units.iter().filter(|u| !u.owned) {
        if UNIT_ALLOWLIST.contains(&u.path.as_str()) && !u.suspicious {
            continue;
        }
        add(with_file(
            note(
                format!("ORCA-PLEX-HOST-UNIT:{}", u.path),
                if u.suspicious {
                    Severity::High
                } else {
                    Severity::Medium
                },
                SCOPE_HOST,
                format!("{} is a systemd unit no package owns", u.path),
            ),
            u.path.clone(),
        ));
    }
    for p in &s.procs {
        if p.preload {
            add(note(
                format!("ORCA-PLEX-HOST-PROC-LDPRELOAD:{}", p.exe),
                Severity::Critical,
                SCOPE_HOST,
                format!("{} runs with LD_PRELOAD set", p.exe),
            ));
        }
        if p.uid != owner_uid {
            add(note(
                format!("ORCA-PLEX-HOST-PROC-HIDDEN:{}", p.exe),
                Severity::Critical,
                SCOPE_HOST,
                format!("{} runs from a volatile location", p.exe),
            ));
            continue;
        }
        if p.exe == "-" {
            continue;
        }
        let live = p.exe.strip_suffix(" (deleted)").unwrap_or(p.exe.as_str());
        if !live.starts_with(PLEX_EXE_PREFIX) {
            add(note(
                format!("ORCA-PLEX-HOST-PROC-UNEXPECTED:{}", p.exe),
                Severity::Critical,
                SCOPE_HOST,
                format!("{} runs as the Plex user outside the Plex install", p.exe),
            ));
        } else if live.len() != p.exe.len() {
            add(note(
                format!("ORCA-PLEX-HOST-PROC-STALE:{}", p.exe),
                Severity::Low,
                SCOPE_HOST,
                format!("{live} was replaced on disk and still runs; restart Plex"),
            ));
        }
    }
    for l in &s.listeners {
        if is_loopback_addr(&l.local_ip) || EXPECTED_PORTS.contains(&l.local_port) {
            continue;
        }
        add(note(
            format!("ORCA-PLEX-HOST-LISTENER:{}/{}", l.proto, l.local_port),
            Severity::Medium,
            SCOPE_HOST,
            format!(
                "{} {}:{} is listening outside the Plex port set; {}",
                l.proto,
                l.local_ip,
                l.local_port,
                short(&l.process)
            ),
        ));
    }
    let listening: BTreeSet<u16> = s.listeners.iter().map(|l| l.local_port).collect();
    for c in &s.conns {
        if listening.contains(&c.local_port)
            || is_non_wan_ip(&c.peer_ip)
            || OUTBOUND_PORTS.contains(&c.peer_port)
        {
            continue;
        }
        add(note(
            format!("ORCA-PLEX-HOST-OUTBOUND:{}:{}", c.peer_ip, c.peer_port),
            Severity::Medium,
            SCOPE_HOST,
            format!(
                "outbound connection to {}:{} {}",
                c.peer_ip,
                c.peer_port,
                short(&c.process)
            ),
        ));
    }
    checked.findings.extend(found.into_values());
    checked
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub guest: Guest,
    pub data_dir: String,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Claim {
    pub id: String,
    pub kind: String,
    pub native_id: String,
    #[serde(default)]
    pub provider_instance: String,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub children: Vec<Claim>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "nodeType", rename_all = "snake_case")]
enum Source {
    Claim(Claim),
    #[serde(other)]
    Other,
}

#[derive(Debug, Deserialize)]
struct Node {
    source: Source,
    #[serde(default)]
    children: Vec<Node>,
}

#[derive(Debug, Deserialize)]
struct Cluster {
    #[serde(default)]
    roots: Vec<Node>,
}

#[derive(Debug, Deserialize)]
pub struct Topology {
    #[serde(default)]
    clusters: Vec<Cluster>,
}

fn push_claim(c: &Claim, out: &mut Vec<Claim>) {
    out.push(c.clone());
    for child in &c.children {
        push_claim(child, out);
    }
}

fn push_node(n: &Node, out: &mut Vec<Claim>) {
    if let Source::Claim(c) = &n.source {
        push_claim(c, out);
    }
    for child in &n.children {
        push_node(child, out);
    }
}

pub fn all_claims(topology: &Topology) -> Vec<Claim> {
    let mut out = Vec::new();
    for cluster in &topology.clusters {
        for root in &cluster.roots {
            push_node(root, &mut out);
        }
    }
    out
}

fn plex_image(image: Option<&str>) -> bool {
    image.is_some_and(|i| i.to_ascii_lowercase().contains("plex"))
}

fn local_provider(instance: &str) -> bool {
    instance.is_empty() || instance == "local"
}

pub fn resolve_target(topology: &Topology, unit_id: &str) -> Result<Target> {
    let claim = all_claims(topology)
        .into_iter()
        .find(|c| c.id == unit_id)
        .ok_or_else(|| anyhow!("no unit {unit_id} in system topology"))?;
    match claim.kind.as_str() {
        "lxc" => Ok(Target {
            guest: Guest::parse(Runtime::Lxc, &claim.native_id)?,
            data_dir: DEFAULT_DATA_DIR.to_string(),
        }),
        "container" => {
            if !plex_image(claim.image.as_deref()) {
                bail!("unit {unit_id} is a container that does not run a Plex image");
            }
            Ok(Target {
                guest: Guest::parse(Runtime::Docker, &claim.native_id)?,
                data_dir: DOCKER_DATA_DIR.to_string(),
            })
        }
        "vm" => bail!("unit {unit_id} is a vm; Plex guest ops reach lxc and container units only"),
        other => bail!("plex-integrity scans lxc and container units; unit {unit_id} is a {other}"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub unit_id: String,
    pub target: Target,
}

pub fn peer_targets(
    topology: &Topology,
    audit: Option<&LabelAudit>,
    node: &str,
    self_id: &str,
    self_is_lxc: bool,
) -> Vec<Peer> {
    let claims = all_claims(topology);
    let mut peers = Vec::new();
    if self_is_lxc {
        let Some(audit) = audit else {
            return peers;
        };
        for row in audit.guests.iter().filter(|g| {
            g.kind.eq_ignore_ascii_case("lxc")
                && g.node.eq_ignore_ascii_case(node)
                && g.tags.iter().any(|t| t.eq_ignore_ascii_case("plex"))
        }) {
            let Some(claim) = claims.iter().find(|c| {
                c.kind == "lxc"
                    && c.native_id == row.vmid.to_string()
                    && c.provider_instance.eq_ignore_ascii_case(node)
            }) else {
                continue;
            };
            let Ok(vmid) = u32::try_from(row.vmid) else {
                continue;
            };
            if claim.id != self_id {
                peers.push(Peer {
                    unit_id: claim.id.clone(),
                    target: Target {
                        guest: Guest::Lxc(vmid),
                        data_dir: DEFAULT_DATA_DIR.to_string(),
                    },
                });
            }
        }
    } else {
        for claim in claims.iter().filter(|c| {
            c.kind == "container"
                && c.id != self_id
                && plex_image(c.image.as_deref())
                && local_provider(&c.provider_instance)
                && valid_target(Runtime::Docker, &c.native_id)
        }) {
            peers.push(Peer {
                unit_id: claim.id.clone(),
                target: Target {
                    guest: Guest::Docker(claim.native_id.clone()),
                    data_dir: DOCKER_DATA_DIR.to_string(),
                },
            });
        }
    }
    peers
}

async fn fetch_topology() -> Result<Topology> {
    tokio::task::spawn_blocking(|| {
        plugin_toolkit::tool_call::call::<Topology>("system.topology", json!({}))
    })
    .await
    .context("system.topology task")?
    .context("system.topology")
}

async fn peer_digests(target: &Target) -> Result<Vec<CodecDigest>> {
    let out = exec(
        &target.guest,
        GuestOp::IntegrityNativeScan {
            data_dir: target.data_dir.clone(),
        },
    )
    .await?
    .checked("scan peer native code")?;
    let native = parse_native(&out).map_err(|e| anyhow!("{e}"))?;
    Ok(local_digests(&target.data_dir, &native))
}

async fn gather_baseline(topology: &Topology, unit_id: &str, target: &Target) -> PeerBaseline {
    let mut baseline = PeerBaseline::default();
    let self_is_lxc = matches!(target.guest, Guest::Lxc(_));
    let audit = if self_is_lxc {
        match fetch_label_audit().await {
            Ok(a) => Some(a),
            Err(e) => {
                baseline.failed.push(format!("proxmox label audit: {e:#}"));
                None
            }
        }
    } else {
        None
    };
    let node = if self_is_lxc {
        match local_node() {
            Ok(n) => n,
            Err(e) => {
                baseline.failed.push(format!("{e:#}"));
                return baseline;
            }
        }
    } else {
        String::new()
    };
    for peer in peer_targets(topology, audit.as_ref(), &node, unit_id, self_is_lxc) {
        match peer_digests(&peer.target).await {
            Ok(digests) => baseline.peers.push(PeerDigests {
                unit_id: peer.unit_id,
                digests,
            }),
            Err(e) => baseline.failed.push(format!("{}: {e:#}", peer.unit_id)),
        }
    }
    baseline
}

async fn collect(target: &Target, baseline: PeerBaseline, expected_wan_port: Option<u16>) -> Raw {
    let guest = &target.guest;
    let dd = target.data_dir.clone();
    let version = exec(guest, GuestOp::PlexVersion)
        .await
        .and_then(|o| o.checked("read the Plex version"));
    let dpkg = exec(guest, GuestOp::IntegrityDpkgVerify).await;
    let prefs = exec(
        guest,
        GuestOp::IntegrityReadPrefs {
            data_dir: dd.clone(),
        },
    )
    .await
    .and_then(|o| o.checked("read Preferences.xml"));
    let codecs = list_codec_entries(guest, &dd).await;
    let native = exec(
        guest,
        GuestOp::IntegrityNativeScan {
            data_dir: dd.clone(),
        },
    )
    .await
    .and_then(|o| o.checked("scan native code"));
    let (window, logs, reachability) = match list_logs(guest, &dd).await {
        Err(e) => {
            let msg = format!("{e:#}");
            (
                Err(anyhow!("{msg}")),
                Err(anyhow!("{msg}")),
                Err(anyhow!("{msg}")),
            )
        }
        Ok(listed) if listed.is_empty() => (
            Err(anyhow!("no Plex logs found")),
            Ok(None),
            Err(anyhow!("no Plex logs found")),
        ),
        Ok(listed) => {
            let current = format!("{dd}/Logs/Plex Media Server.log");
            let window = exec(
                guest,
                GuestOp::IntegrityLogWindow {
                    data_dir: dd.clone(),
                    logs: listed.clone(),
                },
            )
            .await
            .and_then(|o| o.checked("read the Plex log window"));
            let logs = grep_logs(guest, &dd, listed).await;
            let reachability = exec(
                guest,
                GuestOp::IntegrityReachability {
                    data_dir: dd.clone(),
                    log: current,
                },
            )
            .await;
            (window, logs, reachability)
        }
    };
    let certs = exec(
        guest,
        GuestOp::IntegrityCerts {
            data_dir: dd.clone(),
        },
    )
    .await
    .and_then(|o| o.checked("list Plex certificates"));
    let tls = exec(
        guest,
        GuestOp::IntegrityTlsProbe {
            data_dir: dd.clone(),
        },
    )
    .await
    .and_then(|o| o.checked("probe the Plex TLS chain"));
    let survey = exec(
        guest,
        GuestOp::IntegrityHostSurvey {
            data_dir: dd.clone(),
        },
    )
    .await
    .and_then(|o| o.checked("survey the Plex guest"));
    Raw {
        data_dir: dd,
        version,
        dpkg,
        prefs,
        codecs,
        native,
        window,
        logs,
        reachability,
        certs,
        tls,
        survey,
        baseline,
        expected_wan_port,
    }
}

pub fn assemble(unit_id: &str, raw: Raw, interval_secs: i64) -> IntegrityReport {
    let dd = raw.data_dir.clone();
    let prefs = raw
        .prefs
        .as_ref()
        .map_err(|e| format!("{e:#}"))
        .and_then(|s| parse_prefs(s));
    let native = raw
        .native
        .as_ref()
        .map_err(|e| format!("{e:#}"))
        .and_then(|s| parse_native(s));
    let mut col = Collector {
        findings: Vec::new(),
        checks: Vec::new(),
        coverage: Vec::new(),
    };
    col.settle("package", Some(SCOPE_PACKAGE), check_package(&raw.dpkg));
    col.settle("version", Some(SCOPE_VERSION), check_version(&raw.version));
    col.settle("prefs", Some(SCOPE_PREFS), check_prefs(&dd, &prefs));
    col.settle(
        "port-mapping",
        Some(SCOPE_PORT),
        check_port_mapping(&prefs, raw.expected_wan_port),
    );
    col.settle(
        "native-code",
        Some(SCOPE_NATIVE),
        check_native(&dd, &raw.codecs, &native, prefs.as_ref().ok().map(Vec::as_slice)),
    );
    let (baseline, unbaselined_codec_dirs) = check_baseline(&dd, &native, &raw.baseline);
    col.settle("codec-baseline", Some(SCOPE_BASELINE), baseline);
    let (logs, log_window) = check_logs(&raw.window, &raw.logs, interval_secs);
    col.settle("request-logs", None, logs);
    col.settle(
        "reachability",
        Some(SCOPE_REACH),
        check_reachability(&raw.reachability),
    );
    col.settle(
        "cert-files",
        Some(SCOPE_CERT_FILES),
        check_cert_files(&raw.certs),
    );
    col.settle("cert-chain", Some(SCOPE_CERT_CHAIN), check_tls(&raw.tls));
    col.settle("host", Some(SCOPE_HOST), check_host(&raw.survey));
    let compromised = col.findings.iter().any(|f| {
        f.severity == Severity::Critical
            && (f.id.starts_with("ORCA-PLEX-LOG-EXPLOITED")
                || f.id.starts_with("ORCA-PLEX-CODEC-")
                || f.id.starts_with("ORCA-PLEX-NATIVE-")
                || f.id.starts_with("ORCA-PLEX-PREF-SUSPICIOUS"))
    });
    IntegrityReport {
        unit_id: unit_id.to_string(),
        complete: col.checks.iter().all(|c| c.ran),
        findings: col.findings,
        coverage: col.coverage,
        checks: col.checks,
        log_window,
        peers_checked: raw.baseline.peers.iter().map(|p| p.unit_id.clone()).collect(),
        unbaselined_codec_dirs,
        follow_ups: if compromised {
            SSRF_FOLLOW_UPS.iter().map(|s| s.to_string()).collect()
        } else {
            Vec::new()
        },
    }
}

pub async fn scan_unit(unit_id: &str, expected_wan_port: Option<u16>) -> Result<IntegrityReport> {
    let topology = fetch_topology().await?;
    let target = resolve_target(&topology, unit_id)?;
    let baseline = gather_baseline(&topology, unit_id, &target).await;
    let raw = collect(&target, baseline, expected_wan_port).await;
    Ok(assemble(unit_id, raw, SCAN_INTERVAL_SECS))
}

pub struct PlexIntegrityScanner;

impl SecurityScanner for PlexIntegrityScanner {
    fn name(&self) -> &str {
        SCANNER_NAME
    }

    fn scan(&self, request: ScanRequest) -> BoxFuture<'_, Result<ScanReport>> {
        Box::pin(async move {
            Ok(scan_unit(request.unit_id.as_str(), None)
                .await?
                .scan_report())
        })
    }
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct PlexIntegrityArgs {
    /// Orca unit id of the Plex lxc or container.
    pub unit_id: String,
    /// WAN port the router forwards to Plex; checked against ManualPortMappingPort.
    #[arg(long)]
    #[serde(default)]
    pub expected_wan_port: Option<u16>,
}

/// **Integrity scan of one Plex unit**: package files (`dpkg --verify`), native
/// code under Codecs/Drivers/Plug-ins and Codecs hashes against peer Plex
/// servers, risky Preferences.xml values, the installed version against the
/// companion-proxy SSRF fix, request-log evidence of the exploit chain, TLS
/// certificate files, chain and expiry, remote-access reachability, and the
/// guest's processes, listeners, users, SSH keys, cron and systemd units. Also
/// registered as the `plex-integrity` security scanner. `complete` is false
/// whenever a check could not run. Read-only.
#[orca_tool(
    domain = "plex",
    verb = "integrity",
    role = "admin",
    tool_calls = ["system.topology", "proxmox.guest.label.audit"]
)]
async fn plex_integrity(args: PlexIntegrityArgs, _ctx: &ToolCtx) -> Result<IntegrityReport> {
    scan_unit(&args.unit_id, args.expected_wan_port).await
}

#[derive(clap::Args, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "plugin_toolkit::schemars")]
pub struct PlexCertRemediateArgs {
    /// Orca unit id of the Plex lxc or container.
    pub unit_id: String,
    /// Restart Plex afterwards so it fetches a fresh cert-v2.p12.
    #[arg(long)]
    #[serde(default)]
    pub restart: bool,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[schemars(crate = "plugin_toolkit::schemars")]
#[serde(rename_all = "camelCase")]
pub struct PlexCertRemediateOutput {
    pub dry_run: bool,
    pub needed: bool,
    pub moved_to: Option<String>,
    pub restarted: bool,
    pub errors: Vec<String>,
    pub follow_ups: Vec<String>,
}

pub fn legacy_only(files: &CertFiles) -> bool {
    files.v2.is_none() && files.legacy.is_some()
}

/// **Move aside a lone legacy Plex certificate.** DESTRUCTIVE: renames
/// `Cache/certificate.p12` to `certificate.p12.orca-legacy-<stamp>` when
/// `cert-v2.p12` is missing, and can restart Plex so it fetches a full-chain
/// certificate. `dryRun` reports the plan without changing anything.
#[orca_tool(
    domain = "plex",
    verb = "cert_remediate",
    title = "Move aside the legacy Plex certificate",
    role = "admin",
    execute_gated = false,
    dry_run_aware = true,
    tool_calls = ["system.topology", "proxmox.guest.label.audit"]
)]
async fn plex_cert_remediate(
    args: PlexCertRemediateArgs,
    ctx: &ToolCtx,
) -> Result<PlexCertRemediateOutput> {
    let dry_run = ctx.dry_run();
    let topology = fetch_topology().await?;
    let target = resolve_target(&topology, &args.unit_id)?;
    let listing = exec(
        &target.guest,
        GuestOp::IntegrityCerts {
            data_dir: target.data_dir.clone(),
        },
    )
    .await?
    .checked("list Plex certificates")?;
    let files = parse_certs(&listing).map_err(|e| anyhow!("{e}"))?;
    let needed = legacy_only(&files);
    let mut errors = Vec::new();
    let mut moved_to = None;
    let mut restarted = false;
    if needed && !dry_run {
        let stamp = plugin_toolkit::time::Timestamp::now().compact();
        match exec(
            &target.guest,
            GuestOp::IntegrityCertAside {
                data_dir: target.data_dir.clone(),
                stamp,
            },
        )
        .await
        .and_then(|o| o.checked("move the legacy certificate aside"))
        {
            Ok(dest) => moved_to = Some(dest.trim().to_string()),
            Err(e) => errors.push(format!("{e:#}")),
        }
        if args.restart && moved_to.is_some() {
            let restart = match &target.guest {
                Guest::Lxc(vmid) => PlexRestartArgs {
                    runtime: Runtime::Lxc,
                    vmid: Some(*vmid),
                    container: String::new(),
                },
                Guest::Docker(id) => PlexRestartArgs {
                    runtime: Runtime::Docker,
                    vmid: None,
                    container: id.clone(),
                },
            };
            match lifecycle::restart_service(restart).await {
                Ok(_) => restarted = true,
                Err(e) => errors.push(format!("restart: {e:#}")),
            }
        }
    }
    let mut follow_ups = Vec::new();
    if needed {
        if !restarted {
            follow_ups.push(
                "restart Plex Media Server so it fetches a new cert-v2.p12 from plex.tv".to_string(),
            );
        }
        follow_ups.push(
            "run plex.integrity again to confirm the certificate chain and reachability".to_string(),
        );
    }
    Ok(PlexCertRemediateOutput {
        dry_run,
        needed,
        moved_to,
        restarted,
        errors,
        follow_ups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const DD: &str = "/var/lib/plexmediaserver/Library/Application Support/Plex Media Server";
    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const NOW: i64 = 2_000_000;
    const DAY: i64 = 86_400;

    fn exec_out(code: i32, stdout: &str) -> ExecOutput {
        ExecOutput {
            success: code == 0,
            code: Some(code),
            status: format!("exit status: {code}"),
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
        }
    }

    fn clean_tls() -> String {
        format!(
            "tls\thost\t127-0-0-1.abc.plex.direct\ntls\tverify\t0 (ok)\ntls\tsent\t2\ntls\tnotafter\t{}\ntls\tnow\t{NOW}\nend\n",
            NOW + 90 * DAY
        )
    }

    fn clean_survey() -> String {
        [
            "owner\tplex\t999",
            "user\troot\t0\t/bin/bash\t/root",
            "user\tplex\t999\t/bin/bash\t/var/lib/plexmediaserver",
            "user\tdaemon\t1\t/usr/sbin/nologin\t/usr",
            "akeys\troot\t/root/.ssh/authorized_keys\t0",
            "end\tusers",
            "end\tpreload",
            "cron\tpkg\t0\t/etc/cron.daily/apt-compat",
            "end\tcron",
            "unit\tunowned\t0\t/etc/systemd/system/plexmediaserver.service.d/limits.conf",
            "unit\tpkg\t0\t/etc/systemd/system/x.service",
            "end\tunits",
            "proc\t100\t999\t0\t/usr/lib/plexmediaserver/Plex Media Server",
            "proc\t101\t999\t0\t/usr/lib/plexmediaserver/Plex Transcoder",
            "end\tproc",
            "listen\ttcp   LISTEN 0      4096         0.0.0.0:32400      0.0.0.0:*    users:((\"Plex Media Serv\",pid=100,fd=3))",
            "listen\ttcp   LISTEN 0      4096       127.0.0.1:32401      0.0.0.0:*",
            "listen\tudp   UNCONN 0      0              [::]:5353         [::]:*",
            "conn\t0      0      10.0.0.5:32400   10.0.0.9:50000 users:((\"Plex Media Serv\",pid=100,fd=9))",
            "conn\t0      0      10.0.0.5:41000   52.1.2.3:443",
            "end\tnet",
            "end\tall",
            "",
        ]
        .join("\n")
    }

    fn codec_path() -> String {
        format!("{DD}/Codecs/abc-linux-x86_64/libx_decoder.so")
    }

    fn clean_native() -> String {
        format!("f\t7f454c46\t{HASH}\t{}\nend\n", codec_path())
    }

    fn clean_raw() -> Raw {
        Raw {
            data_dir: DD.to_string(),
            version: Ok("1.42.2.10200-abcdef".to_string()),
            dpkg: Ok(exec_out(0, "")),
            prefs: Ok(
                " OldestPreviousVersion=\"1.0\"\n allowedNetworks=\"192.168.1.0/255.255.255.0\"\n ManualPortMappingMode=\"1\"\n ManualPortMappingPort=\"32400\"\nend\n"
                    .to_string(),
            ),
            codecs: Ok(vec![CodecEntry {
                path: codec_path(),
                mtime: 1000.0,
                symlink: false,
            }]),
            native: Ok(clean_native()),
            window: Ok(format!("now\t{NOW}\nlog\t1000000\t1999999\nend\twindow\n")),
            logs: Ok(Some(LogScan {
                output: String::new(),
                partial: false,
            })),
            reachability: Ok(exec_out(
                0,
                "Oct 25, 2026 10:00:00.000 [1] DEBUG - Mapping: Mapped - Published (Reachable)\n",
            )),
            certs: Ok("cache\tpresent\ncert\tcert-v2.p12\t4000\t1\nend\n".to_string()),
            tls: Ok(clean_tls()),
            survey: Ok(clean_survey()),
            baseline: PeerBaseline {
                peers: vec![PeerDigests {
                    unit_id: "peer".to_string(),
                    digests: vec![CodecDigest {
                        dir: "abc-linux-x86_64".to_string(),
                        file: "libx_decoder.so".to_string(),
                        sha256: HASH.to_string(),
                    }],
                }],
                failed: Vec::new(),
            },
            expected_wan_port: None,
        }
    }

    fn report(raw: Raw) -> IntegrityReport {
        assemble("unit-1", raw, SCAN_INTERVAL_SECS)
    }

    fn ids(r: &IntegrityReport) -> Vec<&str> {
        r.findings.iter().map(|f| f.id.as_str()).collect()
    }

    fn finding<'a>(r: &'a IntegrityReport, prefix: &str) -> &'a ScannedFinding {
        r.findings
            .iter()
            .find(|f| f.id.starts_with(prefix))
            .unwrap_or_else(|| panic!("no {prefix} in {:?}", ids(r)))
    }

    fn ran(r: &IntegrityReport, check: &str) -> bool {
        r.checks.iter().find(|c| c.check == check).unwrap().ran
    }

    #[test]
    fn clean_unit_is_complete_and_empty() {
        let r = report(clean_raw());
        assert!(r.findings.is_empty(), "{:?}", ids(&r));
        assert!(r.complete, "{:?}", r.checks);
        assert!(r.follow_ups.is_empty());
        assert_eq!(r.peers_checked, ["peer"]);
        assert!(r.unbaselined_codec_dirs.is_empty());
        assert_eq!(r.log_window.as_ref().unwrap().start_epoch, Some(1_000_000));
        let scan = r.scan_report();
        assert!(scan.complete && scan.findings.is_empty());
        let coverage = scan.coverage.unwrap();
        assert!(coverage.contains(&"plex-package".to_string()));
        assert!(!coverage.contains(&"plex-logs".to_string()));
    }

    #[test]
    fn every_finding_id_is_stable_and_prefixed() {
        let mut raw = clean_raw();
        raw.dpkg = Ok(exec_out(1, "??5??????   /usr/lib/plexmediaserver/x\n"));
        raw.version = Ok("1.40.0.1".to_string());
        raw.certs = Ok("cache\tpresent\ncert\tcertificate.p12\t3000\t1\nend\n".to_string());
        let r = report(raw);
        assert!(r.findings.iter().all(|f| f.id.starts_with("ORCA-PLEX-")));
        assert!(r.findings.iter().all(|f| f.package.is_some()));
    }

    #[test]
    fn scanner_registers_under_its_name() {
        assert_eq!(PlexIntegrityScanner.name(), "plex-integrity");
    }

    #[test]
    fn verify_output_is_parsed() {
        let out = "??5??????   /usr/lib/plexmediaserver/Plex Media Server\nmissing  c /etc/default/plexmediaserver\n.M.......  c /etc/x\nnoise\n";
        let e = parse_verify(out);
        assert_eq!(e.len(), 3);
        assert_eq!(e[0].path, "/usr/lib/plexmediaserver/Plex Media Server");
        assert!(!e[0].conffile);
        assert_eq!(e[1].flags, "missing");
        assert!(e[1].conffile);
        assert_eq!(e[2].path, "/etc/x");
    }

    #[test]
    fn modified_package_file_is_critical_and_conffile_is_medium() {
        let mut raw = clean_raw();
        raw.dpkg = Ok(exec_out(
            1,
            "??5??????   /usr/lib/plexmediaserver/Plex Media Server\n.M.......  c /etc/default/plexmediaserver\n",
        ));
        let r = report(raw);
        let f = finding(&r, "ORCA-PLEX-PKG-MODIFIED:");
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(
            f.file.as_deref(),
            Some("/usr/lib/plexmediaserver/Plex Media Server")
        );
        assert_eq!(
            finding(&r, "ORCA-PLEX-PKG-CONFFILE:").severity,
            Severity::Medium
        );
        assert!(r.complete);
    }

    #[test]
    fn dpkg_failure_is_incomplete_and_uncovered() {
        let mut raw = clean_raw();
        raw.dpkg = Ok(exec_out(2, ""));
        let r = report(raw);
        assert!(!r.complete && !ran(&r, "package"));
        assert!(!r.coverage.contains(&"plex-package".to_string()));
        let mut raw = clean_raw();
        raw.dpkg = Err(anyhow!("pct failed"));
        assert!(!report(raw).complete);
    }

    #[test]
    fn old_version_is_critical_with_fix_version() {
        let mut raw = clean_raw();
        raw.version = Ok("1.42.2.10156-f737b826c".to_string());
        let r = report(raw);
        let f = finding(&r, "ORCA-PLEX-VERSION-UNPATCHED");
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.installed_version.as_deref(), Some("1.42.2.10156-f737b826c"));
        assert_eq!(f.fixed_version.as_deref(), Some(MIN_PATCHED_VERSION));
        let mut raw = clean_raw();
        raw.version = Ok(MIN_PATCHED_VERSION.to_string());
        assert!(report(raw).findings.is_empty());
        let mut raw = clean_raw();
        raw.version = Ok("  ".to_string());
        assert!(!report(raw).complete);
    }

    #[test]
    fn prefs_parse_unescapes_and_requires_the_sentinel() {
        let p = parse_prefs(" a=\"x &amp; &quot;y&quot; &#65;&#x42;\"\n b=\"\"\nend\n").unwrap();
        assert_eq!(p[0], ("a".to_string(), "x & \"y\" AB".to_string()));
        assert_eq!(p[1].1, "");
        assert!(parse_prefs(" a=\"1\"\n").is_err());
    }

    #[test]
    fn transcoder_options_and_dump_yuv_prefs_are_critical() {
        let mut raw = clean_raw();
        raw.prefs = Ok(
            " TranscoderH264Options=\"-x /tmp/a.so\"\n SomeOther=\"foo dump-yuv bar\"\n TranscoderQuality=\"2\"\nend\n"
                .to_string(),
        );
        let r = report(raw);
        assert_eq!(
            finding(&r, "ORCA-PLEX-PREF-SUSPICIOUS:TranscoderH264Options").severity,
            Severity::Critical
        );
        assert_eq!(
            finding(&r, "ORCA-PLEX-PREF-SUSPICIOUS:SomeOther").severity,
            Severity::Critical
        );
        assert!(!ids(&r).contains(&"ORCA-PLEX-PREF-SUSPICIOUS:TranscoderQuality"));
        assert!(!r.follow_ups.is_empty());
    }

    #[test]
    fn risky_network_prefs_are_flagged() {
        let mut raw = clean_raw();
        raw.prefs = Ok(
            " allowedNetworks=\"0.0.0.0/0.0.0.0\"\n customConnections=\"https://evil.example:443?X-Plex-Token=SECRET\"\nend\n"
                .to_string(),
        );
        let r = report(raw);
        assert_eq!(
            finding(&r, "ORCA-PLEX-PREF-ALLOWEDNETWORKS").severity,
            Severity::High
        );
        let c = finding(&r, "ORCA-PLEX-PREF-CUSTOMCONNECTIONS");
        assert_eq!(c.severity, Severity::Medium);
        assert!(!c.title.as_deref().unwrap().contains("SECRET"));
    }

    #[test]
    fn network_widening_rules() {
        assert!(networks_widened("192.168.1.0/255.255.255.0,10.0.0.0/8").is_none());
        assert!(networks_widened("192.168.1.5").is_none());
        assert!(networks_widened("8.8.8.0/24").unwrap().contains("public"));
        assert!(networks_widened("10.0.0.0/4").unwrap().contains("large"));
        assert!(networks_widened("0.0.0.0/0").is_some());
        assert!(networks_widened("garbage").is_some());
        assert!(networks_widened("10.0.0.0/255.0.255.0").is_some());
        assert!(networks_widened("").is_none());
    }

    #[test]
    fn unreadable_prefs_make_the_scan_incomplete() {
        let mut raw = clean_raw();
        raw.prefs = Err(anyhow!("denied"));
        let r = report(raw);
        assert!(!r.complete && !ran(&r, "prefs"));
        assert!(!r.coverage.contains(&"plex-prefs".to_string()));
        assert!(!ran(&r, "native-code"));
    }

    #[test]
    fn declared_forward_is_compared_and_never_fully_tested() {
        let mut raw = clean_raw();
        raw.expected_wan_port = Some(32400);
        let r = report(raw);
        assert!(r.findings.is_empty());
        assert!(!r.complete && !ran(&r, "port-mapping"));
        let mut raw = clean_raw();
        raw.expected_wan_port = Some(34000);
        let r = report(raw);
        assert_eq!(
            finding(&r, "ORCA-PLEX-PORT-MAPPING").severity,
            Severity::High
        );
        assert!(!r.complete);
        let mut raw = clean_raw();
        raw.expected_wan_port = Some(32400);
        raw.prefs = Ok(" ManualPortMappingMode=\"0\"\nend\n".to_string());
        assert!(report(raw)
            .findings
            .iter()
            .any(|f| f.id == "ORCA-PLEX-PORT-MAPPING"));
        let r = report(clean_raw());
        assert!(ran(&r, "port-mapping"));
    }

    #[test]
    fn zz_payload_and_unexpected_codec_layout_are_critical() {
        let mut raw = clean_raw();
        let zz = format!("{DD}/Codecs/abc-linux-x86_64/zzpayload.so");
        raw.codecs = Ok(vec![
            CodecEntry {
                path: codec_path(),
                mtime: 1000.0,
                symlink: false,
            },
            CodecEntry {
                path: zz.clone(),
                mtime: 1000.0,
                symlink: false,
            },
            CodecEntry {
                path: format!("{DD}/Codecs/loose.so"),
                mtime: 1000.0,
                symlink: false,
            },
        ]);
        raw.native = Ok(format!(
            "f\t7f454c46\t{HASH}\t{}\nf\t7f454c46\t{OTHER}\t{zz}\nend\n",
            codec_path()
        ));
        let r = report(raw);
        assert_eq!(
            finding(&r, &format!("ORCA-PLEX-NATIVE-ZZ:{zz}")).severity,
            Severity::Critical
        );
        assert_eq!(
            finding(&r, &format!("ORCA-PLEX-CODEC-SUSPECT:{DD}/Codecs/loose.so")).severity,
            Severity::Critical
        );
        assert!(!ids(&r).iter().any(|i| i.ends_with("libx_decoder.so")));
    }

    #[test]
    fn native_code_under_drivers_and_plugins_is_high() {
        let mut raw = clean_raw();
        raw.native = Ok(format!(
            "f\t7f454c46\t{HASH}\t{}\nf\t7f454c46\t{HASH}\t{DD}/Drivers/x/y.so\nl\t-\t-\t{DD}/Plug-ins/a.bundle/z.so\nend\n",
            codec_path()
        ));
        let r = report(raw);
        assert_eq!(
            finding(&r, "ORCA-PLEX-NATIVE-UNEXPECTED:").severity,
            Severity::High
        );
        assert_eq!(
            r.findings
                .iter()
                .filter(|f| f.id.starts_with("ORCA-PLEX-NATIVE-UNEXPECTED:"))
                .count(),
            2
        );
    }

    #[test]
    fn unhashable_or_truncated_native_scan_is_incomplete() {
        let mut raw = clean_raw();
        raw.native = Ok(format!("f\t7f454c46\t-\t{}\nend\n", codec_path()));
        let r = report(raw);
        assert!(!ran(&r, "native-code"));
        let mut raw = clean_raw();
        raw.native = Ok("f\t7f454c46\tab\tx\n".to_string());
        let r = report(raw);
        assert!(!ran(&r, "native-code") && !ran(&r, "codec-baseline"));
        let mut raw = clean_raw();
        raw.codecs = Err(anyhow!("denied"));
        assert!(!ran(&report(raw), "native-code"));
    }

    #[test]
    fn codec_hash_mismatch_against_a_peer_is_critical() {
        let mut raw = clean_raw();
        raw.native = Ok(format!("f\t7f454c46\t{OTHER}\t{}\nend\n", codec_path()));
        let r = report(raw);
        let f = finding(&r, "ORCA-PLEX-CODEC-MISMATCH:abc-linux-x86_64/libx_decoder.so");
        assert_eq!(f.severity, Severity::Critical);
        assert!(f.title.as_deref().unwrap().contains("peer"));
        assert_eq!(f.file.as_deref(), Some(codec_path().as_str()));
        assert!(r.complete);
    }

    #[test]
    fn peers_that_disagree_with_each_other_flag_the_local_copy() {
        let mut raw = clean_raw();
        raw.baseline.peers.push(PeerDigests {
            unit_id: "peer2".to_string(),
            digests: vec![CodecDigest {
                dir: "abc-linux-x86_64".to_string(),
                file: "libx_decoder.so".to_string(),
                sha256: OTHER.to_string(),
            }],
        });
        let r = report(raw);
        let f = finding(&r, "ORCA-PLEX-CODEC-MISMATCH:");
        assert!(f.title.as_deref().unwrap().contains("peer2"));
    }

    #[test]
    fn baseline_gaps_are_incomplete_without_false_findings() {
        let mut raw = clean_raw();
        raw.baseline = PeerBaseline::default();
        let r = report(raw);
        assert!(r.findings.is_empty() && !r.complete);
        assert!(!ran(&r, "codec-baseline"));
        assert!(!r.coverage.contains(&"plex-codec-baseline".to_string()));
        assert!(r.coverage.contains(&"plex-native".to_string()));
        let mut raw = clean_raw();
        raw.baseline.failed.push("peer3: down".to_string());
        let r = report(raw);
        assert!(!ran(&r, "codec-baseline"));
        let mut raw = clean_raw();
        raw.baseline.peers[0].digests[0].dir = "other-linux-x86_64".to_string();
        let r = report(raw);
        assert_eq!(r.unbaselined_codec_dirs, ["abc-linux-x86_64"]);
        assert!(r.findings.is_empty());
    }

    #[test]
    fn local_digests_cover_codec_subdirs_only() {
        let native = parse_native(&format!(
            "f\t7f454c46\t{HASH}\t{DD}/Codecs/a-linux-x86_64/lib.so\nf\t7f454c46\t{HASH}\t{DD}/Codecs/top.so\nf\t7f454c46\t{HASH}\t{DD}/Drivers/d/x.so\nl\t-\t-\t{DD}/Codecs/a/l.so\nend\n"
        ))
        .unwrap();
        let d = local_digests(DD, &native);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].dir, "a-linux-x86_64");
        assert_eq!(d[0].file, "lib.so");
    }

    #[test]
    fn window_parsing() {
        let w = parse_window("now\t1000000\nlog\t100\t900000\nlog\t200\t999999\nend\twindow\n", DAY)
            .unwrap();
        assert_eq!(w.start_epoch, Some(100));
        assert_eq!(w.end_epoch, Some(999_999));
        assert!(w.covers_interval);
        let short_w = parse_window("now\t1000000\nlog\t999000\t999999\nend\twindow\n", DAY).unwrap();
        assert!(!short_w.covers_interval);
        let unknown = parse_window("now\t1000000\nlog\t-\t5\nlog\t100\t6\nend\twindow\n", DAY).unwrap();
        assert_eq!(unknown.start_epoch, None);
        assert!(!unknown.covers_interval);
        assert!(parse_window("now\t1\n", DAY).is_err());
        assert!(parse_window("log\t1\t2\nend\twindow\n", DAY).is_err());
    }

    const REQ: &str = "Oct 25, 2026 08:12:33.456 [1] DEBUG - Request: [203.0.113.5:44012 (WAN)] GET /player/proxy/poll?x=1 (22 live) #1ab Signed-in";
    const DONE: &str = "Oct 25, 2026 08:12:33.480 [1] DEBUG - Completed: [203.0.113.5:44012] 200 GET /player/proxy/poll?x=1 (22 live) #1ab GZIP 3ms 120 bytes (pipelined: 1)";

    fn with_logs(output: &str) -> IntegrityReport {
        let mut raw = clean_raw();
        raw.logs = Ok(Some(LogScan {
            output: output.to_string(),
            partial: false,
        }));
        report(raw)
    }

    #[test]
    fn wan_request_with_success_status_is_exploited() {
        let r = with_logs(&format!("{REQ}\n{DONE}\n"));
        let f = finding(&r, "ORCA-PLEX-LOG-EXPLOITED:COMPANION-PLAYER:203.0.113.5");
        assert_eq!(f.severity, Severity::Critical);
        assert!(f.title.as_deref().unwrap().contains("1 succeeded"));
        assert!(r.complete);
        assert!(!r.coverage.contains(&"plex-logs".to_string()));
        assert!(!r.follow_ups.is_empty());
    }

    #[test]
    fn failed_status_is_an_attempt_deduped_by_ip_and_kind() {
        let denied = DONE.replace(" 200 GET", " 401 GET");
        let second_req = REQ.replace("#1ab", "#1ac");
        let second_done = denied.replace("#1ab", "#1ac");
        let r = with_logs(&format!("{REQ}\n{denied}\n{second_req}\n{second_done}\n"));
        assert_eq!(r.findings.len(), 1);
        let f = &r.findings[0];
        assert_eq!(f.id, "ORCA-PLEX-LOG-ATTEMPT:COMPANION-PLAYER:203.0.113.5");
        assert_eq!(f.severity, Severity::Low);
        assert!(f.title.as_deref().unwrap().contains("2 failed"));
    }

    #[test]
    fn request_without_a_completed_line_has_unknown_outcome_and_is_incomplete() {
        let r = with_logs(&format!("{REQ}\n"));
        assert_eq!(r.findings[0].severity, Severity::Low);
        assert!(!r.complete && !ran(&r, "request-logs"));
    }

    #[test]
    fn ssrf_and_pref_write_kinds_are_recognised() {
        let ssrf = "Oct 25, 2026 08:13:00.000 [1] DEBUG - Request: [203.0.113.9:1 (WAN)] GET /player/timeline/subscribe?protocol=http://127.0.0.1&port=32400 (3 live) #2 Signed-in\nOct 25, 2026 08:13:00.010 [1] DEBUG - Completed: [203.0.113.9:1] 200 GET /player/timeline/subscribe?protocol=http://127.0.0.1&port=32400 (3 live) #2 GZIP 1ms 0 bytes";
        let put = "Oct 25, 2026 08:14:00.000 [1] DEBUG - Request: [127.0.0.1:55] PUT /:/prefs?TranscoderH264Options=dump-yuv (3 live) #3 Signed-in\nOct 25, 2026 08:14:00.010 [1] DEBUG - Completed: [127.0.0.1:55] 200 PUT /:/prefs?TranscoderH264Options=dump-yuv (3 live) #3 GZIP 1ms 0 bytes";
        let res = "Oct 25, 2026 08:15:00.000 [1] DEBUG - Request: [203.0.113.7:2 (WAN)] GET /resources/x?resource_name=a (3 live) #4 Signed-in\nOct 25, 2026 08:15:00.010 [1] DEBUG - Completed: [203.0.113.7:2] 404 GET /resources/x?resource_name=a (3 live) #4 GZIP 1ms 0 bytes";
        let r = with_logs(&format!("{ssrf}\n{put}\n{res}\n"));
        assert_eq!(
            finding(&r, "ORCA-PLEX-LOG-EXPLOITED:TIMELINE-SSRF:203.0.113.9").severity,
            Severity::Critical
        );
        assert!(ids(&r).contains(&"ORCA-PLEX-LOG-EXPLOITED:TRANSCODER-PREF-WRITE:127.0.0.1"));
        assert_eq!(
            finding(&r, "ORCA-PLEX-LOG-ATTEMPT:RESOURCE-READ:203.0.113.7").severity,
            Severity::Low
        );
    }

    #[test]
    fn lan_clients_and_unrelated_lines_are_ignored() {
        let lan = "Oct 25, 2026 08:12:33.456 [1] DEBUG - Request: [192.168.1.5:44012] PUT /:/prefs?TranscoderH264Options= (2 live) #9 Signed-in\nOct 25, 2026 08:12:33.460 [1] DEBUG - Completed: [192.168.1.5:44012] 200 PUT /:/prefs?TranscoderH264Options= (2 live) #9 GZIP 1ms 0 bytes\nnoise line\n";
        let r = with_logs(lan);
        assert!(r.findings.is_empty(), "{:?}", ids(&r));
        assert!(r.complete);
    }

    #[test]
    fn completed_line_alone_uses_the_client_address_for_wan() {
        let hits = analyze_logs(DONE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].status, Some(200));
        assert_eq!(hits[0].ip, "203.0.113.5");
    }

    #[test]
    fn log_gaps_are_incomplete() {
        let mut raw = clean_raw();
        raw.window = Ok(format!("now\t{NOW}\nlog\t1999000\t1999999\nend\twindow\n"));
        let r = report(raw);
        assert!(!r.complete && !ran(&r, "request-logs"));
        assert!(r.log_window.as_ref().is_some_and(|w| !w.covers_interval));
        let mut raw = clean_raw();
        raw.logs = Ok(Some(LogScan {
            output: String::new(),
            partial: true,
        }));
        assert!(!report(raw).complete);
        let mut raw = clean_raw();
        raw.logs = Ok(None);
        assert!(!report(raw).complete);
        let mut raw = clean_raw();
        raw.logs = Err(anyhow!("denied"));
        raw.window = Err(anyhow!("denied"));
        let r = report(raw);
        assert!(!r.complete && r.log_window.is_none());
        assert!(!r.coverage.contains(&"plex-logs".to_string()));
    }

    #[test]
    fn not_reachable_state_is_high_with_timestamp() {
        let mut raw = clean_raw();
        raw.reachability = Ok(exec_out(
            0,
            "Oct 25, 2026 09:00:00.000 [1] DEBUG - Mapping: Mapped - Published (Reachable)\nOct 25, 2026 10:00:00.000 [1] DEBUG - Mapping: Mapped - Not Published (Not Reachable)\n",
        ));
        let r = report(raw);
        let f = finding(&r, "ORCA-PLEX-REACHABILITY");
        assert_eq!(f.severity, Severity::High);
        let t = f.title.as_deref().unwrap();
        assert!(t.contains("Oct 25, 2026 10:00:00.000") && t.contains("Not Reachable"));
        assert!(r.complete);
    }

    #[test]
    fn ssl_certificate_problem_after_the_last_state_is_high() {
        let mut raw = clean_raw();
        raw.reachability = Ok(exec_out(
            0,
            "Oct 25, 2026 09:00:00.000 [1] DEBUG - Mapping: Mapped - Published (Reachable)\nOct 25, 2026 10:00:00.000 [1] WARN - curl: SSL certificate problem: unable to get local issuer certificate\n",
        ));
        let r = report(raw);
        assert!(finding(&r, "ORCA-PLEX-REACHABILITY")
            .title
            .as_deref()
            .unwrap()
            .contains("1 SSL certificate problem"));
        let mut raw = clean_raw();
        raw.reachability = Ok(exec_out(
            0,
            "Oct 25, 2026 09:00:00.000 [1] WARN - SSL certificate problem: x\nOct 25, 2026 10:00:00.000 [1] DEBUG - Mapping: Mapped - Published (Reachable)\n",
        ));
        assert!(report(raw).findings.is_empty());
    }

    #[test]
    fn reachability_without_evidence_or_with_a_failed_scan_is_incomplete() {
        let mut raw = clean_raw();
        raw.reachability = Ok(exec_out(1, ""));
        let r = report(raw);
        assert!(!r.complete && !ran(&r, "reachability"));
        let mut raw = clean_raw();
        raw.reachability = Ok(exec_out(2, "x"));
        assert!(!report(raw).complete);
        let mut raw = clean_raw();
        raw.reachability = Err(anyhow!("denied"));
        assert!(!report(raw).complete);
    }

    #[test]
    fn legacy_only_certificate_is_high() {
        let mut raw = clean_raw();
        raw.certs = Ok("cache\tpresent\ncert\tcertificate.p12\t3012\t1\nend\n".to_string());
        let r = report(raw);
        let f = finding(&r, "ORCA-PLEX-CERT-LEGACY");
        assert_eq!(f.severity, Severity::High);
        assert!(f.title.as_deref().unwrap().contains("3012"));
        assert!(r.complete);
    }

    #[test]
    fn both_certs_are_fine_and_none_is_medium() {
        let mut raw = clean_raw();
        raw.certs = Ok(
            "cache\tpresent\ncert\tcert-v2.p12\t4000\t1\ncert\tcertificate.p12\t3000\t1\nend\n"
                .to_string(),
        );
        assert!(report(raw).findings.is_empty());
        let mut raw = clean_raw();
        raw.certs = Ok("cache\tpresent\nend\n".to_string());
        assert_eq!(
            finding(&report(raw), "ORCA-PLEX-CERT-MISSING").severity,
            Severity::Medium
        );
        let mut raw = clean_raw();
        raw.certs = Ok("cache\tabsent\nend\n".to_string());
        assert!(finding(&report(raw), "ORCA-PLEX-CERT-MISSING")
            .title
            .as_deref()
            .unwrap()
            .contains("Cache directory"));
        let mut raw = clean_raw();
        raw.certs = Ok("cache\tpresent\n".to_string());
        assert!(!report(raw).complete);
    }

    #[test]
    fn failed_chain_verification_is_high() {
        let mut raw = clean_raw();
        raw.tls = Ok(clean_tls().replace(
            "0 (ok)",
            "20 (unable to get local issuer certificate)",
        ));
        let r = report(raw);
        let f = finding(&r, "ORCA-PLEX-CERT-CHAIN");
        assert_eq!(f.severity, Severity::High);
        assert!(f
            .title
            .as_deref()
            .unwrap()
            .contains("unable to get local issuer certificate"));
    }

    #[test]
    fn leaf_only_chain_is_high_even_when_the_local_store_verifies() {
        let mut raw = clean_raw();
        raw.tls = Ok(clean_tls().replace("sent\t2", "sent\t1"));
        let r = report(raw);
        assert!(finding(&r, "ORCA-PLEX-CERT-CHAIN")
            .title
            .as_deref()
            .unwrap()
            .contains("intermediate"));
    }

    #[test]
    fn certificate_expiry_thresholds() {
        let tls = |days: i64| {
            clean_tls().replace(
                &format!("notafter\t{}", NOW + 90 * DAY),
                &format!("notafter\t{}", NOW + days * DAY),
            )
        };
        for (days, expected) in [
            (10, Some(Severity::High)),
            (13, Some(Severity::High)),
            (14, Some(Severity::Medium)),
            (29, Some(Severity::Medium)),
            (30, None),
            (-3, Some(Severity::High)),
        ] {
            let mut raw = clean_raw();
            raw.tls = Ok(tls(days));
            let r = report(raw);
            assert_eq!(
                r.findings
                    .iter()
                    .find(|f| f.id == "ORCA-PLEX-CERT-EXPIRY")
                    .map(|f| f.severity),
                expected,
                "{days} days"
            );
        }
        let mut raw = clean_raw();
        raw.tls = Ok(tls(-3));
        assert!(finding(&report(raw), "ORCA-PLEX-CERT-EXPIRY")
            .title
            .as_deref()
            .unwrap()
            .contains("expired 3 days ago"));
    }

    #[test]
    fn curl_fallback_and_probe_failures_are_incomplete() {
        let mut raw = clean_raw();
        raw.tls = Ok("tls\thost\th\ntls\tverify\t0\nend\n".to_string());
        let r = report(raw);
        assert!(r.findings.is_empty());
        assert!(!r.complete && !ran(&r, "cert-chain"));
        let mut raw = clean_raw();
        raw.tls = Err(anyhow!("no CertificateUUID"));
        assert!(!report(raw).complete);
        let mut raw = clean_raw();
        raw.tls = Ok("tls\thost\th\n".to_string());
        assert!(!report(raw).complete);
        let mut raw = clean_raw();
        raw.tls = Ok("tls\thost\th\nend\n".to_string());
        assert!(!report(raw).complete);
    }

    fn survey_with(extra: &[&str]) -> IntegrityReport {
        let mut lines: Vec<String> = clean_survey().lines().map(str::to_string).collect();
        let at = lines.iter().position(|l| l == "end\tall").unwrap();
        for (i, e) in extra.iter().enumerate() {
            lines.insert(at + i, e.to_string());
        }
        let mut raw = clean_raw();
        raw.survey = Ok(lines.join("\n"));
        report(raw)
    }

    #[test]
    fn ld_preload_and_uid0_accounts_are_critical() {
        let r = survey_with(&["preload\t/tmp/evil.so", "user\ttoor\t0\t/bin/sh\t/root"]);
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-LDPRELOAD").severity,
            Severity::Critical
        );
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-UID0:toor").severity,
            Severity::Critical
        );
    }

    #[test]
    fn login_users_and_authorized_keys() {
        let r = survey_with(&[
            "user\tbob\t1000\t/bin/bash\t/home/bob",
            "user\tdeploy\t1001\t\t/home/deploy",
            "akeys\tplex\t/var/lib/plexmediaserver/.ssh/authorized_keys\t2",
            "akeys\tbob\t/home/bob/.ssh/authorized_keys\t1",
        ]);
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-LOGIN-USER:bob").severity,
            Severity::Medium
        );
        assert!(ids(&r).contains(&"ORCA-PLEX-HOST-LOGIN-USER:deploy"));
        assert!(!ids(&r).contains(&"ORCA-PLEX-HOST-LOGIN-USER:plex"));
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-AKEYS-PLEX:").severity,
            Severity::Critical
        );
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-AKEYS:/home/bob").severity,
            Severity::Low
        );
        assert!(!ids(&r).iter().any(|i| i.contains("/root/.ssh")));
    }

    #[test]
    fn unowned_cron_and_units_are_flagged_with_the_allowlist_honoured() {
        let r = survey_with(&[
            "cron\tunowned\t0\t/etc/cron.d/backup",
            "cron\tunowned\t1\t/var/spool/cron/crontabs/plex",
            "unit\tunowned\t0\t/etc/systemd/system/mine.timer",
            "unit\tunowned\t1\t/etc/systemd/system/plexmediaserver.service.d/limits.conf",
        ]);
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-CRON:/etc/cron.d/backup").severity,
            Severity::Medium
        );
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-CRON:/var/spool/cron/crontabs/plex").severity,
            Severity::High
        );
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-UNIT:/etc/systemd/system/mine.timer").severity,
            Severity::Medium
        );
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-UNIT:/etc/systemd/system/plexmediaserver").severity,
            Severity::High
        );
        let clean = report(clean_raw());
        assert!(!ids(&clean).iter().any(|i| i.contains("limits.conf")));
    }

    #[test]
    fn unexpected_processes_are_critical() {
        let r = survey_with(&[
            "proc\t200\t999\t0\t/bin/sh",
            "proc\t201\t999\t1\t/usr/lib/plexmediaserver/Plex Media Server",
            "proc\t202\t0\t0\t/tmp/.x/miner",
            "proc\t203\t999\t0\t/usr/lib/plexmediaserver/Plex Media Server (deleted)",
            "proc\t204\t999\t0\t/memfd:x (deleted)",
            "proc\t205\t999\t0\t-",
        ]);
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-PROC-UNEXPECTED:/bin/sh").severity,
            Severity::Critical
        );
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-PROC-LDPRELOAD:").severity,
            Severity::Critical
        );
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-PROC-HIDDEN:/tmp/.x/miner").severity,
            Severity::Critical
        );
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-PROC-STALE:").severity,
            Severity::Low
        );
        assert!(ids(&r).contains(&"ORCA-PLEX-HOST-PROC-UNEXPECTED:/memfd:x (deleted)"));
        assert!(!ids(&r).iter().any(|i| i.ends_with(":-")));
    }

    #[test]
    fn unexpected_listeners_and_outbound_connections_are_medium() {
        let r = survey_with(&[
            "listen\ttcp   LISTEN 0      128          0.0.0.0:4444      0.0.0.0:*    users:((\"nc\",pid=9,fd=3))",
            "conn\t0      0      10.0.0.5:41111   198.51.100.7:4444 users:((\"sh\",pid=9,fd=3))",
            "conn\t0      0      10.0.0.5:41112   10.0.0.20:2049",
        ]);
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-LISTENER:tcp/4444").severity,
            Severity::Medium
        );
        assert_eq!(
            finding(&r, "ORCA-PLEX-HOST-OUTBOUND:198.51.100.7:4444").severity,
            Severity::Medium
        );
        assert_eq!(
            r.findings
                .iter()
                .filter(|f| f.id.starts_with("ORCA-PLEX-HOST-OUTBOUND:"))
                .count(),
            1
        );
        assert!(!ids(&r).iter().any(|i| i.contains("32401") || i.contains("5353")));
    }

    #[test]
    fn missing_survey_sections_are_incomplete() {
        let mut raw = clean_raw();
        raw.survey = Ok(clean_survey().replace("end\tnet\n", ""));
        let r = report(raw);
        assert!(!r.complete && !ran(&r, "host"));
        assert!(r.checks.iter().any(|c| c
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("ss (iproute2)"))));
        let mut raw = clean_raw();
        raw.survey = Ok(clean_survey().replace("owner\tplex\t999\n", ""));
        assert!(!report(raw).complete);
        let mut raw = clean_raw();
        raw.survey = Err(anyhow!("denied"));
        assert!(!report(raw).complete);
    }

    #[test]
    fn socket_lines_parse() {
        let l = parse_listener("tcp LISTEN 0 4096 [::]:32400 [::]:* users:((\"a b\",pid=1))").unwrap();
        assert_eq!((l.local_ip.as_str(), l.local_port), ("::", 32400));
        let l = parse_listener("udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*").unwrap();
        assert_eq!(l.local_ip, "127.0.0.53");
        assert!(parse_listener("short line").is_none());
        let c = parse_conn("0 0 10.0.0.5:1 [2001:db8::1]:443 users:((\"x\"))").unwrap();
        assert_eq!((c.peer_ip.as_str(), c.peer_port), ("2001:db8::1", 443));
        assert!(parse_conn("0 0").is_none());
    }

    fn topology() -> Topology {
        plugin_toolkit::serde_json::from_value(json!({
            "clusters": [{
                "name": "a",
                "roots": [{
                    "source": { "nodeType": "peer", "hostname": "thor" },
                    "children": [
                        { "source": { "nodeType": "claim", "id": "u-lxc", "kind": "lxc", "providerInstance": "thor", "nativeId": "112" }, "children": [] },
                        { "source": { "nodeType": "claim", "id": "u-lxc2", "kind": "lxc", "providerInstance": "thor", "nativeId": "113" }, "children": [] },
                        { "source": { "nodeType": "claim", "id": "u-vm", "kind": "vm", "providerInstance": "thor", "nativeId": "200" }, "children": [] },
                        { "source": { "nodeType": "claim", "id": "stack", "kind": "stack", "providerInstance": "local", "nativeId": "s",
                            "children": [
                                { "id": "u-plex", "kind": "container", "providerInstance": "local", "nativeId": "abc123", "image": "lscr.io/linuxserver/plex:latest" },
                                { "id": "u-plex2", "kind": "container", "providerInstance": "local", "nativeId": "def456", "image": "plexinc/pms-docker" },
                                { "id": "u-web", "kind": "container", "providerInstance": "local", "nativeId": "fff", "image": "nginx:1.25" }
                            ] }, "children": [] },
                        { "source": { "nodeType": "other" }, "children": [] }
                    ]
                }]
            }]
        }))
        .unwrap()
    }

    fn audit() -> LabelAudit {
        plugin_toolkit::serde_json::from_value(json!({ "guests": [
            { "kind": "lxc", "vmid": 112, "tags": ["plex"], "node": "thor" },
            { "kind": "lxc", "vmid": 113, "tags": "media;plex", "node": "thor" },
            { "kind": "lxc", "vmid": 114, "tags": ["plex"], "node": "frigg" },
            { "kind": "lxc", "vmid": 115, "tags": ["media"], "node": "thor" }
        ]}))
        .unwrap()
    }

    #[test]
    fn units_resolve_to_guests_and_data_dirs() {
        let t = topology();
        let lxc = resolve_target(&t, "u-lxc").unwrap();
        assert_eq!(lxc.guest, Guest::Lxc(112));
        assert_eq!(lxc.data_dir, DEFAULT_DATA_DIR);
        let c = resolve_target(&t, "u-plex").unwrap();
        assert_eq!(c.guest, Guest::Docker("abc123".to_string()));
        assert_eq!(c.data_dir, DOCKER_DATA_DIR);
        assert!(resolve_target(&t, "u-vm")
            .unwrap_err()
            .to_string()
            .contains("vm"));
        assert!(resolve_target(&t, "u-web")
            .unwrap_err()
            .to_string()
            .contains("Plex image"));
        assert!(resolve_target(&t, "stack").is_err());
        assert!(resolve_target(&t, "nope")
            .unwrap_err()
            .to_string()
            .contains("no unit"));
    }

    #[test]
    fn lxc_peers_come_from_tagged_guests_on_the_local_node() {
        let peers = peer_targets(&topology(), Some(&audit()), "thor", "u-lxc", true);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].unit_id, "u-lxc2");
        assert_eq!(peers[0].target.guest, Guest::Lxc(113));
        assert!(peer_targets(&topology(), None, "thor", "u-lxc", true).is_empty());
    }

    #[test]
    fn container_peers_are_other_local_plex_containers() {
        let peers = peer_targets(&topology(), None, "", "u-plex", false);
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].unit_id, "u-plex2");
        assert_eq!(peers[0].target.data_dir, DOCKER_DATA_DIR);
    }

    #[test]
    fn legacy_only_detection_drives_remediation() {
        let only = parse_certs("cache\tpresent\ncert\tcertificate.p12\t3000\t1\nend\n").unwrap();
        assert!(legacy_only(&only));
        let both = parse_certs(
            "cache\tpresent\ncert\tcert-v2.p12\t4000\t1\ncert\tcertificate.p12\t3000\t1\nend\n",
        )
        .unwrap();
        assert!(!legacy_only(&both));
        let none = parse_certs("cache\tabsent\nend\n").unwrap();
        assert!(!legacy_only(&none));
    }

    #[test]
    fn tls_verify_code_parsing() {
        let p = parse_tls("tls\thost\th\ntls\tverify\t21 (unable to verify the first certificate)\nend\n")
            .unwrap();
        assert_eq!(p.verify_code, 21);
        assert_eq!(p.verify_text, "unable to verify the first certificate");
        let p = parse_tls("tls\tverify\t0\nend\n").unwrap();
        assert_eq!((p.verify_code, p.verify_text.as_str()), (0, ""));
    }
}
