# Plex integrity scanner

`plex.integrity <unit-id>` scans one Plex `lxc` or `container` unit and returns a report. The same scan is registered with the security plugin as the scanner `plex-integrity`, so its findings land in the security findings store. The unit id is resolved through `system.topology`; `vm` units are refused because the plugin's guest seam reaches LXC (`pct exec` through `plugin-apply`) and Docker (`docker exec`) only.

An LXC unit must carry the Proxmox tag `plex` (the same check every guest op makes). A container unit must run an image whose name contains `plex`. The data dir is the LXC default for lxc units and `/config/Library/Application Support/Plex Media Server` for containers.

## Report

| Field | Meaning |
|---|---|
| `findings` | `ScannedFinding` rows; ids start with `ORCA-PLEX-` and carry a subject suffix (path, ip, pref name) |
| `complete` | `false` whenever any check could not run |
| `coverage` | the finding scopes whose checks ran; only those scopes resolve earlier findings |
| `checks` | per check: `ran` and, when it did not, why |
| `logWindow` | epoch start/end of the request logs and whether they cover the scan interval |
| `peersChecked`, `unbaselinedCodecDirs` | codec baseline inputs and the codec dirs no peer had |

Resolution: the scanner always reports `coverage`, so a check that could not run never resolves its open findings. Request-log findings (`plex-logs`) are never in `coverage`; an exploit seen in the logs stays open until an operator closes it, because rotated logs say nothing about whether the compromise ended.

## Checks

| Check | Finding ids | Severity |
|---|---|---|
| package: `dpkg --verify plexmediaserver` | `ORCA-PLEX-PKG-MODIFIED:<path>` (modified or missing file); `ORCA-PLEX-PKG-CONFFILE:<path>` (changed conffile) | Critical; Medium |
| version below `1.42.2.10157` | `ORCA-PLEX-VERSION-UNPATCHED` | Critical |
| prefs: any non-empty `Transcoder*Options`, `dump-yuv`, `.so` or `/Codecs/` value | `ORCA-PLEX-PREF-SUSPICIOUS:<pref>` | Critical |
| prefs: `allowedNetworks` with a public network or a prefix shorter than /8 | `ORCA-PLEX-PREF-ALLOWEDNETWORKS` | High |
| prefs: non-empty `customConnections` | `ORCA-PLEX-PREF-CUSTOMCONNECTIONS` | Medium |
| port mapping vs `--expected-wan-port` | `ORCA-PLEX-PORT-MAPPING` | High |
| Codecs layout, symlinks, pref references, mtime outliers | `ORCA-PLEX-CODEC-SUSPECT:<path>` | Critical (Medium for mtime only) |
| `zz*.so*` anywhere under Codecs, Drivers, Plug-ins | `ORCA-PLEX-NATIVE-ZZ:<path>` | Critical |
| `.so` or ELF under Drivers or Plug-ins | `ORCA-PLEX-NATIVE-UNEXPECTED:<path>` | High |
| Codecs sha256 differs from the same codec dir on a peer | `ORCA-PLEX-CODEC-MISMATCH:<dir>/<file>` | Critical |
| request logs, exploit chain, 2xx | `ORCA-PLEX-LOG-EXPLOITED:<kind>:<ip>` | Critical |
| request logs, exploit chain, non-2xx | `ORCA-PLEX-LOG-ATTEMPT:<kind>:<ip>` | Low |
| `Cache/cert-v2.p12` missing, legacy `certificate.p12` present | `ORCA-PLEX-CERT-LEGACY` | High |
| no certificate file at all | `ORCA-PLEX-CERT-MISSING` | Medium |
| TLS handshake with the `plex.direct` SNI fails verification, or the server sends only the leaf | `ORCA-PLEX-CERT-CHAIN` | High |
| certificate `notAfter` under 14 days / under 30 days | `ORCA-PLEX-CERT-EXPIRY` | High / Medium |
| last mapping state is `Not Reachable`, or an `SSL certificate problem` follows the last state | `ORCA-PLEX-REACHABILITY` | High |
| host: `/etc/ld.so.preload`, extra uid-0 accounts, LD_PRELOAD in Plex processes | `ORCA-PLEX-HOST-LDPRELOAD`, `-UID0:<name>`, `-PROC-LDPRELOAD:<exe>` | Critical |
| host: Plex-user process outside `/usr/lib/plexmediaserver/`, process in `/tmp`, `/dev/shm`, `/var/tmp` or memfd | `ORCA-PLEX-HOST-PROC-UNEXPECTED:<exe>`, `-PROC-HIDDEN:<exe>` | Critical |
| host: authorized_keys for the Plex user / other users | `ORCA-PLEX-HOST-AKEYS-PLEX:<path>` / `-AKEYS:<path>` | Critical / Low |
| host: cron entries and systemd units no package owns (`dpkg -S`) | `ORCA-PLEX-HOST-CRON:<path>`, `-UNIT:<path>` | Medium (High when the file calls curl, wget, base64, /dev/tcp, /tmp and similar) |
| host: login-capable accounts other than root and the Plex user | `ORCA-PLEX-HOST-LOGIN-USER:<name>` | Medium |
| host: listeners outside the Plex port set, outbound connections to public addresses on other ports | `ORCA-PLEX-HOST-LISTENER:<proto>/<port>`, `-OUTBOUND:<ip>:<port>` | Medium |

### Request logs

Requests matching the SSRF/RCE chain (`/player/proxy/poll`, `/player/timeline/subscribe` with `protocol=http://127.0.0.1…`, `PUT /:/prefs…TranscoderH264Options`, `resources/x?resource_name=`, `dump-yuv`, `getresultfromnetwork`, `/leak/`) are read with `grep -a` and redacted of tokens inside the guest. A `Request:` line and its `Completed:` line are joined by client address and request number. Requests from a WAN client, or from loopback (the chain pivots through Plex requesting itself), count; other LAN clients are ignored. Findings are deduplicated by client ip and kind.

The scan covers the last 86400 seconds. `complete` is false when the oldest `Plex Media Server*.log` starts later than that, when a log was unreadable, or when a matching request has no `Completed` line.

### Codec baseline

Each Codecs library's sha256 is compared with the same `<hash>-linux-<arch>` directory on every other Plex unit this member can reach: tagged Plex LXCs on the same Proxmox node, or other local Plex containers. `complete` is false when no peer answered or any peer failed. Peers on other members are not consulted.

### Port mapping

`--expected-wan-port` declares the router forward. A `ManualPortMappingMode`/`ManualPortMappingPort` that disagrees is High. Whether the forward is reachable from the WAN cannot be tested from the guest, so a declared port always leaves `complete` false. The scanner is called with the unit id only, so it does not run this check.

### Host baseline

Expected listeners: tcp/udp 22, 68, 1900, 3005, 5353, 8324, 32400, 32410, 32412-32414, 32469, plus loopback. Outbound to ports 53, 80, 123, 443 and 853 or to private addresses is ignored. Unpackaged systemd files expected on a Plex guest are `plexmediaserver.service.d/limits.conf`, `plexmediaserver.service.d/gpu.conf`, `container-getty@1.service.d/override.conf` and `console-getty.service.d/override.conf`; any other unpackaged unit or cron file is reported for review. The listener check needs `ss`, the process check reads `/proc`. In a host-network container the listeners are the host's.

## Certificate remediation

`plex.cert_remediate <unit-id> [--restart]` renames `Cache/certificate.p12` to `certificate.p12.orca-legacy-<stamp>` when `cert-v2.p12` is missing, through the named op `integrity_cert_aside` (run as the data dir's owner, no overwrite, no symlinks). `--restart` then restarts Plex so it fetches a full-chain `cert-v2.p12` from plex.tv. `dryRun` reports `needed` without changing anything. Run `plex.integrity` afterwards to confirm the chain and reachability.

## Tool calls

`plex.integrity` and `plex.cert_remediate` declare `tool_calls = ["system.topology", "proxmox.guest.label.audit"]`.
