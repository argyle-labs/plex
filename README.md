<p align="center">
  <img src="https://raw.githubusercontent.com/argyle-labs/plex/main/assets/icon-256.png" width="120" alt="plex" />
</p>

<p align="center">
  <a href="https://github.com/argyle-labs/plex/actions/workflows/ci.yml"><img src="https://github.com/argyle-labs/plex/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/argyle-labs/plex/actions/workflows/build.yml"><img src="https://github.com/argyle-labs/plex/actions/workflows/build.yml/badge.svg" alt="Build and Push" /></a>
  <a href="https://github.com/argyle-labs/plex/actions/workflows/release.yml"><img src="https://github.com/argyle-labs/plex/actions/workflows/release.yml/badge.svg" alt="Release" /></a>
</p>

# plex

Self-hosted **[Plex Media Server](https://www.plex.tv/)** — organizes and streams
your movies, TV, music, and photos — packaged for hardware transcoding (Intel QSV
/ AMD VAAPI / NVIDIA NVENC), plus a first-party
[orca](https://github.com/argyle-labs/orca) plugin for lifecycle and diagnostics.

This repo is **self-contained**: it builds its own slim image, ships ready-to-run
compose examples for each GPU, and a one-command Proxmox LXC provisioner — so you
can run Plex **without orca** on docker, podman, an LXC, a VM, or Unraid.

---

## Run it without orca

### Docker / Podman

The image (`gitea.scottkey.me/argyle-labs/plex`, built from [`Dockerfile`](Dockerfile) on
`debian:12-slim`) runs `network_mode: host` on **:32400**
(`http://<host>:32400/web`).

```sh
cp examples/docker-compose.yml compose.yml
# edit the media mount + /opt/plex paths, then:
docker compose up -d          # or: podman compose up -d
```

On first run, set `PLEX_CLAIM` from [plex.tv/claim](https://plex.tv/claim) (valid
~4 min) to bind the server to your account.

**One implementation, a few options.** [`examples/docker-compose.yml`](examples/docker-compose.yml)
is the whole deployment; GPU and transcode-scratch are independent options you
mix and match (all shown inline as comments), not separate setups:

- **GPU** — Intel/AMD via `/dev/dri` (default) **or** NVIDIA via the `nvidia`
  runtime (needs `nvidia-container-toolkit`).
- **Transcode scratch** — a disk path (default) **or** `tmpfs` (RAM),
  independent of the GPU choice.

**Not tied to our image.** `gitea.scottkey.me/argyle-labs/plex` is a convenience build —
swap `image:` for any equivalent. [`examples/docker-compose.upstream.yml`](examples/docker-compose.upstream.yml)
is the same deployment on the official image:

| Image | Notes |
|---|---|
| `gitea.scottkey.me/argyle-labs/plex` | this repo's slim build (`Dockerfile`); Intel VAAPI ready |
| `plexinc/pms-docker` | official upstream image (`latest` / `beta` / `public` tags) |
| `lscr.io/linuxserver/plex` | LinuxServer.io build (uses `PUID`/`PGID`, `/config` layout) |

Or build your own: `docker build -t plex .`

### LXC (Proxmox)

One command on the Proxmox host — no clone needed:

```sh
bash <(curl -fsSL https://raw.githubusercontent.com/argyle-labs/plex/main/lxc/provision.sh) <vmid>
```

It builds a privileged Debian LXC with `/dev/dri` passthrough and installs Plex
natively. For the full manual walkthrough (GPU passthrough, NFS media mounts, QSV
verification, the DLNA memory-leak fix, nightly backup, migration, failover), see
**[docs/deploy-lxc.md](docs/deploy-lxc.md)**; a sample container config is in
[`lxc/plex.conf.example`](lxc/plex.conf.example).

### VM / bare metal

Install Plex from the upstream `repo.plex.tv` apt repo on the guest (same steps
as the LXC guide's *Install Plex* section), or run the container image inside the
VM. Pass through the GPU (`/dev/dri`, or an NVIDIA card) for hardware transcode.

### Unraid

Install from **Community Applications** (the *Apps* tab) — search **Plex Media
Server** and add the template; it wires up the web UI, `/config`, transcode, and
media shares for you. Add `/dev/dri` (Settings → Docker, or the template's extra
device) for Intel/AMD hardware transcoding. To use this repo's image instead, set
the template's *Repository* to `gitea.scottkey.me/argyle-labs/plex`. (Manual fallback:
*Docker → Add Container* with that image, port `32400`, `/config` + `/transcode`,
media read-only.)

### Dependencies

- **GPU (recommended)** for hardware transcoding: Intel iGPU (QSV/VAAPI) or AMD
  (VAAPI) via `/dev/dri`, or an NVIDIA card via `nvidia-container-toolkit`.
  Software transcode works without one but is CPU- and RAM-heavy.
- **A media library** mounted into the container/host (often NFS), read-only.
- **A Plex account** + claim token (plex.tv/claim) for first-run activation.

### Backup & restore

Plex's state is its config dir (`/config`, or `/var/lib/plexmediaserver` on a
native install). Stop it, `tar` that directory (exclude the regeneratable BIF
`Indexes`, `Cache`, and `Logs`), restore by extracting it back. The LXC guide
includes a ready-made nightly backup timer.

> With orca this is **`plex.backup` / `plex.restore`** — see below.

---

## With orca

Unlike the generic `service.*` backends, plex ships its **own typed tool
surface**, identical across **CLI, MCP, and REST** (generated from one
`#[orca_tool]` declaration):

| Tool | What it does |
|---|---|
| `plex.install` / `plex.update` | provision (LXC or Compose) / upgrade by release channel |
| `plex.backup` / `plex.restore` | config backup + restore (BIF/Cache/Logs excluded) |
| `plex.list` / `plex.detail` / `plex.create` / `plex.delete` | endpoint registry CRUD |
| `plex.server_info` | server name / version / platform |
| `plex.libraries` | configured library sections + paths |
| `plex.transcode_health` | classify active sessions; flag **software (CPU) fallback** (HW accel not engaging) |
| `plex.integrity` | read-only integrity scan of one Plex lxc/container unit (admin); the same report the `plex-integrity` security scanner feeds to the findings store — see [docs/integrity.md](docs/integrity.md) |
| `plex.cert_remediate` | move a lone legacy `Cache/certificate.p12` aside and optionally restart Plex (admin, `dryRun`-aware) |

```sh
orca plex transcode_health --endpoint media   # is hardware transcode actually engaging?
```

## Guest operations and privileges

Commands inside a Plex guest go through a closed set of named ops, never a raw shell:
- **LXC:** each op runs through orca's `plugin-apply` privileged seam. orca never holds root itself.
- **Docker:** each op runs as `docker exec`.

Requirements:

- **Proxmox tag:** every Plex LXC must carry the Proxmox tag `plex` (apply it with `proxmox.guest.label.apply`).
  - **Unprivileged side:** the plex plugin checks the tag through the Proxmox API (`proxmox.guest.label.audit` over `tool.call`) before it calls `plugin-apply`.
  - **Privileged side:** the root half runs with a cleared environment and has no capability channel, so it cannot make tool calls and cannot repeat the tag check. Instead it requires the guest to contain `/usr/lib/plexmediaserver/Plex Media Server`. A direct admin `orca admin plugin-apply` call skips the Proxmox tag check; the root side is gated only by that marker and the closed op set.
- **Plex user, never root:** ops that read or write the Plex data dir (SQL, DB backup, Codecs/Logs listing, log scan) run as the data dir's owner, and a root-owned data dir is refused.
- **Guest tools:** the guest or container needs `runuser` and GNU coreutils (`realpath -e`, `mv -T`, `stat -c`). busybox images fail with a clear error.
- **DB backup:** uses Plex SQLite's `.backup` for a consistent snapshot. SQLite safe mode blocks `.backup`, so this one fixed command runs without `-safe`, with a destination path built and validated in the plugin. All other SQL runs with `-safe`, plus `-readonly` for reads.
- **Integrity ops:** `plex.integrity` adds named read ops (`integrity_dpkg_verify`, `integrity_native_scan`, `integrity_read_prefs`, `integrity_log_window`, `integrity_reachability`, `integrity_certs`, `integrity_tls_probe`, `integrity_host_survey`) and one named write op (`integrity_cert_aside`). Reads of the Plex tree run as the data dir's owner; `dpkg --verify` and the host survey run as root inside the guest. Preferences.xml is filtered in the guest so tokens, mail, usernames and identifiers never leave it.
- **Quarantine:** quarantined Codecs files go to a root-owned 0700 directory under `/var/lib/orca-quarantine/plex` inside the guest. In a container that directory is in the writable layer, so it is lost when the container is recreated.

## Layout

- `src/` — the orca plugin (the `plex.*` tools above; typed upstream client via `progenitor`).
- `Dockerfile` + `scripts/` — build the slim image (`install`/`entrypoint`/`backup`/`restore`/`configure`).
- `examples/` — standalone compose: our image (`docker-compose.yml`) + the upstream image (`docker-compose.upstream.yml`), GPU/tmpfs shown inline as options.
- `lxc/` — `provision.sh` one-command Proxmox LXC + `plex.conf.example`.
- `docs/` — [deploy-lxc.md](docs/deploy-lxc.md), the worked standalone LXC guide.
- `specs/` — the vendored OpenAPI spec the client is generated from.
- `assets/` — plugin icon.
