//! Dynamic (subprocess) entrypoint for the plex plugin: registers the `service`
//! and `media` facets on the typed [`Plugin`] builder and serves them over the
//! orca socket. The privileged helper re-execs this binary to serve guest ops.
plugin_toolkit::instrument::bootstrap!();
use plex::media::PlexMedia;
use plex::service::PlexBackend;
use plugin_toolkit::media::MediaType;
use plugin_toolkit::plugin::Plugin;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    if plugin_toolkit::privileged::requested() {
        plex::guest_exec::privileged_ops().serve_stdin();
    }
    Plugin::named("plex")
        .service(PlexBackend)
        .media(PlexMedia::new(MediaType::Movies))
        .media(PlexMedia::new(MediaType::Tv))
        .tool_calls(&["proxmox.guest.label.audit"])
        .serve()
}
