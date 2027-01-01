plugin_toolkit::instrument::bootstrap!();
use plugin_toolkit::media::MediaType;
use plugin_toolkit::plugin::PluginServer;
use plex::media::PlexMedia;

fn main() -> plugin_toolkit::anyhow::Result<()> {
    if plugin_toolkit::privileged::requested() {
        plex::guest_exec::privileged_ops().serve_stdin();
    }
    PluginServer::named("plex", plugin_toolkit::plugin_version!())
        .tools(["plex."])
        .tool_calls(&["proxmox.guest.label.audit"])
        .instance_config::<plex::instance::PlexInstance>()
        .service(plex::service::PlexService)
        .media(PlexMedia(MediaType::Movies))
        .media(PlexMedia(MediaType::Tv))
        .media(PlexMedia(MediaType::Music))
        .diagnostics(plex::diagnostics::PlexDiagnostics)
        .serve()
}
