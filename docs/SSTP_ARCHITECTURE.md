# Native SSTP in ExitFlow

ExitFlow configures a native RouterOS 7 SSTP client. The path is device → MikroTik → outbound SSTP over TCP/TLS → international server → IPv4 TCP or UDP egress. MikroTik can initiate the connection behind CGNAT. Devices keep their DHCP settings and use the exit selected in the existing Clients tab. The WireGuard Interfaces tab and the separate Mullvad tab retain their existing features.

RouterOS is the source of truth for SSTP configuration, device membership, and operational state. ExitFlow stores metadata in each managed interface's comment and sends the password only on creation or when replacing it. The RouterOS PPP configuration stores that sensitive property. The dashboard neither caches it nor includes it in an ExitFlow backup. Use an encrypted RouterOS backup with restricted access for disaster recovery. SSTP import/export in the ExitFlow backup UI is pending.

TLS certificate and server-address verification default to on. RouterOS uses its certificate trust store. The optional CA selector records the expected trusted CA and checks its presence. Per-session CA pinning is unavailable. Import a private CA on the router as described in [Server setup](SSTP_SERVER_SETUP.md).

You may enter an IPv4 address or a hostname. ExitFlow resolves hostnames on the machine running the dashboard and pins an IPv4 address when saving. The pin lets RouterOS enforce the chosen physical path independently of resolver or relay changes. Save the settings again when the endpoint address changes. The server certificate must include the pinned IPv4 address in a subject alternative name. The SNI switch follows RouterOS capability. The editor cannot supply a custom DNS-form TLS server name for the pinned address.

RouterOS redials an enabled client with the configured keepalive. Connecting, disconnecting, and restarting operate on the native enable state. The router interface name is fixed after creation. Its alias and notes are editable. Unmanaged existing SSTP interfaces are outside ExitFlow ownership.

Use a trusted management network. The existing ExitFlow REST proxy accepts self-signed RouterOS management certificates without verifying their identity. SSTP certificate verification applies separately to the tunnel server.

See [Routing](SSTP_ROUTING.md), [Diagnostics](SSTP_DIAGNOSTICS.md), and [Benchmarks](SSTP_BENCHMARKS.md).
