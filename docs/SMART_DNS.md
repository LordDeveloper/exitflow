# Smart DNS on CHR

The Smart DNS container serves one profile. Its DNS listener answers normal
questions using the configured upstream over the CHR's ordinary internet route.
It answers protected A questions with the profile's proxy address. Protected
AAAA, HTTPS and SVCB questions receive empty answers. The proxy reads the
ClientHello host name and forwards the original TLS stream to a permitted
destination on TCP port 443.

The intended CHR data path uses one isolated veth per profile. CHR accepts
connections from eligible direct and modem clients, then translates their
destination to that profile's container and their source to its veth gateway.
The container accepts DNS and TLS only from that gateway. CHR routes outbound
container TCP/443 through the selected WireGuard interface before its normal
LAN policy, with a forward drop guard for every other exit. The existing CHR
masquerade and Agent peer SNAT then determine the public egress IP.

Both configured DNS addresses must point to the same container. When its
WireGuard route is down, a protected A answer still points to the local proxy.
The forwarding guard rejects connections that would otherwise leave through
another interface. Ordinary DNS can still reach its configured upstream while
the CHR and the profile container are running.

## Protocol coverage

- The policy matches named services. Platform downloads, CDNs, gameplay and
  other names retain their normal DNS answers unless a matching rule applies.
- Protected CNAME aliases are learned from the upstream answer for that profile.
  The relay connects to the approved target even if the alias subsequently
  resolves somewhere else. Profile state is bounded and expires.
- CHR drops UDP/443 aimed at the profile's proxy addresses. A client must
  support HTTPS over TCP for protected services. DNSSEC validation of rewritten
  answers, encrypted ClientHello that hides the needed name, and services that
  require UDP or non-TLS traffic can require a full tunnel.
- Fail-closed coverage applies to connections using the protected DNS answer.
  A device can bypass this path with independent DNS, previously cached
  destination IPs, another address family configured outside the resolver, or
  hard-coded IPs. Smart DNS does not guarantee protection from account bans.

## Install from ExitFlow

In the interface card footer, open **Install and Configure DNS**, leave both
address fields empty for automatic allocation or enter two available private
IPv4 addresses, and submit with DNS enabled.

When the Container package is missing, ExitFlow can ask RouterOS to schedule it
from the MikroTik package server and apply the changes after you confirm the
temporary network interruption. If Device Mode blocks containers, the same
dialog sends the enable request, then waits for RouterOS to report the new
permission. A cold power cycle from the hypervisor is required by RouterOS.
The dashboard can continue once CHR reconnects and confirms the permission.

CHR needs storage for the image and HTTPS access to GitHub. ExitFlow selects
the release image for the CHR architecture, creates a dedicated bridge
and veth, imports the image, and sets it to start on boot. A managed ExitFlow
LAN is preferred, with an unambiguous DHCP LAN as a fallback. Only that LAN is
allowed to send DNS or TLS traffic to the profile. Tunnel-routed clients are
excluded by the existing ExitFlow membership list.

Both DNS addresses share one isolated container and the selected WireGuard
egress. ExitFlow checks the container listener from the router before switching the DNS addresses. Disabling DNS closes the profile's client ports and stops the container.
Profile removal removes its managed RouterOS resources.

The automated tests use a RouterOS REST fixture. Validate actual forwarding
and Xbox sign-in on the target CHR before relying on the profile.
