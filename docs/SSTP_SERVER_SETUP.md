# SSTP server setup

Use a supported RouterOS 7 CHR installation for the first deployment. It provides MikroTik's SSTP implementation, RouterOS PPP monitoring, and an interoperable client/server combination. Choose a CHR license appropriate for the required throughput. A Linux alternative is ACCEL-PPP built with the SSTP module. Validate TLS, MS-CHAPv2, MTU, and UDP NAT behavior with the exact distribution build. ExitFlow works with manually configured servers over standard SSTP and PPP.

## CHR checklist

1. Deploy CHR on the international server with a stable public IPv4 address and normal default route. Restrict administrator access to your management network.
2. Install a TLS certificate and private key on CHR. The certificate must include the pinned endpoint IPv4 address in a subject alternative name. Import the issuer's public certificate into **System → Certificates** on the client router and set it trusted, or use a CA already trusted by the router. Confirm the trusted issuer fingerprint. Protect private keys and use separate high-entropy secrets for each account.
3. Pick an unused PPP subnet. In **IP → Pool**, configure a range such as 10.242.30.10–10.242.30.200. In **PPP → Profiles**, set **Local Address** to 10.242.30.1, use the pool for **Remote Address**, and review **Change TCP MSS**. In **PPP → Secrets**, create one entry per router/interface with service SSTP and that profile. Separate accounts allow simultaneous interfaces regardless of the one-session-per-account policy.
4. In **PPP → SSTP Server**, enable the service, select the certificate and profile, set the requested TCP port (443 by default), and allow MS-CHAPv2. Allow inbound TCP to this port before the public-interface input drop. Check for port conflicts with WebFig, reverse proxies, or other TLS services.
5. Keep IPv4 forwarding enabled. Allow forwarding from the PPP client pool to the Internet and established/related return traffic. Scope source masquerade to the PPP pool and public egress interface. Block unwanted inbound and inter-client traffic and restrict management services. Connection tracking maintains TCP and UDP return paths.
6. In ExitFlow, configure the same port, credentials, MTU/MRU, and certificate checks. In CHR, inspect **PPP → Active Connections**, interface counters and SSTP/PPP logs. Verify UDP and TCP egress from a test device before routing production devices.

For ACCEL-PPP, configure its SSTP listener with the certificate chain, authentication policy, and PPP address pool. Enable IPv4 forwarding and use the Linux firewall to allow the listener, restrict PPP forwarding, and masquerade the PPP pool on public egress. Check module support and use the ACCEL-PPP session monitor to validate authentication and PPP addresses.

Start with RouterOS MTU/MRU defaults. Preserve the ICMP required for path MTU discovery. RouterOS PPP profiles provide MSS adjustment. Queueing and TCP congestion control depend on the server platform and where the bottleneck sits. Compare the platform defaults with appropriate fair queueing under load. Track CPU usage and TCP retransmissions, and change one parameter at a time.

[MikroTik SSTP](https://help.mikrotik.com/docs/spaces/ROS/pages/2031645/SSTP) · [MikroTik certificates](https://help.mikrotik.com/docs/spaces/ROS/pages/2555969/Certificates) · [ACCEL-PPP SSTP](https://docs.accel-ppp.org/configuration/sstp.html)
