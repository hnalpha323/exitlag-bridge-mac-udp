#!/usr/bin/env python3
"""Print an explicit TCP PF anchor without activating it."""
import argparse
import ipaddress

# Destinations that stay on the local network or cannot be relayed.
LOCAL_NETWORKS = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
                  "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3")


def make_rules(uid, proxy_port, targets, *, tcp_ports=(), udp_ports=(), udp_proxy_port=None):
    """Fixed networks for WoW, plus port rules for applications in apps.map.

    PF can match a user but not an application. The helper checks the owner of
    every captured flow and forwards other applications to their destination.
    """
    if not 500 <= uid <= 2147483647:
        raise ValueError("Use the game user's UID, never root or a system account")
    if not 1024 <= proxy_port <= 65535:
        raise ValueError("Proxy port must be an unprivileged TCP port")
    redirects, routes = [], []
    for target in sorted(set(targets)):
        host, port = target.rsplit(":", 1)
        network, port = ipaddress.IPv4Network(host, strict=False), int(port)
        if (network.prefixlen < 8 or network.is_loopback or network.is_multicast
                or network.is_unspecified or not 0 < port <= 65535):
            raise ValueError("Expected a specific non-loopback IPv4 network and TCP port")
        redirects.append(f"rdr pass on lo0 inet proto tcp from any to {network} port {port} -> 127.0.0.1 port {proxy_port}")
        routes.append(f"pass out quick on ! lo0 route-to (lo0 127.0.0.1) inet proto tcp from any to {network} port {port} user {uid} flags S/SA keep state")
    if udp_ports and (udp_proxy_port is None or not 1024 <= udp_proxy_port <= 65535
                      or udp_proxy_port == proxy_port):
        raise ValueError("UDP ports require their own unprivileged proxy port")
    tables = []
    if tcp_ports or udp_ports:
        tables.append("table <exitlag_local> const { " + ", ".join(LOCAL_NETWORKS) + " }")
    for proto, ports, proxy, state in (
            ("tcp", tcp_ports, proxy_port, "flags S/SA keep state"),
            ("udp", udp_ports, udp_proxy_port,
             "keep state (udp.first 60, udp.single 60, udp.multiple 120)")):
        for port in sorted(set(ports)):
            if type(port) is not int or not 0 < port <= 65535:
                raise ValueError("Expected a destination port")
            flow = f"inet proto {proto} from any to ! <exitlag_local> port {port}"
            redirects.append(f"rdr pass on lo0 {flow} -> 127.0.0.1 port {proxy}")
            routes.append(f"pass out quick on ! lo0 route-to (lo0 127.0.0.1) {flow} user {uid} {state}")
    if not redirects:
        raise ValueError("At least one explicit destination is required")
    return "\n".join(["# Experimental ExitLag macOS bridge", *tables, *redirects, *routes, ""])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uid", type=int, required=True)
    parser.add_argument("--proxy-port", type=int, default=51901)
    parser.add_argument("--target", action="append", required=True, help="IPv4 or CIDR:TCP_PORT")
    args = parser.parse_args()
    try:
        print(make_rules(args.uid, args.proxy_port, args.target), end="")
    except (ValueError, TypeError) as error:
        parser.error(str(error))

if __name__ == "__main__":
    main()
