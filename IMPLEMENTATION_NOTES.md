# Implementation notes: Intel Macs, UDP and Remote Desktop

Changes in this derivative of
[Cheaux/exitlag-bridge](https://github.com/Cheaux/exitlag-bridge), based on
upstream commit `d3d5556`. For setup and test status, see
[UDP and Remote Desktop on macOS](docs/macos-udp-rdp.md).

## Why there is no Network Extension

Upstream does not contain one. Its Mac helper is a root launch daemon that
redirects traffic with PF and relays it in userspace. This work extends that
path instead of adding an `NETransparentProxyProvider`:

- A transparent proxy needs Apple's Network Extension entitlement, a
  provisioning profile and a Developer ID signature. Upstream packages are
  unsigned, so contributors could not run or test it.
- PF, the helper, its lease and its recovery code already exist and apply to UDP.

The cost is application matching. A transparent proxy can decline a flow. PF
matches only the user and port, so the helper must receive a flow before it can
identify the application, and then forwards the others itself.

## How a UDP flow is handled

```text
app -> PF rdr -> udp_relay.py -> EXL1 UDP channel -> nfapi shim -> client callbacks
                     |
                     +-> client's loopback proxy
                     +-> original server (direct)
```

1. While the client's UDP channel is connected, PF redirects new flows to
   routed ports to `127.0.0.1:51905`. `DIOCNATLOOK` supplies the original
   destination. The rules are not loaded while such a session is already open.
2. The helper finds the application that owns the socket. If it is not a mapped
   one, the flow goes direct.
3. The Wine companion reserves a UDP socket, and the client is told about that
   socket through `udpCreated` and `udpConnectRequest`. The helper binds the
   same port on the exact address and sends from there. Wine itself binds UDP
   sockets to every address, so datagrams sent by the companion would reach the
   client's proxy from `127.0.0.1`, which is not the address it was told.
4. Each datagram goes through `udpSend` or `udpReceive`. The client can pass it
   through, send it to its loopback proxy, or keep it and post a reply later.
5. Replies return through the listening socket. PF restores the server's
   address, so a connected socket in the application accepts them.

A timeout, a disconnected client, a missing companion or an off-machine
redirect makes the flow direct. The off-machine rule is the same as for TCP.

The shim needed no change. It already had an optional UDP channel on port 51904
for 5.25.0, separate from the TCP channel. The channel uses its own token, which
the launcher now creates before it starts the client.

## Files

| File | Change |
|---|---|
| `macos/udp_relay.py` | New. UDP channel, flows and fallback |
| `macos/latency.py`, `macos/app/LatencyView.swift` | New. Optional latency comparison for Remote Desktop |
| `macos/apps.py`, `macos/apps.default.map` | New. Application and port matching, with Remote Desktop as the default |
| `macos/pf_plan.py` | Port rules for TCP and UDP that exclude local networks |
| `macos/bridge.py` | UDP support in the socket owner and PF lookups |
| `macos/wine_socket.py` | A native socket on the UDP port the companion reserves |
| `macos/wine-socket-companion.c` | Accepts the ports used for other applications |
| `macos/companion.py` | Companions for applications other than WoW |
| `macos/auto_service.py`, `macos/auto_agent.py`, `macos/auto_common.py` | Start, stop and report UDP routing |
| `macos/app/ExitLag.swift`, `macos/doctor.py` | UDP status, `--routes`, and CPU architecture checks |
| `macos/app/build.sh` | `EXITLAG_MAC_ARCH`, architecture checks, and a `pkgbuild` property that macOS 15 already writes |
| `installers/build_runtime.py`, `macos/build-window-driver.py` | `EXITLAG_BUILD_DIR`, for checkouts with spaces in their path |
| `installers/bridge_setup/catalog.json` | New name of the pinned Wine download. The SHA-256 is unchanged |
| `macos/test_*.py`, `tests/udp-client-probe.cpp`, `.github/workflows/macos.yml` | Tests |

## Intel build

Little stood in the way. The scripts already followed `uname -m`, and the
catalog already listed x86_64 Python and Zig. Wine, its window driver and the
Windows components are x86_64 on every Mac, so an Intel Mac runs them without
Rosetta. Nothing in the code requires Rosetta. Each package holds one
architecture, and an arm64 package refuses to install on an Intel Mac.

## Known limitations

See [the user guide](docs/macos-udp-rdp.md#limitations). The main one is that the
official client's behavior for a routed UDP flow is unknown. If it depends on
its own Windows driver to redirect datagrams, this path will only ever see
unchanged datagrams, and UDP will stay direct.
