# UDP and Remote Desktop on macOS

> **TCP works. UDP is experimental and unproven.**
> Remote Desktop over TCP has run through ExitLag's relays on an Intel Mac.
> UDP passes tests with a stand-in client, but nobody has yet recorded the
> official client relaying a real UDP session on macOS.
> [What is and is not verified](#what-is-verified)

## Set up Remote Desktop

You need the official ExitLag **5.25.0** client. Earlier clients route TCP only.

1. [Build and install the Mac package](../installers/README.md#macos).
2. Close open Remote Desktop sessions, then open **ExitLag Bridge**.
3. In the ExitLag dashboard, choose the application you want to route and apply
   its route. The bridge presents Microsoft's Mac client (Windows App, formerly
   Microsoft Remote Desktop) as `C:\Windows\System32\mstsc.exe`. ExitLag decides
   which applications it supports. If it offers no route for this one, traffic
   stays direct.
4. Connect in Windows App.

The default rule matches bundle ID `com.microsoft.rdc.macos` on TCP 3389, UDP
3389 and UDP 3391. For UDP, the server must have RDP over UDP enabled and
reachable, and the Mac app must offer it. In our test it did not:
[see the UDP result](#why-remote-desktop-stayed-on-tcp).

## Use another port or application

Defaults are in [`macos/apps.default.map`](../macos/apps.default.map). Put local
changes in a file only an administrator can write:

```sh
sudo mkdir -p "/Library/Application Support/ExitLag Bridge"
sudo nano "/Library/Application Support/ExitLag Bridge/apps.map"
```

Each line has three fields separated by a **Tab**:

```text
SOURCE	WINDOWS_PATH	PORTS
```

| Field | Value |
|---|---|
| `SOURCE` | `bundle:` and a bundle ID, or the full path of the executable |
| `WINDOWS_PATH` | The Windows program ExitLag knows, such as `C:\App\app.exe` |
| `PORTS` | Destination ports such as `tcp:3389,udp:3389`, or `off` |

A line with the same `SOURCE` replaces the default. This example uses an RDP
server on port 5000:

```text
bundle:com.microsoft.rdc.macos	C:\Windows\System32\mstsc.exe	tcp:5000,udp:5000
```

Quit and reopen ExitLag Bridge after a change. A malformed file is ignored, and
the reason is in `/var/log/cheaux-exitlag.log`. You can add up to eight
applications. DNS, DHCP, NTP, NetBIOS and the bridge's own ports are refused.

## Check whether UDP is routed

Run this from the checkout while a session is open:

```sh
python3 macos/doctor.py --routes
```

| Result | Meaning |
|---|---|
| `round_trip_through_client: true` | Datagrams went into the ExitLag client and replies came back from it |
| `direct` above 0, `relayed` 0 | The client let the datagrams through unchanged, or the bridge fell back |
| `state: waiting_client` | The client has not opened its UDP channel |
| `state: waiting_existing_session` | A UDP session was already open. Close it and reconnect |
| `fallback_…` in `counters` | Why flows went direct. See the table below |

A captured flow is not proof of a relayed one. `round_trip_through_client` is
the field to check. In Windows App, the connection information also shows
whether the session itself uses UDP.

| Fallback | Cause |
|---|---|
| `other_app` | Another application used a routed port |
| `no_companion` | The Wine helper process for this application was not running |
| `unrecognized` | The client could not match the socket to that process |
| `held` | The client took datagrams and returned nothing for three seconds |
| `refused` | The client asked for a destination other than its local proxy or the original server |
| `no_reply`, `no_client` | The client did not answer in time, or was not connected |

If you see `refused` or `held` on a real route, please open an issue. It would
show how the client handles UDP.

## Compare latency

Choose **Show routing status** in the menu bar and turn on **Measure Remote
Desktop latency**. It is off each time the bridge starts. While a session opened
through the bridge is connected, the helper opens a connection to your server
every 15 seconds, directly and through ExitLag. On each, it sends the first RDP
message and times the answer. It never signs in.

The window shows the median, jitter and failed checks from up to 20 results.
`python3 macos/doctor.py --routes` prints the same numbers.

- It measures TCP. The UDP part of a session can perform differently.
- Failed checks are not packet loss. The relay's TCP connection hides lost packets.
- The ExitLag column stays empty when the session itself is not relayed.
- Your server may log these connections, and security software may block an
  address that makes many of them. Check with the owner of a managed server.

## What is verified

| Check | Result |
|---|---|
| Build scripts, launcher and Windows components build on an Intel Mac | Passed, macOS 15.7.1 |
| The pinned Wine 11.17 runs on Intel without Rosetta, with the WMI check | Passed |
| UDP and TCP through the real shim and Wine companion, with a stand-in client | Passed. 500 datagram round trips, median 1.4 ms |
| Fallback to direct when the client stops, stalls or refuses | Passed |
| UDP interception, process matching and return addresses with the real PF | Passed in CI on macOS 15, Intel and Apple Silicon |
| Latency comparison through the Wine companion, with simulated servers | Passed |
| The official 5.25.0 client signs in under Wine on Intel | Passed |
| TCP Remote Desktop through an ExitLag relay on Intel | Passed in live sessions, with data in both directions |
| The same on Apple Silicon | **Not tested** |
| UDP Remote Desktop through an ExitLag relay | **Not observed.** The session never used UDP |

### Why Remote Desktop stayed on TCP

The test server was a Windows 10 PC that listened on UDP, with its UDP port
reachable from the internet. When Windows App for Mac connected, Windows logged
event 135 with "No Client UDP Support" and used TCP. Windows App's own help text
describes its UDP setting as applying to Azure Virtual Desktop connections. Other
versions of the app may behave differently.

The Linux backend does not settle the open question. Its recorded UDP tests
only cover datagrams that the client returned with their destination unchanged.

## Limitations

- IPv4 only. Private, link-local, CGNAT and multicast destinations stay direct.
- PF matches a user and a port, not an application. The helper receives every
  new flow to a routed port and forwards those from other applications straight
  to their server. Those flows leave from a different local port.
- A flow that falls back stays direct until the application opens a new socket.
- One socket that contacts several servers on routed ports is not supported.
  RDP Shortpath for Azure Virtual Desktop works this way and is not covered.
- Each datagram makes a round trip to the client, one at a time. Heavy use, such
  as video, may exceed what this path can carry.
- If the helper crashes, an open UDP session can stall until the application
  reconnects. A normal quit removes the redirected states.
- VPN software with its own packet filter rules may conflict.
