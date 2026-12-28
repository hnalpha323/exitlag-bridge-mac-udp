# Linux developer setup

> For normal use, install the packaged app with the [Linux guide](linux.md).
> This page keeps the manual setup from the upstream README.

For ExitLag 5.25.0, follow the [0.4.1 package build](../installers/README.md#build-the-linux-packages).
It builds the updated Wine modules as well as the native helper. The manual
commands below describe the original developer setup for earlier clients.
For a packaged installation, use the [Linux guide](linux.md) or the
[Mac installer guide](../installers/README.md#macos).

## Requirements

The original developer setup uses the tools below. For the current package,
see [build prerequisites](../installers/README.md#build-the-linux-packages).

| | |
|---|---|
| OS | Linux with `nftables` and NFQUEUE (`libmnl`) |
| Wine | verified against 11.17 Staging |
| Privileges | the backend needs `CAP_NET_ADMIN`; the runners use `sudo` |
| ExitLag | the official client, installed by you into a Wine prefix |
| Build | `clang-cl`, `lld-link`, `llvm-dlltool`, `llvm-readobj`, a C compiler, GNU make, pkg-config and the libmnl and libnftables development files |

The original Linux gameplay setup was developed and verified on Arch Linux
(kernel 7.2, nftables 1.1.7) with Wine 11.17 Staging. Packaged installer checks
also pass on Ubuntu 22.04 and 24.04. These checks are separate from gameplay
evidence in the tested-games table. Other Wine versions may need the
crash-guard set re-checked — `tools/check-exitlag-abi.sh` tells you whether they
do.

## Setup

Use this manual setup only with the legacy developer prefix. The packaged
0.4.1 launcher manages its own Wine files.

```sh
make -C backend            # the privileged helper
shim/nfapi/build.sh        # the nfapi compatibility shim

# install the shim over the client's own nfapi.dll
cp shim/nfapi/build/nfapi.dll /path/to/your/ExitLag/

tools/exitlag-doctor.sh    # check everything before running
```

`exitlag-doctor.sh` is the first thing to run when something does not work. Each
failure states what is wrong, why it matters, and what to do.

Wine also needs a few prefix-local fixes — a WMI class Wine does not implement,
an OpenGL rendering setting, and guards for imports Wine does not export. See
`docs/wine-setup.md`. All of them are reversible and none modifies your system
Wine installation.

## Running

```sh
tools/run-exitlag-production.sh                                   # start the client
# enable your game in ExitLag's UI as usual
sudo env TEST_DEST=any ENABLE_REDIRECT=1 backend/run-tcp-redirect.sh
```

Routing activates when ExitLag has an active route **and** the backend can
attribute a connection to that game's identity. Start the backend before the
game connects: an already-established socket cannot be moved.

Interrupt the runner to stop. It removes its nftables table on exit, including
on Ctrl-C or a crash, and traffic keeps flowing if the backend dies (`queue …
bypass` is a kernel-level fail-open, not application logic).

## Routing games outside ExitLag's own prefix

In the packaged Linux app, select your game in ExitLag. The bridge recognizes
[eligible WoW Forever connections](linux.md#wow-forever-on-linux)
automatically. If ExitLag cannot identify another game, use
[Advanced mappings](linux.md#advanced-mappings).

For a standalone developer run, supply the native helper with a mapping file.

```sh
sudo env EXITLAG_IDENTITY_MAP=/path/to/games.map \
     TEST_DEST=any ENABLE_REDIRECT=1 backend/run-tcp-redirect.sh
```

One entry per line, `SOURCE<TAB>WINDOWS_PATH` — **a literal tab**, because paths
contain spaces:

```text
# native Linux game: the real executable
/opt/mygame/bin/game	C:\Games\Supported Game\game.exe

# another Wine prefix: the prefix, not the executable
wineprefix:/home/user/prefixes/mygame	C:\Games\Supported Game\Game.exe

# Proton: the compatdata prefix for that app id
wineprefix:/home/user/.local/share/Steam/steamapps/compatdata/12345/pfx	C:\Games\Supported Game\Game.exe
```

Matching is exact. A malformed map stops the backend from starting.

- **Use a dedicated prefix for manual Wine or Proton mappings.** A socket
  can belong to the prefix's `wineserver` when the connection starts. A
  `wineprefix:` mapping applies to every program in the same prefix.
- **Loading a map makes matching strict for everything**, including games inside
  ExitLag's own prefix. Anything unmapped keeps its real identity and is not
  routed. Without this, any process could impersonate a game by putting the
  right string in its command line.

See `docs/process-identity-translation.md` and `backend/identity-map.example`.

## Security model

The backend runs as root, because NFQUEUE and nftables require it. Its control
socket is therefore treated as an attack surface:

- only **root or the account that owns the ExitLag process** may connect
- connections must additionally prove knowledge of a **per-session token**,
  generated fresh on every start, published `0600` to that user, compared in
  constant time, verified before any routing command is served, never logged,
  and removed on exit
- redirect targets are restricted to **loopback**; PID lookups are restricted to
  PIDs the backend itself reported
- all state lives in one dedicated `inet exitlag` nftables table, removed
  atomically on exit; a table it cannot prove it owns is never deleted

A process running as your user that can read your files can still impersonate
the shim. See `docs/security-review.md` and `docs/rpc-surface.md`.

## Known limitations

- ExitLag's **Redirection method must stay Automatic**; NDIS needs a Windows
  driver that does not exist here.
- **Route analysis protocol: prefer TCP.** ICMP works but many ISPs rate-limit
  it enough that ExitLag reports failure.
- Active **UDP rewriting is IPv4 only**.
- Whether ExitLag's UI *lists* an external process as a detected session is
  untested; routing works regardless.
- Not tested: physical link down/up, and sessions beyond about 25 minutes.

## Troubleshooting

Run `tools/exitlag-doctor.sh` first.

| Symptom | Likely cause |
|---|---|
| ExitLag crashes opening a settings page | crash guards missing, or a different Wine build — run `tools/check-exitlag-abi.sh` |
| Client runs, nothing is steered | backend not running, or started after the game connected |
| An external game is not routed | missing identity-map entry, or wrong source form — Wine/Proton need `wineprefix:` |
| Backend refuses to start | leftover table or lock from an unclean exit; the doctor says which |
| `REFUSED shim connection` | something other than your ExitLag tried to drive the backend |

Debug logging:

```sh
EXITLAG_NFAPI_TRACE=1 tools/run-exitlag-gameprefix.sh
```

Normal logs record startup, connections, routing decisions, identity
translation, warnings and cleanup. Both logs cap at 8 MB and keep one previous
generation. Account credentials are never logged.

## Tests

```sh
tests/run-all.sh unit          # no privileges, no ExitLag needed
sudo tests/run-all.sh all      # everything available here
```

Tests that need the official client **skip with a reason** rather than failing,
so a fresh checkout is not mistaken for a broken one. See `docs/testing.md` and
`docs/test-matrix.md`.

## Does this include the commercial NetFilter SDK?

No. The bridge supplies its own `nfapi.dll` compatibility implementation and a
presence-only `nfextlag.sys` stub. The official client still calls that interface,
but packet routing is performed by our native backend. Linux's open-source
nftables/NFQUEUE is separate from the commercial SDK. Users obtain the official
ExitLag installer themselves. See `THIRD_PARTY.md` for interface provenance and
runtime licensing.
