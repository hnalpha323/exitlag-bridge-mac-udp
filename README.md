# ExitLag Bridge for Mac and Linux

Use the official ExitLag Windows app on a Mac or Linux PC, and send your game or
Remote Desktop connection through it.

This version adds **Intel Mac support** and **Microsoft Remote Desktop** to
[Cheaux/exitlag-bridge](https://github.com/Cheaux/exitlag-bridge), which did the
original work.

> [!IMPORTANT]
> This is an unofficial, experimental project. It is not made, endorsed or
> supported by ExitLag. You need your own ExitLag account with an active
> subscription or trial. No ExitLag files are included here.

**Jump to:** [What works](#what-works) · [Install on a Mac](#install-on-a-mac) ·
[Use it with Remote Desktop](#use-it-with-remote-desktop) ·
[Fix a problem](#fix-a-problem) · [Linux](#linux) · [More guides](#more-guides)

## What works

| | Intel Mac | Apple Silicon Mac | Linux |
|---|---|---|---|
| Remote Desktop over TCP | ✅ Works through ExitLag | 🟡 Built, not tried live | — |
| Remote Desktop over UDP | ❌ Not proven | ❌ Not proven | — |
| World of Warcraft Classic Era | 🟡 Built, not tried live | ✅ Played | ✅ Played |
| World of Warcraft Forever | 🟡 Built, not tried live | 🟡 Partly works | 🟡 Partly works |

The WoW results come from the original project, some with older ExitLag versions.
[See every game and test](docs/compatibility.md#game-results-by-client-version).

**About UDP:** the bridge can capture UDP, but nobody has yet seen ExitLag carry a
real UDP session on a Mac. In our test, Windows reported that Microsoft's Mac app
did not offer UDP at all, so Remote Desktop used TCP.
[Read the details](docs/macos-udp-rdp.md#what-is-verified).

## How it works

```mermaid
flowchart LR
    A["Windows App<br/>or your game"] --> B["ExitLag Bridge<br/>on your computer"]
    B --> C["Official ExitLag app<br/>running in Wine"]
    C --> D["ExitLag's<br/>servers"]
    D --> E["Your PC or<br/>game server"]
```

ExitLag normally relies on a Windows driver to pick up your connections. The
bridge does that job on a Mac or Linux. The official app still handles your
sign-in, chooses the route and carries the traffic.

If ExitLag has no route for a connection, the bridge sends it the normal way.

## Install on a Mac

There is no ready-made Mac download, so you build the installer once on your own
Mac.

**You need:**

- macOS 15 or later, and an administrator password
- Python 3.10 or newer
- Apple's command line tools. Run `xcode-select --install` if you don't have them.
- On Apple Silicon only: Rosetta
- The official **ExitLag 5.25.0** Windows installer. The app links you to it.

### 1. Build the installer

Open Terminal and run these one at a time. The build can take a while.

```sh
git clone https://github.com/hnalpha323/exitlag-bridge-mac-udp.git ~/exitlag-bridge
```

```sh
cd ~/exitlag-bridge
```

```sh
python3 installers/build_runtime.py payloads --output installers/payloads
```

```sh
bash macos/app/build.sh
```

### 2. Install the bridge

```sh
open "macos/app/dist/ExitLag Mac Setup.pkg"
```

Follow the installer, then open **ExitLag Bridge** from Applications. The package
is not signed or notarized by Apple, so build it yourself instead of using a copy
from someone else.

### 3. Add ExitLag

1. Click **Download from ExitLag** and save the Windows `.exe` file.
2. Click **Choose installer…** and select that file.
3. In the ExitLag wizard, keep the folder as `C:\ExitLag` and untick
   **Launch ExitLag** at the end.
4. If you see the NDIS driver warning `0x80004001`, click **OK**. The bridge does
   that driver's job.
5. Sign in when the ExitLag dashboard opens.

To update later, run `git pull`, then repeat the two build commands and step 2.
Your sign-in and settings are kept.

## Use it with Remote Desktop

1. Close any open Remote Desktop session.
2. In the ExitLag dashboard, find **Remote Desktop** and apply its route. Pick a
   region close to the PC you are connecting to.
3. Connect in **Windows App** (formerly Microsoft Remote Desktop).
4. Click the bridge's icon in the menu bar and choose **Show routing status**. An
   active TCP connection there means ExitLag is carrying your session.

A connection that is already open can't be moved. After you change a route,
disconnect, wait about 10 seconds and reconnect.

**Is your PC on a port other than 3389?**
[Add your port](docs/macos-udp-rdp.md#use-another-port-or-application) first.

### See whether ExitLag helps

In **Show routing status**, turn on **Measure Remote Desktop latency**. It compares
your normal connection with ExitLag, side by side. It is off by default.

One evening test over a long-distance connection gave:

| | Normal | Through ExitLag |
|---|---|---|
| Latency | 287 ms | **242 ms** |
| Jitter (how much it varies) | about 86 ms | **about 12 ms** |
| Failed checks | 0 of 20 | 0 of 20 |

This is one person's result, so yours will differ. ExitLag also can't repair
packet loss between you and your internet provider.

## Fix a problem

| What you see | What to do |
|---|---|
| Remote Desktop still connects directly | Apply the route in ExitLag first, then disconnect and reconnect. |
| The status window shows no connection | Check your [port setting](docs/macos-udp-rdp.md#use-another-port-or-application), then quit and reopen the bridge. |
| The dashboard doesn't appear | Choose **Show ExitLag dashboard** in the menu bar. The first start can take a minute. |
| The dashboard is frozen | Choose **Restart unresponsive dashboard** in the menu bar if it is offered. |
| It lags or drops even with a route | Turn on the latency comparison. If both columns look bad, the cause is probably your own connection or the remote PC. |

For more detail, run this from the project folder:

```sh
python3 macos/doctor.py --routes
```

Still stuck? Read the [FAQ](docs/faq.md) or
[open an issue](https://github.com/hnalpha323/exitlag-bridge-mac-udp/issues).
Remove server addresses and account details before you post anything.

## Remove it from a Mac

Quit the bridge, then run **ExitLag Bridge Uninstall.pkg** from
`macos/app/dist/`. Your ExitLag settings stay on the Mac in case you reinstall.

## Linux

Linux support is the original project's work, and it has ready-made downloads.
Follow the [Linux guide](docs/linux.md), or the [Arch notes](docs/arch-linux.md)
for Arch and CachyOS. Those downloads don't include the Mac changes made here.

## Safety and privacy

- **Administrator access:** redirecting connections needs a small helper that runs
  as root. ExitLag itself runs as your normal user.
- **Your account:** you sign in inside the official app. The bridge does not log
  your password or the contents of your traffic.
- **Your subscription:** ExitLag's own sign-in and subscription checks stay in
  place.
- **Limits:** IPv4 only. IPv6 connections bypass ExitLag.

Read the [security review](docs/security-review.md) for the Linux design and the
[Mac technical guide](macos/README.md) for the Mac helper.

## More guides

| I want to… | Read |
|---|---|
| Set up Remote Desktop, ports or UDP | [Remote Desktop and UDP on macOS](docs/macos-udp-rdp.md) |
| Build or install in more detail | [Installer guide](installers/README.md) |
| Check a game | [Compatibility and evidence](docs/compatibility.md) |
| Understand the Mac changes | [Implementation notes](IMPLEMENTATION_NOTES.md) |
| Understand the design | [Architecture](docs/architecture.md) |
| Develop or test on Linux | [Linux developer setup](docs/linux-developer.md) |
| Contribute | [Contributing](CONTRIBUTING.md) |

## Credits and license

Built on [Cheaux/exitlag-bridge](https://github.com/Cheaux/exitlag-bridge). The
design, the Linux support and the WoW work are theirs. Report problems with the
Intel Mac or Remote Desktop additions here, not to them.

Licensed under [GPL-3.0-only](LICENSE), like the original. Some components have
their own terms, and the review of one interface's origin is still open. See
[third-party notices](THIRD_PARTY.md).
