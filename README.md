# nb: a NetBird client for Termux, in Rust

Two unofficial Rust programs for reaching a NetBird network from Android:

- `nb-daemon` logs in, keeps the encrypted tunnels to your peers, and offers a SOCKS5 proxy.
  That needs no root. On a rooted device, [tun mode](#tun-mode-every-app-needs-root) gives
  every app access instead.
- `nb` controls the daemon. It also works with the official Go daemon.

This is not a NetBird project and is not endorsed by NetBird.

## Why

I needed the NetBird client in Termux on a very cheap Android tablet with only 2 GB of RAM.
The official Go daemon runs there, but it needs `proot` and about 64 MB of memory, which is a
lot on such a device. This one needs about 3.5 MB.

Measured on that tablet, connected:

| Memory | Go (official 0.85.2) | Rust (`nb-daemon` 0.4.0) |
| --- | --- | --- |
| Daemon process | 55.3 MB | **3.5 MB** |
| Peak since start | 55.3 MB | **3.6 MB** |
| Helpers it needs | proot 3.9 MB + bash launcher 4.8 MB | none |
| **Total running** | **~64 MB** | **~3.5 MB** |
| Threads | 16 | 3 |
| Binary on disk | 41.8 MB | 3.6 MB |
| One `status -d` call | 38.6 MB (official CLI) | 7.5 MB (`nb`) |

| CPU and speed | Go 0.85.2 (with proot and bash) | Rust (`nb-daemon` 0.4.0) |
| --- | --- | --- |
| Idle for 120 s | 4.43% of one core | **0.39%** of one core |
| Download of 20 MB through the proxy | **1.37–1.39 MB/s**, one run 0.79 | 0.07 MB/s in 5 of 6 runs |
| CPU per MB downloaded | 0.54–0.88 CPU-seconds | 0.51–1.02 CPU-seconds |
| Memory during the download | 94 MB | **3.7 MB** |

The Go daemon was only about 30 seconds old when its idle use was measured, so part of that
may be startup work.

### Known problem: slow downloads

As the table shows, **downloads into the tablet are about 20 times slower than with the
official daemon**. The first download ran at 1.18 MB/s, the later ones at about 0.07 MB/s, over
the same relay that Go used at full speed. The cause is not known yet; the way the daemon
receives TCP data is the suspect. Until that is fixed, this suits SSH, small pages and API
calls, not large files. Tun mode leaves TCP to Android's kernel and is much faster: on the same
tablet about 0.7 MB/s through a relay, and 2.1 to 2.8 MB/s over a direct connection, which is as
fast as its Wi-Fi gets without NetBird.

## Installing

Android gives Termux no TUN device, so without root this does **not** put the whole tablet on
NetBird. Programs reach the NetBird network through a proxy on `127.0.0.1:1080`. For a
system-wide VPN without root, use the official NetBird Android app.

It works with NetBird Cloud or a self-hosted server, and was tested with server and peer
version 0.85.2. Use Termux from F-Droid or GitHub, and run in it:

```sh
curl -LO https://github.com/amryyahya/netbird-cli-rs/releases/latest/download/nb-termux.tar.gz
tar -xzf nb-termux.tar.gz
bash nb-termux/install.sh       # picks 64-bit or 32-bit ARM by itself
netbird-termux                  # runs the daemon; keep this session open
```

In a second Termux session:

```sh
nb up                                          # SSO login
nb up --setup-key-file key.txt                 # or a setup key
nb up -m https://netbird.example.com           # or your own server
nb status --detail
curl --proxy socks5h://127.0.0.1:1080 http://my-server.netbird.cloud/
ssh -o ProxyCommand='nc -X 5 -x 127.0.0.1:1080 %h %p' user@100.64.0.10   # pkg install netcat-openbsd
nb down
```

### Reaching the tablet from other peers

Peers can ping the tablet and connect to any TCP server that runs on it, for example
`http://<tablet address>:8080/`. `nb status -4` shows the address. For SSH, in Termux:

```sh
pkg install openssh
passwd                          # the password for logging in; or set up keys
sshd -o ListenAddress=127.0.0.1 # reachable through NetBird, but not from the local Wi-Fi
```

Then on another peer: `ssh <tablet address>`. Port 22 leads to Termux's own 8022, and any user
name does.

- **This includes servers that listen on "localhost" only**, of Termux and of other apps, which
  the official client would not expose.
- The access policies in your NetBird dashboard decide which peers get through, and to which
  ports. The default policy allows everything between your peers.
- The port of the proxy is never reachable, nor are ports from 61000.
- `nb down`, then `nb up --block-inbound` turns all of this off, and `--block-inbound=false`
  turns it on again.

If Android kills the daemon, exclude Termux from battery optimization.

## Direct connections

Since 0.6.0 the daemon connects to peers directly where the networks allow it, in both modes, as
the official client does. Each connection starts through a NetBird relay and moves to the direct
path once one is found, usually within a few seconds. If that path breaks, traffic returns to
the relay after about 8 seconds; open connections survive this. `nb status -d` shows `P2P` or
`Relayed` for each peer.

- **It stays relayed** where a direct path cannot be found: behind some strict routers, on some
  mobile networks, on Wi-Fi that keeps its devices apart, and where UDP is blocked. The daemon
  tries again after 5 seconds, then ever more rarely, up to once an hour, and at once when the
  network changes in tun mode.
- **Your peers learn the local and public IP address** of the device, and the STUN servers named
  by your NetBird server see the public one.
- **It keeps the network a little busier**: a direct path is checked every few seconds. On the
  tablet above, idle CPU use with two peers was 0.53% of one core, and 0.47% with 0.5.0.
- `nb down`, then `nb up --force-relay` uses relays only, and `--force-relay=false` allows direct
  connections again. `NB_FORCE_RELAY=true netbird-termux` does it for one run of the daemon.
- It uses UDP port 51820, or a free one if that is taken. IPv4 only, no TURN servers, and no
  port mapping on the router.

## Tun mode: every app, needs root

On a rooted device the daemon can create a network interface, `nb0`. Then every app reaches your
peers by their NetBird address, with TCP, UDP and ping, and without proxy settings:

```sh
NB_MODE=tun netbird-termux      # asks for root through su; Ctrl-C stops it
nb up                           # in a second session, as before
nb status                       # shows "Mode: tun" and "Interface: nb0"
netbird-termux stop             # stops a daemon whose terminal is gone
```

Login, profiles and settings are shared with the proxy mode, so you can switch between the two
by restarting the daemon. If the interface cannot be set up, the daemon stops with an error and
does not fall back to the proxy.

**What is different from the proxy mode:**

- **Peers reach only servers that listen on all addresses** (`0.0.0.0`) or on the NetBird address.
  The proxy mode also exposes servers on `127.0.0.1`; tun mode does not.
- **Port 22 no longer leads to 8022.** Run `sshd` without the `ListenAddress` option above and use
  `ssh -p 8022 <tablet address>`. It is then open to your local network too.
- **There is no SOCKS5 proxy**, and `NB_SOCKS5_LISTENER_PORT` has no effect.
- **Addresses only, no peer names**: the DNS settings of Android stay as they are.
- **No networks behind other peers and no exit nodes**, only the peers themselves.

**What it changes on the device:** the interface, one routing table (900) and one routing rule
for the NetBird range, placed before Android's own rules. The default route and Android's rules are
not touched. If something removes the rule, it comes back within a second or so, more slowly if
that happens again and again. Everything is removed when the daemon stops. After `kill -9` only the
rule is left, which does nothing on its own and is cleaned up at the next start.

**Security:** the daemon starts as root, opens the TUN device, and then continues as Termux's own
user with a single privilege, managing network interfaces. Your files stay yours. Peers get in only
as far as the access policies in your NetBird dashboard allow, for TCP, UDP and ping; anything else
is dropped, except answers to connections that apps on the device opened.

Things to know:

- The rule comes before that of another active VPN app, for the NetBird range only.
- NetBird ranges lie in `100.64.0.0/10`, which some mobile carriers use too. If something of your
  carrier lies in your NetBird range, it cannot be reached while connected.
- Needs kernel 4.18 or newer.

`nb-tun-check <peer address> [TCP port] [UDP echo port]` tests all this on your device, step by
step. It needs `pkg install socat curl`.

## Updating, and going back

Stop the daemon first (Ctrl-C), then install the new version as above. The previous version, 0.5.0,
reads the same settings, and always uses relays:

```sh
netbird-termux stop
cd ~ && rm -rf nb-termux nb-termux-0.5.0.tar.gz
curl -L -o nb-termux-0.5.0.tar.gz https://github.com/amryyahya/netbird-cli-rs/releases/download/v0.5.0/nb-termux.tar.gz
tar -xzf nb-termux-0.5.0.tar.gz && bash nb-termux/install.sh
netbird-termux                  # with NB_MODE=tun in front, if you use tun mode
```

## What the daemon does and does not do

It reaches peers by address or name, routed networks, domain routes, and exit nodes, and it
uses the name servers configured in NetBird. After a restart it reconnects by itself.

This is about the proxy mode; [tun mode](#tun-mode-every-app-needs-root) differs as listed there.

- **TCP only**, through the proxy. No UDP, and no ping from the tablet to others.
- **Incoming: only TCP and ping**, as described above.
- **Directly to peers where possible**, otherwise through a NetBird relay; see
  [Direct connections](#direct-connections). Traffic is encrypted end to end either way.
- **IPv4 only** inside the NetBird network.
- Peers that insist on Rosenpass or ML-KEM (post-quantum) keys cannot be reached.
- No NetBird SSH server; Termux's is used instead. No port forwarding, and no posture checks
  that need extra information.
- **The proxy has no password.** Any app on the tablet can use it while the daemon is
  connected.

Exit nodes start out unselected; `nb networks list` shows them and `nb networks select`
turns one on. Settings the daemon cannot honour are refused, not ignored.

The device registers as a new peer. An identity from the official daemon is not reused.

| Variable | Default |
| --- | --- |
| `NB_MODE` | `netstack`, the proxy; or `tun` |
| `NB_SOCKS5_LISTENER_PORT` | `1080` |
| `NB_FORCE_RELAY` | `false`; `true` never connects to peers directly |
| `NB_DAEMON_ADDR` | `unix://$PREFIX/var/run/netbird.sock` |
| `NB_STATE_DIR` | `$PREFIX/var/lib/netbird`; holds the private keys, readable only by you |
| `NB_LOG_LEVEL` | `info`; `debug` also logs peer names and addresses |
| `SSL_CERT_FILE` | Mozilla's certificate authorities, built in |

## Commands

`up`, `down`, `status`, `login`, `logout`, `networks`, `profile`, `version`. Run
`nb <command> --help` for flags. Not included: `ssh`, `debug`, `expose`, `service`,
`posture`, `kubernetes`, YAML and table output, status filters, and anonymization.

Differences from the official CLI:

- Flags override `NB_*` environment variables; officially it is the other way around.
- `status --json` uses the official field names, but unset times are `null` and empty
  fields are printed instead of omitted.
- The active profile always comes from the daemon.

## Building

`./build-termux.sh` needs only podman (or `ENGINE=docker`). It writes `dist/nb-termux.tar.gz`. The files in `proto/` are copies
from NetBird, under the license in `proto/LICENSE`. `vendor/smoltcp` is a patched copy of the TCP
stack; `vendor/smoltcp/PATCH.md` says why.
