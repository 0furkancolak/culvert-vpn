<div align="center">

<img src="assets/logo/logo.svg" width="112" alt="Culvert VPN logo">

<h1>Culvert VPN</h1>

A small VPN to learn from: it builds an encrypted tunnel between your devices and speaks the WireGuard protocol.

[Website](https://culvert-vpn.nafru.com/en/) | [Download](https://github.com/0furkancolak/culvert-vpn/releases/latest) | [Sponsor](https://github.com/sponsors/nafrucom)

English | [Türkçe](README.tr.md) | [Deutsch](README.de.md)

[![Latest release](https://img.shields.io/github/v/release/0furkancolak/culvert-vpn)](https://github.com/0furkancolak/culvert-vpn/releases/latest)
[![CI status](https://github.com/0furkancolak/culvert-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/0furkancolak/culvert-vpn/actions/workflows/ci.yml)
[![Licence: Apache-2.0](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

</div>

![Terminal output of Culvert VPN: init creates configs and keys for two devices, check shows the addresses and the peer](docs/ekran.png)

> **This is a learning project and not suitable for protecting real traffic.** The way it uses encryption has not passed an independent security audit. For traffic that matters, use WireGuard or Tailscale.
>
> **It cannot open a tunnel on Windows yet**, and on macOS a real tunnel was never tried.

## Why

You install a VPN to reach the computer at home and it works, but you never see what goes on inside. When it does not work, the reason is hard to find: a wrong key, a route, a firewall?

Culvert VPN is a small Rust program that you can read and try out. The cryptography is not ours: Cloudflare's [boringtun](https://github.com/cloudflare/boringtun) library handles the WireGuard protocol, and the rest of the tunnel is in this repository. When a connection fails, the `doctor` command says in plain words where the problem is.

## Features

- **One command creates the network.** `init` writes configs and keys for two or more devices, and `add-device` adds another one later.
- **Traffic is checked in both directions.** Source addresses that a device may not use, repeated packets and repeated handshakes are dropped.
- **It follows a device that changes its address**, for example from Wi-Fi to a mobile network, and connects again after sleep.
- **`doctor` looks for the cause of a problem**: clock, config, key permissions, port, routes, packet size and handshake.
- **A live screen** shows devices, speed, latency and the last handshake.
- **WireGuard configs can be imported and exported**, also as a QR code picture for the phone app.
- **Private keys never appear on the screen.** They go into files that only their owner can read (on Windows also administrators and the system).

## Install

**macOS and Linux**, with [Homebrew](https://brew.sh). The Mac package runs on Apple Silicon and Intel:

```sh
brew install 0furkancolak/tap/culvert-vpn
```

**Windows**, with [Scoop](https://scoop.sh):

```powershell
scoop bucket add 0furkancolak https://github.com/0furkancolak/scoop-bucket
scoop install culvert-vpn
```

**Installers and archives** are on the [page of the latest release](https://github.com/0furkancolak/culvert-vpn/releases/latest):

| System | File |
| --- | --- |
| Windows (x86_64) | `-setup.exe` or `.zip` |
| Debian and Ubuntu (x86_64) | `.deb` |
| Other Linux systems (x86_64, glibc 2.35 or newer) | `.tar.gz` |
| macOS (Apple Silicon and Intel) | `.zip` |

The Mac package is signed and approved by Apple. The Windows files are not signed, so Windows warns when you open a copy that you downloaded by hand. `SHA256SUMS` on the same page lets you check a download.

Linux needs the `ip` command. On Windows only keys, configs, the config check, the WireGuard conversion and the QR code work.

**From source**, with the current stable Rust:

```sh
git clone https://github.com/0furkancolak/culvert-vpn
cd culvert-vpn
cargo build --release
sudo install target/release/culvert-vpn /usr/local/bin/
```

## Quick start

Create a network of two devices on the first one, and start it there. It has to be reachable from the other device at the given address and UDP port:

```sh
sudo culvert-vpn init vpn vpn.example.com:51820
sudo culvert-vpn run vpn/first/culvert.toml
```

Copy the folder `vpn/second` to the other device in a secure way, such as `scp`, and delete it on the first one. It holds a private key. Then, on the second device:

```sh
sudo culvert-vpn run second/culvert.toml
sudo culvert-vpn ping first                       # in another terminal
```

Look at the running tunnel, find a problem, or stop it:

```sh
sudo culvert-vpn status --watch                   # live screen, q closes it
sudo culvert-vpn doctor second/culvert.toml       # looks for the reason of a problem
sudo culvert-vpn down                             # stops the tunnel
```

## Limits

- **Not audited.** Do not use it for traffic that matters.
- **No tunnel on Windows.** The Wintun driver it needs is not part of the program yet, so `run`, `down`, `reload`, `status` and `ping` only report this.
- **The real tunnel interface was never opened on macOS**, so it is not known whether traffic flows there.
- **A more specific route of the system wins over the tunnel, and that traffic leaves unencrypted.** The program warns about such a route but does not stop the traffic.
- It was not tried between two real devices, behind NAT or over the internet. The trials with real interfaces ran on one Linux machine.
- There is no NAT hole punching and no relay. At least one device must be reachable from the others.
- Sending all traffic through the tunnel (`0.0.0.0/0`) is not supported.
- WireGuard compatibility was tried with `wireguard-go`, not with the Linux kernel or the official apps.

The [full list](docs/usage.md#limits) also says what was tried and how.

## Documentation

- [Usage reference](docs/usage.md): all commands and settings, manual setup, how it works, speed and tests
- [CHANGELOG.md](CHANGELOG.md): what changed in each version

## Contributing

Found a bug or missing something? Open an [issue](https://github.com/0furkancolak/culvert-vpn/issues). For a pull request, run the tests first:

```sh
cargo test
```

Please do not report a security problem in a public issue. [SECURITY.md](SECURITY.md) describes the private way. For anything else, there is the [Nafru contact page](https://nafru.com/en/contact).

## Support

Culvert VPN is free, and every feature stays free whether or not you support it. If it is useful to you, you can support the work through [GitHub Sponsors](https://github.com/sponsors/nafrucom).

## Licence

[Apache-2.0](LICENSE). The licences of the libraries inside the program are in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt).

WireGuard is a registered trademark of Jason A. Donenfeld. This project is not affiliated with WireGuard, Tailscale or Cloudflare.
