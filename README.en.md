<p align="center"><img src="assets/logo/logo.svg" width="160" alt="culvert-vpn logo: a stone arch with water flowing through it"></p>

# culvert-vpn

[Türkçe](README.md) (the full documentation)

A small encrypted UDP tunnel between two or more of your devices, in Rust. It speaks the WireGuard protocol.

> **This is a learning project. Do not use it for traffic that matters.** The way this program uses encryption has not been independently audited. Use WireGuard or Tailscale for real traffic.

No cryptography is written here. Cloudflare's [`boringtun`](https://github.com/cloudflare/boringtun) library handles the protocol.

## What it does

- Creates configs and keys for a whole network, and adds devices later.
- Drops packets from source addresses that a device may not use, and rejects replays.
- Follows devices that change their address, and reconnects at once after sleep.
- Accepts host names, preshared keys, and IPv4 and IPv6 inside the tunnel.
- Reads a changed config while running. A broken config changes nothing.
- Shows a live status screen, and explains why a tunnel does not work.
- Imports and exports WireGuard configs, also as a QR code picture for phones.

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

Installers are on [the page of the latest release](https://github.com/0furkancolak/culvert-vpn/releases/latest): `-setup.exe` for Windows, `.deb` for Debian and Ubuntu. The Windows file is not signed, so Windows warns when it is opened.

> **A tunnel cannot be opened on Windows yet.** Creating keys and configs, checking them, and converting to and from WireGuard configs with QR codes work. `run`, `down`, `reload`, `status` and `ping` say so and fail. The configs can be used on a Linux or macOS device, or in the WireGuard app after `export`.

Linux needs the `ip` command. macOS has everything it needs.

**From a package:** published versions are on the [Releases](https://github.com/0furkancolak/culvert-vpn/releases) page, for Linux (x86_64), macOS (Apple Silicon and Intel) and Windows (x86_64).

```sh
sha256sum --check --ignore-missing SHA256SUMS    # on macOS: shasum -a 256 --check --ignore-missing SHA256SUMS
tar -xzf culvert-vpn-0.2.0-x86_64-unknown-linux-gnu.tar.gz
sudo install culvert-vpn-0.2.0-x86_64-unknown-linux-gnu/culvert-vpn /usr/local/bin/
```

On macOS, open the `.zip` with Finder or `unzip`. A new Mac may not have `/usr/local/bin`, `sudo mkdir -p /usr/local/bin` creates it.

The Mac package is signed and approved by Apple. The Windows package is not signed, so Windows may warn when a copy downloaded by hand is opened.

**From source,** with a current stable Rust:

```sh
git clone https://github.com/0furkancolak/culvert-vpn.git
cd culvert-vpn
cargo build --release
sudo install target/release/culvert-vpn /usr/local/bin/
```

## Examples

Create a network of two devices. The first one must be reachable at the given address:

```sh
sudo culvert-vpn init vpn vpn.example.com:51820
sudo culvert-vpn run vpn/first/culvert.toml       # on the first device
```

Copy the folder `vpn/second` to the other device in a secure way, delete it on the first one, and run there:

```sh
sudo culvert-vpn run second/culvert.toml
sudo culvert-vpn ping first                       # in another terminal
```

More commands:

```sh
sudo culvert-vpn status --watch
sudo culvert-vpn doctor second/culvert.toml
sudo culvert-vpn add-device vpn/first/culvert.toml vpn/phone vpn.example.com:51820
sudo culvert-vpn reload
sudo culvert-vpn export vpn/phone/culvert.toml phone.svg --qr
culvert-vpn --help
```

The exported file and the QR code contain the private key. They are written to a new file that only its owner can read (on Windows also the administrators and the system), never to the screen.

## Limits

- **The real tunnel interface (`utun`) was never opened on macOS**, so it is not known whether the tunnel carries traffic there. Only what needs no root was tried, on macOS 27.3, Apple M4: the tests (with the handshake and packets over local UDP), the key and config commands, the error without root, `doctor` without a running tunnel, reading the routes, and shell completion.
- Not tried between two real devices, behind NAT or over the internet. The tests with real interfaces ran between network namespaces on one Linux machine. IPv6 inside the tunnel was tried by hand in a Linux virtual machine.
- The Intel half of the Mac package was tried with Rosetta, not on a real Intel Mac.
- No NAT hole punching and no relay: at least one device must be reachable from the others. Further devices talk to each other through the first one, which must forward packets.
- Sending all traffic through the tunnel (`0.0.0.0/0`) is not supported.
- A more specific route of the system wins over the tunnel. The program warns about it, but that traffic **leaves unencrypted**.
- `reload` changes only the `[[peer]]` sections.
- Packets are handled by one thread, about 1 Gbit/s in a test on one machine.
- **No tunnel on Windows.** It needs the Wintun driver (`wintun.dll`) and administrator rights, and neither is part of the program yet. `run`, `down`, `reload`, `status`, `ping` and `--log-file` cannot be used there, `doctor` reports it as a problem and makes its other checks, and `launchd` is refused because it belongs to macOS.
- On Windows the tests run on a Windows Server 2022 machine of GitHub, but nobody has used the program by hand. Measuring the MTU and shell completion were not tried there, and the MTU is not measured for IPv6.
- On Windows a key must be on a disk that stores permissions, such as NTFS. On others, such as exFAT, it counts as open to everybody and is refused.

The [Turkish README](README.md) has the settings, the measurements and the complete list.

## License

[Apache-2.0](LICENSE). The licenses of the libraries are in [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt). Report security problems as described in [SECURITY.md](SECURITY.md).

WireGuard is a registered trademark of Jason A. Donenfeld. This project is not affiliated with WireGuard, Tailscale or Cloudflare.
