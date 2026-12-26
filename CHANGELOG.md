# Changelog

## 0.2.0

- The licence is Apache-2.0 instead of MIT
- A setup program for Windows and a `.deb` package for Debian and Ubuntu
- The Mac package also runs on Macs with an Intel processor.
- Package for Windows (x86_64) for keys, configs and QR codes. It cannot open a tunnel yet.
- Installation with Homebrew and Scoop.

## 0.1.0

First version.

- Encrypted UDP tunnel between two or more devices, with the WireGuard protocol from `boringtun`.
- `init` and `add-device` create configs and keys, `check` validates them.
- `run` in the foreground or background, `reload` and `down` for a running tunnel.
- `status` as text, JSON or a live screen, `ping`, and `doctor` to find out why a tunnel does not work.
- `import` and `export` of WireGuard configs, with a QR code picture for phones.
- `hosts`, `launchd` and `completions` print text for use elsewhere.
- Host names as endpoints, preshared keys, IPv6 inside the tunnel, and a warning about routes that bypass the tunnel.
- The real tunnel interface was never opened on macOS so far, see the limits in the README.
