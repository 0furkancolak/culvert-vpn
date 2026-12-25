# culvert-vpn

İki veya daha çok cihaz arasında şifreli tünel kurar (küçük Tailscale).

## Requirements

- Two peers connected by a UDP tunnel through a TUN interface, configured by a TOML file with peer public keys, addresses and allowed IPs.
- Use an audited implementation for the cryptography: `boringtun` (WireGuard protocol) or `snow` (Noise). Do not write cryptographic primitives. Say in the README whether it interoperates with WireGuard.
- Commands: generate a key pair (private key file mode 0600), run a peer.
- Drop packets whose source address is not allowed for that peer; reject replays; handle peers that roam to a new address.
- Keep the TUN device behind a small trait so the tunnel is tested over loopback UDP without root. Test a real TUN only if the environment allows it, and state clearly what was not tested, macOS `utun` included.
- Command `status [interface] [--json]`: peers, last handshake, sent and received bytes and current address of every running tunnel, over a local socket that only root or the owner can open. The private key is never shown.
- `endpoint` accepts a host name. It is looked up at start and again when the connection is lost, without blocking the packet loop. If it cannot be resolved, a clear warning is logged and the lookup is retried.
- Commands `check <config>` (validates without opening an interface) and `init <folder> <host:port>` (example configs for two devices, says which part to copy to the other one, never prints a private key).
- Notice that the device slept by the jump of the clock and connect again at once, tested with a fake clock.
- Inside the tunnel an interface can have one IPv4 and one IPv6 address.
- More than two devices: `init --devices N`, and `add-device` for an existing network, which shows the lines to add to the existing config. The network can be chosen (`--network`, `--ipv6`), and one that this device already uses is noticed.
- The config is read again on SIGHUP or `reload`. A broken config changes nothing, and unchanged peers keep their session.
- Preshared keys, read from a file with mode 0600, through the support in `boringtun`.
- `import` and `export` in the WireGuard format. Exported private keys, the QR code included, only go to a new file with mode 0600, never to the screen.
- `status --watch` shows a live `ratatui` screen with device, last handshake, current rate and latency.
- Devices can have a name (`name`), which the output uses.
- `ping <device>`, and `doctor <config>` which explains problems with keys, clock, port, interface, routes, reachability, mtu and handshake.
- Routes of other interfaces inside an allowed network are noticed at start and while running.
- `run --background --log-file`, `down`, and `launchd`, which prints a service description and installs nothing.
- `hosts` prints lines for `/etc/hosts` and does not change the file. `completions` prints shell completions.
- A restarted device calls peers back at their last known address, within the WireGuard protocol.
- The speed is measured, and changes for speed are backed by measurements.
- Ready to publish, but not published: licence, packages from `packaging/package.sh`, an original logo, a Turkish and a short English README, a changelog, and no personal paths or real keys in the files.
- Not in scope: sending all traffic through the tunnel, NAT hole punching and relay servers.
- Config files written for earlier versions keep working.
- The README says this is a learning project and not for protecting real traffic.

## Done

Every check in `CLAUDE.md` passes, the program was run and its output seen, the README is complete, and a pull request to `main` is open with its CI green.
