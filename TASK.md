# culvert-vpn

İki cihaz arasında şifreli tünel kurar (küçük Tailscale).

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
- Config files written for earlier versions keep working.
- The README says this is a learning project and not for protecting real traffic.

## Done

Every check in `CLAUDE.md` passes, the program was run and its output seen, the README is complete, and a pull request to `main` is open with its CI green.
