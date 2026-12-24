# culvert-vpn

İki cihaz arasında şifreli tünel kurar (küçük Tailscale).

## Requirements

- Two peers connected by a UDP tunnel through a TUN interface, configured by a TOML file with peer public keys, addresses and allowed IPs.
- Use an audited implementation for the cryptography: `boringtun` (WireGuard protocol) or `snow` (Noise). Do not write cryptographic primitives. Say in the README whether it interoperates with WireGuard.
- Commands: generate a key pair (private key file mode 0600), run a peer.
- Drop packets whose source address is not allowed for that peer; reject replays; handle peers that roam to a new address.
- Keep the TUN device behind a small trait so the tunnel is tested over loopback UDP without root. Test a real TUN only if the environment allows it, and state clearly what was not tested, macOS `utun` included.
- The README says this is a learning project and not for protecting real traffic.

## Done

Every check in `CLAUDE.md` passes, the program was run and its output seen, the README is complete, and a pull request to `main` is open with its CI green.
