# Culvert VPN: usage reference

[Back to the README](../README.md) | [Türkçe](usage.tr.md)

> **This is a learning project and not suitable for protecting real traffic.** The way the program uses encryption has not passed an independent security audit, so do not use it for traffic that matters. For real use, choose WireGuard or Tailscale.

**Is it compatible with WireGuard?** Yes, it speaks the same protocol, and its key format is the same as that of `wg`. With `wireguard-go`, ping in both directions, a TCP transfer of 50 MB, key renewal during a connection of 2.5 minutes and a change of address were tried on Linux. When the side with the new address was culvert-vpn, no interruption was seen. When it was `wireguard-go`, the connection was down for about 15 seconds, until that side started to send packets from its new address. It was not tried with the WireGuard of the Linux kernel or the official apps. The format of the config file is different, `import` and `export` convert between the two. An exported config was tried with `wireguard-go`, together with a preshared key.

## Packages and source

Installation with Homebrew, Scoop or an installer is described in the [README](../README.md#install).

> **A tunnel cannot be opened on Windows yet.** Creating keys and configs, checking a config, converting to the WireGuard format and the QR code work. `run`, `down`, `reload`, `status` and `ping` say so and fail. The config can be used on a Linux or macOS device, or with the WireGuard app after `export`.

Linux needs the `ip` command. On macOS, `ifconfig` and `route` come with the system.

**From an archive:** published versions are on the [Releases](https://github.com/0furkancolak/culvert-vpn/releases) page. The Linux package (x86_64) is a `.tar.gz`, the packages for macOS (Apple Silicon and Intel) and Windows (x86_64) are `.zip` files. The download can be compared with the `SHA256SUMS` file next to it:

```sh
sha256sum --check --ignore-missing SHA256SUMS    # on macOS: shasum -a 256 --check --ignore-missing SHA256SUMS
tar -xzf culvert-vpn-*-x86_64-unknown-linux-gnu.tar.gz
sudo install culvert-vpn-*-x86_64-unknown-linux-gnu/culvert-vpn /usr/local/bin/
```

On macOS, Finder or `unzip` opens the `.zip` package. A new Mac may not have the folder `/usr/local/bin`, `sudo mkdir -p /usr/local/bin` creates it.

The Mac package is signed and approved by Apple. The Windows package is not signed, so Windows may warn when a copy downloaded by hand is opened.

**From source:** you need the current stable Rust.

```sh
git clone https://github.com/0furkancolak/culvert-vpn.git
cd culvert-vpn
cargo build --release
sudo install target/release/culvert-vpn /usr/local/bin/
```

## Running

The shortest way is to create the configs of two devices together. The command takes the name of a new folder and the address under which the first device can be reached from outside:

```console
$ sudo culvert-vpn init vpn vpn.example.com:51820
Created configs and keys for 2 devices.

First device, reached at vpn.example.com:51820:
  sudo culvert-vpn run vpn/first/culvert.toml
  UDP port 51820 must be open to the other devices.

Device second:
  COPY THIS FOLDER TO IT: vpn/second
  It holds that device's private key, so use a secure way such as scp,
  and delete it here afterwards. Nothing else needs to be copied.
  Then run there: sudo culvert-vpn run second/culvert.toml
```

Private keys are not printed, and only their owner can enter the folders. The config listens on `0.0.0.0`, which means on all network interfaces. If a private key must never leave its device, use the [manual setup](#manual-setup) below.

A config can be checked without opening an interface. Host names are not resolved during this check:

```console
$ sudo culvert-vpn check vpn/first/culvert.toml
vpn/first/culvert.toml is valid
  addresses: 10.77.0.1/24
  listen: 0.0.0.0:51820
  public key: zW1d...
  peer second q3Vv...
    allowed IPs: 10.77.0.2/32
    endpoint: none, waits for the peer
```

Start it on both devices and stop it with Ctrl+C:

```console
$ sudo culvert-vpn run vpn/first/culvert.toml
interface culvert0 is up with address 10.77.0.1/24
listening on 0.0.0.0:51820, press Ctrl+C to stop
peer second connected
^Cstopped
```

While the tunnel is open, `sudo culvert-vpn ping first` on the second device tries it.

### More than two devices

`init --devices 5` creates five devices. All others connect to the first one. To let them reach each other through it, packet forwarding has to be on at the first device. The command prints the `sysctl` line for that.

To add a device to a running setup, on the first device:

```console
$ sudo culvert-vpn add-device vpn/first/culvert.toml vpn/phone vpn.example.com:51820
...
ADD THIS TO vpn/first/culvert.toml ON THIS DEVICE, then run: sudo culvert-vpn reload

[[peer]]
name = "phone"
public_key = "..."
allowed_ips = ["10.77.0.3/32"]
```

The name of the folder becomes the name of the device, and a free address is chosen. The existing config file is not changed.

`--network 10.80.0.0/24` chooses the network of the tunnel (repeat it for an IPv6 network), and `--ipv6` adds a random private IPv6 network. Without a choice, `10.77.0.0/24` is used, or the next free network if this device already has that one.

### A running tunnel

| Command | What it does |
| --- | --- |
| `run config.toml --background --log-file vpn.log` | Starts the tunnel in the background. When the log file reaches 5 MB, it is kept as `vpn.log.1` |
| `down [interface]` | Stops the tunnel |
| `reload [interface]` | Reads the config again (`SIGHUP` does the same). If the config is broken nothing changes, and unchanged devices stay connected. The `[interface]` section needs a restart |
| `status [interface]` | Prints the state. `--json` is for programs, `--watch` opens a live screen |
| `ping device` | Pings a device by its name |
| `doctor config.toml` | Looks for the reason why a tunnel does not work |

The name of the interface is needed only when several tunnels are running.

```console
$ sudo culvert-vpn status
interface culvert0
  addresses: 10.77.0.1/24
  public key: zW1d...
  listening on: 0.0.0.0:51820
  dropped packets: 0

  peer second q3Vv...
    endpoint: 198.51.100.7:40859
    allowed IPs: 10.77.0.2/32
    last handshake: 24 s ago, answered in 12 ms
    traffic: 5.0 KiB sent, 4.8 KiB received
```

`status --watch` refreshes the devices, the last handshake, the current speed and the latency every second, `q` closes it. The latency is the response time of the last handshake and appears only on the side that started the handshake.

Without a tunnel, the text output is an error and the JSON output is `[]`. The information comes from a local socket under `/var/run/culvert-vpn`. The folder has the permissions `0700` and the socket `0600`. The private key is not part of this information.

`doctor` checks the clock, the config, the permissions of the keys, the port, the routes, whether the other address can be reached, the largest packet size of the path and the handshake:

```console
$ sudo culvert-vpn doctor second/culvert.toml
[ ok ] the clock is plausible
[ ok ] the config is valid and only its owner can read the keys
[ ok ] the tunnel runs on interface culvert0
[ ok ] all routes lead into the tunnel
[FAIL] first: nothing listens on 192.0.2.1:51820, start culvert-vpn there or correct the port
[FAIL] first: the way there carries packets of 1400 bytes, set mtu = 1340 on both devices or large transfers will hang
[FAIL] first: no handshake with 192.0.2.1:51820, check that culvert-vpn runs there, ...
error: problems found: 3
```

The check sends a packet of one byte to the other address. The other side counts it as an invalid packet.

### WireGuard configs and phones

```sh
sudo culvert-vpn import wg0.conf home            # creates the folder home/
sudo culvert-vpn export vpn/phone/culvert.toml phone.conf
sudo culvert-vpn export vpn/phone/culvert.toml phone.svg --qr
```

The exported file contains the private key. It is never printed, but saved to a new file with the permissions `0600`. The QR code is not printed either, but written to an SVG picture. Delete it after the WireGuard app on the phone has scanned it. During an import, the names of lines without a counterpart (such as `DNS` and `PostUp`) are printed.

### Helper output

These commands only print something and change nothing on the system:

- `hosts config.toml`: lines for `/etc/hosts` with the device names (on Windows `%SystemRoot%\System32\drivers\etc\hosts`).
- `launchd config.toml`: the definition of a macOS service that starts with the system. The installation commands are at the top of the output.
- `completions bash|zsh|fish`: shell completion. For bash use `eval "$(culvert-vpn completions bash)"`, for zsh `source <(culvert-vpn completions zsh)` after the call of `compinit`. The bash 3.2 of macOS does not load the completion if the bash example is written as `source <(...)`.

### Manual setup

Create a key on each of the two devices. The command prints the public key that the other side needs:

```sh
sudo culvert-vpn genkey private.key
```

The program runs as root to open the interface, so root also creates the key. `sudo culvert-vpn pubkey private.key` shows the public key later.

First device (with the address `192.0.2.1`), `peer.toml`:

```toml
[interface]
private_key_file = "private.key"
address = "10.7.0.1/24"
listen = "192.0.2.1:51820"

[[peer]]
public_key = "PUBLIC_KEY_OF_THE_SECOND_DEVICE"
allowed_ips = ["10.7.0.2/32"]
```

Second device, `peer.toml`:

```toml
[interface]
private_key_file = "private.key"
address = "10.7.0.2/24"
listen = "0.0.0.0:51820"

[[peer]]
public_key = "PUBLIC_KEY_OF_THE_FIRST_DEVICE"
allowed_ips = ["10.7.0.1/32"]
endpoint = "192.0.2.1:51820"
keepalive_seconds = 25
```

### Settings

| Field | Meaning | Default |
| --- | --- | --- |
| `private_key_file` | File with the private key. A relative path starts at the folder of the config file | required |
| `address` | Address of this device inside the tunnel. One IPv4 and one IPv6 address can be given together: `["10.7.0.1/24", "fd77::1/64"]` | required |
| `listen` | UDP address to listen on | `127.0.0.1:51820` |
| `mtu` | Largest packet size of the interface | `1420` |
| `name` (in `[interface]`) | Name of the interface. On macOS it has to look like `utun7` | first free name |
| `name` (in `[[peer]]`) | Name of the device: letters, digits and `-`. Used in the output and by `ping` and `hosts` | none |
| `public_key` | Public key of the other device | required |
| `allowed_ips` | Addresses that the other device may use. Traffic to these addresses is also routed to it. The address of this device cannot be given on its own | required |
| `endpoint` | Known address of the other device: `IP:port` or a host name such as `vpn.example.com:51820`. At least one side needs it. If it is set, the connection is made at the start | none |
| `preshared_key_file` | Extra shared key between two devices. Create it with `genpsk`. It needs the permissions `0600` and has to be the same on both sides | none |
| `keepalive_seconds` | Keeps the connection open at this interval and goes on trying when the other side does not answer. Useful for a device behind NAT | off |

For safety, `listen` accepts packets from this computer only. To connect to another device, set a network address as in the examples above.

### If no connection is made

If the side with the `endpoint` gets no answer for 15 seconds, it prints once what to check: the public keys of both devices, the address and port, and the firewall. After about 90 seconds it stops trying, and starts again when new traffic enters the tunnel. With `keepalive_seconds` it goes on trying.

`sudo culvert-vpn doctor config.toml` looks for the reason. The log shows it too:

- `cannot use vpn.example.com:51820`: the host name could not be resolved, or the resulting address cannot be used. The tunnel stays open, and resolving is tried again at intervals that grow from 1 second to at most 60 seconds.
- `unknown peer (last from ADDRESS)`: the public key of the connecting device is not in the config of this device.
- `invalid or not authentic (last from ADDRESS)`: the connecting device may have the wrong public key for this device. If this device has just restarted, packets of the old session look like this for a short time too.

## How it works

```text
application -> TUN -> allowed IP table -> boringtun (encrypts) -> UDP -> other device
application <- TUN <- allowed IP check <- boringtun (decrypts) <- UDP <- other device
```

- **One loop:** `poll` waits for TUN and UDP together. Timers run every 250 ms.
- **Allowed IPs:** the same table chooses the receiver of an outgoing packet and checks the source of an incoming one. The longest prefix wins.
- **Route check:** the `route add` command of macOS reports success even for a conflicting route. After adding a route, the program therefore asks which interface the first and last address of every allowed network leads to. If it is not the tunnel, the program ends with an error. On Linux, `ip route add` reports the error itself.
- **Replay protection:** `boringtun` keeps a counter window for every session and a time stamp for handshakes.
- **Change of address:** a new address is accepted only from an authenticated packet. A forged or repeated packet cannot change the address.
- **Route watch:** the routes of the system are checked at the start and every 10 seconds. If a more specific route inside an allowed network leads to another interface, a warning says that this traffic does not enter the tunnel.
- **Rereading:** the whole new config is validated first, then the routes and the device list change. A device with the same key and connection settings keeps its session.
- **Calling back:** the last address of devices without an `endpoint` is kept under `/var/run/culvert-vpn`. After a restart, this side sends handshakes to those addresses itself and does not wait until the other side notices the break (about 15 seconds).
- **Host names:** the resolver of the system is called in a thread of its own, so the packet loop does not wait. When the other side falls silent, the name is resolved again and the next usable address is tried.
- **Sleep:** the loop looks at the system clock, which also moves on during sleep. After a gap of more than 5 seconds it renews the handshake without waiting for the old session.
- **Status socket:** a short-lived thread sends the answer, so a client that does not read cannot stop the tunnel. If the socket cannot be opened, a warning is printed and the tunnel still works.
- **Handshake floods:** after about 50 handshakes per second, senders are asked to prove their address (the WireGuard cookie).
- **Log:** dropped packets are not logged one by one, but as totals per reason every 10 seconds, with the address of the last sender.

| File | Task |
| --- | --- |
| `src/cli.rs`, `src/commands.rs` | Arguments and commands |
| `src/config.rs`, `src/endpoint.rs`, `src/ip_net.rs`, `src/keys.rs` | Validation of config, addresses and keys |
| `src/example.rs`, `src/wireguard.rs` | Configs of new devices, the WireGuard format |
| `src/service.rs`, `src/service/` | The running tunnel: signals, rereading, route watch, address memory |
| `src/doctor.rs`, `src/routes.rs` | Finding problems, routes of the system |
| `src/private_files.rs`, `src/private_files/` | Files that only their owner can open, for Unix and Windows |
| `src/launchd.rs`, `src/log.rs` | Service definition, log |
| `src/status.rs`, `src/status/` | Status information, its socket, text output and live screen |
| `src/routing.rs` | Table of allowed IPs |
| `src/resolver.rs`, `src/drops.rs` | Resolving host names, counters of dropped packets |
| `src/tunnel.rs`, `src/tunnel/` | Packet loop, state of the other device, detection of sleep |
| `src/tun.rs`, `src/tun/` | The `TunDevice` interface, versions for Linux and macOS |

## Speed

Measured with `iperf3` between two network namespaces on one Linux machine (4 cores), with a `--release` build. Every row is a TCP transfer of 4 seconds:

| | Speed | Retransmitted packets |
| --- | --- | --- |
| Without a tunnel | 17.5 Gbit/s | not measured |
| Receive buffer of the system, limited to 700 Mbit/s | 700 Mbit/s | 3,800 to 6,300 |
| Receive buffer of 1 MiB, limited to 700 Mbit/s | 700 Mbit/s | 0 |
| Receive buffer of the system, no limit | 1.2 to 1.5 Gbit/s | 51,000 to 70,000 |
| Receive buffer of 1 MiB, no limit | 0.9 to 1.1 Gbit/s | 0 |

The losses came from an overflow of the UDP buffer of the receiver. The buffer was therefore set to 1 MiB. The losses ended, but the highest speed within one machine went down. On a real network a loss costs more than this difference, which is why this option was chosen. The remaining bottleneck is the single thread. Most of the time goes into system calls per packet.

## Tests

```sh
cargo test                                     # needs no root, uses only 127.0.0.1
cargo test --test real_tun -- --ignored        # on Linux with a real TUN, as root
cargo test --test tunnel -- --ignored          # limit of attempts, takes about 2 minutes
```

The second command opens network namespaces, pings over real interfaces, changes the address of a device, pauses and resumes the process, tries a config made by `init`, three devices and the commands `reload`, `doctor`, `ping`, `status` and `down`, and checks that no interface and no process are left after stopping. The second and third command do not run in CI. They were run by hand in the development environment.

## Limits

**Not tried:**

- **The real tunnel interface (`utun`) was never opened on macOS.** The commands `ifconfig` and `route`, which give the interface its address and add and delete routes, were not run either because they need root. So it is not known whether the tunnel carries traffic on macOS.
- On macOS 27.3 (Apple M4) the part that needs no root was tried: the tests (with the handshake and the packet path over local UDP), the key and config commands, the error when started without root, `doctor` (without a running tunnel) and shell completion. The part that reads routes was run with the routes of this Mac. The packet format of `utun` was tested only with a pair of sockets. `run`, `down`, `reload`, `ping` and running in the background need a real interface and were not tried.
- It was not tried between two real devices, behind NAT or over the internet. The trials with a real TUN interface ran between network namespaces on one Linux machine.
- The Intel half of the Mac package was tried with Rosetta, not on a real Intel Mac.
- The output of `launchd` was not installed on macOS. Only `plutil` confirmed that it is a valid plist. On a Mac, measuring the MTU was tried only with IPv4 addresses on a path of 1500 bytes, and it is not measured for IPv6 on macOS.
- On Windows the tests run on a Windows Server 2022 machine of GitHub, and nobody has used the program by hand. Measuring the MTU and shell completion were not tried there, and the MTU is not measured for IPv6.
- The QR code was read with `zbarimg`, not with a phone.
- A computer that really goes to sleep and wakes up was not tried. Sleep was tried with a fake clock in the tests, and with a real interface by pausing (`SIGSTOP`) and resuming the process.
- Host names were not tried with a real DNS server. The system resolver was tried with a name from `/etc/hosts`, a change of address with a fake resolver in the tests.
- IPv6 inside the tunnel was tried by hand with a real interface in a Linux virtual machine (ping, full-size packet, forbidden source, `reload`, route warning, `doctor`). The automatic tests try IPv6 only with a fake interface.

**Not available:**

- A side that restarts can call the other device at once only if it knows its last address. After a reboot of the computer `/var/run` is empty, and traffic is lost for about 15 seconds until the other side connects again.
- No NAT hole punching, no relay server and no device discovery. At least one device needs an address that the other one can reach.
- Sending all traffic through the tunnel (`0.0.0.0/0`) does not exist and is refused in the config file. `/1` networks with the same result are not recommended either.
- A more specific route of the system always takes priority. The program only reports such a route. It does not remove it and does not stop the traffic: until the warning is noticed, this part of the traffic **leaves without entering the tunnel, unencrypted**. On macOS both ends of the network are also checked at the start, and the tunnel does not open if there is a problem.
- It does not talk to a device whose outer address is inside `allowed_ips`, because the tunnel would start to carry its own packets.
- `listen` accepts no host name. Both ends have to be IPv4 or both IPv6: a device that listens on `0.0.0.0` cannot use a name that has only an IPv6 address. In that case set `listen` to `[::]:51820`.
- An interface gets at most one IPv4 and one IPv6 address, and DNS is not configured.
- `init` creates at most 100 devices. The other devices are connected through the first one, not directly to each other.
- `reload` changes only the `[[peer]]` sections. A device whose shared key or `keepalive_seconds` changes connects again.
- `doctor` cannot tell for certain that a firewall in between silently drops packets. If the other device does not answer pings, the MTU cannot be measured.
- `status` shows only the current state and keeps no history. For a tunnel that does not answer it prints a warning and shows the others.
- Packets are handled in one thread.
- **No tunnel can be opened on Windows.** It needs the Wintun driver (`wintun.dll`) and administrator rights, and neither is part of the program yet. `run`, `down`, `reload`, `status`, `ping` and `--log-file` can therefore not be used. `doctor` reports this as a problem and makes its other checks. `launchd` belongs to macOS and gives an error on Windows.
- On Windows the key file has to be on a disk that stores permissions, such as NTFS. A key on a disk without permissions (exFAT, for example) counts as open to others and is refused.
