# Tamagaki

Security base for Linux IoT devices

[English](README.md) | [日本語](README.ja.md)

## Overview

Tamagaki is a security base that is built into an IoT device itself. Its goal is to watch and control the traffic of the device, and to protect it from attacks on the local network as well, which a gateway does not see. The name is the Japanese word for the fence around a Shinto shrine (玉垣).

> **This is an early version. Only the items under "What works now" are implemented.**
>
> **It has not been tested on real devices yet, and it has not had a security review.**

## What works now

As of 0.1.0:

- Passing or dropping received packets by source IP address (IPv4 and IPv6), as an allowlist or a denylist
- Changing the rules without stopping the filter; all rules are replaced at once
- Filtering that goes on when the daemon stops or crashes
- A Linux image for QEMU (aarch64) to try it without a real device

The filter runs in the kernel with eBPF/XDP, before the packet reaches the network stack. `tamagakid`, a single static binary written in Go, loads it and manages its rules.

## What is planned

None of the following is implemented yet. The [design](docs/design.md) describes the goal.

- Monitoring of outgoing traffic, and detection of suspicious destinations and port scans (IDS)
- Connection tracking and firewall rules with nftables, and filtering by MAC address
- Updates that go back to the previous version when they fail (OTA with A/B/C partitions)
- Detection of tampering
- Support for real boards such as Raspberry Pi

```text
 received packet
       │
       ▼
┌─ IoT device ────────────────────────────────┐
│  XDP: filter by source IP address   0.1.0   │
│      │                                      │
│      ▼                                      │
│  TC: traffic statistics, anomalies  planned │
│      │                                      │
│      ▼                                      │
│  nftables, connection tracking      planned │
│      │                                      │
│      ▼                                      │
│  applications                               │
└─────────────────────────────────────────────┘
```

## Try it

It has been tested on Linux 6.18 only (x86_64, and aarch64 in QEMU). Loading the filter needs root.

Download the tarball for your machine and its checksum file from the [GitHub releases](https://github.com/vril-dev/tamagaki/releases), then verify and extract it:

```sh
sha256sum -c tamagaki_v0.1.0_linux_amd64.tar.gz.sha256
tar -xzf tamagaki_v0.1.0_linux_amd64.tar.gz
cd tamagaki_v0.1.0_linux_amd64
```

To build from source instead, run `make` (it needs only Go). The binary is then `bin/tamagakid`.

Write a config file, for example `my.conf`. Replace `eth0` with the name of your network interface:

```text
interface eth0
mode denylist
deny 192.0.2.0/24
```

Check it, then start the filter:

```sh
./tamagakid -check -config my.conf
sudo ./tamagakid -config my.conf
```

Ctrl+C stops `tamagakid`, but the filter stays on the interface. To remove it:

```sh
sudo ./tamagakid -detach
```

> **Be careful with `mode allowlist` on a machine that you reach over the network.** It drops everything that is not allowed, including your own connection.

## Limits

- Interfaces without an Ethernet header (PPP, TUN, mobile modems in raw IP mode) and encapsulated IP such as PPPoE are not filtered. Their packets pass.
- The filter looks at the source address only and does not track connections. With an allowlist, the answers to connections that the device itself opens need a rule too. A sender can forge its source address.
- When a network interface is removed and comes back while `tamagakid` is running, it is not protected until `tamagakid` is restarted.

## Documentation

These documents are in Japanese for now.

- [tamagakid: options, config file and counters](docs/tamagakid.md)
- [Buildroot image for QEMU](docs/buildroot.md)
- [Design](docs/design.md)

## License

Tamagaki is released under the GNU General Public License v3.0. See [LICENSE](LICENSE).

The executable includes third-party software. Its licenses and copyright notices are in [THIRD-PARTY-LICENSES](THIRD-PARTY-LICENSES).
