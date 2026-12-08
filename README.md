# pqc_scanner

A command-line tool, written in Go, for finding cryptography that is not post-quantum safe.

## Build

```bash
make build
```

## Usage

```bash
./bin/pqc_scanner                                  # scan this machine's local networks
./bin/pqc_scanner -config configs/example.json     # scan networks/ports from a config file
./bin/pqc_scanner -version
```

With no `-config`, the scanner finds the IPv4 address and subnet mask of every
interface that is up (loopback and link-local are skipped) and scans each of
those networks on the default ports: 22, 443, 465, 636, 993, 995, 8443.

Flags:

| Flag | Default | Meaning |
|------|---------|---------|
| `-config` | (none) | JSON config file of networks and ports |
| `-timeout` | `1s` | per-connection timeout |
| `-concurrency` | `256` | maximum connections in flight |
| `-max-hosts` | `65536` | refuse to scan more hosts than this in total |
| `-v` | off | print what is being scanned |

Output is one line per open port: `address:port<TAB>open`.

## Config file

```json
{
  "networks": [
    "192.168.1.0/24",
    { "network": "10.0.0.0", "subnet": "255.255.255.0" },
    { "network": "172.16.10.0", "subnet": 28 }
  ],
  "ports": [22, 443, "8000-8100", 8443]
}
```

- `networks` (required): a list of networks. Each entry is a CIDR string, or an
  object with `network` and `subnet`, where `subnet` is a dotted mask or a prefix length.
- `ports` (optional): a list of TCP ports. Each entry is a port number (`443`)
  or an inclusive range as a string (`"8000-8100"`). Overlapping entries are
  scanned once. If left out, the default ports are used.

Unknown fields are rejected so typos are caught.

## Development

```bash
make test   # run tests with the race detector
make vet    # static checks
make fmt    # format code
```

## Layout

```
cmd/pqc_scanner/    CLI entry point
internal/config/    JSON config loading and validation
internal/netinfo/   local network discovery
internal/scanner/   host enumeration and TCP port scanning
configs/            example config
```
