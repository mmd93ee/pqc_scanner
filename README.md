# pqc_scanner

A command-line tool, written in Go, that finds TCP services on a network and reports
the encryption each one offers, flagging anything that is not post-quantum safe.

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

Scanning happens in two stages:

1. **Port scan:** connect to every port on every host to find the open ones.
2. **Probe:** for each open port, work out what is listening and what encryption it offers:
   - **Service:** SSH, SMTP, IMAP, POP3 and FTP are recognised from their greeting;
     otherwise the scanner tries TLS, then HTTP, and reports HTTP `Server` headers.
   - **TLS** (direct, or after SMTP `STARTTLS`, IMAP `STARTTLS`, POP3 `STLS` or FTP `AUTH TLS`):
     which of TLS 1.0, 1.1, 1.2 and 1.3 are accepted and the cipher suite chosen for
     each; which key exchange groups are accepted (`X25519MLKEM768`, the hybrid
     post-quantum group, plus X25519, P-256, P-384, P-521); and the certificate's
     subject, key type and size, signature algorithm and expiry.
   - **SSH:** the key exchange, host key, cipher and MAC algorithms the server offers,
     including post-quantum key exchanges such as `mlkem768x25519-sha256` and
     `sntrup761x25519-sha512`.
   - **Notes** flag problems: no post-quantum key exchange, classical (RSA/ECDSA)
     certificate keys, deprecated TLS versions, insecure cipher suites, RSA key
     exchange, weak or expired certificates, and unencrypted services.

Example output:

```
192.168.1.20:443  https  (Server: nginx)
  TLS 1.0:     no
  TLS 1.1:     no
  TLS 1.2:     yes  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
  TLS 1.3:     yes  TLS_AES_128_GCM_SHA256
  Key groups:  X25519MLKEM768 no, X25519 yes, P-256 yes, P-384 yes, P-521 no
  Certificate: CN=example.lan, RSA-2048, SHA256-RSA, expires 2027-01-07
  ! No post-quantum key exchange (X25519MLKEM768): traffic can be recorded now and decrypted later
  ! Certificate key RSA-2048 is not quantum-safe
```

Flags:

| Flag | Default | Meaning |
|------|---------|---------|
| `-config` | (none) | JSON config file of networks and ports |
| `-json` | off | write results as JSON |
| `-ports-only` | off | only list open ports; skip probing |
| `-timeout` | `1s` | per-connection timeout for the port scan |
| `-concurrency` | `256` | maximum connections in flight during the port scan |
| `-probe-timeout` | `5s` | per-connection timeout when probing a service |
| `-banner-timeout` | `2s` | how long to wait for a service to send a greeting |
| `-probe-concurrency` | `32` | maximum ports probed at once |
| `-max-hosts` | `65536` | refuse to scan more hosts than this in total |
| `-v` | off | print progress to stderr |

### Limitations

- Only what Go's TLS client implements can be tested: SSLv2/SSLv3 and suites Go
  lacks (for example export or NULL ciphers) are not detected.
- Each TLS version reports the one cipher suite the server picks, not every suite it accepts.
- Connections are made by IP address with no server name (SNI), so servers that
  host several sites may present a default certificate.
- Servers using post-quantum (ML-DSA) certificates cannot be handshaked with yet.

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
internal/probe/     service identification and TLS/SSH inspection
internal/scanner/   host enumeration and TCP port scanning
configs/            example config
```
