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
./bin/pqc_scanner -config configs/example.json     # scan networks/hosts/ports from a config file
./bin/pqc_scanner www.example.com:443              # scan a name and port given on the command line
./bin/pqc_scanner -version
```

### Targets on the command line

Give any number of targets after the flags (flags may also come after targets):

| Target | Meaning |
|--------|---------|
| `www.example.com` | a DNS name, on the default ports (or `-ports`) |
| `www.example.com:443` | a name on one port |
| `mail.example.com:25,465,587` | a name on a list of ports |
| `app.example.com:8000-8100` | a name on a range of ports |
| `www.example.com@192.0.2.10:443` | connect to this address but send the name, e.g. to test a site before DNS points at it |
| `192.0.2.10:22` | an IP address, without a name |
| `[2001:db8::1]:443` | an IPv6 address (brackets are needed with a port) |

Names are treated like `hosts` entries in the config: looked up in DNS, and sent
as the TLS server name (SNI) and HTTP `Host` header. Without `-config` only the
targets are scanned; with `-config` they are scanned as well as the config's
networks and hosts.

```bash
./bin/pqc_scanner -ports 443,8443 www.example.com api.example.com
./bin/pqc_scanner -config configs/whizzam.net.json www.whizzam.net:443 -json
```

With no `-config`, the scanner finds the IPv4 address and subnet mask of every
interface that is up (loopback and link-local are skipped) and scans each of
those networks on the default ports: 22, 443, 465, 636, 993, 995, 8443.

Scanning happens in stages:

1. **DNS:** look up each name in `hosts`.
2. **Port scan:** connect to every port on every network address and host address to find the open ones.
3. **Probe:** for each open port, work out what is listening and what encryption it offers:
   - **Service:** SSH, SMTP, IMAP, POP3 and FTP are recognised from their greeting;
     otherwise the scanner tries TLS, then HTTP, and reports HTTP `Server` headers.
     Mail over direct TLS is recognised from its greeting inside TLS (smtps, imaps, pop3s).
   - **TLS** (direct, or after SMTP `STARTTLS`, IMAP `STARTTLS`, POP3 `STLS` or FTP `AUTH TLS`):
     which of TLS 1.0, 1.1, 1.2 and 1.3 are accepted and the cipher suite chosen for
     each; which key exchange groups are accepted (`X25519MLKEM768`, the hybrid
     post-quantum group, plus X25519, P-256, P-384, P-521); and the certificate's
     subject, key type and size, signature algorithm and expiry.
   - **SSH:** the key exchange, host key, cipher and MAC algorithms the server offers,
     including post-quantum key exchanges such as `mlkem768x25519-sha256` and
     `sntrup761x25519-sha512`.
   - **Names:** the reverse DNS (PTR) names of every address found; and for
     `hosts`, whether the certificate covers the name and is trusted.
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
| `-config` | (none) | JSON config file of networks, hosts and ports |
| `-ports` | (none) | ports for targets that give none, e.g. `22,443,8000-8100`; also replaces the config's top-level `ports` |
| `-json` | off | write results as JSON |
| `-ports-only` | off | only list open ports; skip probing |
| `-timeout` | `1s` | per-connection timeout for the port scan |
| `-concurrency` | `256` | maximum connections in flight during the port scan |
| `-probe-timeout` | `5s` | per-connection timeout when probing a service |
| `-banner-timeout` | `2s` | how long to wait for a service to send a greeting |
| `-probe-concurrency` | `32` | maximum ports probed at once |
| `-max-hosts` | `65536` | refuse to scan more hosts than this in total |
| `-dns-server` | (config's `dns_server`) | DNS server for lookups, as `ip` or `ip:port` |
| `-dns-timeout` | `3s` | timeout for each DNS lookup |
| `-no-reverse-dns` | off | do not look up names for the addresses found |
| `-v` | off | print progress to stderr |

### Limitations

- Only what Go's TLS client implements can be tested: SSLv2/SSLv3 and suites Go
  lacks (for example export or NULL ciphers) are not detected.
- Each TLS version reports the one cipher suite the server picks, not every suite it accepts.
- Addresses from `networks` are probed without a server name (SNI), so servers
  that host several sites may present a default certificate. List the site
  names in `hosts` to check each one.
- Servers using post-quantum (ML-DSA) certificates cannot be handshaked with yet.

## Config file

```json
{
  "networks": [
    "192.168.1.0/24",
    { "network": "10.0.0.0", "subnet": "255.255.255.0" },
    { "network": "172.16.10.0", "subnet": 28 }
  ],
  "hosts": [
    "www.example.com",
    { "name": "api.example.com", "ports": [443, 8443] },
    { "name": "staging.example.com", "address": "192.168.1.50" }
  ],
  "ports": [22, 443, "8000-8100", 8443],
  "dns_server": "192.168.1.1"
}
```

At least one of `networks` and `hosts` is required.

- `networks`: a list of networks. Each entry is a CIDR string, or an object with
  `network` and `subnet`, where `subnet` is a dotted mask or a prefix length.
- `hosts`: a list of DNS names. Each name is looked up and every address it
  resolves to (IPv4 and IPv6) is scanned. The name is sent as the TLS server
  name (SNI) and the HTTP `Host` header, so web services behind a reverse proxy
  or load balancer that routes by name are reached, and each name gets its own
  result even when several share an address. The certificate is checked
  against the name and against the system's trusted roots. An entry is a name,
  or an object with:
  - `name` (required)
  - `ports`: ports for this host only, instead of the top-level `ports`
  - `address`: connect to this IP instead of looking the name up (still sending
    the name), for example to test a site before DNS points at it
- `ports` (optional): a list of TCP ports. Each entry is a port number (`443`)
  or an inclusive range as a string (`"8000-8100"`). Overlapping entries are
  scanned once. If left out, the default ports are used.
- `dns_server` (optional): DNS server for name and reverse lookups, as `ip` or
  `ip:port`, for example your router to resolve internal names. If left out,
  the system resolver is used.

Unknown fields are rejected so typos are caught.

## Test services (pqc_testbed)

`pqc_testbed` runs fake services on this machine so you can see what the scanner
reports for a known setup. Each **profile** is either a good post-quantum setup or
has one specific weakness:

| Profile | What it serves | Scanner should report |
|---------|----------------|-----------------------|
| `pq-ok` | TLS 1.2–1.3 with X25519MLKEM768; SSH with mlkem768x25519 and sntrup761x25519 | post-quantum key exchange; only the certificate note |
| `no-pq-kex` | TLS 1.3 without X25519MLKEM768; SSH with classical key exchange only | "No post-quantum key exchange" |
| `tls12-only` | TLS 1.2 at most | "TLS 1.3 is not supported" |
| `legacy-tls` | TLS 1.0 and 1.1 enabled; SSH with SHA-1 key exchange and CBC ciphers | "TLS 1.0 is enabled", "TLS 1.1 is enabled", SSH weak ciphers |
| `rsa-kex` | TLS 1.2 with RSA key exchange | "uses RSA key exchange (no forward secrecy)" |
| `weak-cipher` | TLS 1.2 with 3DES; SSH with 3DES and AES-CBC | "insecure cipher suite", SSH weak ciphers |
| `weak-cert` | 1024-bit RSA certificate signed with SHA-1 | "only 1024 bits", "weak algorithm SHA1-RSA" |
| `expired-cert` | certificate that expired a year ago | "Certificate expired" |
| `plaintext` | HTTP instead of HTTPS, no STARTTLS, plain text on TLS ports | "Unencrypted HTTP", "STARTTLS is not offered" |

Every TLS profile serves a classical (ECDSA or RSA) certificate, so the scanner
always notes that the certificate is not quantum-safe: post-quantum certificates
are not in general use yet.

By default a profile runs on the standard ports: 21 ftp, 22 ssh, 25 smtp,
110 pop3, 143 imap, 443 https, 465 smtps, 587 smtp, 636 tls (like LDAPS),
993 imaps, 995 pop3s and 8443 https. The mail and FTP services offer STARTTLS
(or STLS / AUTH TLS) except in `plaintext`. The SSH service only sends its
algorithm list; it does not complete a login.

```bash
make testbed
./bin/pqc_testbed -list                                   # profiles, protocols, ports
./bin/pqc_testbed -profile pq-ok -port-offset 10000 \
    -write-config testbed.json                            # 443 -> 10443, etc.
./bin/pqc_scanner -config testbed.json                    # in another terminal
```

Ports below 1024 need root on Linux, so use `-port-offset` (or `sudo`). Ports
that are already in use, such as a real SSH server on 22, are skipped with a warning.

Other ways to run it:

```bash
# Every profile at once: profile N gets https, ssh and smtp on base+10N, +1, +2
./bin/pqc_testbed -matrix 20000 -write-config matrix.json

# Pick ports, protocols and profiles yourself: port=protocol[:profile]
./bin/pqc_testbed -serve 9443=https:legacy-tls,9022=ssh:pq-ok,9025=smtp:plaintext

# Several named sites on each https service, chosen by SNI and Host header like
# a reverse proxy; other names get -profile. -write-config adds them as "hosts"
# with "address" set, since the names are not in DNS.
./bin/pqc_testbed -profile no-pq-kex -port-offset 10000 \
    -vhost pq.example.test=pq-ok,old.example.test=legacy-tls -write-config vhosts.json
```

| Flag | Default | Meaning |
|------|---------|---------|
| `-profile` | `pq-ok` | profile for the standard ports, and for `-serve` entries without one |
| `-port-offset` | `0` | add this to every standard port |
| `-serve` | (none) | run only these services: `port=protocol[:profile],...` |
| `-matrix` | (none) | run every profile at once from this base port |
| `-vhost` | (none) | named sites on each https service: `name=profile,...` |
| `-listen` | `127.0.0.1` | address to listen on |
| `-write-config` | (none) | write a pqc_scanner config for the running services |
| `-list` | off | list profiles, protocols and standard ports |

The test suite starts every profile on every protocol and checks the scanner's
findings against the table above (`internal/testbed/testbed_test.go`).

## Development

```bash
make test        # run all tests with the race detector
make test-short  # skip the slow every-profile testbed run
make vet    # static checks
make fmt    # format code
```

## Layout

```
cmd/pqc_scanner/    scanner CLI
cmd/pqc_testbed/    test services CLI
internal/config/    JSON config loading and validation
internal/netinfo/   local network discovery
internal/resolve/   DNS and reverse DNS lookups
internal/probe/     service identification and TLS/SSH inspection
internal/testbed/   fake services and profiles for testing
internal/scanner/   host enumeration and TCP port scanning
configs/            example config
```
