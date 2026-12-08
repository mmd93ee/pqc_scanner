# pqc_scanner

A command-line tool, written in Go, for finding cryptography that is not post-quantum safe.

## Build

```bash
make build
```

## Usage

```bash
./bin/pqc_scanner [-v] <target>
./bin/pqc_scanner -version
```

## Development

```bash
make test   # run tests with the race detector
make vet    # static checks
make fmt    # format code
```

## Layout

```
cmd/pqc_scanner/    CLI entry point
internal/scanner/   core scanning logic
```
