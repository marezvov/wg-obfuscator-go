# wg-obfuscator-go

Go implementation of the [`ClusterM/wg-obfuscator`](https://github.com/ClusterM/wg-obfuscator) (v1.6) wire protocol with a pluggable `Masker` interface and a `net.PacketConn` wrapper for seamless embedding into `wireguard-go` / `sing-box` (Android, Windows, Linux).

## Features

- Byte-for-byte compatible with `ClusterM/wg-obfuscator` v1.6:
  - CRC8-based XOR keystream (`0x8C` reflected polynomial) with per-instance, thread-safe lazy row cache (`KEYSTREAM_ROW_MAX = 2048`).
  - Version 1 header randomization, handshake dummy padding (up to 512 bytes, total capped at 1024), and optional data/cookie dummy padding (`max_dummy`).
  - Automatic version 0 decode fallback.
  - STUN masking (`none`, `stun`, `auto`): Data Indication (`0x0115`), Binding Request (`0x0001`) on handshake initiation and every 10 seconds, Binding Success Response (`0x0101`) with `XOR-MAPPED-ADDRESS` and `FINGERPRINT`.
- Zero external dependencies (standard library only).
- Extensible `Masker` interface so new obfuscation/masking modes can be added independently of `sing-box` and the client UI.
- Per-`Cipher` state (safe for multiple concurrent tunnels with different keys).

## License

GNU General Public License v3.0 (GPL-3.0). See [LICENSE](LICENSE).

## Testing

```bash
go test -race -v ./...
```

Note: The module path `github.com/wg-obf-client/wg-obfuscator-go` is a placeholder — update it in `go.mod` when publishing to your own GitHub repository.
