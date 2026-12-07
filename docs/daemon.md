# `zavd` Daemon Configuration and Migration from `clamd`

`zavd` is a multi-worker anti-malware scanning daemon that speaks the `clamd` wire protocol over Unix domain sockets and TCP (`docs/protocol.md`), allowing existing `clamd` clients (`clamdscan`, mail filters, upload scanners, SDKs) to switch by changing only the socket path or port.

## Quick start

```sh
# 1. Fetch and compile ClamAV CVDs + Guardian rules into a read-only .zavdb
zav compile --guardian rules --out /var/lib/zav/main.zavdb

# 2. Start zavd using an existing clamd.conf (or explicit flags)
zavd --db /var/lib/zav/main.zavdb --clamd-conf /etc/zav/clamd.conf
```

## Configuration sources and precedence

`zavd` loads settings in increasing precedence:
1. Built-in defaults
2. `--clamd-conf PATH` (`clamd.conf` key/value syntax)
3. `--config PATH` (native `zavd.toml`)
4. Environment variables (`ZAV_*` prefix)
5. CLI flags (`--unix`, `--tcp`, `--stream-max-length`, `--allow-unsigned`)

### Supported `clamd.conf` keys

| Key | Default | Description |
|---|---|---|
| `LocalSocket` | none | Unix domain socket path |
| `LocalSocketMode` | `0660` | Mode applied to the Unix socket |
| `TCPSocket` | none | TCP listen port |
| `TCPAddr` | `127.0.0.1` | TCP bind address |
| `MaxThreads` | `12` | Bounded worker thread count (1..64) |
| `MaxConnectionQueueLength` | `200` | Accept queue depth (minimum 2048 slots in `zavd`) |
| `StreamMaxLength` | `25M` | Maximum `INSTREAM` payload before returning `INSTREAM size limit exceeded. ERROR` |
| `MaxScanSize` | `100M` | Cumulative decoded output limit per root object |
| `MaxFileSize` | `25M` | Per-member decoded size limit |
| `MaxRecursion` | `17` | Maximum nested container depth |
| `MaxFiles` | `10000` | Maximum container members per root object |
| `MaxScanTime` | `120000` | Per-scan deadline in milliseconds |
| `ExcludePath` | none | Repeatable path exclusions |
| `DatabaseDirectory` | none | Directory holding `.zavdb` databases |

### Native `zavd` keys

- `fail_closed` (`bool`, default `true`)
- `cache_size_bytes` (`u64`, default `8 MiB`)
- `big_window_budget_bytes` (`u64`, default `64 MiB`, shared across all workers)
- `allow_unsigned` (`bool`, default `false`)

## Migrating from `clamd`

1. **Drop-in socket swap:** Point `LocalSocket` (for example `/run/zav/zavd.sock` or `/run/clamav/clamd.ctl`) at `zavd` and restart your client. `zavd` supports `PING`, `VERSION`, `VERSIONCOMMANDS`, `RELOAD`, `SHUTDOWN`, `STATS`, `SCAN`, `CONTSCAN`, `MULTISCAN`, `ALLMATCHSCAN`, `INSTREAM`, `FILDES`, `IDSESSION`, and `END` in `z`, `n`, and bare forms.
2. **Database updates without memory spikes:** Run `zav update` on a systemd timer. It downloads CVD / cdiff increments, compiles a new `.zavdb` in a separate short-lived process, atomically renames the database into place, and sends `zRELOAD\0`. `zavd` swaps the read-only `mmap` via epoch reclamation (`+1.45 MiB` measured delta across 100 consecutive reloads under load; `docs/experiments/E5-memory.md`).
3. **Memory ceiling:** Because signatures stay in clean read-only file-backed pages, `zavd` runs cleanly inside a tight systemd `MemoryMax=128M` unit (vs 2 to 4 GiB for `clamd`).

### Example systemd unit

```ini
[Unit]
Description=Guardian zavd Anti-Malware Daemon
After=network.target

[Service]
Type=simple
User=zav
Group=zav
RuntimeDirectory=zav
RuntimeDirectoryMode=0750
ExecStart=/usr/local/bin/zavd --db /var/lib/zav/current.zavdb --clamd-conf /etc/zav/clamd.conf
ExecReload=/bin/sh -c 'printf "zRELOAD\0" | socat - UNIX-CONNECT:/run/zav/zavd.sock'
MemoryMax=128M
MemoryHigh=96M
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=/run/zav /var/lib/zav
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
```
