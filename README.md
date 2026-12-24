# viber-dec

Pure-Rust decryptor and chat archive exporter for local Linux Viber Desktop SQLite Encryption Extension (SEE) databases.

## What It Does

- Decrypts Viber Desktop `viber.db` databases in pure Rust using AES-128-OFB (SEE) and replays committed `-wal` frames into a standard, unencrypted SQLite3 file compatible with `sqlite3` and `ViberDBViewer`.
- Zero Qt6 dependency and zero Electron runtime. Ships as a standalone CLI (`viber-dec`) and a small Tauri v2 desktop GUI (`viber-dec-gui`).
- Strictly read-only on `~/.ViberPC/` and local media directories. Copies `viber.db`, `viber.db-wal`, and `viber.db-shm` into an isolated temporary staging directory before decrypting, opens `config.db` with `mode=ro&immutable=1`, and removes temporary directories on both success and error.
- Exports chats losslessly (`LEFT JOIN`, routing orphaned events to `Uncategorized`) to JSON (combined or split per chat), CSV, standalone offline HTML, and multi-sheet XLSX.
- Optional local media bundling (`--include-media`, off by default): copies available local attachments read-only into `<out-dir>/media/` with SHA-256 deduplication, falls back to local thumbnails when the full payload is not on disk, and records missing local media cleanly across HTML, JSON, CSV, and XLSX.

## Required Files

On a normal Linux install, `viber-dec` auto-detects everything automatically: it reads `~/.ViberPC/config.db`, locates `~/.ViberPC/<account>/viber.db` (and its `-wal`/`-shm` sidecars), and reads `/etc/machine-id` (falling back to `/var/lib/dbus/machine-id` if missing). If multiple accounts exist in `config.db`, the active or most recent account is selected by default, and you can choose another via `--account` in the CLI or the account dropdown in the GUI.

For offline or backup decryption on another machine, you need 3 inputs from the original Linux system:

1. `~/.ViberPC/<phone>/viber.db` (plus `viber.db-wal` and `viber.db-shm` if present)
2. `~/.ViberPC/config.db`
3. `/etc/machine-id` (or `/var/lib/dbus/machine-id`)

Note: `viber.db` only contains messages that were synced to that desktop installation. Messages that were never synced to Viber Desktop are not stored locally.

## How It Works

Tested against Viber Desktop for Linux `29.7.0.15` (package `viber 29.7.0.15-4`, `libqsqlite.so` compiled with SQLite Encryption Extension).

- **Page cipher:** SEE default Cipher ID 1 (`aes128ofb`, AES-128-OFB) with 4096-byte pages and 12 reserved trailer bytes (`0x0c`) per page. Each page uses a 16-byte IV formed from the 1-based page number (4-byte little-endian `u32`) followed by the 12-byte reserved trailer. Page 1 bytes `16..24` are stored unencrypted on disk; on output, bytes `18..20` are set to `0x01, 0x01` (`DELETE` journal mode) so standard SQLite tools open the single file directly.
- **WAL replay:** Committed frames in `viber.db-wal` have plaintext headers and checksums computed over encrypted page payloads. `viber-dec` verifies the WAL header and cumulative frame checksums, overlays committed pages, and decrypts the resulting database state.
- **v3 key derivation:** Reads `ID`, `TimeStamp`, and `ActivationVersion` from `Accounts` in `config.db` and the machine ID (`hw`):
  - For `ActivationVersion != 1`: `base = "0987654321" + TimeStamp` (the hardcoded `"0987654321"` salt is built in).
  - `h1 = sha1(hw[:30] + base).hexdigest()[-30:]`
  - `h2 = sha1(base + hw[-30:]).hexdigest()[:10]`
  - `udid = h1 + h2` (40 lowercase hex characters)
  - `hexkey = sha256(udid).hexdigest()` (64 lowercase hex characters; AES-128-OFB uses the first 16 decoded bytes)
- **Fingerprint verification:** Checks `sha256(hexkey).hexdigest()[:8]` against the `"key"` field stored in `CommonSettings` under `DbKeyFingerprints_<ID>_viber.db`.

## Usage

### CLI

Auto-detect `~/.ViberPC/` and decrypt in one shot:

```bash
./target/release/viber-dec -o ~/Downloads/viber_decrypted.db --verify
```

Select a specific account when multiple accounts exist in `config.db`:

```bash
./target/release/viber-dec --account <ACCOUNT_ID> -o ~/Downloads/viber_decrypted.db --verify
```

Decrypt an offline backup using explicit paths:

```bash
./target/release/viber-dec \
  -i /path/to/backup/viber.db \
  -c /path/to/backup/config.db \
  -m /path/to/backup/machine-id \
  -o /path/to/viber_decrypted.db \
  --verify
```

Decrypt with an explicit 64-character hex key override:

```bash
./target/release/viber-dec -i /path/to/viber.db -k <HEXKEY> -o /path/to/viber_decrypted.db
```

One-shot decrypt and export directly from `~/.ViberPC/`:

```bash
./target/release/viber-dec export --format all --split --out-dir ~/Downloads/viber_export
```

One-shot export with local media and thumbnail fallback bundled into `<out-dir>/media/`:

```bash
./target/release/viber-dec export \
  --format html,json \
  --split \
  --include-media \
  --out-dir ~/Downloads/viber_export
```

Export specific formats from an already-decrypted database:

```bash
./target/release/viber-dec export \
  -i ~/Downloads/viber_decrypted.db \
  --format html,xlsx \
  --out-dir ~/Downloads/viber_export
```

Supported `--format` values: `json`, `csv`, `html`, `xlsx`, `all` (comma-separated list allowed). Use `--split` to write one JSON file per chat plus `chats_index.json`, `--compact` for non-indented JSON, and `--include-media` to copy available local attachments (or thumbnail fallbacks) read-only into `<out-dir>/media/`.

### GUI

Launch the desktop GUI:

```bash
./target/release/viber-dec-gui
```

On startup, the GUI scans `~/.ViberPC/` read-only, displays the detected account (with a dropdown if multiple accounts exist), key fingerprint status, and WAL status, and pre-fills default output paths (`~/Downloads/viber_decrypted.db` and `~/Downloads/viber_export`). Click **Decrypt** to produce a clean SQLite3 database, or switch to the **Export** tab to export chats directly to JSON, CSV, HTML, and XLSX (with an optional **Include local media** toggle).

## Build from Source

Prerequisites on Linux: Rust toolchain (edition 2024), `pkg-config`, and GTK3 / WebKitGTK 4.1 development libraries (for `viber-dec-gui`).

```bash
cargo build --release --workspace
```

Compiled release binaries:

- CLI: `target/release/viber-dec`
- GUI: `target/release/viber-dec-gui`

Run the test suite (uses self-contained synthetic SEE databases):

```bash
cargo test --workspace
```

To also run opt-in read-only integration tests against your local `~/.ViberPC/` install:

```bash
VIBER_DEC_LIVE_TEST=1 cargo test --workspace
```

## Windows and macOS Status

Release `v0.1.0` targets Linux first. The core SEE AES-128-OFB decryptor, WAL replay engine, and JSON/CSV/HTML/XLSX exporters in `viber-dec-core` are already cross-platform pure Rust.

Windows support requires:

1. Locating the default Viber data directory at `%APPDATA%\ViberPC\`.
2. Verifying how `Viber.exe` formats the Windows Registry `MachineGuid` (`HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`) for the `hw` input (for example, case and hyphen handling).

Pull requests for Windows and macOS auto-detection are welcome.

## Contact & Support

Questions or bug reports? Open an issue on GitHub or reach out on Discord: `x7sss`.

## License

Copyright (C) 2026 x7sss. Distributed under the GNU General Public License v3.0. See [LICENSE](LICENSE) for details.
