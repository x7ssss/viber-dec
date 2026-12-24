use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use viber_dec_core::{
    DecryptOptions, ExportFormat, ExportOptions, decrypt_viber_db, export_viber_db,
    is_plaintext_sqlite,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");

enum CliCommand {
    Decrypt(DecryptOptions),
    Export(ExportCliOptions),
}

struct ExportCliOptions {
    input: Option<PathBuf>,
    out_dir: PathBuf,
    formats: Vec<ExportFormat>,
    split: bool,
    pretty_json: bool,
    include_media: bool,
    hexkey_override: Option<String>,
    config_db: Option<PathBuf>,
    machine_id_path: Option<PathBuf>,
    account_id: Option<String>,
}

struct TempWorkDir {
    path: PathBuf,
}

impl TempWorkDir {
    fn create(prefix: &str) -> std::io::Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir)?;
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn print_help() {
    println!(
        "\
viber-dec {VERSION} - Pure-Rust Viber Desktop SQLite SEE decryptor & exporter

USAGE:
    viber-dec -o <OUTPUT> [OPTIONS]
    viber-dec export --out-dir <DIR> [--format <FMT>] [OPTIONS]

DECRYPT OPTIONS:
    -o, --output <PATH>       Output path for the decrypted SQLite3 database (required)
    -i, --input <PATH>        Input encrypted viber.db (default: auto-detect ~/.ViberPC/)
    -a, --account <ID>        Account ID to select when multiple accounts exist in config.db
    -k, --key <HEXKEY>        Explicit 64-hex (or prefixed) SEE key override
    -c, --config <PATH>       Path to Viber config.db (default: ~/.ViberPC/config.db)
    -m, --machine-id <PATH>   Path to machine-id file (default: /etc/machine-id)
        --verify              Run PRAGMA integrity_check on the decrypted output

EXPORT OPTIONS (viber-dec export ...):
        --out-dir <DIR>       Output directory for exported chat archive (required)
    -f, --format <FMT>        Export format: json | csv | html | xlsx | all (default: all)
        --split               Split JSON into one file per chat + chats_index.json
        --compact             Write compact (non-indented) JSON
        --include-media       Copy available local media/thumbnails read-only into <out-dir>/media/
    -i, --input <PATH>        Decrypted or encrypted viber.db (default: auto-detect ~/.ViberPC/)
    -a, --account <ID>        Account ID to select when multiple accounts exist in config.db
    -k, --key <HEXKEY>        Explicit SEE key override (when input is encrypted)
    -c, --config <PATH>       Path to Viber config.db (when input is encrypted)
    -m, --machine-id <PATH>   Path to machine-id file (when input is encrypted)

GENERAL:
    -h, --help                Print help information
    -V, --version             Print version information"
    );
}

fn parse_args() -> Result<Option<CliCommand>, String> {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() {
        print_help();
        return Ok(None);
    }

    if raw_args[0] == "export" {
        return parse_export_args(&raw_args[1..]);
    }

    parse_decrypt_args(&raw_args)
}

fn parse_decrypt_args(raw_args: &[String]) -> Result<Option<CliCommand>, String> {
    let mut iter = raw_args.iter();
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut hexkey_override: Option<String> = None;
    let mut config_db: Option<PathBuf> = None;
    let mut machine_id_path: Option<PathBuf> = None;
    let mut account_id: Option<String> = None;
    let mut verify = false;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("viber-dec {VERSION}");
                return Ok(None);
            }
            "-o" | "--output" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                output = Some(PathBuf::from(val));
            }
            "-i" | "--input" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                input = Some(PathBuf::from(val));
            }
            "-a" | "--account" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                account_id = Some(val.clone());
            }
            "-k" | "--key" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                hexkey_override = Some(val.clone());
            }
            "-c" | "--config" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                config_db = Some(PathBuf::from(val));
            }
            "-m" | "--machine-id" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                machine_id_path = Some(PathBuf::from(val));
            }
            "--verify" => {
                verify = true;
            }
            other => {
                if let Some(val) = other.strip_prefix("--output=") {
                    output = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--input=") {
                    input = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--account=") {
                    account_id = Some(val.to_string());
                } else if let Some(val) = other.strip_prefix("--key=") {
                    hexkey_override = Some(val.to_string());
                } else if let Some(val) = other.strip_prefix("--config=") {
                    config_db = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--machine-id=") {
                    machine_id_path = Some(PathBuf::from(val));
                } else {
                    return Err(format!("unknown argument '{other}' (run with --help)"));
                }
            }
        }
    }

    let output = output.ok_or_else(|| {
        "missing required option '--output <PATH>' (run with --help)".to_string()
    })?;

    Ok(Some(CliCommand::Decrypt(DecryptOptions {
        input,
        output,
        hexkey_override,
        config_db,
        machine_id_path,
        account_id,
        verify,
    })))
}

fn parse_export_args(raw_args: &[String]) -> Result<Option<CliCommand>, String> {
    let mut iter = raw_args.iter();
    let mut input: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut formats: Vec<ExportFormat> = Vec::new();
    let mut split = false;
    let mut pretty_json = true;
    let mut include_media = false;
    let mut hexkey_override: Option<String> = None;
    let mut config_db: Option<PathBuf> = None;
    let mut machine_id_path: Option<PathBuf> = None;
    let mut account_id: Option<String> = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "-V" | "--version" => {
                println!("viber-dec {VERSION}");
                return Ok(None);
            }
            "--out-dir" | "-o" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                out_dir = Some(PathBuf::from(val));
            }
            "-f" | "--format" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                for part in val.split(',') {
                    let parsed = ExportFormat::parse_cli(part).map_err(|e| e.to_string())?;
                    formats.extend(parsed);
                }
            }
            "--split" => {
                split = true;
            }
            "--compact" => {
                pretty_json = false;
            }
            "--include-media" => {
                include_media = true;
            }
            "-i" | "--input" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                input = Some(PathBuf::from(val));
            }
            "-a" | "--account" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                account_id = Some(val.clone());
            }
            "-k" | "--key" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                hexkey_override = Some(val.clone());
            }
            "-c" | "--config" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                config_db = Some(PathBuf::from(val));
            }
            "-m" | "--machine-id" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                machine_id_path = Some(PathBuf::from(val));
            }
            other => {
                if let Some(val) = other.strip_prefix("--out-dir=") {
                    out_dir = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--format=") {
                    for part in val.split(',') {
                        let parsed = ExportFormat::parse_cli(part).map_err(|e| e.to_string())?;
                        formats.extend(parsed);
                    }
                } else if let Some(val) = other.strip_prefix("--input=") {
                    input = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--account=") {
                    account_id = Some(val.to_string());
                } else if let Some(val) = other.strip_prefix("--key=") {
                    hexkey_override = Some(val.to_string());
                } else if let Some(val) = other.strip_prefix("--config=") {
                    config_db = Some(PathBuf::from(val));
                } else if let Some(val) = other.strip_prefix("--machine-id=") {
                    machine_id_path = Some(PathBuf::from(val));
                } else {
                    return Err(format!("unknown export argument '{other}' (run with --help)"));
                }
            }
        }
    }

    let out_dir = out_dir.ok_or_else(|| {
        "missing required option '--out-dir <DIR>' (run with --help)".to_string()
    })?;

    if formats.is_empty() {
        formats = vec![
            ExportFormat::Json,
            ExportFormat::Csv,
            ExportFormat::Html,
            ExportFormat::Xlsx,
        ];
    }

    Ok(Some(CliCommand::Export(ExportCliOptions {
        input,
        out_dir,
        formats,
        split,
        pretty_json,
        include_media,
        hexkey_override,
        config_db,
        machine_id_path,
        account_id,
    })))
}

fn format_bytes(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.2} MiB ({} B)", bytes as f64 / (1024.0 * 1024.0), bytes)
    } else if bytes >= 1024 {
        format!("{:.1} KiB ({} B)", bytes as f64 / 1024.0, bytes)
    } else {
        format!("{bytes} B")
    }
}

fn run_export_command(opts: ExportCliOptions) -> Result<(), String> {
    let mut _temp_guard: Option<TempWorkDir> = None;

    let db_to_export: PathBuf = match &opts.input {
        Some(path) if path.is_file() && is_plaintext_sqlite(path).unwrap_or(false) => {
            path.clone()
        }
        _ => {
            let tmp = TempWorkDir::create("viber-dec-export")
                .map_err(|e| format!("failed to create temp work directory: {e}"))?;
            let decrypted_path = tmp.path().join("viber_decrypted.db");
            let dec_opts = DecryptOptions {
                input: opts.input.clone(),
                output: decrypted_path.clone(),
                hexkey_override: opts.hexkey_override.clone(),
                config_db: opts.config_db.clone(),
                machine_id_path: opts.machine_id_path.clone(),
                account_id: opts.account_id.clone(),
                verify: false,
            };
            let dec_report = decrypt_viber_db(&dec_opts).map_err(|e| e.to_string())?;
            println!(
                "decrypt:  {} ({} pages, {} WAL frames replayed, {:.2} ms)",
                dec_report.input_path.display(),
                dec_report.stats.total_pages,
                dec_report.stats.wal_frames_replayed,
                dec_report.decrypt_time.as_secs_f64() * 1000.0
            );
            _temp_guard = Some(tmp);
            decrypted_path
        }
    };

    let export_opts = ExportOptions {
        out_dir: opts.out_dir.clone(),
        formats: opts.formats,
        split: opts.split,
        pretty_json: opts.pretty_json,
        include_media: opts.include_media,
    };

    let report = export_viber_db(&db_to_export, &export_opts).map_err(|e| e.to_string())?;
    let fmt_list: Vec<&str> = report.formats.iter().map(|f| f.as_str()).collect();

    println!("formats:  {}", fmt_list.join(", "));
    println!("out_dir:  {}", report.out_dir.display());
    println!(
        "events:   {} / {} exported ({} skipped, {} orphan)",
        report.exported_events,
        report.total_db_events,
        report.skipped_events,
        report.orphan_event_count
    );
    println!(
        "chats:    {} conversations ({} files written)",
        report.chat_count,
        report.written_files.len()
    );
    if opts.include_media {
        println!(
            "media:    {} full copied, {} thumbnail-only, {} missing locally",
            report.media_full_copied, report.media_thumb_only, report.media_missing
        );
    }
    println!("timing:   export {:.2} ms", report.elapsed_ms);

    Ok(())
}

fn main() -> ExitCode {
    let cmd = match parse_args() {
        Ok(Some(cmd)) => cmd,
        Ok(None) => return ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    match cmd {
        CliCommand::Decrypt(options) => match decrypt_viber_db(&options) {
            Ok(report) => {
                let fp_status = if report.fingerprint_verified {
                    "verified"
                } else {
                    "unverified"
                };
                let key_us = report.key_derivation_time.as_micros();
                let dec_ms = report.decrypt_time.as_secs_f64() * 1000.0;

                println!(
                    "key:      {} [{}] ({})",
                    report.key_fingerprint, fp_status, report.key_source
                );
                println!("backend:  {}", report.stats.backend);
                println!(
                    "input:    {} ({} pages, {} B/page, {} WAL frames replayed)",
                    report.input_path.display(),
                    report.stats.total_pages,
                    report.stats.page_size,
                    report.stats.wal_frames_replayed
                );
                println!(
                    "output:   {} ({})",
                    report.output_path.display(),
                    format_bytes(report.stats.output_bytes)
                );
                println!("timing:   key {} us | decrypt {:.2} ms", key_us, dec_ms);
                if report.integrity_verified {
                    println!("verify:   PRAGMA integrity_check = ok");
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        CliCommand::Export(opts) => match run_export_command(opts) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
    }
}
