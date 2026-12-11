use anyhow::Context as _;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;
use wpware_core::{Lang, Options, Severity, output, scan};

/// Find web shells, backdoors and tampering in a WordPress install.
/// Read-only: files are never modified and PHP is never executed.
#[derive(Parser)]
#[command(name = "wpware", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan a WordPress folder
    Scan(ScanArgs),
    /// Check the WordPress database (read-only: SELECT statements only)
    Db(DbArgs),
}

#[derive(clap::Args)]
struct DbArgs {
    /// WordPress folder (the one containing wp-config.php)
    path: PathBuf,
    /// Output JSON
    #[arg(long)]
    json: bool,
    /// Write the report to a file instead of stdout
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// wp-config.php to read (default: <PATH>/wp-config.php, then its parent folder)
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Users registered within this many days count as "recent"
    #[arg(long, value_name = "DAYS", default_value_t = 30)]
    days: u32,
    /// Exit non-zero when a finding at or above this severity exists
    #[arg(long, value_enum, default_value = "low")]
    fail_on: Level,
    /// Lowest severity shown in the text report
    #[arg(long, value_enum, default_value = "low")]
    show: Level,
    /// Language of the report: ja (Japanese) or en (English)
    #[arg(long, value_enum, default_value = "ja")]
    lang: LangArg,
}

#[derive(Clone, Copy, ValueEnum)]
enum Level {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<Level> for Severity {
    fn from(l: Level) -> Self {
        match l {
            Level::Info => Severity::Info,
            Level::Low => Severity::Low,
            Level::Medium => Severity::Medium,
            Level::High => Severity::High,
            Level::Critical => Severity::Critical,
        }
    }
}

#[derive(clap::Args)]
struct ScanArgs {
    /// WordPress folder (the one containing wp-includes/)
    path: PathBuf,
    /// Output JSON
    #[arg(long, conflicts_with = "sarif")]
    json: bool,
    /// Output SARIF 2.1.0 (GitHub code scanning)
    #[arg(long)]
    sarif: bool,
    /// Write the report to a file instead of stdout
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// Never use the network; verify with cached checksums only
    #[arg(long)]
    offline: bool,
    /// Skip verification against official checksums
    #[arg(long)]
    no_checksums: bool,
    /// Checksum cache directory
    #[arg(long, value_name = "DIR")]
    cache_dir: Option<PathBuf>,
    /// Extra YARA rules file (repeatable)
    #[arg(long = "rules", value_name = "FILE")]
    rules: Vec<PathBuf>,
    /// Skip files larger than this many bytes
    #[arg(long, value_name = "BYTES", default_value_t = 16 * 1024 * 1024)]
    max_size: u64,
    /// Exit non-zero when a finding at or above this severity exists
    #[arg(long, value_enum, default_value = "low")]
    fail_on: Level,
    /// Lowest severity shown in the text report
    #[arg(long, value_enum, default_value = "low")]
    show: Level,
    /// Ignore file (TOML) listing reviewed findings to silence
    #[arg(long, value_name = "FILE")]
    ignore_file: Option<PathBuf>,
    /// Print an ignore-file template for the current findings instead of the report
    #[arg(long, conflicts_with_all = ["json", "sarif"])]
    emit_ignore: bool,
    /// Compare with this baseline file and report only what is new
    /// (the file is created on the first run)
    #[arg(long, value_name = "FILE")]
    baseline: Option<PathBuf>,
    /// After comparing, replace the baseline with the current state
    #[arg(long, requires = "baseline")]
    update_baseline: bool,
    /// Language of the report: ja (Japanese) or en (English)
    #[arg(long, value_enum, default_value = "ja")]
    lang: LangArg,
}

#[derive(Clone, Copy, ValueEnum)]
enum LangArg {
    Ja,
    En,
}

/// Exit codes: 0 = nothing at or above --fail-on, 1 = error,
/// 2 = low/medium, 3 = high, 4 = critical.
fn exit_code(max: Option<Severity>, fail_on: Severity) -> u8 {
    match max {
        Some(s) if s >= fail_on => match s {
            Severity::Critical => 4,
            Severity::High => 3,
            _ => 2,
        },
        _ => 0,
    }
}

fn run(args: ScanArgs) -> anyhow::Result<u8> {
    let mut opts = Options {
        offline: args.offline,
        no_checksums: args.no_checksums,
        max_file_size: args.max_size,
        lang: match args.lang {
            LangArg::Ja => Lang::Ja,
            LangArg::En => Lang::En,
        },
        ..Options::default()
    };
    if let Some(dir) = args.cache_dir {
        opts.cache_dir = dir;
    }
    for path in &args.rules {
        let src = std::fs::read_to_string(path).with_context(|| {
            opts.lang.pick(
                format!("ルールのファイル {} を読めません", path.display()),
                format!("cannot read rules file {}", path.display()),
            )
        })?;
        opts.extra_rules.push((path.display().to_string(), src));
    }

    eprintln!(
        "{} {}",
        opts.lang.pick("調べています:", "Scanning:"),
        args.path.display()
    );
    if let Some(path) = &args.ignore_file {
        let src = std::fs::read_to_string(path).with_context(|| {
            opts.lang.pick(
                format!("除外のファイル {} を読めません", path.display()),
                format!("cannot read ignore file {}", path.display()),
            )
        })?;
        let list = wpware_core::ignore::IgnoreList::parse(&src).map_err(|e| {
            anyhow::anyhow!(
                "{}: {e}",
                opts.lang.pick(
                    format!(
                        "除外のファイル {} の書き方が正しくありません",
                        path.display()
                    ),
                    format!("invalid ignore file {}", path.display()),
                )
            )
        })?;
        // An ignore file inside the scanned folder could have been planted by an attacker.
        if let (Ok(f), Ok(root)) = (path.canonicalize(), args.path.canonicalize())
            && f.starts_with(&root)
        {
            eprintln!(
                "{}",
                opts.lang.pick(
                    "注意: 除外のファイルが、調べるフォルダの中にあります。攻撃者に書き換えられていないか確かめてください。",
                    "warning: the ignore file is inside the scanned folder; make sure an attacker has not edited it.",
                )
            );
        }
        opts.ignore = Some(std::sync::Arc::new(list));
    }

    let lang = opts.lang;
    let mut report = scan(&args.path, &opts)?;
    if let Some(path) = &args.baseline {
        compare_with_baseline(&mut report, path, &args.path, args.update_baseline, &opts)?;
    }

    let text = if args.emit_ignore {
        wpware_core::ignore::template(&report.findings)
    } else if args.json {
        output::json(&report)
    } else if args.sarif {
        output::sarif(&report)
    } else {
        {
            use std::io::IsTerminal as _;
            let color = args.output.is_none()
                && std::io::stdout().is_terminal()
                && std::env::var_os("NO_COLOR").is_none();
            output::human(&report, args.show.into(), color)
        }
    };
    match &args.output {
        Some(p) => std::fs::write(p, text).with_context(|| {
            lang.pick(
                format!("{} に書けません", p.display()),
                format!("cannot write {}", p.display()),
            )
        })?,
        None => print!("{text}"),
    }
    Ok(exit_code(report.max_severity(), args.fail_on.into()))
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Load the baseline (or create it on the first run), drop known findings and
/// add file changes; with `update`, store the current state afterwards.
fn compare_with_baseline(
    report: &mut wpware_core::Report,
    path: &std::path::Path,
    root: &std::path::Path,
    update: bool,
    opts: &Options,
) -> anyhow::Result<()> {
    use wpware_core::baseline::{Baseline, Summary, apply};
    let l = opts.lang;
    let shown = path.display().to_string();
    // A baseline inside the site could be swapped by an attacker to hide a web shell.
    if let (Some(dir), Ok(root)) = (path.parent(), root.canonicalize())
        && let Ok(dir) = (if dir.as_os_str().is_empty() {
            std::path::Path::new(".")
        } else {
            dir
        })
        .canonicalize()
        && dir.starts_with(&root)
    {
        eprintln!(
            "{}",
            l.pick(
                "注意: 基準のファイルが、調べるフォルダの中にあります。攻撃者に書き換えられないよう、サイトの外に置いてください。",
                "warning: the baseline file is inside the scanned folder; keep it outside the site so an attacker cannot edit it.",
            )
        );
    }
    let snapshot = Baseline::from_report(report, now());
    let save = |b: &Baseline| {
        b.save(path).with_context(|| {
            l.pick(
                format!("基準のファイル {shown} に書けません"),
                format!("cannot write baseline {shown}"),
            )
        })
    };
    match std::fs::read_to_string(path) {
        Ok(src) => {
            let base = Baseline::parse(&src).map_err(|e| {
                anyhow::anyhow!(
                    "{}: {e}",
                    l.pick(
                        format!("基準のファイル {shown} を読めません"),
                        format!("invalid baseline {shown}"),
                    )
                )
            })?;
            apply(report, &base, opts.ignore.as_deref(), &shown);
            if update {
                save(&snapshot)?;
                if let Some(s) = &mut report.baseline {
                    s.updated = true;
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            save(&snapshot)?;
            report.baseline = Some(Summary {
                path: shown,
                created: true,
                updated: false,
                created_at: snapshot.created_at,
                known: 0,
                added: 0,
                modified: 0,
                removed: 0,
            });
        }
        Err(e) => {
            return Err(anyhow::anyhow!(
                "{}: {e}",
                l.pick(
                    format!("基準のファイル {shown} を読めません"),
                    format!("cannot read baseline {shown}"),
                )
            ));
        }
    }
    Ok(())
}

fn run_db(args: DbArgs) -> anyhow::Result<u8> {
    use wpware_core::db;
    let lang = match args.lang {
        LangArg::Ja => Lang::Ja,
        LangArg::En => Lang::En,
    };
    // WordPress also looks for wp-config.php one folder up.
    let config = match &args.config {
        Some(c) => c.clone(),
        None => {
            let here = args.path.join("wp-config.php");
            let up = args.path.join("../wp-config.php");
            if !here.is_file() && up.is_file() {
                up
            } else {
                here
            }
        }
    };
    let src = std::fs::read(&config).with_context(|| {
        lang.pick(
            format!("{} を読めません", config.display()),
            format!("cannot read {}", config.display()),
        )
    })?;
    let mut cfg = db::parse_wp_config(&String::from_utf8_lossy(&src)).map_err(|e| {
        anyhow::anyhow!(
            "{}: {e}",
            lang.pick(
                format!("{} から接続先を読めません", config.display()),
                format!("cannot read database settings from {}", config.display()),
            )
        )
    })?;
    // For configs that read the password from the environment.
    if let Some(p) = std::env::var_os("WPWARE_DB_PASSWORD") {
        cfg.password = p.to_string_lossy().into_owned();
    }
    eprintln!(
        "{} {} ({})",
        lang.pick("データベースを読んでいます:", "Reading database:"),
        cfg.name,
        args.path.display()
    );
    let snap = db::fetch(&cfg, args.days).map_err(|e| {
        anyhow::anyhow!(
            "{}: {e}",
            lang.pick("データベースにつなげません", "cannot query the database")
        )
    })?;
    let report = db::DbReport {
        tool: "wpware",
        version: env!("CARGO_PKG_VERSION"),
        lang,
        root: args.path.display().to_string(),
        database: cfg.name.clone(),
        table_prefix: cfg.prefix.clone(),
        admins: snap.admins.clone(),
        users_total: snap.users_total,
        findings: db::analyze(&snap, &args.path, args.days, lang),
    };
    let text = if args.json {
        output::json_db(&report)
    } else {
        use std::io::IsTerminal as _;
        let color = args.output.is_none()
            && std::io::stdout().is_terminal()
            && std::env::var_os("NO_COLOR").is_none();
        output::human_db(&report, args.show.into(), color)
    };
    match &args.output {
        Some(p) => std::fs::write(p, text).with_context(|| {
            lang.pick(
                format!("{} に書けません", p.display()),
                format!("cannot write {}", p.display()),
            )
        })?,
        None => print!("{text}"),
    }
    Ok(exit_code(report.max_severity(), args.fail_on.into()))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Scan(a) => run(a),
        Command::Db(a) => run_db(a),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes() {
        assert_eq!(exit_code(None, Severity::Low), 0);
        assert_eq!(exit_code(Some(Severity::Info), Severity::Low), 0);
        assert_eq!(exit_code(Some(Severity::Medium), Severity::Low), 2);
        assert_eq!(exit_code(Some(Severity::High), Severity::Critical), 0);
        assert_eq!(exit_code(Some(Severity::Critical), Severity::Low), 4);
    }
}
