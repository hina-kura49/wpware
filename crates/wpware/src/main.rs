use anyhow::Context as _;
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;
use wpware_core::{Options, Severity, output, scan};

/// WordPress のサイトに仕込まれた Web シェル・裏口・改ざんを探します。
/// ファイルは読むだけで、PHP は実行しません。
#[derive(Parser)]
#[command(name = "wpware", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// WordPress のフォルダを調べる
    Scan(ScanArgs),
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
    /// WordPress を置いたフォルダ（wp-config.php があるところ）
    path: PathBuf,
    /// 結果を JSON で出す
    #[arg(long, conflicts_with = "sarif")]
    json: bool,
    /// 結果を SARIF（GitHub のコードスキャンの形式）で出す
    #[arg(long)]
    sarif: bool,
    /// 結果を標準出力ではなくファイルに書く
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,
    /// 通信しない（保存してあるチェックサムだけで照合する）
    #[arg(long)]
    offline: bool,
    /// 公式のチェックサムとの照合をしない
    #[arg(long)]
    no_checksums: bool,
    /// チェックサムを保存するフォルダ
    #[arg(long, value_name = "DIR")]
    cache_dir: Option<PathBuf>,
    /// 追加の YARA のルールのファイル（何度でも指定できる）
    #[arg(long = "rules", value_name = "FILE")]
    rules: Vec<PathBuf>,
    /// これより大きいファイルは読まない（バイト）
    #[arg(long, value_name = "BYTES", default_value_t = 16 * 1024 * 1024)]
    max_size: u64,
    /// この深刻度以上が見つかったら 0 以外で終わる
    #[arg(long, value_enum, default_value = "low")]
    fail_on: Level,
    /// 人が読む結果に出す深刻度の下限
    #[arg(long, value_enum, default_value = "low")]
    show: Level,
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
        ..Options::default()
    };
    if let Some(dir) = args.cache_dir {
        opts.cache_dir = dir;
    }
    for path in &args.rules {
        let src = std::fs::read_to_string(path)
            .with_context(|| format!("ルールのファイル {} を読めません", path.display()))?;
        opts.extra_rules.push((path.display().to_string(), src));
    }

    eprintln!("調べています: {}", args.path.display());
    let report = scan(&args.path, &opts)?;

    let text = if args.json {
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
        Some(p) => {
            std::fs::write(p, text).with_context(|| format!("{} に書けません", p.display()))?
        }
        None => print!("{text}"),
    }
    Ok(exit_code(report.max_severity(), args.fail_on.into()))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Scan(a) => run(a),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("エラー: {e:#}");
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
