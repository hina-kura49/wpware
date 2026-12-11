//! Rendering a [`Report`] as human-readable text (Japanese or English), JSON or SARIF 2.1.0.

use crate::finding::{Lang, Severity};
use crate::scan::Report;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Human-readable report in the report's language. Findings below `min` are only counted.
pub fn human(r: &Report, min: Severity, color: bool) -> String {
    let l = r.lang;
    let mut s = String::new();
    let _ = writeln!(s, "WPware {} — {}", r.version, r.root);
    match &r.wordpress {
        Some(wp) => {
            let _ = writeln!(
                s,
                "{}",
                l.pick(
                    format!("WordPress {}（{}）", wp.version, wp.locale),
                    format!("WordPress {} ({})", wp.version, wp.locale)
                )
            );
        }
        None => s.push_str(l.pick(
            "WordPress の版は分かりませんでした\n",
            "WordPress version unknown\n",
        )),
    }
    let _ = writeln!(
        s,
        "{}",
        l.pick(
            format!("ファイル {} 件を調べました（うち {} 件は公式のファイルと一致したので、中身の検査を省きました）", r.files_total, r.files_official),
            format!("Scanned {} files ({} matched official checksums and were set aside)", r.files_total, r.files_official),
        )
    );
    s.push('\n');

    let hidden = render_findings(&mut s, &r.findings, min, color, l);
    if hidden > 0 {
        let _ = writeln!(
            s,
            "{}",
            l.pick(
                format!("（{hidden} 件は --show で指定した深刻度より低いので省きました。--show info ですべて表示できます）"),
                format!("({hidden} below the --show level were hidden; use --show info to see everything)"),
            )
        );
    }
    if !r.suppressed.is_empty() {
        let _ = writeln!(
            s,
            "{}",
            l.pick(
                format!(
                    "（{} 件は除外のファイルで除外しました。一覧は --json で見られます）",
                    r.suppressed.len()
                ),
                format!(
                    "({} silenced by the ignore file; see --json for the list)",
                    r.suppressed.len()
                ),
            )
        );
    }
    if let Some(b) = &r.baseline {
        let _ = writeln!(s, "{}", baseline_line(b, l));
    }
    for n in &r.notes {
        let _ = writeln!(s, "{} {n}", l.pick("メモ:", "Note:"));
    }
    if !r.skipped.is_empty() {
        let _ = writeln!(
            s,
            "{}",
            l.pick(
                format!("調べていないファイル: {} 件", r.skipped.len()),
                format!("Not scanned: {} file(s)", r.skipped.len())
            )
        );
        for k in r.skipped.iter().take(20) {
            let _ = writeln!(s, "  - {}: {}", k.path, k.reason);
        }
        if r.skipped.len() > 20 {
            let more = r.skipped.len() - 20;
            let _ = writeln!(
                s,
                "{}",
                l.pick(
                    format!("  …ほか {more} 件（--json で全部見られます）"),
                    format!("  …and {more} more (see --json)")
                )
            );
        }
    }
    if r.findings.len() > hidden {
        s.push_str(l.pick(
            "\n見つかったものには、正常なファイルの誤検知が混ざることがあります。ファイルを消す前に、まずバックアップを取ってください。判断に迷ったら、専門家に相談してください。\n",
            "\nFindings can include false positives. Take a backup before deleting anything, and ask a professional if you are unsure.\n",
        ));
    }
    s
}

fn paint(text: &str, code: &str, color: bool) -> String {
    if color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_owned()
    }
}

fn badge(sev: Severity, l: Lang, color: bool) -> String {
    let label = format!("[{}]", sev.label(l));
    let code = match sev {
        Severity::Critical => "1;97;41",
        Severity::High => "1;31",
        Severity::Medium => "1;33",
        Severity::Low => "36",
        Severity::Info => "2",
    };
    paint(&label, code, color)
}

pub fn json(r: &Report) -> String {
    serde_json::to_string_pretty(r).expect("report serialises")
}

/// SARIF 2.1.0, accepted by GitHub code scanning.
pub fn sarif(r: &Report) -> String {
    let mut rules: BTreeMap<&str, Value> = BTreeMap::new();
    for f in &r.findings {
        rules.entry(&f.rule_id).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "name": f.rule_id.replace('.', "_"),
                "shortDescription": { "text": f.title },
                "fullDescription": { "text": f.reason },
                "help": { "text": f.next_step },
                "defaultConfiguration": { "level": f.severity.sarif_level() },
                "properties": {
                    "tags": ["security", format!("{:?}", f.category).to_lowercase()],
                    "security-severity": security_severity(f.severity),
                }
            })
        });
    }
    let results: Vec<Value> = r
        .findings
        .iter()
        .map(|f| {
            let mut text = format!("{}: {}", f.title, f.reason);
            if let Some(u) = &f.deobfuscated {
                let _ = write!(
                    text,
                    " / ほどいた中身（{} 段）: {}",
                    u.layers.len(),
                    u.excerpt
                );
            }
            let mut loc = json!({
                "physicalLocation": {
                    "artifactLocation": { "uri": f.path, "uriBaseId": "%SRCROOT%" }
                }
            });
            if let Some(line) = f.line {
                loc["physicalLocation"]["region"] = json!({ "startLine": line });
            }
            json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": text },
                "locations": [loc],
                "properties": { "severity": f.severity.to_string() }
            })
        })
        .collect();
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "WPware",
                "version": r.version,
                "informationUri": "https://github.com/hina-kura49/wpware",
                "rules": rules.into_values().collect::<Vec<_>>(),
            }},
            "results": results,
        }]
    });
    serde_json::to_string_pretty(&doc).expect("sarif serialises")
}

fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
        Severity::Info => "0.0",
    }
}

fn baseline_line(b: &crate::baseline::Summary, l: Lang) -> String {
    if b.created {
        return l.pick(
            format!("基準のファイル {} を作りました。次からは、これと比べて新しいものだけを出します。", b.path),
            format!("Created the baseline {}. From now on only what is new compared with it is reported.", b.path),
        );
    }
    let when = crate::scan::format_utc(b.created_at);
    let mut line = l.pick(
        format!(
            "基準 {}（{when}）と比べました: 前からある {} 件は省きました。ファイルの変化は 追加 {} / 変更 {} / 削除 {}。",
            b.path, b.known, b.added, b.modified, b.removed
        ),
        format!(
            "Compared with the baseline {} ({when}): {} known finding(s) hidden. Files added {} / modified {} / removed {}.",
            b.path, b.known, b.added, b.modified, b.removed
        ),
    );
    if b.updated {
        line.push_str(l.pick(
            "基準を今の状態に更新しました。",
            " The baseline now holds the current state.",
        ));
    }
    line
}

/// Findings grouped by file, then the per-severity summary. Returns how many
/// findings were hidden by `min`.
fn render_findings(
    s: &mut String,
    findings: &[crate::finding::Finding],
    min: Severity,
    color: bool,
    l: Lang,
) -> usize {
    let shown: Vec<_> = findings.iter().filter(|f| f.severity >= min).collect();
    if shown.is_empty() {
        s.push_str(l.pick(
            "怪しいファイルは見つかりませんでした。\n",
            "No suspicious files found.\n",
        ));
    }
    // Group by file, keeping the order of the most severe finding of each file.
    let mut groups: Vec<(&str, Vec<&crate::finding::Finding>)> = Vec::new();
    for f in &shown {
        match groups.iter_mut().find(|(p, _)| *p == f.path) {
            Some((_, v)) => v.push(f),
            None => groups.push((&f.path, vec![f])),
        }
    }
    for (path, items) in &groups {
        let top = items[0];
        let _ = writeln!(
            *s,
            "{} {}",
            badge(top.severity, l, color),
            paint(path, "1", color)
        );
        for f in items {
            let line = f.line.map_or(String::new(), |n| {
                l.pick(format!("（{n} 行目）"), format!(" (line {n})"))
            });
            let sev = if items.len() > 1 {
                format!(" [{}]", f.severity.label(l))
            } else {
                String::new()
            };
            let _ = writeln!(*s, "  ● {}{line}{sev}", paint(&f.title, "1", color));
            if !f.reason.is_empty() {
                let _ = writeln!(*s, "    {}", f.reason);
            }
            if let Some(u) = &f.deobfuscated {
                let n = u.layers.len();
                let chain = u.layers.join(" → ");
                let head = match (l, u.sink.as_deref()) {
                    (Lang::Ja, Some(k)) => format!(
                        "ほどいた中身: {n} 段の難読化（{chain}）をほどくと、{k} で実行される次のコードになります:"
                    ),
                    (Lang::Ja, None) => {
                        format!("ほどいた中身: {n} 段の難読化（{chain}）をほどくと:")
                    }
                    (Lang::En, Some(k)) => {
                        format!("Unwrapped {n} layer(s) ({chain}); this is the code passed to {k}:")
                    }
                    (Lang::En, None) => format!("Unwrapped {n} layer(s) ({chain}):"),
                };
                let _ = writeln!(*s, "    {head}");
                let _ = writeln!(*s, "      {}", paint(&u.excerpt, "32", color));
            }
            let _ = writeln!(*s, "    {}", paint(&format!("({})", f.rule_id), "2", color));
        }
        let _ = writeln!(
            *s,
            "  {} {}",
            paint(l.pick("→ 次にすること:", "→ Next step:"), "36", color),
            top.next_step
        );
        s.push('\n');
    }

    let mut counts: BTreeMap<Severity, usize> = BTreeMap::new();
    for f in findings {
        *counts.entry(f.severity).or_default() += 1;
    }
    let summary: Vec<String> = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ]
    .iter()
    .map(|sev| {
        format!(
            "{} {}",
            l.pick(sev.label_ja(), &sev.to_string()),
            counts.get(sev).copied().unwrap_or(0)
        )
    })
    .collect();
    let _ = writeln!(
        *s,
        "{} {}",
        l.pick("まとめ:", "Summary:"),
        summary.join(" / ")
    );
    findings.len() - shown.len()
}

/// Human-readable report of `wpware db`.
pub fn human_db(r: &crate::db::DbReport, min: Severity, color: bool) -> String {
    let l = r.lang;
    let mut s = String::new();
    let _ = writeln!(s, "WPware {} — {}", r.version, r.root);
    let _ = writeln!(
        s,
        "{}",
        l.pick(
            format!(
                "データベース {}（接頭辞 {}）を読むだけで調べました。書き込みはしていません。",
                r.database, r.table_prefix
            ),
            format!(
                "Read database {} (prefix {}) in a read-only transaction. Nothing was written.",
                r.database, r.table_prefix
            ),
        )
    );
    s.push('\n');
    let hidden = render_findings(&mut s, &r.findings, min, color, l);
    if hidden > 0 {
        let _ = writeln!(
            s,
            "{}",
            l.pick(
                format!("（{hidden} 件は --show で指定した深刻度より低いので省きました。--show info ですべて表示できます）"),
                format!("({hidden} below the --show level were hidden; use --show info to see everything)"),
            )
        );
    }
    s
}

/// JSON report of `wpware db`.
pub fn json_db(r: &crate::db::DbReport) -> String {
    let mut s = serde_json::to_string_pretty(r).expect("report serializes");
    s.push('\n');
    s
}
