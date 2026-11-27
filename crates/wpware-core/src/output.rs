//! Rendering a [`Report`] as Japanese text, JSON or SARIF 2.1.0.

use crate::finding::Severity;
use crate::scan::Report;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Human-readable Japanese report. Findings below `min` are only counted.
pub fn human(r: &Report, min: Severity, color: bool) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "WPware {} — {}", r.version, r.root);
    match &r.wordpress {
        Some(wp) => {
            let _ = writeln!(s, "WordPress {}（{}）", wp.version, wp.locale);
        }
        None => s.push_str("WordPress の版は分かりませんでした\n"),
    }
    let _ = writeln!(
        s,
        "ファイル {} 件を調べました（うち {} 件は公式のファイルと一致したので、中身の検査を省きました）",
        r.files_total, r.files_official
    );
    s.push('\n');

    let shown: Vec<_> = r.findings.iter().filter(|f| f.severity >= min).collect();
    if shown.is_empty() {
        s.push_str("怪しいファイルは見つかりませんでした。\n");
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
            s,
            "{} {}",
            badge(top.severity, color),
            paint(path, "1", color)
        );
        for f in items {
            let line = f.line.map_or(String::new(), |l| format!("（{l} 行目）"));
            let sev = if items.len() > 1 {
                format!(" [{}]", f.severity.label_ja())
            } else {
                String::new()
            };
            let _ = writeln!(s, "  ● {}{line}{sev}", paint(&f.title, "1", color));
            if !f.reason.is_empty() {
                let _ = writeln!(s, "    {}", f.reason);
            }
            if let Some(u) = &f.deobfuscated {
                let _ = writeln!(
                    s,
                    "    ほどいた中身: {} 段の難読化（{}）をほどくと{}:",
                    u.layers.len(),
                    u.layers.join(" → "),
                    u.sink.as_deref().map_or(String::new(), |k| format!(
                        "、{k} で実行される次のコードになります"
                    )),
                );
                let _ = writeln!(s, "      {}", paint(&u.excerpt, "32", color));
            }
            let _ = writeln!(s, "    {}", paint(&format!("({})", f.rule_id), "2", color));
        }
        let _ = writeln!(
            s,
            "  {} {}",
            paint("→ 次にすること:", "36", color),
            top.next_step
        );
        s.push('\n');
    }

    let mut counts: BTreeMap<Severity, usize> = BTreeMap::new();
    for f in &r.findings {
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
            sev.label_ja(),
            counts.get(sev).copied().unwrap_or(0)
        )
    })
    .collect();
    let _ = writeln!(s, "まとめ: {}", summary.join(" / "));
    let hidden = r.findings.len() - shown.len();
    if hidden > 0 {
        let _ = writeln!(
            s,
            "（{hidden} 件は --show で指定した深刻度より低いので省きました。--show info ですべて表示できます）"
        );
    }
    for n in &r.notes {
        let _ = writeln!(s, "メモ: {n}");
    }
    if !r.skipped.is_empty() {
        let _ = writeln!(s, "調べていないファイル: {} 件", r.skipped.len());
        for k in r.skipped.iter().take(20) {
            let _ = writeln!(s, "  - {}: {}", k.path, k.reason);
        }
        if r.skipped.len() > 20 {
            let _ = writeln!(
                s,
                "  …ほか {} 件（--json で全部見られます）",
                r.skipped.len() - 20
            );
        }
    }
    if !shown.is_empty() {
        s.push_str(
            "\n見つかったものには、正常なファイルの誤検知が混ざることがあります。ファイルを消す前に、まずバックアップを取ってください。判断に迷ったら、専門家に相談してください。\n",
        );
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

fn badge(sev: Severity, color: bool) -> String {
    let label = format!("[{}]", sev.label_ja());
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
