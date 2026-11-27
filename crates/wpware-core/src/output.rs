//! Rendering a [`Report`] as Japanese text, JSON or SARIF 2.1.0.

use crate::finding::Severity;
use crate::scan::Report;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Human-readable Japanese report. Findings below `min` are only counted.
pub fn human(r: &Report, min: Severity) -> String {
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
    for f in &shown {
        let loc = match f.line {
            Some(l) => format!("{}:{l}", f.path),
            None => f.path.clone(),
        };
        let _ = writeln!(s, "[{}] {loc}", f.severity.label_ja());
        let _ = writeln!(s, "  {}", f.title);
        if !f.reason.is_empty() {
            let _ = writeln!(s, "  理由: {}", f.reason);
        }
        if let Some(u) = &f.deobfuscated {
            let _ = writeln!(
                s,
                "  ほどいた中身: {} 段の難読化（{}）をほどくと、次のコードになります{}",
                u.layers.len(),
                u.layers.join(" → "),
                u.sink
                    .as_deref()
                    .map_or(String::new(), |k| format!("（{k} で実行される形）")),
            );
            let _ = writeln!(s, "    {}", u.excerpt);
        }
        let _ = writeln!(s, "  次にすること: {}", f.next_step);
        let _ = writeln!(s, "  （{}）", f.rule_id);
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
            "（{hidden} 件は深刻度が低いので省きました。--show info で表示できます）"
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
