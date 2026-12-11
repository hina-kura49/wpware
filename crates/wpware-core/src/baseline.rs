//! Baselines: remember what a site looked like, then report only what is new.
//!
//! A baseline is a small JSON file with the hash of every file and the identity
//! of every finding from one scan. Comparing a later scan against it
//!
//! - hides findings that were already there (they were reviewed, or at least
//!   already reported), and
//! - adds findings for PHP and server-config files that appeared, changed or
//!   disappeared since then, unless they match the official wordpress.org
//!   checksums (core and plugin updates are therefore not "changes").
//!
//! The baseline is never updated implicitly: a new web shell keeps showing up
//! on every run until someone reviews it and accepts the state with
//! `--update-baseline`.

use crate::finding::{Category, Finding, Lang, Severity};
use crate::ignore::IgnoreList;
use crate::locations;
use crate::scan::{Report, format_utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Version of the file format, bumped on incompatible changes.
pub const FORMAT: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Baseline {
    pub format: u32,
    /// WPware version that wrote the file.
    pub tool_version: String,
    /// Unix time the snapshot was taken.
    pub created_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wordpress: Option<String>,
    pub files: BTreeMap<String, FileState>,
    pub findings: BTreeSet<FindingKey>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileState {
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub official: bool,
}

/// What identifies "the same finding" across scans. The line number is left out
/// on purpose: unrelated edits above it would make an old finding look new.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct FindingKey {
    pub rule_id: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl FindingKey {
    pub fn of(f: &Finding) -> Self {
        Self {
            rule_id: f.rule_id.clone(),
            path: f.path.clone(),
            sha256: f.sha256.clone(),
        }
    }
}

/// How a scan compared with its baseline (part of the JSON report).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub path: String,
    /// The baseline did not exist and was written by this run.
    pub created: bool,
    /// The baseline was replaced with this run's state (`--update-baseline`).
    pub updated: bool,
    /// When the compared baseline was taken (Unix time).
    pub created_at: i64,
    /// Findings hidden because the baseline already had them.
    pub known: usize,
    pub added: usize,
    pub modified: usize,
    pub removed: usize,
}

impl Baseline {
    /// Snapshot of a finished scan. Call before [`apply`], which removes known findings.
    pub fn from_report(r: &Report, now: i64) -> Self {
        Self {
            format: FORMAT,
            tool_version: r.version.to_owned(),
            created_at: now,
            wordpress: r.wordpress.as_ref().map(|w| w.version.clone()),
            files: r
                .files
                .iter()
                .map(|f| {
                    (
                        f.path.clone(),
                        FileState {
                            size: f.size,
                            sha256: f.sha256.clone(),
                            official: f.official,
                        },
                    )
                })
                .collect(),
            findings: r
                .findings
                .iter()
                .chain(r.suppressed.iter().map(|s| &s.finding))
                .map(FindingKey::of)
                .collect(),
        }
    }

    pub fn parse(src: &str) -> Result<Self, String> {
        let b: Self = serde_json::from_str(src).map_err(|e| e.to_string())?;
        if b.format != FORMAT {
            return Err(format!("unsupported baseline format {}", b.format));
        }
        Ok(b)
    }

    pub fn to_json(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("baseline serializes");
        s.push('\n');
        s
    }

    /// Write atomically, so an interrupted run never leaves a truncated baseline.
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, self.to_json())?;
        std::fs::rename(&tmp, path)
    }
}

/// Files whose appearance or change matters even when no detector fires:
/// anything PHP can execute, plus server configuration.
pub fn is_watched(path: &str) -> bool {
    if locations::is_php_ext(path) {
        return true;
    }
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    matches!(
        name.as_str(),
        ".htaccess" | ".user.ini" | "php.ini" | "web.config"
    )
}

/// Compare `report` with `base`: drop findings the baseline already had, and add
/// findings for watched files that were added, modified or removed since then.
pub fn apply(report: &mut Report, base: &Baseline, ignore: Option<&IgnoreList>, shown_path: &str) {
    let l = report.lang;
    let before = report.findings.len();
    report
        .findings
        .retain(|f| !base.findings.contains(&FindingKey::of(f)));
    let known = before - report.findings.len();

    // A file that already has a new finding does not need a second "it changed" line.
    let flagged: BTreeSet<String> = report.findings.iter().map(|f| f.path.clone()).collect();
    let since = format_utc(base.created_at);
    let mut changes = Vec::new();
    let (mut added, mut modified, mut removed) = (0, 0, 0);

    for f in &report.files {
        if f.official || !is_watched(&f.path) {
            continue;
        }
        match base.files.get(&f.path) {
            None => {
                added += 1;
                if !flagged.contains(&f.path) {
                    changes.push(added_finding(l, &f.path, f.sha256.clone(), &since));
                }
            }
            Some(old) if old.size != f.size || old.sha256 != f.sha256 => {
                modified += 1;
                if !flagged.contains(&f.path) {
                    changes.push(modified_finding(l, &f.path, f.sha256.clone(), &since));
                }
            }
            Some(_) => {}
        }
    }
    let present: BTreeSet<&str> = report.files.iter().map(|f| f.path.as_str()).collect();
    for (path, old) in &base.files {
        if old.official || !is_watched(path) || present.contains(path.as_str()) {
            continue;
        }
        // Skipped files (unreadable, symlinks) are not "removed".
        if report.skipped.iter().any(|s| &s.path == path) {
            continue;
        }
        removed += 1;
        changes.push(removed_finding(l, path, &since));
    }

    let (changes, suppressed) = match ignore {
        Some(list) => list.apply(changes),
        None => (changes, Vec::new()),
    };
    report.findings.extend(changes);
    report.suppressed.extend(suppressed);
    report.findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
    });
    report.baseline = Some(Summary {
        path: shown_path.to_owned(),
        created: false,
        updated: false,
        created_at: base.created_at,
        known,
        added,
        modified,
        removed,
    });
}

fn is_config(path: &str) -> bool {
    !locations::is_php_ext(path)
}

fn change(
    l: Lang,
    rule_id: &str,
    severity: Severity,
    path: &str,
    title: (&str, &str),
    reason: (String, String),
    next: (&str, &str),
) -> Finding {
    Finding {
        rule_id: rule_id.into(),
        category: Category::Integrity,
        severity,
        path: path.into(),
        line: None,
        sha256: None,
        title: l.pick(title.0, title.1).into(),
        reason: l.pick(reason.0, reason.1),
        next_step: l.pick(next.0, next.1).into(),
        deobfuscated: None,
    }
}

fn added_finding(l: Lang, path: &str, sha: Option<String>, since: &str) -> Finding {
    let (kind_ja, kind_en) = if is_config(path) {
        ("サーバーの設定のファイル", "server configuration file")
    } else {
        ("PHP のファイル", "PHP file")
    };
    let mut f = change(
        l,
        "baseline.added",
        Severity::Medium,
        path,
        (
            "基準のあとに増えたファイル",
            "File added since the baseline",
        ),
        (
            format!(
                "{kind_ja}が、基準（{since}）のあとに増えました。公式のファイルとは一致しません。プラグインやテーマを入れた・更新したのでなければ、仕込まれた可能性があります。"
            ),
            format!(
                "This {kind_en} did not exist at the baseline ({since}) and does not match an official file. Unless you installed or updated a plugin or theme, it may have been planted."
            ),
        ),
        (
            "中身を確認してください。心当たりがあれば --update-baseline で基準を更新します。",
            "Inspect it. If it is expected, accept the current state with --update-baseline.",
        ),
    );
    f.sha256 = sha;
    f
}

fn modified_finding(l: Lang, path: &str, sha: Option<String>, since: &str) -> Finding {
    let mut f = change(
        l,
        "baseline.modified",
        Severity::Low,
        path,
        (
            "基準のあとに書き換えられたファイル",
            "File changed since the baseline",
        ),
        (
            format!(
                "基準（{since}）のときと中身が違います。テーマの編集や、wordpress.org 以外から入れたプラグインの更新でも変わります。"
            ),
            format!(
                "The content differs from the baseline ({since}). Theme edits and updates of plugins not hosted on wordpress.org also cause this."
            ),
        ),
        (
            "心当たりが無ければ、基準のときの中身（バックアップ）と見比べてください。問題なければ --update-baseline で基準を更新します。",
            "If you did not expect it, compare it with a backup from the baseline. If it is fine, accept it with --update-baseline.",
        ),
    );
    f.sha256 = sha;
    f
}

fn removed_finding(l: Lang, path: &str, since: &str) -> Finding {
    change(
        l,
        "baseline.removed",
        Severity::Info,
        path,
        (
            "基準のあとに消えたファイル",
            "File removed since the baseline",
        ),
        (
            format!("基準（{since}）にあったファイルが、今はありません。"),
            format!("This file existed at the baseline ({since}) and is gone now."),
        ),
        (
            "消した覚えがなければ確認してください。",
            "Check it if you did not remove it.",
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watched_files() {
        assert!(is_watched("wp-content/themes/x/functions.php"));
        assert!(is_watched("wp-content/uploads/a.phtml"));
        assert!(is_watched(".htaccess"));
        assert!(is_watched("wp-content/uploads/.user.ini"));
        assert!(!is_watched("wp-content/uploads/2024/01/photo.jpg"));
        assert!(!is_watched("wp-content/themes/x/style.css"));
    }

    #[test]
    fn rejects_other_formats() {
        let src = r#"{"format":99,"tool_version":"x","created_at":0,"files":{},"findings":[]}"#;
        assert!(Baseline::parse(src).is_err());
    }
}
