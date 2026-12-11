//! The result type shared by every detector.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Language of the human-facing text (titles, reasons, next steps).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    #[default]
    Ja,
    En,
}

impl Lang {
    /// Pick the text for this language.
    pub fn pick<T>(self, ja: T, en: T) -> T {
        match self {
            Lang::Ja => ja,
            Lang::En => en,
        }
    }
}

/// How bad a finding is. Ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// Japanese label used in the human-readable report.
    pub fn label_ja(self) -> &'static str {
        match self {
            Severity::Info => "参考",
            Severity::Low => "低",
            Severity::Medium => "中",
            Severity::High => "高",
            Severity::Critical => "重大",
        }
    }

    /// Label used in the human-readable report.
    pub fn label(self, lang: Lang) -> &'static str {
        match lang {
            Lang::Ja => self.label_ja(),
            Lang::En => match self {
                Severity::Info => "INFO",
                Severity::Low => "LOW",
                Severity::Medium => "MEDIUM",
                Severity::High => "HIGH",
                Severity::Critical => "CRITICAL",
            },
        }
    }

    /// SARIF `level` for this severity.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Info => "note",
            Severity::Low | Severity::Medium => "warning",
            Severity::High | Severity::Critical => "error",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        };
        f.write_str(s)
    }
}

/// Which detector produced the finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Mismatch against the official wordpress.org checksums.
    Integrity,
    /// A YARA rule matched.
    Signature,
    /// Statistical signs of obfuscation (entropy, long lines, ...).
    Heuristic,
    /// A file in a place where it should not be.
    Location,
    /// Problems while scanning (unreadable file, size limit, symlink ...).
    Scan,
    /// Something suspicious in the WordPress database (`wpware db`).
    Database,
    /// Not malicious, but a setting that makes attacks easier or leaks secrets.
    Hardening,
}

/// One suspicious thing found during a scan.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Stable identifier, e.g. `core.modified` or `yara.php_eval_decode`.
    pub rule_id: String,
    pub category: Category,
    pub severity: Severity,
    /// Path relative to the scanned root, always with `/` separators.
    pub path: String,
    /// 1-based line number, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// SHA-256 of the file content, when the file was read (used by ignore files).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Short title (Japanese).
    pub title: String,
    /// Why this was flagged (Japanese).
    pub reason: String,
    /// What the operator should do next (Japanese).
    pub next_step: String,
    /// Result of statically unwrapping obfuscation, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deobfuscated: Option<crate::deobf::Unwrapped>,
}
