//! Ignore file: silence reviewed findings without hiding new ones.
//!
//! ```toml
//! [[ignore]]
//! rule = "location.mu_plugin"                    # rule ID, or "*"
//! path = "wp-content/mu-plugins/hosting-*.php"   # glob (`*`, `**`, `?`)
//! sha256 = "9f86d0…"                             # optional: only while the content is unchanged
//! reason = "Installed by the hosting provider"    # required: why this is fine
//! ```
//!
//! An entry matches a finding when **every** field it sets matches. Pinning
//! `sha256` is recommended: if the file is modified later, the finding comes back.
//!
//! The ignore file is never read from the scanned folder automatically, because
//! an attacker with write access there could use it to hide their files.

use crate::finding::Finding;
use globset::{GlobBuilder, GlobMatcher};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    #[serde(default)]
    ignore: Vec<RawEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    #[serde(default)]
    rule: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    reason: String,
}

struct Entry {
    rule: Option<String>,
    path: Option<GlobMatcher>,
    sha256: Option<String>,
}

/// A parsed ignore file.
pub struct IgnoreList {
    entries: Vec<Entry>,
}

impl std::fmt::Debug for IgnoreList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IgnoreList({} entries)", self.entries.len())
    }
}

/// A finding that an ignore entry silenced.
#[derive(Debug, Clone, Serialize)]
pub struct Suppressed {
    /// 0-based index of the matching `[[ignore]]` entry.
    pub entry: usize,
    pub finding: Finding,
}

impl IgnoreList {
    pub fn parse(src: &str) -> Result<Self, String> {
        let file: File = toml::from_str(src).map_err(|e| e.to_string())?;
        let mut entries = Vec::with_capacity(file.ignore.len());
        for (i, e) in file.ignore.into_iter().enumerate() {
            let n = i + 1;
            if e.reason.trim().is_empty() {
                return Err(format!("[[ignore]] #{n}: `reason` must not be empty"));
            }
            if e.rule.is_none() && e.path.is_none() && e.sha256.is_none() {
                return Err(format!(
                    "[[ignore]] #{n}: set at least one of `rule`, `path`, `sha256`"
                ));
            }
            if matches!(e.rule.as_deref(), Some("*")) && e.path.is_none() && e.sha256.is_none() {
                return Err(format!(
                    "[[ignore]] #{n}: `rule = \"*\"` needs a `path` or `sha256`"
                ));
            }
            let path = e
                .path
                .map(|p| {
                    GlobBuilder::new(&p)
                        .literal_separator(true)
                        .build()
                        .map(|g| g.compile_matcher())
                        .map_err(|err| format!("[[ignore]] #{n}: bad path pattern {p:?}: {err}"))
                })
                .transpose()?;
            let sha256 = e.sha256.map(|h| h.trim().to_ascii_lowercase());
            if let Some(h) = &sha256
                && (h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(format!(
                    "[[ignore]] #{n}: `sha256` must be 64 hex characters"
                ));
            }
            entries.push(Entry {
                rule: e.rule.filter(|r| r != "*"),
                path,
                sha256,
            });
        }
        Ok(Self { entries })
    }

    /// Index of the first entry that matches `f`.
    pub fn matching(&self, f: &Finding) -> Option<usize> {
        self.entries.iter().position(|e| {
            e.rule.as_ref().is_none_or(|r| *r == f.rule_id)
                && e.path.as_ref().is_none_or(|g| g.is_match(&f.path))
                && e.sha256
                    .as_ref()
                    .is_none_or(|h| f.sha256.as_deref() == Some(h.as_str()))
        })
    }

    /// Split findings into (kept, suppressed).
    pub fn apply(&self, findings: Vec<Finding>) -> (Vec<Finding>, Vec<Suppressed>) {
        let mut kept = Vec::new();
        let mut suppressed = Vec::new();
        for f in findings {
            match self.matching(&f) {
                Some(entry) => suppressed.push(Suppressed { entry, finding: f }),
                None => kept.push(f),
            }
        }
        (kept, suppressed)
    }
}

/// An ignore file that silences exactly the given findings, pinned to their
/// current content. Meant to be reviewed and edited by a person.
pub fn template(findings: &[Finding]) -> String {
    let mut s = String::from(
        "# WPware ignore file. Review every entry: only keep findings you have checked.\n\
         # Use with: wpware scan <PATH> --ignore-file <THIS FILE>\n",
    );
    for f in findings {
        let _ = write!(
            s,
            "\n# {} ({})\n[[ignore]]\nrule = {}\npath = {}\n",
            f.title,
            f.severity,
            toml_str(&f.rule_id),
            toml_str(&glob_escape(&f.path)),
        );
        if let Some(h) = &f.sha256 {
            let _ = writeln!(s, "sha256 = {}", toml_str(h));
        }
        s.push_str("reason = \"TODO: explain why this is fine\"\n");
    }
    s
}

fn toml_str(s: &str) -> String {
    toml::Value::String(s.to_owned()).to_string()
}

fn glob_escape(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    for c in p.chars() {
        if matches!(c, '*' | '?' | '[' | ']' | '{' | '}' | '\\') {
            out.push('[');
            out.push(c);
            out.push(']');
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Category, Severity};

    fn f(rule: &str, path: &str, sha: Option<&str>) -> Finding {
        Finding {
            rule_id: rule.into(),
            category: Category::Location,
            severity: Severity::Low,
            path: path.into(),
            line: None,
            sha256: sha.map(Into::into),
            title: "t".into(),
            reason: "r".into(),
            next_step: "n".into(),
            deobfuscated: None,
        }
    }

    const H: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn matches_all_given_fields() {
        let l = IgnoreList::parse(&format!(
            "[[ignore]]\nrule = \"location.mu_plugin\"\npath = \"wp-content/mu-plugins/host-*.php\"\nsha256 = \"{H}\"\nreason = \"host\"\n"
        ))
        .unwrap();
        assert_eq!(
            l.matching(&f(
                "location.mu_plugin",
                "wp-content/mu-plugins/host-a.php",
                Some(H)
            )),
            Some(0)
        );
        // Content changed → finding comes back.
        let other = "b".repeat(64);
        assert_eq!(
            l.matching(&f(
                "location.mu_plugin",
                "wp-content/mu-plugins/host-a.php",
                Some(&other)
            )),
            None
        );
        // Different rule or path → not matched.
        assert_eq!(
            l.matching(&f(
                "core.modified",
                "wp-content/mu-plugins/host-a.php",
                Some(H)
            )),
            None
        );
        assert_eq!(
            l.matching(&f(
                "location.mu_plugin",
                "wp-content/mu-plugins/sub/host-a.php",
                Some(H)
            )),
            None
        );
    }

    #[test]
    fn rejects_unsafe_or_broken_entries() {
        assert!(IgnoreList::parse("[[ignore]]\nreason = \"x\"\n").is_err());
        assert!(IgnoreList::parse("[[ignore]]\nrule = \"*\"\nreason = \"x\"\n").is_err());
        assert!(IgnoreList::parse("[[ignore]]\nrule = \"a\"\nreason = \"  \"\n").is_err());
        assert!(IgnoreList::parse("[[ignore]]\nrule = \"a\"\n").is_err());
        assert!(IgnoreList::parse("[[ignore]]\nsha256 = \"zz\"\nreason = \"x\"\n").is_err());
        assert!(IgnoreList::parse("[[ignore]]\nrule = \"a\"\nreason = \"x\"\ntypo = 1\n").is_err());
    }

    #[test]
    fn template_round_trips() {
        let findings = vec![f(
            "location.mu_plugin",
            "wp-content/mu-plugins/[odd]*.php",
            Some(H),
        )];
        let t = template(&findings);
        let l = IgnoreList::parse(&t).unwrap();
        assert_eq!(l.matching(&findings[0]), Some(0));
        assert_eq!(
            l.matching(&f(
                "location.mu_plugin",
                "wp-content/mu-plugins/oddX.php",
                Some(H)
            )),
            None
        );
    }
}
