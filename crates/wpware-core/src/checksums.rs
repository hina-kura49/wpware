//! Official checksums from wordpress.org, with an on-disk cache so scans can
//! run with `--offline`.
//!
//! The only network access in the whole tool happens here, and only to
//! `api.wordpress.org` / `downloads.wordpress.org`.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Known-good hashes for each file path (relative, `/`-separated).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    pub files: BTreeMap<String, FileHashes>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileHashes {
    /// Lowercase hex MD5 values; any one matching means the file is official.
    pub md5: Vec<String>,
    /// Lowercase hex SHA-256 values, when provided.
    pub sha256: Vec<String>,
}

impl FileHashes {
    pub fn matches(&self, md5: &str, sha256: &str) -> bool {
        if !self.sha256.is_empty() {
            return self.sha256.iter().any(|h| h == sha256);
        }
        self.md5.iter().any(|h| h == md5)
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    fn into_vec(self) -> Vec<String> {
        match self {
            OneOrMany::One(s) => vec![s.to_ascii_lowercase()],
            OneOrMany::Many(v) => v.into_iter().map(|s| s.to_ascii_lowercase()).collect(),
        }
    }
}

#[derive(Deserialize)]
struct CoreResponse {
    checksums: serde_json::Value,
}

#[derive(Deserialize)]
struct PluginResponse {
    files: BTreeMap<String, PluginFile>,
}

#[derive(Deserialize)]
struct PluginFile {
    md5: Option<OneOrMany>,
    sha256: Option<OneOrMany>,
}

/// Parse `https://api.wordpress.org/core/checksums/1.0/` output.
/// Returns `None` when the API answered `"checksums": false` (unknown version/locale).
pub fn parse_core(body: &[u8]) -> Result<Option<Manifest>, String> {
    let r: CoreResponse = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let obj = match r.checksums {
        serde_json::Value::Object(o) => o,
        _ => return Ok(None),
    };
    // Without `locale` the API nests by version: {"checksums": {"6.5": {...}}},
    // and an unknown version comes back as {"checksums": {"9.9.9": false}}.
    let obj = if obj.len() == 1 && obj.values().next().is_some_and(|v| !v.is_string()) {
        match obj.into_iter().next() {
            Some((_, serde_json::Value::Object(inner))) => inner,
            _ => return Ok(None),
        }
    } else {
        obj
    };
    if obj.is_empty() {
        return Ok(None);
    }
    let mut files = BTreeMap::new();
    for (path, v) in obj {
        if let serde_json::Value::String(h) = v {
            files.insert(
                path,
                FileHashes {
                    md5: vec![h.to_ascii_lowercase()],
                    sha256: vec![],
                },
            );
        }
    }
    Ok(Some(Manifest { files }))
}

/// Parse `https://downloads.wordpress.org/plugin-checksums/<slug>/<ver>.json`.
pub fn parse_plugin(body: &[u8]) -> Result<Manifest, String> {
    let r: PluginResponse = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    let files = r
        .files
        .into_iter()
        .map(|(path, f)| {
            (
                path,
                FileHashes {
                    md5: f.md5.map(OneOrMany::into_vec).unwrap_or_default(),
                    sha256: f.sha256.map(OneOrMany::into_vec).unwrap_or_default(),
                },
            )
        })
        .collect();
    Ok(Manifest { files })
}

/// Where checksums come from.
pub struct Store {
    cache_dir: PathBuf,
    offline: bool,
    agent: Option<ureq::Agent>,
}

/// Why a manifest is unavailable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unavailable {
    /// `--offline` and nothing cached.
    NotCached,
    /// wordpress.org does not know this version / plugin.
    Unknown,
    /// Network or parse error.
    Error(String),
}

impl Store {
    pub fn new(cache_dir: PathBuf, offline: bool) -> Self {
        let agent = (!offline).then(|| {
            ureq::Agent::config_builder()
                .timeout_global(Some(Duration::from_secs(30)))
                .user_agent(concat!("wpware/", env!("CARGO_PKG_VERSION")))
                .build()
                .new_agent()
        });
        Self {
            cache_dir,
            offline,
            agent,
        }
    }

    /// `$XDG_CACHE_HOME/wpware`, `~/Library/Caches/wpware` (macOS),
    /// `%LOCALAPPDATA%\wpware` (Windows) or `~/.cache/wpware`.
    pub fn default_cache_dir() -> PathBuf {
        let env = |k: &str| {
            std::env::var_os(k)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let base = if cfg!(windows) {
            env("LOCALAPPDATA")
        } else if let Some(x) = env("XDG_CACHE_HOME") {
            Some(x)
        } else if cfg!(target_os = "macos") {
            env("HOME").map(|h| h.join("Library/Caches"))
        } else {
            env("HOME").map(|h| h.join(".cache"))
        };
        base.unwrap_or_else(std::env::temp_dir).join("wpware")
    }

    pub fn core(&self, version: &str, locale: &str) -> Result<Manifest, Unavailable> {
        check_component(version)?;
        check_component(locale)?;
        let rel = format!("core/{version}-{locale}.json");
        let url = format!(
            "https://api.wordpress.org/core/checksums/1.0/?version={version}&locale={locale}"
        );
        let body = self.fetch(&rel, &url)?;
        match parse_core(&body) {
            Ok(Some(m)) => Ok(m),
            Ok(None) => {
                let _ = std::fs::remove_file(self.cache_dir.join(&rel));
                Err(Unavailable::Unknown)
            }
            Err(e) => Err(Unavailable::Error(e)),
        }
    }

    pub fn plugin(&self, slug: &str, version: &str) -> Result<Manifest, Unavailable> {
        check_component(slug)?;
        check_component(version)?;
        let rel = format!("plugins/{slug}/{version}.json");
        let url = format!("https://downloads.wordpress.org/plugin-checksums/{slug}/{version}.json");
        let body = self.fetch(&rel, &url)?;
        parse_plugin(&body).map_err(Unavailable::Error)
    }

    fn fetch(&self, rel: &str, url: &str) -> Result<Vec<u8>, Unavailable> {
        let cached = self.cache_dir.join(rel);
        if let Ok(body) = std::fs::read(&cached) {
            return Ok(body);
        }
        let Some(agent) = &self.agent else {
            debug_assert!(self.offline);
            return Err(Unavailable::NotCached);
        };
        let mut resp = match agent.get(url).call() {
            Ok(r) => r,
            Err(ureq::Error::StatusCode(404)) => return Err(Unavailable::Unknown),
            Err(e) => return Err(Unavailable::Error(e.to_string())),
        };
        let body = resp
            .body_mut()
            .with_config()
            .limit(64 * 1024 * 1024)
            .read_to_vec()
            .map_err(|e| Unavailable::Error(e.to_string()))?;
        write_cache(&cached, &body);
        Ok(body)
    }
}

fn write_cache(path: &Path, body: &[u8]) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, body).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

/// Version strings and slugs end up in URLs and cache paths; keep them tame.
fn check_component(s: &str) -> Result<(), Unavailable> {
    let ok = !s.is_empty()
        && s.len() <= 100
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(Unavailable::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_response() {
        let body = br#"{"checksums":{"wp-login.php":"ABCDEF","index.php":"123"}}"#;
        let m = parse_core(body).unwrap().unwrap();
        assert_eq!(m.files["wp-login.php"].md5, ["abcdef"]);
        assert!(parse_core(br#"{"checksums":false}"#).unwrap().is_none());
        assert!(
            parse_core(br#"{"checksums":{"9.9.9":false}}"#)
                .unwrap()
                .is_none()
        );
        let nested = br#"{"checksums":{"6.5":{"index.php":"aa"}}}"#;
        assert_eq!(
            parse_core(nested).unwrap().unwrap().files["index.php"].md5,
            ["aa"]
        );
    }

    #[test]
    fn plugin_response_with_arrays() {
        let body = br#"{"plugin":"x","version":"1","files":{"a.php":{"md5":"AA","sha256":"bb"},"b.php":{"md5":["c1","c2"],"sha256":["d1","d2"]}}}"#;
        let m = parse_plugin(body).unwrap();
        assert!(m.files["a.php"].matches("zz", "bb"));
        assert!(!m.files["a.php"].matches("aa", "zz"));
        assert!(m.files["b.php"].matches("", "d2"));
    }

    #[test]
    fn rejects_path_tricks() {
        assert!(check_component("../etc").is_err());
        assert!(check_component("6.7.1").is_ok());
        assert!(check_component("a/b").is_err());
    }

    #[test]
    fn offline_reads_cache_only() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(dir.path().to_path_buf(), true);
        assert_eq!(store.core("6.7", "ja"), Err(Unavailable::NotCached));
        write_cache(
            &dir.path().join("core/6.7-ja.json"),
            br#"{"checksums":{"index.php":"aa"}}"#,
        );
        assert_eq!(store.core("6.7", "ja").unwrap().files.len(), 1);
    }
}
