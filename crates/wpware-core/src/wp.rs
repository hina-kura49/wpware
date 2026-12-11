//! Reading facts about a WordPress install without executing any PHP.

use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

/// Core version and locale read from `wp-includes/version.php`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreInfo {
    pub version: String,
    pub locale: String,
}

static VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\$wp_version\s*=\s*['"]([0-9A-Za-z.\-]+)['"]\s*;"#).unwrap());
static LOCALE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\$wp_local_package\s*=\s*['"]([A-Za-z_]+)['"]\s*;"#).unwrap());
static PLUGIN_VERSION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?mi)^[ \t/*#@]*Version:\s*([0-9A-Za-z.\-]+)").unwrap());
static PLUGIN_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?mi)^[ \t/*#@]*Plugin Name:\s*\S").unwrap());

pub fn parse_version_php(src: &str) -> Option<CoreInfo> {
    let version = VERSION_RE.captures(src)?.get(1)?.as_str().to_owned();
    let locale = LOCALE_RE
        .captures(src)
        .and_then(|c| c.get(1))
        .map_or_else(|| "en_US".to_owned(), |m| m.as_str().to_owned());
    Some(CoreInfo { version, locale })
}

pub fn read_core_info(root: &Path) -> Option<CoreInfo> {
    let src = std::fs::read(root.join("wp-includes/version.php")).ok()?;
    parse_version_php(&String::from_utf8_lossy(&src))
}

/// An installed plugin whose version could be read from its header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginInfo {
    pub slug: String,
    pub version: String,
}

/// Parse a plugin's main-file header (only the first 8 KiB, like WordPress).
pub fn parse_plugin_header(src: &str) -> Option<String> {
    let head: String = src.chars().take(8192).collect();
    PLUGIN_NAME_RE.find(&head)?;
    Some(
        PLUGIN_VERSION_RE
            .captures(&head)?
            .get(1)?
            .as_str()
            .to_owned(),
    )
}

/// Find plugins under `wp-content/plugins/<slug>/` with a readable version.
/// Single-file plugins (`wp-content/plugins/foo.php`) are skipped.
pub fn find_plugins(root: &Path) -> Vec<PluginInfo> {
    let dir = root.join("wp-content/plugins");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_dir() {
            continue; // also rejects symlinks
        }
        let slug = entry.file_name().to_string_lossy().into_owned();
        let Ok(files) = std::fs::read_dir(entry.path()) else {
            continue;
        };
        let mut mains: Vec<_> = files
            .flatten()
            .filter(|f| f.file_type().is_ok_and(|t| t.is_file()))
            .filter(|f| f.path().extension().is_some_and(|e| e == "php"))
            .collect();
        mains.sort_by_key(|f| f.file_name());
        for f in mains {
            let Ok(meta) = f.metadata() else { continue };
            if meta.len() > 1024 * 1024 {
                continue;
            }
            let Ok(src) = std::fs::read(f.path()) else {
                continue;
            };
            if let Some(version) = parse_plugin_header(&String::from_utf8_lossy(&src)) {
                out.push(PluginInfo {
                    slug: slug.clone(),
                    version,
                });
                break;
            }
        }
    }
    out.sort_by(|a, b| a.slug.cmp(&b.slug));
    out
}

/// Traces of a core update that WordPress started but may not have finished.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingUpdate {
    /// Unix time from `.maintenance` (`$upgrading = …;`), when that file exists.
    pub maintenance_since: Option<i64>,
    /// Version of the release unpacked under `wp-content/upgrade/`, if any.
    pub target: Option<String>,
    /// Relative path of the unpacked release root
    /// (`wp-content/upgrade/wordpress-7.2-new-bundled-XXXX/wordpress`).
    pub bundle: Option<String>,
}

static UPGRADING_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$upgrading\s*=\s*(\d+)\s*;").unwrap());
/// Working folders WordPress unpacks update packages into, such as
/// `wordpress-7.2-new-bundled-6FRiZ6atofiUeqNi` or `wordpress-7.1.5-no-content-Ab12Cd`.
static UPGRADE_DIR_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^wordpress-(\d+\.\d+(?:\.\d+)?(?:-(?:alpha|beta|RC)[0-9.\-]*?)?)(?:-(?:new-bundled|no-content|partial-[0-9.]+))?-[A-Za-z0-9]{4,}$",
    )
    .unwrap()
});

pub fn parse_maintenance(src: &str) -> Option<i64> {
    UPGRADING_RE.captures(src)?.get(1)?.as_str().parse().ok()
}

/// Version from the name of an update working folder under `wp-content/upgrade/`.
pub fn parse_upgrade_dir(name: &str) -> Option<String> {
    Some(UPGRADE_DIR_RE.captures(name)?.get(1)?.as_str().to_owned())
}

/// Look for `.maintenance` and unpacked core releases in `wp-content/upgrade/`.
/// Returns `None` when there is no trace of a core update at all.
pub fn detect_pending_update(root: &Path) -> Option<PendingUpdate> {
    let maintenance_since = std::fs::read(root.join(".maintenance"))
        .ok()
        .map(|b| parse_maintenance(&String::from_utf8_lossy(&b)).unwrap_or(0));

    let mut found: Vec<(String, String)> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(root.join("wp-content/upgrade")) {
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                continue; // also rejects symlinks
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some(version) = parse_upgrade_dir(&name) else {
                continue;
            };
            let inner = entry.path().join("wordpress");
            if inner.join("wp-includes/version.php").is_file() {
                found.push((version, format!("wp-content/upgrade/{name}/wordpress")));
            }
        }
    }
    // Several leftovers are unusual; prefer the newest version for a stable answer.
    found.sort_by(|a, b| compare_versions(&a.0, &b.0).then_with(|| a.1.cmp(&b.1)));
    let (target, bundle) = found
        .pop()
        .map_or((None, None), |(v, b)| (Some(v), Some(b)));

    if maintenance_since.is_none() && target.is_none() {
        return None;
    }
    Some(PendingUpdate {
        maintenance_since: maintenance_since.filter(|t| *t > 0),
        target,
        bundle,
    })
}

/// Compare dotted versions numerically ("7.10" > "7.9"); suffixes sort after.
fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let parts = |s: &str| -> Vec<u64> {
        s.split(['.', '-'])
            .map_while(|p| p.parse::<u64>().ok())
            .collect()
    };
    parts(a).cmp(&parts(b)).then_with(|| a.cmp(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maintenance_file() {
        assert_eq!(
            parse_maintenance("<?php $upgrading = 1796777521; ?>"),
            Some(1796777521)
        );
        assert_eq!(parse_maintenance("<?php echo 1;"), None);
    }

    #[test]
    fn upgrade_dir_names() {
        assert_eq!(
            parse_upgrade_dir("wordpress-7.2-new-bundled-6FRiZ6atofiUeqNi").as_deref(),
            Some("7.2")
        );
        assert_eq!(
            parse_upgrade_dir("wordpress-7.1.5-no-content-Ab12Cd").as_deref(),
            Some("7.1.5")
        );
        assert_eq!(
            parse_upgrade_dir("wordpress-7.2.1-partial-0-Zz9Yy8Xx").as_deref(),
            Some("7.2.1")
        );
        assert_eq!(
            parse_upgrade_dir("wordpress-7.3-RC1-new-bundled-q1w2e3r4").as_deref(),
            Some("7.3-RC1")
        );
        assert_eq!(parse_upgrade_dir("akismet-5.6-abcd1234"), None);
        assert_eq!(parse_upgrade_dir("index.php"), None);
    }

    #[test]
    fn version_order() {
        use std::cmp::Ordering::*;
        assert_eq!(compare_versions("7.10", "7.9"), Greater);
        assert_eq!(compare_versions("7.2", "7.2.1"), Less);
    }

    #[test]
    fn version_php() {
        let src =
            "<?php\n$wp_version = '6.7.1';\n$wp_db_version = 58975;\n$wp_local_package = 'ja';\n";
        assert_eq!(
            parse_version_php(src),
            Some(CoreInfo {
                version: "6.7.1".into(),
                locale: "ja".into()
            })
        );
        let en = "<?php $wp_version = \"6.5\";";
        assert_eq!(parse_version_php(en).unwrap().locale, "en_US");
        assert!(parse_version_php("<?php echo 1;").is_none());
    }

    #[test]
    fn plugin_header() {
        let src = "<?php\n/**\n * Plugin Name: Hello\n * Version: 1.2.3\n */";
        assert_eq!(parse_plugin_header(src).as_deref(), Some("1.2.3"));
        assert!(parse_plugin_header("<?php\n/* Version: 1.0 */").is_none());
    }
}
