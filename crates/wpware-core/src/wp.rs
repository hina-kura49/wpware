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

#[cfg(test)]
mod tests {
    use super::*;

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
