//! Settings that are not malicious but make attacks easier or leak secrets.
//!
//! These never mean "you were hacked". They are reported as `hardening.*` so a
//! clean site can still get a short to-do list, and so a responder knows which
//! doors were open.

use crate::finding::{Category, Finding, Lang, Severity};
use regex::Regex;
use std::path::Path;
use std::sync::LazyLock;

fn finding(
    l: Lang,
    rule_id: &str,
    severity: Severity,
    path: &str,
    title: (&str, &str),
    reason: (&str, &str),
    next: (&str, &str),
) -> Finding {
    Finding {
        rule_id: rule_id.into(),
        category: Category::Hardening,
        severity,
        path: path.into(),
        line: None,
        sha256: None,
        title: l.pick(title.0, title.1).into(),
        reason: l.pick(reason.0, reason.1).into(),
        next_step: l.pick(next.0, next.1).into(),
        deobfuscated: None,
    }
}

static INI_DISPLAY_ERRORS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?im)^\s*display_errors\s*=\s*"?(on|1|true|yes|stdout|stderr)"?\s*(;.*)?$"#)
        .unwrap()
});
static HTACCESS_DISPLAY_ERRORS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s*php_(flag|value)\s+display_errors\s+(on|1|true)\s*$").unwrap()
});
static WP_DEBUG_TRUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)define\s*\(\s*['"]WP_DEBUG['"]\s*,\s*true\s*\)"#).unwrap());
static WP_DEBUG_DISPLAY_FALSE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)define\s*\(\s*['"]WP_DEBUG_DISPLAY['"]\s*,\s*(false|0)\s*\)"#).unwrap()
});
static FILE_EDIT_DISABLED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)define\s*\(\s*['"](DISALLOW_FILE_EDIT|DISALLOW_FILE_MODS)['"]\s*,\s*true\s*\)"#,
    )
    .unwrap()
});
static DENY_ALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^\s*(deny\s+from\s+all|require\s+all\s+denied)\b").unwrap());

fn name_of(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase()
}

/// Copies of wp-config.php that the web server would send as plain text.
pub fn is_config_backup(path: &str) -> bool {
    let name = name_of(path);
    if name == "wp-config.php" || name == "wp-config-sample.php" {
        return false;
    }
    let Some(rest) = name.strip_prefix("wp-config") else {
        return false;
    };
    // wp-config.php.bak, wp-config.php~, wp-config.old, wp-config-backup.php.txt, wp-config.php.save …
    !rest.ends_with(".php") || rest.contains(".php.")
}

/// Database dumps and site backups (by name), which should never be downloadable.
pub fn is_backup_archive(path: &str) -> bool {
    let name = name_of(path);
    if [".sql", ".sql.gz", ".sql.zip", ".sql.bz2", ".wpress"]
        .iter()
        .any(|e| name.ends_with(e))
    {
        return true;
    }
    let archive = [
        ".zip", ".tar", ".tar.gz", ".tgz", ".gz", ".7z", ".rar", ".bak",
    ]
    .iter()
    .any(|e| name.ends_with(e));
    archive && (name.contains("backup") || name.contains("dump") || name.contains("wordpress"))
}

/// Per-file checks on content and names.
pub fn check_file(rel: &str, data: &[u8], l: Lang) -> Vec<Finding> {
    let mut out = Vec::new();
    let name = name_of(rel);
    let text = || String::from_utf8_lossy(&data[..data.len().min(256 * 1024)]).into_owned();

    if name == ".user.ini" || name == "php.ini" {
        if INI_DISPLAY_ERRORS.is_match(&text()) {
            out.push(display_errors(l, rel));
        }
    } else if name == ".htaccess" && HTACCESS_DISPLAY_ERRORS.is_match(&text()) {
        out.push(display_errors(l, rel));
    }

    if rel == "wp-config.php" {
        let src = crate::db::strip_php_comments(&text());
        if WP_DEBUG_TRUE.is_match(&src) && !WP_DEBUG_DISPLAY_FALSE.is_match(&src) {
            out.push(finding(
                l,
                "hardening.wp_debug_display",
                Severity::Low,
                rel,
                ("WP_DEBUG がオンで、エラーを画面に出している", "WP_DEBUG is on and errors are displayed"),
                (
                    "WP_DEBUG が true で、WP_DEBUG_DISPLAY を false にしていないので、エラーやサーバーのフォルダの場所が訪問者に見えます。",
                    "WP_DEBUG is true and WP_DEBUG_DISPLAY is not false, so errors and server paths are shown to visitors.",
                ),
                (
                    "本番のサイトでは WP_DEBUG を false にするか、WP_DEBUG_DISPLAY を false にしてください。",
                    "On a live site set WP_DEBUG to false, or WP_DEBUG_DISPLAY to false.",
                ),
            ));
        }
        if !FILE_EDIT_DISABLED.is_match(&src) {
            out.push(finding(
                l,
                "hardening.file_edit_allowed",
                Severity::Info,
                rel,
                ("管理画面からファイルを編集できる", "Files can be edited from the dashboard"),
                (
                    "DISALLOW_FILE_EDIT が設定されていないので、管理者のアカウントを取られると、テーマやプラグインのエディターから PHP をそのまま書き換えられます。",
                    "DISALLOW_FILE_EDIT is not set, so a stolen administrator account can rewrite PHP through the theme and plugin editors.",
                ),
                (
                    "wp-config.php に define( 'DISALLOW_FILE_EDIT', true ); を足すと、エディターを止められます。",
                    "Add define( 'DISALLOW_FILE_EDIT', true ); to wp-config.php to turn the editors off.",
                ),
            ));
        }
    }

    if is_config_backup(rel) {
        out.push(finding(
            l,
            "hardening.config_backup",
            Severity::Medium,
            rel,
            ("wp-config.php の控えが公開の場所にある", "Copy of wp-config.php in the web root"),
            (
                "拡張子が .php ではないので、Web サーバーが中身をそのまま送ってしまいます。データベースのパスワードや認証用の鍵が漏れます。",
                "Without a .php extension the web server sends it as plain text, leaking the database password and authentication keys.",
            ),
            (
                "サイトの外へ移すか消し、データベースのパスワードと wp-config.php の鍵（SALT）を変えてください。",
                "Move it outside the site or delete it, then change the database password and the keys (salts) in wp-config.php.",
            ),
        ));
    }
    out
}

fn display_errors(l: Lang, rel: &str) -> Finding {
    finding(
        l,
        "hardening.display_errors",
        Severity::Low,
        rel,
        ("PHP のエラーを画面に出す設定", "PHP errors are displayed"),
        (
            "display_errors がオンなので、エラーが起きると、サーバーのフォルダの場所やコードの一部が訪問者に見えます。攻撃の下調べに使われます。",
            "display_errors is on, so errors show server paths and code to visitors, which helps attackers map the site.",
        ),
        (
            "display_errors を Off にしてください（レンタルサーバーなら管理画面の php.ini の設定）。エラーは log_errors でファイルに残せます。",
            "Turn display_errors off (on shared hosting, in the control panel's php.ini settings). Keep errors in a log with log_errors.",
        ),
    )
}

/// Is `rel` covered by an `.htaccess` that denies all access, in its folder or above?
fn denied_by_htaccess(root: &Path, rel: &str) -> bool {
    let mut dir = Path::new(rel).parent();
    while let Some(d) = dir {
        if let Ok(src) = std::fs::read_to_string(root.join(d).join(".htaccess"))
            && DENY_ALL.is_match(&src)
        {
            return true;
        }
        if d.as_os_str().is_empty() {
            break;
        }
        dir = d.parent();
    }
    false
}

/// Checks that need the file system rather than file content.
pub fn check_site(root: &Path, files: &[String], l: Lang) -> Vec<Finding> {
    let mut out = Vec::new();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Ok(m) = std::fs::metadata(root.join("wp-config.php"))
            && m.permissions().mode() & 0o004 != 0
        {
            out.push(finding(
                l,
                "hardening.config_world_readable",
                Severity::Low,
                "wp-config.php",
                ("wp-config.php をほかのユーザーも読める", "wp-config.php is readable by other users"),
                (
                    "ファイルの権限で「その他」に読み取りが付いています。同じサーバーのほかのアカウントから、データベースのパスワードを読まれるおそれがあります。",
                    "The file is world-readable, so other accounts on the same server may read the database password.",
                ),
                (
                    "権限を 600 か 640 にしてください（chmod 600 wp-config.php）。",
                    "Change the permissions to 600 or 640 (chmod 600 wp-config.php).",
                ),
            ));
        }
    }

    for rel in files {
        if !is_backup_archive(rel) || denied_by_htaccess(root, rel) {
            continue;
        }
        out.push(finding(
            l,
            "hardening.exposed_backup",
            Severity::Low,
            rel,
            ("バックアップを外から取れる場所に置いている", "Backup stored where it can be downloaded"),
            (
                "データベースの書き出しやサイトのバックアップに見えるファイルが、公開のフォルダにあり、.htaccess でも守られていません。名前を当てられると、まるごと持ち出されます。",
                "A database dump or site backup sits in the web root and no .htaccess denies access to it. Anyone who guesses the name can download it.",
            ),
            (
                "サイトの外へ移すか、フォルダに「Require all denied」の .htaccess を置いてください。",
                "Move it outside the site, or protect its folder with an .htaccess containing \"Require all denied\".",
            ),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn display_errors_settings() {
        assert_eq!(
            ids(&check_file(
                ".user.ini",
                b"[PHP]\ndisplay_errors = On\n",
                Lang::En
            )),
            ["hardening.display_errors"]
        );
        assert_eq!(
            ids(&check_file("php.ini", b"display_errors=\"1\"", Lang::En)),
            ["hardening.display_errors"]
        );
        assert!(
            check_file(
                ".user.ini",
                b"display_errors = Off\n; display_errors = On",
                Lang::En
            )
            .is_empty()
        );
        assert_eq!(
            ids(&check_file(
                ".htaccess",
                b"php_flag display_errors on\n",
                Lang::En
            )),
            ["hardening.display_errors"]
        );
        assert!(check_file(".htaccess", b"# php_flag display_errors on\n", Lang::En).is_empty());
    }

    #[test]
    fn wp_config_settings() {
        let loose = b"<?php define('WP_DEBUG', true);\n";
        assert_eq!(
            ids(&check_file("wp-config.php", loose, Lang::En)),
            ["hardening.wp_debug_display", "hardening.file_edit_allowed"]
        );
        let tight = b"<?php define('WP_DEBUG', true); define('WP_DEBUG_DISPLAY', false);\ndefine( 'DISALLOW_FILE_EDIT', true );\n";
        assert!(check_file("wp-config.php", tight, Lang::En).is_empty());
        let commented =
            b"<?php // define('WP_DEBUG', true);\ndefine('DISALLOW_FILE_MODS', true);\n";
        assert!(check_file("wp-config.php", commented, Lang::En).is_empty());
        // Only the site's own wp-config.php.
        assert!(check_file("m-career/wp-config.php", loose, Lang::En).is_empty());
    }

    #[test]
    fn config_backups() {
        for n in [
            "wp-config.php.bak",
            "wp-config.php~",
            "wp-config.old",
            "wp-config.php.save",
            "sub/wp-config.txt",
            "wp-config-backup.php.txt",
        ] {
            assert!(is_config_backup(n), "{n}");
        }
        for n in [
            "wp-config.php",
            "wp-config-sample.php",
            "wp-config-local.php",
            "readme.txt",
        ] {
            assert!(!is_config_backup(n), "{n}");
        }
    }

    #[test]
    fn backup_names() {
        for n in [
            "db.sql",
            "dump.sql.gz",
            "wp-content/ai1wm-backups/site-20261201.wpress",
            "backup-2026.zip",
            "wordpress.tar.gz",
        ] {
            assert!(is_backup_archive(n), "{n}");
        }
        for n in [
            "wp-content/uploads/2024/01/brochure.zip",
            "theme.zip",
            "style.css",
        ] {
            assert!(!is_backup_archive(n), "{n}");
        }
    }

    #[test]
    fn protected_backups_are_quiet() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("wp-content/ai1wm-backups")).unwrap();
        std::fs::write(
            root.join("wp-content/ai1wm-backups/.htaccess"),
            "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n",
        )
        .unwrap();
        let files = vec![
            "wp-content/ai1wm-backups/site.wpress".to_owned(),
            "old-site-backup.zip".to_owned(),
        ];
        let f = check_site(root, &files, Lang::En);
        let exposed: Vec<&str> = f
            .iter()
            .filter(|f| f.rule_id == "hardening.exposed_backup")
            .map(|f| f.path.as_str())
            .collect();
        assert_eq!(exposed, ["old-site-backup.zip"]);
    }
}
