//! Checks based on *where* a file is and *what it is called*.

use crate::finding::{Category, Finding, Lang, Severity};
use regex::Regex;
use std::sync::LazyLock;

const PHP_EXTS: &[&str] = &[
    "php", "php3", "php4", "php5", "php7", "php8", "phtml", "phar", "pht", "phps", "inc",
];
const IMAGE_EXTS: &[&str] = &["ico", "png", "jpg", "jpeg", "gif", "webp", "bmp", "svg"];

/// File names WordPress ships in its root folder; look-alikes are suspicious.
const CORE_ROOT_FILES: &[&str] = &[
    "index.php",
    "wp-activate.php",
    "wp-blog-header.php",
    "wp-comments-post.php",
    "wp-config.php",
    "wp-config-sample.php",
    "wp-cron.php",
    "wp-links-opml.php",
    "wp-load.php",
    "wp-login.php",
    "wp-mail.php",
    "wp-settings.php",
    "wp-signup.php",
    "wp-trackback.php",
    "xmlrpc.php",
];

pub fn extension(path: &str) -> String {
    let name = path.rsplit('/').next().unwrap_or(path);
    name.rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

pub fn is_php_ext(path: &str) -> bool {
    PHP_EXTS.contains(&extension(path).as_str())
}

/// Does the content look like PHP code?
///
/// `<?php` must be followed by whitespace (or end of data) and `<?=` by
/// whitespace or `$`, so random bytes in fonts and images rarely match.
pub fn has_php_open_tag(data: &[u8]) -> bool {
    let hay = &data[..data.len().min(1024 * 1024)];
    hay.windows(5).enumerate().any(|(i, w)| {
        let next = hay.get(i + 5).copied();
        w.eq_ignore_ascii_case(b"<?php") && next.is_none_or(|c| c.is_ascii_whitespace())
    }) || hay.windows(3).enumerate().any(|(i, w)| {
        let next = hay.get(i + 3).copied();
        w == b"<?=" && next.is_some_and(|c| c == b'$' || c == b' ')
    })
}

static ACTIVE_CODE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\$_|\$[a-z_]\w*\s*\(|`|\b(eval|assert|base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|system|exec|passthru|shell_exec|popen|proc_open|create_function|call_user_func\w*|include|include_once|require|require_once|file_put_contents|fopen)\s*\(").unwrap()
});
static DATA_FILE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)\A\s*<\?php\s+return\s*(\[|array\s*\()").unwrap());

/// A generated PHP file that only returns a literal array (translation files
/// `*.l10n.php`, asset manifests) and contains no active code.
pub fn is_data_only_php(text: &str) -> bool {
    DATA_FILE_RE.is_match(text) && !ACTIVE_CODE_RE.is_match(&strip_string_literals(text))
}

/// Replace the contents of '...' and "..." literals with nothing, so text
/// inside translations cannot look like code.
fn strip_string_literals(text: &str) -> String {
    let mut out = String::with_capacity(text.len() / 2);
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in text.chars() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                    out.push(c);
                }
            }
            None => {
                if c == '\'' || c == '"' {
                    quote = Some(c);
                }
                out.push(c);
            }
        }
    }
    out
}

/// Japanese and English versions of one piece of text.
type Txt<T> = (T, T);

fn finding(
    lang: Lang,
    rule_id: &str,
    severity: Severity,
    path: &str,
    title: Txt<&str>,
    reason: Txt<String>,
    next: Txt<&str>,
) -> Finding {
    Finding {
        rule_id: rule_id.to_owned(),
        category: Category::Location,
        severity,
        path: path.to_owned(),
        line: None,
        sha256: None,
        title: lang.pick(title.0, title.1).to_owned(),
        reason: lang.pick(reason.0, reason.1),
        next_step: lang.pick(next.0, next.1).to_owned(),
        deobfuscated: None,
    }
}

/// Checks that only need the path and the content of one file.
pub fn check(path: &str, data: &[u8], lang: Lang) -> Vec<Finding> {
    let mut out = Vec::new();
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower);
    let ext = extension(&lower);
    let php_ext = PHP_EXTS.contains(&ext.as_str());

    // Double extensions such as shell.php.jpg or image.jpg.php
    let parts: Vec<&str> = name.split('.').collect();
    let double_php = parts.len() > 2
        && parts[1..parts.len() - 1]
            .iter()
            .any(|p| PHP_EXTS.contains(p));

    if lower.starts_with("wp-content/uploads/") {
        if php_ext {
            out.push(finding(
                lang,
                "location.php_in_uploads",
                Severity::High,
                path,
                ("アップロード用のフォルダに PHP のファイル", "PHP file in the uploads folder"),
                (
                    "wp-content/uploads は画像などを置く場所で、普通は PHP のファイルはありません。アップロードの穴から置かれた Web シェルによくある場所です。".into(),
                    "wp-content/uploads holds media and normally contains no PHP. Web shells dropped through upload vulnerabilities often end up here.".into(),
                ),
                (
                    "中身を確認し、心当たりがなければ消す前にバックアップと時刻（いつ置かれたか）を控えて、専門家に相談してください。",
                    "Inspect it. If you did not put it there, back up the site and note the file's timestamps before removing anything, and consider asking a professional.",
                ),
            ));
        } else if double_php || has_php_open_tag(data) {
            out.push(finding(
                lang,
                "location.php_code_in_uploads",
                Severity::High,
                path,
                ("アップロード用のフォルダのファイルに PHP のコード", "PHP code inside a file in uploads"),
                (
                    format!("拡張子は .{ext} ですが、中に PHP のコードがあります。別の場所から include されて動く Web シェルの可能性があります。"),
                    format!("The extension is .{ext}, but the file contains PHP code. It may be a web shell that another file includes."),
                ),
                (
                    "中身を確認し、このファイルを読み込んでいる PHP のファイル（include / require）が無いかも探してください。",
                    "Inspect it, and look for PHP files that include or require it.",
                ),
            ));
        }
    }

    if IMAGE_EXTS.contains(&ext.as_str())
        && !lower.starts_with("wp-content/uploads/")
        && has_php_open_tag(data)
    {
        out.push(finding(
            lang,
            "location.php_disguised_as_image",
            Severity::High,
            path,
            ("画像の拡張子なのに中身が PHP", "Image extension, PHP content"),
            (
                format!("拡張子は .{ext} ですが、中身は PHP のコードです。画像に見せかけた Web シェルを、ほかのファイルから include する手口がよく使われます。"),
                format!("The extension is .{ext}, but the content is PHP. Disguising a web shell as an image and including it from another file is a common trick."),
            ),
            (
                "このファイルを include / require しているファイルが無いか探し、両方を確認してください。",
                "Look for files that include or require it, and inspect both.",
            ),
        ));
    }

    if double_php && !lower.starts_with("wp-content/uploads/") {
        out.push(finding(
            lang,
            "location.double_extension",
            Severity::Medium,
            path,
            ("拡張子が二重のファイル", "Double file extension"),
            (
                "名前に .php を含む二重の拡張子（例: shell.php.jpg）があります。サーバーの設定によっては PHP として動きます。".into(),
                "The name has a double extension that includes .php (e.g. shell.php.jpg). Some server configurations run such files as PHP.".into(),
            ),
            ("中身を確認してください。", "Inspect the file."),
        ));
    }

    if lower.starts_with("wp-content/mu-plugins/") && php_ext {
        out.push(finding(
            lang,
            "location.mu_plugin",
            Severity::Low,
            path,
            ("必ず読み込まれるプラグイン（mu-plugins）", "Must-use plugin (mu-plugins)"),
            (
                "mu-plugins の中のファイルは、管理画面で止められず、すべてのページで必ず動きます。侵入したあと居座るための置き場所としてよく使われます。".into(),
                "Files in mu-plugins run on every request and cannot be disabled from the dashboard, which makes them a popular place for attackers to persist.".into(),
            ),
            (
                "設置した覚えのあるファイルか確かめてください（ホスティング会社が置くものもあります）。",
                "Confirm that you (or your hosting provider) installed it.",
            ),
        ));
    }

    if php_ext
        && !lower.contains('/')
        && let Some(target) = lookalike(name)
    {
        out.push(finding(
                lang,
                "location.lookalike_name",
                Severity::High,
                path,
                ("公式のファイルに似せた名前", "Name imitating a core file"),
                (
                    format!("{target} に似せた名前です（{name}）。公式のファイルに紛れさせて見落とさせる手口です。"),
                    format!("{name} imitates {target}. Blending in with core files makes it easy to overlook."),
                ),
                (
                    "公式に無いファイルなので、中身を確認してください。",
                    "This is not a WordPress file. Inspect its content.",
                ),
            ));
    }

    if name == ".htaccess" || name == ".user.ini" || name == "php.ini" {
        out.extend(check_server_config(path, data, lang));
    }
    out
}

/// Edit distance ≤ 2 from a core root file, or the same after undoing
/// common character swaps (0→o, 1→l, ...), but not identical.
fn lookalike(name: &str) -> Option<&'static str> {
    if CORE_ROOT_FILES.contains(&name) {
        return None;
    }
    let normalized: String = name
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '_' => '-',
            c => c,
        })
        .collect();
    CORE_ROOT_FILES.iter().copied().find(|core| {
        // Too-short names give false positives (e.g. index.php vs indes.php is fine to flag,
        // but anything under 9 characters is skipped).
        core.len() >= 9 && (normalized == *core || levenshtein(name, core) <= 1)
    })
}

fn levenshtein(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut cur = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            cur[j + 1] = (prev[j] + usize::from(ca != *cb))
                .min(prev[j + 1] + 1)
                .min(cur[j] + 1);
        }
        prev = cur;
    }
    prev[b.len()]
}

static PREPEND_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s*(php_value\s+)?auto_(prepend|append)_file\s*[= ]\s*(\S+)").unwrap()
});
static REDIRECT_COND_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s*RewriteCond\s+%\{HTTP_(REFERER|USER_AGENT)\}.*(google|bing|yahoo|yandex|baidu|facebook|twitter|android|iphone|mobile)").unwrap()
});
static EXTERNAL_RULE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?im)^\s*RewriteRule\s+\S+\s+https?://([^/\s]+)").unwrap());
static HANDLER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s*(AddType|AddHandler|SetHandler)\s+application/x-(httpd-)?php\S*\s*(.*)$")
        .unwrap()
});

fn check_server_config(path: &str, data: &[u8], lang: Lang) -> Vec<Finding> {
    let text = String::from_utf8_lossy(data);
    let line_of = |offset: usize| text[..offset].matches('\n').count() + 1;
    let mut out = Vec::new();

    for c in PREPEND_RE.captures_iter(&text) {
        let m = c.get(0).unwrap();
        let target = c
            .get(3)
            .map_or("", |m| m.as_str())
            .trim_matches(['"', '\'']);
        if target.eq_ignore_ascii_case("none") {
            continue;
        }
        let mut f = finding(
            lang,
            "config.auto_prepend_file",
            Severity::High,
            path,
            (
                "すべての PHP の前に別のファイルを読み込む設定",
                "Loads a file before every PHP request",
            ),
            (
                format!(
                    "auto_prepend_file / auto_append_file で {target} を、すべての PHP の実行の前後に読み込ませています。マルウェアを全ページに仕込む手口です（Wordfence など正規のセキュリティ製品も使うので、中身で判断します）。"
                ),
                format!(
                    "auto_prepend_file / auto_append_file makes PHP load {target} around every request, a way to inject malware into every page. Legitimate security products such as Wordfence also use it, so judge by the content."
                ),
            ),
            (
                "読み込まれているファイルの中身を確認してください。",
                "Inspect the file being loaded.",
            ),
        );
        f.category = Category::Location;
        f.line = Some(line_of(m.start()));
        out.push(f);
    }

    if REDIRECT_COND_RE.is_match(&text) {
        for c in EXTERNAL_RULE_RE.captures_iter(&text) {
            let m = c.get(0).unwrap();
            let host = c.get(1).map_or("", |m| m.as_str());
            let mut f = finding(
                lang,
                "config.conditional_redirect",
                Severity::High,
                path,
                (
                    "検索エンジンやスマートフォンから来た人だけを外へ飛ばす設定",
                    "Redirects only search or mobile visitors to another site",
                ),
                (
                    format!(
                        "来た元（検索エンジン・SNS）や端末（スマートフォン）を条件に、外のサイト（{host}）へ転送しています。管理者が PC で直接開くと気づけない、改ざんの典型です。"
                    ),
                    format!(
                        "Visitors are sent to {host} depending on the referrer (search engines, social media) or device (mobile). Admins opening the site directly on a PC never see it, which is why this is a classic hack."
                    ),
                ),
                (
                    "この転送を設定した覚えがなければ、.htaccess を正しいものに戻す前に専門家に相談してください。",
                    "If you did not set this up, consider asking a professional before restoring .htaccess.",
                ),
            );
            f.line = Some(line_of(m.start()));
            out.push(f);
        }
    }

    for c in HANDLER_RE.captures_iter(&text) {
        let m = c.get(0).unwrap();
        let exts = c.get(3).map_or("", |m| m.as_str());
        if IMAGE_EXTS
            .iter()
            .any(|e| exts.to_ascii_lowercase().contains(&format!(".{e}")))
        {
            let mut f = finding(
                lang,
                "config.image_as_php",
                Severity::Critical,
                path,
                (
                    "画像の拡張子を PHP として動かす設定",
                    "Runs image files as PHP",
                ),
                (
                    format!(
                        "画像の拡張子（{}）を PHP として実行させる設定です。画像に見せかけた Web シェルを動かすための仕込みです。",
                        exts.trim()
                    ),
                    format!(
                        "Image extensions ({}) are configured to execute as PHP, so a web shell disguised as an image can run.",
                        exts.trim()
                    ),
                ),
                (
                    "この行を設定した覚えがなければ、同じフォルダの画像ファイルの中身も確認してください。",
                    "If you did not add this line, also inspect the image files in the same folder.",
                ),
            );
            f.line = Some(line_of(m.start()));
            out.push(f);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(path: &str, data: &[u8]) -> Vec<String> {
        check(path, data, Lang::Ja)
            .into_iter()
            .map(|f| f.rule_id)
            .collect()
    }

    #[test]
    fn uploads() {
        assert_eq!(
            ids("wp-content/uploads/2024/01/x.php", b"<?php"),
            ["location.php_in_uploads"]
        );
        assert_eq!(
            ids("wp-content/uploads/a.ico", b"<?php echo 1;"),
            ["location.php_code_in_uploads"]
        );
        assert!(ids("wp-content/uploads/a.png", b"\x89PNG....").is_empty());
    }

    #[test]
    fn disguised_image_outside_uploads() {
        assert_eq!(
            ids("wp-includes/images/favicon_x.ico", b"<?php"),
            ["location.php_disguised_as_image"]
        );
    }

    #[test]
    fn lookalikes() {
        assert_eq!(lookalike("wp-c0nfig.php"), Some("wp-config.php"));
        assert_eq!(lookalike("wp-l0gin.php"), Some("wp-login.php"));
        assert_eq!(lookalike("wp-config.php"), None);
        assert_eq!(lookalike("wp-config-sample.php"), None);
        assert_eq!(lookalike("about.php"), None);
        assert_eq!(ids("wp-confg.php", b""), ["location.lookalike_name"]);
    }

    #[test]
    fn htaccess() {
        let h = b"# BEGIN\nphp_value auto_prepend_file /tmp/.x.php\nRewriteEngine On\nRewriteCond %{HTTP_REFERER} google [NC]\nRewriteRule ^(.*)$ http://spam.example/ [R=302,L]\nAddHandler application/x-httpd-php .png\n";
        let f = check(".htaccess", h, Lang::Ja);
        let got: Vec<_> = f.iter().map(|f| (f.rule_id.as_str(), f.line)).collect();
        assert_eq!(
            got,
            [
                ("config.auto_prepend_file", Some(2)),
                ("config.conditional_redirect", Some(5)),
                ("config.image_as_php", Some(6))
            ]
        );
        assert!(check(".htaccess", b"php_value auto_prepend_file none\n", Lang::Ja).is_empty());
    }

    #[test]
    fn mu_plugins_and_double_ext() {
        assert_eq!(
            ids("wp-content/mu-plugins/a.php", b""),
            ["location.mu_plugin"]
        );
        assert_eq!(
            ids("wp-content/themes/t/shell.php.txt", b""),
            ["location.double_extension"]
        );
    }
}

#[cfg(test)]
mod data_file_tests {
    use super::*;

    #[test]
    fn data_only_files() {
        assert!(is_data_only_php(
            "<?php\nreturn ['x-generator'=>'GlotPress','messages'=>['a'=>'b']];"
        ));
        assert!(is_data_only_php(
            "<?php return array('a.js' => array('version' => '1'));"
        ));
        assert!(!is_data_only_php("<?php return [eval($_POST['x'])];"));
        assert!(!is_data_only_php("<?php echo 1; return [];"));
        assert!(is_data_only_php(
            "<?php return ['m'=>'use `wp` and %1$s (x) include(y)'];"
        ));
        assert!(!is_data_only_php("<?php return ['a'=>'b', system('id')];"));
    }

    #[test]
    fn open_tag_needs_a_boundary() {
        assert!(has_php_open_tag(b"GIF89a<?php echo 1;"));
        assert!(has_php_open_tag(b"<?= $x ?>"));
        assert!(!has_php_open_tag(b"\x00\x01<?=\x9a\x00"));
        assert!(!has_php_open_tag(b"<?phpx"));
    }
}
