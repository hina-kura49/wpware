//! Read-only checks of the WordPress database.
//!
//! Many compromises live in the database rather than in files: an extra
//! administrator, a script injected into posts, a payload stored in an option,
//! or `siteurl` pointing somewhere else. This module reads the connection
//! settings from `wp-config.php` without executing it, opens a **read-only**
//! transaction and runs SELECT statements only.
//!
//! Fetching ([`fetch`]) and judging ([`analyze`]) are separate so the rules can
//! be tested without a database.

use crate::deobf;
use crate::finding::{Category, Finding, Lang, Severity};
use regex::Regex;
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Connection settings read from `wp-config.php`. The password is never printed.
#[derive(Clone, PartialEq, Eq)]
pub struct DbConfig {
    pub name: String,
    pub user: String,
    pub password: String,
    pub host: String,
    pub prefix: String,
}

impl std::fmt::Debug for DbConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbConfig")
            .field("name", &self.name)
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .field("host", &self.host)
            .field("prefix", &self.prefix)
            .finish()
    }
}

static DEFINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"define\s*\(\s*['"](DB_NAME|DB_USER|DB_PASSWORD|DB_HOST)['"]\s*,\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")\s*\)"#).unwrap()
});
static PREFIX_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\$table_prefix\s*=\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")\s*;"#).unwrap()
});
static SAFE_PREFIX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_]{1,64}$").unwrap());

fn unescape_php(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(n @ ('\\' | '\'' | '"')) => out.push(n),
                Some(n) => {
                    out.push('\\');
                    out.push(n);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Strip PHP comments (`//`, `#`, `/* */`) outside string literals, so a
/// commented-out `define()` is not picked up and a password containing `#` is kept.
pub(crate) fn strip_php_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    let mut quote: Option<char> = None;
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            out.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                out.push(c);
            }
            '#' => skip_line(&mut chars, &mut out),
            '/' if chars.peek() == Some(&'/') => skip_line(&mut chars, &mut out),
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut prev = '\0';
                for n in chars.by_ref() {
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
                out.push(' ');
            }
            _ => out.push(c),
        }
    }
    out
}

fn skip_line(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, out: &mut String) {
    for n in chars.by_ref() {
        if n == '\n' {
            out.push('\n');
            break;
        }
    }
}

/// Read DB settings from the source of `wp-config.php` (literal values only).
pub fn parse_wp_config(src: &str) -> Result<DbConfig, String> {
    let src = strip_php_comments(src);
    let get = |key: &str| -> Option<String> {
        DEFINE_RE
            .captures_iter(&src)
            .find(|c| &c[1] == key)
            .map(|c| unescape_php(c.get(2).or_else(|| c.get(3)).map_or("", |m| m.as_str())))
    };
    let name = get("DB_NAME");
    let user = get("DB_USER");
    let password = get("DB_PASSWORD");
    let host = get("DB_HOST");
    let (Some(name), Some(user), Some(password)) = (name, user, password) else {
        return Err(
            "DB_NAME, DB_USER and DB_PASSWORD must be literal strings in wp-config.php".into(),
        );
    };
    let prefix = PREFIX_RE
        .captures(&src)
        .map(|c| unescape_php(c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str())))
        .unwrap_or_else(|| "wp_".into());
    if !SAFE_PREFIX_RE.is_match(&prefix) {
        return Err(format!("unexpected $table_prefix {prefix:?}"));
    }
    Ok(DbConfig {
        name,
        user,
        password,
        host: host.unwrap_or_else(|| "localhost".into()),
        prefix,
    })
}

/// Where to connect, from `DB_HOST` (`host`, `host:port`, `host:/path/to.sock`, `[::1]:3306`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Tcp { host: String, port: u16 },
    Socket(PathBuf),
}

const DEFAULT_SOCKETS: &[&str] = &[
    "/var/lib/mysql/mysql.sock",
    "/var/run/mysqld/mysqld.sock",
    "/run/mysqld/mysqld.sock",
    "/tmp/mysql.sock",
];

pub fn endpoint(db_host: &str, socket_exists: impl Fn(&Path) -> bool) -> Endpoint {
    let h = db_host.trim();
    let (host, rest) = if let Some(r) = h.strip_prefix('[') {
        match r.split_once(']') {
            Some((ip, rest)) => (ip, rest.strip_prefix(':')),
            None => (h, None),
        }
    } else {
        match h.split_once(':') {
            Some((a, b)) => (a, Some(b)),
            None => (h, None),
        }
    };
    if let Some(r) = rest {
        if r.starts_with('/') {
            return Endpoint::Socket(PathBuf::from(r));
        }
        if let Ok(port) = r.parse() {
            return Endpoint::Tcp {
                host: host.into(),
                port,
            };
        }
    }
    // Like PHP's mysqli, "localhost" means the local socket.
    if host.eq_ignore_ascii_case("localhost") {
        if let Some(s) = DEFAULT_SOCKETS
            .iter()
            .map(Path::new)
            .find(|p| socket_exists(p))
        {
            return Endpoint::Socket(s.to_path_buf());
        }
        return Endpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 3306,
        };
    }
    Endpoint::Tcp {
        host: host.into(),
        port: 3306,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct User {
    pub login: String,
    pub email: String,
    pub registered: String,
    /// Registered within the `--days` window.
    pub recent: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Post {
    pub id: u64,
    pub post_type: String,
    pub title: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionRow {
    pub name: String,
    pub value: String,
}

/// What [`fetch`] read from the database.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub siteurl: Option<String>,
    pub home: Option<String>,
    pub admins: Vec<User>,
    pub recent_users: Vec<User>,
    pub users_total: u64,
    /// Published/private/scheduled posts containing `<script` or `<iframe`.
    pub posts: Vec<Post>,
    /// Non-transient options that contain code-like strings.
    pub options: Vec<OptionRow>,
    pub active_plugins: Vec<String>,
}

/// A nullable text column read as raw bytes (WordPress tables may hold invalid UTF-8).
type Text = Option<Vec<u8>>;
type UserRow = (Text, Text, Text, Option<i64>);
type PostRow = (u64, Text, Text, Text);

fn lossy(v: Text) -> String {
    v.map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

/// Connect and read everything [`analyze`] needs, inside a read-only transaction.
pub fn fetch(cfg: &DbConfig, days: u32) -> Result<Snapshot, String> {
    use mysql::prelude::*;
    let p = &cfg.prefix;
    let mut b = mysql::OptsBuilder::new()
        .user(Some(&cfg.user))
        .pass(Some(&cfg.password))
        .db_name(Some(&cfg.name))
        .prefer_socket(false);
    b = match endpoint(&cfg.host, |p| p.exists()) {
        Endpoint::Socket(s) => b.socket(Some(s.to_string_lossy().into_owned())),
        Endpoint::Tcp { host, port } => b.ip_or_hostname(Some(host)).tcp_port(port),
    };
    let mut c = mysql::Conn::new(b).map_err(|e| e.to_string())?;
    let err = |e: mysql::Error| e.to_string();
    c.query_drop("SET SESSION TRANSACTION READ ONLY")
        .map_err(err)?;
    c.query_drop("START TRANSACTION READ ONLY").map_err(err)?;

    let opt = |c: &mut mysql::Conn, name: &str| -> Result<Option<String>, String> {
        let v: Option<Text> = c
            .exec_first(
                format!("SELECT option_value FROM `{p}options` WHERE option_name = ?"),
                (name,),
            )
            .map_err(err)?;
        Ok(v.map(lossy))
    };
    let siteurl = opt(&mut c, "siteurl")?;
    let home = opt(&mut c, "home")?;
    let active_plugins = opt(&mut c, "active_plugins")?
        .map(|s| parse_serialized_strings(&s))
        .unwrap_or_default();

    let user_row = |(login, email, registered, recent): UserRow| User {
        login: lossy(login),
        email: lossy(email),
        registered: lossy(registered),
        recent: recent.unwrap_or(0) != 0,
    };
    let recent_sql = "u.user_registered >= (UTC_TIMESTAMP() - INTERVAL ? DAY)";
    let admins = c
        .exec(
            format!(
                "SELECT u.user_login, u.user_email, CAST(u.user_registered AS CHAR), {recent_sql} \
                 FROM `{p}users` u JOIN `{p}usermeta` m ON m.user_id = u.ID \
                 WHERE m.meta_key = ? AND m.meta_value LIKE '%\"administrator\"%' ORDER BY u.user_registered"
            ),
            (days, format!("{p}capabilities")),
        )
        .map_err(err)?
        .into_iter()
        .map(&user_row)
        .collect();
    let recent_users = c
        .exec(
            format!(
                "SELECT u.user_login, u.user_email, CAST(u.user_registered AS CHAR), 1 \
                 FROM `{p}users` u WHERE {recent_sql} ORDER BY u.user_registered DESC LIMIT 50"
            ),
            (days,),
        )
        .map_err(err)?
        .into_iter()
        .map(&user_row)
        .collect();
    let users_total: Option<u64> = c
        .query_first(format!("SELECT COUNT(*) FROM `{p}users`"))
        .map_err(err)?;
    let posts = c
        .query(format!(
            "SELECT ID, post_type, post_title, post_content FROM `{p}posts` \
             WHERE post_status IN ('publish','private','future') \
             AND (post_content LIKE '%<script%' OR post_content LIKE '%<iframe%') LIMIT 2000"
        ))
        .map_err(err)?
        .into_iter()
        .map(|(id, t, title, content): PostRow| Post {
            id,
            post_type: lossy(t),
            title: lossy(title),
            content: lossy(content),
        })
        .collect();
    let options = c
        .query(format!(
            "SELECT option_name, LEFT(option_value, 200000) FROM `{p}options` \
             WHERE option_name NOT LIKE '\\_transient\\_%' AND option_name NOT LIKE '\\_site\\_transient\\_%' \
             AND (option_value LIKE '%eval(%' OR option_value LIKE '%base64\\_decode(%' \
               OR option_value LIKE '%gzinflate(%' OR option_value LIKE '%<script%') LIMIT 500"
        ))
        .map_err(err)?
        .into_iter()
        .map(|(n, v): (Text, Text)| OptionRow {
            name: lossy(n),
            value: lossy(v),
        })
        .collect();
    let _ = c.query_drop("ROLLBACK");
    Ok(Snapshot {
        siteurl,
        home,
        admins,
        recent_users,
        users_total: users_total.unwrap_or(0),
        posts,
        options,
        active_plugins,
    })
}

/// Strings inside a PHP `serialize()`d array, such as `active_plugins`.
pub fn parse_serialized_strings(s: &str) -> Vec<String> {
    static RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"s:\d+:"([^"]*)";"#).unwrap());
    RE.captures_iter(s).map(|c| c[1].to_owned()).collect()
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.split(':').next()?.trim().to_ascii_lowercase();
    (!host.is_empty()).then(|| host.trim_start_matches("www.").to_owned())
}

static SCRIPT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<script\b([^>]*)>(.*?)</script\s*>").unwrap());
static SRC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\bsrc\s*=\s*["']?([^"'\s>]+)"#).unwrap());
static IFRAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<iframe\b([^>]*)>").unwrap());
static HIDDEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(\b(width|height)\s*=\s*["']?0*[01]["'\s>]|display\s*:\s*none|visibility\s*:\s*hidden)"#).unwrap()
});
static JS_OBFUSCATION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\beval\s*\(|\batob\s*\(|String\.fromCharCode|\bunescape\s*\(|document\.write\s*\(|(\\x[0-9a-f]{2}){8,}").unwrap()
});
static PHP_PAYLOAD_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(eval|assert)\s*\(").unwrap());
static DECODER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(").unwrap()
});

fn excerpt(s: &str, n: usize) -> String {
    let flat: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= n {
        flat
    } else {
        format!("{}…", flat.chars().take(n).collect::<String>())
    }
}

fn finding(
    l: Lang,
    rule_id: &str,
    severity: Severity,
    path: String,
    title: (&str, &str),
    reason: (String, String),
    next: (&str, &str),
) -> Finding {
    Finding {
        rule_id: rule_id.into(),
        category: Category::Database,
        severity,
        path,
        line: None,
        sha256: None,
        title: l.pick(title.0, title.1).into(),
        reason: l.pick(reason.0, reason.1),
        next_step: l.pick(next.0, next.1).into(),
        deobfuscated: None,
    }
}

/// Turn a [`Snapshot`] into findings. `root` is the site folder (used to check
/// that active plugins exist); `days` is the "recent" window.
pub fn analyze(s: &Snapshot, root: &Path, days: u32, l: Lang) -> Vec<Finding> {
    let mut out = Vec::new();
    let site_hosts: BTreeSet<String> = [&s.siteurl, &s.home]
        .into_iter()
        .flatten()
        .filter_map(|u| host_of(u))
        .collect();

    // --- siteurl / home -------------------------------------------------------------
    if let (Some(a), Some(b)) = (&s.siteurl, &s.home)
        && host_of(a) != host_of(b)
    {
        out.push(finding(
            l,
            "db.siteurl_mismatch",
            Severity::Medium,
            "options/siteurl".into(),
            ("siteurl と home のドメインが違う", "siteurl and home point to different hosts"),
            (
                format!("siteurl は {a}、home は {b} です。乗っ取ったサイトを別のドメインへ飛ばすために書き換える手口があります。"),
                format!("siteurl is {a} and home is {b}. Attackers rewrite these to send visitors to another domain."),
            ),
            (
                "設定 → 一般 の「WordPress アドレス」と「サイトアドレス」が意図どおりか確かめてください。",
                "Check that Settings → General shows the addresses you expect.",
            ),
        ));
    }

    // --- administrators ---------------------------------------------------------------
    for u in s.admins.iter().filter(|u| u.recent) {
        out.push(finding(
            l,
            "db.admin_recent",
            Severity::High,
            format!("users/{}", u.login),
            ("最近作られた管理者", "Recently created administrator"),
            (
                format!("管理者 {}（{}）が {}（UTC）に登録されています（{days} 日以内）。乗っ取りのあとに、裏口として管理者を足す手口がよくあります。", u.login, u.email, u.registered),
                format!("Administrator {} ({}) was registered at {} UTC (within {days} days). Adding an administrator as a backdoor is common after a break-in.", u.login, u.email, u.registered),
            ),
            (
                "心当たりが無ければ、そのアカウントを止め、ほかの管理者のパスワードを変えてください。",
                "If you do not recognize it, disable the account and change the other administrators' passwords.",
            ),
        ));
    }
    let names: Vec<String> = s
        .admins
        .iter()
        .map(|u| format!("{} ({})", u.login, u.registered))
        .collect();
    out.push(finding(
        l,
        "db.admins",
        Severity::Info,
        "users".into(),
        ("管理者の一覧", "Administrators"),
        (
            format!(
                "管理者は {} 人です: {}。ユーザーは全部で {} 人です。",
                s.admins.len(),
                names.join("、"),
                s.users_total
            ),
            format!(
                "{} administrator(s): {}. {} user(s) in total.",
                s.admins.len(),
                names.join(", "),
                s.users_total
            ),
        ),
        (
            "知らない名前が無いか確かめてください。",
            "Make sure you recognize every name.",
        ),
    ));
    let recent_non_admin: Vec<&User> = s
        .recent_users
        .iter()
        .filter(|u| !s.admins.iter().any(|a| a.login == u.login))
        .collect();
    if !recent_non_admin.is_empty() {
        let list: Vec<String> = recent_non_admin
            .iter()
            .take(10)
            .map(|u| format!("{} ({})", u.login, u.registered))
            .collect();
        out.push(finding(
            l,
            "db.users_recent",
            Severity::Info,
            "users".into(),
            ("最近増えたユーザー", "Recently registered users"),
            (
                format!(
                    "{days} 日以内に {} 人が登録しています: {}",
                    recent_non_admin.len(),
                    list.join("、")
                ),
                format!(
                    "{} user(s) registered within {days} days: {}",
                    recent_non_admin.len(),
                    list.join(", ")
                ),
            ),
            (
                "会員登録を開けていないのに増えているなら、登録の設定を確かめてください。",
                "If registration is supposed to be closed, check Settings → General → Membership.",
            ),
        ));
    }

    // --- posts ----------------------------------------------------------------------
    for p in &s.posts {
        let path = format!("posts/{}", p.id);
        let label = format!("{} #{} 「{}」", p.post_type, p.id, excerpt(&p.title, 40));
        let label_en = format!("{} #{} \"{}\"", p.post_type, p.id, excerpt(&p.title, 40));
        for c in SCRIPT_RE.captures_iter(&p.content) {
            let attrs = &c[1];
            let body = &c[2];
            if let Some(src) = SRC_RE.captures(attrs).map(|m| m[1].to_owned())
                && let Some(h) = host_of(&src)
                && (src.contains("//"))
                && !site_hosts.contains(&h)
            {
                out.push(finding(
                    l,
                    "db.post_external_script",
                    Severity::Medium,
                    path.clone(),
                    ("記事が外のサイトのスクリプトを読み込んでいる", "Post loads a script from another site"),
                    (
                        format!("{label} が {src} を読み込んでいます。広告や解析のタグのこともありますが、乗っ取ったサイトに別のサイトのスクリプトを差し込む手口があります。"),
                        format!("{label_en} loads {src}. It may be an analytics or ad tag, but injecting third-party scripts is a common compromise."),
                    ),
                    (
                        "そのドメインに心当たりがあるか確かめ、無ければ記事から消してください。",
                        "Check that you recognize the domain; remove the tag if you do not.",
                    ),
                ));
            }
            if JS_OBFUSCATION_RE.is_match(body) {
                out.push(finding(
                    l,
                    "db.post_obfuscated_script",
                    Severity::High,
                    path.clone(),
                    ("記事に難読化したスクリプト", "Obfuscated script in a post"),
                    (
                        format!("{label} のスクリプトに eval・atob・fromCharCode・document.write などの、中身を隠す書き方があります: {}", excerpt(body, 160)),
                        format!("A script in {label_en} uses eval, atob, fromCharCode, document.write or similar to hide what it does: {}", excerpt(body, 160)),
                    ),
                    (
                        "記事を編集し、心当たりの無いスクリプトを消してください。ほかの記事にも同じものが無いか探してください。",
                        "Edit the post and remove the script if you did not add it. Look for the same code in other posts.",
                    ),
                ));
            }
        }
        for c in IFRAME_RE.captures_iter(&p.content) {
            let attrs = &c[1];
            if HIDDEN_RE.is_match(attrs) {
                let src = SRC_RE
                    .captures(attrs)
                    .map(|m| m[1].to_owned())
                    .unwrap_or_default();
                out.push(finding(
                    l,
                    "db.post_hidden_iframe",
                    Severity::High,
                    path.clone(),
                    ("記事に見えない iframe", "Hidden iframe in a post"),
                    (
                        format!("{label} に、大きさ 0 や非表示の iframe（{src}）があります。訪問者に気づかれずに別のサイトを読み込ませる、古くからある手口です。"),
                        format!("{label_en} contains a zero-sized or hidden iframe ({src}), a classic way to load another site behind visitors' backs."),
                    ),
                    ("記事を編集して iframe を消してください。", "Edit the post and remove the iframe."),
                ));
            }
        }
    }

    // --- options --------------------------------------------------------------------
    for o in &s.options {
        let path = format!("options/{}", o.name);
        if PHP_PAYLOAD_RE.is_match(&o.value) && DECODER_RE.is_match(&o.value) {
            let mut f = finding(
                l,
                "db.option_php_payload",
                Severity::High,
                path,
                (
                    "設定（オプション）に隠したコード",
                    "Hidden code stored in an option",
                ),
                (
                    format!(
                        "オプション {} に、eval と base64_decode などを組み合わせたコードがあります。裏口が本体のコードをデータベースに隠す手口です: {}",
                        o.name,
                        excerpt(&o.value, 160)
                    ),
                    format!(
                        "Option {} contains eval combined with base64_decode or similar. Backdoors hide their payload in the database this way: {}",
                        o.name,
                        excerpt(&o.value, 160)
                    ),
                ),
                (
                    "どのプラグインやテーマのオプションか確かめてください。心当たりが無ければ、このオプションを読む PHP のファイルも探してください（wpware scan）。",
                    "Find out which plugin or theme owns the option. If none, look for the PHP file that reads it (wpware scan).",
                ),
            );
            f.deobfuscated = deobf::unwrap(&o.value);
            out.push(f);
        } else if let Some(c) = SCRIPT_RE
            .captures_iter(&o.value)
            .find(|c| JS_OBFUSCATION_RE.is_match(&c[2]))
        {
            out.push(finding(
                l,
                "db.option_obfuscated_script",
                Severity::High,
                path,
                ("設定（オプション）に難読化したスクリプト", "Obfuscated script stored in an option"),
                (
                    format!("オプション {} に、中身を隠したスクリプトがあります。ウィジェットやテーマの設定に差し込む手口です: {}", o.name, excerpt(&c[2], 160)),
                    format!("Option {} holds an obfuscated script; widgets and theme settings are a common injection point: {}", o.name, excerpt(&c[2], 160)),
                ),
                (
                    "外観 → ウィジェットやテーマの設定に心当たりの無いスクリプトが無いか確かめてください。",
                    "Look for scripts you did not add under Appearance → Widgets and in theme settings.",
                ),
            ));
        }
    }

    // --- active plugins ---------------------------------------------------------------
    for plugin in &s.active_plugins {
        if plugin.contains("..") || plugin.starts_with('/') {
            continue;
        }
        if !root.join("wp-content/plugins").join(plugin).is_file() {
            out.push(finding(
                l,
                "db.active_plugin_missing",
                Severity::Low,
                "options/active_plugins".into(),
                ("有効なプラグインのファイルが無い", "Active plugin file is missing"),
                (
                    format!("データベースでは {plugin} が有効になっていますが、ファイルがありません。消したプラグインの残りのことが多いですが、名前を偽ったプラグインを読み込ませる手口もあります。"),
                    format!("The database lists {plugin} as active, but the file does not exist. Usually a leftover from a deleted plugin, but fake plugin entries are also used by attackers."),
                ),
                (
                    "プラグインの画面を開くと、WordPress が自動で無効にします。",
                    "Opening the Plugins screen makes WordPress deactivate it.",
                ),
            ));
        }
    }

    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
    });
    out
}

/// Result of `wpware db` (JSON output). The password and connection details
/// other than the database name are left out on purpose.
#[derive(Debug, Clone, Serialize)]
pub struct DbReport {
    pub tool: &'static str,
    pub version: &'static str,
    pub lang: Lang,
    pub root: String,
    pub database: String,
    pub table_prefix: String,
    pub admins: Vec<User>,
    pub users_total: u64,
    pub findings: Vec<Finding>,
}

impl DbReport {
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wp_config_values() {
        let src = r#"<?php
// define( 'DB_NAME', 'commented_out' );
define( 'DB_NAME', 'site_db' );
define('DB_USER', "site_user");
define( 'DB_PASSWORD', 'p\'a"s#s //x' ); # trailing comment
/* define( 'DB_HOST', 'old-host' ); */
define( 'DB_HOST', 'localhost:/tmp/my.sock' );
$table_prefix = 'wp7_';
"#;
        let c = parse_wp_config(src).unwrap();
        assert_eq!(c.name, "site_db");
        assert_eq!(c.user, "site_user");
        assert_eq!(c.password, "p'a\"s#s //x");
        assert_eq!(c.host, "localhost:/tmp/my.sock");
        assert_eq!(c.prefix, "wp7_");
        assert!(!format!("{c:?}").contains("p'a"));

        assert!(parse_wp_config("<?php define('DB_NAME', getenv('X'));").is_err());
        let bad = "<?php define('DB_NAME','a');define('DB_USER','b');define('DB_PASSWORD','c');$table_prefix='x`;--';";
        assert!(parse_wp_config(bad).is_err());
    }

    #[test]
    fn endpoints() {
        let none = |_: &Path| false;
        assert_eq!(
            endpoint("db.example.com", none),
            Endpoint::Tcp {
                host: "db.example.com".into(),
                port: 3306
            }
        );
        assert_eq!(
            endpoint("10.0.0.5:3307", none),
            Endpoint::Tcp {
                host: "10.0.0.5".into(),
                port: 3307
            }
        );
        assert_eq!(
            endpoint("[::1]:3308", none),
            Endpoint::Tcp {
                host: "::1".into(),
                port: 3308
            }
        );
        assert_eq!(
            endpoint("localhost:/tmp/x.sock", none),
            Endpoint::Socket("/tmp/x.sock".into())
        );
        assert_eq!(
            endpoint("localhost", none),
            Endpoint::Tcp {
                host: "127.0.0.1".into(),
                port: 3306
            }
        );
        let xserver = |p: &Path| p == Path::new("/var/lib/mysql/mysql.sock");
        assert_eq!(
            endpoint("localhost", xserver),
            Endpoint::Socket("/var/lib/mysql/mysql.sock".into())
        );
    }

    #[test]
    fn serialized_plugins() {
        let s = r#"a:2:{i:0;s:19:"akismet/akismet.php";i:1;s:33:"contact-form-7/wp-contact-form-7.php";}"#;
        assert_eq!(
            parse_serialized_strings(s),
            [
                "akismet/akismet.php",
                "contact-form-7/wp-contact-form-7.php"
            ]
        );
    }

    fn user(login: &str, recent: bool) -> User {
        User {
            login: login.into(),
            email: format!("{login}@example.com"),
            registered: "2026-12-01 00:00:00".into(),
            recent,
        }
    }

    #[test]
    fn analysis_flags_what_matters_and_stays_quiet_otherwise() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("wp-content/plugins/akismet")).unwrap();
        std::fs::write(
            dir.path().join("wp-content/plugins/akismet/akismet.php"),
            "<?php",
        )
        .unwrap();
        let snap = Snapshot {
            siteurl: Some("https://example.com".into()),
            home: Some("https://www.example.com".into()),
            admins: vec![user("owner", false), user("wp_support", true)],
            recent_users: vec![user("wp_support", true), user("member1", true)],
            users_total: 3,
            posts: vec![
                Post { id: 6, post_type: "page".into(), title: "About".into(), content: "<script>document.addEventListener('DOMContentLoaded', () => {});</script><iframe src=\"https://www.google.com/maps/embed?x\" width=\"600\" height=\"450\"></iframe><script src=\"/wp-content/themes/x/a.js\"></script><script src=\"https://example.com/x.js\"></script>".into() },
                Post { id: 7, post_type: "post".into(), title: "Hello".into(), content: "<script src=\"https://cdn.evil.test/a.js\"></script><script>eval(atob('YWxlcnQoMSk='))</script><iframe src=\"https://evil.test\" width=\"0\" height=\"0\"></iframe>".into() },
            ],
            options: vec![
                OptionRow { name: "widget_custom_html".into(), value: "<script>console.log('hi')</script>".into() },
                OptionRow { name: "wp_cache_core".into(), value: "eval(base64_decode('c3lzdGVtKCRfUE9TVFsnYyddKTs='));".into() },
                OptionRow { name: "widget_text".into(), value: "<script>var a=String.fromCharCode(104,105);</script>".into() },
            ],
            active_plugins: vec!["akismet/akismet.php".into(), "ghost/ghost.php".into()],
        };
        let f = analyze(&snap, dir.path(), 30, Lang::En);
        let ids: Vec<(&str, &str)> = f
            .iter()
            .map(|f| (f.rule_id.as_str(), f.path.as_str()))
            .collect();
        assert_eq!(
            ids,
            [
                ("db.option_obfuscated_script", "options/widget_text"),
                ("db.option_php_payload", "options/wp_cache_core"),
                ("db.post_obfuscated_script", "posts/7"),
                ("db.post_hidden_iframe", "posts/7"),
                ("db.admin_recent", "users/wp_support"),
                ("db.post_external_script", "posts/7"),
                ("db.active_plugin_missing", "options/active_plugins"),
                ("db.admins", "users"),
                ("db.users_recent", "users"),
            ]
        );
        let payload = f
            .iter()
            .find(|f| f.rule_id == "db.option_php_payload")
            .unwrap();
        assert_eq!(
            payload.deobfuscated.as_ref().unwrap().excerpt,
            "system($_POST['c']);"
        );
    }

    #[test]
    fn mismatched_hosts() {
        let snap = Snapshot {
            siteurl: Some("https://example.com/wp".into()),
            home: Some("https://spam.test".into()),
            ..Snapshot::default()
        };
        let f = analyze(&snap, Path::new("/nonexistent"), 30, Lang::Ja);
        assert_eq!(f[0].rule_id, "db.siteurl_mismatch");
    }
}
