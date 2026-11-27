//! Putting the detectors together: walk, verify against official checksums,
//! then look at the content of everything that is not a verified official file.

use crate::checksums::{FileHashes, Manifest, Store, Unavailable};
use crate::deobf;
use crate::finding::{Category, Finding, Severity};
use crate::heuristics::{self, Thresholds};
use crate::locations;
use crate::signatures::{SigMatch, Signatures};
use crate::wp::{self, CoreInfo};
use md5::{Digest, Md5};
use rayon::prelude::*;
use serde::Serialize;
use sha2::Sha256;
use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone)]
pub struct Options {
    /// Files bigger than this are not read (reported as skipped).
    pub max_file_size: u64,
    /// Never touch the network; use cached checksums only.
    pub offline: bool,
    /// Skip the checksum stage entirely.
    pub no_checksums: bool,
    pub cache_dir: PathBuf,
    /// Extra YARA rules: `(origin, source)`.
    pub extra_rules: Vec<(String, String)>,
    pub thresholds: Thresholds,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_file_size: 16 * 1024 * 1024,
            offline: false,
            no_checksums: false,
            cache_dir: Store::default_cache_dir(),
            extra_rules: Vec::new(),
            thresholds: Thresholds::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WordPressInfo {
    pub version: String,
    pub locale: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

/// Everything a scan produced.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: &'static str,
    pub version: &'static str,
    pub root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wordpress: Option<WordPressInfo>,
    pub files_total: usize,
    /// Files whose hash matched wordpress.org and were therefore not inspected further.
    pub files_official: usize,
    /// Notes about the checksum stage (what could not be verified and why).
    pub notes: Vec<String>,
    pub skipped: Vec<Skipped>,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn max_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

struct Entry {
    rel: String,
    abs: PathBuf,
}

/// Where an expected hash comes from.
enum Expect<'a> {
    Core(&'a FileHashes),
    Plugin {
        slug: String,
        hashes: &'a FileHashes,
        lenient: bool,
    },
}

pub fn scan(root: &Path, opts: &Options) -> anyhow::Result<Report> {
    let shown_root = root.display().to_string();
    let root = root
        .canonicalize()
        .map_err(|e| anyhow::anyhow!("フォルダ {} を開けません: {e}", root.display()))?;
    if !root.is_dir() {
        anyhow::bail!("{} はフォルダではありません", root.display());
    }
    let sigs = Signatures::new(&opts.extra_rules)?;

    let mut skipped = Vec::new();
    let mut entries = Vec::new();
    for item in WalkDir::new(&root).follow_links(false).sort_by_file_name() {
        let item = match item {
            Ok(i) => i,
            Err(e) => {
                let path = e.path().map(|p| rel_path(&root, p)).unwrap_or_default();
                skipped.push(Skipped {
                    path,
                    reason: format!("読めませんでした: {e}"),
                });
                continue;
            }
        };
        let rel = rel_path(&root, item.path());
        let ft = item.file_type();
        if ft.is_symlink() {
            skipped.push(Skipped {
                path: rel,
                reason: "シンボリックリンクはたどりません".into(),
            });
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        entries.push(Entry {
            rel,
            abs: item.into_path(),
        });
    }

    // --- Stage 1: official checksums -------------------------------------------------
    let mut notes = Vec::new();
    let core = wp::read_core_info(&root);
    let store = Store::new(opts.cache_dir.clone(), opts.offline);
    let mut core_manifest: Option<Manifest> = None;
    let mut plugin_manifests: BTreeMap<String, Manifest> = BTreeMap::new();

    if opts.no_checksums {
        notes
            .push("--no-checksums が指定されたので、公式のファイルとの照合はしていません。".into());
    } else {
        match &core {
            None => notes.push(
                "wp-includes/version.php が見つからないか読めないので、WordPress 本体の照合はしていません。".into(),
            ),
            Some(CoreInfo { version, locale }) => match store.core(version, locale) {
                Ok(m) => core_manifest = Some(m),
                Err(e) => notes.push(format!(
                    "WordPress {version}（{locale}）の公式のチェックサムを取れませんでした: {}",
                    unavailable_ja(&e)
                )),
            },
        }
        let mut unverified = Vec::new();
        for p in wp::find_plugins(&root) {
            match store.plugin(&p.slug, &p.version) {
                Ok(m) => {
                    plugin_manifests.insert(p.slug, m);
                }
                Err(e) => unverified.push(format!(
                    "{} {}（{}）",
                    p.slug,
                    p.version,
                    unavailable_ja(&e)
                )),
            }
        }
        if !unverified.is_empty() {
            notes.push(format!(
                "次のプラグインは公式のチェックサムと照合できませんでした（有料のプラグインなど、wordpress.org に無いものは照合できません。中身の検査はしています）: {}",
                unverified.join("、")
            ));
        }
    }

    let present: HashSet<&str> = entries.iter().map(|e| e.rel.as_str()).collect();
    let mut findings = Vec::new();

    if let Some(m) = &core_manifest {
        for path in m.files.keys() {
            if path.starts_with("wp-content/") || present.contains(path.as_str()) {
                continue;
            }
            findings.push(integrity(
                "core.missing",
                Severity::Info,
                path,
                "公式のファイルが無い",
                "WordPress に入っているはずのファイルがありません。readme.html などを意図して消していることもあります。".into(),
                "意図して消したものでなければ、WordPress を同じ版で入れ直すと戻せます。",
            ));
        }
        for e in &entries {
            if is_core_scope(&e.rel) && !m.files.contains_key(&e.rel) {
                findings.push(integrity(
                    "core.unknown_file",
                    Severity::High,
                    &e.rel,
                    "WordPress 本体のフォルダに公式に無いファイル",
                    format!("このファイルは WordPress {} の公式のファイルの一覧にありません。本体のフォルダ（wp-admin・wp-includes・ルートの wp-*）にマルウェアを紛れ込ませる手口があります。", core.as_ref().map_or("", |c| c.version.as_str())),
                    "中身を確認してください。心当たりがなければ、置かれた日時を控えたうえで専門家に相談してください。",
                ));
            }
        }
    }

    let expect = |rel: &str| -> Option<Expect<'_>> {
        if let Some(rest) = rel.strip_prefix("wp-content/plugins/") {
            let (slug, inner) = rest.split_once('/')?;
            let m = plugin_manifests.get(slug)?;
            let lenient = matches!(
                inner.to_ascii_lowercase().as_str(),
                "readme.txt" | "readme.md"
            );
            return m.files.get(inner).map(|hashes| Expect::Plugin {
                slug: slug.to_owned(),
                hashes,
                lenient,
            });
        }
        if rel.starts_with("wp-content/") {
            return None;
        }
        core_manifest.as_ref()?.files.get(rel).map(Expect::Core)
    };

    // --- Stage 2+: per-file content checks ------------------------------------------
    struct FileResult {
        findings: Vec<Finding>,
        official: bool,
        skipped: Option<Skipped>,
    }

    let results: Vec<FileResult> = entries
        .par_iter()
        .map_init(
            || sigs.scanner(),
            |scanner, e| {
                let mut out = FileResult { findings: Vec::new(), official: false, skipped: None };
                let data = match read_limited(&e.abs, opts.max_file_size) {
                    Ok(Some(d)) => d,
                    Ok(None) => {
                        out.skipped = Some(Skipped {
                            path: e.rel.clone(),
                            reason: format!("{} バイトより大きいので読んでいません（--max-size で変えられます）", opts.max_file_size),
                        });
                        return out;
                    }
                    Err(err) => {
                        out.skipped = Some(Skipped { path: e.rel.clone(), reason: format!("読めませんでした: {err}") });
                        return out;
                    }
                };

                match expect(&e.rel) {
                    Some(exp) => {
                        let md5 = hex::encode(Md5::digest(&data));
                        let sha = hex::encode(Sha256::digest(&data));
                        let (hashes, lenient) = match &exp {
                            Expect::Core(h) => (*h, false),
                            Expect::Plugin { hashes, lenient, .. } => (*hashes, *lenient),
                        };
                        if hashes.matches(&md5, &sha) || lenient {
                            out.official = true;
                            return out;
                        }
                        out.findings.push(match exp {
                            Expect::Core(_) => integrity(
                                "core.modified",
                                Severity::High,
                                &e.rel,
                                "WordPress 本体のファイルが書き換えられている",
                                "中身が wordpress.org の公式のファイルと一致しません。本体のファイルは普通は書き換えないので、改ざんの可能性が高いです。".into(),
                                "公式の同じ版のファイルと見比べ（差分を取り）、何が足されたか確認してください。",
                            ),
                            Expect::Plugin { slug, .. } => integrity(
                                "plugin.modified",
                                Severity::High,
                                &e.rel,
                                "プラグインのファイルが書き換えられている",
                                format!("プラグイン {slug} のこのファイルが、wordpress.org で配っている同じ版のものと一致しません。"),
                                "公式の同じ版と見比べ、何が足されたか確認してください。",
                            ),
                        });
                    }
                    None => {
                        if let Some((slug, _)) =
                            e.rel.strip_prefix("wp-content/plugins/").and_then(|rest| rest.split_once('/'))
                            && plugin_manifests.contains_key(slug)
                            && locations::is_php_ext(&e.rel)
                        {
                            out.findings.push(integrity(
                                "plugin.unknown_file",
                                Severity::Medium,
                                &e.rel,
                                "プラグインに公式に無い PHP のファイル",
                                format!("プラグイン {slug} の公式のファイルの一覧に無い PHP のファイルです。プラグインのフォルダに紛れ込ませた裏口の可能性があります。"),
                                "中身を確認してください。",
                            ));
                        }
                    }
                }

                content_checks(&e.rel, &data, scanner, &opts.thresholds, &mut out.findings, &mut out.skipped);
                out
            },
        )
        .collect();

    let mut files_official = 0;
    for r in results {
        files_official += usize::from(r.official);
        findings.extend(r.findings);
        skipped.extend(r.skipped);
    }
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
    });

    Ok(Report {
        tool: "wpware",
        version: env!("CARGO_PKG_VERSION"),
        root: shown_root,
        wordpress: core.map(|c| WordPressInfo {
            version: c.version,
            locale: c.locale,
        }),
        files_total: entries.len(),
        files_official,
        notes,
        skipped,
        findings,
    })
}

fn content_checks(
    rel: &str,
    data: &[u8],
    scanner: &mut crate::signatures::SigScanner<'_>,
    thresholds: &Thresholds,
    findings: &mut Vec<Finding>,
    skipped: &mut Option<Skipped>,
) {
    findings.extend(locations::check(rel, data));

    let line_at = |offset: usize| {
        data[..offset.min(data.len())]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1
    };

    let first_sig = findings.len();
    match scanner.scan(data) {
        Ok(hits) => findings.extend(hits.into_iter().map(|m| sig_finding(rel, m, line_at))),
        Err(e) => {
            *skipped = Some(Skipped {
                path: rel.to_owned(),
                reason: format!("YARA の検査が途中で止まりました: {e}"),
            })
        }
    }

    let php_like = locations::is_php_ext(rel) || locations::has_php_open_tag(data);
    if !php_like {
        return;
    }

    let text = String::from_utf8_lossy(data);
    if locations::is_data_only_php(&text) {
        // Long lines are normal for generated data files; signatures above still ran.
        return;
    }

    let stats = heuristics::measure(data);
    let crossed = heuristics::exceeded(&stats, data.len(), thresholds);
    if !crossed.is_empty() {
        let mut parts = Vec::new();
        if crossed.contains(&"entropy") {
            parts.push(format!(
                "文字の偏り（エントロピー）が {:.2} と高い",
                stats.entropy
            ));
        }
        if crossed.contains(&"line") {
            parts.push(format!(
                "{} 行目が {} 文字と、とても長い",
                stats.longest_line_no, stats.longest_line
            ));
        }
        if crossed.contains(&"word") {
            parts.push(format!(
                "区切りの無い文字の並びが {} 文字続く",
                stats.longest_word
            ));
        }
        findings.push(Finding {
            rule_id: "heuristic.obfuscation".into(),
            category: Category::Heuristic,
            severity: if crossed.len() >= 2 { Severity::Medium } else { Severity::Low },
            path: rel.to_owned(),
            line: crossed.contains(&"line").then_some(stats.longest_line_no),
            title: "難読化されたコードの特徴".into(),
            reason: format!("{}。中身を読めなくしたコードによく見られる特徴です（圧縮したライブラリなどでも出ることがあります）。", parts.join("、")),
            next_step: "人の目で中身を確認してください。".into(),
            deobfuscated: None,
        });
    }

    let Some(unwrapped) = deobf::unwrap(&text) else {
        return;
    };
    if unwrapped.layers.len() < 2 && unwrapped.sink.is_none() {
        return;
    }

    // What does the hidden code do? Re-scan the decoded text.
    let hidden: Vec<SigMatch> = scanner.scan(unwrapped.full.as_bytes()).unwrap_or_default();
    let worst_hidden = hidden.iter().max_by_key(|m| m.severity).cloned();

    // Attach the unwrapped payload to the strongest signature finding of this file,
    // or create a dedicated finding.
    let target = findings[first_sig..]
        .iter_mut()
        .filter(|f| f.category == Category::Signature)
        .max_by_key(|f| f.severity);
    let n = unwrapped.layers.len();
    match target {
        Some(f) => {
            if let Some(h) = &worst_hidden {
                f.severity = f.severity.max(h.severity);
                f.reason
                    .push_str(&format!("ほどいた中身は「{}」にあたります。", h.title));
            }
            f.deobfuscated = Some(unwrapped);
        }
        None => {
            let severity = worst_hidden
                .as_ref()
                .map_or(Severity::Medium, |h| h.severity.max(Severity::High));
            let mut reason = format!(
                "{n} 段の難読化（{}）を、実行せずにほどきました。",
                unwrapped.layers.join(" → ")
            );
            if let Some(h) = &worst_hidden {
                reason.push_str(&format!("ほどいた中身は「{}」にあたります。", h.title));
            }
            findings.push(Finding {
                rule_id: "deobf.layers".into(),
                category: Category::Signature,
                severity,
                path: rel.to_owned(),
                line: None,
                title: "隠されたコード".into(),
                reason,
                next_step: "ほどいた中身を確認してください。".into(),
                deobfuscated: Some(unwrapped),
            });
        }
    }
}

fn sig_finding(rel: &str, m: SigMatch, line_at: impl Fn(usize) -> usize) -> Finding {
    Finding {
        rule_id: format!("yara.{}", m.rule),
        category: Category::Signature,
        severity: m.severity,
        path: rel.to_owned(),
        line: m.offset.map(line_at),
        title: m.title,
        reason: m.reason,
        next_step: next_step_for(m.severity).into(),
        deobfuscated: None,
    }
}

fn next_step_for(s: Severity) -> &'static str {
    match s {
        Severity::Critical => {
            "Web シェル・裏口の可能性が高いです。ファイルを消す前に、サイトの丸ごとのバックアップとアクセスの記録を保存し、専門家に相談してください。"
        }
        Severity::High => "中身を確認してください。心当たりが無ければ専門家に相談してください。",
        _ => "中身を確認してください。",
    }
}

fn integrity(
    rule_id: &str,
    severity: Severity,
    path: &str,
    title: &str,
    reason: String,
    next: &str,
) -> Finding {
    Finding {
        rule_id: rule_id.into(),
        category: Category::Integrity,
        severity,
        path: path.into(),
        line: None,
        title: title.into(),
        reason,
        next_step: next.into(),
        deobfuscated: None,
    }
}

/// Paths where every file should be in the core checksum list
/// (same scope as `wp core verify-checksums`).
fn is_core_scope(rel: &str) -> bool {
    if rel.starts_with("wp-admin/") || rel.starts_with("wp-includes/") {
        return true;
    }
    !rel.contains('/') && rel.starts_with("wp-") && rel != "wp-config.php"
}

fn unavailable_ja(e: &Unavailable) -> String {
    match e {
        Unavailable::NotCached => {
            "--offline なので取りに行かず、手元にも保存されていませんでした".into()
        }
        Unavailable::Unknown => "wordpress.org にこの版の情報がありません".into(),
        Unavailable::Error(s) => format!("通信か読み取りに失敗しました（{s}）"),
    }
}

fn rel_path(root: &Path, p: &Path) -> String {
    let rel = p.strip_prefix(root).unwrap_or(p);
    rel.components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Read a file, refusing to read more than `max` bytes. Never follows symlinks:
/// the walker already dropped them, and we re-check here against races.
fn read_limited(path: &Path, max: u64) -> std::io::Result<Option<Vec<u8>>> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::other("普通のファイルではありません"));
    }
    if meta.len() > max {
        return Ok(None);
    }
    let mut f = std::fs::File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    (&mut f).take(max + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Ok(None);
    }
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_scope() {
        assert!(is_core_scope("wp-admin/x.php"));
        assert!(is_core_scope("wp-l0gin.php"));
        assert!(!is_core_scope("wp-config.php"));
        assert!(!is_core_scope("wp-content/plugins/a.php"));
        assert!(!is_core_scope(".htaccess"));
    }
}
