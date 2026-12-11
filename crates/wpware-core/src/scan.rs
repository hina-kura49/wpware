//! Putting the detectors together: walk, verify against official checksums,
//! then look at the content of everything that is not a verified official file.

use crate::checksums::{FileHashes, Manifest, Store, Unavailable};
use crate::deobf;
use crate::finding::{Category, Finding, Lang, Severity};
use crate::heuristics::{self, Thresholds};
use crate::ignore::{IgnoreList, Suppressed};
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
    /// Language of titles, reasons, next steps and notes.
    pub lang: Lang,
    /// Reviewed findings to silence.
    pub ignore: Option<std::sync::Arc<IgnoreList>>,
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
            lang: Lang::Ja,
            ignore: None,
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
    pub lang: Lang,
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
    /// Findings silenced by the ignore file (kept for auditing).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<Suppressed>,
    /// Comparison with a baseline file, when `--baseline` was used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<crate::baseline::Summary>,
    /// Every regular file seen, with its hash (used to write baselines).
    #[serde(skip)]
    pub files: Vec<FileRecord>,
}

/// State of one file at scan time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    pub path: String,
    pub size: u64,
    /// `None` when the file was too large to read.
    pub sha256: Option<String>,
    /// Matched official wordpress.org checksums.
    pub official: bool,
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
    /// A core path. During an interrupted update a file may legitimately match
    /// either the installed version (`current`) or the one being installed (`target`).
    Core {
        current: Option<&'a FileHashes>,
        target: Option<&'a FileHashes>,
    },
    /// A file of the release unpacked under `wp-content/upgrade/` by an update.
    Bundle(&'a FileHashes),
    Plugin {
        slug: String,
        hashes: &'a FileHashes,
        lenient: bool,
    },
}

pub fn scan(root: &Path, opts: &Options) -> anyhow::Result<Report> {
    let shown_root = root.display().to_string();
    let l = opts.lang;
    let root = root.canonicalize().map_err(|e| {
        anyhow::anyhow!(
            "{}",
            l.pick(
                format!("フォルダ {} を開けません: {e}", root.display()),
                format!("cannot open folder {}: {e}", root.display())
            )
        )
    })?;
    if !root.is_dir() {
        anyhow::bail!(
            "{}",
            l.pick(
                format!("{} はフォルダではありません", root.display()),
                format!("{} is not a folder", root.display())
            )
        );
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
                    reason: l.pick(
                        format!("読めませんでした: {e}"),
                        format!("could not read: {e}"),
                    ),
                });
                continue;
            }
        };
        let rel = rel_path(&root, item.path());
        let ft = item.file_type();
        if ft.is_symlink() {
            skipped.push(Skipped {
                path: rel,
                reason: l
                    .pick(
                        "シンボリックリンクはたどりません",
                        "symbolic links are not followed",
                    )
                    .into(),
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
    let pending = wp::detect_pending_update(&root);
    let mut target_manifest: Option<Manifest> = None;
    let mut plugin_manifests: BTreeMap<String, Manifest> = BTreeMap::new();

    if opts.no_checksums {
        notes.push(
            l.pick(
                "--no-checksums が指定されたので、公式のファイルとの照合はしていません。",
                "Integrity check skipped because --no-checksums was given.",
            )
            .into(),
        );
    } else {
        match &core {
            None => notes.push(
                l.pick(
                    "wp-includes/version.php が見つからないか読めないので、WordPress 本体の照合はしていません。",
                    "wp-includes/version.php is missing or unreadable, so WordPress core was not verified.",
                )
                .into(),
            ),
            Some(CoreInfo { version, locale }) => match store.core(version, locale) {
                Ok(m) => core_manifest = Some(m),
                Err(e) => notes.push(l.pick(
                    format!(
                        "WordPress {version}（{locale}）の公式のチェックサムを取れませんでした: {}",
                        unavailable(&e, l)
                    ),
                    format!(
                        "Could not get official checksums for WordPress {version} ({locale}): {}",
                        unavailable(&e, l)
                    ),
                )),
            },
        }
        if let (Some(c), Some(t)) = (&core, pending.as_ref().and_then(|p| p.target.as_ref()))
            && t != &c.version
        {
            match store.core(t, &c.locale) {
                Ok(m) => target_manifest = Some(m),
                Err(e) => notes.push(l.pick(
                    format!(
                        "更新先の WordPress {t}（{}）の公式のチェックサムを取れなかったので、更新の途中のファイルは {} の一覧とだけ照合しています: {}",
                        c.locale,
                        c.version,
                        unavailable(&e, l)
                    ),
                    format!(
                        "Could not get official checksums for the update target WordPress {t} ({}), so files are only checked against {}: {}",
                        c.locale,
                        c.version,
                        unavailable(&e, l)
                    ),
                )),
            }
        }
        let mut unverified = Vec::new();
        for p in wp::find_plugins(&root) {
            match store.plugin(&p.slug, &p.version) {
                Ok(m) => {
                    plugin_manifests.insert(p.slug, m);
                }
                Err(e) => unverified.push(l.pick(
                    format!("{} {}（{}）", p.slug, p.version, unavailable(&e, l)),
                    format!("{} {} ({})", p.slug, p.version, unavailable(&e, l)),
                )),
            }
        }
        if !unverified.is_empty() {
            notes.push(l.pick(
                format!(
                    "次のプラグインは公式のチェックサムと照合できませんでした（有料のプラグインなど、wordpress.org に無いものは照合できません。中身の検査はしています）: {}",
                    unverified.join("、")
                ),
                format!(
                    "These plugins could not be verified against official checksums (plugins not hosted on wordpress.org, such as premium ones, cannot be; their content was still scanned): {}",
                    unverified.join(", ")
                ),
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
            // Mid-update, files the new release dropped may already be gone.
            if target_manifest
                .as_ref()
                .is_some_and(|t| !t.files.contains_key(path))
            {
                continue;
            }
            findings.push(integrity(
                l,
                "core.missing",
                Severity::Info,
                path,
                ("公式のファイルが無い", "Official file missing"),
                (
                    "WordPress に入っているはずのファイルがありません。readme.html などを意図して消していることもあります。".into(),
                    "A file that ships with WordPress is missing. Some sites delete files such as readme.html on purpose.".into(),
                ),
                (
                    "意図して消したものでなければ、WordPress を同じ版で入れ直すと戻せます。",
                    "If it was not removed on purpose, reinstalling the same WordPress version restores it.",
                ),
            ));
        }
        for e in &entries {
            if is_core_scope(&e.rel)
                && !m.files.contains_key(&e.rel)
                && !target_manifest
                    .as_ref()
                    .is_some_and(|t| t.files.contains_key(&e.rel))
            {
                let ver = core.as_ref().map_or("", |c| c.version.as_str());
                findings.push(integrity(
                    l,
                    "core.unknown_file",
                    Severity::High,
                    &e.rel,
                    ("WordPress 本体のフォルダに公式に無いファイル", "Unknown file in a WordPress core folder"),
                    (
                        format!("このファイルは WordPress {ver} の公式のファイルの一覧にありません。本体のフォルダ（wp-admin・wp-includes・ルートの wp-*）にマルウェアを紛れ込ませる手口があります。"),
                        format!("This file is not part of WordPress {ver}. Hiding malware among core files (wp-admin, wp-includes, root wp-*) is a common trick."),
                    ),
                    (
                        "中身を確認してください。心当たりがなければ、置かれた日時を控えたうえで専門家に相談してください。",
                        "Inspect it. If you do not recognize it, note its timestamps and consider asking a professional.",
                    ),
                ));
            }
        }
    }

    // The unpacked release is checked against the version it claims to be.
    let bundle_prefix = pending
        .as_ref()
        .and_then(|p| p.bundle.as_ref())
        .map(|b| format!("{b}/"));
    let bundle_manifest = match (&target_manifest, &pending, &core) {
        (Some(t), _, _) => Some(t),
        (None, Some(p), Some(c)) if p.target.as_deref() == Some(c.version.as_str()) => {
            core_manifest.as_ref()
        }
        _ => None,
    };

    let expect = |rel: &str| -> Option<Expect<'_>> {
        if let Some(inner) = bundle_prefix.as_deref().and_then(|b| rel.strip_prefix(b)) {
            if inner.starts_with("wp-content/") {
                return None;
            }
            return bundle_manifest?.files.get(inner).map(Expect::Bundle);
        }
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
        let current = core_manifest.as_ref().and_then(|m| m.files.get(rel));
        let target = target_manifest.as_ref().and_then(|m| m.files.get(rel));
        if current.is_none() && target.is_none() {
            return None;
        }
        Some(Expect::Core { current, target })
    };

    // --- Stage 2+: per-file content checks ------------------------------------------
    struct FileResult {
        findings: Vec<Finding>,
        official: bool,
        skipped: Option<Skipped>,
        /// For core files: matched the installed version (`Current`) or the update target.
        core_match: Option<CoreMatch>,
        /// For files of an unpacked update release: whether they matched.
        bundle_match: Option<bool>,
        record: Option<FileRecord>,
    }

    let results: Vec<FileResult> = entries
        .par_iter()
        .map_init(
            || sigs.scanner(l),
            |scanner, e| {
                let mut out = FileResult {
                    findings: Vec::new(),
                    official: false,
                    skipped: None,
                    core_match: None,
                    bundle_match: None,
                    record: None,
                };
                let data = match read_limited(&e.abs, opts.max_file_size) {
                    Ok(Some(d)) => d,
                    Ok(None) => {
                        out.record = Some(FileRecord {
                            path: e.rel.clone(),
                            size: std::fs::metadata(&e.abs).map_or(0, |m| m.len()),
                            sha256: None,
                            official: false,
                        });
                        out.skipped = Some(Skipped {
                            path: e.rel.clone(),
                            reason: l.pick(
                                format!("{} バイトより大きいので読んでいません（--max-size で変えられます）", opts.max_file_size),
                                format!("larger than {} bytes, not read (see --max-size)", opts.max_file_size),
                            ),
                        });
                        return out;
                    }
                    Err(err) => {
                        out.skipped = Some(Skipped {
                            path: e.rel.clone(),
                            reason: l.pick(format!("読めませんでした: {err}"), format!("could not read: {err}")),
                        });
                        return out;
                    }
                };
                let sha = hex::encode(Sha256::digest(&data));
                out.record = Some(FileRecord {
                    path: e.rel.clone(),
                    size: data.len() as u64,
                    sha256: Some(sha.clone()),
                    official: false,
                });

                match expect(&e.rel) {
                    Some(exp) => {
                        let md5 = hex::encode(Md5::digest(&data));
                        let matched = match &exp {
                            Expect::Core { current, target } => {
                                if current.is_some_and(|h| h.matches(&md5, &sha)) {
                                    out.core_match = Some(CoreMatch::Current);
                                    true
                                } else if target.is_some_and(|h| h.matches(&md5, &sha)) {
                                    out.core_match = Some(CoreMatch::Target);
                                    true
                                } else {
                                    false
                                }
                            }
                            Expect::Bundle(h) => {
                                let ok = h.matches(&md5, &sha);
                                out.bundle_match = Some(ok);
                                ok
                            }
                            Expect::Plugin { hashes, lenient, .. } => {
                                hashes.matches(&md5, &sha) || *lenient
                            }
                        };
                        if matched {
                            out.official = true;
                            if let Some(r) = &mut out.record {
                                r.official = true;
                            }
                            return out;
                        }
                        out.findings.push(match exp {
                            Expect::Core { .. } | Expect::Bundle(_) => integrity(
                                l,
                                "core.modified",
                                Severity::High,
                                &e.rel,
                                ("WordPress 本体のファイルが書き換えられている", "WordPress core file modified"),
                                (
                                    "中身が wordpress.org の公式のファイルと一致しません。本体のファイルは普通は書き換えないので、改ざんの可能性が高いです。".into(),
                                    "The content differs from the official wordpress.org file. Core files are not normally edited, so tampering is likely.".into(),
                                ),
                                (
                                    "公式の同じ版のファイルと見比べ（差分を取り）、何が足されたか確認してください。",
                                    "Diff it against the official file of the same version to see what was added.",
                                ),
                            ),
                            Expect::Plugin { slug, .. } => integrity(
                                l,
                                "plugin.modified",
                                Severity::High,
                                &e.rel,
                                ("プラグインのファイルが書き換えられている", "Plugin file modified"),
                                (
                                    format!("プラグイン {slug} のこのファイルが、wordpress.org で配っている同じ版のものと一致しません。"),
                                    format!("This file differs from the {slug} release of the same version on wordpress.org."),
                                ),
                                (
                                    "公式の同じ版と見比べ、何が足されたか確認してください。",
                                    "Diff it against the official release to see what was added.",
                                ),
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
                                l,
                                "plugin.unknown_file",
                                Severity::Medium,
                                &e.rel,
                                ("プラグインに公式に無い PHP のファイル", "Unknown PHP file in a plugin"),
                                (
                                    format!("プラグイン {slug} の公式のファイルの一覧に無い PHP のファイルです。プラグインのフォルダに紛れ込ませた裏口の可能性があります。"),
                                    format!("This PHP file is not part of the official {slug} release. It may be a backdoor hidden in the plugin folder."),
                                ),
                                ("中身を確認してください。", "Inspect the file."),
                            ));
                        }
                    }
                }

                content_checks(&e.rel, &data, scanner, &opts.thresholds, l, &mut out.findings, &mut out.skipped);
                if !out.findings.is_empty() {
                    for f in &mut out.findings {
                        f.sha256 = Some(sha.clone());
                    }
                }
                out
            },
        )
        .collect();

    let mut files_official = 0;
    let mut files = Vec::new();
    let mut tally = UpdateTally::default();
    for r in results {
        files_official += usize::from(r.official);
        match r.core_match {
            Some(CoreMatch::Current) => tally.current += 1,
            Some(CoreMatch::Target) => tally.target += 1,
            None => {}
        }
        match r.bundle_match {
            Some(true) => tally.bundle_ok += 1,
            Some(false) => tally.bundle_bad += 1,
            None => {}
        }
        findings.extend(r.findings);
        skipped.extend(r.skipped);
        files.extend(r.record);
    }
    let rels: Vec<String> = entries.iter().map(|e| e.rel.clone()).collect();
    findings.extend(crate::hardening::check_site(&root, &rels, l));
    if let Some(p) = &pending {
        tally.bundle_expected = bundle_manifest.filter(|_| p.bundle.is_some()).map(|m| {
            m.files
                .keys()
                .filter(|k| !k.starts_with("wp-content/"))
                .count()
        });
        if let Some(f) = update_finding(
            l,
            &root,
            p,
            core.as_ref(),
            target_manifest.is_some(),
            &tally,
        ) {
            findings.push(f);
        }
    }
    let (mut findings, suppressed) = match &opts.ignore {
        Some(list) => list.apply(findings),
        None => (findings, Vec::new()),
    };
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.line.cmp(&b.line))
    });

    Ok(Report {
        tool: "wpware",
        version: env!("CARGO_PKG_VERSION"),
        lang: l,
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
        suppressed,
        baseline: None,
        files,
    })
}

fn content_checks(
    rel: &str,
    data: &[u8],
    scanner: &mut crate::signatures::SigScanner<'_>,
    thresholds: &Thresholds,
    l: Lang,
    findings: &mut Vec<Finding>,
    skipped: &mut Option<Skipped>,
) {
    findings.extend(locations::check(rel, data, l));
    findings.extend(crate::hardening::check_file(rel, data, l));

    let line_at = |offset: usize| {
        data[..offset.min(data.len())]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1
    };

    let first_sig = findings.len();
    match scanner.scan(data) {
        Ok(hits) => findings.extend(hits.into_iter().map(|m| sig_finding(rel, m, l, line_at))),
        Err(e) => {
            *skipped = Some(Skipped {
                path: rel.to_owned(),
                reason: l.pick(
                    format!("YARA の検査が途中で止まりました: {e}"),
                    format!("YARA scan stopped: {e}"),
                ),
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
            parts.push(l.pick(
                format!("文字の偏り（エントロピー）が {:.2} と高い", stats.entropy),
                format!("high entropy ({:.2})", stats.entropy),
            ));
        }
        if crossed.contains(&"line") {
            parts.push(l.pick(
                format!(
                    "{} 行目が {} 文字と、とても長い",
                    stats.longest_line_no, stats.longest_line
                ),
                format!(
                    "line {} is {} characters long",
                    stats.longest_line_no, stats.longest_line
                ),
            ));
        }
        if crossed.contains(&"word") {
            parts.push(l.pick(
                format!("区切りの無い文字の並びが {} 文字続く", stats.longest_word),
                format!("an unbroken run of {} characters", stats.longest_word),
            ));
        }
        findings.push(Finding {
            rule_id: "heuristic.obfuscation".into(),
            category: Category::Heuristic,
            severity: if crossed.len() >= 2 { Severity::Medium } else { Severity::Low },
            path: rel.to_owned(),
            line: crossed.contains(&"line").then_some(stats.longest_line_no),
            sha256: None,
            title: l.pick("難読化されたコードの特徴", "Signs of obfuscated code").into(),
            reason: l.pick(
                format!("{}。中身を読めなくしたコードによく見られる特徴です（圧縮したライブラリなどでも出ることがあります）。", parts.join("、")),
                format!("{}. Typical of code made unreadable on purpose (minified libraries can trigger this too).", capitalize(&parts.join(", "))),
            ),
            next_step: l.pick("人の目で中身を確認してください。", "Have a person review the content.").into(),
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
                f.reason.push_str(&l.pick(
                    format!("ほどいた中身は「{}」にあたります。", h.title),
                    format!(" The unwrapped code matches: {}.", h.title),
                ));
            }
            f.deobfuscated = Some(unwrapped);
        }
        None => {
            let severity = worst_hidden
                .as_ref()
                .map_or(Severity::Medium, |h| h.severity.max(Severity::High));
            let chain = unwrapped.layers.join(" → ");
            let mut reason = l.pick(
                format!("{n} 段の難読化（{chain}）を、実行せずにほどきました。"),
                format!(
                    "Unwrapped {n} layer(s) of obfuscation ({chain}) without executing anything."
                ),
            );
            if let Some(h) = &worst_hidden {
                reason.push_str(&l.pick(
                    format!("ほどいた中身は「{}」にあたります。", h.title),
                    format!(" The unwrapped code matches: {}.", h.title),
                ));
            }
            findings.push(Finding {
                rule_id: "deobf.layers".into(),
                category: Category::Signature,
                severity,
                path: rel.to_owned(),
                line: None,
                sha256: None,
                title: l.pick("隠されたコード", "Hidden code").into(),
                reason,
                next_step: l
                    .pick(
                        "ほどいた中身を確認してください。",
                        "Review the unwrapped code.",
                    )
                    .into(),
                deobfuscated: Some(unwrapped),
            });
        }
    }
}

fn sig_finding(rel: &str, m: SigMatch, l: Lang, line_at: impl Fn(usize) -> usize) -> Finding {
    Finding {
        rule_id: format!("yara.{}", m.rule),
        category: Category::Signature,
        severity: m.severity,
        path: rel.to_owned(),
        line: m.offset.map(line_at),
        sha256: None,
        title: m.title,
        reason: m.reason,
        next_step: next_step_for(m.severity, l).into(),
        deobfuscated: None,
    }
}

fn next_step_for(s: Severity, l: Lang) -> &'static str {
    match s {
        Severity::Critical => l.pick(
            "Web シェル・裏口の可能性が高いです。ファイルを消す前に、サイトの丸ごとのバックアップとアクセスの記録を保存し、専門家に相談してください。",
            "Likely a web shell or backdoor. Before deleting anything, take a full backup and keep the access logs, then consider asking a professional.",
        ),
        Severity::High => l.pick(
            "中身を確認してください。心当たりが無ければ専門家に相談してください。",
            "Inspect it. If you do not recognize it, consider asking a professional.",
        ),
        _ => l.pick("中身を確認してください。", "Inspect the file."),
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoreMatch {
    Current,
    Target,
}

#[derive(Debug, Default)]
struct UpdateTally {
    /// Core files matching the installed version.
    current: usize,
    /// Core files already replaced by the update target.
    target: usize,
    bundle_ok: usize,
    bundle_bad: usize,
    /// Core files in the target release (outside `wp-content/`).
    bundle_expected: Option<usize>,
}

/// WordPress ignores `.maintenance` after ten minutes; younger ones mean "updating now".
const MAINTENANCE_GRACE_SECS: i64 = 600;

/// One finding that explains a half-finished core update, instead of hundreds of
/// `core.modified` findings for files that already match the new release.
fn update_finding(
    l: Lang,
    root: &Path,
    p: &wp::PendingUpdate,
    core: Option<&CoreInfo>,
    have_target_manifest: bool,
    t: &UpdateTally,
) -> Option<Finding> {
    let has_maintenance = root.join(".maintenance").is_file();
    let current = core.map(|c| c.version.as_str());
    let target = p.target.as_deref().filter(|t| Some(*t) != current);
    // A leftover folder for the version that is already installed is just clutter.
    if !has_maintenance && target.is_none() {
        return None;
    }
    let path = if has_maintenance {
        ".maintenance".to_owned()
    } else {
        p.bundle
            .clone()
            .unwrap_or_else(|| "wp-content/upgrade".into())
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let in_progress = p
        .maintenance_since
        .is_some_and(|s| now.saturating_sub(s) < MAINTENANCE_GRACE_SECS);
    let since = p.maintenance_since.map(format_utc);

    let mut ja = String::new();
    let mut en = String::new();
    match (current, target) {
        (Some(c), Some(tv)) => {
            ja += &format!("WordPress {c} から {tv} への更新");
            en += &format!("A core update from WordPress {c} to {tv}");
        }
        (_, Some(tv)) => {
            ja += &format!("WordPress {tv} への更新");
            en += &format!("A core update to WordPress {tv}");
        }
        _ => {
            ja += "WordPress 本体の更新";
            en += "A core update";
        }
    }
    match &since {
        Some(s) => {
            ja += &format!("が {s} に始まり、");
            en += &format!(" started at {s} and ");
        }
        None => {
            ja += "が始まり、";
            en += " was started and ";
        }
    }
    if in_progress {
        ja += "まだ 10 分たっていません。今まさに更新中かもしれません。";
        en += "less than ten minutes have passed, so it may still be running.";
    } else {
        ja += "終わっていません。";
        en += "never finished.";
    }
    if let (Some(c), Some(tv)) = (current, target)
        && have_target_manifest
    {
        ja += &format!(
            "本体のファイルのうち {} 個はすでに {tv}、{} 個は {c} のままです（どちらとも一致しないファイルは別に報告しています）。",
            t.target, t.current
        );
        en += &format!(
            " {} core files are already {tv} and {} are still {c} (files matching neither are reported separately).",
            t.target, t.current
        );
    }
    ja += "古い版と新しい版のファイルが混ざると、サイトが「Fatal error」で表示されなくなることがあります。改ざんではありません。";
    en += " A mix of old and new files can make the site fail with a fatal error. This is not tampering.";
    if let (Some(b), Some(expected)) = (&p.bundle, t.bundle_expected) {
        ja += &format!(
            "更新用のファイル（{b}）は、本体の {expected} 個のうち {} 個が公式の {} と一致しました",
            t.bundle_ok,
            target.or(current).unwrap_or("?")
        );
        en += &format!(
            " The unpacked release ({b}) has {} of {expected} core files matching the official {}",
            t.bundle_ok,
            target.or(current).unwrap_or("?")
        );
        if t.bundle_bad > 0 {
            ja += &format!("（一致しないものが {} 個あります）。", t.bundle_bad);
            en += &format!(" ({} do not match).", t.bundle_bad);
        } else {
            ja += "。";
            en += ".";
        }
    }

    let bundle_complete = t
        .bundle_expected
        .is_some_and(|e| e > 0 && t.bundle_ok == e && t.bundle_bad == 0);
    let next = if in_progress {
        (
            "数分待ってからもう一度検査してください。10 分を過ぎても .maintenance が残るなら、更新が止まっています。",
            "Wait a few minutes and scan again. If .maintenance is still there after ten minutes, the update has stalled.",
        )
    } else if bundle_complete {
        (
            "バックアップを取ってから、更新用のファイルを wp-content と wp-config.php を除いて本体に上書きし、.maintenance を消して、データベースを更新してください（wp core update-db か、管理画面の案内）。",
            "Take a backup, then copy the unpacked release over the site except wp-content and wp-config.php, delete .maintenance and upgrade the database (wp core update-db, or follow the prompt in the dashboard).",
        )
    } else {
        (
            "バックアップを取ってから、WordPress を目的の版で入れ直し（wp-content と wp-config.php は残す）、.maintenance を消して、データベースを更新してください。直前のバックアップから戻す方法もあります。",
            "Take a backup, reinstall WordPress at the intended version (keep wp-content and wp-config.php), delete .maintenance and upgrade the database. Restoring the last good backup also works.",
        )
    };

    Some(integrity(
        l,
        "core.update_interrupted",
        if in_progress {
            Severity::Info
        } else {
            Severity::Medium
        },
        &path,
        (
            "WordPress 本体の更新が途中で止まっている",
            "WordPress core update did not finish",
        ),
        (ja, en),
        next,
    ))
}

/// `2026-12-09 00:52 UTC` from a Unix time, without a date library.
pub(crate) fn format_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    // Howard Hinnant's civil-from-days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02} UTC",
        rem / 3600,
        rem % 3600 / 60
    )
}

fn integrity(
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

/// Paths where every file should be in the core checksum list
/// (same scope as `wp core verify-checksums`).
fn is_core_scope(rel: &str) -> bool {
    if rel.starts_with("wp-admin/") || rel.starts_with("wp-includes/") {
        return true;
    }
    !rel.contains('/') && rel.starts_with("wp-") && rel != "wp-config.php"
}

fn unavailable(e: &Unavailable, l: Lang) -> String {
    match e {
        Unavailable::NotCached => l
            .pick(
                "--offline なので取りに行かず、手元にも保存されていませんでした",
                "--offline is set and nothing is cached",
            )
            .into(),
        Unavailable::Unknown => l
            .pick(
                "wordpress.org にこの版の情報がありません",
                "wordpress.org does not know this version",
            )
            .into(),
        Unavailable::Error(s) => l.pick(
            format!("通信か読み取りに失敗しました（{s}）"),
            format!("network or parse error ({s})"),
        ),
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

    #[test]
    fn utc_format() {
        assert_eq!(format_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_utc(1_796_777_521), "2026-12-09 00:52 UTC");
        assert_eq!(format_utc(951_782_400), "2000-02-29 00:00 UTC");
    }
}
