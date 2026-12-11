//! End-to-end tests on a synthetic WordPress tree built at test time.
//!
//! No real malware is stored in the repository: every "malicious" sample is a
//! harmless, made-up string assembled here, and the official checksums come
//! from a fake cache so the tests never use the network.

use assert_cmd::Command;
use base64::Engine as _;
use flate2::{Compression, write::DeflateEncoder};
use serde_json::Value;
use std::io::Write as _;
use std::path::Path;

fn md5_hex(data: &[u8]) -> String {
    use md5::Digest as _;
    hex::encode(md5::Md5::digest(data))
}

fn write(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, data).unwrap();
}

fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            c => c,
        })
        .collect()
}

/// Builds the fake site and the fake checksum cache. Returns (site, cache).
fn fixture() -> (tempfile::TempDir, tempfile::TempDir) {
    let site = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let root = site.path();

    let version_php = b"<?php\n$wp_version = '9.0.0-test';\n$wp_local_package = 'ja';\n";
    let login = b"<?php\n// login page (fixture)\necho 'login';\n";
    let admin_orig = b"<?php\n// admin bootstrap (fixture)\necho 'admin';\n";
    let admin_tampered =
        b"<?php\n// admin bootstrap (fixture)\necho 'admin';\n// injected marker\n";
    write(root, "wp-includes/version.php", version_php);
    write(root, "wp-login.php", login);
    write(root, "wp-admin/admin.php", admin_tampered);
    write(
        root,
        "wp-admin/extra-tool.php",
        b"<?php echo 'not official';\n",
    );
    write(root, "wp-config.php", b"<?php define('DB_NAME', 'x');\n");
    write(root, "wp-c0nfig.php", b"<?php echo 'lookalike';\n");

    let core = serde_json::json!({ "checksums": {
        "wp-includes/version.php": md5_hex(version_php),
        "wp-login.php": md5_hex(login),
        "wp-admin/admin.php": md5_hex(admin_orig),
        "readme.html": "00000000000000000000000000000000",
        "wp-content/plugins/akismet/akismet.php": "ffffffffffffffffffffffffffffffff",
    }});
    write(
        cache.path(),
        "core/9.0.0-test-ja.json",
        core.to_string().as_bytes(),
    );

    // A harmless stand-in for a layered payload, hidden in an ".ico".
    let inner = "system($_POST['c']);";
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(rot13(inner).as_bytes()).unwrap();
    let b64 = base64::engine::general_purpose::STANDARD.encode(enc.finish().unwrap());
    let ico = format!("<?php @eval(str_rot13(gzinflate(base64_decode('{b64}')))); ?>");
    write(root, "wp-content/uploads/2024/01/cache.ico", ico.as_bytes());

    write(
        root,
        ".htaccess",
        b"php_value auto_prepend_file /tmp/.cache.php\n",
    );

    // A plugin verified against a fake manifest, plus one extra file.
    let main = b"<?php\n/**\n * Plugin Name: Fixture Plugin\n * Version: 1.0.0\n */\necho 'hi';\n";
    write(
        root,
        "wp-content/plugins/fixture-plugin/fixture-plugin.php",
        main,
    );
    write(
        root,
        "wp-content/plugins/fixture-plugin/readme.txt",
        b"edited by site owner",
    );
    write(
        root,
        "wp-content/plugins/fixture-plugin/class-loader.php",
        b"<?php // unknown file\n",
    );
    let plugin = serde_json::json!({ "plugin": "fixture-plugin", "version": "1.0.0", "files": {
        "fixture-plugin.php": { "md5": md5_hex(main) },
        "readme.txt": { "md5": ["11111111111111111111111111111111"] },
    }});
    write(
        cache.path(),
        "plugins/fixture-plugin/1.0.0.json",
        plugin.to_string().as_bytes(),
    );

    // Ordinary theme code must stay quiet.
    write(
        root,
        "wp-content/themes/plain/functions.php",
        b"<?php\nfunction plain_setup() {\n    add_theme_support( 'title-tag' );\n    $name = sanitize_text_field( $_POST['name'] ?? '' );\n}\nadd_action( 'after_setup_theme', 'plain_setup' );\n",
    );

    #[cfg(unix)]
    std::os::unix::fs::symlink("/etc", root.join("wp-content/outside")).unwrap();

    (site, cache)
}

fn run_json(site: &Path, cache: &Path) -> (Value, i32) {
    let out = Command::cargo_bin("wpware")
        .unwrap()
        .args(["scan", "--offline", "--json", "--cache-dir"])
        .arg(cache)
        .arg(site)
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!("bad json: {e}\n{}", String::from_utf8_lossy(&out.stderr));
    });
    (v, out.status.code().unwrap())
}

fn rule_ids_for(v: &Value, path: &str) -> Vec<String> {
    let mut ids: Vec<String> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["path"] == path)
        .map(|f| f["rule_id"].as_str().unwrap().to_owned())
        .collect();
    ids.sort();
    ids
}

#[test]
fn full_scan_finds_everything() {
    let (site, cache) = fixture();
    let (v, code) = run_json(site.path(), cache.path());

    assert_eq!(code, 4, "critical finding → exit 4");
    assert_eq!(v["wordpress"]["version"], "9.0.0-test");
    assert_eq!(v["wordpress"]["locale"], "ja");

    assert_eq!(rule_ids_for(&v, "wp-admin/admin.php"), ["core.modified"]);
    assert_eq!(
        rule_ids_for(&v, "wp-admin/extra-tool.php"),
        ["core.unknown_file"]
    );
    assert_eq!(rule_ids_for(&v, "readme.html"), ["core.missing"]);
    assert_eq!(
        rule_ids_for(&v, "wp-c0nfig.php"),
        ["core.unknown_file", "location.lookalike_name"]
    );
    assert_eq!(rule_ids_for(&v, ".htaccess"), ["config.auto_prepend_file"]);
    assert_eq!(
        rule_ids_for(&v, "wp-content/plugins/fixture-plugin/class-loader.php"),
        ["plugin.unknown_file"]
    );
    assert!(rule_ids_for(&v, "wp-content/plugins/fixture-plugin/readme.txt").is_empty());
    assert!(rule_ids_for(&v, "wp-content/plugins/fixture-plugin/fixture-plugin.php").is_empty());
    assert!(rule_ids_for(&v, "wp-content/themes/plain/functions.php").is_empty());
    assert!(rule_ids_for(&v, "wp-login.php").is_empty());
    // wp-config.php only gets hardening advice (file editor on, world-readable on Unix).
    assert!(
        rule_ids_for(&v, "wp-config.php")
            .iter()
            .all(|id| id.starts_with("hardening.")),
        "{:?}",
        rule_ids_for(&v, "wp-config.php")
    );
    // Core manifest entries under wp-content/ are not reported as missing.
    assert!(rule_ids_for(&v, "wp-content/plugins/akismet/akismet.php").is_empty());

    let ico = "wp-content/uploads/2024/01/cache.ico";
    let ids = rule_ids_for(&v, ico);
    assert!(
        ids.contains(&"location.php_code_in_uploads".to_owned()),
        "{ids:?}"
    );
    assert!(
        ids.contains(&"yara.eval_of_decoded_string".to_owned()),
        "{ids:?}"
    );
    let with_payload = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == ico && f.get("deobfuscated").is_some())
        .expect("deobfuscated payload attached");
    assert_eq!(with_payload["severity"], "critical");
    assert_eq!(
        with_payload["deobfuscated"]["layers"],
        serde_json::json!(["str_rot13", "gzinflate", "base64_decode"])
    );
    assert_eq!(
        with_payload["deobfuscated"]["excerpt"],
        "system($_POST['c']);"
    );

    assert_eq!(v["files_official"], 4); // version.php, wp-login.php, plugin main file, readme.txt (lenient)
    #[cfg(unix)]
    assert!(
        v["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["path"] == "wp-content/outside")
    );
}

#[test]
fn human_output_is_japanese() {
    let (site, cache) = fixture();
    let out = Command::cargo_bin("wpware")
        .unwrap()
        .args(["scan", "--offline", "--cache-dir"])
        .arg(cache.path())
        .arg(site.path())
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("WordPress 9.0.0-test（ja）"), "{text}");
    assert!(
        text.contains("3 段の難読化（str_rot13 → gzinflate → base64_decode）"),
        "{text}"
    );
    assert!(text.contains("system($_POST['c']);"), "{text}");
    assert!(
        text.contains("[重大] wp-content/uploads/2024/01/cache.ico"),
        "{text}"
    );
}

#[test]
fn english_report() {
    let (site, cache) = fixture();
    let out = Command::cargo_bin("wpware")
        .unwrap()
        .args(["scan", "--offline", "--lang", "en", "--cache-dir"])
        .arg(cache.path())
        .arg(site.path())
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("WordPress 9.0.0-test (ja)"), "{text}");
    assert!(
        text.contains("[CRITICAL] wp-content/uploads/2024/01/cache.ico\n"),
        "{text}"
    );
    assert!(text.contains("Decoded string executed as code"), "{text}");
    assert!(
        text.contains("Unwrapped 3 layer(s) (str_rot13 → gzinflate → base64_decode)"),
        "{text}"
    );
    assert!(text.contains("WordPress core file modified"), "{text}");
    assert!(text.contains("Summary: critical"), "{text}");
    // No Japanese should leak into the English report.
    assert!(
        !text
            .chars()
            .any(|c| ('\u{3040}'..='\u{30ff}').contains(&c)
                || ('\u{4e00}'..='\u{9fff}').contains(&c)),
        "{text}"
    );
}

#[test]
fn sarif_is_well_formed() {
    let (site, cache) = fixture();
    let out = Command::cargo_bin("wpware")
        .unwrap()
        .args(["scan", "--offline", "--sarif", "--cache-dir"])
        .arg(cache.path())
        .arg(site.path())
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["version"], "2.1.0");
    let run = &v["runs"][0];
    let rule_ids: Vec<&str> = run["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    for r in run["results"].as_array().unwrap() {
        assert!(rule_ids.contains(&r["ruleId"].as_str().unwrap()));
        assert!(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].is_string());
    }
}

#[test]
fn clean_site_exits_zero_and_offline_without_cache_is_noted() {
    let site = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    write(
        site.path(),
        "wp-includes/version.php",
        b"<?php\n$wp_version = '9.0.0-test';\n",
    );
    write(
        site.path(),
        "wp-content/themes/a/index.php",
        b"<?php echo 'hello';\n",
    );
    let (v, code) = run_json(site.path(), cache.path());
    assert_eq!(code, 0, "{v:#}");
    assert!(v["notes"][0].as_str().unwrap().contains("--offline"));
}

#[test]
fn missing_folder_is_an_error() {
    Command::cargo_bin("wpware")
        .unwrap()
        .args(["scan", "/no/such/folder/for/wpware"])
        .assert()
        .code(1);
}

#[test]
fn ignore_file_round_trip() {
    let (site, cache) = fixture();
    let ignore = tempfile::NamedTempFile::new().unwrap();

    // 1. Emit a template for every current finding.
    let out = Command::cargo_bin("wpware")
        .unwrap()
        .args([
            "scan",
            "--offline",
            "--show",
            "info",
            "--emit-ignore",
            "--cache-dir",
        ])
        .arg(cache.path())
        .arg(site.path())
        .output()
        .unwrap();
    let template = String::from_utf8(out.stdout).unwrap();
    assert!(template.contains("[[ignore]]"), "{template}");
    // Reasons must be filled in by a person; simulate that.
    std::fs::write(
        ignore.path(),
        template.replace("TODO: explain why this is fine", "reviewed"),
    )
    .unwrap();

    // 2. With the ignore file, everything is silenced and the exit code is 0.
    let run = |site: &Path| {
        let out = Command::cargo_bin("wpware")
            .unwrap()
            .args(["scan", "--offline", "--json", "--ignore-file"])
            .arg(ignore.path())
            .arg("--cache-dir")
            .arg(cache.path())
            .arg(site)
            .output()
            .unwrap();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        (v, out.status.code().unwrap())
    };
    let (v, code) = run(site.path());
    assert_eq!(code, 0, "{v:#}");
    assert!(v["findings"].as_array().unwrap().is_empty(), "{v:#}");
    assert!(!v["suppressed"].as_array().unwrap().is_empty());

    // 3. Changing a silenced file brings its finding back (sha256 is pinned).
    write(
        site.path(),
        ".htaccess",
        b"php_value auto_prepend_file /tmp/.other.php\n",
    );
    let (v, code) = run(site.path());
    assert_eq!(code, 3, "{v:#}");
    assert_eq!(rule_ids_for(&v, ".htaccess"), ["config.auto_prepend_file"]);
}

#[test]
fn invalid_ignore_file_is_an_error() {
    let site = tempfile::tempdir().unwrap();
    let ignore = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        ignore.path(),
        "[[ignore]]\nrule = \"*\"\nreason = \"everything\"\n",
    )
    .unwrap();
    Command::cargo_bin("wpware")
        .unwrap()
        .args(["scan", "--no-checksums", "--ignore-file"])
        .arg(ignore.path())
        .arg(site.path())
        .assert()
        .code(1);
}

/// A core update from 9.0 to 9.1 that stopped half way: some files are already
/// 9.1, some are still 9.0, and the unpacked release sits in wp-content/upgrade.
fn interrupted_update_fixture(with_maintenance: bool) -> (tempfile::TempDir, tempfile::TempDir) {
    let site = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let root = site.path();

    let version_90 = b"<?php\n$wp_version = '9.0';\n";
    let version_91 = b"<?php\n$wp_version = '9.1';\n";
    let login = b"<?php\necho 'login';\n";
    let admin_90 = b"<?php\necho 'admin 9.0';\n";
    let admin_91 = b"<?php\necho 'admin 9.1';\n";
    let new_91 = b"<?php\nclass Only_In_91 {}\n";
    let x_90 = b"<?php\necho 'x 9.0';\n";
    let x_91 = b"<?php\necho 'x 9.1';\n";

    write(root, "wp-includes/version.php", version_90);
    write(root, "wp-login.php", login);
    write(root, "wp-admin/admin.php", admin_91);
    write(root, "wp-includes/class-only-in-91.php", new_91);
    write(
        root,
        "wp-includes/x.php",
        b"<?php\necho 'x';\n// changed by someone\n",
    );
    if with_maintenance {
        write(root, ".maintenance", b"<?php $upgrading = 1796777521; ?>");
    }

    let bundle = "wp-content/upgrade/wordpress-9.1-new-bundled-AbCd1234Ef/wordpress";
    for (rel, data) in [
        ("wp-includes/version.php", &version_91[..]),
        ("wp-login.php", &login[..]),
        ("wp-admin/admin.php", &admin_91[..]),
        ("wp-includes/class-only-in-91.php", &new_91[..]),
        ("wp-includes/x.php", &x_91[..]),
    ] {
        write(root, &format!("{bundle}/{rel}"), data);
    }

    let m90 = serde_json::json!({ "checksums": {
        "wp-includes/version.php": md5_hex(version_90),
        "wp-login.php": md5_hex(login),
        "wp-admin/admin.php": md5_hex(admin_90),
        "wp-includes/x.php": md5_hex(x_90),
        "wp-includes/removed-in-91.php": "00000000000000000000000000000000",
    }});
    let m91 = serde_json::json!({ "checksums": {
        "wp-includes/version.php": md5_hex(version_91),
        "wp-login.php": md5_hex(login),
        "wp-admin/admin.php": md5_hex(admin_91),
        "wp-includes/class-only-in-91.php": md5_hex(new_91),
        "wp-includes/x.php": md5_hex(x_91),
    }});
    write(
        cache.path(),
        "core/9.0-en_US.json",
        m90.to_string().as_bytes(),
    );
    write(
        cache.path(),
        "core/9.1-en_US.json",
        m91.to_string().as_bytes(),
    );
    (site, cache)
}

#[test]
fn interrupted_update_is_one_finding_not_hundreds() {
    let (site, cache) = interrupted_update_fixture(true);
    let out = Command::cargo_bin("wpware")
        .unwrap()
        .args(["scan", "--offline", "--json", "--lang", "en", "--cache-dir"])
        .arg(cache.path())
        .arg(site.path())
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let ids: Vec<(String, String)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule_id"].as_str().unwrap().to_owned(),
                f["path"].as_str().unwrap().to_owned(),
            )
        })
        .collect();

    // Files that match 9.1 are neither "modified" nor "unknown", files only 9.0
    // had are not "missing", and the unpacked release is verified, not scanned.
    assert_eq!(
        ids,
        [
            ("core.modified".to_owned(), "wp-includes/x.php".to_owned()),
            (
                "core.update_interrupted".to_owned(),
                ".maintenance".to_owned()
            ),
        ],
        "{v:#}"
    );
    assert_eq!(out.status.code(), Some(3));

    let f = &v["findings"][1];
    assert_eq!(f["severity"], "medium");
    let reason = f["reason"].as_str().unwrap();
    assert!(
        reason.contains("from WordPress 9.0 to 9.1 started at 2026-12-09 00:52 UTC"),
        "{reason}"
    );
    assert!(
        reason.contains("2 core files are already 9.1 and 2 are still 9.0"),
        "{reason}"
    );
    assert!(
        reason.contains("has 5 of 5 core files matching the official 9.1."),
        "{reason}"
    );
    assert!(
        f["next_step"]
            .as_str()
            .unwrap()
            .contains("copy the unpacked release")
    );
}

#[test]
fn interrupted_update_without_maintenance_points_at_the_bundle() {
    let (site, cache) = interrupted_update_fixture(false);
    let (v, _) = run_json(site.path(), cache.path());
    let f = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "core.update_interrupted")
        .expect("finding");
    assert_eq!(
        f["path"],
        "wp-content/upgrade/wordpress-9.1-new-bundled-AbCd1234Ef/wordpress"
    );
    assert!(
        f["reason"]
            .as_str()
            .unwrap()
            .contains("WordPress 9.0 から 9.1 への更新が始まり、終わっていません。")
    );
}

#[test]
fn leftover_release_for_the_installed_version_is_quiet() {
    let site = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let root = site.path();
    let version = b"<?php\n$wp_version = '9.1';\n";
    write(root, "wp-includes/version.php", version);
    write(
        root,
        "wp-content/upgrade/wordpress-9.1-no-content-Zz9Yy8Xx/wordpress/wp-includes/version.php",
        version,
    );
    let m = serde_json::json!({ "checksums": { "wp-includes/version.php": md5_hex(version) } });
    write(
        cache.path(),
        "core/9.1-en_US.json",
        m.to_string().as_bytes(),
    );
    let (v, code) = run_json(site.path(), cache.path());
    assert_eq!(code, 0, "{v:#}");
    assert!(v["findings"].as_array().unwrap().is_empty(), "{v:#}");
}

fn run_baseline(site: &Path, cache: &Path, baseline: &Path, extra: &[&str]) -> (Value, i32) {
    let out = Command::cargo_bin("wpware")
        .unwrap()
        .args(["scan", "--offline", "--json", "--lang", "en", "--cache-dir"])
        .arg(cache)
        .arg("--baseline")
        .arg(baseline)
        .args(extra)
        .arg(site)
        .output()
        .unwrap();
    (
        serde_json::from_slice(&out.stdout).unwrap(),
        out.status.code().unwrap(),
    )
}

fn findings(v: &Value) -> Vec<(String, String)> {
    v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule_id"].as_str().unwrap().to_owned(),
                f["path"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[test]
fn baseline_reports_only_what_is_new() {
    let (site, cache) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let baseline = dir.path().join("state/site.json");
    let root = site.path();

    // First run: everything is reported and the baseline is written.
    let (v, code) = run_baseline(root, cache.path(), &baseline, &[]);
    assert_eq!(code, 4, "{v:#}");
    assert_eq!(v["baseline"]["created"], true);
    assert!(baseline.is_file());
    let first = findings(&v).len();
    assert!(first > 5);

    // Nothing changed: quiet night.
    let (v, code) = run_baseline(root, cache.path(), &baseline, &[]);
    assert_eq!(code, 0, "{v:#}");
    assert!(findings(&v).is_empty(), "{v:#}");
    assert_eq!(v["baseline"]["known"], first);

    // A theme gets a new PHP file and an edited one, a lookalike file is
    // removed, and a core file is updated to a new official release.
    write(
        root,
        "wp-content/themes/plain/inc/helpers.php",
        b"<?php\nfunction plain_helper() { return 1; }\n",
    );
    write(
        root,
        "wp-content/themes/plain/functions.php",
        b"<?php\nfunction plain_setup() {\n    add_theme_support( 'title-tag' );\n}\n",
    );
    std::fs::remove_file(root.join("wp-c0nfig.php")).unwrap();
    let login_new = b"<?php\n// login page (fixture, new release)\necho 'login';\n";
    write(root, "wp-login.php", login_new);
    let manifest_path = cache.path().join("core/9.0.0-test-ja.json");
    let mut m: Value = serde_json::from_slice(&std::fs::read(&manifest_path).unwrap()).unwrap();
    m["checksums"]["wp-login.php"] = Value::String(md5_hex(login_new));
    std::fs::write(&manifest_path, m.to_string()).unwrap();

    let (v, code) = run_baseline(root, cache.path(), &baseline, &[]);
    assert_eq!(
        findings(&v),
        [
            (
                "baseline.added".to_owned(),
                "wp-content/themes/plain/inc/helpers.php".to_owned()
            ),
            (
                "baseline.modified".to_owned(),
                "wp-content/themes/plain/functions.php".to_owned()
            ),
            ("baseline.removed".to_owned(), "wp-c0nfig.php".to_owned()),
        ],
        "{v:#}"
    );
    assert_eq!(code, 2);
    let b = &v["baseline"];
    assert_eq!(
        (
            b["added"].as_u64(),
            b["modified"].as_u64(),
            b["removed"].as_u64()
        ),
        (Some(1), Some(1), Some(1))
    );

    // Without --update-baseline the same changes are reported again...
    let (_, code) = run_baseline(root, cache.path(), &baseline, &[]);
    assert_eq!(code, 2);
    // ...until the state is accepted.
    let (v, code) = run_baseline(root, cache.path(), &baseline, &["--update-baseline"]);
    assert_eq!(code, 2);
    assert_eq!(v["baseline"]["updated"], true);
    let (v, code) = run_baseline(root, cache.path(), &baseline, &[]);
    assert_eq!(code, 0, "{v:#}");
    assert!(findings(&v).is_empty());
}

#[test]
fn baseline_text_report_and_bad_file() {
    let (site, cache) = fixture();
    let dir = tempfile::tempdir().unwrap();
    let baseline = dir.path().join("b.json");
    let text = |args: &[&str]| {
        let out = Command::cargo_bin("wpware")
            .unwrap()
            .args(["scan", "--offline", "--cache-dir"])
            .arg(cache.path())
            .arg("--baseline")
            .arg(&baseline)
            .args(args)
            .arg(site.path())
            .output()
            .unwrap();
        (
            String::from_utf8(out.stdout).unwrap(),
            out.status.code().unwrap(),
        )
    };
    let (t, _) = text(&[]);
    assert!(t.contains("基準のファイル"), "{t}");
    let (t, code) = text(&[]);
    assert_eq!(code, 0);
    assert!(t.contains("前からある"), "{t}");

    std::fs::write(&baseline, "{not json").unwrap();
    let (_, code) = text(&[]);
    assert_eq!(code, 1);
}

#[test]
fn db_without_wp_config_is_an_error() {
    let site = tempfile::tempdir().unwrap();
    Command::cargo_bin("wpware")
        .unwrap()
        .args(["db", "--lang", "en"])
        .arg(site.path())
        .assert()
        .code(1)
        .stderr(predicates::str::contains("cannot read"));
}

#[test]
fn db_with_non_literal_settings_explains_why() {
    let site = tempfile::tempdir().unwrap();
    write(
        site.path(),
        "wp-config.php",
        b"<?php define('DB_NAME', getenv('DB_NAME')); define('DB_USER', getenv('DB_USER'));",
    );
    Command::cargo_bin("wpware")
        .unwrap()
        .args(["db", "--lang", "en"])
        .arg(site.path())
        .assert()
        .code(1)
        .stderr(predicates::str::contains("must be literal strings"));
}
