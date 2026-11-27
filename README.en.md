# WPware

[日本語](README.md)

A command-line scanner, written in Rust, that finds **web shells, backdoors and tampering** in a WordPress install.
Point it at a WordPress folder on your server. It lists suspicious files, each with a severity, the location, the reason, and what to do next. The human-readable report is in Japanese; JSON and SARIF output are also available.

- **Read-only.** It never deletes, modifies or moves files.
- **Never executes PHP.** Obfuscation is unwrapped with pure string transformations.
- The only network access is fetching official checksums from wordpress.org. Use `--offline` to turn it off.

## Install

Download an archive for your OS from [Releases](https://github.com/hina-kura49/wpware/releases) and verify it with `SHA256SUMS`:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

Or build from source:

```sh
cargo install --git https://github.com/hina-kura49/wpware wpware
```

## Usage

```sh
wpware scan <wordpress-dir>                  # Japanese report
wpware scan <dir> --json -o result.json      # JSON
wpware scan <dir> --sarif -o wpware.sarif    # SARIF 2.1.0 (GitHub code scanning)
wpware scan <dir> --offline                  # cached checksums only
```

| Option | Meaning |
|---|---|
| `--json` / `--sarif` | Output format. The default is Japanese text. |
| `-o, --output <FILE>` | Write the report to a file. |
| `--offline` | No network access. Anything without cached checksums is not verified, and the report says so. |
| `--no-checksums` | Skip verification against the official checksums. |
| `--cache-dir <DIR>` | Where checksums are cached. The default is `~/.cache/wpware`, or `~/Library/Caches/wpware` on macOS. |
| `--rules <FILE>` | Add your own YARA rules. Can be repeated. |
| `--max-size <BYTES>` | Skip files larger than this (default 16 MiB). Skipped files are listed in the report. |
| `--fail-on <LEVEL>` | Exit non-zero when something at or above this severity is found (default `low`). |
| `--show <LEVEL>` | Lowest severity printed in the text report (default `low`). |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Nothing at or above `--fail-on` was found. |
| 1 | Error |
| 2 | The worst finding is low or medium. |
| 3 | The worst finding is high. |
| 4 | The worst finding is critical. |

### GitHub Action

```yaml
permissions:
  contents: read
  security-events: write
jobs:
  wpware:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hina-kura49/wpware@v0.1.0
        with:
          path: public_html
          fail-on: high
```

## What it detects

1. **Integrity.** WPware reads the version and locale from `wp-includes/version.php` and compares the core files with the official wordpress.org checksums. It reports:
   - modified core files
   - files that are not part of WordPress but sit in core folders (`wp-admin`, `wp-includes`, and the root `wp-*` files)
   - missing core files

   Plugins hosted on wordpress.org are verified against the checksums for their exact version. Files that match are not inspected further.
2. **Signatures.** WPware uses the [YARA-X](https://github.com/VirusTotal/yara-x) engine with rules written for this project. It looks for:
   - `eval` / `assert` / `create_function` / `preg_replace /e` combined with decoders
   - request values (`$_GET`, `$_POST` and so on) passed straight into `system` / `exec` / `passthru` / `shell_exec` or into variable function calls
   - code that creates admin accounts or logs a visitor in
   - PHP hidden inside images
3. **Heuristics.** Very long lines, high entropy, and long runs of characters without any break.
4. **Location.** It reports:
   - PHP files in `wp-content/uploads`
   - files with an image extension that contain PHP, and files with double extensions
   - `auto_prepend_file` in `.htaccess` or `.user.ini`
   - redirects that only apply to visitors from search engines or on mobile devices
   - handlers that run images as PHP
   - files in `mu-plugins`
   - names that imitate core files, such as `wp-c0nfig.php`
5. **Deobfuscation.** Layers of base64, gzinflate, rot13, hex, strrev, urldecode and similar encodings are unwrapped **without executing anything**. The decoded code is scanned again.

## What it cannot detect

- Anything stored in the database, such as injected scripts in posts or options, or rogue admin users.
- Obfuscation that can only be resolved by running PHP.
- Tampering in plugins or themes that are not on wordpress.org. Their content is still scanned.
- Anything outside the scanned folder.

**"Nothing found" does not mean "safe".**

## Safety rules

- Files are opened read-only.
- PHP is never executed.
- Symbolic links are never followed. They are listed as skipped.
- Files over the size limit are not read.
- Network access goes only to `api.wordpress.org` and `downloads.wordpress.org`.
- The rules were written only from public information. No samples or data from real incident-response cases were used.
- The test samples are harmless synthetic strings built at test time. The repository contains no real web shells.

## Prior art

WPware takes ideas from these projects. It copies none of their code or rules:

- [wp-cli/checksum-command](https://github.com/wp-cli/checksum-command) (MIT)
- [php-malware-finder](https://github.com/jvoisin/php-malware-finder) (LGPL-3.0)
- [linux-malware-detect](https://github.com/rfxn/linux-malware-detect) (GPL-2.0)
- [NeoPI](https://github.com/CiscoCXSecurity/NeoPI) (CC BY-SA 3.0)
- [PHP-Antimalware-Scanner](https://github.com/marcocesarato/PHP-Antimalware-Scanner) (GPL-3.0)
- [wordfence-cli](https://github.com/wordfence/wordfence-cli) (GPL-3.0)

[YARA-X](https://github.com/VirusTotal/yara-x) (BSD-3-Clause) is used as a library.

## License

Licensed under either of

- [MIT License](LICENSE-MIT)
- [Apache License 2.0](LICENSE-APACHE)

at your option. Licenses of bundled dependencies are listed in [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.
