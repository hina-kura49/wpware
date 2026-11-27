//! YARA rules, evaluated with the yara-x engine.

use crate::finding::{Lang, Severity};
use std::time::Duration;
use yara_x::{Compiler, MetaValue, Rules, Scanner, SourceCode};

/// Rules shipped with WPware.
pub const BUILTIN_RULES: &[(&str, &str)] = &[("wpware/php.yar", include_str!("../rules/php.yar"))];

/// One rule that matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigMatch {
    pub rule: String,
    pub severity: Severity,
    pub title: String,
    pub reason: String,
    /// Byte offset of the first matching pattern, if any.
    pub offset: Option<usize>,
}

pub struct Signatures {
    rules: Rules,
}

impl Signatures {
    /// Compile the built-in rules plus any extra `(origin, source)` pairs.
    pub fn new(extra: &[(String, String)]) -> anyhow::Result<Self> {
        let mut c = Compiler::new();
        for (origin, src) in BUILTIN_RULES {
            c.new_namespace("wpware");
            c.add_source(SourceCode::from(*src).with_origin(*origin))
                .map_err(|e| anyhow::anyhow!("組み込みのルールの読み込みに失敗しました: {e}"))?;
        }
        for (i, (origin, src)) in extra.iter().enumerate() {
            c.new_namespace(&format!("user{i}"));
            c.add_source(SourceCode::from(src.as_str()).with_origin(origin.as_str()))
                .map_err(|e| {
                    anyhow::anyhow!("ルールのファイル {origin} を読めませんでした: {e}")
                })?;
        }
        Ok(Self { rules: c.build() })
    }

    pub fn scanner(&self, lang: Lang) -> SigScanner<'_> {
        let mut s = Scanner::new(&self.rules);
        s.set_timeout(Duration::from_secs(20));
        s.max_matches_per_pattern(16);
        SigScanner { inner: s, lang }
    }
}

/// A per-thread scanner.
pub struct SigScanner<'r> {
    inner: Scanner<'r>,
    lang: Lang,
}

impl SigScanner<'_> {
    pub fn scan(&mut self, data: &[u8]) -> Result<Vec<SigMatch>, String> {
        let results = self.inner.scan(data).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in results.matching_rules() {
            let mut severity = Severity::Medium;
            let mut title = r.identifier().to_owned();
            let mut reason = String::new();
            let (mut title_en, mut reason_en) = (None, None);
            for (k, v) in r.metadata() {
                if let MetaValue::String(s) = v {
                    match k {
                        "severity" => severity = Severity::parse(s).unwrap_or(Severity::Medium),
                        "title" => title = s.to_owned(),
                        "reason" => reason = s.to_owned(),
                        "title_en" => title_en = Some(s.to_owned()),
                        "reason_en" => reason_en = Some(s.to_owned()),
                        _ => {}
                    }
                }
            }
            if self.lang == Lang::En {
                // User rules without English metadata fall back to whatever they have.
                if let Some(t) = title_en {
                    title = t;
                }
                if let Some(r) = reason_en {
                    reason = r;
                }
            }
            let offset = r
                .patterns()
                .flat_map(|p| p.matches().map(|m| m.range().start).collect::<Vec<_>>())
                .min();
            let rule = if r.namespace() == "wpware" {
                r.identifier().to_owned()
            } else {
                format!("{}.{}", r.namespace(), r.identifier())
            };
            out.push(SigMatch {
                rule,
                severity,
                title,
                reason,
                offset,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules_hit(src: &str) -> Vec<String> {
        let sigs = Signatures::new(&[]).unwrap();
        let mut s = sigs.scanner(Lang::Ja);
        let mut v: Vec<_> = s
            .scan(src.as_bytes())
            .unwrap()
            .into_iter()
            .map(|m| m.rule)
            .collect();
        v.sort();
        v
    }

    #[test]
    fn builtin_rules_compile() {
        Signatures::new(&[]).unwrap();
    }

    #[test]
    fn eval_decode() {
        assert_eq!(
            rules_hit("<?php eval(gzinflate(base64_decode('AAAA')));"),
            ["decode_chain", "eval_of_decoded_string"]
        );
    }

    #[test]
    fn request_to_command() {
        assert_eq!(
            rules_hit("<?php system($_POST['c']);"),
            ["request_to_command"]
        );
        assert_eq!(
            rules_hit("<?php @eval($_REQUEST['x']);"),
            ["request_to_eval"]
        );
        assert_eq!(
            rules_hit("<?php $_GET['f']($_GET['a']);"),
            ["request_as_function_name"]
        );
        assert_eq!(
            rules_hit("<?php $f = $_POST['x']; $f($y);"),
            ["variable_function_from_request"]
        );
    }

    #[test]
    fn preg_e() {
        assert_eq!(
            rules_hit("<?php preg_replace('/.*/e', $_POST['x'], '');"),
            ["preg_replace_eval_modifier"]
        );
        assert!(rules_hit("<?php preg_replace('/a/i', 'b', $s);").is_empty());
    }

    #[test]
    fn ordinary_code_is_quiet() {
        let src = "<?php\n$data = base64_decode( $encoded );\nexec_hooks();\n$value = sanitize_text_field( $_POST['name'] );\necho esc_html( $value );\n";
        assert!(rules_hit(src).is_empty(), "{:?}", rules_hit(src));
    }

    #[test]
    fn user_rules_are_namespaced() {
        let extra = vec![(
            "mine.yar".to_owned(),
            "rule my_rule { strings: $a = \"zzz-marker\" condition: $a }".to_owned(),
        )];
        let sigs = Signatures::new(&extra).unwrap();
        let hits = sigs.scanner(Lang::Ja).scan(b"..zzz-marker..").unwrap();
        assert_eq!(hits[0].rule, "user0.my_rule");
    }
}
