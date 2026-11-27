//! Static unwrapping of layered PHP obfuscation.
//!
//! This never runs PHP. It recognises a small set of pure, well-known string
//! transformations (`base64_decode`, `gzinflate`, `str_rot13`, ...) that are
//! applied to string literals, re-implements them in Rust, and repeats the
//! process on the decoded text until nothing more can be unwrapped.

use base64::Engine as _;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::sync::LazyLock;

/// Maximum number of nested layers we follow.
const MAX_DEPTH: usize = 16;
/// Stop decoding when an intermediate result grows beyond this.
const MAX_OUTPUT: usize = 4 * 1024 * 1024;
/// Length of the excerpt kept in the report.
const EXCERPT_LEN: usize = 300;

/// The outcome of unwrapping one obfuscated payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unwrapped {
    /// Transformations in the order they were undone (outermost first).
    pub layers: Vec<String>,
    /// Whether the payload was passed to `eval`/`assert`/... in the source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sink: Option<String>,
    /// Beginning of the final decoded text.
    pub excerpt: String,
    /// The full final decoded text (not serialised; used for re-scanning).
    #[serde(skip)]
    pub full: String,
}

const DECODERS: &[&str] = &[
    "base64_decode",
    "gzinflate",
    "gzuncompress",
    "gzdecode",
    "str_rot13",
    "strrev",
    "hex2bin",
    "urldecode",
    "rawurldecode",
    "stripslashes",
];

const SINKS: &[&str] = &[
    "eval",
    "assert",
    "create_function",
    "system",
    "exec",
    "passthru",
    "shell_exec",
];

static CALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|urldecode|rawurldecode|stripslashes)\s*\(")
        .expect("valid regex")
});

/// Try to unwrap obfuscation found anywhere in `source`.
///
/// Returns `None` when no decodable call on a literal was found.
pub fn unwrap(source: &str) -> Option<Unwrapped> {
    let mut layers = Vec::new();
    let mut sink = None;
    let mut current = source.to_owned();

    for _ in 0..MAX_DEPTH {
        let Some(step) = best_call(&current) else {
            break;
        };
        if sink.is_none() {
            sink = step.sink;
        }
        layers.extend(step.layers);
        let decoded = String::from_utf8_lossy(&step.value).into_owned();
        if decoded == current || decoded.len() > MAX_OUTPUT {
            break;
        }
        current = decoded;
    }

    if layers.is_empty() {
        return None;
    }
    let excerpt = excerpt(&current);
    Some(Unwrapped {
        layers,
        sink,
        excerpt,
        full: current,
    })
}

fn excerpt(s: &str) -> String {
    let trimmed = s.trim();
    let trimmed = trimmed.strip_prefix("<?php").unwrap_or(trimmed).trim();
    let one_line: String = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
    if one_line.chars().count() > EXCERPT_LEN {
        let mut out: String = one_line.chars().take(EXCERPT_LEN).collect();
        out.push('…');
        out
    } else {
        one_line
    }
}

struct Step {
    layers: Vec<String>,
    value: Vec<u8>,
    sink: Option<String>,
}

/// Find the decodable call with the most layers in `src`.
fn best_call(src: &str) -> Option<Step> {
    let bytes = src.as_bytes();
    let mut best: Option<Step> = None;
    let mut skip_until = 0;
    for m in CALL_RE.find_iter(src) {
        if m.start() < skip_until {
            continue;
        }
        let mut p = Parser {
            s: bytes,
            pos: m.start(),
            layers: Vec::new(),
        };
        let Some(value) = p.expr(0) else { continue };
        skip_until = p.pos;
        let sink = sink_before(src, m.start());
        let better = match &best {
            None => true,
            Some(b) => p.layers.len() > b.layers.len(),
        };
        if better {
            best = Some(Step {
                layers: p.layers,
                value,
                sink,
            });
        }
    }
    best
}

/// Look just before `pos` for `eval(` / `assert(` / ... wrapping the call.
fn sink_before(src: &str, pos: usize) -> Option<String> {
    let start = src[..pos]
        .char_indices()
        .rev()
        .nth(40)
        .map_or(0, |(i, _)| i);
    let window = src[start..pos].to_ascii_lowercase();
    let window = window.trim_end();
    SINKS
        .iter()
        .filter_map(|s| window.rfind(s).map(|i| (i, *s)))
        .filter(|(i, s)| {
            // Only parentheses / whitespace / '@' may sit between the sink and the call.
            window[i + s.len()..]
                .chars()
                .all(|c| c == '(' || c == '@' || c.is_whitespace())
        })
        .max_by_key(|(i, _)| *i)
        .map(|(_, s)| s.to_string())
}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
    layers: Vec<String>,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.pos < self.s.len() && self.s[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn eat(&mut self, c: u8) -> bool {
        self.ws();
        if self.s.get(self.pos) == Some(&c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    /// expr := term ('.' term)*
    fn expr(&mut self, depth: usize) -> Option<Vec<u8>> {
        if depth > 64 {
            return None;
        }
        let mut out = self.term(depth)?;
        loop {
            let save = self.pos;
            if self.eat(b'.') {
                match self.term(depth) {
                    Some(more) => out.extend(more),
                    None => {
                        self.pos = save;
                        break;
                    }
                }
            } else {
                break;
            }
        }
        Some(out)
    }

    /// term := string | decoder '(' expr [',' ...] ')' | '(' expr ')'
    fn term(&mut self, depth: usize) -> Option<Vec<u8>> {
        self.ws();
        match *self.s.get(self.pos)? {
            b'\'' => self.single_quoted(),
            b'"' => self.double_quoted(),
            b'(' => {
                self.pos += 1;
                let v = self.expr(depth + 1)?;
                self.eat(b')').then_some(v)
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = self.pos;
                while self.pos < self.s.len()
                    && (self.s[self.pos].is_ascii_alphanumeric() || self.s[self.pos] == b'_')
                {
                    self.pos += 1;
                }
                let name = std::str::from_utf8(&self.s[start..self.pos])
                    .ok()?
                    .to_ascii_lowercase();
                if !DECODERS.contains(&name.as_str()) || !self.eat(b'(') {
                    return None;
                }
                self.layers.push(name.clone());
                let inner = self.expr(depth + 1)?;
                // Extra arguments (e.g. base64_decode($s, true)) are ignored.
                if self.eat(b',') {
                    self.skip_to_close()?;
                } else if !self.eat(b')') {
                    return None;
                }
                apply(&name, &inner)
            }
            _ => None,
        }
    }

    fn skip_to_close(&mut self) -> Option<()> {
        let mut level = 0usize;
        while self.pos < self.s.len() {
            match self.s[self.pos] {
                b'(' => level += 1,
                b')' if level == 0 => {
                    self.pos += 1;
                    return Some(());
                }
                b')' => level -= 1,
                _ => {}
            }
            self.pos += 1;
        }
        None
    }

    fn single_quoted(&mut self) -> Option<Vec<u8>> {
        self.pos += 1;
        let mut out = Vec::new();
        while self.pos < self.s.len() {
            let c = self.s[self.pos];
            match c {
                b'\'' => {
                    self.pos += 1;
                    return Some(out);
                }
                b'\\' if matches!(self.s.get(self.pos + 1), Some(b'\'') | Some(b'\\')) => {
                    out.push(self.s[self.pos + 1]);
                    self.pos += 2;
                }
                _ => {
                    out.push(c);
                    self.pos += 1;
                }
            }
        }
        None
    }

    fn double_quoted(&mut self) -> Option<Vec<u8>> {
        self.pos += 1;
        let mut out = Vec::new();
        while self.pos < self.s.len() {
            let c = self.s[self.pos];
            match c {
                b'"' => {
                    self.pos += 1;
                    return Some(out);
                }
                // Variable interpolation cannot be resolved statically.
                b'$' => return None,
                b'\\' => {
                    let next = *self.s.get(self.pos + 1)?;
                    self.pos += 2;
                    match next {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'0'..=b'7' => {
                            let mut v = u32::from(next - b'0');
                            for _ in 0..2 {
                                match self.s.get(self.pos) {
                                    Some(d @ b'0'..=b'7') => {
                                        v = v * 8 + u32::from(d - b'0');
                                        self.pos += 1;
                                    }
                                    _ => break,
                                }
                            }
                            out.push((v & 0xff) as u8);
                        }
                        b'x' => {
                            let mut v = 0u8;
                            let mut n = 0;
                            while n < 2 {
                                match self.s.get(self.pos).and_then(|d| (*d as char).to_digit(16)) {
                                    Some(d) => {
                                        v = v * 16 + d as u8;
                                        self.pos += 1;
                                        n += 1;
                                    }
                                    None => break,
                                }
                            }
                            if n == 0 {
                                out.extend_from_slice(b"\\x");
                            } else {
                                out.push(v);
                            }
                        }
                        b'\\' | b'"' | b'$' => out.push(next),
                        other => {
                            out.push(b'\\');
                            out.push(other);
                        }
                    }
                }
                _ => {
                    out.push(c);
                    self.pos += 1;
                }
            }
        }
        None
    }
}

/// Pure Rust re-implementations of the PHP functions in [`DECODERS`].
fn apply(name: &str, input: &[u8]) -> Option<Vec<u8>> {
    let limited = |r: &mut dyn Read| -> Option<Vec<u8>> {
        let mut out = Vec::new();
        r.take(MAX_OUTPUT as u64 + 1).read_to_end(&mut out).ok()?;
        (out.len() <= MAX_OUTPUT).then_some(out)
    };
    match name {
        "base64_decode" => {
            // PHP's non-strict mode silently drops characters outside the alphabet.
            let cleaned: Vec<u8> = input
                .iter()
                .copied()
                .filter(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'/')
                .collect();
            B64_LENIENT.decode(trim_b64(&cleaned)).ok()
        }
        "gzinflate" => limited(&mut flate2::read::DeflateDecoder::new(input)),
        "gzuncompress" => limited(&mut flate2::read::ZlibDecoder::new(input)),
        "gzdecode" => limited(&mut flate2::read::GzDecoder::new(input)),
        "str_rot13" => Some(
            input
                .iter()
                .map(|&c| match c {
                    b'a'..=b'z' => (c - b'a' + 13) % 26 + b'a',
                    b'A'..=b'Z' => (c - b'A' + 13) % 26 + b'A',
                    _ => c,
                })
                .collect(),
        ),
        "strrev" => Some(input.iter().rev().copied().collect()),
        "hex2bin" => hex::decode(input).ok(),
        "urldecode" | "rawurldecode" => Some(url_decode(input, name == "urldecode")),
        "stripslashes" => {
            let mut out = Vec::with_capacity(input.len());
            let mut it = input.iter().copied();
            while let Some(c) = it.next() {
                if c == b'\\' {
                    if let Some(n) = it.next() {
                        out.push(if n == b'0' { 0 } else { n });
                    }
                } else {
                    out.push(c);
                }
            }
            Some(out)
        }
        _ => None,
    }
}

const B64_LENIENT: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

/// Drop a trailing partial quantum that cannot be decoded (length % 4 == 1).
fn trim_b64(s: &[u8]) -> &[u8] {
    if s.len() % 4 == 1 {
        &s[..s.len() - 1]
    } else {
        s
    }
}

fn url_decode(input: &[u8], plus_is_space: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'+' if plus_is_space => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < input.len() => match hex::decode(&input[i + 1..i + 3]) {
                Ok(v) => {
                    out.push(v[0]);
                    i += 3;
                }
                Err(_) => {
                    out.push(b'%');
                    i += 1;
                }
            },
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use flate2::{Compression, write::DeflateEncoder};
    use std::io::Write;

    fn deflate(s: &[u8]) -> Vec<u8> {
        let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
        e.write_all(s).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn single_base64_layer() {
        let src = format!(
            "<?php eval(base64_decode('{}'));",
            STANDARD.encode("echo 'harmless';")
        );
        let u = unwrap(&src).unwrap();
        assert_eq!(u.layers, ["base64_decode"]);
        assert_eq!(u.sink.as_deref(), Some("eval"));
        assert_eq!(u.excerpt, "echo 'harmless';");
    }

    #[test]
    fn three_layers_in_one_expression() {
        let inner = "system($_POST['c']);";
        let rot: String = inner
            .bytes()
            .map(|c| match c {
                b'a'..=b'z' => ((c - b'a' + 13) % 26 + b'a') as char,
                b'A'..=b'Z' => ((c - b'A' + 13) % 26 + b'A') as char,
                _ => c as char,
            })
            .collect();
        let payload = STANDARD.encode(deflate(rot.as_bytes()));
        let src = format!("<?php @eval(str_rot13(gzinflate(base64_decode(\"{payload}\"))));");
        let u = unwrap(&src).unwrap();
        assert_eq!(u.layers, ["str_rot13", "gzinflate", "base64_decode"]);
        assert_eq!(u.excerpt, inner);
    }

    #[test]
    fn nested_across_files_layers() {
        // The decoded text itself contains another eval(base64_decode(...)).
        let stage2 = format!("eval(base64_decode('{}'));", STANDARD.encode("echo 1;"));
        let src = format!("<?php eval(base64_decode('{}'));", STANDARD.encode(stage2));
        let u = unwrap(&src).unwrap();
        assert_eq!(u.layers, ["base64_decode", "base64_decode"]);
        assert_eq!(u.excerpt, "echo 1;");
    }

    #[test]
    fn concatenated_literals_and_hex() {
        let src = "<?php eval(hex2bin('6563' . \"686f2031\" . '3b'));";
        let u = unwrap(src).unwrap();
        assert_eq!(u.excerpt, "echo 1;");
    }

    #[test]
    fn interpolation_is_not_guessed() {
        assert!(unwrap("<?php eval(base64_decode(\"$x\"));").is_none());
        assert!(unwrap("<?php $a = base64_decode($_GET['x']);").is_none());
    }

    #[test]
    fn plain_code_has_nothing_to_unwrap() {
        assert!(unwrap("<?php echo 'hello';").is_none());
    }

    #[test]
    fn url_decoding() {
        assert_eq!(url_decode(b"a%20b+c%", true), b"a b c%");
        assert_eq!(url_decode(b"a+b", false), b"a+b");
    }
}
