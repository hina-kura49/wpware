//! Statistical signs of obfuscation, after the ideas popularised by NeoPI:
//! very long lines, high Shannon entropy, and long runs without any natural
//! word break. The implementation here is our own.

use serde::{Deserialize, Serialize};

/// Measurements for one file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Stats {
    /// Shannon entropy in bits per byte (0.0 ..= 8.0) over non-whitespace bytes.
    pub entropy: f64,
    /// Length of the longest line in bytes.
    pub longest_line: usize,
    /// 1-based line number of the longest line.
    pub longest_line_no: usize,
    /// Longest run of characters without whitespace or PHP punctuation.
    pub longest_word: usize,
}

/// Thresholds; the defaults were chosen so that unminified core/plugin PHP stays below them.
#[derive(Debug, Clone, Copy)]
pub struct Thresholds {
    pub entropy: f64,
    pub line_len: usize,
    pub word_len: usize,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            entropy: 5.8,
            line_len: 5_000,
            word_len: 1_000,
        }
    }
}

pub fn measure(data: &[u8]) -> Stats {
    let mut counts = [0u64; 256];
    let mut total = 0u64;
    for &b in data {
        if !b.is_ascii_whitespace() {
            counts[b as usize] += 1;
            total += 1;
        }
    }
    let entropy = if total == 0 {
        0.0
    } else {
        counts
            .iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f64 / total as f64;
                -p * p.log2()
            })
            .sum()
    };

    let (mut longest_line, mut longest_line_no) = (0, 0);
    for (i, line) in data.split(|&b| b == b'\n').enumerate() {
        if line.len() > longest_line {
            longest_line = line.len();
            longest_line_no = i + 1;
        }
    }

    let longest_word = data
        .split(|&b| b.is_ascii_whitespace() || b"(){};,'\".=".contains(&b))
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);

    Stats {
        entropy,
        longest_line,
        longest_line_no,
        longest_word,
    }
}

/// Which thresholds were crossed. Entropy alone is too noisy for small files,
/// so it is only considered for files over 1 KiB.
pub fn exceeded(stats: &Stats, size: usize, t: &Thresholds) -> Vec<&'static str> {
    let mut out = Vec::new();
    if size >= 1024 && stats.entropy >= t.entropy {
        out.push("entropy");
    }
    if stats.longest_line >= t.line_len {
        out.push("line");
    }
    if stats.longest_word >= t.word_len {
        out.push("word");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_code_is_low_entropy() {
        let src = b"<?php\nfunction hello() {\n    echo 'hello world';\n}\n".repeat(50);
        let s = measure(&src);
        assert!(s.entropy < 5.0, "{}", s.entropy);
        assert!(exceeded(&s, src.len(), &Thresholds::default()).is_empty());
    }

    #[test]
    fn long_random_blob_trips_all() {
        // Deterministic pseudo-random base64-ish blob.
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut x: u32 = 12345;
        let blob: Vec<u8> = (0..8000)
            .map(|_| {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                alphabet[(x >> 16) as usize % 64]
            })
            .collect();
        let mut src = b"<?php $x='".to_vec();
        src.extend(&blob);
        src.extend(b"';");
        let s = measure(&src);
        assert!(s.entropy > 5.8, "{}", s.entropy);
        assert_eq!(
            exceeded(&s, src.len(), &Thresholds::default()),
            ["entropy", "line", "word"]
        );
    }
}
