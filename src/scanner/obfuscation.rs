// code obfuscation detection - moscovium-mc
use crate::models::Extension;
use crate::scanner::{Finding, FindingCategory, Scanner, Severity};
use regex::Regex;
use std::path::Path;

pub struct ObfuscationScanner {
    hex_pattern: Regex,
    unicode_escape: Regex,
    fromcharcode: Regex,
    charcode_chain: Regex,
    unescape_pattern: Regex,
    jsfuck_pattern: Regex,
    high_entropy_var: Regex,
}

impl ObfuscationScanner {
    pub fn new() -> Self {
        ObfuscationScanner {
            hex_pattern: Regex::new(r"(?:\\x[0-9a-fA-F]{2}){6,}").unwrap(),
            unicode_escape: Regex::new(r"(?:\\u[0-9a-fA-F]{4}){4,}").unwrap(),
            fromcharcode: Regex::new(r"String\.fromCharCode\s*\([\d\s,]+\)").unwrap(),
            charcode_chain: Regex::new(r"\.charCodeAt\s*\(\s*\d+\s*\)").unwrap(),
            unescape_pattern: Regex::new(
                r"(?i)(unescape|decodeURIComponent)\s*\(\s*['\x22][%\\][0-9a-fA-F]{4,}",
            )
            .unwrap(),
            jsfuck_pattern: Regex::new(r"[\[\]\(\)!\+]{30,}").unwrap(),
            high_entropy_var: Regex::new(r"_0x[0-9a-fA-F]{3,}").unwrap(),
        }
    }

    fn entropy(s: &str) -> f64 {
        if s.is_empty() {
            return 0.0;
        }
        let mut freq = [0usize; 256];
        for b in s.bytes() {
            freq[b as usize] += 1;
        }
        let len = s.len() as f64;
        freq.iter()
            .filter(|&&c| c > 0)
            .map(|&c| {
                let p = c as f64 / len;
                -p * p.log2()
            })
            .sum()
    }

    fn is_minified_line(line: &str) -> bool {
        line.len() > 500 && line.contains(';')
    }

    fn minified_line_count(content: &str) -> usize {
        content
            .lines()
            .filter(|l| Self::is_minified_line(l))
            .count()
    }

    fn scan_content(&self, content: &str, path: &Path) -> Vec<Finding> {
        let mut findings = Vec::new();
        let path_str = path.to_string_lossy().to_string();

        if let Some(m) = self.hex_pattern.find(content) {
            let line_num = content[..m.start()].matches('\n').count() + 1;
            findings.push(Finding {
                category: FindingCategory::Obfuscation,
                severity: Severity::High,
                title: "Hex-encoded string blob".to_string(),
                description: format!(
                    "Dense hex-escape sequence at line {} — likely obfuscated payload",
                    line_num
                ),
                file: Some(path_str.clone()),
                line: Some(line_num),
            });
        }

        if let Some(m) = self.unicode_escape.find(content) {
            let line_num = content[..m.start()].matches('\n').count() + 1;
            findings.push(Finding {
                category: FindingCategory::Obfuscation,
                severity: Severity::High,
                title: "Unicode escape sequence blob".to_string(),
                description: format!(
                    "Dense \\uXXXX escape sequence at line {} — may conceal malicious strings",
                    line_num
                ),
                file: Some(path_str.clone()),
                line: Some(line_num),
            });
        }

        if let Some(m) = self.fromcharcode.find(content) {
            let line_num = content[..m.start()].matches('\n').count() + 1;
            findings.push(Finding {
                category: FindingCategory::Obfuscation,
                severity: Severity::High,
                title: "String.fromCharCode() obfuscation".to_string(),
                description: format!(
                    "String assembled via charCode array at line {} — common obfuscation technique",
                    line_num
                ),
                file: Some(path_str.clone()),
                line: Some(line_num),
            });
        }

        let charcode_hits: Vec<_> = self.charcode_chain.find_iter(content).collect();
        if charcode_hits.len() >= 4 {
            let line_num = content[..charcode_hits[0].start()].matches('\n').count() + 1;
            findings.push(Finding {
                category: FindingCategory::Obfuscation,
                severity: Severity::Medium,
                title: "Repeated charCodeAt() usage".to_string(),
                description: format!(
                    "{} charCodeAt() calls detected — may indicate runtime string reconstruction",
                    charcode_hits.len()
                ),
                file: Some(path_str.clone()),
                line: Some(line_num),
            });
        }

        if let Some(m) = self.unescape_pattern.find(content) {
            let line_num = content[..m.start()].matches('\n').count() + 1;
            findings.push(Finding {
                category: FindingCategory::Obfuscation,
                severity: Severity::High,
                title: "Encoded string passed to unescape()".to_string(),
                description: format!(
                    "Percent/hex-encoded string decoded at runtime at line {}",
                    line_num
                ),
                file: Some(path_str.clone()),
                line: Some(line_num),
            });
        }

        if let Some(m) = self.jsfuck_pattern.find(content) {
            let line_num = content[..m.start()].matches('\n').count() + 1;
            findings.push(Finding {
                category: FindingCategory::Obfuscation,
                severity: Severity::Critical,
                title: "JSFuck-style obfuscation".to_string(),
                description: format!(
                    "Long bracket/operator-only expression at line {} — classic JSFuck pattern",
                    line_num
                ),
                file: Some(path_str.clone()),
                line: Some(line_num),
            });
        }

        let mangled_vars: Vec<_> = self.high_entropy_var.find_iter(content).collect();
        if mangled_vars.len() >= 5 {
            let line_num = content[..mangled_vars[0].start()].matches('\n').count() + 1;
            findings.push(Finding {
                category: FindingCategory::Obfuscation,
                severity: Severity::High,
                title: "Obfuscator.io-style mangled identifiers".to_string(),
                description: format!(
                    "{} _0xXXXX identifiers detected — output of common JS obfuscator tool",
                    mangled_vars.len()
                ),
                file: Some(path_str.clone()),
                line: Some(line_num),
            });
        }

        for (i, line) in content.lines().enumerate() {
            let re_str = Regex::new(r#"["']([A-Za-z0-9+/=_\-]{60,})["']"#).unwrap();
            for cap in re_str.captures_iter(line) {
                let s = &cap[1];
                let ent = Self::entropy(s);
                if ent > 5.2 {
                    findings.push(Finding {
                        category: FindingCategory::Obfuscation,
                        severity: Severity::Medium,
                        title: "High-entropy string literal".to_string(),
                        description: format!(
                            "String with entropy {:.2} at line {} may be encoded/encrypted data",
                            ent,
                            i + 1
                        ),
                        file: Some(path_str.clone()),
                        line: Some(i + 1),
                    });
                    break;
                }
            }
        }

        let minified = Self::minified_line_count(content);
        if minified >= 3 {
            findings.push(Finding {
                category: FindingCategory::Obfuscation,
                severity: Severity::Medium,
                title: "Heavily minified / packed code".to_string(),
                description: format!(
                    "{} lines exceed 500 chars — source may be packed or bundled to hide intent",
                    minified
                ),
                file: Some(path_str.clone()),
                line: None,
            });
        }

        findings
    }
}

impl Default for ObfuscationScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner for ObfuscationScanner {
    fn scan(&self, ext_dir: &Path, _ext: &Extension) -> Vec<Finding> {
        let mut findings = Vec::new();

        for entry in walkdir::WalkDir::new(ext_dir)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
        {
            let path = entry.path();
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if !["js", "ts", "jsx", "tsx", "mjs", "cjs"].contains(&ext) {
                continue;
            }
            if let Ok(content) = std::fs::read_to_string(path) {
                findings.extend(self.scan_content(&content, path));
            }
        }

        findings
    }
}