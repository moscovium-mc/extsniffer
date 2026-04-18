// binary/executable detection - moscovium-mc
use crate::models::Extension;
use crate::scanner::{Finding, FindingCategory, Scanner, Severity};
use std::path::Path;

pub struct BinaryScanner;

impl BinaryScanner {
    pub fn new() -> Self {
        BinaryScanner
    }
}

impl Default for BinaryScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner for BinaryScanner {
    fn scan(&self, ext_dir: &Path, _ext: &Extension) -> Vec<Finding> {
        let mut findings = Vec::new();

        let suspicious_extensions = vec![
            "exe",
            "dll",
            "so",
            "dylib",
            "bin",
            "sh",
            "bat",
            "cmd",
            "ps1",
            "vbs",
            "scr",
            "pif",
            "application",
            "gadget",
            "msi",
            "msp",
            "mst",
            "cab",
        ];

        let suspicious_names = vec![
            "miner",
            "crypt",
            "payload",
            "shell",
            "inject",
            "hook",
            "keylog",
            "steal",
            "grab",
            "hack",
            "crack",
            " bruteforce",
            "exploit",
            "rootkit",
            "backdoor",
            "trojan",
            "virus",
            "worm",
            "bot",
        ];

        if let Ok(entries) = std::fs::read_dir(ext_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let ext = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_lowercase();
                    let filename = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_lowercase();

                    if suspicious_extensions.contains(&ext.as_str()) {
                        findings.push(Finding {
                            category: FindingCategory::Binary,
                            severity: Severity::Critical,
                            title: format!("Suspicious binary file: .{}", ext),
                            description: format!(
                                "Found suspicious binary file with extension .{}",
                                ext
                            ),
                            file: Some(path.to_string_lossy().to_string()),
                            line: None,
                        });
                    }

                    for sus in &suspicious_names {
                        if filename.contains(sus) {
                            findings.push(Finding {
                                category: FindingCategory::Binary,
                                severity: Severity::High,
                                title: "Suspicious filename detected".to_string(),
                                description: format!(
                                    "Filename contains suspicious keyword: {}",
                                    sus
                                ),
                                file: Some(path.to_string_lossy().to_string()),
                                line: None,
                            });
                            break;
                        }
                    }

                    if let Ok(metadata) = std::fs::metadata(&path) {
                        if metadata.len() > 1024 * 1024 * 10 {
                            findings.push(Finding {
                                category: FindingCategory::Binary,
                                severity: Severity::Medium,
                                title: format!("Large file detected ({:.1} MB)", metadata.len() as f64 / 1_048_576.0),
                                description: "File is unusually large (>10MB) which may indicate packed binary content".to_string(),
                                file: Some(path.to_string_lossy().to_string()),
                                line: None,
                            });
                        }
                    }

                    if let Ok(bytes) = std::fs::read(&path) {
                        if bytes.len() > 512 {
                            let header = &bytes[..512];

                            if header.starts_with(&[0x7f, 0x45, 0x4c, 0x46]) {
                                findings.push(Finding {
                                    category: FindingCategory::Binary,
                                    severity: Severity::Critical,
                                    title: "ELF binary detected".to_string(),
                                    description: "File is a Linux ELF executable".to_string(),
                                    file: Some(path.to_string_lossy().to_string()),
                                    line: None,
                                });
                            }

                            if header.starts_with(&[0x4d, 0x5a]) {
                                findings.push(Finding {
                                    category: FindingCategory::Binary,
                                    severity: Severity::Critical,
                                    title: "PE executable detected".to_string(),
                                    description: "File is a Windows PE executable".to_string(),
                                    file: Some(path.to_string_lossy().to_string()),
                                    line: None,
                                });
                            }

                            if header.starts_with(&[0xcf, 0xfa, 0xed, 0xfe]) {
                                findings.push(Finding {
                                    category: FindingCategory::Binary,
                                    severity: Severity::Critical,
                                    title: "Mach-O binary detected".to_string(),
                                    description: "File is a macOS Mach-O executable".to_string(),
                                    file: Some(path.to_string_lossy().to_string()),
                                    line: None,
                                });
                            }

                            let base64_pattern = bytes
                                .windows(64)
                                .filter(|w| {
                                    w.iter().all(|&b| {
                                        b.is_ascii_alphanumeric()
                                            || b == b'+'
                                            || b == b'/'
                                            || b == b'='
                                    })
                                })
                                .count();

                            if base64_pattern > 5 {
                                findings.push(Finding {
                                    category: FindingCategory::Binary,
                                    severity: Severity::High,
                                    title: "Possible base64-encoded payload".to_string(),
                                    description: "File contains multiple base64-like sequences that may be encoded executables".to_string(),
                                    file: Some(path.to_string_lossy().to_string()),
                                    line: None,
                                });
                            }
                        }
                    }
                }
            }
        }

        findings
    }
}
