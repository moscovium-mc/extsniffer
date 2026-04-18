// API key/token detection - moscovium-mc
use crate::models::Extension;
use crate::scanner::{Finding, FindingCategory, Scanner, Severity};
use regex::Regex;
use std::path::Path;

pub struct SecretsScanner {
    patterns: Vec<(Regex, &'static str, Severity)>,
}

impl SecretsScanner {
    pub fn new() -> Self {
        let patterns = vec![
            (Regex::new(r"(?i)(aws_access_key_id|aws_secret_access_key|aws_session_token)['\x22\x27]?\s*[:=]\s*['\x22\x27][A-Z0-9]{20,}['\x22\x27]").unwrap(), "AWS Access Key", Severity::Critical),
            (Regex::new(r"(?i)ghp_[a-zA-Z0-9]{36}").unwrap(), "GitHub Personal Access Token", Severity::Critical),
            (Regex::new(r"(?i)gho_[a-zA-Z0-9]{36}").unwrap(), "GitHub OAuth Token", Severity::Critical),
            (Regex::new(r"(?i)ghu_[a-zA-Z0-9]{36}").unwrap(), "GitHub User-to-Server Token", Severity::Critical),
            (Regex::new(r"(?i)ghs_[a-zA-Z0-9]{36}").unwrap(), "GitHub Server-to-Server Token", Severity::Critical),
            (Regex::new(r"(?i)ghr_[a-zA-Z0-9]{36}").unwrap(), "GitHub Refresh Token", Severity::Critical),
            (Regex::new(r"(?i)github_pat_[a-zA-Z0-9_]{22,}").unwrap(), "GitHub Fine-grained PAT", Severity::Critical),
            (Regex::new(r"(?i)AKIA[0-9A-Z]{16}").unwrap(), "AWS Access Key ID", Severity::Critical),
            (Regex::new(r"(?i)xox[baprs]-[0-9a-zA-Z]{10,}").unwrap(), "Slack Token", Severity::High),
            (Regex::new(r"(?i)sk-[a-zA-Z0-9]{20,}").unwrap(), "OpenAI API Key", Severity::High),
            (Regex::new(r"(?i)sk-proj-[a-zA-Z0-9_-]{20,}").unwrap(), "OpenAI Project Key", Severity::High),
            (Regex::new(r"(?i)AIza[0-9A-Za-z_-]{35}").unwrap(), "Google API Key", Severity::High),
            (Regex::new(r"(?i)ya29\.[0-9A-Za-z_-]+").unwrap(), "Google OAuth Token", Severity::High),
            (Regex::new(r"(?i)ya6[0-9a-zA-Z_-]{22,}").unwrap(), "Google OAuth Token", Severity::High),
            (Regex::new(r"-----BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----").unwrap(), "Private Key Header", Severity::Critical),
            (Regex::new(r"-----BEGIN CERTIFICATE-----").unwrap(), "Certificate Header", Severity::High),
            (Regex::new(r"(?i)(mysql|mongodb|postgres|postgresql|redis|memcached)(:|-pass|password)['\x22\x27]?\s*[:=]\s*['\x22\x27][^'\x22\x27\s]{8,}['\x22\x27]").unwrap(), "Database Password", Severity::High),
            (Regex::new(r"(?i)(smtp|sendgrid|mailgun|postmark|ses)['\x22\x27]?\s*[:=]\s*['\x22\x27][a-zA-Z0-9@._-]{10,}['\x22\x27]").unwrap(), "Email Service Credentials", Severity::High),
            (Regex::new(r"(?i)(twilio|stripe|paypal|braintree)['\x22\x27]?\s*[:=]\s*['\x22\x27][a-zA-Z0-9_-]{20,}['\x22\x27]").unwrap(), "Payment API Key", Severity::High),
            (Regex::new(r"(?i)bearer\s+[a-zA-Z0-9_-]{20,}").unwrap(), "Bearer Token", Severity::Medium),
            (Regex::new(r"(?i)basic\s+[a-zA-Z0-9+/=]{20,}").unwrap(), "Basic Auth Header", Severity::Medium),
            (Regex::new(r"(?i)-----BEGIN PGP PUBLIC KEY BLOCK-----").unwrap(), "PGP Public Key", Severity::Medium),
            (Regex::new(r"(?i)(api[_-]?key|apikey|api[_-]?secret)['\x22\x27]?\s*[:=]\s*['\x22\x27][a-zA-Z0-9_-]{16,}['\x22\x27]").unwrap(), "Generic API Key", Severity::Medium),
        ];

        SecretsScanner { patterns }
    }
}

impl Default for SecretsScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner for SecretsScanner {
    fn scan(&self, ext_dir: &Path, _ext: &Extension) -> Vec<Finding> {
        let mut findings = Vec::new();

        fn scan_file(path: &Path, patterns: &[(Regex, &'static str, Severity)]) -> Vec<Finding> {
            let mut findings = Vec::new();
            if let Ok(content) = std::fs::read_to_string(path) {
                for (regex, name, severity) in patterns {
                    if let Some(m) = regex.find(&content) {
                        let line_num = content[..m.start()].matches('\n').count() + 1;
                        findings.push(Finding {
                            category: FindingCategory::Secrets,
                            severity: severity.clone(),
                            title: format!("Potential {}", name),
                            description: format!("Found potential {} in file", name),
                            file: Some(path.to_string_lossy().to_string()),
                            line: Some(line_num),
                        });
                    }
                }
            }
            findings
        }

        if let Ok(entries) = std::fs::read_dir(ext_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                    if [
                        "js", "ts", "json", "md", "txt", "yml", "yaml", "sh", "ps1", "env",
                    ]
                    .contains(&ext)
                    {
                        findings.extend(scan_file(&path, &self.patterns));
                    }
                }
            }
        }

        findings
    }
}
