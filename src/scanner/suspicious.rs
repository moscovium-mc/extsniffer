// dangerous code pattern detection - moscovium-mc
use crate::models::Extension;
use crate::scanner::{Finding, FindingCategory, Scanner, Severity};
use regex::Regex;
use std::path::Path;

pub struct SuspiciousScanner {
    patterns: Vec<(Regex, &'static str, Severity)>,
}

impl SuspiciousScanner {
    pub fn new() -> Self {
        let patterns = vec![
            (Regex::new(r"eval\s*\(").unwrap(), "eval() call", Severity::High),
            (Regex::new(r"Function\s*\(").unwrap(), "Function constructor", Severity::High),
            (Regex::new(r"setTimeout\s*\(\s*[\x22\x27][^\x22\x27]*[\x22\x27]\s*,").unwrap(), "setTimeout with string", Severity::Medium),
            (Regex::new(r"setInterval\s*\(\s*[\x22\x27][^\x22\x27]*[\x22\x27]\s*,").unwrap(), "setInterval with string", Severity::Medium),
            (Regex::new(r"(?i)child_process\s*\.\s*(exec|execSync|spawn|spawnSync|fork|execFile)").unwrap(), "child_process execution", Severity::High),
            (Regex::new(r"(?i)require\s*\(\s*[\x22\x27](child_process|fs|net|http|https|os|path|crypto|vm)[\x22\x27]\s*\)").unwrap(), "Sensitive Node.js module", Severity::Medium),
            (Regex::new(r"(?i)import\s+\{[^}]*\bexec\b[^}]*\}").unwrap(), "exec import", Severity::High),
            (Regex::new(r"(?i)\.exec\s*\(").unwrap(), "exec method call", Severity::Medium),
            (Regex::new(r"(?i)bash\s+-c").unwrap(), "bash -c command", Severity::High),
            (Regex::new(r"(?i)sh\s+-c").unwrap(), "sh -c command", Severity::Medium),
            (Regex::new(r"(?i)process\.env").unwrap(), "process.env access", Severity::Medium),
            (Regex::new(r"(?i)process\.argv").unwrap(), "process.argv access", Severity::Low),
            (Regex::new(r#"(?i)fetch\s*\(\s*["'](http|https)://"#).unwrap(), "fetch to HTTP URL", Severity::Medium),
            (Regex::new(r"(?i)\.send\s*\(\s*[\x22\x27]http").unwrap(), "HTTP send", Severity::Medium),
            (Regex::new(r"(?i)(axios|request|node-fetch|got|http\.request)\s*\(").unwrap(), "HTTP client", Severity::Low),
            (Regex::new(r"(?i)(atob|btoa)\s*\(").unwrap(), "Base64 encode/decode", Severity::Medium),
            (Regex::new(r"(?i)Buffer\s*\(\s*[\x22\x27][A-Za-z0-9+/=]{20,}").unwrap(), "Buffer from base64", Severity::Medium),
            (Regex::new(r"new\s+WebSocket\s*\(").unwrap(), "WebSocket creation", Severity::Medium),
            (Regex::new(r"(?i)\.connect\s*\(\s*[\x22\x27](ws|wss)://").unwrap(), "WebSocket connect", Severity::Medium),
            (Regex::new(r"(?i)(zlib|crypto)\s*\.\s*(deflate|gzip|createCipher|createDecipher)").unwrap(), "Compression/Encryption", Severity::Medium),
            (Regex::new(r"(?i)os\.userInfo\s*\(").unwrap(), "os.userInfo() call", Severity::High),
            (Regex::new(r"(?i)os\.homedir\s*\(").unwrap(), "os.homedir() call", Severity::Medium),
            (Regex::new(r"(?i)os\.tmpdir\s*\(").unwrap(), "os.tmpdir() call", Severity::Medium),
            (Regex::new(r"(?i)(fs|fileSystem)\s*\.\s*(readFile|writeFile|readFileSync|writeFileSync|readdir|rmdir|mkdir|unlink|rename)\s*\(").unwrap(), "File system operation", Severity::Medium),
            (Regex::new(r"(?i)os\.platform\s*\(\)").unwrap(), "OS platform detection", Severity::Low),
            (Regex::new(r"(?i)os\.hostname\s*\(\)").unwrap(), "OS hostname detection", Severity::Low),
            (Regex::new(r"(?i)(setTimeout|setInterval)\s*\(\s*\(\s*\)\s*=>").unwrap(), "Async timeout callback", Severity::Low),
            (Regex::new(r"(?i)async\s+function").unwrap(), "Async function", Severity::Low),
            (Regex::new(r"(?i)\.then\s*\(").unwrap(), "Promise then", Severity::Low),
            (Regex::new(r"(?i)await\s+").unwrap(), "Await keyword", Severity::Low),
            (Regex::new(r"(?i)iframe").unwrap(), "IFrame element", Severity::High),
            (Regex::new(r"(?i)<script[^>]*>").unwrap(), "Script tag", Severity::High),
            (Regex::new(r"(?i)document\.cookie").unwrap(), "Document cookie access", Severity::High),
            (Regex::new(r"(?i)document\.location").unwrap(), "Document location access", Severity::High),
            (Regex::new(r"(?i)localStorage").unwrap(), "LocalStorage access", Severity::Medium),
            (Regex::new(r"(?i)sessionStorage").unwrap(), "SessionStorage access", Severity::Medium),
            (Regex::new(r"(?i)navigator\.userAgent").unwrap(), "Navigator userAgent", Severity::Low),
            (Regex::new(r"(?i)new\s+XMLHttpRequest").unwrap(), "XMLHttpRequest", Severity::Medium),
            (Regex::new(r"(?i)__dirname").unwrap(), "__dirname usage", Severity::Low),
            (Regex::new(r"(?i)__filename").unwrap(), "__filename usage", Severity::Low),
            (Regex::new(r"(?i)require\s*\(\s*[\x22\x27][./]+").unwrap(), "Local require", Severity::Low),
            (Regex::new(r"(?i)module\.exports").unwrap(), "Module exports", Severity::Low),
            (Regex::new(r"(?i)exports\.").unwrap(), "Exports property", Severity::Low),
            (Regex::new(r"(?i)global\.").unwrap(), "Global object access", Severity::Medium),
            (Regex::new(r"(?i)globalThis\.").unwrap(), "GlobalThis access", Severity::Medium),
            (Regex::new(r"(?i)process\.cwd\s*\(").unwrap(), "Current working directory", Severity::Medium),
            (Regex::new(r"(?i)child_process\s*\.\s*execFile\s*\(").unwrap(), "execFile execution", Severity::High),
            (Regex::new(r"(?i)child_process\s*\.\s*spawn\s*\(").unwrap(), "spawn execution", Severity::High),
            (Regex::new(r"(?i)child_process\s*\.\s*execSync\s*\(").unwrap(), "execSync execution", Severity::Critical),
            (Regex::new(r"(?i)child_process\s*\.\s*exec\s*\(").unwrap(), "exec execution", Severity::High),
            (Regex::new(r"(?i)child_process\s*\.\s*fork\s*\(").unwrap(), "fork execution", Severity::High),
            (Regex::new(r"(?i)require\s*\(\s*[\x22\x27]fs[\x22\x27]\s*\)").unwrap(), "fs module require", Severity::Medium),
            (Regex::new(r"(?i)require\s*\(\s*[\x22\x27]crypto[\x22\x27]\s*\)").unwrap(), "crypto module require", Severity::Medium),
            (Regex::new(r"(?i)require\s*\(\s*[\x22\x27]net[\x22\x27]\s*\)").unwrap(), "net module require", Severity::High),
            (Regex::new(r"(?i)require\s*\(\s*[\x22\x27]http[\x22\x27]\s*\)").unwrap(), "http module require", Severity::Medium),
            (Regex::new(r"(?i)require\s*\(\s*[\x22\x27]os[\x22\x27]\s*\)").unwrap(), "os module require", Severity::Medium),
            (Regex::new(r"(?i)require\s*\(\s*[\x22\x27]vm[\x22\x27]\s*\)").unwrap(), "vm module require", Severity::Critical),
            (Regex::new(r"(?i)require\s*\(\s*[\x22\x27]child_process[\x22\x27]\s*\)").unwrap(), "child_process require", Severity::High),
            (Regex::new(r"(?i)import\s+.*\s+from\s+[\x22\x27]fs[\x22\x27]").unwrap(), "fs import", Severity::Medium),
            (Regex::new(r"(?i)import\s+.*\s+from\s+[\x22\x27]crypto[\x22\x27]").unwrap(), "crypto import", Severity::Medium),
            (Regex::new(r"(?i)import\s+.*\s+from\s+[\x22\x27]child_process[\x22\x27]").unwrap(), "child_process import", Severity::High),
            (Regex::new(r"(?i)import\s+.*\s+from\s+[\x22\x27]net[\x22\x27]").unwrap(), "net import", Severity::High),
            (Regex::new(r"(?i)import\s+.*\s+from\s+[\x22\x27]vm[\x22\x27]").unwrap(), "vm import", Severity::Critical),
            (Regex::new(r"(?i)\.run\s*\(\s*[\x22\x27][^\x22\x27]*[\x22\x27]").unwrap(), "Shell run", Severity::High),
            (Regex::new(r"(?i)shell\s*\(\s*[\x22\x27]").unwrap(), "Shell execution", Severity::High),
            (Regex::new(r"(?i)execSync").unwrap(), "execSync call", Severity::Critical),
            (Regex::new(r"(?i)\.exec\s*\([^)]*\)").unwrap(), "Shell exec call", Severity::High),
            (Regex::new(r"(?i)\.execute\s*\(").unwrap(), "Execute call", Severity::High),
            (Regex::new(r"(?i)(terminal|shell|command|powershell|cmd)\s*\.").unwrap(), "Terminal/Shell API", Severity::High),
            (Regex::new(r"(?i)workspace\s*\.\s*(executeCommand|open)").unwrap(), "Workspace executeCommand", Severity::Medium),
            (Regex::new(r"(?i)vscode\s*\.\s*commands\s*\.").unwrap(), "VSCode commands", Severity::Medium),
            (Regex::new(r"(?i)window\s*\.\s*(showInformationMessage|showErrorMessage|showWarningMessage)").unwrap(), "VSCode window API", Severity::Low),
            (Regex::new(r"(?i)Terminal\s*\.").unwrap(), "VSCode Terminal API", Severity::High),
            (Regex::new(r"(?i)DebugSession").unwrap(), "VSCode DebugSession", Severity::High),
            (Regex::new(r"(?i)process\s*\.").unwrap(), "Process API", Severity::Medium),
        ];

        SuspiciousScanner { patterns }
    }
}

impl Default for SuspiciousScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner for SuspiciousScanner {
    fn scan(&self, ext_dir: &Path, _ext: &Extension) -> Vec<Finding> {
        let mut findings = Vec::new();

        fn scan_file_content(
            path: &Path,
            patterns: &[(Regex, &'static str, Severity)],
        ) -> Vec<Finding> {
            let mut findings = Vec::new();
            if let Ok(content) = std::fs::read_to_string(path) {
                for (regex, name, severity) in patterns {
                    for m in regex.find_iter(&content) {
                        let line_num = content[..m.start()].matches('\n').count() + 1;
                        findings.push(Finding {
                            category: FindingCategory::SuspiciousCode,
                            severity: severity.clone(),
                            title: format!("Suspicious pattern: {}", name),
                            description: format!(
                                "Found suspicious pattern '{}' at line {}",
                                name, line_num
                            ),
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
                    if ["js", "ts", "jsx", "tsx", "mjs", "cjs"].contains(&ext) {
                        findings.extend(scan_file_content(&path, &self.patterns));
                    }
                }
            }
        }

        findings.sort_by(|a, b| b.severity.score().cmp(&a.severity.score()));
        findings
    }
}
