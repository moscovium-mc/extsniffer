// GitHub repo mismatch detection - moscovium-mc
use crate::models::Extension;
use crate::scanner::{Finding, FindingCategory, Scanner, Severity};
use std::path::Path;

#[allow(dead_code)]
pub struct GithubMismatchScanner {
    ignore_patterns: Vec<String>,
}

impl GithubMismatchScanner {
    pub fn new() -> Self {
        GithubMismatchScanner {
            ignore_patterns: vec![
                "localhost".to_string(),
                "127.0.0.1".to_string(),
                "0.0.0.0".to_string(),
            ],
        }
    }

    fn extract_github_info(&self, url: &str) -> Option<(String, String)> {
        let url = url.trim();

        if url.contains("github.com") {
            let parts: Vec<&str> = url.split("github.com").collect();
            if parts.len() > 1 {
                let path = parts[1].trim_start_matches('/').trim_end_matches('/');
                let parts: Vec<&str> = path.split('/').collect();
                if parts.len() >= 2 {
                    let owner = parts[0].to_string();
                    let repo = parts[1]
                        .split('#')
                        .next()
                        .unwrap_or(parts[1])
                        .split('?')
                        .next()
                        .unwrap_or(parts[1])
                        .trim_end_matches(".git")
                        .to_string();
                    return Some((owner, repo));
                }
            }
        }

        if url.starts_with("git@github.com:") {
            let path = url.strip_prefix("git@github.com:").unwrap();
            let parts: Vec<&str> = path.split('/').collect();
            if parts.len() >= 2 {
                let owner = parts[0].to_string();
                let repo = parts[1]
                    .split(".git")
                    .next()
                    .unwrap_or(parts[1])
                    .to_string();
                return Some((owner, repo));
            }
        }

        None
    }

    fn extract_publisher_github(&self, publisher: &str) -> String {
        publisher.replace(".", "-").to_lowercase()
    }
}

impl Default for GithubMismatchScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner for GithubMismatchScanner {
    fn scan(&self, ext_dir: &Path, ext: &Extension) -> Vec<Finding> {
        let mut findings = Vec::new();

        let pkg_path = ext_dir.join("package.json");
        if !pkg_path.exists() {
            return findings;
        }

        if let Ok(content) = std::fs::read_to_string(&pkg_path) {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(repo_obj) = json.get("repository").and_then(|r| r.as_object()) {
                    if let Some(url) = repo_obj.get("url").and_then(|u| u.as_str()) {
                        if let Some((gh_owner, _gh_repo)) = self.extract_github_info(url) {
                            let publisher_gh = self.extract_publisher_github(&ext.publisher);

                            if gh_owner != publisher_gh
                                && !gh_owner
                                    .to_lowercase()
                                    .contains(&ext.publisher.to_lowercase())
                            {
                                findings.push(Finding {
                                    category: FindingCategory::GithubMismatch,
                                    severity: Severity::Medium,
                                    title: "GitHub owner mismatch".to_string(),
                                    description: format!("GitHub owner '{}' does not match publisher '{}'. This could indicate typosquatting or a copied extension.", gh_owner, ext.publisher),
                                    file: Some("package.json".to_string()),
                                    line: None,
                                });
                            }

                            if let Ok(entries) = std::fs::read_dir(ext_dir) {
                                for entry in entries.flatten() {
                                    let path = entry.path();
                                    if path.is_file() {
                                        if let Some(name) =
                                            path.file_name().and_then(|n| n.to_str())
                                        {
                                            if name.contains(".git")
                                                || name == ".gitignore"
                                                || name == ".gitmodules"
                                            {
                                                if let Ok(content) = std::fs::read_to_string(&path)
                                                {
                                                    if content
                                                        .to_lowercase()
                                                        .contains(&publisher_gh)
                                                        == false
                                                    {
                                                        findings.push(Finding {
                                                            category: FindingCategory::GithubMismatch,
                                                            severity: Severity::Low,
                                                            title: "Git config mismatch".to_string(),
                                                            description: format!("Git config does not reference publisher '{}'", ext.publisher),
                                                            file: Some(path.to_string_lossy().to_string()),
                                                            line: None,
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        findings
    }
}
