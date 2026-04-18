// package.json analysis - moscovium-mc
use crate::models::{Extension, PackageJson};
use crate::scanner::{Finding, FindingCategory, Scanner, Severity};
use std::path::Path;

pub struct MetadataScanner;

impl MetadataScanner {
    pub fn new() -> Self {
        MetadataScanner
    }

    pub fn analyze_pkg_json(&self, pkg: &PackageJson, _ext: &Extension) -> Vec<Finding> {
        let mut findings = Vec::new();

        if let Some(main) = &pkg.main {
            if main.contains("asar") || main.contains("../") || main.starts_with("/") {
                findings.push(Finding {
                    category: FindingCategory::Metadata,
                    severity: Severity::High,
                    title: "Suspicious entry point".to_string(),
                    description: format!("Entry point '{}' looks suspicious", main),
                    file: Some("package.json".to_string()),
                    line: None,
                });
            }
        }

        if let Some(dependencies) = &pkg.dependencies {
            if let Ok(deps) = serde_json::to_value(dependencies) {
                if let Some(obj) = deps.as_object() {
                    for (name, _) in obj {
                        let name_lower = name.to_lowercase();
                        if name_lower.contains("crypto")
                            || name_lower.contains("child_process")
                            || name_lower.contains("net")
                            || name_lower.contains("http")
                            || name_lower.contains("shell")
                            || name_lower.contains("ssh")
                            || name_lower.contains("ftp")
                            || name_lower.contains("telnet")
                        {
                            findings.push(Finding {
                                category: FindingCategory::Metadata,
                                severity: Severity::Medium,
                                title: "Sensitive dependency".to_string(),
                                description: format!("Extension depends on '{}' which can be used for network/system operations", name),
                                file: Some("package.json".to_string()),
                                line: None,
                            });
                        }

                        if name_lower.contains("miner")
                            || name_lower.contains("crypt")
                            || name_lower.contains("payload")
                            || name_lower.contains("reverse")
                            || name_lower.contains("shell")
                        {
                            findings.push(Finding {
                                category: FindingCategory::Metadata,
                                severity: Severity::Critical,
                                title: "Malicious dependency".to_string(),
                                description: format!(
                                    "Extension depends on suspicious package: {}",
                                    name
                                ),
                                file: Some("package.json".to_string()),
                                line: None,
                            });
                        }
                    }
                }
            }
        }

        if let Some(scripts) = &pkg.scripts {
            if let Ok(scripts_val) = serde_json::to_value(scripts) {
                if let Some(obj) = scripts_val.as_object() {
                    for (_, value) in obj {
                        if let Some(script) = value.as_str() {
                            let script_lower = script.to_lowercase();
                            if script_lower.contains("curl")
                                || script_lower.contains("wget")
                                || script_lower.contains("bash")
                                || script_lower.contains("sh ")
                                || script_lower.contains("powershell")
                                || script_lower.contains("cmd ")
                                || script_lower.contains("nc ")
                                || script_lower.contains("netcat")
                                || script_lower.contains("ssh ")
                                || script_lower.contains("rm -")
                                || script_lower.contains("del /")
                            {
                                findings.push(Finding {
                                    category: FindingCategory::Metadata,
                                    severity: Severity::High,
                                    title: "Suspicious npm script".to_string(),
                                    description: format!(
                                        "Script contains suspicious command: {}",
                                        script
                                    ),
                                    file: Some("package.json".to_string()),
                                    line: None,
                                });
                            }
                        }
                    }
                }
            }
        }

        if let Some(categories) = &pkg.categories {
            let has_unusual_cat = categories.iter().any(|c| {
                let c_lower = c.to_lowercase();
                c_lower.contains("other")
                    || c_lower.contains("snippets") == false
                        && (c_lower.contains("theme") == false
                            && c_lower.contains("extension") == false
                            && c_lower.contains("language") == false
                            && c_lower.contains("lint") == false
                            && c_lower.contains("formatter") == false
                            && c_lower.contains("debugger") == false)
            });
            if has_unusual_cat {
                findings.push(Finding {
                    category: FindingCategory::Metadata,
                    severity: Severity::Low,
                    title: "Unusual category".to_string(),
                    description: "Extension has unusual category classification".to_string(),
                    file: Some("package.json".to_string()),
                    line: None,
                });
            }
        }

        if let Some(desc) = &pkg.description {
            let desc_lower = desc.to_lowercase();
            if desc_lower.contains("free") && desc_lower.contains("movie")
                || desc_lower.contains("pirate")
                || desc_lower.contains("crack")
                || desc_lower.contains("serial")
                || desc_lower.contains("keygen")
                || desc_lower.contains("license")
            {
                findings.push(Finding {
                    category: FindingCategory::Metadata,
                    severity: Severity::High,
                    title: "Suspicious description".to_string(),
                    description: "Extension description contains suspicious keywords".to_string(),
                    file: Some("package.json".to_string()),
                    line: None,
                });
            }
        }

        if pkg.repository.is_none() {
            findings.push(Finding {
                category: FindingCategory::Metadata,
                severity: Severity::Low,
                title: "No repository link".to_string(),
                description: "Extension does not declare a repository, reducing transparency"
                    .to_string(),
                file: Some("package.json".to_string()),
                line: None,
            });
        }

        if let Some(repo) = &pkg.repository {
            if let Some(url) = &repo.url {
                if !url.contains("github.com")
                    && !url.contains("gitlab.com")
                    && !url.contains("bitbucket.org")
                {
                    findings.push(Finding {
                        category: FindingCategory::Metadata,
                        severity: Severity::Medium,
                        title: "Non-standard repository".to_string(),
                        description: format!("Repository is not from major platform: {}", url),
                        file: Some("package.json".to_string()),
                        line: None,
                    });
                }
            }
        }

        findings
    }
}

impl Default for MetadataScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner for MetadataScanner {
    fn scan(&self, ext_dir: &Path, ext: &Extension) -> Vec<Finding> {
        let possible_paths = vec![
            ext_dir.join("extension").join("package.json"),
            ext_dir.join("package.json"),
        ];

        let pkg_path = possible_paths.iter().find(|p| p.exists());

        if pkg_path.is_none() {
            return vec![Finding {
                category: FindingCategory::Metadata,
                severity: Severity::High,
                title: "Missing package.json".to_string(),
                description: "Extension is missing package.json file".to_string(),
                file: None,
                line: None,
            }];
        }

        let pkg_path = pkg_path.unwrap();

        if let Ok(content) = std::fs::read_to_string(pkg_path) {
            if let Ok(pkg) = serde_json::from_str::<PackageJson>(&content) {
                return self.analyze_pkg_json(&pkg, ext);
            }
        }

        vec![Finding {
            category: FindingCategory::Metadata,
            severity: Severity::High,
            title: "Invalid package.json".to_string(),
            description: "Failed to parse package.json".to_string(),
            file: Some("package.json".to_string()),
            line: None,
        }]
    }
}
