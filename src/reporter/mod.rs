// output formatting (text, json, csv) - moscovium-mc
use crate::scanner::{FindingCategory, ScanResult, Severity};

pub struct Reporter;

impl Reporter {
    pub fn new() -> Self {
        Reporter
    }

    pub fn report_text(&self, results: &[ScanResult], verbose: bool) -> String {
        let mut out = String::new();

        out.push_str("ExtSniffer - VSCode Extension Security Scanner\n");
        out.push_str("by moscovium-mc\n\n");

        for result in results {
            out.push_str(&format!("{}\n", result.extension.id));
            out.push_str(&format!("Version: {}\n", result.extension.version));
            out.push_str(&format!("Risk Score: {}/100\n", result.risk_score));
            out.push_str(&format!("Findings: {}\n", result.findings.len()));

            if result.findings.is_empty() {
                out.push_str("No security issues detected\n");
            } else {
                let crit: Vec<_> = result
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::Critical)
                    .collect();
                let high: Vec<_> = result
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::High)
                    .collect();
                let med: Vec<_> = result
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::Medium)
                    .collect();
                let low: Vec<_> = result
                    .findings
                    .iter()
                    .filter(|f| f.severity == Severity::Low)
                    .collect();

                if !crit.is_empty() {
                    out.push_str("\nCRITICAL\n");
                    for f in &crit {
                        out.push_str(&format!("  * {}\n", f.title));
                        out.push_str(&format!("    {}\n", f.description));
                    }
                }

                if !high.is_empty() {
                    out.push_str("\nHIGH\n");
                    for f in &high {
                        out.push_str(&format!("  * {}\n", f.title));
                        out.push_str(&format!("    {}\n", f.description));
                    }
                }

                if !med.is_empty() {
                    out.push_str("\nMEDIUM\n");
                    for f in &med {
                        out.push_str(&format!("  * {}\n", f.title));
                    }
                }

                if !low.is_empty() && verbose {
                    out.push_str("\nLOW\n");
                    for f in &low {
                        out.push_str(&format!("  * {}\n", f.title));
                    }
                }
            }
            out.push_str("\n");
        }
        out
    }

    pub fn report_json(&self, results: &[ScanResult]) -> Result<String, String> {
        serde_json::to_string_pretty(results).map_err(|e| e.to_string())
    }

    pub fn report_csv(&self, results: &[ScanResult]) -> String {
        let mut csv =
            String::from("Extension,Risk Score,Category,Severity,Title,Description,File,Line\n");

        for result in results {
            for finding in &result.findings {
                let cat = match finding.category {
                    FindingCategory::Typosquat => "Typosquatting",
                    FindingCategory::Secrets => "Secrets",
                    FindingCategory::SuspiciousCode => "Suspicious Code",
                    FindingCategory::Binary => "Binary",
                    FindingCategory::Metadata => "Metadata",
                    FindingCategory::GithubMismatch => "GitHub Mismatch",
                    FindingCategory::Obfuscation => "Obfuscation",
                };

                let sev = match finding.severity {
                    Severity::Critical => "Critical",
                    Severity::High => "High",
                    Severity::Medium => "Medium",
                    Severity::Low => "Low",
                    Severity::Info => "Info",
                };

                csv.push_str(&format!(
                    "{},{},{},{},{},{},{},{}\n",
                    result.extension.id,
                    result.risk_score,
                    cat,
                    sev,
                    finding.title.replace(",", ";"),
                    finding.description.replace(",", ";"),
                    finding.file.as_deref().unwrap_or("").replace(",", ";"),
                    finding.line.map(|l| l.to_string()).unwrap_or_default()
                ));
            }
        }

        csv
    }

    pub fn summary(&self, results: &[ScanResult]) -> String {
        let total_exts = results.len();
        let total_findings: usize = results.iter().map(|r| r.findings.len()).sum();
        let critical_count = results
            .iter()
            .flat_map(|r| &r.findings)
            .filter(|f| f.severity == Severity::Critical)
            .count();
        let high_count = results
            .iter()
            .flat_map(|r| &r.findings)
            .filter(|f| f.severity == Severity::High)
            .count();
        let avg_score: f64 = if !results.is_empty() {
            results.iter().map(|r| r.risk_score as f64).sum::<f64>() / results.len() as f64
        } else {
            0.0
        };

        format!(
            "Scan Summary\n\
             ========================\n\
             Extensions scanned: {}\n\
             Total findings: {}\n\
             Critical: {}\n\
             High: {}\n\
             Avg risk score: {:.1}/100\n",
            total_exts, total_findings, critical_count, high_count, avg_score
        )
    }
}

impl Default for Reporter {
    fn default() -> Self {
        Self::new()
    }
}
