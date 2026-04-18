// scanner core - moscovium-mc
use serde::{Deserialize, Serialize};
use std::path::Path;

pub mod binary;
pub mod github;
pub mod metadata;
pub mod obfuscation;
pub mod secrets;
pub mod suspicious;
pub mod typosquat;

pub use self::binary::BinaryScanner;
pub use self::github::GithubMismatchScanner;
pub use self::metadata::MetadataScanner;
pub use self::obfuscation::ObfuscationScanner;
pub use self::secrets::SecretsScanner;
pub use self::suspicious::SuspiciousScanner;
pub use self::typosquat::TyposquatScanner;

use crate::models::Extension;

// scan result container
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResult {
    pub extension: Extension,
    pub findings: Vec<Finding>,
    pub risk_score: u8,
}

// individual finding
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub category: FindingCategory,
    pub severity: Severity,
    pub title: String,
    pub description: String,
    pub file: Option<String>,
    pub line: Option<usize>,
}

// what kind of issue
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FindingCategory {
    Typosquat,
    Secrets,
    SuspiciousCode,
    Binary,
    Metadata,
    GithubMismatch,
    Obfuscation,
}

// how bad is it
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl Severity {
    pub fn score(&self) -> u8 {
        match self {
            Severity::Critical => 40,
            Severity::High => 25,
            Severity::Medium => 15,
            Severity::Low => 5,
            Severity::Info => 0,
        }
    }
}

// scanner plugin interface
pub trait Scanner {
    fn scan(&self, ext_dir: &Path, ext: &Extension) -> Vec<Finding>;
}