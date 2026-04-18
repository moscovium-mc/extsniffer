// data structures - moscovium-mc
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Extension {
    pub id: String,       // publisher.name
    pub publisher: String,
    pub name: String,
    pub version: String,
}

impl Extension {
    pub fn from_id(id: &str) -> Option<Self> {
        let parts: Vec<&str> = id.split('.').collect();
        if parts.len() != 2 {
            return None;
        }
        Some(Extension {
            publisher: parts[0].to_string(),
            name: parts[1].to_string(),
            id: id.to_string(),
            version: String::new(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct Publisher {
    pub publisher_id: String,
    pub display_name: String,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageJson {
    pub name: Option<String>,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub description: Option<String>,
    pub main: Option<String>,
    pub repository: Option<Repository>,
    pub engines: Option<serde_json::Value>,
    pub categories: Option<Vec<String>>,
    pub keywords: Option<Vec<String>>,
    pub scripts: Option<serde_json::Value>,
    pub dependencies: Option<serde_json::Value>,
    pub dev_dependencies: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Repository {
    pub url: Option<String>,
    pub r#type: Option<String>,
}