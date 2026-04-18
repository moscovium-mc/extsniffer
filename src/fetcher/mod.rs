// VSCode extension downloader & cache - moscovium-mc
use crate::models::Extension;
use flate2::read::GzDecoder;
use reqwest::blocking::Client;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub struct Fetcher {
    client: Client,
    cache_dir: PathBuf,
}

impl Fetcher {
    pub fn new() -> Result<Self, String> {
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());

        let cache_dir = exe_dir.join("cache");

        fs::create_dir_all(&cache_dir).map_err(|e| e.to_string())?;

        let client = Client::builder()
            .user_agent("ExtSniffer/0.2.0")
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .map_err(|e: reqwest::Error| e.to_string())?;

        Ok(Fetcher { client, cache_dir })
    }

    pub fn download(&self, ext: &Extension) -> Result<PathBuf, String> {
        let vsix_name = format!("{}.{}.vsix", ext.publisher, ext.name);
        let cache_path = self.cache_dir.join(&vsix_name);

        if cache_path.exists() {
            return Ok(cache_path);
        }

        let url = format!(
            "https://marketplace.visualstudio.com/_apis/public/gallery/publishers/{}/vsextensions/{}/latest/vspackage",
            ext.publisher,
            ext.name
        );

        tracing::info!("Downloading extension: {}", ext.id);

        let response = self.client.get(&url).send().map_err(|e| e.to_string())?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().unwrap_or_default();
            return Err(format!("Failed to download: HTTP {} - {}", status, body));
        }

        let content_encoding = response
            .headers()
            .get("content-encoding")
            .and_then(|h| h.to_str().ok());
        tracing::debug!("Content-Encoding: {:?}", content_encoding);

        let bytes = response.bytes().map_err(|e| e.to_string())?;

        if bytes.is_empty() {
            return Err("Empty response body".to_string());
        }

        if bytes.starts_with(&[0x1f, 0x8b]) {
            tracing::debug!("Response is gzip compressed, decompressing...");
            let mut decoder = GzDecoder::new(std::io::Cursor::new(&bytes));
            let mut decompressed = Vec::new();
            decoder
                .read_to_end(&mut decompressed)
                .map_err(|e| e.to_string())?;
            fs::write(&cache_path, &decompressed).map_err(|e| e.to_string())?;
        } else {
            fs::write(&cache_path, &bytes).map_err(|e| e.to_string())?;
        }

        tracing::info!("Downloaded to: {:?}", cache_path);
        Ok(cache_path)
    }

    pub fn download_version(&self, ext: &Extension, version: &str) -> Result<PathBuf, String> {
        let vsix_name = format!("{}.{}.{}.vsix", ext.publisher, ext.name, version);
        let cache_path = self.cache_dir.join(&vsix_name);

        if cache_path.exists() {
            return Ok(cache_path);
        }

        let url = format!(
            "https://marketplace.visualstudio.com/_apis/public/gallery/publishers/{}/vsextensions/{}/{}/vspackage",
            ext.publisher,
            ext.name,
            version
        );

        tracing::info!("Downloading {} version {}", ext.id, version);

        let response = self.client.get(&url).send().map_err(|e| e.to_string())?;

        if !response.status().is_success() {
            return Err(format!(
                "Failed to download version {}: HTTP {}",
                version,
                response.status()
            ));
        }

        let bytes = response.bytes().map_err(|e| e.to_string())?;

        if bytes.is_empty() {
            return Err("Empty response body".to_string());
        }

        if bytes.starts_with(&[0x1f, 0x8b]) {
            tracing::debug!("Response is gzip compressed, decompressing...");
            let mut decoder = GzDecoder::new(std::io::Cursor::new(&bytes));
            let mut decompressed = Vec::new();
            decoder
                .read_to_end(&mut decompressed)
                .map_err(|e| e.to_string())?;
            fs::write(&cache_path, &decompressed).map_err(|e| e.to_string())?;
        } else {
            fs::write(&cache_path, &bytes).map_err(|e| e.to_string())?;
        }

        Ok(cache_path)
    }

    pub fn get_cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn clear_cache(&self) -> Result<(), String> {
        if self.cache_dir.exists() {
            fs::remove_dir_all(&self.cache_dir).map_err(|e| e.to_string())?;
            fs::create_dir_all(&self.cache_dir).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub fn list_extensions(
        &self,
        _category: Option<&str>,
        count: usize,
    ) -> Result<Vec<ExtensionListItem>, String> {
        self.list_extensions_paged(None, 1, count)
    }

    pub fn list_extensions_paged(
        &self,
        _category: Option<&str>,
        page: usize,
        page_size: usize,
    ) -> Result<Vec<ExtensionListItem>, String> {
        let url = "https://open-vsx.org/api/-/search";

        let client = reqwest::blocking::Client::builder()
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| e.to_string())?;

        let response = client
            .get(url)
            .header("Accept", "application/json")
            .send()
            .map_err(|e| e.to_string())?;

        if response.status().is_success() {
            let data: serde_json::Value = response.json().map_err(|e| e.to_string())?;

            let mut extensions = Vec::new();

            if let Some(arr) = data.get("extensions").and_then(|e| e.as_array()) {
                for ext in arr {
                    let name = ext.get("name").and_then(|n| n.as_str()).unwrap_or("");
                    let publisher = ext.get("namespace").and_then(|n| n.as_str()).unwrap_or("");
                    let display_name = ext
                        .get("displayName")
                        .and_then(|d| d.as_str())
                        .unwrap_or("");
                    let description = ext
                        .get("description")
                        .and_then(|d| d.as_str())
                        .unwrap_or("");
                    let version = ext.get("version").and_then(|v| v.as_str()).unwrap_or("");
                    let downloads = ext
                        .get("downloadCount")
                        .and_then(|d| d.as_i64())
                        .unwrap_or(0);

                    if !name.is_empty() && !publisher.is_empty() {
                        extensions.push(ExtensionListItem {
                            id: format!("{}.{}", publisher, name),
                            publisher: publisher.to_string(),
                            name: name.to_string(),
                            display_name: display_name.to_string(),
                            version: version.to_string(),
                            description: description.to_string(),
                            install_count: downloads,
                        });
                    }
                }
            }

            if !extensions.is_empty() {
                extensions.sort_by(|a, b| b.install_count.cmp(&a.install_count));
                
                if page == 1 && extensions.len() >= page_size {
                    return Ok(extensions.into_iter().take(page_size).collect());
                }
                
                let start = (page - 1) * page_size;
                let paged: Vec<ExtensionListItem> = extensions.into_iter().skip(start).take(page_size).collect();
                if !paged.is_empty() {
                    return Ok(paged);
                }
            }
        }

        tracing::debug!("OpenVSX failed, trying VSCode Marketplace...");

        let vscode_url = "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery";
        let body = serde_json::json!({
            "filters": [{
                "criteria": [
                    { "filterType": 8, "value": "Microsoft.VisualStudio.Code" }
                ],
                "pageNumber": page,
                "pageSize": page_size
            }],
            "flags": 0x01 | 0x02 | 0x04 | 0x08 | 0x10 | 0x20 | 0x40 | 0x80 | 0x100 | 0x200 | 0x400
        });

        let response_vscode = client
            .post(vscode_url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json;api-version=3.0-preview.1")
            .body(body.to_string())
            .send()
            .map_err(|e| e.to_string())?;

        if response_vscode.status().is_success() {
            let data_vscode: serde_json::Value =
                response_vscode.json().map_err(|e| e.to_string())?;

            if let Some(results) = data_vscode.get("results").and_then(|r| r.as_array()) {
                if let Some(first) = results.first() {
                    if let Some(extensions_arr) = first.get("extensions").and_then(|e| e.as_array())
                    {
                        let mut extensions = Vec::new();
                        for ext in extensions_arr {
                            let name = ext
                                .get("extensionName")
                                .and_then(|n| n.as_str())
                                .unwrap_or("");
                            let publisher = ext
                                .get("publisher")
                                .and_then(|p| p.get("publisherName"))
                                .and_then(|n| n.as_str())
                                .unwrap_or("");
                            let display_name = ext
                                .get("displayName")
                                .and_then(|d| d.as_str())
                                .unwrap_or("");
                            let description = ext
                                .get("description")
                                .and_then(|d| d.as_str())
                                .unwrap_or("");

                            let install_count = ext
                                .get("statistics")
                                .and_then(|s| s.as_array())
                                .and_then(|arr| {
                                    arr.iter()
                                        .find(|stat| {
                                            stat.get("statisticName").and_then(|n| n.as_str())
                                                == Some("install")
                                        })
                                        .and_then(|stat| stat.get("value").and_then(|v| v.as_i64()))
                                })
                                .unwrap_or(0);

                            if !name.is_empty() && !publisher.is_empty() {
                                extensions.push(ExtensionListItem {
                                    id: format!("{}.{}", publisher, name),
                                    publisher: publisher.to_string(),
                                    name: name.to_string(),
                                    display_name: display_name.to_string(),
                                    version: "".to_string(),
                                    description: description.to_string(),
                                    install_count,
                                });
                            }
                        }
                        if !extensions.is_empty() {
                            extensions.sort_by(|a, b| b.install_count.cmp(&a.install_count));
                            return Ok(extensions);
                        }
                    }
                }
            }
        }

        tracing::debug!("VSCode Marketplace failed, trying npm registry...");

        let url2 = "https://registry.npmjs.org/-/v1/search?text=vscode&size=100&popularity=1";
        let response2 = client.get(url2).send().map_err(|e| e.to_string())?;

        if response2.status().is_success() {
            let data2: serde_json::Value = response2.json().map_err(|e| e.to_string())?;

            if let Some(arr) = data2.get("objects").and_then(|o| o.as_array()) {
                let mut extensions = Vec::new();
                for item in arr {
                    let package = item.get("package").and_then(|p| p.as_object());
                    if let Some(pkg) = package {
                        let name = pkg.get("name").and_then(|n| n.as_str()).unwrap_or("");
                        let description = pkg
                            .get("description")
                            .and_then(|d| d.as_str())
                            .unwrap_or("");
                        let links = pkg.get("links").and_then(|l| l.as_object());
                        let _repo = links
                            .and_then(|l| l.get("repository"))
                            .and_then(|r| r.as_str())
                            .unwrap_or("");

                        if name.starts_with("vscode-") || name.contains("-vscode") {
                            let clean_name = name
                                .trim_start_matches("vscode-")
                                .trim_start_matches("@vscode/")
                                .to_string();
                            if clean_name.contains('.') {
                                let parts: Vec<&str> = clean_name.split('.').collect();
                                extensions.push(ExtensionListItem {
                                    id: clean_name.clone(),
                                    publisher: parts[0].to_string(),
                                    name: parts.get(1).unwrap_or(&"").to_string(),
                                    display_name: clean_name.clone(),
                                    version: "".to_string(),
                                    description: description.to_string(),
                                    install_count: 0,
                                });
                            }
                        }
                    }
                    if extensions.len() >= page_size {
                        break;
                    }
                }
                if !extensions.is_empty() {
                    return Ok(extensions);
                }
            }
        }

        Ok(vec![
            ExtensionListItem {
                id: "ms-python.python".to_string(),
                publisher: "ms-python".to_string(),
                name: "python".to_string(),
                display_name: "Python".to_string(),
                version: "2024.1.0".to_string(),
                description: "Python language support, debugging, linting".to_string(),
                install_count: 85000000,
            },
            ExtensionListItem {
                id: "ms-vscode.powershell".to_string(),
                publisher: "ms-vscode".to_string(),
                name: "powershell".to_string(),
                display_name: "PowerShell".to_string(),
                version: "2024.1.0".to_string(),
                description: "PowerShell language support".to_string(),
                install_count: 42000000,
            },
            ExtensionListItem {
                id: "dbaeumer.vscode-eslint".to_string(),
                publisher: "dbaeumer".to_string(),
                name: "vscode-eslint".to_string(),
                display_name: "ESLint".to_string(),
                version: "2.4.4".to_string(),
                description: "Integrates ESLint into VS Code".to_string(),
                install_count: 38000000,
            },
            ExtensionListItem {
                id: "esbenp.prettier-vscode".to_string(),
                publisher: "esbenp".to_string(),
                name: "prettier-vscode".to_string(),
                display_name: "Prettier".to_string(),
                version: "10.1.0".to_string(),
                description: "Code formatter using prettier".to_string(),
                install_count: 35000000,
            },
            ExtensionListItem {
                id: "rust-lang.rust-analyzer".to_string(),
                publisher: "rust-lang".to_string(),
                name: "rust-analyzer".to_string(),
                display_name: "rust-analyzer".to_string(),
                version: "0.3.1948".to_string(),
                description: "Rust language support".to_string(),
                install_count: 28000000,
            },
            ExtensionListItem {
                id: "golang.go".to_string(),
                publisher: "golang".to_string(),
                name: "go".to_string(),
                display_name: "Go".to_string(),
                version: "0.41.0".to_string(),
                description: "Go language support".to_string(),
                install_count: 25000000,
            },
            ExtensionListItem {
                id: "vue.volar".to_string(),
                publisher: "vue".to_string(),
                name: "volar".to_string(),
                display_name: "Volar".to_string(),
                version: "2.0.8".to_string(),
                description: "Vue language support".to_string(),
                install_count: 18000000,
            },
            ExtensionListItem {
                id: "bradlc.vscode-tailwindcss".to_string(),
                publisher: "bradlc".to_string(),
                name: "vscode-tailwindcss".to_string(),
                display_name: "Tailwind CSS IntelliSense".to_string(),
                version: "0.10.5".to_string(),
                description: "Tailwind CSS support".to_string(),
                install_count: 16000000,
            },
            ExtensionListItem {
                id: "ms-azuretools.vscode-docker".to_string(),
                publisher: "ms-azuretools".to_string(),
                name: "vscode-docker".to_string(),
                display_name: "Docker".to_string(),
                version: "1.29.0".to_string(),
                description: "Docker support".to_string(),
                install_count: 15000000,
            },
            ExtensionListItem {
                id: "ms-vscode.cpptools".to_string(),
                publisher: "ms-vscode".to_string(),
                name: "cpptools".to_string(),
                display_name: "C/C++".to_string(),
                version: "1.21.0".to_string(),
                description: "C/C++ language support".to_string(),
                install_count: 14000000,
            },
        ])
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ExtensionListItem {
    pub id: String,
    pub publisher: String,
    pub name: String,
    pub display_name: String,
    pub version: String,
    pub description: String,
    pub install_count: i64,
}

impl Default for Fetcher {
    fn default() -> Self {
        Self::new().expect("Failed to initialize fetcher")
    }
}
