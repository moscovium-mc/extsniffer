// VSIX extraction & package analysis - moscovium-mc
use crate::models::PackageJson;
use std::fs;
use std::path::{Path, PathBuf};
use zip::ZipArchive;

pub struct Analyzer {
    temp_dir: PathBuf,
}

impl Analyzer {
    pub fn new() -> Self {
        let temp_dir = std::env::temp_dir().join("extsniffer");
        Analyzer { temp_dir }
    }

    #[allow(dead_code)]
    pub fn extract(&self, vsix_path: &Path) -> Result<PathBuf, String> {
        let ext_name = vsix_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("unknown");

        let extract_dir = self.temp_dir.join(ext_name);

        // fresh start
        if extract_dir.exists() {
            fs::remove_dir_all(&extract_dir).ok();
        }
        fs::create_dir_all(&extract_dir).map_err(|e| e.to_string())?;

        let file = fs::File::open(vsix_path).map_err(|e| e.to_string())?;
        let mut archive = ZipArchive::new(file).map_err(|e| e.to_string())?;

        // unzip everything
        for i in 0..archive.len() {
            let mut file = archive.by_index(i).map_err(|e| e.to_string())?;
            let outpath = extract_dir.join(file.name());

            if file.name().ends_with('/') {
                fs::create_dir_all(&outpath).ok();
            } else {
                if let Some(parent) = outpath.parent() {
                    fs::create_dir_all(parent).ok();
                }
                let mut outfile = fs::File::create(&outpath).map_err(|e| e.to_string())?;
                std::io::copy(&mut file, &mut outfile).map_err(|e| e.to_string())?;
            }
        }

        // debug: check where package.json ended up
        let pkg_path = extract_dir.join("extension").join("package.json");
        if pkg_path.exists() {
            tracing::debug!("Found package.json at: {:?}", pkg_path);
        } else {
            tracing::debug!("package.json not at expected path");
            let files: Vec<_> = self.get_extension_files(&extract_dir);
            tracing::debug!("Extracted {} files", files.len());
        }

        Ok(extract_dir)
    }

    pub fn parse_package_json(&self, ext_dir: &Path) -> Result<PackageJson, String> {
        // check common locations
        let possible_paths = vec![
            ext_dir.join("extension").join("package.json"),
            ext_dir.join("package.json"),
        ];

        for pkg_path in &possible_paths {
            if pkg_path.exists() {
                let content = fs::read_to_string(pkg_path).map_err(|e| e.to_string())?;
                return serde_json::from_str(&content).map_err(|e| e.to_string());
            }
        }

        // last resort: search recursively
        let files: Vec<_> = self.get_extension_files(ext_dir);
        let pkg_files: Vec<_> = files
            .iter()
            .filter(|p| {
                p.file_name()
                    .map(|n| n.to_str().unwrap_or("").ends_with("package.json"))
                    .unwrap_or(false)
            })
            .collect();

        if let Some(pkg_file) = pkg_files.first() {
            let content = fs::read_to_string(pkg_file).map_err(|e| e.to_string())?;
            return serde_json::from_str(&content).map_err(|e| e.to_string());
        }

        Err("package.json not found".to_string())
    }

    // recursive file listing
    pub fn get_extension_files(&self, ext_dir: &Path) -> Vec<PathBuf> {
        let mut files = Vec::new();

        fn collect_files(dir: &Path, files: &mut Vec<PathBuf>) {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        files.push(path);
                    } else if path.is_dir() {
                        collect_files(&path, files);
                    }
                }
            }
        }

        collect_files(ext_dir, &mut files);
        files
    }

    #[allow(dead_code)]
    pub fn get_js_files(&self, ext_dir: &Path) -> Vec<PathBuf> {
        self.get_extension_files(ext_dir)
            .into_iter()
            .filter(|p| {
                let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
                matches!(ext, "js" | "ts" | "jsx" | "tsx" | "mjs" | "cjs")
            })
            .collect()
    }

    pub fn cleanup(&self, ext_dir: &Path) {
        // nuke the temp directory
        fs::remove_dir_all(ext_dir).ok();
    }
}

impl Default for Analyzer {
    fn default() -> Self {
        Self::new()
    }
}