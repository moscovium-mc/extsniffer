// typosquatting detection - moscovium-mc
use crate::models::Extension;
use crate::scanner::{Finding, FindingCategory, Scanner, Severity};
use std::collections::HashSet;
use std::path::Path;
use unicode_segmentation::UnicodeSegmentation;

pub struct TyposquatScanner {
    popular_extensions: HashSet<String>,
}

impl TyposquatScanner {
    pub fn new() -> Self {
        let popular = vec![
            "ms-python.python".to_string(),
            "ms-toolsai.jupyter".to_string(),
            "ms-vscode.powershell".to_string(),
            "dbaeumer.vscode-eslint".to_string(),
            "esbenp.prettier-vscode".to_string(),
            "rust-lang.rust-analyzer".to_string(),
            "golang.go".to_string(),
            "ms-vscode.vscode-typescript-next".to_string(),
            "vue.volar".to_string(),
            "bradlc.vscode-tailwindcss".to_string(),
            "styled-components.vscode-styled-components".to_string(),
            "ms-azuretools.vscode-docker".to_string(),
            "ms-vscode.cpptools".to_string(),
            "ms-vscode.cmake-tools".to_string(),
            "redhat.vscode-yaml".to_string(),
            "graphql.vscode-graphql".to_string(),
            "ms-vscode.makefile-tools".to_string(),
            "dhatim.java-vertex".to_string(),
            "vscjava.vscode-java-debug".to_string(),
            "vscjava.vscode-java-test".to_string(),
            "vscjava.vscode-java-dependency".to_string(),
            "vscjava.vscode-maven".to_string(),
            "vscjava.vscode-spring-boot-dashboard".to_string(),
            " formulacao.vscode-latex".to_string(),
            "james-yu.latex-workshop".to_string(),
            "ms-python.vscode-pylance".to_string(),
            "ms-python.black-formatter".to_string(),
            "ms-python.isort".to_string(),
            "ms-python.flake8".to_string(),
            "ms-python.mypy".to_string(),
            "sonarsource.sonarlint-vscode".to_string(),
            "ms-vscode.vscode-json".to_string(),
            "formulahendry.code-runner".to_string(),
            "christian-kohler.path-intellisense".to_string(),
            "visualstudioexptteam.vscodeintellicode".to_string(),
            "ms-playwright.playwright".to_string(),
            "eamodio.gitlens".to_string(),
            "github.copilot".to_string(),
            "github.copilot-chat".to_string(),
            "ms-vscode.live-server".to_string(),
            "ritwickdey.liveserver".to_string(),
            "ecmel.vscode-html-css".to_string(),
            "formulahendry.auto-rename-tag".to_string(),
            "formulahendry.auto-close-tag".to_string(),
            "usernamehw.errorlens".to_string(),
            "dbaeumer.vscode-eslint".to_string(),
            "rvest.vs-code-prettier-eslint".to_string(),
            "shakram02.bump-live-server".to_string(),
            "dsznajder.es7-react-js-snippets".to_string(),
            "xabikos.javascriptsnippets".to_string(),
            "人性的 Javascript ES6+".to_string(),
            "ms-toolsai.vscode-spell-checker".to_string(),
            "stkb.rewrap".to_string(),
            "medyagh.setup-minikube".to_string(),
            "ms-kubernetes-tools.vscode-kubernetes-tools".to_string(),
            "redhat.vscode-openshift-connector".to_string(),
            "ibm.output-colorizer".to_string(),
            "gruntfuggly.todo-tree".to_string(),
            "wayou.vscode-todo-highlight".to_string(),
            "usernamehw.indent-one-palette".to_string(),
            "oderwat.indent-rainbow".to_string(),
            "coenraads.bracket-pair-colorizer-2".to_string(),
            "usernamehw.toggle".to_string(),
            "naumovs.color-highlight".to_string(),
            "bierner.emojisense".to_string(),
            "docsmsft.docs-markdown".to_string(),
            "ms-docs.azure-vscode-tools".to_string(),
            "ms-vscode-remote.remote-containers".to_string(),
            "ms-vscode-remote.remote-ssh".to_string(),
            "ms-vscode-remote.remote-wsl".to_string(),
            "ms-vscode-remote.vscode-remote-extension-pack".to_string(),
            "ms-vscode.pdb-downloader".to_string(),
            "ms-vscode.nuget-package-manager".to_string(),
            "ms-vscode.mono-debug".to_string(),
            "vscphp.vscode-php-intellisense".to_string(),
            "bmewburn.vscode-intelephense".to_string(),
            "felixfb.php-debug".to_string(),
            "xdebug.php-debug".to_string(),
            "michelemelluso.code-beautifier".to_string(),
            "kisstkondor.vscode-pastemyst".to_string(),
            "mtxr.sqltools".to_string(),
            "mtxr.sqltools-driver-pg".to_string(),
            "cweijan.vscode-mysql-client2".to_string(),
            "mtxr.vscode-sqlite".to_string(),
            "alexcvzz.vscode-sqlite".to_string(),
            "hediet.vscode-drawio".to_string(),
            "bierner.markdown-mermaid".to_string(),
            "yzhang.markdown-all-in-one".to_string(),
            "shd101wyy.markdown-preview-enhanced".to_string(),
            "davidanson.vscode-markdownlint".to_string(),
            "ms-vscode.wordcount".to_string(),
            "ms-python.notebook".to_string(),
            "ms-toolsai.jupyter-keymap".to_string(),
            "ms-toolsai.jupyter-renderers".to_string(),
            "ms-vscode.vscode-postgres".to_string(),
            "cweijan.postgresql-client".to_string(),
        ]
        .into_iter()
        .map(|s| s.to_lowercase())
        .collect();

        TyposquatScanner {
            popular_extensions: popular,
        }
    }

    fn levenshtein_distance(&self, s1: &str, s2: &str) -> usize {
        let s1_chars: Vec<&str> = s1.graphemes(true).collect();
        let s2_chars: Vec<&str> = s2.graphemes(true).collect();
        let len1 = s1_chars.len();
        let len2 = s2_chars.len();

        if len1 == 0 {
            return len2;
        }
        if len2 == 0 {
            return len1;
        }

        let mut matrix = vec![vec![0usize; len2 + 1]; len1 + 1];

        for i in 0..=len1 {
            matrix[i][0] = i;
        }
        for j in 0..=len2 {
            matrix[0][j] = j;
        }

        for i in 1..=len1 {
            for j in 1..=len2 {
                let cost = if s1_chars[i - 1] == s2_chars[j - 1] {
                    0
                } else {
                    1
                };
                matrix[i][j] = (matrix[i - 1][j] + 1)
                    .min(matrix[i][j - 1] + 1)
                    .min(matrix[i - 1][j - 1] + cost);
            }
        }

        matrix[len1][len2]
    }

    fn normalize_name(&self, name: &str) -> String {
        name.to_lowercase()
            .chars()
            .filter(|c| c.is_alphanumeric())
            .collect()
    }
}

impl Default for TyposquatScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner for TyposquatScanner {
    fn scan(&self, _ext_dir: &Path, ext: &Extension) -> Vec<Finding> {
        let mut findings = Vec::new();
        let ext_name = ext.name.to_lowercase();
        let normalized = self.normalize_name(&ext_name);

        for popular in &self.popular_extensions {
            let popular_name = popular.split('.').last().unwrap_or(popular);
            let normalized_popular = self.normalize_name(popular_name);

            let dist = self.levenshtein_distance(&normalized, &normalized_popular);

            if dist > 0 && dist <= 2 && ext_name != *popular_name {
                let similarity = ((1.0
                    - (dist as f64 / normalized.len().max(normalized_popular.len()) as f64))
                    * 100.0) as u8;
                if similarity >= 70 {
                    findings.push(Finding {
                        category: FindingCategory::Typosquat,
                        severity: if dist == 1 {
                            Severity::High
                        } else {
                            Severity::Medium
                        },
                        title: format!("Possible Typosquatting ({} vs {})", ext.name, popular_name),
                        description: format!(
                            "Extension name '{}' is {}% similar to popular extension '{}'",
                            ext.name, similarity, popular
                        ),
                        file: None,
                        line: None,
                    });
                }
            }
        }

        findings
    }
}
