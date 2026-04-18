// main CLI - moscovium-mc
mod analyzer;  // vsix extraction
mod fetcher;   // download/cache
mod models;    // data types
mod reporter;  // output formatting
mod scanner;   // security scanners

use clap::{Parser, Subcommand};
use std::fs;
use std::path::PathBuf;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

use analyzer::Analyzer;
use fetcher::Fetcher;
use models::Extension;
use reporter::Reporter;
use scanner::{
    BinaryScanner, GithubMismatchScanner, MetadataScanner, ObfuscationScanner, ScanResult,
    Scanner, SecretsScanner, SuspiciousScanner, TyposquatScanner,
};

// persistent state across menu sessions
struct AppState {
    history: Vec<ScanHistoryItem>,
    stats: AppStats,
}

struct ScanHistoryItem {
    ext_id: String,
    risk_score: u8,
    timestamp: String,
}

struct AppStats {
    total_scans: u32,
    critical_found: u32,
    high_found: u32,
}

impl Default for AppState {
    fn default() -> Self {
        let mut state = AppState {
            history: Vec::new(),
            stats: AppStats {
                total_scans: 0,
                critical_found: 0,
                high_found: 0,
            },
        };
        state.load();
        state
    }
}

impl AppState {
    fn save_path() -> PathBuf {
        let dir = dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("extsniffer");
        fs::create_dir_all(&dir).ok();
        dir.join("state.json")
    }

    fn load(&mut self) {
        if let Ok(content) = fs::read_to_string(Self::save_path()) {
            if let Ok(data) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(hist) = data.get("history").and_then(|h| h.as_array()) {
                    self.history = hist.iter().filter_map(|h| {
                        Some(ScanHistoryItem {
                            ext_id: h.get("ext_id")?.as_str()?.to_string(),
                            risk_score: h.get("risk_score")?.as_u64()? as u8,
                            timestamp: h.get("timestamp")?.as_str()?.to_string(),
                        })
                    }).collect();
                }
                if let Some(stats) = data.get("stats").and_then(|s| s.as_object()) {
                    self.stats.total_scans = stats.get("total_scans").and_then(|n| n.as_u64()).unwrap_or(0) as u32;
                    self.stats.critical_found = stats.get("critical_found").and_then(|n| n.as_u64()).unwrap_or(0) as u32;
                    self.stats.high_found = stats.get("high_found").and_then(|n| n.as_u64()).unwrap_or(0) as u32;
                }
            }
        }
    }

    fn save(&self) {
        let data = serde_json::json!({
            "history": self.history.iter().take(50).map(|h| {
                serde_json::json!({
                    "ext_id": h.ext_id,
                    "risk_score": h.risk_score,
                    "timestamp": h.timestamp
                })
            }).collect::<Vec<_>>(),
            "stats": {
                "total_scans": self.stats.total_scans,
                "critical_found": self.stats.critical_found,
                "high_found": self.stats.high_found
            }
        });
        fs::write(Self::save_path(), serde_json::to_string_pretty(&data).unwrap_or_default()).ok();
    }

    fn add_history(&mut self, ext_id: &str, risk_score: u8) {
        let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
        self.history.insert(0, ScanHistoryItem {
            ext_id: ext_id.to_string(),
            risk_score,
            timestamp,
        });
        if self.history.len() > 50 {
            self.history.truncate(50);
        }
        self.save();
    }

    fn update_stats(&mut self, _risk_score: u8, findings: &[scanner::Finding]) {
        self.stats.total_scans += 1;
        for f in findings {
            match f.severity {
                scanner::Severity::Critical => self.stats.critical_found += 1,
                scanner::Severity::High => self.stats.high_found += 1,
                _ => {}
            }
        }
        self.save();
    }
}

#[derive(Parser)]
#[command(
    name = "extsniffer",
    version = "0.2.0",
    subcommand_required = false,
    before_help = "ExtSniffer v0.2.0 - VSCode Extension Security Scanner\nby moscovium-mc\n",
    after_help = "EXAMPLES:\n  extsniffer scan ms-python.python\n  extsniffer scan ms-python.python -V 2024.1.0\n  extsniffer scan C:\\extensions\\evil.vsix\n  extsniffer list\n  extsniffer list --count 10\n  extsniffer list -o json\n  extsniffer batch targets.txt -o json\n  extsniffer info ms-python.python\n  extsniffer cache clear\n  extsniffer cache size\n\nScan VSCode extensions for: typosquatting, secrets, suspicious code,\nbinary payloads, obfuscation, repo mismatches, and malicious dependencies."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    #[arg(short, long, global = true, help = "Verbose output")]
    verbose: bool,

    #[arg(short = 'l', long, global = true, help = "Log file path")]
    log_file: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    Scan {
        #[arg(help = "Extension ID (publisher.name) or path to .vsix file")]
        target: String,

        #[arg(short = 'V', long, help = "Specific version to scan")]
        version: Option<String>,

        #[arg(short, long, help = "Output format: text, json, csv")]
        output: Option<String>,

        #[arg(short, long, help = "Output file path")]
        output_file: Option<PathBuf>,
    },
    Batch {
        #[arg(help = "File containing list of extension IDs (one per line)")]
        input_file: PathBuf,

        #[arg(short, long, help = "Output format")]
        output: Option<String>,

        #[arg(short, long, help = "Output file")]
        output_file: Option<PathBuf>,
    },
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
    Info {
        #[arg(help = "Extension ID")]
        extension: String,
    },
    List {
        #[arg(
            short,
            long,
            default_value = "50",
            help = "Number of extensions per page"
        )]
        count: usize,

        #[arg(short, long, help = "Page number to display")]
        page: Option<usize>,

        #[arg(short, long, help = "Output format: text, json, csv")]
        output: Option<String>,

        #[arg(short, long, help = "Output file path")]
        output_file: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum CacheAction {
    Clear,
    Path,
    Size,
}

fn init_logging(verbose: bool, log_file: Option<PathBuf>) {
    let filter = if verbose {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("debug"))
    } else {
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))
    };

    let subscriber = tracing_subscriber::registry().with(filter);

    if let Some(path) = log_file {
        let file_appender = RollingFileAppender::new(
            Rotation::DAILY,
            path.parent().unwrap_or(&path),
            path.file_name().unwrap(),
        );
        let (non_blocking, _guard) = tracing_appender::non_blocking(file_appender);
        subscriber
            .with(tracing_subscriber::fmt::layer().with_writer(non_blocking))
            .init();
    } else {
        subscriber.with(tracing_subscriber::fmt::layer()).init();
    }
}

fn scan_extension(
    fetcher: &Fetcher,
    analyzer: &Analyzer,
    ext: &Extension,
) -> Result<ScanResult, String> {
    let vsix_path = fetcher.download(ext)?;
    let ext_dir = analyzer.extract(&vsix_path)?;

    let mut all_findings = Vec::new();

    let typosquat_scanner = TyposquatScanner::new();
    all_findings.extend(typosquat_scanner.scan(&ext_dir, ext));

    let secrets_scanner = SecretsScanner::new();
    all_findings.extend(secrets_scanner.scan(&ext_dir, ext));

    let suspicious_scanner = SuspiciousScanner::new();
    all_findings.extend(suspicious_scanner.scan(&ext_dir, ext));

    let binary_scanner = BinaryScanner::new();
    all_findings.extend(binary_scanner.scan(&ext_dir, ext));

    let metadata_scanner = MetadataScanner::new();
    all_findings.extend(metadata_scanner.scan(&ext_dir, ext));

    let github_scanner = GithubMismatchScanner::new();
    all_findings.extend(github_scanner.scan(&ext_dir, ext));

    let obfuscation_scanner = ObfuscationScanner::new();
    all_findings.extend(obfuscation_scanner.scan(&ext_dir, ext));

    let risk_score = calculate_risk_score(&all_findings);

    analyzer.cleanup(&ext_dir);

    Ok(ScanResult {
        extension: ext.clone(),
        findings: all_findings,
        risk_score,
    })
}

fn calculate_risk_score(findings: &[scanner::Finding]) -> u8 {
    let mut score: u32 = 0;
    for f in findings {
        score += f.severity.score() as u32;
    }
    score = score.min(100);
    score as u8
}

fn interactive_menu(state: &mut AppState) -> Result<(), Box<dyn std::error::Error>> {
    loop {
        println!("\x1b[2J\x1b[H");
        println!("{}", "=".repeat(60));
        println!("  ExtSniffer v0.2.0 - VSCode Extension Security Scanner");
        println!("  by moscovium-mc");
        println!("{}", "=".repeat(60));
        println!();
        println!("  [1] Scan an extension");
        println!("  [2] Browse extensions (interactive)");
        println!("  [3] Get extension info");
        println!("  [4] Batch scan from file");
        println!("  [5] Cache management");
        println!("  [6] Help / Options");
        println!("  [7] Statistics");
        println!("  [q] Quit");
        println!();
        println!("{}", "-".repeat(60));

        print!("\n> ");
        std::io::Write::flush(&mut std::io::stdout()).ok();

        let mut input = String::new();
        std::io::stdin().read_line(&mut input).ok();
        let input = input.trim().to_lowercase();

        match input.as_str() {
            "1" => {
                println!("\nEnter extension ID (publisher.name):");
                print!("> ");
                std::io::Write::flush(&mut std::io::stdout()).ok();
                let mut target = String::new();
                std::io::stdin().read_line(&mut target).ok();
                let target = target.trim();

                if target.is_empty() {
                    println!("No extension ID entered. Press Enter to continue...");
                    let _ = std::io::stdin().read_line(&mut String::new());
                    continue;
                }

                let ext = match Extension::from_id(target) {
                    Some(e) => e,
                    None => {
                        println!("Invalid extension ID format. Use publisher.name");
                        println!("Press Enter to continue...");
                        let _ = std::io::stdin().read_line(&mut String::new());
                        continue;
                    }
                };

                println!("\nScanning {}...", ext.id);
                let fetcher = Fetcher::new()?;
                let analyzer = Analyzer::new();
                let result = scan_extension(&fetcher, &analyzer, &ext)?;
                let reporter = Reporter::new();
                print!("{}", reporter.report_text(&[result.clone()], false));
                state.add_history(&ext.id, result.risk_score);
                state.update_stats(result.risk_score, &result.findings);
                println!("\nPress Enter to return to menu...");
                let _ = std::io::stdin().read_line(&mut String::new());
            }
            "2" => {
                let fetcher = Fetcher::new()?;
                let mut page_size = 10;
                let mut current = 1;
                let mut sort_by: &str = "installs";
                let mut search_term: String = String::new();

                loop {
                    let extensions = fetcher.list_extensions_paged(None, current, 100)?;

                    if extensions.is_empty() {
                        println!("No extensions found on page {}.", current);
                        break;
                    }

                    let mut exts: Vec<_> = extensions;

                    // apply search filter
                    if !search_term.is_empty() {
                        let term = search_term.to_lowercase();
                        exts.retain(|e| {
                            e.id.to_lowercase().contains(&term) ||
                            e.display_name.to_lowercase().contains(&term) ||
                            e.publisher.to_lowercase().contains(&term)
                        });
                    }

                    if sort_by == "name" {
                        exts.sort_by(|a, b| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()));
                    } else {
                        exts.sort_by(|a, b| b.install_count.cmp(&a.install_count));
                    }

                    let page_exts: Vec<_> = exts.into_iter().skip((current - 1) * page_size).take(page_size).collect();

                    if page_exts.is_empty() && current > 1 {
                        current -= 1;
                        continue;
                    }

                    println!("\x1b[2J\x1b[H");
                    println!("{}", "=".repeat(80));
                    println!("  VSCode Extension Browser - Page {}  |  Sort: {}  |  Per page: {}", current, sort_by, page_size);
                    println!("{}", "=".repeat(80));
                    println!("[n] Next | [p] Prev | [s] <id> scan | [+]/[-] page size");
                    println!("[o] sort | [h] history | [/] search | [m] Menu | [q] Quit\n");

                    for (i, ext) in page_exts.iter().enumerate() {
                        let global_num = (current - 1) * page_size + i + 1;
                        println!("{}. {}", global_num, ext.display_name);
                        println!("   ID: {}", ext.id);
                        println!("   Publisher: {} | Installs: {}", ext.publisher, ext.install_count);
                        if !ext.description.is_empty() {
                            let desc = if ext.description.len() > 55 {
                                format!("{}...", &ext.description[..55])
                            } else {
                                ext.description.clone()
                            };
                            println!("   {}\n", desc);
                        } else {
                            println!();
                        }
                    }

                    println!("{}", "-".repeat(80));
                    print!("\n> ");
                    std::io::Write::flush(&mut std::io::stdout()).ok();

                    let mut cmd = String::new();
                    std::io::stdin().read_line(&mut cmd).ok();
                    let cmd = cmd.trim().to_lowercase();

                    match cmd.as_str() {
                        "n" => current += 1,
                        "p" => {
                            if current > 1 { current -= 1; }
                            else { println!("First page. Press Enter..."); let _ = std::io::stdin().read_line(&mut String::new()); }
                        }
                        "o" => {
                            sort_by = if sort_by == "installs" { "name" } else { "installs" };
                        }
                        "+" => { page_size = (page_size + 5).min(50); }
                        "-" => { page_size = (page_size - 5).max(5); }
                        "h" => {
                            println!("\x1b[2J\x1b[H");
                            println!("=== Scan History ===\n");
                            if state.history.is_empty() {
                                println!("No scan history yet.\n");
                            } else {
                                for (i, h) in state.history.iter().take(20).enumerate() {
                                    let risk_str = if h.risk_score >= 70 { "CRITICAL" } else if h.risk_score >= 40 { "HIGH" } else if h.risk_score >= 20 { "MED" } else { "LOW" };
                                    println!("{}. {} | Risk: {}/100 [{}] | {}", i + 1, h.ext_id, h.risk_score, risk_str, h.timestamp);
                                }
                            }
                            println!("\nPress Enter to continue...");
                            let _ = std::io::stdin().read_line(&mut String::new());
                        }
                        cmd if cmd.starts_with("/") => {
                            let term = cmd.trim_start_matches("/").trim();
                            if term.is_empty() {
                                search_term.clear();
                                println!("Search cleared. Press Enter...");
                                let _ = std::io::stdin().read_line(&mut String::new());
                            } else {
                                search_term = term.to_string();
                                current = 1;
                                println!("Searching for: {} - Press Enter...", search_term);
                                let _ = std::io::stdin().read_line(&mut String::new());
                            }
                        }
                        "m" => break,
                        "q" => {
                            println!("\nSee You Space Cowboy...");
                            return Ok(());
                        }
                        cmd if cmd.starts_with("s ") => {
                            let target = cmd.trim_start_matches("s ").trim();
                            if !target.is_empty() {
                                let ext = match Extension::from_id(target) {
                                    Some(e) => e,
                                    None => {
                                        println!("Invalid extension ID. Press Enter...");
                                        let _ = std::io::stdin().read_line(&mut String::new());
                                        continue;
                                    }
                                };

                                println!("\nScanning {}...", ext.id);
                                let fetcher = Fetcher::new()?;
                                let analyzer = Analyzer::new();
                                let result = scan_extension(&fetcher, &analyzer, &ext)?;
                                let reporter = Reporter::new();
                                print!("{}", reporter.report_text(&[result], false));
                                println!("\nPress Enter to return to browser...");
                                let _ = std::io::stdin().read_line(&mut String::new());
                            }
                        }
                        _ => {
                            println!("Invalid command. Press Enter...");
                            let _ = std::io::stdin().read_line(&mut String::new());
                        }
                    }
                }
            }
            "3" => {
                println!("\nEnter extension ID:");
                print!("> ");
                std::io::Write::flush(&mut std::io::stdout()).ok();
                let mut target = String::new();
                std::io::stdin().read_line(&mut target).ok();
                let target = target.trim();

                let ext = match Extension::from_id(target) {
                    Some(e) => e,
                    None => {
                        println!("Invalid extension ID.");
                        println!("Press Enter to continue...");
                        let _ = std::io::stdin().read_line(&mut String::new());
                        continue;
                    }
                };

                let fetcher = Fetcher::new()?;
                let vsix_path = fetcher.download(&ext)?;
                let analyzer = Analyzer::new();
                let ext_dir = analyzer.extract(&vsix_path)?;

                if let Ok(pkg) = analyzer.parse_package_json(&ext_dir) {
                    println!("\n--- Extension Info ---");
                    println!("ID: {}", ext.id);
                    println!("Publisher: {}", ext.publisher);
                    println!("Name: {}", pkg.name.unwrap_or_default());
                    println!("Version: {}", pkg.version.unwrap_or_default());
                    println!("Description: {}", pkg.description.unwrap_or_default());
                    if let Some(main) = &pkg.main {
                        println!("Main: {}", main);
                    }
                    if let Some(cats) = &pkg.categories {
                        println!("Categories: {}", cats.join(", "));
                    }
                }

                analyzer.cleanup(&ext_dir);
                println!("\nPress Enter to return to menu...");
                let _ = std::io::stdin().read_line(&mut String::new());
            }
            "4" => {
                println!("\nEnter path to file (one extension ID per line):");
                print!("> ");
                std::io::Write::flush(&mut std::io::stdout()).ok();
                let mut path = String::new();
                std::io::stdin().read_line(&mut path).ok();
                let path = path.trim();

                if path.is_empty() {
                    println!("No path entered.");
                    let _ = std::io::stdin().read_line(&mut String::new());
                    continue;
                }

                let content = match std::fs::read_to_string(path) {
                    Ok(c) => c,
                    Err(e) => {
                        println!("Failed to read file: {}", e);
                        let _ = std::io::stdin().read_line(&mut String::new());
                        continue;
                    }
                };

                let extensions: Vec<Extension> = content
                    .lines()
                    .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
                    .filter_map(|l| Extension::from_id(l.trim()))
                    .collect();

                if extensions.is_empty() {
                    println!("No valid extensions found in file.");
                    let _ = std::io::stdin().read_line(&mut String::new());
                    continue;
                }

                println!("\nScanning {} extensions...", extensions.len());
                let fetcher = Fetcher::new()?;
                let analyzer = Analyzer::new();

                let mut results = Vec::new();
                for ext in &extensions {
                    match scan_extension(&fetcher, &analyzer, ext) {
                        Ok(r) => results.push(r),
                        Err(e) => tracing::warn!("Failed to scan {}: {}", ext.id, e),
                    }
                }

                let reporter = Reporter::new();
                print!("{}", reporter.report_text(&results, false));
                println!("\n{}", reporter.summary(&results));
                println!("\nPress Enter to return to menu...");
                let _ = std::io::stdin().read_line(&mut String::new());
            }
            "5" => {
                loop {
                    println!("\n--- Cache Management ---");
                    println!("  [1] Show cache size");
                    println!("  [2] Show cache path");
                    println!("  [3] Clear cache");
                    println!("  [m] Back to menu");
                    print!("\n> ");
                    std::io::Write::flush(&mut std::io::stdout()).ok();

                    let mut cache_input = String::new();
                    std::io::stdin().read_line(&mut cache_input).ok();
                    let cache_input = cache_input.trim();

                    match cache_input {
                        "1" => {
                            let fetcher = Fetcher::new()?;
                            let cache_dir = fetcher.get_cache_dir();
                            let size = walkdir::WalkDir::new(cache_dir)
                                .into_iter()
                                .filter_map(|e| e.ok())
                                .filter(|e| e.file_type().is_file())
                                .map(|e| e.metadata().map(|m| m.len()).unwrap_or(0))
                                .sum::<u64>();
                            println!("\nCache size: {} bytes ({:.2} MB)", size, size as f64 / 1_048_576.0);
                            println!("Press Enter to continue...");
                            let _ = std::io::stdin().read_line(&mut String::new());
                        }
                        "2" => {
                            let fetcher = Fetcher::new()?;
                            println!("\nCache path: {}", fetcher.get_cache_dir().display());
                            println!("Press Enter to continue...");
                            let _ = std::io::stdin().read_line(&mut String::new());
                        }
                        "3" => {
                            let fetcher = Fetcher::new()?;
                            fetcher.clear_cache()?;
                            println!("\nCache cleared!");
                            println!("Press Enter to continue...");
                            let _ = std::io::stdin().read_line(&mut String::new());
                        }
                        "m" => break,
                        _ => {
                            println!("Invalid option.");
                            let _ = std::io::stdin().read_line(&mut String::new());
                        }
                    }
                }
            }
            "6" => {
                println!("\n--- ExtSniffer Help ---");
                println!();
                println!("USAGE:");
                println!("  extsniffer scan <id>          - Scan extension by ID");
                println!("  extsniffer scan <id> -V <ver>  - Scan specific version");
                println!("  extsniffer list               - Browse extensions");
                println!("  extsniffer info <id>          - Get extension info");
                println!("  extsniffer batch <file>       - Batch scan from file");
                println!("  extsniffer cache clear        - Clear cache");
                println!();
                println!("OUTPUT FORMATS: text, json, csv");
                println!("  -o, --output <format>");
                println!();
                println!("EXAMPLES:");
                println!("  extsniffer scan ms-python.python");
                println!("  extsniffer scan ms-python.python -o json");
                println!("  extsniffer list --count 20");
                println!();
                println!("Press Enter to return to menu...");
                let _ = std::io::stdin().read_line(&mut String::new());
            }
            "q" => {
                println!("\nSee You Space Cowboy...");
                break;
            }
            "7" => {
                println!("\n=== Statistics Dashboard ===\n");
                println!("  Total Scans: {}", state.stats.total_scans);
                println!("  Critical Issues Found: {}", state.stats.critical_found);
                println!("  High Issues Found: {}", state.stats.high_found);
                println!("  History Entries: {}", state.history.len());
                println!();
                if state.stats.total_scans > 0 {
                    let threat_rate = (state.stats.critical_found as f64 / state.stats.total_scans as f64 * 100.0) as u32;
                    println!("  Threat Detection Rate: {}%", threat_rate);
                }
                println!("\nPress Enter to return to menu...");
                let _ = std::io::stdin().read_line(&mut String::new());
            }
            _ => {
                if !input.is_empty() {
                    println!("Invalid option. Press Enter to continue...");
                    let _ = std::io::stdin().read_line(&mut String::new());
                }
            }
        }
    }

    Ok(())
}

fn parse_extension(target: &str) -> Result<Extension, String> {
    if target.ends_with(".vsix") {
        let path = PathBuf::from(target);
        let filename = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("Invalid filename")?;

        if let Some(ext) = Extension::from_id(filename) {
            return Ok(ext);
        }
    }

    Extension::from_id(target)
        .ok_or_else(|| "Invalid extension ID. Use format: publisher.name".to_string())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(windows)]
    {
        std::env::set_var("TERM", "xterm-256color");
    }

    let cli = Cli::parse();

    init_logging(cli.verbose, cli.log_file);

    let mut state = AppState::default();

    match cli.command {
        None => {
            interactive_menu(&mut state)?;
        }
        Some(Commands::Scan {
            target,
            version,
            output,
            output_file,
        }) => {
            let ext = parse_extension(&target)?;

            let fetcher = Fetcher::new()?;
            let analyzer = Analyzer::new();

            let result = if let Some(ver) = version {
                let vsix_path = fetcher.download_version(&ext, &ver)?;
                let ext_dir = analyzer.extract(&vsix_path)?;

                let mut all_findings = Vec::new();

                let typosquat_scanner = TyposquatScanner::new();
                all_findings.extend(typosquat_scanner.scan(&ext_dir, &ext));

                let secrets_scanner = SecretsScanner::new();
                all_findings.extend(secrets_scanner.scan(&ext_dir, &ext));

                let suspicious_scanner = SuspiciousScanner::new();
                all_findings.extend(suspicious_scanner.scan(&ext_dir, &ext));

                let binary_scanner = BinaryScanner::new();
                all_findings.extend(binary_scanner.scan(&ext_dir, &ext));

                let metadata_scanner = MetadataScanner::new();
                all_findings.extend(metadata_scanner.scan(&ext_dir, &ext));

                let github_scanner = GithubMismatchScanner::new();
                all_findings.extend(github_scanner.scan(&ext_dir, &ext));

                let obfuscation_scanner = ObfuscationScanner::new();
                all_findings.extend(obfuscation_scanner.scan(&ext_dir, &ext));

                let risk_score = calculate_risk_score(&all_findings);

                analyzer.cleanup(&ext_dir);

                ScanResult {
                    extension: ext,
                    findings: all_findings,
                    risk_score,
                }
            } else {
                scan_extension(&fetcher, &analyzer, &ext)?
            };

            let reporter = Reporter::new();

            let output_format = output.unwrap_or_else(|| "text".to_string());

            let content = match output_format.as_str() {
                "json" => reporter.report_json(&[result])?,
                "csv" => reporter.report_csv(&[result]),
                _ => reporter.report_text(&[result], cli.verbose),
            };

            if let Some(path) = output_file {
                std::fs::write(&path, &content)?;
                println!("Results written to: {:?}", path);
            } else {
                print!("{}", content);
            }
        }

        Some(Commands::Batch {
            input_file,
            output,
            output_file,
        }) => {
            let content = std::fs::read_to_string(&input_file)?;
            let extensions: Vec<Extension> = content
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
                .filter_map(|l| Extension::from_id(l.trim()))
                .collect();

            if extensions.is_empty() {
                eprintln!("No valid extensions found in input file");
                std::process::exit(1);
            }

            let fetcher = Fetcher::new()?;
            let analyzer = Analyzer::new();

            let mut results = Vec::new();
            for ext in &extensions {
                match scan_extension(&fetcher, &analyzer, ext) {
                    Ok(result) => results.push(result),
                    Err(e) => tracing::warn!("Failed to scan {}: {}", ext.id, e),
                }
            }

            let reporter = Reporter::new();
            let output_format = output.unwrap_or_else(|| "text".to_string());

            let content = match output_format.as_str() {
                "json" => reporter.report_json(&results)?,
                "csv" => reporter.report_csv(&results),
                _ => reporter.report_text(&results, cli.verbose),
            };

            if let Some(path) = output_file {
                std::fs::write(&path, &content)?;
                println!("Results written to: {:?}", path);
            } else {
                print!("{}", content);
            }

            println!("\n{}", reporter.summary(&results));
        }

        Some(Commands::Cache { action }) => {
            let fetcher = Fetcher::new()?;

            match action {
                CacheAction::Clear => {
                    fetcher.clear_cache()?;
                    println!("Cache cleared");
                }
                CacheAction::Path => {
                    println!("{}", fetcher.get_cache_dir().display());
                }
                CacheAction::Size => {
                    let cache_dir = fetcher.get_cache_dir();
                    let size = walkdir::WalkDir::new(cache_dir)
                        .into_iter()
                        .filter_map(|e| e.ok())
                        .filter(|e| e.file_type().is_file())
                        .map(|e| e.metadata().map(|m| m.len()).unwrap_or(0))
                        .sum::<u64>();

                    println!(
                        "Cache size: {} bytes ({:.2} MB)",
                        size,
                        size as f64 / 1_048_576.0
                    );
                }
            }
        }

        Some(Commands::Info { extension }) => {
            let ext = Extension::from_id(&extension).ok_or("Invalid extension ID")?;

            let fetcher = Fetcher::new()?;
            let vsix_path = fetcher.download(&ext)?;
            let analyzer = Analyzer::new();
            let ext_dir = analyzer.extract(&vsix_path)?;

            if let Ok(pkg) = analyzer.parse_package_json(&ext_dir) {
                println!("Extension: {}", ext.id);
                println!("Publisher: {}", ext.publisher);
                println!("Version: {}", ext.version);
                println!("Name: {}", pkg.name.unwrap_or_default());
                println!("Description: {}", pkg.description.unwrap_or_default());
                println!("Main: {}", pkg.main.unwrap_or_default());

                if let Some(repo) = &pkg.repository {
                    if let Some(url) = &repo.url {
                        println!("Repository: {}", url);
                    }
                }

                if let Some(categories) = &pkg.categories {
                    println!("Categories: {}", categories.join(", "));
                }

                if let Some(deps) = &pkg.dependencies {
                    if let Ok(deps_obj) = serde_json::to_value(deps) {
                        if let Some(obj) = deps_obj.as_object() {
                            let keys: Vec<String> =
                                obj.keys().take(10).map(|k| k.to_string()).collect();
                            println!("Dependencies: {}", keys.join(", "));
                            if obj.len() > 10 {
                                println!("  ... and {} more", obj.len() - 10);
                            }
                        }
                    }
                }
            }

            analyzer.cleanup(&ext_dir);
        }

        Some(Commands::List {
            count,
            page,
            output,
            output_file,
        }) => {
            let fetcher = Fetcher::new()?;
            let page_size = count;
            let current_page = page.unwrap_or(1);

            if let Some(output_fmt) = &output {
                if output_fmt == "json" || output_fmt == "csv" {
                    let extensions = fetcher.list_extensions_paged(None, current_page, page_size)?;
                    let content = if output_fmt == "json" {
                        serde_json::to_string_pretty(&extensions).map_err(|e| e.to_string())?
                    } else {
                        let mut csv = String::from("ID,Publisher,Name,Display Name,Version,Description,Installs\n");
                        for ext in &extensions {
                            csv.push_str(&format!(
                                "{},{},{},{},{},{},{}\n",
                                ext.id,
                                ext.publisher,
                                ext.name,
                                ext.display_name.replace(",", ";"),
                                ext.version,
                                ext.description.replace(",", ";").replace("\n", " "),
                                ext.install_count
                            ));
                        }
                        csv
                    };
                    if let Some(path) = output_file {
                        std::fs::write(&path, &content)?;
                        println!("Results written to: {:?}", path);
                    } else {
                        print!("{}", content);
                    }
                    return Ok(());
                }
            }

            let mut current = current_page;
            loop {
                let extensions = fetcher.list_extensions_paged(None, current, page_size)?;

                if extensions.is_empty() {
                    println!("No extensions found on page {}.", current);
                    break;
                }

                println!("\x1b[2J\x1b[H");
                println!("VSCode Extension Browser - Page {}\n", current);
                println!("{}", "=".repeat(80));
                println!("Showing {} extensions per page. Navigation: [n]ext, [p]rev, [m]enu, [s]can <id>\n", page_size);

                for (i, ext) in extensions.iter().enumerate() {
                    let global_num = (current - 1) * page_size + i + 1;
                    println!("{}. {}", global_num, ext.display_name);
                    println!("   ID: {}", ext.id);
                    println!("   Publisher: {}", ext.publisher);
                    println!("   Installs: {}", ext.install_count);
                    if !ext.description.is_empty() {
                        let desc = if ext.description.len() > 70 {
                            format!("{}...", &ext.description[..70])
                        } else {
                            ext.description.clone()
                        };
                        println!("   {}\n", desc);
                    } else {
                        println!();
                    }
                }

                println!("{}", "-".repeat(80));
                println!("[n] Next page | [p] Previous page | [m] Menu | [s] <id> scan | [q] Quit");

                print!("\n> ");
                std::io::Write::flush(&mut std::io::stdout()).ok();

                let mut input = String::new();
                std::io::stdin().read_line(&mut input).ok();
                let input = input.trim().to_lowercase();

                match input.as_str() {
                    "n" => {
                        current += 1;
                    }
                    "p" => {
                        if current > 1 {
                            current -= 1;
                        } else {
                            println!("Already on first page. Press Enter to continue...");
                            let _ = std::io::stdin().read_line(&mut String::new());
                        }
                    }
                    "m" => {
                        println!("Returning to main menu...");
                        break;
                    }
                    "q" => {
                        println!("\nSee You Space Cowboy...");
                        break;
                    }
                    cmd if cmd.starts_with("s ") => {
                        let target = cmd.trim_start_matches("s ").trim();
                        if !target.is_empty() {
                            let ext = match Extension::from_id(target) {
                                Some(e) => e,
                                None => {
                                    println!("Invalid extension ID. Press Enter to continue...");
                                    let _ = std::io::stdin().read_line(&mut String::new());
                                    continue;
                                }
                            };
                            drop(extensions);

                            println!("\nScanning {}...", ext.id);
                            let fetcher = Fetcher::new()?;
                            let analyzer = Analyzer::new();
                            let result = scan_extension(&fetcher, &analyzer, &ext)?;
                            let reporter = Reporter::new();
                            print!("{}", reporter.report_text(&[result], false));
                            println!("\nPress Enter to return to browser...");
                            let _ = std::io::stdin().read_line(&mut String::new());
                        }
                    }
                    _ => {
                        println!("Invalid command. Press Enter to continue...");
                        let _ = std::io::stdin().read_line(&mut String::new());
                    }
                }
            }
        }
    }

    Ok(())
}
