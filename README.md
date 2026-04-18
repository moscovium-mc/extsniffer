# ExtSniffer
**VSCode Extension Security Scanner**  
by moscovium-mc

> Because trusting 300MB of unknown JS from the VSCode marketplace is a bold move.

## What is this?

ExtSniffer tears apart VSCode extensions looking for sketchy behavior. Downloads, extracts, and runs through multiple detection modules:
- Typosquatting (fake extensions posing as popular ones)
- Hardcoded secrets (API keys, tokens, credentials)
- Suspicious code patterns (eval(), child_process, crypto abuse)
- Binary payloads (ELF, PE, Mach-O executables)
- Malicious dependencies
- GitHub repo mismatches
- Obfuscated code (hex encoding, JSFuck, minified payloads)

## Quick Start

```powershell
# build
cargo build --release

# run interactive menu
target\release\extsniffer.exe

# or direct commands
target\release\extsniffer.exe scan ms-python.python
target\release\extsniffer.exe list
target\release\extsniffer.exe info ms-python.python
```

## Interactive Menu

Run without args to enter menu:

```
[1] Scan an extension
[2] Browse extensions
[3] Get extension info
[4] Batch scan from file
[5] Cache management
[6] Help / Options
[7] Statistics
[q] Quit
```

## Browser Controls (Option 2)

- `n` - next page
- `p` - previous page
- `o` - toggle sort (name/installs)
- `h` - view scan history
- `/` - search extensions (e.g., `/python`)
- `s <id>` - scan extension
- `+` / `-` - change page size
- `m` - back to menu
- `q` - quit

## Detection Modules

| Module | Description |
|--------|-------------|
| typosquat | Levenshtein distance vs popular extensions |
| secrets | AWS/GitHub/OpenAI keys, tokens, passwords |
| suspicious | eval(), child_process, crypto, network calls |
| binary | ELF/PE/Mach-O detection, suspicious files |
| metadata | package.json analysis, dangerous deps |
| github | Repository URL mismatch detection |
| obfuscation | Hex/Unicode encoding, JSFuck, minified code |

## Risk Score

Each finding adds to score (0-100):
- Critical: 40 pts
- High: 25 pts
- Medium: 15 pts
- Low: 5 pts

Score >70 means investigate.

## Cache

VSIX files cached in `./cache` (next to executable). Clear with:
```
extsniffer cache clear
```

## State

Scan history and statistics saved to config directory:
- Windows: `%APPDATA%/extsniffer/state.json`
- macOS: `~/.config/extsniffer/state.json`
- Linux: `~/.config/extsniffer/state.json`

---

## Purpose & Disclaimer

**This tool is for educational and security research purposes only.**

ExtSniffer is designed to help security researchers, developers, and IT professionals identify potentially malicious VSCode extensions. It is NOT intended to be used as the sole basis for determining whether an extension is safe to use.

- This tool may produce false positives. Legitimate extensions may trigger warnings.
- This tool may miss malicious code that uses advanced obfuscation or novel attack techniques.
- Always exercise caution when installing any extension, regardless of scan results.
- Use at your own risk. The author assumes no liability for any damages.

## Example Output

```
ms-python.python
Risk Score: 100/100
Findings: 11

HIGH
  * Unicode escape sequence blob
    Dense \uXXXX escape sequence at line 2 — may conceal malicious strings

MEDIUM
  * High-entropy string literal
  * Repeated charCodeAt() usage
  ...
```

## License

MIT License - see LICENSE file.

---

*ExtSniffer - by moscovium-mc*