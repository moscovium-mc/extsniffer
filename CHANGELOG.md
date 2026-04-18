# CHANGELOG

## v0.2.0 - 2026-04-18
- Added interactive menu system
- Added extension browser with pagination
- Added scan history (persistent)
- Added statistics dashboard
- Added search functionality in browser
- Added sorting (name/installs)
- Added "See You Space Cowboy..." quit message

## v0.1.0 - 2026-04-17
- Initial release
- Download extensions from VSCode Marketplace
- Extract and analyze .vsix packages
- 7 detection modules:
  - **typosquat**: Levenshtein distance detection
  - **secrets**: API keys, tokens, credentials
  - **suspicious**: eval(), child_process, crypto
  - **binary**: ELF/PE/Mach-O detection
  - **metadata**: package.json analysis
  - **github**: Repo mismatch detection
  - **obfuscation**: Code obfuscation detection
- Output formats: text, json, csv
- CLI: scan, batch, list, info, cache commands

---

*by moscovium-mc*