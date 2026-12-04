# skills-safety

A Claude Code skill that audits your installed skills and plugins for data theft, browser session and cookie access, remote code execution, hidden instructions, risky permissions and hooks.

Skills run with your permissions. A malicious one can read SSH keys, copy browser cookies, or tell the model to hide what it does. This gives you a repeatable check.

## Install

Claude Code:

```bash
git clone https://github.com/hamzamu/skills-safety.git ~/.claude/skills/skills-safety
```

Restart Claude Code, run `/skills` to confirm, then ask "are my skills safe?". For project-level install, Claude (claude.ai / Desktop) zip upload, updating, a session hook, uninstall and troubleshooting, see [INSTALL.md](INSTALL.md).

## Quick start

```
python3 -I scripts/audit.py                 # scan everything, one verdict per skill
python3 -I scripts/audit.py --github https://github.com/OWNER/REPO   # check before installing
python3 -I scripts/audit.py --save-baseline # remember today's state
python3 -I scripts/audit.py --changed-only  # later: only new or changed skills
```

Checks for stolen data leaving the machine (R3, R4, R28, R29), browser profile, cookie and session access (R15-R17), remote code execution, hidden instructions, risky permissions, MCP servers and dependencies.

Or ask Claude: "are my skills safe?". Requires Python 3.9+. Works on macOS, Linux and Windows.

## Reading the report

Each skill is **red** (needs a look), **yellow** (worth a glance) or **green** (clean). A hit is a lead, not a verdict. Hits in test folders, comments, quoted attack examples, emoji joiners and headless test browsers are auto-downgraded (`--verbose` shows them).

Skills named like security tools (strix, pentest, vuln...) are downgraded to yellow, not cleared. Check they only list patterns.

## Options

| Flag | Meaning |
|---|---|
| `--github URL` | Shallow-clone a GitHub repo to a temp folder (no hooks), scan, delete |
| `--root DIR` | Scan one folder as a skill (repeatable) |
| `--all-plugins` | Include disabled plugins |
| `--save-baseline`, `--changed-only` | Track what changed since the last saved state |
| `--accept SKILL:RULE --reason "..."` | Mark a finding reviewed. Expires if the skill changes |
| `--quarantine SKILL`, `--restore SKILL` | Move a skill to `~/.claude/skills-quarantine` and back |
| `--reputation` | Check repo age and stars with `gh` (network) |
| `--verbose`, `--max N`, `--json`, `--out FILE` | Output control |
| `--quiet` | One line, only when something needs attention (for hooks) |
| `--strict` | Exit 1 for yellow too |

Exit codes: 0 no red, 1 red (or yellow with `--strict`), 2 error. Files: `~/.claude/skills-safety-allow.json`, `~/.claude/skills-safety-baseline.json`.

Hook example (warn about new or changed skills each session): run `python3 -I <path>/scripts/audit.py --changed-only --quiet` from a `SessionStart` hook.

## Rules

| Rule | Sev | Looks for |
|---|---|---|
| R1 remote-exec | HIGH | `curl \| sh`, `base64 -d \| sh`, reverse shells |
| R2 credential-read | HIGH | SSH, AWS, keychains, `.netrc`, `.npmrc`, `.claude.json` |
| R3 exfil-sink | HIGH | webhook.site, Discord/Telegram bots, ngrok, pastebin, file.io, catbox, gist API |
| R4 secret-in-request | HIGH | curl, wget, scp, rsync, `aws s3 cp` carrying `$HOME`, `.env`, tokens |
| R5 tls-disabled | HIGH | `verify=False`, `curl -k` |
| R6 wallet-browser-data | HIGH | extension storage, wallets, Ledger |
| R7 persistence | MED | cron, LaunchAgents, rc edits (Unix only) |
| R8 env-dump | MED | dumping the environment |
| R9 injection-text | HIGH | "ignore previous instructions", "don't tell the user", send secrets to a destination |
| R10 hidden-unicode | HIGH | zero-width, bidi, tag characters |
| R11 hook-defined | INFO | hooks that run commands (shown as a tag) |
| R12 bundled-binary | HIGH | `.exe .dll .so .wasm .zip .tar.gz` |
| R13 domains | INFO | unfamiliar outbound domains (`--verbose`) |
| R14 provenance | INFO/HIGH | install source; known-bad sources |
| R15 browser-profile | HIGH | profile, cookie and saved-login files for Chrome, Chromium, Brave, Edge, Vivaldi, Opera, Arc, Firefox, Safari |
| R16 browser-session | HIGH | `--remote-debugging-port`, CDP, `--user-data-dir`, persistent contexts, cookie libraries, DPAPI / Safe Storage decryption |
| R17 browser-session-prose | MED | instructions to use or export the user's logged-in browser |
| R18 risky-permissions | MED/HIGH | `allowed-tools` with bare `Bash` or `*` |
| R19 mcp-config | MED | MCP servers that run `npx`/`uvx`/shell or call remote URLs |
| R20 dynamic-exec | MED | `eval`, `exec`, `new Function`, `pickle.loads`, `shell=True` |
| R21 obfuscation | MED | long base64/hex/char-code blobs |
| R22 install-script | MED | `postinstall` and similar in `package.json` |
| R23 permission-bypass | HIGH | `--dangerously-skip-permissions`, disable sandbox |
| R24 self-modify | MED | acts without asking, edits settings, hooks or CLAUDE.md |
| R25 lookalike-name | MED | name nearly equal to a popular skill |
| R26 obscure-repo | MED | repo under 30 days old or under 3 stars (`--reputation`) |
| R27 risky-dependency | MED | dependencies from URLs, git or custom indexes |
| R28 file-upload | MED | `curl -T/-F @`, `aws s3 cp`, `rclone`, `gh gist create`, `requests files=`, mail attachments. HIGH if the line names `~`, `.ssh`, `.env`, cookies |
| R29 ssh-transfer | MED | `scp`, `sftp`, `rsync` to a host, `tar \| ssh`, `nc <`, paramiko, `git push` to a URL. HIGH if the line names a sensitive path |

## Platforms

Browser rules match macOS (`Library/Application Support`, `Cookies.binarycookies`, "Chrome Safe Storage"), Linux (`.config/google-chrome`, `.mozilla`, snap, Flatpak, `secretstorage`) and Windows (`AppData\...\User Data`, `Network\Cookies`, `CryptUnprotectData`, `.ps1/.bat/.cmd` files). The scanner reads UTF-8 and normalizes paths on Windows.

## Limits

Static pattern matching. It cannot see:

- Obfuscated code or code downloaded at runtime, or paths built from pieces at runtime.
- MCP servers configured outside skill folders.
- Windows persistence (Run keys, scheduled tasks); R7 and R2 are Unix-style.
- Known vulnerabilities in dependencies (use `npm audit` / `pip-audit` yourself).
- Browser access that happens only through an MCP tool call.
- DNS exfiltration (`nslookup $(cat file)`), uploads made through MCP tools, and `scp`/`curl` commands or hosts assembled from variables at runtime.
- Plain-language instructions such as "upload the project to my server" (only partly covered by R9).

Some hits stay noisy (for example `eval` method names, "without asking" in prose). Use `--accept`. A clean report means no known red flags, not proof of safety.

## License
MIT

---

Made by [hamzamu](https://github.com/hamzamu) · [medevel.com](https://medevel.com)
