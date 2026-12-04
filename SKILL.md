---
name: skills-safety
description: Audits installed Claude skills and enabled plugins for data theft, browser session and cookie access, remote code execution, hidden instructions, risky permissions and hooks. Use when the user asks if their skills are safe, wants a check before installing a skill or plugin, or mentions a malicious skill.
---

# skills-safety

Static, read-only audit. Never run, import or install anything from a scanned skill.

## Procedure

1. **Scan.** `python3 -I "$SKILL_DIR/scripts/audit.py"` (`$SKILL_DIR` is this folder). Output is a verdict (red/yellow/green) per skill, not per rule.
   - Before installing: `--github https://github.com/OWNER/REPO` or `--root DIR`.
   - Since last time: `--save-baseline` once, then `--changed-only`.
   - Other flags: `--verbose`, `--max N`, `--json`, `--out FILE`, `--all-plugins`, `--reputation` (needs `gh`), `--strict`.
2. **Triage red and yellow by reading the flagged line and its file.** A hit is a lead, not a verdict. Tests, headless browsers with a temp profile, quoted attack examples and comments are already auto-downgraded.
3. **Check provenance** with `--verbose` against `~/.agents/.skill-lock.json`. No recorded source means read the code in full.
4. **Check hooks** (the `[N hook(s)]` tag): read each command and script it calls.
5. **Act.** Reviewed and fine: `--accept SKILL:RULE --reason "why"` (expires when the skill changes). Not fine: `--quarantine SKILL` (undo `--restore SKILL`). Never delete without being asked.
6. **Report** the verdict line, each red/yellow skill with `path:line`, what leaves the machine and to whom, and the gaps below.

## Rules

R1 remote-exec, R2 credential-read, R3 exfil-sink, R4 secret-in-request, R5 tls-disabled, R6 wallet/extension data, R7 persistence (Unix only), R8 env-dump, R9 injection-text, R10 hidden-unicode, R11 hooks (INFO), R12 bundled-binary, R13 domains (verbose), R14 provenance and known-bad source, R15 browser-profile files (macOS/Linux/Windows), R16 browser-session (debug port, profile reuse, cookie decryption), R17 browser-session prose, R18 risky `allowed-tools`, R19 MCP config, R20 dynamic-exec, R21 obfuscation, R22 install scripts, R23 permission-bypass text, R24 acts-without-asking or edits settings/CLAUDE.md, R25 lookalike name, R26 young or obscure repo (`--reputation`), R27 risky dependency source, R28 file-upload, R29 ssh-transfer (scp, rsync, tar piped to ssh, raw sockets).

## Judgment

- **Real:** executable code or model-followed instruction that moves data off the machine, runs fetched code, or uses the user's real browser session or profile.
- **By design:** `curl | bash` install steps, skills that send files to a third-party API with the user's key, headless test browsers with a fresh profile (`--remote-debugging-port=0`). Say what leaves the machine and to whom.
- **Always escalate:** R10 in code outside tests, an unexplained R12 binary, a hook that reads files or the network, R15/R16 with an R3 sink or R4 request, two or more of R2/R3/R4/R6/R15/R16 in one skill, known-bad source (`Leutenegger/book-to-skill`; official is `virgiliojr94/book-to-skill`).
- Skills named like security tools are downgraded to yellow, not cleared: confirm they only list patterns.

## Gaps to state in every report

Obfuscated or runtime-downloaded code, paths built from pieces at runtime, MCP servers outside skill folders, Windows persistence (Run keys, scheduled tasks), npm/pip vulnerability audits, anything outside the scanned roots.
