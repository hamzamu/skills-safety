# Installing skills-safety

skills-safety is a standard Agent Skill: a folder with a `SKILL.md` and a `scripts/` directory. Install it by putting that folder where Claude looks for skills.

Requirements: Python 3.9+ (for the audit script) and `git` (only for `--github` scans; `gh` only for `--reputation`).

## Claude Code

### Option A: personal install (all projects)

```bash
git clone https://github.com/hamzamu/skills-safety.git ~/.claude/skills/skills-safety
```

### Option B: project install (shared with your team via git)

```bash
git clone https://github.com/hamzamu/skills-safety.git .claude/skills/skills-safety
```

The folder name must match the skill name, `skills-safety`, and `SKILL.md` must sit directly inside it.

### Verify

1. Start (or restart) Claude Code. New skills in an existing `skills/` folder are picked up live, but a brand new top-level `skills/` folder needs a restart.
2. Run `/skills` and confirm `skills-safety` is listed.
3. Ask: `are my skills safe?` Claude will run the scan and report a red / yellow / green verdict per skill.

You can also run the script directly, without Claude:

```bash
python3 -I ~/.claude/skills/skills-safety/scripts/audit.py
```

### Update

```bash
git -C ~/.claude/skills/skills-safety pull
```

### Optional: warn about new or changed skills each session

Add a `SessionStart` hook to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "python3 -I ~/.claude/skills/skills-safety/scripts/audit.py --changed-only --quiet"
          }
        ]
      }
    ]
  }
}
```

Run `python3 -I .../audit.py --save-baseline` once first so there is a baseline to compare against.

## Claude (claude.ai and Claude Desktop)

Claude on the web and desktop installs skills as a zip upload. This requires a plan with Skills and code execution enabled.

1. Build the zip. The zip must contain a single top-level folder named `skills-safety` with `SKILL.md` inside it:

   ```bash
   git clone https://github.com/hamzamu/skills-safety.git
   zip -r skills-safety.zip skills-safety -x "skills-safety/.git/*"
   ```

2. In Claude, open **Settings → Capabilities** (on some plans **Customize → Skills**), make sure **Code execution** is on, then choose **Upload skill** and select `skills-safety.zip`.
3. Toggle `skills-safety` on.
4. In a chat, ask: `check this skill before I install it: https://github.com/OWNER/REPO`.

Limits in this environment: the skill runs in Claude's sandbox, not on your computer, so it cannot see the skills installed under your own `~/.claude`. Use it there for `--github URL` checks or for a folder you upload. To audit the skills on your machine, use Claude Code or run the script locally.

## Manual install (no git)

Download the repository ZIP from GitHub, unzip it, and move the folder to `~/.claude/skills/skills-safety` (rename it if GitHub added a `-main` suffix).

On Windows the personal folder is `%USERPROFILE%\.claude\skills\skills-safety`.

## Uninstall

```bash
rm -rf ~/.claude/skills/skills-safety
```

Optional state files: `~/.claude/skills-safety-allow.json`, `~/.claude/skills-safety-baseline.json`.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Skill not listed in `/skills` | Check the path is `~/.claude/skills/skills-safety/SKILL.md` (no extra nested folder) and restart Claude Code |
| `python3: command not found` | Install Python 3.9+; on Windows use `python` or `py -3` |
| claude.ai upload rejected | Zip the folder itself, not its contents, and check `SKILL.md` is at `skills-safety/SKILL.md` inside the zip |
| `--github` fails | Check `git` is installed and the URL is a public GitHub repo |
