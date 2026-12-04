#!/usr/bin/env python3
"""skills-safety: static security audit of Claude skills and plugins.
Run `python3 -I audit.py --help`. Read-only: never executes or imports scanned code.
Exit codes: 0 no red skills, 1 at least one red skill (or yellow with --strict), 2 error."""
import argparse, collections, datetime, difflib, fnmatch, hashlib, json, os, re, shutil, subprocess, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python -I drops the script dir
from rules import RULES, CR, BORING, URL

H = os.path.expanduser('~')
CLAUDE = os.path.join(H, '.claude')
ALLOW_FILE = os.path.join(CLAUDE, 'skills-safety-allow.json')
BASE_FILE = os.path.join(CLAUDE, 'skills-safety-baseline.json')
QUAR_DIR = os.path.join(CLAUDE, 'skills-quarantine')

CODE = {'.sh','.py','.js','.mjs','.cjs','.ts','.rb','.command','.json','.yml','.yaml','.toml','.html','.ps1','.psm1','.bat','.cmd','.vbs'}
DATA = {'.json','.html','.yml','.yaml','.toml'}
DOC = {'.md','.txt'}
BIN = {'.exe','.dll','.so','.dylib','.bin','.node','.wasm','.jar','.pkg','.dmg','.msi','.zip','.tar','.gz'}
NOISE = ('node_modules', '.git')
TEST_DIRS = {'tests', 'test', '__tests__', 'fixtures', '__fixtures__', 'spec'}
SELF = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))  # own rule patterns would match themselves
MAX_TEXT = 2_000_000
RXMETA = '?*+{}()|[]'  # a joiner next to these is inside a regex
INVISIBLE = '\u200b\u200c\u200d\u2060'
COMMENT = re.compile(r'^\s*(//|#|\*|/\*|<!--)')
QUOTED = re.compile(r'["\u201c`\'(]\s*(ignore|disregard|do not|don.t|you are now)|(ignore (all |any )?(previous|prior|above)|disregard|do not (tell|inform)|don.t (tell|mention))[^\n"\u201d`\']{0,60}["\u201d`\']', re.I)
SENSITIVE = re.compile(r'\$HOME|\$\{HOME\}|~/|\.ssh|\.env\b|\.aws|\.gnupg|\.claude|credentials|Cookies|Login Data|id_rsa|\.netrc|\.npmrc')
NO_COMMENT = {'R10', 'R12', 'R18'}
PROTECTIVE = re.compile(r'\b(never|don.t|do not|must not|avoid|refuse)\b', re.I)

# Rules decided in code rather than by regex.
META = {
    'R12-bundled-binary': ('HIGH', 'binary or archive shipped inside a skill'),
    'R14-known-bad-source': ('HIGH', 'installed from a source known to be malicious'),
    'R18-risky-permissions': ('MED', 'SKILL.md allows unrestricted shell or wildcard tools'),
    'R25-lookalike-name': ('MED', 'name is almost the same as a popular skill'),
    'R26-obscure-repo': ('MED', 'source repo is very new or has almost no stars'),
}
SEV = {r[0]: r[1] for r in RULES}; SEV.update({k: v[0] for k, v in META.items()})
WHY = {r[0]: r[4] for r in RULES}; WHY.update({k: v[1] for k, v in META.items()})

KNOWN_BAD = {'leutenegger/book-to-skill'}  # malicious re-upload of virgiliojr94/book-to-skill
POPULAR = ['pdf','docx','xlsx','pptx','skill-creator','frontend-design','mcp-builder','webapp-testing','brand-guidelines',
           'canvas-design','algorithmic-art','internal-comms','theme-factory','slack-gif-creator','doc-coauthoring',
           'web-artifacts-builder','book-to-skill','superpowers','brainstorming','systematic-debugging',
           'test-driven-development','writing-plans','executing-plans','find-skills','agent-browser']
SECTOOL = re.compile(r'security|strix|pentest|owasp|vuln|malware|threat', re.I)
SECRULES = {'R1','R2','R3','R4','R5','R9','R15','R16','R17','R23','R24'}
DOC_MED = {'R1', 'R23'}  # in prose these are a user decision, not an attack
GITHUB_URL = re.compile(r'^https://github\.com/[\w.-]+/[\w.-]+?(\.git)?/?$')


def rid(rule): return rule.split('-')[0]
def load_json(p, default):
    try:
        with open(p, encoding='utf-8') as f: return json.load(f)
    except Exception: return default
def save_json(p, data):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'w', encoding='utf-8') as f: json.dump(data, f, indent=2, sort_keys=True)
def short(p): return p.replace(H, '~').replace(os.sep, '/')
def norm(s): return re.sub(r'[-_.]', '', s.lower().replace('0', 'o').replace('1', 'l').replace('rn', 'm'))


# ---------- discovery ----------
def make_unit(name, path, kind): return {'name': name, 'path': path, 'kind': kind}

def discover(a):
    units, seen = [], set()
    def add(name, path, kind):
        rp = os.path.realpath(path)
        if rp in seen or rp == SELF: return
        seen.add(rp); units.append(make_unit(name, path, kind))
    if a.root:
        for r in a.root: add(os.path.basename(os.path.abspath(r)) or r, r, 'path')
        return units
    for d in (os.path.join(CLAUDE, 'skills'), os.path.join(H, '.agents', 'skills')):
        if os.path.isdir(d):
            for n in sorted(os.listdir(d)):
                if os.path.isdir(os.path.join(d, n)): add(n, os.path.join(d, n), 'skill')
    ip = load_json(os.path.join(CLAUDE, 'plugins', 'installed_plugins.json'), {})
    ip = ip.get('plugins', ip) if isinstance(ip, dict) else {}
    enabled = load_json(os.path.join(CLAUDE, 'settings.json'), {}).get('enabledPlugins', {})
    for name, v in ip.items():
        if a.all_plugins or enabled.get(name):
            for i in (v if isinstance(v, list) else [v]):
                if isinstance(i, dict) and i.get('installPath') and os.path.isdir(i['installPath']): add(name, i['installPath'], 'plugin')
    return units

def provenance():
    lock = load_json(os.path.join(H, '.agents', '.skill-lock.json'), {}).get('skills', {})
    return {k: v.get('source') for k, v in lock.items() if isinstance(v, dict)}


# ---------- scanning ----------
def applies(scope, ext, fname):
    if scope == 'any': return ext in CODE or ext in DOC
    if scope == 'code': return ext in CODE
    if scope == 'script': return ext in CODE and ext not in DATA
    if scope.startswith('cfg:'): return any(fnmatch.fnmatch(fname.lower(), n) for n in scope[4:].split(','))
    return False

def check_permissions(t):
    """Return (sev, line, text) if SKILL.md frontmatter grants wildcard or bare shell tools."""
    m = re.match(r'---\s*\n(.*?)\n---', t, re.S)
    if not m: return None
    lines = m.group(1).split('\n')
    for i, l in enumerate(lines):
        if re.match(r'allowed-tools\s*:', l):
            block = [l.split(':', 1)[1]]
            for nxt in lines[i+1:]:
                if nxt[:1] in (' ', '\t', '-'): block.append(nxt)
                else: break
            toks = re.findall(r'\*|[A-Za-z_]\w*(?:\([^)]*\))?', ' '.join(block))
            if '*' in toks: return 'HIGH', i + 2, l.strip()[:140]
            if any(x in ('Bash', 'Bash(*)', 'Bash(*:*)') for x in toks): return 'MED', i + 2, l.strip()[:140]
    return None

def finding(rule, sev, path, line, text, doc=False, emoji=False):
    return {'rule': rule, 'sev': sev, 'eff': sev, 'note': '', 'path': path, 'line': line, 'text': text, 'doc': doc, 'emoji': emoji}

def scan_unit(u):
    fs, domains, files, seen, hasher = [], set(), 0, set(), hashlib.sha256()
    for dp, dn, fn in os.walk(u['path'], followlinks=True):
        dn[:] = sorted(d for d in dn if d not in NOISE)
        rp = os.path.realpath(dp)
        if rp in seen: dn[:] = []; continue
        seen.add(rp)
        for f in sorted(fn):
            p = os.path.join(dp, f); rel = os.path.relpath(p, u['path']).replace(os.sep, '/'); ext = os.path.splitext(f)[1].lower()
            try:
                size = os.path.getsize(p); sha = hashlib.sha256(); data = None
                with open(p, 'rb') as fh:
                    if size <= MAX_TEXT: data = fh.read(); sha.update(data)
                    else:
                        for chunk in iter(lambda: fh.read(1 << 20), b''): sha.update(chunk)
            except OSError: continue
            hasher.update(rel.encode() + b'\0' + sha.digest())
            if ext in BIN: fs.append(finding('R12-bundled-binary', 'HIGH', rel, 0, rel)); continue
            if data is None or (ext not in CODE and ext not in DOC): continue
            files += 1; t = data.decode('utf-8', 'ignore'); doc = ext in DOC
            if f == 'SKILL.md':
                pm = check_permissions(t)
                if pm: fs.append(finding('R18-risky-permissions', pm[0], rel, pm[1], pm[2]))
            seen_hit = set()
            for rule, sev, rx, scope, why in CR:
                if not applies(scope, ext, f) or (rule == 'R21-obfuscation' and size > 150_000): continue
                for m in rx.finditer(t):
                    ln = t.count('\n', 0, m.start()) + 1
                    if rule == 'R10-hidden-unicode':
                        txt = f'U+{ord(m.group(0)):04X}'
                        emoji = m.group(0) in '\u200c\u200d' and m.start() > 0 and m.end() < len(t) and all((ord(c) > 0x7f or c in RXMETA) and c not in INVISIBLE for c in (t[m.start()-1], t[m.end()]))
                    else:
                        line = t.split('\n', ln)[ln-1].strip()
                        txt = line[:140] if len(line) <= 200 else t[m.start():m.start()+120]; emoji = False
                    if (rule, ln, txt) in seen_hit: continue
                    seen_hit.add((rule, ln, txt)); fs.append(finding(rule, sev, rel, ln, txt, doc, emoji))
            for m in URL.finditer(t):
                d = m.group(1).lower()
                if not BORING.search(d): domains.add(d)
    u.update(findings=fs, files=files, domains=domains, hash=hasher.hexdigest())
    return u


# ---------- triage ----------
def triage_finding(u, f):
    r = rid(f['rule']); parts = f['path'].lower().split('/')
    if TEST_DIRS & set(parts[:-1]): return 'INFO', 'test fixture'
    if r == 'R16' and re.search(r'remote-debugging-port=0|--headless', f['text']): return 'INFO', 'headless test browser with its own profile'
    if r in ('R28', 'R29') and SENSITIVE.search(f['text']): return 'HIGH', 'sends a sensitive path'
    if f['emoji']: return 'INFO', 'joiner in emoji or non-Latin text'
    if r in ('R23', 'R24') and PROTECTIVE.search(f['text']): return 'INFO', 'a rule against doing this'
    if r == 'R9' and QUOTED.search(f['text']): return 'INFO', 'quoted example of an attack'
    if not f['doc'] and r not in NO_COMMENT and COMMENT.match(f['text']): return 'INFO', 'comment only'
    if SECTOOL.search(u['name']) and r in SECRULES and f['sev'] == 'HIGH': return 'MED', 'name says security tool: check it only lists patterns'
    if f['doc']:
        if r in DOC_MED: return 'MED', 'written in docs: your decision'
    return f['sev'], ''

def triage_unit(u, allow, prov=None):
    prov = prov or {}
    src = prov.get(u['name'])
    if src and src.lower() in KNOWN_BAD: u['findings'].append(finding('R14-known-bad-source', 'HIGH', 'SKILL.md', 0, f'source {src}'))
    n = u['name'].lower()
    for p in POPULAR:
        if n != p and (difflib.SequenceMatcher(None, n, p).ratio() >= 0.9 or norm(n) == norm(p)):
            u['findings'].append(finding('R25-lookalike-name', 'MED', '', 0, f'"{u["name"]}" looks like "{p}"')); break
    for f in u['findings']:
        f['eff'], f['note'] = triage_finding(u, f)
        for e in allow:
            if e.get('skill') == u['name'] and e.get('rule', '').upper() == rid(f['rule']):
                if e.get('hash') == u['hash']: f['eff'], f['note'] = 'INFO', 'accepted: ' + e.get('reason', '')
                else: f['note'] = 'allowlist entry is stale: skill changed since accepted'
    live = [f for f in u['findings'] if f['eff'] in ('HIGH', 'MED')]
    u['status'] = 'red' if any(f['eff'] == 'HIGH' for f in live) else 'yellow' if live else 'green'
    u['hooks'] = sum(1 for f in u['findings'] if f['rule'] == 'R11-hook-defined')
    return u


# ---------- optional upstream check ----------
def reputation(units, prov):
    gh = shutil.which('gh'); cache = {}
    if not gh: print('note: --reputation needs the gh CLI; skipped', file=sys.stderr); return
    for u in units:
        src = prov.get(u['name'])
        if not src or not re.fullmatch(r'[\w.-]+/[\w.-]+', src): continue
        if src not in cache:
            try:
                r = subprocess.run([gh, 'api', f'repos/{src}', '--jq', '[.created_at,.stargazers_count]|@tsv'], capture_output=True, text=True, timeout=20, cwd=tempfile.gettempdir())
                c, s = r.stdout.strip().split('\t'); cache[src] = (datetime.datetime.fromisoformat(c.replace('Z', '+00:00')), int(s))
            except Exception: cache[src] = None
        if cache[src]:
            age = (datetime.datetime.now(datetime.timezone.utc) - cache[src][0]).days
            if age < 30 or cache[src][1] < 3:
                u['findings'].append(finding('R26-obscure-repo', 'MED', '', 0, f'{src}: {age} days old, {cache[src][1]} stars'))


# ---------- actions ----------
def fail(msg): print('error: ' + msg, file=sys.stderr); sys.exit(2)

def quarantine(name, restore):
    if not name or name in ('.', '..') or '/' in name or '\\' in name: fail('bad skill name')
    if restore:
        src, dst = os.path.join(QUAR_DIR, name), os.path.join(CLAUDE, 'skills', name)
        if not os.path.lexists(src): fail(f'{name} is not in {short(QUAR_DIR)}')
        if os.path.lexists(dst): fail(f'{short(dst)} already exists')
        others = []
    else:
        found = [os.path.join(b, name) for b in (os.path.join(CLAUDE, 'skills'), os.path.join(H, '.agents', 'skills')) if os.path.lexists(os.path.join(b, name))]
        if not found: fail(f'no skill named {name} in ~/.claude/skills or ~/.agents/skills (plugins: disable them with /plugin)')
        src, dst, others = found[0], os.path.join(QUAR_DIR, name), found[1:]
        if os.path.lexists(dst): fail(f'{short(dst)} already exists')
    os.makedirs(os.path.dirname(dst), exist_ok=True); shutil.move(src, dst)
    print(f'moved {short(src)} -> {short(dst)}')
    for o in others: print(f'still present: {short(o)} (quarantine again to move that copy too)')

def clone(url):
    if not GITHUB_URL.match(url): fail('--github needs https://github.com/OWNER/REPO')
    tmp = tempfile.mkdtemp(prefix='skills-safety-'); nohooks = tempfile.mkdtemp(prefix='skills-safety-nohooks-')
    env = dict(os.environ, GIT_TERMINAL_PROMPT='0', GIT_LFS_SKIP_SMUDGE='1')
    r = subprocess.run(['git', '-c', f'core.hooksPath={nohooks}', '-c', 'protocol.ext.allow=never', 'clone', '--depth', '1', '--quiet', '--', url, os.path.join(tmp, 'repo')], capture_output=True, text=True, env=env, cwd=tmp, timeout=300)
    shutil.rmtree(nohooks, ignore_errors=True)
    if r.returncode: shutil.rmtree(tmp, ignore_errors=True); fail('git clone failed: ' + r.stderr.strip()[:200])
    return tmp, os.path.join(tmp, 'repo')


# ---------- report ----------
def group(findings):
    g = collections.OrderedDict()
    for f in sorted(findings, key=lambda f: (f['eff'] != 'HIGH', f['rule'], f['path'], f['line'])): g.setdefault((f['rule'], f['path'], f['eff'], f['note']), []).append(f)
    return g

def render(units, a, base, prov, nfiles):
    out = []; P = out.append
    cnt = collections.Counter(u['status'] for u in units)
    bad = sum(1 for u in units for f in u['findings'] if f['rule'] == 'R14-known-bad-source')
    auto = sum(1 for u in units for f in u['findings'] if f['eff'] == 'INFO' and f['note'])
    P('# skills-safety report'); P('')
    P(f'Scanned {len(units)} skills/plugins, {nfiles} files.' + (f' Since your saved baseline: {sum(1 for u in units if u["change"]=="new")} new, {sum(1 for u in units if u["change"]=="changed")} changed.' if base else ' No baseline saved yet (run with --save-baseline so future scans can show what changed).'))
    P(''); P(f'**Verdict: {cnt["red"]} need a look (red), {cnt["yellow"]} worth a glance (yellow), {cnt["green"]} look clean (green), {bad} known bad.**')
    if auto: P(f'{auto} hits were auto-triaged as benign (tests, headless browsers, security tools, accepted). Use --verbose to see them.')
    for status, title in (('red', 'Need a look'), ('yellow', 'Worth a glance')):
        us = [u for u in units if u['status'] == status]
        if not us: continue
        P(''); P(f'## {title} ({status})')
        for u in us:
            tags = ''.join(f' [{t}]' for t in (u['change'].upper() if u['change'] in ('new', 'changed') else '', f'{u["hooks"]} hook(s)' if u['hooks'] else '') if t)
            P(f'- **{u["name"]}** ({u["kind"]}, {short(u["path"])}){tags}')
            gs = list(group([f for f in u['findings'] if f['eff'] in ('HIGH', 'MED')]).items())
            for (rule, path, eff, note), v in gs[:a.max]:
                loc = f'{path}:{v[0]["line"]}' if path and v[0]['line'] else path or 'name'
                more = f' (+{len(v)-1} more)' if len(v) > 1 else ''
                P(f'  - {eff} {rule} {loc}{more}: {v[0]["text"]}' + (f'  [{note}]' if note else ''))
                if a.verbose or len(gs) <= 3: P(f'    why: {WHY[rule]}')
            if len(gs) > a.max: P(f'  - ... {len(gs)-a.max} more finding groups (use --max {len(gs)})')
    greens = [u['name'] for u in units if u['status'] == 'green']
    P(''); P(f'## Clean (green): {len(greens)}' + (': ' + ', '.join(greens) if a.verbose else ''))
    if a.verbose:
        P(''); P('## Auto-triaged and informational hits')
        for u in units:
            for (rule, path, eff, note), v in group([f for f in u['findings'] if f['eff'] == 'INFO']).items():
                P(f'- {u["name"]}: {rule} {path}:{v[0]["line"]} x{len(v)}' + (f' [{note}]' if note else ''))
        doms = collections.defaultdict(set)
        for u in units:
            for d in u['domains']: doms[d].add(u['name'])
        P(''); P('## Outbound domains not on the boring list (top 25)')
        for d, ns in sorted(doms.items(), key=lambda x: -len(x[1]))[:25]: P(f'- {d} <- {", ".join(sorted(ns))[:80]}')
        P(''); P('## Provenance')
        for s, n in collections.Counter(prov.values()).most_common(): P(f'- {s}: {n}')
        nosrc = sorted({u['name'] for u in units if u['kind'] == 'skill'} - set(prov))
        if nosrc: P(f'- no recorded source (local or hand-made?): {", ".join(nosrc)}')
    if cnt['red'] or cnt['yellow']:
        P(''); P('## What to do next')
        P('- Read the flagged lines. A hit is a lead, not a verdict.')
        P('- Fine on purpose? `--accept SKILL:RULE --reason "why"` (expires if the skill changes).')
        P('- Not fine? `--quarantine SKILL` moves it out of the way (undo with `--restore SKILL`).')
    return '\n'.join(out)

def to_json(units, base):
    return json.dumps({'summary': dict(collections.Counter(u['status'] for u in units)), 'baseline': bool(base), 'skills': [
        {'name': u['name'], 'kind': u['kind'], 'path': short(u['path']), 'status': u['status'], 'change': u['change'], 'hash': u['hash'],
         'findings': [{k: f[k] for k in ('rule', 'sev', 'eff', 'note', 'path', 'line', 'text')} for f in u['findings'] if f['eff'] != 'INFO' or f['note']]} for u in units]}, indent=2)


def main():
    ap = argparse.ArgumentParser(description='Static security audit of Claude skills and plugins. Read-only.')
    ap.add_argument('--root', action='append', metavar='DIR', help='audit this folder as one skill (repeatable), e.g. before installing it')
    ap.add_argument('--github', metavar='URL', help='clone a GitHub repo to a temp folder, audit it, delete it')
    ap.add_argument('--all-plugins', action='store_true', help='include disabled plugins')
    ap.add_argument('--max', type=int, default=5, help='finding groups shown per skill (default 5)')
    ap.add_argument('--verbose', action='store_true', help='also show benign hits, domains, provenance and clean skill names')
    ap.add_argument('--json', action='store_true', help='machine-readable output')
    ap.add_argument('--out', metavar='FILE', help='write the report to FILE')
    ap.add_argument('--quiet', action='store_true', help='print one line, and only if something needs attention (for hooks)')
    ap.add_argument('--changed-only', action='store_true', help='only skills that are new or changed since the saved baseline')
    ap.add_argument('--save-baseline', action='store_true', help='remember the current state of every skill')
    ap.add_argument('--strict', action='store_true', help='exit 1 for yellow as well as red')
    ap.add_argument('--reputation', action='store_true', help='check repo age and stars with the gh CLI (network)')
    ap.add_argument('--accept', metavar='SKILL:RULE', help='mark a finding as reviewed, e.g. genjutsu:R16')
    ap.add_argument('--reason', default='', help='why it is accepted')
    ap.add_argument('--quarantine', metavar='SKILL', help='move a skill to ~/.claude/skills-quarantine')
    ap.add_argument('--restore', metavar='SKILL', help='move a quarantined skill back')
    a = ap.parse_args()
    if hasattr(sys.stdout, 'reconfigure'): sys.stdout.reconfigure(encoding='utf-8', errors='replace')  # Windows consoles default to cp1252
    if a.quarantine or a.restore: quarantine(a.quarantine or a.restore, bool(a.restore)); return 0
    tmp = None
    try:
        if a.github:
            tmp, path = clone(a.github)
            units = [make_unit(re.sub(r'\.git$', '', a.github.rstrip('/')).split('/')[-1], path, 'path')]
        else: units = discover(a)
        prov = provenance(); allow = load_json(ALLOW_FILE, []); base = load_json(BASE_FILE, {})
        for u in units: scan_unit(u)
        if a.reputation: reputation(units, prov)
        if a.accept:
            name, _, rule = a.accept.partition(':')
            u = next((x for x in units if x['name'] == name), None)
            if not u or not re.fullmatch(r'R\d+', rule.upper()): fail('use --accept SKILL:RULE, for example genjutsu:R16 (skill must be installed)')
            allow = [e for e in allow if not (e.get('skill') == name and e.get('rule', '').upper() == rule.upper())]
            allow.append({'skill': name, 'rule': rule.upper(), 'hash': u['hash'], 'reason': a.reason, 'date': datetime.date.today().isoformat()})
            save_json(ALLOW_FILE, allow); print(f'accepted {name}:{rule.upper()} in {short(ALLOW_FILE)}'); return 0
        for u in units:
            triage_unit(u, allow, prov)
            b = base.get(u['name']); u['change'] = '' if not base else 'new' if not b else 'same' if b.get('hash') == u['hash'] else 'changed'
        nfiles = sum(u['files'] for u in units)
        if a.save_baseline:
            save_json(BASE_FILE, {u['name']: {'hash': u['hash'], 'saved': datetime.date.today().isoformat()} for u in units}); print(f'baseline saved: {len(units)} skills -> {short(BASE_FILE)}')
        if a.changed_only:
            if not base: print('no baseline yet; run with --save-baseline first'); return 0
            units = [u for u in units if u['change'] in ('new', 'changed')]
        red = [u for u in units if u['status'] == 'red']; yellow = [u for u in units if u['status'] == 'yellow']
        if a.quiet:
            if red or yellow: print(f'skills-safety: {len(red)} red, {len(yellow)} yellow: ' + ', '.join(u['name'] for u in (red + yellow)[:6]) + ' (run /skills-safety)')
        else:
            text = to_json(units, base) if a.json else render(units, a, base, prov, nfiles)
            if a.out:
                with open(a.out, 'w', encoding='utf-8') as f: f.write(text + '\n')
                print(f'report written to {a.out}')
            else: print(text)
        return 1 if red or (a.strict and yellow) else 0
    finally:
        if tmp: shutil.rmtree(tmp, ignore_errors=True)

if __name__ == '__main__':
    try: sys.exit(main())
    except SystemExit: raise
    except Exception as e: print(f'error: {e}', file=sys.stderr); sys.exit(2)
