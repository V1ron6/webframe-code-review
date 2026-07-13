# Web Frameworks: Code Review — Methodology

Room: trace user input to dangerous sinks; triage with Semgrep. Est. 60 min.

## 0. Connect
```
ssh analyst@10.128.131.145
```
Accept the host key on first connect, then log in with the provided `analyst` creds.

## 1. Recon the codebase
```
find . -name "*.py" -o -name "*.js" -o -name "*.rb" | grep -v node_modules
cat requirements.txt package.json Gemfile 2>/dev/null   # framework + version
```
Note the framework (Flask/Django/Express/Rails) — sinks and safe APIs differ per framework.

## 2. Map entry points → sinks
Grep for where user input enters, then manually trace each variable to where it's used.

**Sources (user input):**
```
grep -rn "request\.\(args\|form\|json\|values\|cookies\|files\)" .
grep -rn "req\.\(query\|body\|params\)" .          # Express
```

**Sinks to check each source against:**
| Sink type | Grep pattern | Vuln class |
|---|---|---|
| Raw SQL | `execute(f"` , `execute(".*%s.*"%` , string `+` concat into `execute(` | SQLi |
| Template rendering | `render_template_string(`, `Template(` | SSTI |
| Shell | `os.system(`, `subprocess.*shell=True`, `os.popen(` | Command injection |
| Filesystem | `open(`, `send_file(`, `os.path.join(.*request` | Path traversal |
| Deserialization | `pickle.loads(`, `yaml.load(` (no `SafeLoader`), `eval(`, `exec(` | RCE |
| Auth/session | `secret_key`, `SECRET_KEY`, hardcoded creds | Session forgery |

## 3. Confirm ownership checks on object access
For every `/resource/<id>` route, check the query includes the current user/owner filter, not just `WHERE id = ?`. Missing owner check = IDOR.

## 4. Run Semgrep for scale
```
pip install semgrep --break-system-packages
semgrep --config auto .
semgrep --config p/flask .          # or p/security-audit, p/owasp-top-ten
semgrep --config p/python .
```
Triage output:
- Filter `ERROR`/`WARNING` severity first.
- Cross-reference each Semgrep hit against your manual source→sink map — Semgrep catches patterns but misses cross-function taint (e.g. input passed through a helper before reaching the sink).
- False positives are common on string-building near (but not into) a sink — verify by reading the actual call.

## 5. Write up each finding
For each confirmed vuln, capture:
- Route/file/line
- Source → sink path (the exact taint flow)
- PoC request/payload
- Fix (parameterize, sandbox, `secure_filename`, ownership check, etc.)

## 6. Priority order when time-boxed
1. RCE-class (deserialization, command injection, SSTI)
2. SQLi
3. Auth/session issues (weak/hardcoded `SECRET_KEY`)
4. IDOR
5. Path traversal
6. Info leakage (debug mode, verbose errors)

