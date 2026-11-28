# WEBSCAN

An LLM-powered vulnerability scanner for **Python, JavaScript, TypeScript, and PHP**. It reads
source code function by function — no build step, no taint engine — and returns each
finding with a severity, an OWASP Top 10 category, a plain-English explanation, and a
concrete fix.

Unlike a pure signature scanner, it catches logic-level bugs that have no syntactic
pattern: a login route that never checks the password, a JWT verified with the wrong
algorithm, an object built straight from user input.

---

## Quick start

```bash
# 1. install
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 2. add at least one API key  (see Configuration)
cp .env.example .env

# 3. run
python app.py          # → http://127.0.0.1:5000
```

Then open the page, drop in files or a folder (or paste a path on this machine),
and press **Start scan**.

---

## Command line

```bash
python cli.py scan src/                           # text report in the terminal
python cli.py scan . -o webscan.sarif -o report.pdf
python cli.py scan . --fail-on medium -q          # CI gate: exit 1 on medium+
python cli.py scan . --diff main                  # only code changed since main
python cli.py estimate src/                       # cost and time, no scan
```

| Option | Meaning |
|---|---|
| `-o [FORMAT:]PATH` | Write a report; format from the extension (`.sarif` `.json` `.md` `.pdf` `.txt`) or explicit, e.g. `markdown:$GITHUB_STEP_SUMMARY`. Repeatable. |
| `-f text\|json\|sarif\|markdown\|none` | What to print on stdout (default `text`; `-v` adds descriptions and fixes). |
| `--fail-on high\|medium\|low\|none` | Exit 1 if any actionable finding is at least this severe (default `high`). |
| `--min-confidence confirmed\|likely\|uncertain` | Drop findings below this confidence. |
| `--backend`, `--model` | Pick the model for this run. |
| `--no-verify`, `--no-baselines`, `--no-cache` | Skip the verification pass, the Bandit/ESLint/PHPCS cross-check, or the cache. |
| `--include-tests` | Also scan test files, which are skipped by default (see below). |
| `--no-history` | Don't save the scan to history (and don't apply false-positive marks from the UI). |
| `--repo-root DIR` | SARIF paths are made relative to this (default: current directory). |
| `--diff REF` | Only functions changed since a git branch, tag or commit (see [Scanning only changed code](#scanning-only-changed-code)). Works with `estimate` too. |

**Exit codes:** `0` nothing at or above `--fail-on` · `1` findings at or above it ·
`2` error, or an **incomplete** scan — if any function couldn't be analysed (rate
limit, quota) the run fails rather than passing with missing results; add
`--allow-incomplete` to accept partial results. Ctrl-C cancels cleanly.

CLI scans are saved to the same history as the web UI, so you can open, compare and
mark them there. `webscan-ignore` comments and false-positive marks apply as usual.

---

## GitHub Action

Scan every push and pull request; findings show up in the repository's **Security →
Code scanning** tab, inline on pull requests, and in the job summary.

```yaml
# .github/workflows/webscan.yml
name: WEBSCAN
on:
  push: { branches: [main] }
  pull_request:
permissions:
  contents: read
  security-events: write
  actions: read
jobs:
  webscan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: paradox-99/WEBSCAN@main
        with:
          gemini-api-key: ${{ secrets.GEMINI_API_KEY }}
          fail-on: high
```

Add the key under **Settings → Secrets and variables → Actions**. A full example is in
[`examples/webscan-workflow.yml`](examples/webscan-workflow.yml).

| Input | Default | |
|---|---|---|
| `path` | `.` | Files or directories to scan, space-separated. |
| `backend` / `model` | `gemini` / its default | Model to use. |
| `gemini-api-key` / `groq-api-key` / `deepseek-api-key` | | Key for the chosen backend, from a secret. |
| `diff-base` | `auto` | `auto`: pull requests scan only their changes, pushes scan everything. `none`: always everything. Or a branch, tag or commit. |
| `fail-on` | `high` | Fail the job on findings at least this severe (`none` never fails). |
| `min-confidence` | `uncertain` | Drop findings below this confidence. |
| `verify` / `baselines` | `true` | Verification pass / Bandit cross-check. |
| `include-tests` | `false` | Also scan test files. |
| `upload-sarif` | `true` | Upload to code scanning. |
| `cache` | `true` | Keep model results between runs, so each run only pays for changed functions. |
| `rpm`, `concurrency` | `30`, `6` | Raise `rpm` on a paid key. |
| `allow-incomplete` | `false` | Don't fail when some functions couldn't be analysed. |

Outputs: `sarif-file`, and `exit-code` (`0`, `1`, `2`, or `skipped`).

Notes:

- Results are uploaded before the job fails, so a failing run still shows its alerts.
- Pull requests from forks don't receive secrets; the scan is then **skipped with a
  warning** instead of failing every outside contribution.
- Code scanning is free on public repositories; private repositories need GitHub
  Code Security. With `upload-sarif: false` the job summary and the SARIF file
  (e.g. via `actions/upload-artifact`) still work anywhere.
- Alerts are keyed on file, function and kind of issue, not line number, so an
  alert survives edits elsewhere in the file instead of closing and reopening.
- `webscan-ignore` comments are reported to code scanning as in-source
  suppressions.
- On pull requests only the PR's changed functions are scanned (`diff-base: auto`),
  which keeps PR runs fast and cheap; pushes to `main` still scan everything. The
  default shallow checkout is fine — the action fetches the base commit itself.
  Changed-code results go to their own code scanning category
  (`webscan-changed-code`), so a partial scan is never compared with a full one
  and code it didn't look at doesn't show up as "fixed".

---

## Scanning only changed code

```bash
python cli.py scan . --diff main          # CLI
python cli.py estimate . --diff main      # what that would cost
```

In the web UI, fill in **only changed since…** next to the path (path scans of a
git checkout only — uploads have no history to diff).

A function is scanned if it overlaps any line changed between the merge-base of
the ref and your working tree — committed or not — so it matches what a pull
request would show. Lines **removed** from a function count too: deleting an
`if not user.is_admin` check is exactly the kind of change worth a second look.
Untracked new files are scanned whole. Rule-based tools only report on changed lines.

If git can't find a merge-base (a shallow clone), the diff is taken against the ref
directly; that can pull in extra changes from the base branch, so it may scan a
little more than needed, never less.

A changed-code scan is marked as partial. Comparing it with another scan only
looks at the functions it covered, so everything it skipped isn't reported as fixed.

---

## How a scan works

1. **Chunk** — each file is split into functions (Python `ast`, JavaScript `esprima`,
   TypeScript `tree-sitter`, PHP regex + brace matching). One- and two-line functions are
   analysed too, except trivial ones (getters, stubs, `return self.x`) and inline callbacks
   already inside a larger function. TypeScript files holding only types, and `.d.ts`
   stubs, are skipped. So are **test files** unless you ask for them ("Include test files",
   `--include-tests`): `test_*.py`, `*_test.py`, `conftest.py`, `*.test.*` / `*.spec.*` /
   `*.cy.*`, `*Test.php`, and anything under `tests/`, `__tests__/`, `spec/`, `e2e/`,
   `cypress/` or `__mocks__/`. Tests are not deployed, are full of fake secrets, and are often
   half a project's functions. Pointing a scan at a tests folder or file scans it anyway.
   Route handlers are detected so the model knows which inputs are attacker-controlled —
   Express-style `(req, res)` handlers and `router.get(...)` registrations, plus NestJS
   decorators (`@Get()`, `@Body()`, ...) in TypeScript. Class-level decorators such as
   `@UseGuards(AuthGuard)` are passed along, so guarded methods aren't flagged as unauthenticated.
2. **Top-level code** — code outside functions (app setup, settings, middleware, route
   tables, class attributes, plain PHP scripts) is analysed as one `<top-level>` chunk per
   file, with function bodies collapsed and each line carrying its real number. Files whose
   top level is only imports, constants and similar get no such chunk: strings count only
   under secret-like names (`SECRET_KEY = "..."`, `apiKey: "..."`) or when shaped like a
   credential, and booleans only under security flags (`DEBUG = True`, `secure: false`).
   Python also counts calls given variables. JavaScript and TypeScript count security set-up
   calls (`cors()`, `session(...)`, `mongoose.connect(...)`) and route registrations, since
   the route table shows which middleware guards what.
3. **Analyse** — every function is sent to the model concurrently, paced by a shared
   rate limiter that widens automatically when the provider returns a 429. The model
   reports *every* distinct issue in a function, not just the worst one — a handler with
   both a SQL injection and a missing auth check yields two findings (duplicates are
   merged, and the count is capped per function).
4. **Cross-check** — Bandit / ESLint / PHPCS run over the same files. A rule-based hit
   corroborates the finding nearest to it in the same function. Issues *only* they
   found are reported too, so nothing is lost.
5. **Verify** — each finding goes back to the model with the specific claim and line
   and an instruction to argue the other side: is this actually reachable and
   exploitable? This is what separates real findings from noise.
6. **Report** — results in the browser, plus PDF and JSON export.

### Confidence levels

| Level | Meaning |
|---|---|
| **Confirmed** | Verification says exploitable **and** a rule-based tool flagged the same lines. |
| **Likely** | Verification says exploitable. |
| **Needs review** | Verification was inconclusive or unavailable. |
| **Dismissed** | Verification judged it not exploitable. Hidden by default, one click to show. |

Dismissed findings are never deleted — the model is occasionally wrong in both
directions, so they stay one filter-click away and can be included in the PDF.

---

## Configuration

Copy `.env.example` to `.env` in the project root. Any **one** key is enough.
`.env` is git-ignored, so your keys stay local.

```ini
# pick the default backend: gemini | groq | deepseek
LLM_BACKEND=gemini

GEMINI_API_KEY=...
LLM_MODEL=gemini-3.5-flash-lite      # fast + cheap, good default

GROQ_API_KEY=...
GROQ_MODEL=openai/gpt-oss-120b       # strongest precision in our testing

DEEPSEEK_API_KEY=...
DEEPSEEK_MODEL=deepseek-v4-pro       # highest recall, ~4x slower and pricier
```

You can switch backends per scan from the **Model** dropdown without editing `.env`.

### Tuning

| Variable | Default | What it does |
|---|---|---|
| `WEBSCAN_CONCURRENCY` | `6` | Functions analysed in parallel. |
| `WEBSCAN_RPM` | `30` | Request budget per minute. Raise it on a paid key. |
| `WEBSCAN_CACHE_DAYS` | `30` | How long cached findings stay valid. |
| `WEBSCAN_MAX_FILE_BYTES` | `200000` | Files larger than this are skipped. |
| `WEBSCAN_MAX_FINDINGS_PER_FUNCTION` | `5` | Cap on findings kept per function (each one costs a verification call). |
| `WEBSCAN_MAX_UPLOAD_MB` | `64` | Upload size ceiling. |
| `WEBSCAN_PORT` | `5000` | Server port. |
| `WEBSCAN_DB` | `webscan_history.db` | SQLite file holding scan history. |
| `WEBSCAN_HISTORY_LIMIT` | `200` | Scans kept before the oldest are pruned (`0` keeps all). |
| `WEBSCAN_PRICE_<BACKEND>` | built-in list prices | Override a model's price, `"input,output"` in USD per 1M tokens, e.g. `WEBSCAN_PRICE_GEMINI="0.30,2.50"`. |

**On a free API tier**, leave the defaults. The limiter backs off on its own when it
sees a 429, so a scan slows down rather than failing.

### Cost estimate

**Start scan** first shows what the scan will cost on every model you have a key
for — model calls, tokens, dollars and time — and lets you pick one before anything
is sent. Nothing is uploaded twice: the files staged for the estimate are the ones
scanned.

- Functions already in the cache are counted as free, exactly.
- Input tokens come from the real prompts. Output tokens, the number of
  verification calls and the time per call are calibrated from your recent scans
  with the same model; until you have one, the estimate uses defaults and is
  marked **rough**.
- Prices are list prices (checked 2026-11) and change — override them with
  `WEBSCAN_PRICE_<BACKEND>`. Free-tier keys aren't billed; they hit daily request
  limits instead.

Turn the step off with **Show cost estimate first** in the scan options.

### Scan history

Every scan is saved to a local SQLite database (`webscan_history.db`) as it starts
and when it finishes, so results survive a server restart. The **Past scans** panel
lists them with their severity counts; click one to reopen its findings and
download its PDF or JSON again. The open scan's id is kept in the URL
(`#scan=<id>`), so refreshing the page, even mid-scan, brings you back to it.
A scan cut off by a server restart is shown as *interrupted*. Uploaded source
files are deleted as soon as a scan ends; the saved result keeps the code
snippets it needs.

### Comparing scans

Open a scan and use **Compare with** (it defaults to the previous scan of the same
target) to see what changed: findings that are **new**, **fixed**, or **unchanged**,
plus any whose severity or confidence moved. Findings are matched by file, function
and vulnerability type rather than line number, so edits elsewhere in a file don't
make everything look new, and differently-worded names for the same issue
("SQL Injection" vs "SQLi via string concatenation") still match. A finding the
verification pass dismissed in the later scan counts as fixed. You get a warning
when the two scans used different models, since some differences may then come from
the model rather than the code.

Uploads are named after the folder, zip or file you uploaded, so re-uploading the
same folder lines up with its earlier scans.

### Marking false positives

Two ways to tell WEBSCAN a finding isn't real:

- **In the UI** — open the finding and press **Mark as false positive**, with an
  optional reason. It is hidden from this scan and every other scan of the same
  target, past and future, and later scans skip its verification call. Show them
  again with the **False positives** filter chip, and press **Unmark** to undo.
  If the function's code changes after you marked it, the finding stays hidden but
  says so, so you can re-check.
- **In the code** — a `webscan-ignore` comment on the flagged line, the line above
  it, or the function's first line (to cover the whole function):

  ```python
  rows = db.execute(sql)  # webscan-ignore[sql-injection]: sql is built from a whitelist
  ```
  ```js
  // webscan-ignore[xss] escaped by the template engine
  ```

  The part in brackets is optional and limits the ignore to one kind of issue
  (e.g. `sql-injection`, `xss`, `command-injection`, `path-traversal`,
  `authorization`, or any word from the vulnerability's name). Bandit and ESLint
  have their own markers for their findings (`# nosec`, `eslint-disable-line`).

Marks are matched by file, function and type of issue, not line number, so they
survive edits elsewhere in the file. False positives are left out of the counts
and the PDF report, except in its appendix.

### Caching

Findings are keyed by a hash of the function source, the model, and the prompt
version, so re-scanning a project only pays for what changed. In practice a repeat
scan is near-instant and free. Clear it from the UI, or delete `.webscan_cache/`.

---

## Optional: the rule-based cross-check

The cross-check works with whatever is installed and degrades gracefully — if a tool
is missing you get a note, not a failure.

```bash
pip install bandit                                    # Python
npm install -g eslint eslint-plugin-security          # JavaScript
npm install -g @typescript-eslint/parser typescript   # + TypeScript
composer global require pheromone/phpcs-security-audit # PHP (needs php-xml)
```

Supported extensions: `.py`, `.js`, `.jsx`, `.ts`, `.tsx`, `.mts`, `.cts`, `.php`.

---

## What it does not do

- **No cross-function reasoning.** Each function is judged on its own, so a bug that
  only exists across a call chain can be missed.
- **False positives still happen.** Verification cuts them substantially but does not
  eliminate them — treat *Needs review* as a lead, not a verdict.
- **Not a replacement for a taint engine.** It is strongest on logic bugs that CodeQL
  and friends are structurally blind to, and weakest where they are strongest.
  Running both is the point.

---

## Repository layout

| Path | What it is |
|---|---|
| `app.py` | Flask web interface and scan-job API |
| `cli.py` | Command line (`scan`, `estimate`) |
| `action.yml` | GitHub Action |
| `templates/index.html` | The UI |
| `core/scanner.py` | Scan orchestration: chunk → analyse → corroborate → verify |
| `core/llm_analyzer.py` | Prompting, multi-backend dispatch, retry/backoff |
| `core/verifier.py` | Second-pass exploitability confirmation |
| `core/cache.py`, `core/ratelimit.py` | Content-addressed cache, adaptive rate limiter |
| `core/history.py` | SQLite scan history |
| `core/compare.py` | Matching findings across two scans (new / fixed / unchanged) |
| `core/suppress.py` | False-positive marks and `webscan-ignore` comments |
| `core/estimate.py` | Pre-scan cost and time estimate |
| `core/diff.py` | Changed lines since a git ref, for changed-code-only scans |
| `core/*_chunker.py` | Per-language function extraction |
| `core/chunk_select.py`, `core/js_top_level.py` | Which functions and top-level code get a model call |
| `tools/` | Bandit / ESLint / PHPCS wrappers |
| `report/report_generator.py` | PDF reports |
| `report/formats.py` | SARIF, Markdown and terminal output |
