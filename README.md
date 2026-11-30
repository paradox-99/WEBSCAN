# WEBSCAN

An LLM-powered vulnerability scanner for **Python, JavaScript, TypeScript, and PHP**. It reads
source code function by function — no build step, no taint engine — and returns each
finding with a severity, an OWASP Top 10 category, a plain-English explanation, and a
concrete fix, usually as a patch you can apply in one click. It runs on a cloud model or
on a local one through [Ollama](https://ollama.com), which keeps your code on your machine.

Alongside the model it runs [Semgrep](https://semgrep.dev) as a rule-based cross-check,
looks for **hard-coded secrets** in code and config files, and checks lockfiles for
**known-vulnerable dependencies** against [OSV](https://osv.dev).

Unlike a pure signature scanner, it catches logic-level bugs that have no syntactic
pattern: a login route that never checks the password, a JWT verified with the wrong
algorithm, an object built straight from user input.

> **Run it locally, and know where your code goes.** See
> [Privacy and security](#privacy-and-security).

![The scan setup page](docs/images/setup.png)
![The cost estimate](docs/images/estimate.png)
![Scan results](docs/images/results.png)

*Screenshots use a made-up demo project. The model's findings in them are scripted, not real
model output; the rule-based checks are real.*

---

## Quick start

Needs **Python 3.11 or newer** (check with `python --version`) and git.

```bash
# 1. install
git clone https://github.com/paradox-99/WEBSCAN.git && cd WEBSCAN
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 2. add at least one API key  (see Configuration)
cp .env.example .env
#    ...or skip the keys and run a local model instead:
#    ollama pull qwen2.5-coder:7b   (then pick it in the Model dropdown)

# 3. run
python app.py          # → http://127.0.0.1:5000
```

Then open the page, drop in files or a folder (or paste a path on this machine),
and press **Start scan**.

**On Windows**, activate the environment with `.venv\Scripts\activate` instead of
`source .venv/bin/activate`. If Semgrep fails to install there, the easy route is
[WSL](https://learn.microsoft.com/windows/wsl/install). Without Semgrep, WEBSCAN still
runs: it falls back to Bandit for Python, and ESLint and PHPCS where they are installed,
and says what is missing.

---

## Framework projects

Django, Laravel, Next.js, Express, NestJS and Vite projects are detected, including
several in one repository (`backend/`, `frontend/`). The estimate and results name what was found.

| Framework | Left out | Analysed first |
|---|---|---|
| Django | `staticfiles/`, `media/` (unless it is a Python package) | views, URLs, serializers, forms, permissions, middleware, settings |
| Laravel | `storage/`, `bootstrap/cache/`, `public/build/`, `public/vendor/` | `routes/`, `app/Http/`, models, policies, Livewire |
| Next.js | `.vercel/`, `.turbo/` | route handlers, `pages/api/`, middleware, files and folders named `actions` |
| Express | — | `routes/`, `controllers/`, `middleware/`, `app`, `server`, `index` |
| NestJS | — | controllers, guards, gateways, resolvers, strategies, `main.ts` |
| Vite | — | — |

In Vue and Svelte components, the model sees only the `<script>` blocks.

"First" is the order of analysis, so request-handling code is covered even if a
scan is cancelled or runs out of quota. Everything else is still scanned.

### Limiting a large scan

- **Folders:** the cost estimate lists the project's folders. Untick the ones the model
  should skip.
- **Max model calls:** a cap on billed calls. Cached functions are free, so scanning
  again with the same cap gets further into the project. A quarter of the cap is kept
  for verification, most severe findings first. Retries are not counted.

Functions are analysed in risk order: request handlers before other code, and in each
group those touching a database, file, shell, network or credential first. Equal ranks
take one function per file in turn. Both limits apply to the model only;
the secrets, dependency and rule-based checks still cover everything. Results are marked
as partial, list what was not analysed, and comparisons leave that code out.

### What the model is told, and local checks

In a detected project, each function is sent with a note on what the framework does
for it, plus the setup found for request handlers: Django middleware and the URL
patterns that name the view, Laravel route statements and their groups, the Next.js
middleware file, or the app-wide middleware, guards and pipes in Express and NestJS. This is project code, so it goes to the model like the rest.

With the rule-based cross-check on, templates and settings are also matched locally
(no model calls): `|safe` and `autoescape off`, `DEBUG = True`,
`ALLOWED_HOSTS = ['*']`, `csrf_exempt`, Blade `{!! !!}`, hard-coded Laravel debug,
CSRF exceptions in `bootstrap/app.php`, `dangerouslySetInnerHTML`, and secrets named
`NEXT_PUBLIC_*` or `VITE_*`, `v-html` and `{@html}` in Vite projects, and open CORS or
disabled TLS checks in Express and NestJS. These are pattern matches; "needs review" means someone has to check
whether user input can reach it.

## Scanning only changed code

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

1. **Chunk** — each file is split into functions with [tree-sitter](https://tree-sitter.github.io),
   one parser for every language. It is error tolerant: a file with a syntax error, or
   syntax newer than the Python running WEBSCAN, still yields every function it can read.
   Methods are named `Class.method` in JavaScript and TypeScript, and callbacks are named
   after what holds them (`const login = asyncHandler(...)`, `POST /login`). PHP closures
   registered as routes (`$app->get('/users', function ...)`, `Route::post(...)`) are
   chunks of their own, marked as request handlers. One- and two-line functions are
   analysed too, except trivial ones (getters, stubs, `return self.x`) and inline callbacks
   already inside a larger function. TypeScript files holding only types, and `.d.ts`
   stubs, are skipped. So are **test files** unless you ask for them ("Include test files"):
   `test_*.py`, `*_test.py`, `conftest.py`, `*.test.*` / `*.spec.*` /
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
4. **Cross-check** — Semgrep runs once over every file (all four languages), and Bandit
   over Python. A rule-based hit corroborates the finding nearest to it in the same
   function. Issues *only* they found are reported too, so nothing is lost: several rules on
   one line make one finding, and a Semgrep rule's own confidence (low for its "audit" rules)
   becomes the finding's. Without Semgrep, ESLint and PHPCS are used where installed.
5. **Secrets** — source files and config files (`.env`, YAML, JSON, TOML, shell scripts,
   Terraform, ...) are read for credentials. Token formats that identify themselves (AWS
   `AKIA...`, GitHub `ghp_...`, Stripe `sk_live_...`, Slack, OpenAI, Anthropic, Groq,
   private key headers, passwords in connection URLs, ...) are reported as *Confirmed*. A
   long, random-looking string under a secret-like name (`apiKey = "..."`) is *Needs review*.
   Placeholders (`your-api-key`, `${TOKEN}`, `changeme`) are skipped, and so is a `.env` that
   git ignores, since that is where secrets belong. A password for a local development
   database is reported as Low. The secret itself is never stored: every snippet and
   report shows it masked (`AKIA…(20 chars)`).
6. **Dependencies** — lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`,
   `composer.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`) and pinned `requirements*.txt`
   are checked against [OSV](https://osv.dev), which merges the GitHub, PyPA and other
   advisory databases. Each vulnerable package is one finding listing its advisories and the
   lowest version that fixes all of them. It is *Likely*, not *Confirmed*: whether your code
   reaches the vulnerable part of the package isn't checked. Only package names and versions
   are sent to api.osv.dev, and answers are cached for a day. `package.json` and other
   manifests that name version ranges are listed but not checked; commit the lockfile.
7. **Verify** — each model finding goes back to the model with the specific claim and line
   and an instruction to argue the other side: is this actually reachable and
   exploitable? This is what separates real findings from noise. The model also sees
   **related code**: the project functions the flagged one calls (does `sanitize()`
   really sanitise?) and the places that call it (is `run(cmd)` ever given user input?),
   so fewer findings end as "depends on code I can't see". Calls are matched by name —
   `foo()` in the same file, `self.foo()` / `this.foo()` / `$this->foo()` in the same
   class, `utils.foo()` in `utils.py`, `this.userService.find()` in `UserService` — and
   ambiguous names are left out rather than guessed. Up to 4 callees and 3 callers are
   shown, within `WEBSCAN_CALL_CONTEXT_CHARS`. A changed-code scan still indexes the
   unchanged files, since changed code often calls into them.
8. **Report** — results in the browser, plus PDF, JSON and patch export.

### Confidence levels

| Level | Meaning |
|---|---|
| **Confirmed** | Verification says exploitable **and** a rule-based tool flagged the same lines. |
| **Likely** | Verification says exploitable. |
| **Needs review** | Verification was inconclusive or unavailable. |
| **Dismissed** | Verification judged it not exploitable. Hidden by default, one click to show. |

Dismissed findings are never deleted — the model is occasionally wrong in both
directions, so they stay one filter-click away and can be included in the PDF.

### Suggested patches

Alongside the explanation of the fix, the model proposes the edit itself: lines copied
from the function and the same lines rewritten. WEBSCAN finds those lines in the real
file (tolerating indentation differences), and builds a unified diff from them. A
suggestion that can't be placed inside the flagged function is dropped. The prose fix
still stands.

- **In the UI**, a finding with a patch shows the diff with **Copy patch** and
  **Download .patch**. For scans of a folder on this machine there is also **Apply to
  _file_**, which edits the file in place. It refuses if the code has changed since the
  scan, and says so if the patch is already in. Uploaded files are deleted after their
  scan, so for uploads, download the patch and `git apply` it in your checkout.
- **In the PDF**, they appear under each finding.

Patches are model output. Review them like any other change, and re-scan afterwards.

---

## Configuration

Copy `.env.example` to `.env` in the project root. Any **one** key is enough, or none
if you use Ollama. `.env` is git-ignored, so your keys stay local.

```ini
# pick the default backend: gemini | groq | deepseek | ollama
LLM_BACKEND=gemini

GEMINI_API_KEY=...
LLM_MODEL=gemini-3.5-flash-lite      # the default

GROQ_API_KEY=...
GROQ_MODEL=openai/gpt-oss-120b

DEEPSEEK_API_KEY=...
DEEPSEEK_MODEL=deepseek-v4-pro       # a reasoning model: slower, with longer replies
```

You can switch models per scan from the **Model** dropdown without editing `.env`. It
lists several models per provider, and greys out any without an API key, with a key
the provider rejects, or that the key cannot use. To check this, the app asks each
provider for its model list when the page loads (only the key is sent).

To change what is offered, list model names in `.env`: `GEMINI_MODELS`, `GROQ_MODELS`,
`DEEPSEEK_MODELS` or `OLLAMA_MODELS`, comma-separated. Ollama offers every pulled
model by default. A `WEBSCAN_PRICE_<BACKEND>` override applies to that backend's
default model only.

### Free and paid models

The dropdown labels each model **Free · local**, **Free tier** or **Paid**. The label is a
guess about how the provider usually charges, not about your account: no API reports which
plan a key is on, and terms change. Set `GEMINI_PLAN`, `GROQ_PLAN` or `DEEPSEEK_PLAN` to
`free` or `paid` to correct it. Prices shown are list prices, which apply if you are billed.
Check the current terms:
[Gemini](https://ai.google.dev/gemini-api/docs/pricing),
[Groq](https://console.groq.com/docs/rate-limits),
[DeepSeek](https://api-docs.deepseek.com/quick_start/pricing).

## Privacy and security

- **Your code is sent to the model provider you pick.** Free tiers may use what you send to
  improve their products. Check the data terms before scanning private or work code, or use
  Ollama. Source files are sent as they are, including anything secret written in them.
- **Run it on your own machine only.** There are no accounts or passwords. Anyone who can
  reach the server can read results, scan any folder it can read, apply patches to files and
  spend your API credits. It listens on `127.0.0.1` and refuses requests from other
  websites. Setting `WEBSCAN_HOST` to anything else gives that access to your network.
- Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

### Local models (Ollama)

With the `ollama` backend the code is sent to a model on your own machine (or the one
`OLLAMA_URL` names), not to a cloud API. It needs no key:

```bash
ollama pull qwen2.5-coder:7b        # or any model you like; 14B+ finds noticeably more
```

```ini
OLLAMA_MODEL=qwen2.5-coder:7b
OLLAMA_URL=http://localhost:11434   # another machine on your network works too
OLLAMA_NUM_CTX=16384                # context window per request, in tokens
OLLAMA_TIMEOUT=600                  # seconds per request; local models are slow
```

The Model dropdown shows Ollama as available once its server answers and the model is
pulled, and says what's missing otherwise. WEBSCAN talks to Ollama's own API, not its
OpenAI-compatible one, because only the native API lets a request set the context window.
Ollama's default is 2-4K tokens, and it would silently cut off longer functions. A
function too large for `OLLAMA_NUM_CTX` fails with a message telling you to raise it. It
isn't analysed half-read. Scans with Ollama have no request-per-minute limit and cost
nothing. Smaller models miss more and flag more noise than the cloud ones, so keep
verification on.

Two other checks touch the network, though neither sends code. The dependency check
sends package names and versions to api.osv.dev; turn it off with the option in the UI
(or `WEBSCAN_DEPS=0`) when even those are private. Semgrep downloads its rules; point
`WEBSCAN_SEMGREP_CONFIG` at local rule files to avoid that.

### Tuning

| Variable | Default | What it does |
|---|---|---|
| `WEBSCAN_CONCURRENCY` | `6` | Functions analysed in parallel. |
| `WEBSCAN_RPM` | `30` | Request budget per minute. Raise it on a paid key. |
| `WEBSCAN_CACHE_DAYS` | `30` | How long cached findings stay valid. |
| `WEBSCAN_MAX_FILE_BYTES` | `200000` | Files larger than this are skipped. |
| `WEBSCAN_MAX_FINDINGS_PER_FUNCTION` | `5` | Cap on findings kept per function (each one costs a verification call). |
| `WEBSCAN_CALL_CONTEXT` | `1` | Show the verifier related code (functions called and calling). `0` turns it off. |
| `WEBSCAN_CALL_CONTEXT_CHARS` | `6000` | Budget for that related code per verification, in characters (~1,700 tokens). |
| `WEBSCAN_SECRETS` | `1` | Hard-coded secrets check. `0` turns it off. |
| `WEBSCAN_DEPS` | `1` | Vulnerable-dependency check (sends package names and versions to OSV). `0` turns it off. |
| `WEBSCAN_SEMGREP_CONFIG` | `p/default,p/php` | Semgrep rules: registry packs or local rule files, comma-separated. |
| `GEMINI_TIMEOUT` | `120` | Seconds to wait for one Gemini reply; a timeout is retried once. |
| `WEBSCAN_MAX_UPLOAD_MB` | `64` | Upload size ceiling. |
| `WEBSCAN_MAX_FILES` | `20000` | Most files one upload or zip may contribute. |
| `WEBSCAN_MAX_UNPACKED_MB` | `256` | Most a zip may unpack to, counting only the files kept. |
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

## The rule-based cross-check

Semgrep and Bandit come with `pip install -r requirements.txt`. Semgrep fetches its rules
from the Semgrep registry when a scan starts (rules only; no code is sent, and metrics
are off). Choose other rules with `WEBSCAN_SEMGREP_CONFIG`, comma-separated registry
packs or local rule files (default `p/default,p/php`). Offline, or with
`WEBSCAN_SEMGREP_CONFIG` pointing at rules that can't be loaded, you get a note and the
scan carries on.

Without Semgrep, JavaScript and TypeScript fall back to ESLint and PHP to PHPCS, if
they are installed:

```bash
npm install -g eslint eslint-plugin-security          # JavaScript
npm install -g @typescript-eslint/parser typescript   # + TypeScript
composer global require pheromone/phpcs-security-audit # PHP (needs php-xml)
```

Supported extensions: `.py`, `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`,
`.vue`, `.svelte`, `.php`. The
secrets check also reads config files, and the dependency check reads lockfiles. Uploads
accept both kinds.

---

## What it does not do

- **Little cross-function reasoning.** Each function is analysed on its own. Only the
  verification pass sees its direct callees and callers, matched by name, not by type or
  import. A bug that only exists across a longer call chain can be missed.
- **False positives still happen.** Verification is meant to cut them but does not
  eliminate them — treat *Needs review* as a lead, not a verdict.
- **Not a replacement for a taint engine.** It aims at logic bugs that tools such as
  CodeQL do not look for. Run it alongside them, not instead of them.

---

## Development

```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest
```

The tests use a stand-in model: they need no API key and send nothing anywhere. See
[CONTRIBUTING.md](CONTRIBUTING.md).

---

## Repository layout

| Path | What it is |
|---|---|
| `app.py` | Flask web interface and scan-job API |
| `templates/index.html` | The UI |
| `core/scanner.py` | Scan orchestration: chunk → analyse → corroborate → verify |
| `core/llm_analyzer.py` | Prompting, multi-backend dispatch, retry/backoff |
| `core/verifier.py` | Second-pass exploitability confirmation |
| `core/callgraph.py` | Name-based call index: related code for verification |
| `core/patches.py` | Suggested edits → unified diffs, and applying them |
| `core/cache.py`, `core/ratelimit.py` | Content-addressed cache, adaptive rate limiter |
| `core/history.py` | SQLite scan history |
| `core/compare.py` | Matching findings across two scans (new / fixed / unchanged) |
| `core/suppress.py` | False-positive marks and `webscan-ignore` comments |
| `core/estimate.py` | Pre-scan cost and time estimate |
| `core/intake.py` | Which uploaded files are kept |
| `core/frameworks.py` | Framework detection |
| `core/coverage.py` | Folder and call limits, risk order |
| `core/framework_context.py` | Route and middleware setup shown to the model |
| `core/framework_rules.py` | Local template and settings checks |
| `core/components.py` | The script inside Vue and Svelte components |
| `core/diff.py` | Changed lines since a git ref, for changed-code-only scans |
| `core/treesitter.py` | Grammar loading: one parser for every language |
| `core/*_chunker.py` | Per-language function extraction |
| `core/secrets.py` | Hard-coded secrets in source and config files |
| `core/deps.py` | Lockfile parsing and OSV lookups |
| `core/chunk_select.py`, `core/js_top_level.py` | Which functions and top-level code get a model call |
| `tools/` | Semgrep, Bandit, ESLint and PHPCS wrappers |
| `report/report_generator.py` | PDF reports |
| `tests/` | Test suite |

---

## License

[Apache License 2.0](LICENSE), copyright notice in [NOTICE](NOTICE). WEBSCAN can miss vulnerabilities and report false ones: do not treat a
clean scan as proof that code is secure.
