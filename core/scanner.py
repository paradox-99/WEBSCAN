"""Scan orchestration: chunk, analyse concurrently, corroborate, verify.

This is the engine the web app drives. It differs from the sequential path in
core.llm_analyzer in three ways that matter for day-to-day use:

  * function analyses run in a thread pool paced by a shared RateLimiter,
    instead of sleeping a fixed 5s between every call;
  * identical functions are served from a content-addressed cache, so
    re-scanning a project after editing a few files is nearly free;
  * every flagged function goes through a second exploitability pass and is
    corroborated against the language's rule-based scanner, producing a
    confidence level rather than a flat list.
"""
import hashlib
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

from core import (cache, callgraph, components, coverage, deps, diff, framework_context, framework_rules,
                  frameworks, patches, secrets, suppress, verifier)
from core.diff import touches
from core.llm_analyzer import _build_prompt as build_scan_prompt
from core.llm_analyzer import _SKIP_DIRS as SKIP_DIRS
from core.llm_analyzer import (
    EXT_MAP,
    analyze_function,
    collect_source_files,
    get_chunker,
    resolve_backend,
)
from core.ratelimit import RateLimiter
from core.verifier import CONFIRMED, DISMISSED, LIKELY, UNCERTAIN

_SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2, "None": 3, "Error": 4}

_BASELINE_FOR = {"python": "Bandit", "javascript": "ESLint",
                 "typescript": "ESLint", "php": "PHPCS"}


@dataclass
class ScanOptions:
    verify: bool = True
    baselines: bool = True
    # Defaults sized for a free API tier. The limiter widens on its own after a
    # 429, so raising these on a paid key is safe.
    concurrency: int = int(os.getenv("WEBSCAN_CONCURRENCY", "6"))
    rpm: int = int(os.getenv("WEBSCAN_RPM", "30"))
    backend: str | None = None
    model: str | None = None
    use_cache: bool = True
    include_dismissed: bool = True
    # False-positive marks for this target (rows from core.suppress). Matching
    # findings skip the verification pass, since nobody will act on them.
    suppressions: list = field(default_factory=list)
    # Scan only code changed since this git ref (branch, tag or commit).
    diff_base: str | None = None
    # Test files (core.paths.is_test_path) are skipped unless this is set.
    include_tests: bool = False
    # Send the model only functions in these folders (core.coverage labels),
    # and make at most this many model calls. None means no limit.
    folders: list[str] | None = None
    max_calls: int | None = None
    # Show the verifier the project functions a flagged function calls and
    # the ones that call it (core.callgraph). Budget in characters; 0 = off.
    call_context: bool = os.getenv("WEBSCAN_CALL_CONTEXT", "1").lower() not in ("0", "false", "no")
    call_context_chars: int = int(os.getenv("WEBSCAN_CALL_CONTEXT_CHARS", "6000"))
    # Hard-coded secrets in source and config files (core.secrets): local.
    secrets: bool = os.getenv("WEBSCAN_SECRETS", "1").lower() not in ("0", "false", "no")
    # Known-vulnerable dependencies from lockfiles (core.deps). Sends package
    # names and versions, never code, to api.osv.dev.
    deps: bool = os.getenv("WEBSCAN_DEPS", "1").lower() not in ("0", "false", "no")


@dataclass
class ScanState:
    """Mutable progress state the web layer polls."""
    phase: str = "queued"
    done: int = 0
    total: int = 0
    current: str = ""
    started: float = field(default_factory=time.time)
    cancelled: threading.Event = field(default_factory=threading.Event)

    def snapshot(self) -> dict:
        return {
            "phase": self.phase,
            "done": self.done,
            "total": self.total,
            "current": self.current,
            "elapsed": round(time.time() - self.started, 1),
            "percent": round(100 * self.done / self.total, 1) if self.total else 0.0,
        }


class Cancelled(Exception):
    pass


def scan_cache_key(chunk: dict, model: str) -> str:
    """Cache key for one function's analysis. Shared with the cost estimator
    so it can tell exactly which functions a scan would get for free."""
    # Context is part of the prompt, so it must be part of the key too.
    return cache.key_for(chunk["code"] + chunk.get("context", ""), model, "scan")


def _finding_id(file: str, fn: str, start: int, vuln: str) -> str:
    raw = f"{file}:{fn}:{start}:{vuln}"
    return hashlib.sha1(raw.encode("utf-8", "replace")).hexdigest()[:12]


# Semgrep's confidence in a rule, as the confidence of a finding only it made.
_SEMGREP_CONFIDENCE = {"HIGH": CONFIRMED, "MEDIUM": LIKELY, "LOW": UNCERTAIN}


def _norm_baseline(raw: dict, tool: str, filepath: str) -> dict | None:
    """Normalise a Bandit/Semgrep/ESLint/PHPCS finding into one shape."""
    if raw.get("error"):
        return None
    line = raw.get("line_number") or raw.get("line")
    label = (raw.get("vuln_type") or raw.get("test_name")
             or raw.get("rule_id") or raw.get("code") or "Finding")
    sev = str(raw.get("severity", "MEDIUM")).upper()
    sev = {"HIGH": "High", "ERROR": "High", "MEDIUM": "Medium",
           "WARNING": "Medium", "LOW": "Low", "INFO": "Low"}.get(sev, "Medium")
    out = {
        "tool": tool,
        "line": line,
        "label": label,
        "severity": sev,
        "message": raw.get("message") or raw.get("code") or "",
        "rule": raw.get("test_id") or raw.get("rule_id") or raw.get("code") or "",
        "file": filepath,
        "confidence": CONFIRMED,
    }
    if tool == "Semgrep":
        out["confidence"] = _SEMGREP_CONFIDENCE.get(raw.get("confidence"), LIKELY)
        out["owasp"] = raw.get("owasp") or ""
    return out


def _file_tools(language: str, semgrep: bool) -> list[str]:
    """Per-file cross-check tools for a language. Semgrep, when installed,
    covers every language in one run and replaces ESLint and PHPCS; Bandit
    still runs on Python."""
    tools = ["Bandit"] if language == "python" else []
    if not semgrep:
        tools += {"javascript": ["ESLint"], "typescript": ["ESLint"],
                  "php": ["PHPCS"]}.get(language, [])
    return tools


def _run_baseline(filepath: str, language: str, tool: str | None = None
                  ) -> tuple[list[dict], str | None]:
    """Returns (normalised findings, error message if the tool is unavailable)."""
    from tools import bandit_runner, eslint_runner, phpcs_runner

    tool = tool or _BASELINE_FOR.get(language)
    runner = {"Bandit": bandit_runner, "ESLint": eslint_runner,
              "PHPCS": phpcs_runner}.get(tool or "")
    if runner is None:
        return [], None

    try:
        raw = runner.run(filepath)
    except Exception as exc:
        return [], f"{tool}: {exc}"

    if raw and isinstance(raw[0], dict) and raw[0].get("error"):
        return [], f"{tool}: {raw[0]['error']}"

    out = [n for n in (_norm_baseline(r, tool, filepath) for r in raw) if n]
    return out, None


def _relpath(path: str, roots: list[Path]) -> str:
    p = Path(path).resolve()
    for root in roots:
        try:
            return str(p.relative_to(root))
        except ValueError:
            continue
    return p.name


def _chunk_touches(chunk: dict, changed) -> bool:
    # A top-level chunk spans the file but owns only the lines outside its
    # functions: an edit inside a function body is not a top-level change.
    if chunk.get("lines") is not None and changed is not None:
        return not set(chunk["lines"]).isdisjoint(changed)
    return touches(chunk["start_line"], chunk["end_line"], changed)


def gather(paths: list[str], on_file=None, only: dict | None = None,
           include_tests: bool = False, index_all: bool = False) -> dict:
    """Collect the supported source files under `paths` and split them into
    function chunks — everything a scan does before calling a model. Shared
    with the cost estimator so both see exactly the same functions.

    `on_file(index, total, relpath)` is called before each file is chunked
    (progress reporting; it may raise to cancel).

    `only` (from core.diff.changed_lines) restricts the scan to changed code:
    files not in it are skipped, and of the rest only functions overlapping a
    changed line are kept.

    `all_chunks` in the result holds every function in the chunked files,
    selected or not (the call index for verification). With `index_all`, a
    diff scan also chunks the unchanged files for it: a changed function may
    call into code that did not change."""
    roots: list[Path] = []
    source_files: list[Path] = []
    skipped_total = tests_skipped = 0
    layouts = frameworks.layouts(paths, SKIP_DIRS)
    priority: set[str] = set()
    for raw_path, layout in zip(paths, layouts):
        p = Path(raw_path).resolve()
        roots.append(p if p.is_dir() else p.parent)
        files, skipped, tests = collect_source_files(str(p), include_tests)
        kept = [f for f in files if not layout.generated(f)]
        skipped += len(files) - len(kept)
        priority.update(str(f) for f in kept if layout.first(f))
        source_files.extend(kept)
        skipped_total += skipped
        tests_skipped += tests
    # De-duplicate while keeping order.
    seen: set[str] = set()
    source_files = [f for f in source_files
                    if not (str(f) in seen or seen.add(str(f)))]
    # Request-handling code first: it is what gets analysed if a long scan is
    # cancelled or the daily quota runs out. The sort keeps the rest in order.
    source_files.sort(key=lambda f: str(f) not in priority)
    files_in_scope = len(source_files)
    unchanged: list[Path] = []
    if only is not None:
        unchanged = [f for f in source_files if str(f.resolve()) not in only]
        source_files = [f for f in source_files if str(f.resolve()) in only]

    chunks: list[dict] = []
    all_chunks: list[dict] = []
    functions_in_changed_files = 0
    file_langs: dict[str, str] = {}
    parse_errors: list[str] = []
    for i, path in enumerate(source_files):
        rel = _relpath(str(path), roots)
        if on_file:
            on_file(i, len(source_files), rel)
        language = EXT_MAP[path.suffix.lower()]
        file_langs[str(path)] = language
        changed = only.get(str(path.resolve())) if only is not None else None
        try:
            extract = get_chunker(language)
            for c in extract(str(path)):
                functions_in_changed_files += 1
                c["language"] = language
                all_chunks.append(c)
                if only is not None and not _chunk_touches(c, changed):
                    continue
                chunks.append(c)
        except Exception as exc:
            parse_errors.append(f"{rel}: {exc}")

    if index_all:
        for path in unchanged:
            language = EXT_MAP[path.suffix.lower()]
            try:
                for c in get_chunker(language)(str(path)):
                    c["language"] = language
                    all_chunks.append(c)
            except Exception:                  # not scanned: no parse error to report
                pass

    chunks = coverage.in_risk_order(chunks, priority)
    framework_context.annotate(chunks, layouts, SKIP_DIRS)

    return {"roots": roots, "source_files": source_files, "skipped": skipped_total,
            "layouts": layouts,
            "tests_skipped": tests_skipped,
            "chunks": chunks, "all_chunks": all_chunks,
            "file_langs": file_langs, "parse_errors": parse_errors,
            "files_in_scope": files_in_scope,
            "functions_in_changed_files": functions_in_changed_files}


def scan(paths: list[str], opts: ScanOptions | None = None,
         state: ScanState | None = None) -> dict:
    """Scan files and/or directories. Returns a full result document."""
    opts = opts or ScanOptions()
    state = state or ScanState()
    backend, model = resolve_backend(opts.backend, opts.model)
    # A local model has no request quota; its own queue is the limit.
    limiter = None if backend == "ollama" else RateLimiter(opts.rpm)
    started = time.time()

    def check_cancel():
        if state.cancelled.is_set():
            raise Cancelled()

    # ── 1–2. Collect files and chunk them (local, fast) ───────────────────────
    state.phase = "collecting"

    def on_file(i: int, total: int, rel: str) -> None:
        check_cancel()
        state.phase, state.total, state.done, state.current = "chunking", total, i + 1, rel

    changes = None
    if opts.diff_base:
        changes = diff.changed_lines(paths, opts.diff_base)   # DiffError -> caller
    only = changes["lines"] if changes else None

    want_context = opts.verify and opts.call_context and opts.call_context_chars > 0
    g = gather(paths, on_file, only, opts.include_tests, index_all=want_context)
    roots, source_files, skipped_total = g["roots"], g["source_files"], g["skipped"]
    # Recorded in every result, so a comparison can tell "test findings
    # gone" apart from "tests not scanned".
    tests_meta = {"include_tests": opts.include_tests, "tests_skipped": g["tests_skipped"]}
    detected = frameworks.summary(g["layouts"])
    chunks, file_langs, parse_errors = g["chunks"], g["file_langs"], g["parse_errors"]

    scope = None
    if changes:
        # What a partial scan covered, so comparisons and reports can tell
        # "not scanned" apart from "fixed".
        scope = {
            "kind": "diff",
            "base": changes["base"],
            "base_sha": changes["base_sha"],
            "merge_base": changes["merge_base"],
            "files_in_scope": g["files_in_scope"],
            "files_changed": len(source_files),
            "functions_in_changed_files": g["functions_in_changed_files"],
            "functions_selected": len(chunks),
            "files": sorted({_relpath(str(f), roots) for f in source_files}),
            "functions": sorted({(_relpath(c["file"], roots), c["name"]) for c in chunks}),
        }

    # Files read by the secrets and dependency checks besides source code:
    # config files, lockfiles. A diff scan reads only the changed ones.
    def in_diff(p: Path) -> bool:
        if any(layout.generated(p) for layout in g["layouts"]):
            return False
        return only is None or str(p.resolve()) in only
    config_files = ([p for p in secrets.collect(paths, SKIP_DIRS, opts.include_tests)
                     if in_diff(p)] if opts.secrets else [])
    manifests = [p for p in deps.collect(paths, SKIP_DIRS) if in_diff(p)] if opts.deps else []

    if not source_files and not config_files and not manifests:
        if changes is not None:
            # Nothing changed is a clean, complete result for a diff scan.
            empty = _empty_result(backend, model, skipped_total, started, None)
            empty["meta"]["scope"] = scope
            empty["meta"].update(tests_meta)
            return empty
        if g["tests_skipped"]:
            message = (f"Only test files found ({g['tests_skipped']}); they are skipped "
                       "by default. Turn on “Include test files” (--include-tests) "
                       "to scan them.")
        else:
            message = "No supported source files found (Python, JavaScript, TypeScript, Vue, Svelte, PHP)."
        empty = _empty_result(backend, model, skipped_total, started, message)
        empty["meta"].update(tests_meta)
        return empty

    # ── 3. Baselines (subprocesses, run alongside) ────────────────────────────
    # Semgrep runs once over every source file; Bandit (and, without Semgrep,
    # ESLint / PHPCS) once per file.
    baseline_by_file: dict[str, list[dict]] = {}
    baseline_errors: dict[str, str] = {}
    if opts.baselines and source_files:
        from tools import semgrep_runner
        use_semgrep = semgrep_runner.available()
        jobs = [(str(p), file_langs[str(p)], tool) for p in source_files
                for tool in _file_tools(file_langs[str(p)], use_semgrep)
                # ESLint cannot parse a component without its own plugins.
                if not (tool == "ESLint" and components.is_component(p))]
        state.phase = "baselines"
        state.done, state.total = 0, len(jobs) + (1 if use_semgrep else 0)
        if not use_semgrep:
            baseline_errors["Semgrep"] = ("Semgrep is not installed (pip install semgrep), so "
                                          "JavaScript, TypeScript and PHP fall back to ESLint "
                                          "and PHPCS where those are installed.")
        with ThreadPoolExecutor(max_workers=min(4, opts.concurrency)) as pool:
            futures = {pool.submit(_run_baseline, path, lang, tool): (path, tool)
                       for path, lang, tool in jobs}
            if use_semgrep:
                futures[pool.submit(semgrep_runner.run_batch,
                                    [str(p) for p in source_files])] = ("", "Semgrep")
            for fut in as_completed(futures):
                path, tool = futures[fut]
                state.done += 1
                state.current = _relpath(path, roots) if path else "Semgrep"
                try:
                    found, err = fut.result()
                except Exception as exc:
                    found, err = ({} if tool == "Semgrep" else []), str(exc)
                if tool == "Semgrep":
                    for f, items in (found or {}).items():
                        normed = [n for n in (_norm_baseline(r, "Semgrep", f) for r in items) if n]
                        baseline_by_file.setdefault(f, []).extend(normed)
                elif found:
                    baseline_by_file.setdefault(path, []).extend(found)
                if err:
                    baseline_errors.setdefault(tool, err)

    # ── 3a. Framework templates and settings (local patterns) ─────────────────
    if opts.baselines:
        for path, hits in framework_rules.scan(g["layouts"], SKIP_DIRS,
                                               opts.include_tests).items():
            if in_diff(Path(path)):
                baseline_by_file.setdefault(path, []).extend(hits)

    # ── 3b. Hard-coded secrets (local, fast) ──────────────────────────────────
    secrets_meta = None
    found_secrets: dict[str, list[str]] = {}
    if opts.secrets:
        state.phase, state.current = "secrets", ""
        targets = source_files + config_files
        hits = secrets.scan_files(targets, paths)
        for f, items in hits.items():
            found_secrets[f] = [s["secret"] for s in items]
            for s in items:
                label = s["label"]
                if not label.startswith("Hard-coded"):
                    # "GitHub token" stays, "Private key" -> "private key"
                    if label.split()[0] in ("Private", "Password"):
                        label = label[0].lower() + label[1:]
                    label = f"Hard-coded {label}"
                baseline_by_file.setdefault(f, []).append({
                    "tool": "Secrets", "line": s["line"],
                    "label": label,
                    "severity": s["severity"], "message": s["message"], "rule": s["rule"],
                    "file": f, "confidence": s["confidence"],
                    # A secret backs a model finding on its own line only, and
                    # is masked wherever its line is shown.
                    "exact_line": True, "redact": [s["secret"]],
                })
        secrets_meta = {"files": len(targets),
                        "found": sum(len(v) for v in hits.values())}

    # ── 3c. Vulnerable dependencies (OSV; package names and versions only) ────
    deps_result = None
    if manifests:
        state.phase, state.current = "dependencies", ""
        deps_result = deps.check(manifests)

    # ── 3d. What the model will see (all of it, unless limited) ───────────────
    chunks, outside = coverage.in_folders(chunks, source_files, opts.folders)
    chunks, over_budget, billed_scans = coverage.within_budget(
        chunks, opts.max_calls, opts.verify,
        lambda c: opts.use_cache and cache.get(scan_cache_key(c, model)) is not None)
    calls_left = None if opts.max_calls is None else opts.max_calls - billed_scans
    unverified = 0                    # findings the call cap left unverified
    verify_failed = 0                 # findings whose verification call failed

    # ── 4. LLM analysis (concurrent) ──────────────────────────────────────────
    state.phase = "analyzing"
    state.done, state.total = 0, len(chunks)
    findings: list[dict] = []
    tokens_in = tokens_out = 0
    cache_hits = 0
    lock = threading.Lock()
    # Per-phase usage of billed model calls. Stored in the result so cost
    # estimates can calibrate against what scans with this model really used.
    usage = {phase: {"calls": 0, "tokens_in": 0, "tokens_out": 0, "prompt_chars": 0}
             for phase in ("scan", "verify")}

    def record(phase: str, in_tok: int, out_tok: int, prompt_chars: int) -> None:
        nonlocal tokens_in, tokens_out
        with lock:
            tokens_in += in_tok
            tokens_out += out_tok
            if in_tok:                      # failed calls report no usage
                u = usage[phase]
                u["calls"] += 1
                u["tokens_in"] += in_tok
                u["tokens_out"] += out_tok
                u["prompt_chars"] += prompt_chars

    def analyse_one(chunk: dict) -> tuple[list[dict], str | None] | None:
        """Returns (findings, error) for one function, or None if cancelled."""
        nonlocal cache_hits
        if state.cancelled.is_set():
            return None
        ckey = scan_cache_key(chunk, model)
        start = chunk["start_line"]
        if opts.use_cache:
            hit = cache.get(ckey)
            if hit is not None and isinstance(hit.get("findings"), list):
                with lock:
                    cache_hits += 1
                found = hit["findings"]
                # The key is the function's code, not where it sits: the same
                # function can move down the file. Lines are cached relative
                # to its first line (entries without the flag predate that).
                if hit.get("relative_lines"):
                    found = [{**f, "line_number": (f["line_number"] + start
                                                   if isinstance(f.get("line_number"), int)
                                                   else None)} for f in found]
                return found, None
        found, in_tok, out_tok, error = analyze_function(
            chunk, chunk["language"], backend, model, limiter)
        record("scan", in_tok, out_tok, len(build_scan_prompt(chunk, chunk["language"])))
        if opts.use_cache and error is None:
            cache.put(ckey, {"relative_lines": True, "findings": [
                {**f, "line_number": (f["line_number"] - start
                                      if isinstance(f.get("line_number"), int) else None)}
                for f in found]})
        return found, error

    api_errors: list[str] = []
    # Functions the model never judged. A CI run must not mistake "every call
    # failed" for "no vulnerabilities", so this is reported in meta.
    functions_failed = 0
    failed: list[dict] = []
    with ThreadPoolExecutor(max_workers=max(1, opts.concurrency)) as pool:
        futures = {pool.submit(analyse_one, c): c for c in chunks}
        for fut in as_completed(futures):
            chunk = futures[fut]
            state.done += 1
            state.current = f"{_relpath(chunk['file'], roots)} › {chunk['name']}()"
            try:
                outcome = fut.result()
            except Exception as exc:
                functions_failed += 1
                failed.append(chunk)
                api_errors.append(f"{chunk['name']}: {exc}")
                continue
            if outcome is None:
                continue
            found, error = outcome
            if error:
                functions_failed += 1
                failed.append(chunk)
                msg = error.lstrip("⚠ ")
                if msg not in api_errors:
                    api_errors.append(msg)
                continue
            for item in found:
                findings.append(_build_finding(item, chunk, roots))

    check_cancel()

    # ── 5. Corroborate with the rule-based scanners ───────────────────────────
    # A baseline hit inside a function backs the finding in that function whose
    # line is nearest to it, so with several findings per function a Bandit
    # subprocess warning corroborates the command injection, not the SQLi
    # three lines up. Ties go to every tied finding.
    # Lines each chunk owns, where that is not simply start..end (top-level
    # chunks). Keyed like findings are grouped: file, function, first line.
    owned = {(str(Path(c["file"]).resolve()), c["name"], c["start_line"]): set(c["lines"])
             for c in chunks if c.get("lines") is not None}

    def owns(f: dict, line: int) -> bool:
        lines = owned.get((f["abs_file"], f["function"], f["start_line"]))
        if lines is not None:
            return line in lines
        return f["start_line"] <= line <= f["end_line"]

    by_function: dict[tuple[str, str, int], list[dict]] = {}
    for f in findings:
        by_function.setdefault((f["abs_file"], f["function"], f["start_line"]), []).append(f)
    for (abs_file, _, _), group in by_function.items():
        for b in baseline_by_file.get(abs_file, []):
            if b["line"] is None or not owns(group[0], b["line"]):
                continue
            tag = f"{b['tool']} {b['rule']}".strip()
            if b.get("exact_line"):
                # A secret says nothing about an injection three lines away.
                targets = [f for f in group if f["line"] == b["line"]]
            else:
                best = min(abs(f["line"] - b["line"]) for f in group)
                targets = [f for f in group if abs(f["line"] - b["line"]) == best]
            if b["tool"] == "Framework" and b["confidence"] == UNCERTAIN:
                b["backs"] = bool(targets)      # the model's finding covers it
                continue
            for f in targets:
                if tag not in f["corroborated_by"]:
                    f["corroborated_by"].append(tag)
                    b["backs"] = True

    # ── 5b. False-positive marks and webscan-ignore comments ──────────────────
    suppress.apply({"findings": findings}, opts.suppressions)
    to_verify = [f for f in findings if not f.get("suppressed")]
    # Under a call cap, the most severe findings are verified first.
    to_verify.sort(key=lambda f: _SEVERITY_ORDER.get(f.get("severity"), 5))

    # ── 6. Verification pass ──────────────────────────────────────────────────
    if opts.verify and to_verify:
        state.phase = "verifying"
        state.done, state.total = 0, len(to_verify)

        graph = None
        chunk_of: dict[tuple, dict] = {}
        if want_context:
            graph = callgraph.CallGraph(g["all_chunks"])
            chunk_of = {(str(Path(c["file"]).resolve()), c["name"], c["start_line"]): c
                        for c in chunks}
        setup_of = {(str(Path(c["file"]).resolve()), c["name"], c["start_line"]): c["setup"]
                    for c in chunks if c.get("setup")}

        def related(f: dict) -> tuple[str, list[dict]]:
            chunk = chunk_of.get((f["abs_file"], f["function"], f["start_line"]))
            if chunk is None:
                return "", []
            return callgraph.context_for(graph, chunk, f["line"],
                                         lambda p: _relpath(p, roots),
                                         opts.call_context_chars)

        def verify_one(f: dict):
            nonlocal cache_hits, calls_left, unverified, verify_failed
            if state.cancelled.is_set():
                return
            context, used = related(f)
            setup = setup_of.get((f["abs_file"], f["function"], f["start_line"]), "")
            # Keyed per claim: one function can now carry several findings.
            # The related code is part of the prompt, so it is part of the key.
            vkey = cache.key_for(
                f"{f['code']}\n--\n{f.get('vuln_type')}\n{f['line'] - f['start_line']}"
                f"\n--\n{context}" + (f"\n--\n{setup}" if setup else ""), model, "verify")
            if opts.use_cache:
                hit = cache.get(vkey)
                if hit is not None:
                    with lock:
                        cache_hits += 1
                    verifier.apply_verdict(f, hit, bool(f["corroborated_by"]), used)
                    return
            if calls_left is not None:
                with lock:
                    allowed = calls_left > 0
                    calls_left -= allowed
                    unverified += not allowed
                if not allowed:
                    f["confidence"] = CONFIRMED if f["corroborated_by"] else UNCERTAIN
                    return
            verdict, in_tok, out_tok = verifier.verify_finding(
                f, f["code"], f["language"], backend, model, limiter, context, setup)
            record("verify", in_tok, out_tok,
                   len(verifier.build_prompt(f, f["code"], f["language"], context, setup)))
            if verdict.get("error"):
                msg = "Verification: " + verdict["error"].lstrip("⚠ ")
                with lock:
                    verify_failed += 1
                    if msg not in api_errors:
                        api_errors.append(msg)
            if opts.use_cache and verdict.get("exploitable") is not None:
                cache.put(vkey, verdict)
            verifier.apply_verdict(f, verdict, bool(f["corroborated_by"]), used)

        with ThreadPoolExecutor(max_workers=max(1, opts.concurrency)) as pool:
            futures = {pool.submit(verify_one, f): f for f in to_verify}
            for fut in as_completed(futures):
                state.done += 1
                f = futures[fut]
                state.current = f"{f['file']} › {f['function']}()"
                try:
                    fut.result()
                except Exception as exc:
                    f["confidence"] = UNCERTAIN
                    verify_failed += 1
                    api_errors.append(f"Verification: {exc}")
    else:
        for f in findings:
            f["confidence"] = CONFIRMED if f["corroborated_by"] else UNCERTAIN

    # ── 7. Baseline-only findings (what the LLM missed) ───────────────────────
    covered: set[tuple[str, int]] = set()
    for f in findings:
        for b in baseline_by_file.get(f["abs_file"], []):
            if (b["line"] is not None and not b.get("exact_line")
                    and f.get("source") == "webscan" and owns(f, b["line"])):
                covered.add((f["abs_file"], b["line"]))

    for abs_file, items in baseline_by_file.items():
        changed = only.get(str(Path(abs_file).resolve())) if only is not None else None
        # Several rules on one line (Semgrep often fires two or three, Bandit
        # and Semgrep agree) make one finding, not one per rule.
        by_line: dict[int, list[dict]] = {}
        for b in items:
            if b["line"] is None or b.get("backs"):
                continue
            if not b.get("exact_line") and (abs_file, b["line"]) in covered:
                continue
            # A diff scan reports rule-based hits on changed lines only.
            if only is not None and changed is not None and b["line"] not in changed:
                continue
            by_line.setdefault(b["line"], []).append(b)
        for line, group in sorted(by_line.items()):
            findings.append(_baseline_finding(abs_file, line, group, roots,
                                              file_langs.get(abs_file, "")))

    # ── 8. Vulnerable dependencies ────────────────────────────────────────────
    deps_meta = None
    if deps_result is not None:
        vulnerable = 0
        for d in deps_result["findings"]:
            changed = only.get(str(Path(d["file"]).resolve())) if only is not None else None
            if only is not None and changed is not None and d["line"] not in changed:
                continue
            findings.append(_dependency_finding(d, roots))
            vulnerable += 1
        deps_meta = {"manifests": deps_result["manifests"], "packages": deps_result["packages"],
                     "vulnerable": vulnerable,
                     "unpinned": [_relpath(p, roots) for p in deps_result["unpinned"]],
                     "error": deps_result["error"]}
        parse_errors += deps_result["parse_errors"]

    # Secrets found in a file are masked in everything shown from it, the
    # model's findings included: results are stored and exported. (A patch
    # keeps its exact text, which applying it needs.)
    for f in findings:
        hidden = found_secrets.get(f.get("abs_file", ""))
        if hidden:
            for key in ("code", "line_text", "description", "fix"):
                if f.get(key):
                    f[key] = _mask(f[key], hidden)

    findings.sort(key=lambda f: (
        verifier.confidence_rank(f.get("confidence", UNCERTAIN)),
        _SEVERITY_ORDER.get(f.get("severity"), 5),
        f["file"],
        f.get("start_line") or 0,
    ))

    state.phase = "done"
    duration = time.time() - started

    stats = _stats(findings, chunks, source_files)
    limited = None
    if outside or over_budget or failed or unverified:
        missed = outside + over_budget + failed
        limited = {
            "functions_total": len(chunks) + len(outside) + len(over_budget),
            "outside_folders": len(outside),
            "over_budget": len(over_budget),
            "failed": len(failed),
            "unverified": unverified,
            "max_calls": opts.max_calls,
            "folders": opts.folders,
            "files": sorted({_relpath(c["file"], roots) for c in missed}),
            # So a comparison does not report unanalysed code as fixed. A
            # top-level chunk spans its file, so it has no line range here.
            "functions": [[_relpath(c["file"], roots), c["name"],
                           None if c.get("lines") is not None else c["start_line"],
                           None if c.get("lines") is not None else c["end_line"]]
                          for c in missed],
        }
    # Second application covers the rule-based-only findings added above and
    # recomputes stats so suppressed findings are not counted as actionable.
    suppress.apply({"findings": findings, "stats": stats}, opts.suppressions)

    return {
        "findings": findings,
        "stats": stats,
        "meta": {
            "backend": backend,
            "model": model,
            "verified": opts.verify,
            "call_context": want_context,
            "baselines": opts.baselines,
            "secrets": secrets_meta,
            "deps": deps_meta,
            "files_scanned": len(source_files),
            "frameworks": detected,
            "coverage": limited,
            "files_skipped": skipped_total,
            **tests_meta,
            "functions_analysed": len(chunks),
            "functions_failed": functions_failed,
            "verifications_failed": verify_failed,
            "parse_failures": len(parse_errors),
            "duration_seconds": round(duration, 1),
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "tokens_total": tokens_in + tokens_out,
            "cache_hits": cache_hits,
            "usage": usage,
            "scope": scope,
            "findings_raw": sum(1 for f in findings if f.get("source") == "webscan"),
            "concurrency": opts.concurrency,
            "scanned_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        },
        "problems": {
            "parse_errors": parse_errors,
            "api_errors": api_errors[:5],
            "baseline_errors": baseline_errors,
            "deps_error": (deps_meta or {}).get("error"),
        },
    }


def _build_finding(result: dict, chunk: dict, roots: list[Path]) -> dict:
    rel = _relpath(chunk["file"], roots)
    severity = result.get("severity") or "Medium"
    if severity not in ("High", "Medium", "Low"):
        severity = "Medium"
    line = result.get("line_number")
    if not isinstance(line, int) or not (chunk["start_line"] <= line <= chunk["end_line"]):
        line = chunk["start_line"]
    # Built against the file as it is now (uploads are still on disk here).
    patch = patches.build(result.get("patch"), chunk["file"], rel, chunk["start_line"],
                          chunk["end_line"], near=line,
                          numbered=chunk.get("kind") == "top-level")
    return {
        "id": _finding_id(rel, chunk["name"], chunk["start_line"],
                          f"{result.get('vuln_type')}:{line}"),
        "source": "webscan",
        "file": rel,
        "abs_file": str(Path(chunk["file"]).resolve()),
        "language": chunk["language"],
        "function": chunk["name"],
        "start_line": chunk["start_line"],
        "end_line": chunk["end_line"],
        "line": line,
        "severity": severity,
        "vuln_type": result.get("vuln_type") or "Unspecified",
        "owasp": result.get("owasp_category") or "",
        "description": result.get("description") or "",
        "fix": result.get("fix") or "",
        "patch": patch,
        "code": chunk["code"],
        "confidence": UNCERTAIN,
        "corroborated_by": [],
        "verification": None,
        "entry_point": bool(chunk.get("is_route")),
    }


_CONF_RANK = {CONFIRMED: 0, LIKELY: 1, UNCERTAIN: 2}


def _mask(text: str, secrets_: list[str]) -> str:
    for s in secrets_:
        if s and not s.startswith("-----BEGIN"):
            text = text.replace(s, secrets.redact(s))
    return text


def _baseline_finding(abs_file: str, line: int, group: list[dict], roots: list[Path],
                      language: str) -> dict:
    """One finding for the rule-based hits on one line, led by the most
    severe (then most confident) of them."""
    group = sorted(group, key=lambda b: (_SEVERITY_ORDER.get(b["severity"], 5),
                                         _CONF_RANK.get(b.get("confidence"), 3)))
    lead = group[0]
    rel = _relpath(abs_file, roots)
    hidden = [s for b in group for s in b.get("redact", [])]
    tags = []
    for b in group:
        tag = f"{b['tool']} {b['rule']}".strip()
        if tag not in tags:
            tags.append(tag)
    description = lead["message"]
    others = [b for b in group[1:] if b["message"] and b["message"] != lead["message"]]
    if others:
        description += " Also flagged here: " + "; ".join(
            f"{b['label']} ({b['tool']})" for b in others[:3]) + "."
    finding = {
        "id": _finding_id(rel, "-", line, lead["label"]),
        "source": lead["tool"].lower(),
        "file": rel,
        "abs_file": abs_file,
        "language": language,
        "function": "",
        "start_line": line,
        "end_line": line,
        "line": line,
        "severity": lead["severity"],
        "vuln_type": lead["label"],
        "owasp": lead.get("owasp", ""),
        "description": _mask(description, hidden),
        "fix": "",
        "patch": None,
        "code": _mask(_read_snippet(abs_file, line), hidden),
        # Lets a false-positive mark follow this line if it moves.
        "line_text": _mask(_read_snippet(abs_file, line, context=0).strip(), hidden),
        "confidence": min((b.get("confidence", CONFIRMED) for b in group),
                          key=lambda c: _CONF_RANK.get(c, 3)),
        "corroborated_by": tags,
        "verification": None,
        "entry_point": False,
    }
    finding["fix"] = lead.get("fix", "")
    if lead["tool"] == "Secrets":
        finding["rule"] = lead["rule"]
        finding["fix"] = ("Revoke and rotate this credential, then load it from an "
                          "environment variable or a secret manager instead of the file.")
    return finding


def _dependency_finding(d: dict, roots: list[Path]) -> dict:
    abs_file = str(Path(d["file"]).resolve())
    rel = _relpath(abs_file, roots)
    advisories = d["advisories"]
    n = len(advisories)
    listed = "; ".join(f"{a['id']} ({a['severity']}): {a['summary'] or 'no summary'}"
                       for a in advisories[:5])
    more = f"; and {n - 5} more" if n > 5 else ""
    note = f", {d['note']}" if d.get("note") else ""
    description = (f"{d['name']} {d['version']} ({d['ecosystem']}{note}) has {n} known "
                   f"vulnerabilit{'y' if n == 1 else 'ies'}: {listed}{more}.")
    if d.get("fixed_in"):
        fix = f"Upgrade {d['name']} to {d['fixed_in']} or later, which fixes all of them."
    else:
        fix = (f"No released version of {d['name']} fixes all of these yet; see the "
               "advisories for workarounds, or replace the package.")
    return {
        "id": _finding_id(rel, "-", 0, f"dep:{d['ecosystem']}:{d['name']}"),
        "source": "osv",
        "file": rel,
        "abs_file": abs_file,
        "language": "",
        "function": "",
        "start_line": d["line"],
        "end_line": d["line"],
        "line": d["line"],
        "severity": d["severity"],
        "vuln_type": f"Vulnerable dependency: {d['name']}",
        "owasp": "A06:2021 – Vulnerable and Outdated Components",
        "description": description,
        "fix": fix,
        "patch": None,
        "code": _read_snippet(abs_file, d["line"], context=2),
        # The package, not its line or version: a mark survives an upgrade
        # that is still vulnerable only if the reviewer marks it again.
        "line_text": f"{d['name']}@{d['version']}",
        # A known advisory, but whether this code reaches the vulnerable
        # part of the package is not checked.
        "confidence": LIKELY,
        "corroborated_by": ["OSV"],
        "verification": None,
        "entry_point": False,
        "rule": advisories[0]["id"],
        "package": {"ecosystem": d["ecosystem"], "name": d["name"], "version": d["version"],
                    "fixed_in": d.get("fixed_in"), "note": d.get("note") or ""},
        "advisories": advisories,
    }


def _read_snippet(path: str, line: int, context: int = 4) -> str:
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return ""
    lo = max(0, line - 1 - context)
    hi = min(len(lines), line + context)
    return "\n".join(lines[lo:hi])


def _stats(findings: list[dict], chunks: list[dict], files: list[Path]) -> dict:
    actionable = [f for f in findings if f.get("confidence") != DISMISSED]
    by_sev = {"High": 0, "Medium": 0, "Low": 0}
    for f in actionable:
        if f.get("severity") in by_sev:
            by_sev[f["severity"]] += 1
    by_conf = {CONFIRMED: 0, LIKELY: 0, UNCERTAIN: 0, DISMISSED: 0}
    for f in findings:
        by_conf[f.get("confidence", UNCERTAIN)] = by_conf.get(
            f.get("confidence", UNCERTAIN), 0) + 1
    return {
        "total": len(findings),
        "actionable": len(actionable),
        "dismissed": by_conf.get(DISMISSED, 0),
        "by_severity": by_sev,
        "by_confidence": by_conf,
        "files": len(files),
        "functions": len(chunks),
    }


def _empty_result(backend: str, model: str, skipped: int, started: float,
                  message: str) -> dict:
    return {
        "findings": [],
        "stats": {"total": 0, "actionable": 0, "dismissed": 0,
                  "by_severity": {"High": 0, "Medium": 0, "Low": 0},
                  "by_confidence": {}, "files": 0, "functions": 0},
        "meta": {
            "backend": backend, "model": model, "files_scanned": 0,
            "files_skipped": skipped, "functions_analysed": 0,
            "duration_seconds": round(time.time() - started, 1),
            "tokens_in": 0, "tokens_out": 0, "tokens_total": 0,
            "cache_hits": 0, "scanned_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        },
        "problems": {"parse_errors": [], "api_errors": [message] if message else [],
                     "baseline_errors": {}},
    }
