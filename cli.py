#!/usr/bin/env python3
"""WEBSCAN command line.

    python cli.py scan src/                       # text report
    python cli.py scan . -o webscan.sarif         # + SARIF for code scanning
    python cli.py scan . --fail-on medium         # CI gate
    python cli.py scan . -o fixes.patch           # suggested fixes, for git apply
    python cli.py scan . --backend ollama         # local model: no code leaves the machine
    python cli.py estimate src/                   # cost before scanning

Exit codes (scan):
    0  no actionable findings at or above --fail-on
    1  findings at or above --fail-on
    2  error, or an incomplete scan (some functions could not be analysed)
       unless --allow-incomplete
"""
import argparse
import json
import os
import signal
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from core import __version__  # noqa: E402

# Output formats, chosen by `-o FORMAT:PATH` or the file extension.
_EXT_FORMAT = {".sarif": "sarif", ".json": "json", ".md": "markdown",
               ".markdown": "markdown", ".pdf": "pdf", ".txt": "text",
               ".patch": "patch", ".diff": "patch"}
FORMATS = ("text", "json", "sarif", "markdown", "patch", "pdf")


def _parse_output(spec: str) -> tuple[str, str]:
    fmt, sep, path = spec.partition(":")
    if sep and fmt in FORMATS and path:
        return fmt, path
    ext = Path(spec).suffix.lower()
    if ext not in _EXT_FORMAT:
        raise argparse.ArgumentTypeError(
            f"can't tell the format of {spec!r}: use a .sarif/.json/.md/.patch/.pdf/.txt "
            f"extension or FORMAT:PATH, e.g. markdown:$GITHUB_STEP_SUMMARY")
    return _EXT_FORMAT[ext], spec


def _err(msg: str) -> None:
    print(f"webscan: {msg}", file=sys.stderr)


# ── Progress ───────────────────────────────────────────────────────────────────

class Progress:
    """Live progress on stderr: an updating line on a terminal, one line per
    phase in CI logs (where carriage returns just make noise)."""

    def __init__(self, state, quiet: bool):
        self.state, self.quiet = state, quiet
        self.tty = sys.stderr.isatty()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self):
        if not self.quiet:
            self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=2)
        if self.tty and not self.quiet:
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()

    def _run(self):
        last_phase = None
        while not self._stop.wait(0.4):
            s = self.state.snapshot()
            if self.tty:
                count = f"{s['done']}/{s['total']}" if s["total"] else ""
                line = f"  {s['phase']:<10} {count:>9}  {s['current']}"[:118]
                sys.stderr.write("\r\033[K" + line)
                sys.stderr.flush()
            elif s["phase"] != last_phase:
                print(f"webscan: {s['phase']}…", file=sys.stderr, flush=True)
            last_phase = s["phase"]


# ── Commands ───────────────────────────────────────────────────────────────────

def cmd_scan(args) -> int:
    from core import history, suppress
    from core.diff import DiffError
    from core.scanner import Cancelled, ScanOptions, ScanState, scan
    from report import formats

    paths = [str(Path(p).resolve()) for p in args.paths]
    for p in paths:
        if not Path(p).exists():
            _err(f"path not found: {p}")
            return 2
    target = args.target or (paths[0] if len(paths) == 1 else ", ".join(paths))

    opts = ScanOptions(verify=not args.no_verify, baselines=not args.no_baselines,
                       use_cache=not args.no_cache, backend=args.backend, model=args.model,
                       diff_base=args.diff, include_tests=args.include_tests)
    if args.no_call_context:
        opts.call_context = False
    if args.no_secrets:
        opts.secrets = False
    if args.no_deps:
        opts.deps = False
    if args.concurrency:
        opts.concurrency = args.concurrency
    if args.rpm:
        opts.rpm = args.rpm
    if not args.no_history:
        # False-positive marks made in the web UI for this target apply here too.
        opts.suppressions = suppress.for_target(target)

    state = ScanState()

    # First Ctrl-C cancels cleanly: queued functions are skipped instead of
    # each still being sent to the model. A second Ctrl-C exits immediately.
    def on_sigint(signum, frame):
        if state.cancelled.is_set():
            signal.default_int_handler(signum, frame)
        state.cancelled.set()
        print("\nwebscan: cancelling (Ctrl-C again to force)…", file=sys.stderr)

    previous = signal.signal(signal.SIGINT, on_sigint)
    try:
        with Progress(state, args.quiet):
            result = scan(paths, opts, state)
    except Cancelled:
        _err("scan cancelled")
        return 130
    except DiffError as exc:
        _err(f"--diff {args.diff}: {exc}")
        return 2
    finally:
        signal.signal(signal.SIGINT, previous)

    if not args.no_history and _scanned_anything(result.get("meta", {})):
        import uuid
        sid = uuid.uuid4().hex[:12]
        meta = result["meta"]
        history.create(sid, target, meta.get("backend"), meta.get("model"),
                       {"verify": opts.verify, "baselines": opts.baselines,
                        "cache": opts.use_cache, "concurrency": opts.concurrency,
                        "include_tests": opts.include_tests, "source": "cli"}, [])
        history.finish(sid, result)

    findings = formats.select(result, args.min_confidence, args.include_dismissed,
                              include_suppressed=False)
    sarif_findings = formats.select(result, args.min_confidence, args.include_dismissed,
                                    include_suppressed=True)

    def render(fmt: str) -> str | bytes:
        if fmt == "text":
            return formats.to_text(result, findings, color=False, verbose=args.verbose,
                                   root=args.repo_root)
        if fmt == "json":
            return json.dumps({"target": target, **result}, indent=2, ensure_ascii=False)
        if fmt == "sarif":
            # Suppressed findings are included with a `suppressions` entry, as
            # SARIF intends, so code scanning shows them as dismissed.
            return json.dumps(formats.to_sarif(result, sarif_findings, args.repo_root), indent=2)
        if fmt == "markdown":
            return formats.to_markdown(result, findings, args.fail_on, repo_root=args.repo_root)
        if fmt == "patch":
            return formats.to_patch(findings, args.repo_root)
        raise ValueError(fmt)

    for fmt, path in args.output or []:
        try:
            if fmt == "pdf":
                from report.report_generator import generate_scan_report
                generate_scan_report(result, path, target=target,
                                     include_dismissed=args.include_dismissed)
            else:
                Path(path).write_text(render(fmt), encoding="utf-8")
            if not args.quiet:
                print(f"webscan: wrote {fmt} to {path}", file=sys.stderr)
        except OSError as exc:
            _err(f"could not write {path}: {exc}")
            return 2

    if args.format == "text":
        sys.stdout.write(formats.to_text(result, findings, color=_color(args),
                                         verbose=args.verbose, root=args.repo_root))
    elif args.format == "patch":
        sys.stdout.write(render("patch"))   # exactly the patch: pipe it to git apply
    elif args.format != "none":
        sys.stdout.write(render(args.format))
        sys.stdout.write("\n")

    meta = result.get("meta", {})
    if meta.get("scope") and not meta.get("functions_analysed"):
        # Diff scan with nothing changed (or no changed function): clean pass.
        return 0
    if not _scanned_anything(meta):
        _err("; ".join(result.get("problems", {}).get("api_errors", []))
             or "no supported source files found")
        return 2
    if meta.get("functions_failed") and not args.allow_incomplete:
        _err(f"{meta['functions_failed']} of {meta.get('functions_analysed')} functions "
             "could not be analysed — failing because the scan is incomplete "
             "(pass --allow-incomplete to accept partial results)")
        return 2
    return 1 if formats.at_or_above(findings, args.fail_on) else 0


def _scanned_anything(meta: dict) -> bool:
    """Source files, or config files / lockfiles for the secrets and
    dependency checks."""
    return bool(meta.get("files_scanned") or (meta.get("secrets") or {}).get("files")
                or (meta.get("deps") or {}).get("manifests"))


def cmd_estimate(args) -> int:
    from core.estimate import estimate
    from core.scanner import ScanOptions

    from core.diff import DiffError

    defaults = ScanOptions()
    try:
        est = estimate([str(Path(p).resolve()) for p in args.paths],
                       verify=not args.no_verify, use_cache=not args.no_cache,
                       concurrency=args.concurrency or defaults.concurrency,
                       rpm=args.rpm or defaults.rpm, diff_base=args.diff,
                       include_tests=args.include_tests)
    except DiffError as exc:
        _err(f"--diff {args.diff}: {exc}")
        return 2
    if args.format == "json":
        print(json.dumps(est, indent=2))
        return 0
    if est.get("diff"):
        d = est["diff"]
        print(f"Changed since {d['base']}: {est['functions']} of "
              f"{d['functions_in_changed_files']} functions in {est['files']} changed files")
        if not est["functions"]:
            print("Nothing to scan.")
            return 0
    else:
        skipped = [f"{est['files_skipped']} skipped"] if est["files_skipped"] else []
        if est.get("tests_skipped"):
            skipped.append(f"{est['tests_skipped']} test files skipped; --include-tests to scan")
        print(f"{est['functions']} functions in {est['files']} files"
              + (f" ({', '.join(skipped)})" if skipped else ""))
    if not est["backends"]:
        _err("no model has an API key configured")
        return 2
    print(f"\n  {'model':<26} {'calls':>7} {'tokens':>9} {'cost':>9} {'time':>8}")
    for b in est["backends"]:
        calls = b["scan_calls"] + b["verify_calls"]
        c = b["cost_usd"]
        cost = ("-" if c is None else "$0" if c == 0
                else "<$0.01" if c < 0.01 else f"${c:.3f}")
        secs = b["seconds"]
        t = f"{secs}s" if secs < 90 else f"{round(secs / 60)}m"
        note = "" if b["calibrated_from"] else "  (rough: no past scans)"
        print(f"  {b['model']:<26} {calls:>7} {b['tokens_total']:>9,} {cost:>9} {t:>8}{note}")
    print("\nCached functions are free. Free-tier keys are not billed. "
          "Override prices with WEBSCAN_PRICE_<BACKEND>=\"in,out\".")
    return 0


def _color(args) -> bool:
    if args.no_color or os.getenv("NO_COLOR"):
        return False
    return sys.stdout.isatty()


# ── Argument parsing ───────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="webscan", description="LLM-powered vulnerability scanner for "
                                    "Python, JavaScript, TypeScript and PHP.")
    p.add_argument("--version", action="version", version=f"webscan {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp):
        sp.add_argument("paths", nargs="+", help="files or directories to scan")
        sp.add_argument("--diff", metavar="REF",
                        help="only functions changed since this git branch, tag or "
                             "commit (merge-base to working tree, uncommitted edits "
                             "included), e.g. --diff main")
        sp.add_argument("--no-verify", action="store_true",
                        help="skip the second-pass exploitability check")
        sp.add_argument("--no-cache", action="store_true", help="ignore cached results")
        sp.add_argument("--include-tests", action="store_true",
                        help="also scan test files (test_*.py, *.test.ts, *Test.php, "
                             "tests/ and __tests__/ folders...), skipped by default")
        sp.add_argument("--concurrency", type=int, help="parallel model calls (default 6)")
        sp.add_argument("--rpm", type=int, help="request budget per minute (default 30)")

    s = sub.add_parser("scan", help="scan code and report findings")
    common(s)
    s.add_argument("--backend", choices=("gemini", "groq", "deepseek", "ollama"),
                   help="model provider (default: LLM_BACKEND from .env); ollama runs "
                        "a local model, so no code leaves this machine")
    s.add_argument("--model", help="model name override")
    s.add_argument("--no-baselines", action="store_true",
                   help="skip the Semgrep/Bandit cross-check")
    s.add_argument("--no-secrets", action="store_true",
                   help="skip the hard-coded secrets check")
    s.add_argument("--no-deps", action="store_true",
                   help="skip the vulnerable-dependency check (it sends package names "
                        "and versions, never code, to api.osv.dev)")
    s.add_argument("--no-call-context", action="store_true",
                   help="verify each finding without showing the model the project "
                        "functions it calls and is called from")
    s.add_argument("-f", "--format", choices=FORMATS[:-1] + ("none",), default="text",
                   help="what to print on stdout (default: text)")
    s.add_argument("-o", "--output", action="append", type=_parse_output, metavar="[FORMAT:]PATH",
                   help="also write a report; format from the extension "
                        "(.sarif .json .md .patch .pdf .txt) or FORMAT:PATH. Repeatable.")
    s.add_argument("--fail-on", choices=("high", "medium", "low", "none"), default="high",
                   help="exit 1 if any finding is at least this severe (default: high)")
    s.add_argument("--min-confidence", choices=("confirmed", "likely", "uncertain"),
                   default="uncertain",
                   help="drop findings below this confidence (default: keep all "
                        "but dismissed)")
    s.add_argument("--include-dismissed", action="store_true",
                   help="also report findings the verification pass dismissed")
    s.add_argument("--allow-incomplete", action="store_true",
                   help="don't fail when some functions could not be analysed")
    s.add_argument("--repo-root", default=".",
                   help="paths in SARIF are made relative to this (default: cwd)")
    s.add_argument("--target", help="name for this target in scan history "
                                    "(default: the scanned path)")
    s.add_argument("--no-history", action="store_true",
                   help="don't save the scan to history or apply false-positive marks")
    s.add_argument("-v", "--verbose", action="store_true",
                   help="include descriptions and fixes in the text report")
    s.add_argument("-q", "--quiet", action="store_true", help="no progress output")
    s.add_argument("--no-color", action="store_true")
    s.set_defaults(func=cmd_scan)

    e = sub.add_parser("estimate", help="estimate cost and time without scanning")
    common(e)
    e.add_argument("-f", "--format", choices=("text", "json"), default="text")
    e.set_defaults(func=cmd_estimate)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        _err("interrupted")
        return 130
    except Exception as exc:                            # noqa: BLE001
        _err(f"error: {exc}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
