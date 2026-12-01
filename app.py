"""WEBSCAN — LLM-powered vulnerability scanner (web interface).

Scans are run as background jobs so the browser can poll live progress instead
of blocking on a multi-minute request. Only *running* scans live in memory;
every scan is recorded in SQLite (core.history) as it starts and finishes, so
results survive a restart and past scans can be reopened.
"""
import io
import json
import os
import re
import shutil
import sys
import threading
import time
import uuid
import zipfile
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, jsonify, render_template, request, send_file
from werkzeug.utils import secure_filename

sys.path.insert(0, str(Path(__file__).parent))

from core import cache, history, intake, patches, suppress
from core.compare import compare as compare_scans
from core.diff import DiffError, changed_lines
from core.estimate import estimate as estimate_cost
from core.llm_analyzer import available_backends, resolve_backend
from core.scanner import Cancelled, ScanOptions, ScanState, scan
from report.report_generator import generate_scan_report

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("WEBSCAN_MAX_UPLOAD_MB", "64")) * 1024 * 1024

BASE_DIR = Path(__file__).parent
WORK_DIR = BASE_DIR / "uploads"
WORK_DIR.mkdir(exist_ok=True)

ARCHIVE_EXTS = {".zip"}
# A folder upload is one form part per file; Werkzeug's default stops at 1,000.
app.config["MAX_FORM_PARTS"] = intake.MAX_FILES + 100

_JOB_ID_RE = re.compile(r"^[0-9a-f]{12}$")

# Scans currently running in this process: id -> {"state", "workdir"}.
_live: dict[str, dict] = {}
_live_lock = threading.Lock()


# ── Job registry ───────────────────────────────────────────────────────────────

def _live_job(job_id: str) -> dict | None:
    with _live_lock:
        return _live.get(job_id)


def _remove_workdir(workdir: str | None) -> None:
    """Uploaded sources are only needed while scanning — the result keeps the
    code snippets it shows — so they are deleted as soon as a scan ends."""
    if workdir and Path(workdir).resolve().is_relative_to(WORK_DIR.resolve()):
        shutil.rmtree(workdir, ignore_errors=True)


def _startup_cleanup() -> None:
    """Nothing can be running in a fresh process: mark scans cut off by the
    last shutdown as interrupted and drop their orphaned upload folders."""
    stale = history.mark_interrupted()
    if stale:
        print(f"  {stale} scan(s) from the previous run were interrupted.")
    for d in WORK_DIR.iterdir():
        if d.is_dir() and _JOB_ID_RE.match(d.name):
            shutil.rmtree(d, ignore_errors=True)


# ── Upload handling ────────────────────────────────────────────────────────────

class UploadTooLarge(ValueError):
    pass


def _check_limits(files: int, size: int) -> None:
    if files > intake.MAX_FILES:
        raise UploadTooLarge(f"More than {intake.MAX_FILES} files to scan. Upload part of "
                             "the project, or raise WEBSCAN_MAX_FILES.")
    if size > intake.MAX_UNPACKED_BYTES:
        raise UploadTooLarge(f"The zip unpacks to more than "
                             f"{intake.MAX_UNPACKED_BYTES // (1024 * 1024)} MB of files to "
                             "scan. Raise WEBSCAN_MAX_UNPACKED_MB if that is expected.")


def _safe_extract(zip_path: Path, dest: Path) -> int:
    """Extract the files worth scanning, refusing entries that escape the
    destination (zip slip) and archives that unpack to an absurd size."""
    dest = dest.resolve()
    with zipfile.ZipFile(zip_path) as zf:
        members = [m for m in zf.infolist() if not m.is_dir()]
        names = [m.filename for m in members]
        root = intake.skipped_root(names)
        generated = intake.project_rules(names, root)
        wanted = []
        size = 0
        for member in members:
            name = member.filename
            if name.startswith("/") or ".." in Path(name).parts:
                continue
            parts = intake.parts_of(name)[1 if root else 0:]
            if generated(parts) or intake.skip_reason(parts, member.file_size):
                continue
            target = dest.joinpath(*parts).resolve()
            if not target.is_relative_to(dest):
                continue
            wanted.append((member, target))
            size += member.file_size
            # Checked before anything is written. zipfile never reads past
            # the declared size, so a lying header cannot get around this.
            _check_limits(len(wanted), size)
        for member, target in wanted:
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out, length=1024 * 64)
    return len(wanted)


def _stage_uploads(files, workdir: Path) -> tuple[list[str], str, list[str]]:
    """Save uploaded files into workdir. Returns (paths, label, rejected)."""
    src_dir = workdir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    rejected: list[str] = []
    saved = 0
    # What the upload was, for a stable label: a folder name, a zip name, or
    # loose files. Re-uploading the same folder then gets the same target,
    # which is what lets scans of it be compared over time.
    sources: set[str] = set()
    names = [f.filename for f in files if f and f.filename]
    root = intake.skipped_root(names)
    generated = intake.project_rules(names, root)

    for f in files:
        if not f or not f.filename:
            continue
        # Preserve directory structure when the browser sends a folder.
        rel = Path(f.filename.replace("\\", "/"))
        parts = intake.parts_of(f.filename)
        if not parts:
            continue
        suffix = rel.suffix.lower()

        if suffix in ARCHIVE_EXTS:
            tmp_zip = workdir / secure_filename(rel.name)
            f.save(str(tmp_zip))
            try:
                count = _safe_extract(tmp_zip, src_dir)
                saved += count
                if count:
                    sources.add(rel.name)
                if count == 0:
                    rejected.append(f"{rel.name} (no supported source files inside)")
            except zipfile.BadZipFile:
                rejected.append(f"{rel.name} (not a valid zip)")
            finally:
                tmp_zip.unlink(missing_ok=True)
            continue

        inside = parts[1 if root else 0:]
        # Size 0: an oversized file that got this far is skipped by the scanner.
        if generated(inside) or intake.skip_reason(inside, 0):
            rejected.append(rel.name)
            continue

        target = src_dir.joinpath(*inside)
        target = target.resolve()
        if not target.is_relative_to(src_dir.resolve()):
            rejected.append(rel.name)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        f.save(str(target))
        saved += 1
        _check_limits(saved, 0)
        sources.add(parts[0] + "/" if len(parts) > 1 else rel.name)

    if saved == 0:
        return [], "", rejected

    if len(sources) == 1:
        label = f"{sources.pop()} (upload)"
    else:
        label = f"{saved} file{'s' if saved != 1 else ''}"
    return [str(src_dir)], label, rejected


# ── Local use only ─────────────────────────────────────────────────────────────

_HOST = os.getenv("WEBSCAN_HOST", "127.0.0.1")
_LOOPBACK = ("127.0.0.1", "localhost", "::1")


@app.before_request
def _guard():
    """This server reads local files and spends API credits, so other websites
    must not be able to drive it through the user's browser."""
    # A foreign domain pointed at 127.0.0.1 (DNS rebinding) shows in Host.
    if _HOST in _LOOPBACK and urlparse(f"//{request.host}").hostname not in _LOOPBACK:
        return jsonify({"error": "Open WEBSCAN as http://127.0.0.1 or http://localhost."}), 403
    if request.method not in ("GET", "HEAD", "OPTIONS") and not _same_origin():
        return jsonify({"error": "Requests from other websites are refused."}), 403
    return None


# ── Routes ─────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/config")
def api_config():
    return jsonify({
        "backends": available_backends(),
        "cache": cache.stats(),
        "defaults": {
            "concurrency": int(os.getenv("WEBSCAN_CONCURRENCY", "6")),
            "rpm": int(os.getenv("WEBSCAN_RPM", "30")),
        },
    })


@app.route("/api/files/filter", methods=["POST"])
def api_filter_files():
    """Which files of a picked folder to upload. Takes names and sizes only:
    {files: [[path, size], ...]} -> {keep: [indexes], kept_as: {index: kind},
    skipped: {reason: n}, skipped_files: {reason: [indexes]}, skipped_folders: {folder: n}}.
    kept_as marks kept files that are not analysed code: lockfile, checks, archive.
    Files in dependency or build folders are listed by folder, not one by one."""
    body = request.get_json(silent=True) or {}
    try:
        files = [(str(name), int(size)) for name, size in body.get("files", [])]
    except (TypeError, ValueError):
        return jsonify({"error": "Expected files: [[path, size], ...]"}), 400
    names = [name for name, _ in files]
    root = intake.skipped_root(names)
    generated = intake.project_rules(names, root)
    keep: list[int] = []
    skipped: dict[str, int] = {}
    skipped_files: dict[str, list[int]] = {}
    skipped_folders: dict[str, int] = {}
    kept_as: dict[str, str] = {}
    for i, (name, size) in enumerate(files):
        parts = intake.parts_of(name)[1 if root else 0:]
        is_zip = bool(parts) and Path(parts[-1]).suffix.lower() in ARCHIVE_EXTS
        if is_zip:
            reason = None
        elif generated(parts):
            reason = "generated by the framework"
        else:
            reason = intake.skip_reason(parts, size)
        if reason:
            skipped[reason] = skipped.get(reason, 0) + 1
            if reason == intake.SKIPPED_DIR:
                folder = intake.skipped_folder(name, root)
                skipped_folders[folder] = skipped_folders.get(folder, 0) + 1
            else:
                skipped_files.setdefault(reason, []).append(i)
        else:
            keep.append(i)
            kind = "archive" if is_zip else intake.kept_as(parts)
            if kind:
                kept_as[str(i)] = kind
    return jsonify({"keep": keep, "kept_as": kept_as, "skipped": skipped, "skipped_files": skipped_files,
                    "skipped_folders": skipped_folders, "max_files": intake.MAX_FILES,
                    "max_bytes": app.config["MAX_CONTENT_LENGTH"]})


@app.errorhandler(413)
def too_large(_exc):
    mb = app.config["MAX_CONTENT_LENGTH"] // (1024 * 1024)
    return jsonify({"error": f"The upload is over the {mb} MB / {intake.MAX_FILES}-file "
                             "limit. Scan a path on this machine instead, or raise "
                             "WEBSCAN_MAX_UPLOAD_MB."}), 413


@app.route("/api/cache", methods=["DELETE"])
def api_cache_clear():
    removed = cache.clear()
    return jsonify({"cleared": removed})


def _options_from_form() -> ScanOptions:
    opts = ScanOptions(
        verify=request.form.get("verify", "true") == "true",
        baselines=request.form.get("baselines", "true") == "true",
        use_cache=request.form.get("cache", "true") == "true",
        backend=request.form.get("backend") or None,
        model=request.form.get("model") or None,
        include_tests=request.form.get("tests") == "true",
        secrets=request.form.get("secrets", "true") == "true",
        deps=request.form.get("deps", "true") == "true",
    )
    try:
        opts.concurrency = max(1, min(24, int(request.form.get("concurrency", 8))))
    except ValueError:
        pass
    opts.diff_base = (request.form.get("diff") or "").strip() or None
    try:
        opts.max_calls = max(1, int(request.form["max_calls"]))
    except (KeyError, ValueError):
        pass                                   # blank: no cap
    try:
        folders = json.loads(request.form.get("folders") or "null")
        if isinstance(folders, list):
            opts.folders = [str(f) for f in folders]
    except ValueError:
        pass
    return opts


def _check_diff(opts: ScanOptions, paths: list[str]):
    """A diff scan needs a git checkout on this machine; fail the request
    up front rather than starting a job that can only error."""
    if not opts.diff_base:
        return None
    if not (request.form.get("path") or "").strip():
        return jsonify({"error": "“Only changed code” works for a path on this machine "
                                 "(a git checkout), not for uploads."}), 400
    try:
        changed_lines(paths, opts.diff_base)
    except DiffError as exc:
        return jsonify({"error": f"Can't diff against {opts.diff_base!r}: {exc}"}), 400
    return None


def _stage_request(job_id: str):
    """Stage the files (or path) a request names.

    Returns ((workdir, paths, label, rejected), None) or (None, error response)."""
    workdir = WORK_DIR / job_id
    workdir.mkdir(parents=True, exist_ok=True)
    server_path = (request.form.get("path") or "").strip()

    if server_path:
        target_path = Path(os.path.expanduser(server_path)).resolve()
        if not target_path.exists():
            shutil.rmtree(workdir, ignore_errors=True)
            return None, (jsonify({"error": f"Path not found: {server_path}"}), 400)
        return (workdir, [str(target_path)], str(target_path), []), None

    files = request.files.getlist("files")
    if not files:
        shutil.rmtree(workdir, ignore_errors=True)
        return None, (jsonify({"error": "No files uploaded"}), 400)
    try:
        paths, label, rejected = _stage_uploads(files, workdir)
    except UploadTooLarge as exc:
        shutil.rmtree(workdir, ignore_errors=True)
        return None, (jsonify({"error": str(exc)}), 413)
    if not paths:
        shutil.rmtree(workdir, ignore_errors=True)
        return None, (jsonify({
            "error": "No supported files found. WEBSCAN reads Python, JavaScript, "
                     "TypeScript, Vue, Svelte and PHP, plus config files and lockfiles for the secrets and "
                     "dependency checks.",
            "rejected": rejected,
        }), 400)
    return (workdir, paths, label, rejected), None


# Staged-but-not-started scans awaiting the user's go-ahead after seeing the
# estimate: id -> {"created", "workdir", "paths", "label", "rejected"}.
_prepared: dict[str, dict] = {}
_PREPARED_TTL = 30 * 60


def _expire_prepared() -> None:
    cutoff = time.time() - _PREPARED_TTL
    with _live_lock:
        stale = [k for k, v in _prepared.items() if v["created"] < cutoff]
        for k in stale:
            _remove_workdir(str(_prepared.pop(k)["workdir"]))


def _estimate(paths: list[str], opts: ScanOptions) -> dict:
    return estimate_cost(paths, verify=opts.verify, use_cache=opts.use_cache,
                         concurrency=opts.concurrency, rpm=opts.rpm,
                         diff_base=opts.diff_base, include_tests=opts.include_tests,
                         folders=opts.folders, max_calls=opts.max_calls)


@app.route("/api/scan/prepare/<prepare_id>", methods=["POST"])
def api_reprepare(prepare_id: str):
    """Estimate staged files again, after the folders or the cap changed."""
    with _live_lock:
        prepared = _prepared.get(prepare_id)
    if prepared is None:
        return jsonify({"error": "That estimate has expired — start the scan again."}), 410
    opts = _options_from_form()
    opts.diff_base, opts.include_tests = prepared["diff"], prepared["tests"]
    try:
        est = _estimate(prepared["paths"], opts)
    except Exception:                                  # noqa: BLE001
        app.logger.exception("Estimate failed")
        return jsonify({"error": "Could not estimate this scan. See the terminal for details."}), 500
    return jsonify({"prepare_id": prepare_id, "target": prepared["label"],
                    "rejected": prepared["rejected"], "estimate": est})


@app.route("/api/scan/prepare", methods=["POST"])
def api_prepare():
    """Stage the upload once and return a cost/time estimate per backend.
    Start it with POST /api/scan {prepare_id}; nothing is sent to a model yet."""
    _expire_prepared()
    job_id = uuid.uuid4().hex[:12]
    staged, err = _stage_request(job_id)
    if err:
        return err
    workdir, paths, label, rejected = staged
    opts = _options_from_form()
    bad = _check_diff(opts, paths)
    if bad:
        _remove_workdir(str(workdir))
        return bad
    try:
        est = _estimate(paths, opts)
    except Exception:                                  # noqa: BLE001
        _remove_workdir(str(workdir))
        app.logger.exception("Estimate failed")
        return jsonify({"error": "Could not estimate this scan. See the terminal for details."}), 500
    with _live_lock:
        _prepared[job_id] = {"created": time.time(), "workdir": workdir,
                             "paths": paths, "label": label, "rejected": rejected,
                             "diff": opts.diff_base, "tests": opts.include_tests}
    return jsonify({"prepare_id": job_id, "target": label, "rejected": rejected,
                    "estimate": est})


@app.route("/api/scan/prepare/<prepare_id>", methods=["DELETE"])
def api_prepare_cancel(prepare_id: str):
    with _live_lock:
        prepared = _prepared.pop(prepare_id, None)
    if prepared:
        _remove_workdir(str(prepared["workdir"]))
    return jsonify({"discarded": bool(prepared)})


def _check_model(opts: ScanOptions):
    """Only a model that is on offer and usable may start a scan: the picker
    greys the others out, and this holds for any other request."""
    backend, model = resolve_backend(opts.backend, opts.model)
    entry = next((b for b in available_backends()
                  if (b["backend"], b["model"]) == (opts.backend or backend, model)), None)
    if entry and entry["configured"]:
        return None
    reason = entry["reason"] if entry else "not one of the offered models"
    return jsonify({"error": f"Can't scan with {model}: {reason}. Pick another model."}), 400


@app.route("/api/scan", methods=["POST"])
def api_scan():
    opts = _options_from_form()
    bad_model = _check_model(opts)
    if bad_model:                      # before a prepared upload is used up
        return bad_model
    prepare_id = request.form.get("prepare_id")
    if prepare_id:
        # Continue a prepared scan: its files are already staged.
        with _live_lock:
            prepared = _prepared.pop(prepare_id, None)
        if prepared is None:
            return jsonify({"error": "That estimate has expired — start the scan again."}), 410
        job_id = prepare_id
        workdir, paths = prepared["workdir"], prepared["paths"]
        label, rejected = prepared["label"], prepared["rejected"]
        # Scan exactly what was estimated.
        opts.diff_base = prepared["diff"]
        opts.include_tests = prepared["tests"]
    else:
        job_id = uuid.uuid4().hex[:12]
        staged, err = _stage_request(job_id)
        if err:
            return err
        workdir, paths, label, rejected = staged
        bad = _check_diff(opts, paths)
        if bad:
            _remove_workdir(str(workdir))
            return bad

    options = {
        "diff": opts.diff_base,
        "folders": opts.folders,
        "max_calls": opts.max_calls,
        "include_tests": opts.include_tests,
        "verify": opts.verify,
        "baselines": opts.baselines,
        "secrets": opts.secrets,
        "deps": opts.deps,
        "cache": opts.use_cache,
        "concurrency": opts.concurrency,
    }
    backend, model = resolve_backend(opts.backend, opts.model)
    opts.suppressions = suppress.for_target(label)
    history.create(job_id, label, backend, model, options, rejected)

    state = ScanState()
    with _live_lock:
        _live[job_id] = {"state": state, "workdir": str(workdir)}

    def worker():
        try:
            result = scan(paths, opts, state)
            history.finish(job_id, result)
        except Cancelled:
            state.phase = "cancelled"
            history.fail(job_id, history.CANCELLED, "Scan cancelled.")
        except Exception as exc:                       # noqa: BLE001
            state.phase = "error"
            history.fail(job_id, history.ERROR, str(exc))
            app.logger.exception("Scan %s failed", job_id)
        finally:
            # The history row is final before the job leaves memory, so a
            # status poll in between always sees one or the other.
            with _live_lock:
                _live.pop(job_id, None)
            _remove_workdir(str(workdir))

    threading.Thread(target=worker, name=f"scan-{job_id}", daemon=True).start()
    return jsonify({"job_id": job_id, "target": label, "rejected": rejected})


def _finished(job_id: str):
    """(history row with result, None) or (None, error response)."""
    row = history.get(job_id)
    if row is None:
        return None, (jsonify({"error": "Unknown scan"}), 404)
    if row["status"] == history.RUNNING:
        return None, (jsonify({"error": "Scan still running"}), 409)
    if row["status"] != history.DONE or row["result"] is None:
        return None, (jsonify({"error": row["error"] or f"Scan {row['status']}"}), 410)
    # Marks are applied at read time, so marking or unmarking a false
    # positive shows up in every stored scan of the target immediately.
    suppress.apply(row["result"], suppress.for_target(row["target"] or ""))
    return row, None


@app.route("/api/scan/<job_id>/status")
def api_status(job_id: str):
    live = _live_job(job_id)
    if live:
        payload = live["state"].snapshot()
        payload.update(error=None, ready=False)
        return jsonify(payload)
    row = history.get(job_id)
    if row is None:
        return jsonify({"error": "Unknown scan"}), 404
    done = row["status"] == history.DONE
    return jsonify({
        "phase": row["status"], "done": 0, "total": 0, "current": "",
        "elapsed": row["duration"] or 0, "percent": 100.0 if done else 0.0,
        "ready": done,
        "error": None if done else (row["error"] or f"Scan {row['status']}"),
    })


def _local_root(row) -> Path | None:
    """The scanned folder or file, when the scan was of a path on this machine
    that still exists. Uploads are deleted after their scan, so they have none."""
    target = Path(row["target"] or "")
    if target.is_absolute() and target.exists():
        return target.resolve()
    return None


def _same_origin() -> bool:
    """Reject cross-site requests. Browsers send Origin on every POST; a page
    on another site posting to this server would carry its own."""
    origin = request.headers.get("Origin")
    return not origin or urlparse(origin).netloc == request.host


@app.route("/api/scan/<job_id>/result")
def api_result(job_id: str):
    row, err = _finished(job_id)
    if err:
        return err
    return jsonify({
        "id": row["id"],
        "target": row["target"],
        "options": row["options"],
        "rejected": row["rejected"],
        # Suggested patches can be applied in place only to files still here.
        "patchable": _local_root(row) is not None,
        **row["result"],
    })


@app.route("/api/scan/<job_id>/findings/<finding_id>/patch", methods=["POST"])
def api_apply_patch(job_id: str, finding_id: str):
    """Apply a finding's suggested patch to the file on disk.

    The result is "applied", "already_applied" or "conflict" (the code the
    patch was made for has changed; nothing is written). JSON body
    {"dry_run": true} only checks: "applicable" instead of "applied"."""
    if not _same_origin() or not request.is_json:
        return jsonify({"error": "Patches are applied from the WEBSCAN page only."}), 403
    row, err = _finished(job_id)
    if err:
        return err
    root = _local_root(row)
    if root is None:
        return jsonify({"error": "This scan was of uploaded files, which are deleted once "
                                 "the scan ends — download the patch and apply it with "
                                 "`git apply` instead."}), 409
    finding = next((f for f in row["result"].get("findings", [])
                    if f.get("id") == finding_id and f.get("patch")), None)
    if finding is None:
        return jsonify({"error": "That finding has no patch."}), 404
    target = Path(finding.get("abs_file") or "").resolve()
    if not target.is_relative_to(root) or not target.is_file():
        return jsonify({"error": "The patched file is not inside the scanned folder."}), 403
    body = request.get_json(silent=True) or {}
    if body.get("dry_run"):
        state = patches.check(str(target), finding["patch"])
        if state == patches.APPLIED:
            state = "applicable"
    else:
        state = patches.apply(str(target), finding["patch"])
        app.logger.info("Patch %s for %s:%s -> %s", finding_id, target,
                        finding["patch"]["start_line"], state)
    return jsonify({"state": state, "file": finding.get("file")})


@app.route("/api/scan/<job_id>/cancel", methods=["POST"])
def api_cancel(job_id: str):
    live = _live_job(job_id)
    if not live:
        return jsonify({"error": "Scan is not running"}), 404
    live["state"].cancelled.set()
    return jsonify({"cancelled": True})


@app.route("/api/scan/<job_id>/report.pdf")
def api_report(job_id: str):
    row, err = _finished(job_id)
    if err:
        return err
    include_dismissed = request.args.get("dismissed") == "1"
    buf = io.BytesIO()
    try:
        generate_scan_report(row["result"], buf, target=row["target"] or "",
                             include_dismissed=include_dismissed)
    except Exception:                                  # noqa: BLE001
        app.logger.exception("Report generation failed")
        return jsonify({"error": "Report generation failed. See the terminal for details."}), 500
    buf.seek(0)
    return send_file(buf, as_attachment=True,
                     download_name=f"webscan_report_{job_id}.pdf",
                     mimetype="application/pdf")


@app.route("/api/scan/<job_id>/result.json")
def api_result_download(job_id: str):
    row, err = _finished(job_id)
    if err:
        return err
    payload = {"target": row["target"], **row["result"]}
    buf = io.BytesIO(json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8"))
    return send_file(buf, as_attachment=True,
                     download_name=f"webscan_result_{job_id}.json",
                     mimetype="application/json")


# ── Comparison ─────────────────────────────────────────────────────────────────

@app.route("/api/compare")
def api_compare():
    """Diff two finished scans. `head` is required; `base` defaults to the
    previous finished scan of the same target."""
    head_id = request.args.get("head", "")
    head, err = _finished(head_id)
    if err:
        return err
    base_id = request.args.get("base") or history.previous_of(head_id)
    if not base_id:
        return jsonify({"error": "No earlier scan of this target to compare with."}), 404
    if base_id == head_id:
        return jsonify({"error": "Pick two different scans."}), 400
    base, err = _finished(base_id)
    if err:
        return err
    # Keep `base` the older of the two, whichever order they were passed in.
    if base["created"] > head["created"]:
        base, head = head, base

    warnings = []
    if base["model"] != head["model"]:
        warnings.append(f"Different models ({base['model']} vs {head['model']}): "
                        "some differences may come from the model, not the code.")
    if base["options"].get("verify") != head["options"].get("verify"):
        warnings.append("Verification was on in one scan and off in the other, so "
                        "confidence levels are not directly comparable.")
    if base["target"] != head["target"]:
        warnings.append("These scans have different targets.")
    for which, row in (("earlier", base), ("later", head)):
        limited = (row["result"].get("meta") or {}).get("coverage") or {}
        if limited.get("functions"):
            warnings.append(
                f"The {which} scan did not analyse {len(limited['functions'])} functions, "
                "so findings in them are left out of the comparison.")
        scope = (row["result"].get("meta") or {}).get("scope")
        if scope:
            warnings.append(
                f"The {which} scan only covered code changed since "
                f"{scope.get('base')} ({scope.get('functions_selected', 0)} functions), "
                "so the comparison is limited to those.")

    diff = compare_scans(base["result"], head["result"])
    # Which scan each item came from, so the UI can mark it as a false
    # positive against the right one: fixed items are the earlier scan's.
    for it in diff["items"]:
        it["scan_id"] = base["id"] if it["diff"] == "fixed" else head["id"]
    brief = lambda r: {k: r[k] for k in ("id", "created", "target", "model")}
    return jsonify({"base": brief(base), "head": brief(head),
                    "warnings": warnings, **diff})


# ── False positives ────────────────────────────────────────────────────────────

def _refresh_target_summaries(target: str) -> None:
    """Marking a false positive changes the counts of every scan of the
    target; keep the history list's columns in step."""
    marks = suppress.for_target(target)
    for sid in history.done_ids_for_target(target):
        row = history.get(sid)
        if row and row["result"]:
            history.update_summary(sid, suppress.apply(row["result"], marks))


@app.route("/api/suppressions", methods=["POST"])
def api_suppress():
    body = request.get_json(silent=True) or request.form
    scan_id = body.get("scan_id", "")
    finding_id = body.get("finding_id", "")
    reason = (body.get("reason") or "").strip()[:500]
    row, err = _finished(scan_id)
    if err:
        return err
    finding = next((f for f in row["result"]["findings"] if f.get("id") == finding_id), None)
    if finding is None:
        return jsonify({"error": "Finding not found in that scan"}), 404
    if (finding.get("suppressed") or {}).get("by") == suppress.BY_USER:
        return jsonify({"error": "Already marked as a false positive"}), 409
    mark = suppress.mark(row["target"] or "", finding, reason, scan_id)
    _refresh_target_summaries(row["target"] or "")
    return jsonify({"suppression": mark}), 201


@app.route("/api/suppressions/<int:sid>", methods=["DELETE"])
def api_unsuppress(sid: int):
    mark = suppress.unmark(sid)
    if mark is None:
        return jsonify({"error": "Unknown mark"}), 404
    _refresh_target_summaries(mark["target"])
    return jsonify({"removed": sid})


@app.route("/api/suppressions")
def api_suppressions():
    target = request.args.get("target")
    marks = suppress.for_target(target) if target else suppress.list_all()
    return jsonify({"suppressions": marks})


# ── History ────────────────────────────────────────────────────────────────────

@app.route("/api/scans")
def api_scans():
    try:
        limit = max(1, min(500, int(request.args.get("limit", 50))))
    except ValueError:
        limit = 50
    scans = history.list_scans(limit)
    for s in scans:
        live = _live_job(s["id"])
        if live:
            s["progress"] = live["state"].snapshot()
    return jsonify({"scans": scans})


@app.route("/api/scans/<job_id>", methods=["DELETE"])
def api_scan_delete(job_id: str):
    if _live_job(job_id):
        return jsonify({"error": "Cancel the scan before deleting it"}), 409
    if not history.delete(job_id):
        return jsonify({"error": "Unknown scan"}), 404
    return jsonify({"deleted": job_id})


@app.route("/api/scans", methods=["DELETE"])
def api_scans_clear():
    return jsonify({"cleared": history.clear()})


if __name__ == "__main__":
    _startup_cleanup()
    port = int(os.getenv("WEBSCAN_PORT", "5000"))
    print(f"\n  WEBSCAN → http://127.0.0.1:{port}\n")
    app.run(host=_HOST,
            port=port, debug=False, threaded=True, use_reloader=False)
