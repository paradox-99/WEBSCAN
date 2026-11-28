"""WEBSCAN — LLM-powered vulnerability scanner (web interface).

Scans are run as background jobs so the browser can poll live progress instead
of blocking on a multi-minute request. Each job keeps its own state, result and
generated report; nothing is shared through module globals.
"""
import json
import os
import shutil
import sys
import threading
import time
import uuid
import zipfile
from pathlib import Path

from flask import Flask, jsonify, render_template, request, send_file
from werkzeug.utils import secure_filename

sys.path.insert(0, str(Path(__file__).parent))

from core import cache
from core.llm_analyzer import available_backends
from core.scanner import Cancelled, ScanOptions, ScanState, scan
from report.report_generator import generate_scan_report

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = int(os.getenv("WEBSCAN_MAX_UPLOAD_MB", "64")) * 1024 * 1024

BASE_DIR = Path(__file__).parent
WORK_DIR = BASE_DIR / "uploads"
WORK_DIR.mkdir(exist_ok=True)

ALLOWED_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".php"}
ARCHIVE_EXTS = {".zip"}

# Keep finished jobs around so results survive a page refresh, but bound it.
_MAX_JOBS = 20

_jobs: dict[str, dict] = {}
_jobs_lock = threading.Lock()


# ── Job registry ───────────────────────────────────────────────────────────────

def _register(job: dict) -> None:
    with _jobs_lock:
        _jobs[job["id"]] = job
        if len(_jobs) > _MAX_JOBS:
            oldest = sorted(_jobs.values(), key=lambda j: j["created"])[0]
            _cleanup(oldest)
            _jobs.pop(oldest["id"], None)


def _get(job_id: str) -> dict | None:
    with _jobs_lock:
        return _jobs.get(job_id)


def _cleanup(job: dict) -> None:
    workdir = job.get("workdir")
    if workdir and Path(workdir).is_relative_to(WORK_DIR):
        shutil.rmtree(workdir, ignore_errors=True)


# ── Upload handling ────────────────────────────────────────────────────────────

def _safe_extract(zip_path: Path, dest: Path) -> int:
    """Extract a zip, refusing entries that escape the destination (zip slip)."""
    extracted = 0
    dest = dest.resolve()
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.infolist():
            if member.is_dir():
                continue
            name = member.filename
            if name.startswith("/") or ".." in Path(name).parts:
                continue
            if Path(name).suffix.lower() not in ALLOWED_EXTS:
                continue
            target = (dest / name).resolve()
            if not target.is_relative_to(dest):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out, length=1024 * 64)
            extracted += 1
    return extracted


def _stage_uploads(files, workdir: Path) -> tuple[list[str], str, list[str]]:
    """Save uploaded files into workdir. Returns (paths, label, rejected)."""
    src_dir = workdir / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    rejected: list[str] = []
    saved = 0

    for f in files:
        if not f or not f.filename:
            continue
        # Preserve directory structure when the browser sends a folder.
        rel = Path(f.filename.replace("\\", "/"))
        parts = [p for p in rel.parts if p not in ("..", "/", "")]
        if not parts:
            continue
        suffix = rel.suffix.lower()

        if suffix in ARCHIVE_EXTS:
            tmp_zip = workdir / secure_filename(rel.name)
            f.save(str(tmp_zip))
            try:
                count = _safe_extract(tmp_zip, src_dir)
                saved += count
                if count == 0:
                    rejected.append(f"{rel.name} (no supported source files inside)")
            except zipfile.BadZipFile:
                rejected.append(f"{rel.name} (not a valid zip)")
            finally:
                tmp_zip.unlink(missing_ok=True)
            continue

        if suffix not in ALLOWED_EXTS:
            rejected.append(rel.name)
            continue

        target = src_dir.joinpath(*parts)
        target = target.resolve()
        if not target.is_relative_to(src_dir.resolve()):
            rejected.append(rel.name)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        f.save(str(target))
        saved += 1

    if saved == 0:
        return [], "", rejected

    label = f"{saved} file{'s' if saved != 1 else ''}"
    return [str(src_dir)], label, rejected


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


@app.route("/api/cache", methods=["DELETE"])
def api_cache_clear():
    removed = cache.clear()
    return jsonify({"cleared": removed})


@app.route("/api/scan", methods=["POST"])
def api_scan():
    job_id = uuid.uuid4().hex[:12]
    workdir = WORK_DIR / job_id
    workdir.mkdir(parents=True, exist_ok=True)

    opts = ScanOptions(
        verify=request.form.get("verify", "true") == "true",
        baselines=request.form.get("baselines", "true") == "true",
        use_cache=request.form.get("cache", "true") == "true",
        backend=request.form.get("backend") or None,
    )
    try:
        opts.concurrency = max(1, min(24, int(request.form.get("concurrency", 8))))
    except ValueError:
        pass

    rejected: list[str] = []
    server_path = (request.form.get("path") or "").strip()

    if server_path:
        target_path = Path(os.path.expanduser(server_path)).resolve()
        if not target_path.exists():
            shutil.rmtree(workdir, ignore_errors=True)
            return jsonify({"error": f"Path not found: {server_path}"}), 400
        paths = [str(target_path)]
        label = str(target_path)
    else:
        files = request.files.getlist("files")
        if not files:
            shutil.rmtree(workdir, ignore_errors=True)
            return jsonify({"error": "No files uploaded"}), 400
        paths, label, rejected = _stage_uploads(files, workdir)
        if not paths:
            shutil.rmtree(workdir, ignore_errors=True)
            return jsonify({
                "error": "No supported source files found. "
                         "WEBSCAN reads .py, .js, .jsx, .ts, .tsx and .php.",
                "rejected": rejected,
            }), 400

    state = ScanState()
    job = {
        "id": job_id,
        "created": time.time(),
        "state": state,
        "result": None,
        "error": None,
        "workdir": str(workdir),
        "target": label,
        "rejected": rejected,
        "options": {
            "verify": opts.verify,
            "baselines": opts.baselines,
            "cache": opts.use_cache,
            "concurrency": opts.concurrency,
        },
    }
    _register(job)

    def worker():
        try:
            job["result"] = scan(paths, opts, state)
        except Cancelled:
            state.phase = "cancelled"
            job["error"] = "Scan cancelled."
        except Exception as exc:                       # noqa: BLE001
            state.phase = "error"
            job["error"] = str(exc)
            app.logger.exception("Scan %s failed", job_id)

    threading.Thread(target=worker, name=f"scan-{job_id}", daemon=True).start()
    return jsonify({"job_id": job_id, "target": label, "rejected": rejected})


@app.route("/api/scan/<job_id>/status")
def api_status(job_id: str):
    job = _get(job_id)
    if not job:
        return jsonify({"error": "Unknown scan"}), 404
    payload = job["state"].snapshot()
    payload["error"] = job["error"]
    payload["ready"] = job["result"] is not None
    return jsonify(payload)


@app.route("/api/scan/<job_id>/result")
def api_result(job_id: str):
    job = _get(job_id)
    if not job:
        return jsonify({"error": "Unknown scan"}), 404
    if job["error"]:
        return jsonify({"error": job["error"]}), 500
    if job["result"] is None:
        return jsonify({"error": "Scan still running"}), 409
    return jsonify({
        "target": job["target"],
        "options": job["options"],
        "rejected": job["rejected"],
        **job["result"],
    })


@app.route("/api/scan/<job_id>/cancel", methods=["POST"])
def api_cancel(job_id: str):
    job = _get(job_id)
    if not job:
        return jsonify({"error": "Unknown scan"}), 404
    job["state"].cancelled.set()
    return jsonify({"cancelled": True})


@app.route("/api/scan/<job_id>/report.pdf")
def api_report(job_id: str):
    job = _get(job_id)
    if not job or job["result"] is None:
        return jsonify({"error": "No report available"}), 404
    include_dismissed = request.args.get("dismissed") == "1"
    out = Path(job["workdir"]) / "webscan_report.pdf"
    try:
        generate_scan_report(job["result"], str(out), target=job["target"],
                             include_dismissed=include_dismissed)
    except Exception as exc:                           # noqa: BLE001
        app.logger.exception("Report generation failed")
        return jsonify({"error": f"Report generation failed: {exc}"}), 500
    return send_file(out, as_attachment=True,
                     download_name="webscan_report.pdf",
                     mimetype="application/pdf")


@app.route("/api/scan/<job_id>/result.json")
def api_result_download(job_id: str):
    job = _get(job_id)
    if not job or job["result"] is None:
        return jsonify({"error": "No result available"}), 404
    out = Path(job["workdir"]) / "webscan_result.json"
    payload = {"target": job["target"], **job["result"]}
    out.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    return send_file(out, as_attachment=True,
                     download_name="webscan_result.json",
                     mimetype="application/json")


if __name__ == "__main__":
    port = int(os.getenv("WEBSCAN_PORT", "5000"))
    print(f"\n  WEBSCAN → http://127.0.0.1:{port}\n")
    app.run(host=os.getenv("WEBSCAN_HOST", "127.0.0.1"),
            port=port, debug=False, threaded=True, use_reloader=False)
