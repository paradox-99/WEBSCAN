"""Content-addressed cache for LLM findings.

Re-scanning a project after editing three files should not pay for the other
ninety-eight functions again. The key is a hash of (model, prompt version,
function source), so a cached entry is only reused when the exact same code
would be sent to the exact same model.
"""
import hashlib
import json
import os
import time
from pathlib import Path

# Bump when the prompt or the expected response shape changes, so old entries
# are never reused against a new prompt.
PROMPT_VERSION = "5"   # 4: multiple findings per function; 5: patches, related code

_DEFAULT_DIR = Path(__file__).resolve().parent.parent / ".webscan_cache"
CACHE_DIR = Path(os.getenv("WEBSCAN_CACHE_DIR", str(_DEFAULT_DIR)))

_MAX_AGE_DAYS = int(os.getenv("WEBSCAN_CACHE_DAYS", "30"))


def key_for(code: str, model: str, kind: str = "scan") -> str:
    h = hashlib.sha256()
    h.update(kind.encode())
    h.update(b"\0")
    h.update(PROMPT_VERSION.encode())
    h.update(b"\0")
    h.update(model.encode())
    h.update(b"\0")
    h.update(code.encode("utf-8", "replace"))
    return h.hexdigest()


def _path_for(key: str) -> Path:
    return CACHE_DIR / key[:2] / f"{key}.json"


def get(key: str) -> dict | None:
    path = _path_for(key)
    try:
        if not path.exists():
            return None
        if _MAX_AGE_DAYS > 0:
            age_days = (time.time() - path.stat().st_mtime) / 86400
            if age_days > _MAX_AGE_DAYS:
                return None
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        # A corrupt or unreadable entry is a cache miss, never an error.
        return None


def put(key: str, value: dict) -> None:
    path = _path_for(key)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
        tmp.replace(path)
    except Exception:
        pass


def clear() -> int:
    """Delete every cached entry. Returns how many files were removed."""
    if not CACHE_DIR.exists():
        return 0
    removed = 0
    for p in CACHE_DIR.rglob("*.json"):
        try:
            p.unlink()
            removed += 1
        except Exception:
            pass
    return removed


def stats() -> dict:
    if not CACHE_DIR.exists():
        return {"entries": 0, "bytes": 0}
    entries = 0
    total = 0
    for p in CACHE_DIR.rglob("*.json"):
        entries += 1
        try:
            total += p.stat().st_size
        except Exception:
            pass
    return {"entries": entries, "bytes": total}
