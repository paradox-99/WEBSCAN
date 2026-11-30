"""Known-vulnerable dependencies, from lockfiles and the OSV database.

Reads the exact versions a project installs (lockfiles, and pinned
`requirements.txt` lines) and asks OSV (https://osv.dev), which merges the
GitHub, PyPA and other advisory databases, which of them have published
vulnerabilities. One finding per vulnerable package and manifest, listing
its advisories and the lowest version that fixes all of them.

  Python      requirements*.txt (== pins), Pipfile.lock, poetry.lock, uv.lock
  JavaScript  package-lock.json / npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml
  PHP         composer.lock

`package.json`, `pyproject.toml` and unpinned requirements name ranges, not
versions, so on their own they are counted but not checked; commit the
lockfile to get them checked.

Only package names and versions are sent to api.osv.dev, never code.
Answers are cached under .webscan_cache/osv/ for a day.
"""
import json
import os
import re
import time
import tomllib
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from core.cache import CACHE_DIR
from core.paths import leads_outside

OSV = os.getenv("WEBSCAN_OSV_URL", "https://api.osv.dev").rstrip("/")
_CACHE = CACHE_DIR / "osv"
_TTL = 24 * 3600
_TIMEOUT = 20

LOCKFILES = {"pipfile.lock", "poetry.lock", "uv.lock", "package-lock.json",
             "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock"}
# Manifests that name ranges only: noted, not checked.
UNPINNED = {"package.json", "pyproject.toml", "composer.json", "pipfile"}
_REQUIREMENTS = re.compile(r"^requirements.*\.(?:txt|in)$|^.*requirements\.txt$", re.I)

_SEVERITY_ORDER = {"High": 0, "Medium": 1, "Low": 2}


def is_manifest(path: Path) -> bool:
    name = path.name.lower()
    return (name in LOCKFILES or name in UNPINNED or bool(_REQUIREMENTS.match(name))
            or (path.parent.name.lower() == "requirements" and name.endswith(".txt")))


# ── Manifest parsing ───────────────────────────────────────────────────────────
# Each parser yields (ecosystem, name, version, line, note).

def _line_of(lines: list[str], needle: str, start: int = 0) -> int:
    for i in range(start, len(lines)):
        if needle in lines[i]:
            return i + 1
    return 1


def _requirements(text: str):
    for no, raw in enumerate(text.splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*===?\s*([^\s;,]+)", line)
        if m:
            yield "PyPI", m.group(1), m.group(2), no, ""


def _pipfile_lock(text: str):
    data, lines = json.loads(text), text.splitlines()
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            v = str((info or {}).get("version", "")).lstrip("=")
            if v:
                yield ("PyPI", name, v, _line_of(lines, f'"{name}"'),
                       "development dependency" if section == "develop" else "")


def _toml_lock(text: str):
    """poetry.lock and uv.lock: [[package]] name / version."""
    data, lines = tomllib.loads(text), text.splitlines()
    for pkg in data.get("package", []):
        name, version = pkg.get("name"), pkg.get("version")
        source = pkg.get("source") or {}
        if not name or not version or (isinstance(source, dict) and (
                source.get("editable") or source.get("virtual") or source.get("path"))):
            continue                         # the project itself, or a local path
        yield "PyPI", name, str(version), _line_of(lines, f'name = "{name}"'), ""


def _package_lock(text: str):
    data, lines = json.loads(text), text.splitlines()
    pkgs = data.get("packages")
    if isinstance(pkgs, dict):              # lockfile v2 / v3
        for path, info in pkgs.items():
            if not path or not isinstance(info, dict) or info.get("link"):
                continue
            name = info.get("name") or path.rsplit("node_modules/", 1)[-1]
            version = info.get("version")
            if version and not str(version).startswith(("file:", "link:", "git")):
                yield ("npm", name, version, _line_of(lines, f'"{path}"'),
                       "development dependency" if info.get("dev") else "")
        return

    def walk(deps: dict):                   # lockfile v1
        for name, info in (deps or {}).items():
            if isinstance(info, dict) and info.get("version"):
                yield ("npm", name, info["version"], _line_of(lines, f'"{name}"'),
                       "development dependency" if info.get("dev") else "")
                yield from walk(info.get("dependencies"))
    yield from walk(data.get("dependencies"))


def _yarn_lock(text: str):
    lines = text.splitlines()
    header = None
    for no, line in enumerate(lines, start=1):
        if line and not line.startswith((" ", "#")) and line.rstrip().endswith(":"):
            spec = line.rstrip(":").split(",")[0].strip().strip('"')
            at = spec.rfind("@")
            header = (spec[:at], no) if at > 0 else None
            if header and ("@workspace:" in spec or "@patch:" in spec or "@link:" in spec
                           or "@file:" in spec or "@portal:" in spec):
                header = None
            continue
        m = re.match(r'^\s+version:?\s+"?([^"\s]+)"?', line)
        if m and header:
            name, at_line = header
            if name.startswith("npm:"):
                name = name[4:]
            yield "npm", name, m.group(1), at_line, ""
            header = None


def _pnpm_lock(text: str):
    lines = text.splitlines()
    in_packages = False
    seen = set()
    for no, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if not line.startswith(" "):
            in_packages = line.strip() in ("packages:", "snapshots:")
            continue
        if not in_packages:
            continue
        m = re.match(r"^  '?/?(@?[^@\s'(/]+(?:/[^@\s'(/]+)?)[@/]([0-9][^(:'\s]*)", line)
        if m and (m.group(1), m.group(2)) not in seen:
            seen.add((m.group(1), m.group(2)))
            yield "npm", m.group(1), m.group(2), no, ""


def _composer_lock(text: str):
    data, lines = json.loads(text), text.splitlines()
    for section, note in (("packages", ""), ("packages-dev", "development dependency")):
        for pkg in data.get(section) or []:
            name, version = pkg.get("name"), str(pkg.get("version", ""))
            if name and version and not version.startswith("dev-"):
                yield ("Packagist", name, version.lstrip("v"),
                       _line_of(lines, f'"name": "{name}"'), note)


def parse(path: Path) -> list[tuple]:
    name = path.name.lower()
    text = path.read_text(encoding="utf-8", errors="replace")
    if name == "pipfile.lock":
        rows = _pipfile_lock(text)
    elif name in ("poetry.lock", "uv.lock"):
        rows = _toml_lock(text)
    elif name in ("package-lock.json", "npm-shrinkwrap.json"):
        rows = _package_lock(text)
    elif name == "yarn.lock":
        rows = _yarn_lock(text)
    elif name == "pnpm-lock.yaml":
        rows = _pnpm_lock(text)
    elif name == "composer.lock":
        rows = _composer_lock(text)
    elif name in UNPINNED:
        return []
    else:
        rows = _requirements(text)
    return list(rows)


def collect(paths: list[str], skip_dirs: set[str]) -> list[Path]:
    out = []
    for raw in paths:
        root = Path(raw).resolve()
        if root.is_file():
            if is_manifest(root):
                out.append(root)
            continue
        for p in root.rglob("*"):
            try:
                rel = p.relative_to(root)
                if (p.is_file() and is_manifest(p)
                        and not any(part in skip_dirs for part in rel.parts)
                        and not leads_outside(p, root)):
                    out.append(p)
            except OSError:
                continue
    return sorted(out)


# ── OSV ────────────────────────────────────────────────────────────────────────

class OsvError(RuntimeError):
    pass


def _cache_get(key: str, ttl: float = _TTL):
    p = _CACHE / f"{re.sub(r'[^A-Za-z0-9._@+-]', '_', key)}.json"
    try:
        if time.time() - p.stat().st_mtime < ttl:
            return json.loads(p.read_text())
    except (OSError, ValueError):
        pass
    return None


def _cache_put(key: str, value) -> None:
    try:
        _CACHE.mkdir(parents=True, exist_ok=True)
        p = _CACHE / f"{re.sub(r'[^A-Za-z0-9._@+-]', '_', key)}.json"
        p.write_text(json.dumps(value))
    except OSError:
        pass


def _post(url: str, body: dict) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "webscan"})
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        return json.load(resp)


def _get(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "webscan"})
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as resp:
        return json.load(resp)


def _norm_name(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


def query(packages: list[tuple[str, str, str]]) -> dict[tuple, list[str]]:
    """{(ecosystem, name, version): [vulnerability ids]} via /v1/querybatch."""
    out: dict[tuple, list[str]] = {}
    todo = []
    for p in packages:
        hit = _cache_get(f"q-{p[0]}-{p[1]}-{p[2]}")
        if hit is not None:
            out[p] = hit
        else:
            todo.append(p)
    for i in range(0, len(todo), 1000):
        batch = todo[i:i + 1000]
        body = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v}
                            for e, n, v in batch]}
        try:
            res = _post(f"{OSV}/v1/querybatch", body).get("results", [])
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise OsvError(f"could not reach {OSV} ({getattr(exc, 'reason', exc)})") from exc
        for p, r in zip(batch, res):
            ids = [v["id"] for v in (r or {}).get("vulns", []) if v.get("id")]
            out[p] = ids
            _cache_put(f"q-{p[0]}-{p[1]}-{p[2]}", ids)
    return out


def details(ids: set[str]) -> dict[str, dict]:
    def one(vid):
        hit = _cache_get(f"v-{vid}", ttl=7 * _TTL)
        if hit is not None:
            return vid, hit
        try:
            data = _get(f"{OSV}/v1/vulns/{vid}")
        except (urllib.error.URLError, OSError, ValueError):
            return vid, None
        _cache_put(f"v-{vid}", data)
        return vid, data
    with ThreadPoolExecutor(max_workers=8) as pool:
        return {vid: d for vid, d in pool.map(one, sorted(ids)) if d}


# ── Versions and severity ──────────────────────────────────────────────────────

def _vkey(v: str):
    """Loose, ecosystem-agnostic ordering: 1.10.0 > 1.9.2 > 1.9.2-rc1."""
    v = v.strip().lstrip("vV=")
    main, _, pre = v.partition("-")
    nums = [int(x) for x in re.findall(r"\d+", main)][:6]
    nums += [0] * (6 - len(nums))
    return (nums, 0 if pre else 1, pre)


def _cvss3_score(vector: str) -> float | None:
    """Base score of a CVSS 3.x vector."""
    try:
        m = dict(part.split(":") for part in vector.split("/")[1:])
        av = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
        ac = {"L": .77, "H": .44}[m["AC"]]
        changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        ui = {"N": .85, "R": .62}[m["UI"]]
        c, i, a = ({"H": .56, "L": .22, "N": 0}[m[k]] for k in ("C", "I", "A"))
    except (KeyError, ValueError):
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    expl = 8.22 * av * ac * pr * ui
    raw = min(1.08 * (impact + expl), 10) if changed else min(impact + expl, 10)
    return math_ceil1(raw)


def math_ceil1(x: float) -> float:
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (i // 10000 + 1) / 10.0


def _severity(vuln: dict) -> str:
    label = str((vuln.get("database_specific") or {}).get("severity") or "").upper()
    if label in ("CRITICAL", "HIGH"):
        return "High"
    if label in ("MODERATE", "MEDIUM"):
        return "Medium"
    if label == "LOW":
        return "Low"
    for s in vuln.get("severity") or []:
        if str(s.get("type", "")).startswith("CVSS_V3"):
            score = _cvss3_score(s.get("score", ""))
            if score is not None:
                return "High" if score >= 7 else "Medium" if score >= 4 else "Low"
    return "Medium"


def _fixed_for(vuln: dict, ecosystem: str, name: str, version: str) -> str | None:
    """The first version that fixes `vuln` for this installed version."""
    want = _norm_name(ecosystem, name)
    cur = _vkey(version)
    best = None
    for aff in vuln.get("affected") or []:
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or _norm_name(ecosystem, pkg.get("name", "")) != want:
            continue
        for rng in aff.get("ranges") or []:
            introduced = None
            for ev in rng.get("events") or []:
                if "introduced" in ev:
                    introduced = ev["introduced"]
                elif "fixed" in ev and introduced is not None:
                    fixed = ev["fixed"]
                    if (introduced in ("0", "") or _vkey(introduced) <= cur) and cur < _vkey(fixed):
                        if best is None or _vkey(fixed) < _vkey(best):
                            best = fixed
                    introduced = None
    return best


def _group(ids: list[str], vulns: dict[str, dict]) -> list[list[str]]:
    """Merge advisories that are aliases of each other (GHSA-x, PYSEC-y, CVE-z)."""
    groups: list[set[str]] = []
    for vid in ids:
        names = {vid} | set((vulns.get(vid) or {}).get("aliases") or [])
        hit = [g for g in groups if g & names]
        merged = names.union(*hit) if hit else names
        groups = [g for g in groups if g not in hit] + [merged]
    return [[i for i in ids if i in g] for g in groups]


def _pick(group: list[str]) -> str:
    return sorted(group, key=lambda i: (not i.startswith("GHSA-"), not i.startswith("CVE-"), i))[0]


# ── Public ─────────────────────────────────────────────────────────────────────

def check(manifests: list[Path]) -> dict:
    """{"findings": [raw], "manifests": n, "packages": n, "unpinned": [paths],
    "error": str | None}. Raw findings: file, line, ecosystem, name, version,
    severity, advisories [...], fixed_in, note."""
    rows = []
    unpinned = []
    parse_errors = []
    for m in manifests:
        if m.name.lower() in UNPINNED:
            unpinned.append(str(m))
            continue
        try:
            for eco, name, version, line, note in parse(m):
                rows.append((str(m), eco, name, version, line, note))
        except (ValueError, tomllib.TOMLDecodeError, OSError) as exc:
            parse_errors.append(f"{m.name}: {exc}")
    result = {"findings": [], "manifests": len(manifests) - len(unpinned),
              "packages": len({(r[1], r[2], r[3]) for r in rows}),
              "unpinned": unpinned, "parse_errors": parse_errors, "error": None}
    if not rows:
        return result
    pkgs = sorted({(r[1], r[2], r[3]) for r in rows})
    try:
        hits = query(pkgs)
    except OsvError as exc:
        result["error"] = str(exc)
        return result
    vulns = details({i for ids in hits.values() for i in ids})

    for file, eco, name, version, line, note in rows:
        ids = hits.get((eco, name, version)) or []
        if not ids:
            continue
        advisories, fixes = [], []
        for group in _group(ids, vulns):
            main = _pick(group)
            v = vulns.get(main) or next((vulns[i] for i in group if i in vulns), {})
            fixed = _fixed_for(v, eco, name, version) if v else None
            fixes.append(fixed)
            aliases = sorted((set(group) | set(v.get("aliases") or [])) - {main})
            advisories.append({
                "id": main,
                "aliases": [a for a in aliases if a.startswith(("CVE-", "GHSA-"))][:3],
                "summary": (v.get("summary") or (v.get("details") or "")[:160]).strip(),
                "severity": _severity(v) if v else "Medium",
                "fixed": fixed,
                "url": f"https://osv.dev/vulnerability/{main}",
            })
        advisories.sort(key=lambda a: _SEVERITY_ORDER[a["severity"]])
        fixed_in = None
        if fixes and all(fixes):
            fixed_in = max(fixes, key=_vkey)
        result["findings"].append({
            "file": file, "line": line, "ecosystem": eco, "name": name, "version": version,
            "severity": advisories[0]["severity"], "advisories": advisories,
            "fixed_in": fixed_in, "note": note,
        })
    return result
