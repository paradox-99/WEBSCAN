import pytest

from core import llm_analyzer, scanner
from core.compare import compare


@pytest.fixture
def fake_model(monkeypatch):
    calls = {"scan": 0, "verify": 0}

    def analyse(chunk, *args):
        calls["scan"] += 1
        finding = {"vuln_type": "SQL Injection", "severity": "High",
                   "line_number": chunk["start_line"] + 1, "description": "d", "fix": "f"}
        return [finding], 10, 5, None

    def verify(*args, **kwargs):
        calls["verify"] += 1
        return {"exploitable": True, "reason": "r"}, 10, 5

    monkeypatch.setattr(scanner, "analyze_function", analyse)
    monkeypatch.setattr(scanner.verifier, "verify_finding", verify)
    return calls


def run(root, **options):
    return scanner.scan([str(root)], scanner.ScanOptions(
        baselines=False, secrets=False, deps=False, rpm=100000, concurrency=1,
        use_cache=False, **options))


def files(folder, count):
    return {f"{folder}/m{i}.py": f"def {folder}_{i}(a):\n    x = a\n    return x\n"
            for i in range(count)}


def test_call_limit_is_not_exceeded_and_is_reported(project, fake_model):
    result = run(project(files("app", 10)), max_calls=4)
    assert fake_model["scan"] + fake_model["verify"] == 4
    assert result["meta"]["coverage"]["over_budget"] == 7


def test_code_left_out_is_not_reported_as_fixed(project, fake_model):
    root = project({**files("app", 3), **files("lib", 3)})
    full, partial = run(root), run(root, folders=["app"])
    summary = compare(full, partial)["summary"]
    assert summary["partial"] and summary["fixed"] == 0


def test_failed_verification_is_visible(project, fake_model, monkeypatch):
    monkeypatch.setattr(scanner.verifier, "verify_finding",
                        lambda *a, **k: ({"exploitable": None, "error": "402"}, 0, 0))
    result = run(project(files("app", 2)))
    assert result["meta"]["verifications_failed"] == 2
    assert result["problems"]["api_errors"] == ["Verification: 402"]


@pytest.mark.parametrize("message, kind", [
    ("401 UNAUTHENTICATED GenerativeService.GenerateContent", "fatal"),
    ("429 RESOURCE_EXHAUSTED generateContent", "rate_limit"),
    ("504 DEADLINE_EXCEEDED", "transient"),
])
def test_errors_are_classified(message, kind):
    assert llm_analyzer._classify_error(Exception(message)) == kind
