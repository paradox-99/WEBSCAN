import os

import app as webapp
from core import components, deps, secrets
from core.scanner import SKIP_DIRS, gather


def test_links_out_of_a_project_are_not_read(tmp_path):
    outside, inside = tmp_path / "outside", tmp_path / "project"
    outside.mkdir()
    inside.mkdir()
    code = "def private(a):\n    x = 'OUTSIDE' + a\n    return x\n"
    for name, link, text in (("p.py", "config.py", code), ("c.json", "settings.json", "{}"),
                             ("r.txt", "requirements.txt", "flask==1.0\n")):
        (outside / name).write_text(text)
        os.symlink(outside / name, inside / link)
    os.symlink(outside, inside / "folder")
    assert gather([str(inside)])["chunks"] == []
    assert secrets.collect([str(inside)], SKIP_DIRS, False) == []
    assert deps.collect([str(inside)], SKIP_DIRS) == []


def test_links_within_a_project_still_work(tmp_path):
    (tmp_path / "real.py").write_text("def f(a):\n    x = a\n    return x\n")
    os.symlink(tmp_path / "real.py", tmp_path / "alias.py")
    assert len(gather([str(tmp_path)])["source_files"]) == 2


def test_unusual_closing_script_tag():
    script, _ = components.script_of("<script>\nconst a = 1\n</script foo>\n<p>text</p>\n")
    assert "const a = 1" in script and "text" not in script


def test_internal_errors_are_not_shown(client, tmp_path, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("internal detail")

    monkeypatch.setattr(webapp, "estimate_cost", boom)
    (tmp_path / "a.py").write_text("x = 1\n")
    response = client.post("/api/scan/prepare", data={"path": str(tmp_path)})
    assert response.status_code == 500
    assert "internal detail" not in response.get_json()["error"]
