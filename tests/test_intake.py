import io
import zipfile

import pytest

import app as webapp
from core import intake


@pytest.mark.parametrize("path, keep", [
    ("app/views.py", True), ("composer.lock", True), (".env", True), ("src/App.vue", True),
    ("node_modules/x/i.js", False), ("vendor/b.php", False), ("a.min.js", False),
    ("logo.png", False),
])
def test_what_is_kept(path, keep):
    assert (intake.skip_reason(intake.parts_of(path), 10) is None) is keep


def test_project_folder_with_a_skipped_name_is_not_thrown_away():
    assert intake.skipped_root(["build/app.py", "build/lib/x.py"]) == "build"


def test_framework_generated_folders_are_left_out():
    names = ["artisan", "storage/framework/views/c.php", "app/Http/C.php"]
    generated = intake.project_rules(names, None)
    assert generated(["storage", "framework", "views", "c.php"])
    assert not generated(["app", "Http", "C.php"])


def make_zip(path, files):
    with zipfile.ZipFile(path, "w") as zf:
        for name, text in files.items():
            zf.writestr(name, text)


def test_zip_cannot_write_outside_its_folder(tmp_path):
    archive = tmp_path / "a.zip"
    make_zip(archive, {"../evil.py": "x", "/abs.py": "x", "ok.py": "x"})
    assert webapp._safe_extract(archive, tmp_path / "out") == 1
    assert not (tmp_path / "evil.py").exists()


def test_zip_size_limit(tmp_path, monkeypatch):
    archive = tmp_path / "a.zip"
    make_zip(archive, {"big.py": "x" * 100})
    monkeypatch.setattr(intake, "MAX_UNPACKED_BYTES", 10)
    with pytest.raises(webapp.UploadTooLarge):
        webapp._safe_extract(archive, tmp_path / "out")


def test_folder_upload_may_exceed_a_thousand_files(client):
    files = [(io.BytesIO(b"def f(a):\n    x = a\n    return x\n"), f"p/m{i}.py")
             for i in range(1100)]
    response = client.post("/api/scan/prepare", data={"files": files},
                           content_type="multipart/form-data")
    assert response.status_code == 200
    assert response.get_json()["estimate"]["files"] == 1100
    client.delete("/api/scan/prepare/" + response.get_json()["prepare_id"])
