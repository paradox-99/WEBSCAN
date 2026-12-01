import pytest

from core import llm_analyzer


def test_pages_load(client):
    assert client.get("/").status_code == 200
    assert client.get("/api/config").status_code == 200


def test_models_without_a_key_cannot_be_used(client, project):
    root = project({"a.py": "def f(a):\n    x = a\n    return x\n"})
    response = client.post("/api/scan", data={
        "path": str(root), "backend": "groq", "model": "openai/gpt-oss-120b"})
    assert response.status_code == 400
    assert "no API key" in response.get_json()["error"]


@pytest.mark.parametrize("backend, model, plan", [
    ("ollama", "qwen", "local"), ("gemini", "gemini-3.5-flash-lite", "free-tier"),
    ("gemini", "gemini-pro", "paid"), ("groq", "x", "free-tier"), ("deepseek", "x", "paid"),
])
def test_plan_labels(backend, model, plan):
    assert llm_analyzer.plan_of(backend, model) == plan


def test_plan_can_be_stated(monkeypatch):
    monkeypatch.setenv("GEMINI_PLAN", "paid")
    assert llm_analyzer.plan_of("gemini", "gemini-3.5-flash-lite") == "paid"


def test_other_websites_cannot_drive_the_server(client):
    foreign = {"Origin": "https://evil.example"}
    assert client.post("/api/scan", headers=foreign, data={"path": "/"}).status_code == 403
    assert client.delete("/api/scans", headers=foreign).status_code == 403
    assert client.get("/", headers={"Host": "evil.example:5000"}).status_code == 403


@pytest.mark.parametrize("host", ["127.0.0.1:5000", "localhost:5000", "[::1]:5000"])
def test_own_page_is_accepted(client, host):
    headers = {"Host": host, "Origin": f"http://{host}"}
    assert client.delete("/api/cache", headers=headers).status_code == 200


def test_filter_says_which_files_are_left_out(client):
    files = [["app/src/views.py", 100],                          # 0 kept
             ["app/node_modules/lodash/index.js", 100],          # 1 folder
             ["app/node_modules/react/index.js", 100],           # 2 folder
             ["app/web/node_modules/x/a.js", 100],               # 3 folder
             ["app/static/jquery.min.js", 100],                  # 4 minified
             ["app/logo.png", 100]]                              # 5 unsupported
    body = client.post("/api/files/filter", json={"files": files}).get_json()
    assert body["keep"] == [0]
    assert body["skipped"] == {"dependency or build folder": 3,
                               "minified or type stubs": 1, "unsupported": 1}
    assert body["skipped_folders"] == {"app/node_modules": 2, "app/web/node_modules": 1}
    assert body["skipped_files"] == {"minified or type stubs": [4], "unsupported": [5]}
    assert body["kept_as"] == {}


def test_filter_marks_kept_files_that_are_not_code(client):
    files = [["app/a.py", 10], ["app/package-lock.json", 10], ["app/.env", 10], ["app.zip", 10]]
    body = client.post("/api/files/filter", json={"files": files}).get_json()
    assert body["keep"] == [0, 1, 2, 3]
    assert body["kept_as"] == {"1": "lockfile", "2": "checks", "3": "archive"}


def test_skipped_folder_keeps_a_project_called_build():
    from core import intake
    assert intake.skipped_folder("build/src/node_modules/a/b.js", "build") == "build/src/node_modules"


def test_file_inputs_are_not_inside_the_drop_zone(client):
    """Inside it, "Choose folder" opened the file picker instead."""
    from html.parser import HTMLParser

    class Page(HTMLParser):
        depth, inside, found = 0, set(), set()

        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "div" and (self.depth or attrs.get("id") == "drop"):
                self.depth += 1
            if tag == "input" and attrs.get("type") == "file":
                self.found.add(attrs["id"])
                if self.depth:
                    self.inside.add(attrs["id"])

        def handle_endtag(self, tag):
            if tag == "div" and self.depth:
                self.depth -= 1

    page = Page()
    page.feed(client.get("/").get_data(as_text=True))
    assert page.found == {"file-input", "dir-input"}
    assert not page.inside
