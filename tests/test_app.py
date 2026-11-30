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
