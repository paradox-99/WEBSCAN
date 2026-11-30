from core import components, framework_rules
from core.framework_context import laravel_routes
from core.frameworks import summary
from core.scanner import SKIP_DIRS, gather


def test_frameworks_are_detected_per_folder(project):
    root = project({
        "api/manage.py": "import django\n",
        "php/composer.json": '{"require": {"laravel/framework": "^11"}}',
        "web/package.json": '{"dependencies": {"next": "15"}}',
        "node/package.json": '{"dependencies": {"express": "4"}}',
        "nest/package.json": '{"dependencies": {"@nestjs/core": "10", "express": "4"}}',
        "ui/vite.config.ts": "export default {}\n",
    })
    found = {(f["folder"], f["name"]) for f in summary(gather([str(root)])["layouts"])}
    assert found == {("api", "Django"), ("php", "Laravel"), ("web", "Next.js"),
                     ("node", "Express"), ("nest", "NestJS"), ("ui", "Vite")}


def test_model_is_told_the_route_setup(project):
    root = project({
        "package.json": '{"dependencies": {"express": "4"}}',
        "src/app.js": "app.use(requireAuth);\n",
        "src/routes/u.js": "router.get('/u', async (req, res) => {\n"
                           "  const r = await db.query(req.query.q);\n  res.send(r);\n});\n",
    })
    chunk = next(c for c in gather([str(root)])["chunks"] if c["name"] == "GET /u")
    assert "app.use(requireAuth)" in chunk["context"]


def test_laravel_route_keeps_its_group():
    routes = "<?php\nRoute::middleware('auth')->group(function () {\n" \
             "    Route::post('/u', [UserController::class, 'update']);\n});\n"
    (found,) = laravel_routes(routes, "UserController")
    assert "middleware('auth')" in found and "/u" in found


def test_component_script_keeps_its_line_numbers():
    source = "<template>\n  <p/>\n</template>\n<script lang=\"ts\">\nconst a = 1\n</script>\n"
    script, grammar = components.script_of(source)
    assert grammar == "typescript"
    assert script.splitlines()[4] == "const a = 1"
    assert "<template>" not in script


def test_template_checks(project):
    root = project({"manage.py": "import django\n", "s/settings.py": "DEBUG = True\n",
                    "t/a.html": "<p>{{ bio|safe }}</p>\n"})
    layouts = gather([str(root)])["layouts"]
    hits = framework_rules.scan(layouts, SKIP_DIRS, False)
    assert {h["rule"] for found in hits.values() for h in found} == {
        "django-debug", "django-safe-filter"}
