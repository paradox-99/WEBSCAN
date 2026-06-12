"""WEBSCAN — Flask web interface with side-by-side tool comparison."""
import sys
from pathlib import Path

from flask import Flask, render_template_string, request, jsonify, send_file
from werkzeug.utils import secure_filename

sys.path.insert(0, str(Path(__file__).parent))

from core.llm_analyzer import analyze_file
from tools import bandit_runner, eslint_runner, phpcs_runner
from report.report_generator import generate as generate_pdf

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024  # 2 MB
UPLOAD_DIR = Path(__file__).parent / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)
ALLOWED_EXTS = {".py", ".js", ".jsx", ".php"}

_TOOL_NAME = {"python": "Bandit", "javascript": "ESLint", "php": "PHPCS"}

# ── HTML template ──────────────────────────────────────────────────────────────
_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WEBSCAN — LLM Vulnerability Scanner</title>
<style>
  :root{
    --h:#2c3e50;--acc:#3498db;--hi:#e74c3c;--med:#e67e22;
    --lo:#f39c12;--ok:#27ae60;--err:#8e44ad;--tool:#16a085;
  }
  *{box-sizing:border-box;margin:0;padding:0}
  body{font-family:'Segoe UI',sans-serif;background:#f0f2f5;color:#333;font-size:14px}
  header{background:var(--h);color:#fff;padding:16px 32px;display:flex;align-items:center;gap:12px}
  header h1{font-size:1.5rem;font-weight:700}
  header span{font-size:.8rem;opacity:.7;margin-left:4px}
  main{max-width:1300px;margin:28px auto;padding:0 16px}

  /* ── Upload card ── */
  .card{background:#fff;border-radius:10px;box-shadow:0 2px 10px rgba(0,0,0,.08);padding:24px;margin-bottom:22px}
  .card h2{font-size:1rem;color:var(--h);margin-bottom:14px;padding-bottom:8px;border-bottom:2px solid var(--acc)}
  .drop-zone{border:2px dashed #ccc;border-radius:8px;padding:32px;text-align:center;cursor:pointer;transition:.2s}
  .drop-zone:hover,.drop-zone.drag-over{border-color:var(--acc);background:#f0f8ff}
  .drop-zone input{display:none}
  .btn{display:inline-block;padding:9px 22px;border:none;border-radius:6px;font-size:.9rem;cursor:pointer;transition:.15s;font-weight:600}
  .btn-primary{background:var(--acc);color:#fff}
  .btn-primary:hover{background:#2176ae}
  .btn-success{background:var(--ok);color:#fff;text-decoration:none}
  .btn-success:hover{background:#1e8449}

  /* ── Progress ── */
  #progress{display:none;margin-top:14px}
  .progress-bar{height:6px;background:#e0e0e0;border-radius:3px;overflow:hidden}
  .progress-fill{height:100%;background:var(--acc);animation:prog 1.8s ease-in-out infinite}
  @keyframes prog{0%{width:5%}50%{width:80%}100%{width:5%}}
  #status-text{margin-top:7px;font-size:.82rem;color:#666}

  /* ── Summary bar ── */
  .summary-bar{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:18px}
  .stat-box{flex:1;min-width:100px;background:#f8f9fa;border-radius:8px;padding:12px;text-align:center;border-top:3px solid #ddd}
  .stat-box.hi{border-color:var(--hi)}
  .stat-box.med{border-color:var(--med)}
  .stat-box.lo{border-color:var(--lo)}
  .stat-box.ok{border-color:var(--ok)}
  .stat-box.tool-border{border-color:var(--tool)}
  .stat-num{font-size:1.6rem;font-weight:700;color:var(--h)}
  .stat-label{font-size:.72rem;color:#888;margin-top:3px}

  /* ── Two-column results layout ── */
  #results-section{display:none}
  .results-grid{display:grid;grid-template-columns:1fr 1fr;gap:18px}
  @media(max-width:800px){.results-grid{grid-template-columns:1fr}}
  .panel{background:#fff;border-radius:10px;box-shadow:0 2px 10px rgba(0,0,0,.08);padding:20px}
  .panel-title{font-size:.95rem;font-weight:700;margin-bottom:12px;padding-bottom:8px;display:flex;align-items:center;gap:8px}
  .panel-title.ws{border-bottom:2px solid var(--acc);color:var(--acc)}
  .panel-title.tool{border-bottom:2px solid var(--tool);color:var(--tool)}
  .panel-badge{font-size:.7rem;padding:2px 8px;border-radius:10px;color:#fff;font-weight:700}
  .panel-badge.ws{background:var(--acc)}
  .panel-badge.tool{background:var(--tool)}

  /* ── Finding cards ── */
  .finding{border-left:4px solid #ccc;padding:10px 14px;margin-bottom:10px;border-radius:0 6px 6px 0;background:#fafafa}
  .finding.high  {border-color:var(--hi);background:#fff6f6}
  .finding.medium{border-color:var(--med);background:#fffaf5}
  .finding.low   {border-color:var(--lo);background:#fffef0}
  .finding.none  {border-color:var(--ok);background:#f5fff8}
  .finding.error {border-color:var(--err);background:#fdf5ff}
  .finding.tool-finding{border-color:var(--tool);background:#f0faf8}
  .sev-badge{display:inline-block;padding:2px 9px;border-radius:10px;font-size:.7rem;font-weight:700;color:#fff;text-transform:uppercase}
  .sev-High  {background:var(--hi)}
  .sev-Medium{background:var(--med)}
  .sev-Low   {background:var(--lo);color:#333}
  .sev-None  {background:var(--ok)}
  .sev-Error {background:var(--err)}
  .sev-INFO  {background:#95a5a6;color:#fff}
  .fn-name{font-weight:700;font-size:.88rem;margin-bottom:4px;word-break:break-all}
  .meta{font-size:.75rem;color:#999;margin-bottom:5px}
  .fix-box{background:#eaf4fb;border:1px solid #aed6f1;border-radius:4px;padding:7px 10px;font-size:.8rem;margin-top:7px;line-height:1.5}
  .desc-text{font-size:.82rem;line-height:1.5;margin-top:5px;color:#444}

  /* ── Comparison table ── */
  .cmp-table{width:100%;border-collapse:collapse;font-size:.82rem}
  .cmp-table th{background:var(--h);color:#fff;padding:8px 12px;text-align:left}
  .cmp-table td{padding:7px 12px;border-bottom:1px solid #ecf0f1}
  .cmp-table tr:nth-child(even) td{background:#f8f9fa}
  .chk{color:var(--ok);font-weight:700}
  .cross{color:var(--hi);font-weight:700}
  .warn{color:var(--med)}

  .token-info{font-size:.75rem;color:#aaa;margin-top:10px}
  .api-error-banner{background:#fdf5ff;border:2px solid var(--err);border-radius:8px;padding:12px 16px;margin-bottom:12px;color:var(--err);font-weight:600;font-size:.85rem}
  .no-findings{color:#888;font-size:.85rem;padding:16px 0;text-align:center}
  .tool-error{color:#e67e22;font-size:.8rem;padding:8px;background:#fffbf5;border-radius:4px;margin-bottom:8px}
</style>
</head>
<body>
<header>
  <h1>&#128269; WEBSCAN</h1>
  <span>LLM-Powered Vulnerability Detection &nbsp;|&nbsp; Powered by Gemini</span>
</header>
<main>

<!-- Upload card -->
<div class="card">
  <h2>Upload Source File</h2>
  <div class="drop-zone" id="drop-zone" onclick="document.getElementById('file-input').click()">
    <p style="font-size:1.05rem;margin-bottom:6px">&#128196; Drop a file here or click to browse</p>
    <p style="font-size:.82rem;color:#999">Supported: .py &nbsp;&bull;&nbsp; .js &nbsp;&bull;&nbsp; .jsx &nbsp;&bull;&nbsp; .php</p>
    <input type="file" id="file-input" accept=".py,.js,.jsx,.php">
  </div>
  <div id="file-name" style="margin-top:10px;font-size:.88rem;color:#555"></div>
  <div style="margin-top:14px;display:flex;align-items:center;gap:12px">
    <button class="btn btn-primary" onclick="startScan()">&#128269; Scan for Vulnerabilities</button>
    <span id="tool-hint" style="font-size:.8rem;color:#888"></span>
  </div>
  <div id="progress">
    <div class="progress-bar"><div class="progress-fill"></div></div>
    <div id="status-text">Running WEBSCAN + tool analysis...</div>
  </div>
</div>

<!-- Results -->
<div id="results-section">

  <!-- Summary bar -->
  <div class="card" style="padding:20px">
    <h2>Scan Summary</h2>
    <div class="summary-bar" id="summary-bar"></div>
    <div style="margin-top:14px;overflow-x:auto">
      <table class="cmp-table" id="cmp-table">
        <thead><tr>
          <th>Function</th><th>Lines</th>
          <th id="ws-col-head">WEBSCAN (LLM)</th>
          <th id="tool-col-head">Tool</th>
        </tr></thead>
        <tbody id="cmp-body"></tbody>
      </table>
    </div>
  </div>

  <!-- Side-by-side panels -->
  <div class="results-grid">
    <!-- WEBSCAN panel -->
    <div class="panel">
      <div class="panel-title ws">
        &#129302; WEBSCAN
        <span class="panel-badge ws" id="ws-count-badge">0</span>
        <span style="margin-left:auto;font-size:.72rem;color:#aaa" id="ws-model-label"></span>
      </div>
      <div id="ws-findings"></div>
      <div class="token-info" id="token-info"></div>
    </div>

    <!-- Tool panel -->
    <div class="panel">
      <div class="panel-title tool">
        &#128295; <span id="tool-panel-name">Tool</span>
        <span class="panel-badge tool" id="tool-count-badge">0</span>
      </div>
      <div id="tool-findings"></div>
    </div>
  </div>

  <!-- Download button -->
  <div style="text-align:center;margin-top:18px;margin-bottom:8px">
    <a id="pdf-btn" class="btn btn-success" style="display:none" download>&#128196; Download PDF Report</a>
  </div>

</div><!-- /results-section -->
</main>

<script>
let selectedFile = null;

document.getElementById('file-input').addEventListener('change', e => {
  selectedFile = e.target.files[0];
  if (selectedFile) {
    document.getElementById('file-name').textContent = '&#128196; ' + selectedFile.name;
    const ext = selectedFile.name.split('.').pop().toLowerCase();
    const toolMap = {py:'Bandit', js:'ESLint', jsx:'ESLint', php:'PHPCS'};
    const tool = toolMap[ext] || '';
    document.getElementById('tool-hint').textContent =
      tool ? 'Will also run ' + tool + ' for comparison' : '';
  }
});

const dz = document.getElementById('drop-zone');
dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('drag-over'); });
dz.addEventListener('dragleave', () => dz.classList.remove('drag-over'));
dz.addEventListener('drop', e => {
  e.preventDefault(); dz.classList.remove('drag-over');
  selectedFile = e.dataTransfer.files[0];
  if (selectedFile) {
    document.getElementById('file-name').textContent = '&#128196; ' + selectedFile.name;
  }
});

async function startScan() {
  if (!selectedFile) { alert('Please select a file first.'); return; }
  document.getElementById('progress').style.display = 'block';
  document.getElementById('results-section').style.display = 'none';
  document.getElementById('status-text').textContent = 'Running WEBSCAN + tool analysis...';

  const fd = new FormData();
  fd.append('file', selectedFile);
  try {
    const resp = await fetch('/scan', { method: 'POST', body: fd });
    const data = await resp.json();
    document.getElementById('progress').style.display = 'none';
    if (data.error) { alert('Error: ' + data.error); return; }
    renderResults(data);
  } catch(err) {
    document.getElementById('progress').style.display = 'none';
    alert('Scan failed: ' + err.message);
  }
}

function renderResults(data) {
  document.getElementById('results-section').style.display = 'block';

  const ws        = data.webscan   || {};
  const toolData  = data.tool      || {};
  const toolName  = toolData.name  || 'Tool';
  const wsFinds   = ws.findings    || [];
  const toolFinds = toolData.findings || [];

  // ── column headers ──────────────────────────────────────────────────────────
  document.getElementById('tool-panel-name').textContent = toolName;
  document.getElementById('ws-col-head').textContent   = 'WEBSCAN (LLM)';
  document.getElementById('tool-col-head').textContent = toolName;

  // ── summary bar ─────────────────────────────────────────────────────────────
  const wsVuln   = wsFinds.filter(f => f.vulnerable).length;
  const toolVuln = toolFinds.filter(f => !f.error).length;
  const wsHigh   = wsFinds.filter(f => f.severity === 'High').length;
  const wsMed    = wsFinds.filter(f => f.severity === 'Medium').length;

  document.getElementById('summary-bar').innerHTML = `
    <div class="stat-box"><div class="stat-num">${wsFinds.length}</div><div class="stat-label">Functions</div></div>
    <div class="stat-box hi"><div class="stat-num" style="color:var(--hi)">${wsVuln}</div><div class="stat-label">WEBSCAN Vulns</div></div>
    <div class="stat-box hi"><div class="stat-num" style="color:var(--hi)">${wsHigh}</div><div class="stat-label">High</div></div>
    <div class="stat-box med"><div class="stat-num" style="color:var(--med)">${wsMed}</div><div class="stat-label">Medium</div></div>
    <div class="stat-box tool-border"><div class="stat-num" style="color:var(--tool)">${toolVuln}</div><div class="stat-label">${escHtml(toolName)} Findings</div></div>
    <div class="stat-box ok"><div class="stat-num" style="color:var(--h);font-size:1rem">${escHtml(ws.language||'')}</div><div class="stat-label">Language</div></div>
  `;

  // ── badge counts ────────────────────────────────────────────────────────────
  document.getElementById('ws-count-badge').textContent   = wsVuln + ' vulns';
  document.getElementById('tool-count-badge').textContent = toolVuln + ' findings';
  document.getElementById('ws-model-label').textContent   = ws.model || '';

  // ── comparison table ────────────────────────────────────────────────────────
  const tbody = document.getElementById('cmp-body');
  tbody.innerHTML = '';
  wsFinds.forEach(f => {
    const wsDetected   = !!f.vulnerable;
    const toolDetected = toolFinds.some(t =>
      !t.error && (t.line >= f.start_line && t.line <= f.end_line));
    const tr = document.createElement('tr');
    tr.innerHTML = `
      <td><b>${escHtml(f.function||'')}</b></td>
      <td style="color:#888">${f.start_line}–${f.end_line}</td>
      <td>${wsDetected
        ? '<span class="chk">&#10003; ' + escHtml(f.vuln_type||'Vulnerable') + '</span>'
        : '<span style="color:#888">&#10007; Clean</span>'}</td>
      <td>${toolDetected
        ? '<span class="chk">&#10003; Detected</span>'
        : (toolFinds[0]&&toolFinds[0].error
            ? '<span class="warn">&#9888; ' + escHtml(toolFinds[0].error.split('(')[0]) + '</span>'
            : '<span class="cross">&#10007; Missed</span>')}</td>
    `;
    tbody.appendChild(tr);
  });

  // ── WEBSCAN findings panel ──────────────────────────────────────────────────
  const wsContainer = document.getElementById('ws-findings');
  const allErrors = wsFinds.every(f => f.severity === 'Error');
  let wsHtml = '';
  if (allErrors && wsFinds[0]) {
    const msg = (wsFinds[0].description||'').replace(/^[⚠️ ]+/,'');
    wsHtml += `<div class="api-error-banner">&#9888; ${escHtml(msg)}</div>`;
  }
  if (wsFinds.length === 0) {
    wsHtml = '<div class="no-findings">No functions found to analyse.</div>';
  } else {
    wsHtml += wsFinds.map(f => {
      const sev     = f.severity || 'None';
      const isError = sev === 'Error';
      const cls     = isError ? 'error' : (f.vulnerable ? sev.toLowerCase() : 'none');
      const desc    = f.description || f.explanation
                    || (isError ? 'API call failed.' : f.vulnerable ? 'Vulnerable.' : 'No issue found.');
      return `<div class="finding ${cls}">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px">
          <div class="fn-name">${escHtml(f.function||'')}()</div>
          <span class="sev-badge sev-${sev}">${sev}</span>
        </div>
        <div class="meta">Lines ${f.start_line}&ndash;${f.end_line}</div>
        ${(!isError && f.vuln_type) ? `<div style="font-size:.78rem"><b>Type:</b> ${escHtml(f.vuln_type)}</div>` : ''}
        ${(!isError && f.owasp_category) ? `<div style="font-size:.78rem"><b>OWASP:</b> ${escHtml(f.owasp_category)}</div>` : ''}
        <div class="desc-text">${escHtml(desc)}</div>
        ${f.fix ? `<div class="fix-box"><b>Fix:</b> ${escHtml(f.fix)}</div>` : ''}
      </div>`;
    }).join('');
  }
  wsContainer.innerHTML = wsHtml;

  document.getElementById('token-info').textContent =
    `Model: ${ws.model||'?'} | Tokens: ${ws.total_tokens||0} (in: ${ws.total_input_tokens||0}, out: ${ws.total_output_tokens||0})`;

  // ── Tool findings panel ─────────────────────────────────────────────────────
  const toolContainer = document.getElementById('tool-findings');
  let toolHtml = '';

  if (toolFinds.length === 0) {
    toolHtml = `<div class="no-findings">${escHtml(toolName)} found no issues.</div>`;
  } else if (toolFinds[0] && toolFinds[0].error) {
    toolHtml = `<div class="tool-error">&#9888; ${escHtml(toolFinds[0].error)}</div>
      <div class="no-findings" style="color:#bbb">No results from ${escHtml(toolName)}.</div>`;
  } else {
    toolHtml = toolFinds.map(t => {
      const sev = (t.severity||'MEDIUM').toUpperCase();
      const sevCls = sev === 'HIGH' ? 'High' : sev === 'LOW' ? 'Low' : 'Medium';
      const label  = t.vuln_type || t.test_name || t.message || t.code || 'Finding';
      const detail = t.message || t.code || '';
      const lineNo = t.line_number || t.line || '?';
      return `<div class="finding tool-finding">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px">
          <div class="fn-name">${escHtml(label)}</div>
          <span class="sev-badge sev-${sevCls}">${sev}</span>
        </div>
        <div class="meta">Line ${lineNo}</div>
        ${detail && detail !== label ? `<div class="desc-text">${escHtml(detail)}</div>` : ''}
        ${t.test_id ? `<div style="font-size:.75rem;color:#aaa;margin-top:4px">ID: ${escHtml(t.test_id)}</div>` : ''}
      </div>`;
    }).join('');
  }
  toolContainer.innerHTML = toolHtml;

  // ── PDF button ──────────────────────────────────────────────────────────────
  if (data.pdf_path) {
    const btn = document.getElementById('pdf-btn');
    btn.href = '/download_report';
    btn.style.display = 'inline-block';
  }
}

function escHtml(str) {
  return String(str||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}
</script>
</body>
</html>"""

_last_result: dict | None = None
_last_pdf:    str  | None = None


@app.route("/")
def index():
    return render_template_string(_HTML)


@app.route("/scan", methods=["POST"])
def scan():
    global _last_result, _last_pdf

    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400
    f = request.files["file"]
    if not f.filename:
        return jsonify({"error": "Empty filename"}), 400

    ext = Path(f.filename).suffix.lower()
    if ext not in ALLOWED_EXTS:
        return jsonify({"error": f"Unsupported file type: {ext}"}), 400

    fname     = secure_filename(f.filename)
    save_path = UPLOAD_DIR / fname
    f.save(str(save_path))

    lang_map = {".py": "python", ".js": "javascript", ".jsx": "javascript", ".php": "php"}
    language = lang_map[ext]

    # ── Run WEBSCAN (LLM) ──────────────────────────────────────────────────────
    try:
        ws_result = analyze_file(str(save_path), language)
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500

    # ── Run comparison tool ────────────────────────────────────────────────────
    tool_name = _TOOL_NAME[language]
    if language == "python":
        tool_findings = bandit_runner.run(str(save_path))
    elif language == "javascript":
        tool_findings = eslint_runner.run(str(save_path))
    else:
        tool_findings = phpcs_runner.run(str(save_path))

    # ── Build combined response ────────────────────────────────────────────────
    combined = {
        "webscan": ws_result,
        "tool": {
            "name":     tool_name,
            "language": language,
            "findings": tool_findings,
        },
    }
    _last_result = combined

    # ── Generate PDF ───────────────────────────────────────────────────────────
    try:
        pdf_out = str(save_path.with_suffix(".pdf"))
        generate_pdf(ws_result, output_path=pdf_out)
        _last_pdf = pdf_out
        combined["pdf_path"] = pdf_out
    except Exception:
        pass

    return jsonify(combined)


@app.route("/download_report")
def download_report():
    if _last_pdf and Path(_last_pdf).exists():
        return send_file(_last_pdf, as_attachment=True,
                         download_name="webscan_report.pdf",
                         mimetype="application/pdf")
    return jsonify({"error": "No report available"}), 404


if __name__ == "__main__":
    app.run(debug=True, port=5000, use_reloader=False)
