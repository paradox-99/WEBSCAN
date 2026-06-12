from flask import Flask, request, jsonify, render_template_string
import os
import json
from analyzer import analyze_file
from taint import run_taint_analysis
from flask import send_file
from report import generate_report

app = Flask(__name__)
UPLOAD_FOLDER = "/tmp/webscan_uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

# ─── HTML Template ────────────────────────────────────────────────────────────

HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>WEBSCAN — Vulnerability Scanner</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; min-height: 100vh; }

        header { background: #1e293b; padding: 20px 40px; border-bottom: 1px solid #334155; }
        header h1 { font-size: 24px; color: #38bdf8; }
        header p  { font-size: 13px; color: #94a3b8; margin-top: 4px; }

        .container { max-width: 900px; margin: 40px auto; padding: 0 20px; }

        .upload-box {
            background: #1e293b;
            border: 2px dashed #334155;
            border-radius: 12px;
            padding: 40px;
            text-align: center;
            margin-bottom: 30px;
        }
        .upload-box h2 { font-size: 18px; margin-bottom: 10px; color: #cbd5e1; }
        .upload-box p  { font-size: 13px; color: #64748b; margin-bottom: 20px; }

        input[type="file"] { display: none; }
        .file-label {
            background: #0ea5e9;
            color: white;
            padding: 10px 24px;
            border-radius: 8px;
            cursor: pointer;
            font-size: 14px;
            display: inline-block;
            margin-bottom: 12px;
        }
        .file-label:hover { background: #0284c7; }
        #file-name { font-size: 13px; color: #94a3b8; margin-bottom: 16px; }

        .scan-btn {
            background: #22c55e;
            color: white;
            border: none;
            padding: 12px 32px;
            border-radius: 8px;
            font-size: 15px;
            cursor: pointer;
            width: 100%;
        }
        .scan-btn:hover { background: #16a34a; }
        .scan-btn:disabled { background: #334155; cursor: not-allowed; }

        .loading { text-align: center; padding: 30px; color: #94a3b8; display: none; }
        .spinner {
            border: 3px solid #334155;
            border-top: 3px solid #38bdf8;
            border-radius: 50%;
            width: 36px; height: 36px;
            animation: spin 1s linear infinite;
            margin: 0 auto 12px;
        }
        @keyframes spin { to { transform: rotate(360deg); } }

        .results { display: none; }

        .summary-grid {
            display: grid;
            grid-template-columns: repeat(3, 1fr);
            gap: 16px;
            margin-bottom: 24px;
        }
        .summary-card {
            background: #1e293b;
            border-radius: 10px;
            padding: 20px;
            text-align: center;
        }
        .summary-card .number { font-size: 32px; font-weight: 700; }
        .summary-card .label  { font-size: 12px; color: #94a3b8; margin-top: 4px; }
        .total  .number { color: #38bdf8; }
        .vulns  .number { color: #f87171; }
        .clean  .number { color: #4ade80; }

        .section-title {
            font-size: 16px;
            font-weight: 600;
            color: #cbd5e1;
            margin: 24px 0 12px;
            padding-bottom: 8px;
            border-bottom: 1px solid #334155;
        }

        .vuln-card {
            background: #1e293b;
            border-radius: 10px;
            padding: 16px 20px;
            margin-bottom: 12px;
            border-left: 4px solid #f87171;
        }
        .vuln-card.medium { border-left-color: #fb923c; }
        .vuln-card.low    { border-left-color: #facc15; }

        .vuln-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }
        .vuln-name   { font-size: 15px; font-weight: 600; color: #f1f5f9; }
        .severity-badge {
            font-size: 11px;
            font-weight: 600;
            padding: 3px 10px;
            border-radius: 20px;
        }
        .HIGH   { background: #450a0a; color: #f87171; }
        .MEDIUM { background: #431407; color: #fb923c; }
        .LOW    { background: #422006; color: #facc15; }

        .vuln-meta { font-size: 12px; color: #64748b; margin-bottom: 8px; }
        .vuln-row  { font-size: 13px; margin-bottom: 6px; color: #cbd5e1; }
        .vuln-row span { color: #94a3b8; }

        .taint-card {
            background: #1e293b;
            border-radius: 10px;
            padding: 16px 20px;
            margin-bottom: 12px;
            border-left: 4px solid #a78bfa;
        }
        .taint-title { font-size: 14px; font-weight: 600; color: #c4b5fd; margin-bottom: 8px; }
        .taint-item  { font-size: 13px; color: #cbd5e1; margin-bottom: 4px; }

        .clean-list { display: flex; flex-wrap: wrap; gap: 8px; }
        .clean-pill {
            background: #052e16;
            color: #4ade80;
            font-size: 12px;
            padding: 4px 12px;
            border-radius: 20px;
        }

        .error-box {
            background: #450a0a;
            border: 1px solid #f87171;
            border-radius: 10px;
            padding: 16px 20px;
            color: #f87171;
            display: none;
        }
    </style>
</head>
<body>

<header>
    <h1>🔍 WEBSCAN</h1>
    <p>LLM-Powered White-Box Vulnerability Scanner for Web Applications</p>
</header>

<div class="container">

     <!-- Model Info Bar — hidden until scan completes -->
     <div id="model-bar" style="
         display: none;
         background: #1e293b;
         border: 1px solid #334155;
         border-radius: 10px;
         padding: 14px 20px;
         margin-bottom: 20px;
         display: none;
         align-items: center;
         justify-content: space-between;
         flex-wrap: wrap;
         gap: 12px;
     ">
         <div style="display:flex; align-items:center; gap:8px;">
             <span style="font-size:13px; color:#94a3b8;">Model:</span>
             <span id="model-name" style="
                 font-size:13px;
                 font-weight:600;
                 color:#38bdf8;
                 background:#0c2a3e;
                 padding:3px 10px;
                 border-radius:20px;
             "></span>
         </div>
         <div style="display:flex; gap:20px; flex-wrap:wrap;">
             <div style="text-align:center;">
                 <div id="input-tokens" style="font-size:18px; font-weight:700; color:#a78bfa;">0</div>
                 <div style="font-size:11px; color:#64748b;">Input Tokens</div>
             </div>
             <div style="text-align:center;">
                 <div id="output-tokens" style="font-size:18px; font-weight:700; color:#34d399;">0</div>
                 <div style="font-size:11px; color:#64748b;">Output Tokens</div>
             </div>
             <div style="text-align:center;">
                 <div id="total-tokens" style="font-size:18px; font-weight:700; color:#f59e0b;">0</div>
                 <div style="font-size:11px; color:#64748b;">Total Tokens</div>
             </div>
         </div>
     </div>

    <div class="upload-box">
        <h2>Upload Python Source File</h2>
        <p>Supports .py files — WEBSCAN will analyze all functions for OWASP Top 10 vulnerabilities</p>
        <label class="file-label" for="file-input">Choose File</label>
        <input type="file" id="file-input" accept=".py" onchange="updateFileName()">
        <div id="file-name">No file selected</div>
        <button class="scan-btn" id="scan-btn" onclick="startScan()" disabled>
            Start Security Scan
        </button>
    </div>

    <div class="error-box" id="error-box"></div>

    <div class="loading" id="loading">
        <div class="spinner"></div>
        <p>Scanning your code with AI... This may take a minute.</p>
    </div>

    <div class="results" id="results">

        <div class="summary-grid">
            <div class="summary-card total">
                <div class="number" id="total-count">0</div>
                <div class="label">Functions Scanned</div>
            </div>
            <div class="summary-card vulns">
                <div class="number" id="vuln-count">0</div>
                <div class="label">Vulnerabilities Found</div>
            </div>
            <div class="summary-card clean">
                <div class="number" id="clean-count">0</div>
                <div class="label">Clean Functions</div>
            </div>
        </div>

        <div style="text-align:right; margin-bottom: 16px;">
            <button onclick="downloadReport()" style="
                background: #7c3aed;
                color: white;
                border: none;
                padding: 10px 24px;
                border-radius: 8px;
                font-size: 14px;
                cursor: pointer;
            ">
                ⬇ Download PDF Report
            </button>
        </div>

        <div class="section-title">🔴 Vulnerabilities Detected</div>
        <div id="vuln-list"></div>

        <div class="section-title">🟣 Taint Analysis — Cross-Function Chains</div>
        <div id="taint-list"></div>

        <div class="section-title">✅ Clean Functions</div>
        <div class="clean-list" id="clean-list"></div>

    </div>
</div>

<script>
function updateFileName() {
    const input = document.getElementById('file-input');
    const label = document.getElementById('file-name');
    const btn   = document.getElementById('scan-btn');
    if (input.files.length > 0) {
        label.textContent = input.files[0].name;
        btn.disabled = false;
    }
}

let lastScanData = null;
let lastFilepath = null;

async function downloadReport() {
    if (!lastScanData) {
        showError("No scan results available. Run a scan first.");
        return;
    }

    try {
        const response = await fetch('/download_report', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                ...lastScanData,
                filepath: lastFilepath
            })
        });

        const blob = await response.blob();
        const url  = window.URL.createObjectURL(blob);
        const a    = document.createElement('a');
        a.href     = url;
        a.download = 'webscan_report.pdf';
        a.click();
        window.URL.revokeObjectURL(url);

    } catch (err) {
        showError('Download failed: ' + err.message);
    }
}

async function startScan() {
    const input = document.getElementById('file-input');
    if (!input.files.length) return;

    document.getElementById('results').style.display   = 'none';
    document.getElementById('error-box').style.display = 'none';
    document.getElementById('loading').style.display   = 'block';
    document.getElementById('scan-btn').disabled       = true;

    const formData = new FormData();
    formData.append('file', input.files[0]);

    try {
        const controller = new AbortController();
        // timeout after 5 minutes
        const timeoutId = setTimeout(() => controller.abort(), 300000);

        const response = await fetch('/scan', {
            method: 'POST',
            body: formData,
            signal: controller.signal
        });

        clearTimeout(timeoutId);
        const data = await response.json();
        lastScanData = data;
        lastFilepath = input.files[0].name;

        document.getElementById('loading').style.display = 'none';

        if (data.error) {
            showError(data.error);
            return;
        }

        renderResults(data);

    } catch (err) {
        document.getElementById('loading').style.display = 'none';
        if (err.name === 'AbortError') {
            showError('Scan timed out. Try a smaller file or wait and retry.');
        } else {
            showError('Scan failed: ' + err.message);
        }
    } finally {
        document.getElementById('scan-btn').disabled = false;
    }
}

function showError(msg) {
    const box = document.getElementById('error-box');
    box.textContent = '⚠ ' + msg;
    box.style.display = 'block';
}

function renderResults(data) {
    const findings = data.findings;
    const taint    = data.taint;

    // ── show model and token info ──
    const modelBar = document.getElementById('model-bar');
    modelBar.style.display = 'flex';
    document.getElementById('model-name').textContent     = data.model || 'Unknown';
    document.getElementById('input-tokens').textContent   = data.total_input_tokens  || 0;
    document.getElementById('output-tokens').textContent  = data.total_output_tokens || 0;
    document.getElementById('total-tokens').textContent   = data.total_tokens || 0;

    const vulnerable = findings.filter(f => f.vulnerable);
    const clean      = findings.filter(f => !f.vulnerable);

    document.getElementById('total-count').textContent = findings.length;
    document.getElementById('vuln-count').textContent  = vulnerable.length;
    document.getElementById('clean-count').textContent = clean.length;

    // vulnerabilities
    const vulnList = document.getElementById('vuln-list');
    vulnList.innerHTML = '';
    if (vulnerable.length === 0) {
        vulnList.innerHTML = '<p style="color:#4ade80;font-size:14px;">No vulnerabilities detected.</p>';
    } else {
        vulnerable.forEach(f => {
            const sev = (f.severity || 'LOW').toUpperCase();
            const cardClass = sev === 'HIGH' ? '' : sev === 'MEDIUM' ? 'medium' : 'low';
            vulnList.innerHTML += `
            <div class="vuln-card ${cardClass}">
                <div class="vuln-header">
                    <div class="vuln-name">${f.vuln_type}</div>
                    <span class="severity-badge ${sev}">${sev}</span>
                </div>
                <div class="vuln-meta">Function: ${f.function_name}() &nbsp;·&nbsp; Line ${f.line_number}</div>
                <div class="vuln-row"><span>Problem: </span>${f.explanation}</div>
                <div class="vuln-row"><span>Fix: </span>${f.fix}</div>
            </div>`;
        });
    }

    // taint analysis
    const taintList = document.getElementById('taint-list');
    taintList.innerHTML = '';
    if (taint.sink_findings && taint.sink_findings.length > 0) {
        taint.sink_findings.forEach(s => {
            taintList.innerHTML += `
            <div class="taint-card">
                <div class="taint-title">⚠ ${s.vuln_type} — Cross-Function Taint Chain</div>
                <div class="taint-item">Sink function: ${s.function}()</div>
                <div class="taint-item">Dangerous operation: ${s.sink}</div>
                <div class="taint-item">Line: ${s.line}</div>
            </div>`;
        });
    } else {
        taintList.innerHTML = '<p style="color:#94a3b8;font-size:14px;">No cross-function taint chains detected.</p>';
    }

    // clean functions
    const cleanList = document.getElementById('clean-list');
    cleanList.innerHTML = '';
    clean.forEach(f => {
        cleanList.innerHTML += `<span class="clean-pill">✓ ${f.function_name}()</span>`;
    });

    document.getElementById('results').style.display = 'block';
}
</script>

</body>
</html>
"""

# ─── Routes ───────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return render_template_string(HTML)

@app.route("/health")
def health():
    return jsonify({"status": "running"})


@app.route("/scan", methods=["POST"])
def scan():
    if "file" not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files["file"]

    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400

    if not file.filename.endswith(".py"):
        return jsonify({"error": "Only .py files are supported"}), 400

    filepath = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(filepath)

    try:
        # analyze_file now returns dict with findings + token info
        analysis  = analyze_file(filepath)
        taint     = run_taint_analysis(filepath)

        return jsonify({
            "findings":            analysis["findings"],
            "taint":               taint,
            "model":               analysis["model"],
            "total_input_tokens":  analysis["total_input_tokens"],
            "total_output_tokens": analysis["total_output_tokens"],
            "total_tokens":        analysis["total_tokens"]
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500
    

@app.route("/download_report", methods=["POST"])
def download_report():
    data = request.get_json()

    analysis_result = {
        "findings":            data["findings"],
        "model":               data.get("model", "Unknown"),
        "total_input_tokens":  data.get("total_input_tokens", 0),
        "total_output_tokens": data.get("total_output_tokens", 0),
        "total_tokens":        data.get("total_tokens", 0)
    }

    filepath    = data.get("filepath", "uploads/login_app.py")
    output_path = "/tmp/webscan_report.pdf"

    generate_report(analysis_result, filepath, output_path)

    return send_file(
        output_path,
        as_attachment=True,
        download_name="webscan_report.pdf",
        mimetype="application/pdf"
    )


if __name__ == "__main__":
    app.run(debug=True, threaded=True, use_reloader=False)