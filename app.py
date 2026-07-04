from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from phishing_detector import PhishingModel, assess_prevention, extract_signals
from phishing_detector.model import load_training_csv


ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "models" / "phishing_model.json"
DATA_PATH = ROOT / "data" / "training_urls.csv"
HOST = os.environ.get("HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8080"))


def load_or_train_model() -> PhishingModel:
    if MODEL_PATH.exists():
        return PhishingModel.load(MODEL_PATH)

    model = PhishingModel()
    model.train(load_training_csv(DATA_PATH))
    model.save(MODEL_PATH)
    return model


MODEL = load_or_train_model()


def analyze(text: str) -> dict:
    prediction = MODEL.predict(text)
    signals = extract_signals(text)
    result = assess_prevention(prediction, signals)
    result["input"] = text
    return result


class Handler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        if self.path in {"/", "/index.html"}:
            self.respond(200, render_html(), "text/html; charset=utf-8")
            return
        self.respond_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        if self.path != "/api/analyze":
            self.respond_json(404, {"error": "Not found"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            text = str(payload.get("text", "")).strip()
            if not text:
                self.respond_json(400, {"error": "Field 'text' is required"})
                return
            self.respond_json(200, analyze(text))
        except json.JSONDecodeError:
            self.respond_json(400, {"error": "Invalid JSON"})
        except Exception as exc:
            self.respond_json(500, {"error": str(exc)})

    def respond_json(self, status: int, payload: dict) -> None:
        self.respond(status, json.dumps(payload, indent=2), "application/json")

    def respond(self, status: int, body: str, content_type: str) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)

    def log_message(self, format: str, *args) -> None:
        return


def render_html() -> str:
    return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Phishing Detection and Prevention</title>
  <style>
    :root {
      color-scheme: light;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      --ink: #172033;
      --muted: #657085;
      --line: #d8dee8;
      --paper: #f6f8fb;
      --panel: #ffffff;
      --danger: #b42318;
      --warn: #b54708;
      --review: #175cd3;
      --allow: #067647;
    }

    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      background: var(--paper);
      color: var(--ink);
    }

    header {
      padding: 28px clamp(18px, 4vw, 56px) 18px;
      border-bottom: 1px solid var(--line);
      background: #ffffff;
    }

    h1 {
      margin: 0;
      font-size: clamp(24px, 4vw, 38px);
      letter-spacing: 0;
    }

    .subtitle {
      max-width: 860px;
      margin-top: 8px;
      color: var(--muted);
      line-height: 1.5;
    }

    main {
      display: grid;
      grid-template-columns: minmax(0, 1.05fr) minmax(320px, 0.95fr);
      gap: 22px;
      padding: 24px clamp(18px, 4vw, 56px);
    }

    section {
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 18px;
    }

    label {
      display: block;
      font-weight: 700;
      margin-bottom: 10px;
    }

    textarea {
      width: 100%;
      min-height: 210px;
      resize: vertical;
      border: 1px solid #b8c2d4;
      border-radius: 6px;
      padding: 14px;
      font: inherit;
      line-height: 1.5;
    }

    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 14px;
    }

    button {
      border: 0;
      border-radius: 6px;
      padding: 11px 15px;
      font: inherit;
      font-weight: 700;
      cursor: pointer;
      background: #175cd3;
      color: white;
    }

    button.secondary {
      background: #e7ecf5;
      color: #172033;
    }

    .result-top {
      display: grid;
      grid-template-columns: repeat(3, 1fr);
      gap: 10px;
      margin-bottom: 14px;
    }

    .metric {
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 12px;
      min-height: 84px;
    }

    .metric span {
      display: block;
      color: var(--muted);
      font-size: 13px;
      margin-bottom: 7px;
    }

    .metric strong {
      display: block;
      font-size: 22px;
      overflow-wrap: anywhere;
      text-transform: capitalize;
    }

    .block { color: var(--danger); }
    .warn { color: var(--warn); }
    .review { color: var(--review); }
    .allow { color: var(--allow); }

    h2 {
      margin: 2px 0 12px;
      font-size: 18px;
    }

    ul {
      margin: 0;
      padding-left: 20px;
      color: #2c364a;
      line-height: 1.55;
    }

    .empty {
      color: var(--muted);
      line-height: 1.5;
    }

    @media (max-width: 860px) {
      main { grid-template-columns: 1fr; }
      .result-top { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <header>
    <h1>Phishing Detection and Prevention System</h1>
    <div class="subtitle">Analyze URLs or message text with a local ML classifier and explainable security controls.</div>
  </header>
  <main>
    <section>
      <label for="text">URL or message</label>
      <textarea id="text">https://secure-login-paypal.verify-account.example/reset</textarea>
      <div class="actions">
        <button id="analyze">Analyze</button>
        <button class="secondary" id="sample">Load sample</button>
      </div>
    </section>
    <section>
      <h2>Decision</h2>
      <div id="output" class="empty">Run an analysis to see the prevention decision, risk score, model confidence, and explainable signals.</div>
    </section>
  </main>
  <script>
    const text = document.querySelector("#text");
    const output = document.querySelector("#output");
    const samples = [
      "https://secure-login-paypal.verify-account.example/reset",
      "Your mailbox is full. Verify your account immediately at http://mail-security-check.example.com",
      "https://www.microsoft.com/en-us/security",
      "Team meeting moved to Thursday at 10 AM"
    ];

    function list(items) {
      if (!items.length) return "<p class='empty'>No major signals found.</p>";
      return "<ul>" + items.map(item => `<li>${escapeHtml(item)}</li>`).join("") + "</ul>";
    }

    function escapeHtml(value) {
      return String(value).replace(/[&<>"']/g, char => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
      }[char]));
    }

    async function analyze() {
      output.textContent = "Analyzing...";
      const response = await fetch("/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text: text.value })
      });
      const data = await response.json();
      if (!response.ok) {
        output.innerHTML = `<p class="empty">${escapeHtml(data.error || "Analysis failed")}</p>`;
        return;
      }

      output.innerHTML = `
        <div class="result-top">
          <div class="metric"><span>Decision</span><strong class="${data.decision}">${escapeHtml(data.decision)}</strong></div>
          <div class="metric"><span>Risk score</span><strong>${data.risk_score}/100</strong></div>
          <div class="metric"><span>ML confidence</span><strong>${Math.round(data.confidence * 100)}%</strong></div>
        </div>
        <h2>Signals</h2>
        ${list(data.signals)}
        <h2 style="margin-top:16px">Recommended actions</h2>
        ${list(data.recommended_actions)}
      `;
    }

    document.querySelector("#analyze").addEventListener("click", analyze);
    document.querySelector("#sample").addEventListener("click", () => {
      text.value = samples[Math.floor(Math.random() * samples.length)];
      analyze();
    });
  </script>
</body>
</html>"""


def main() -> None:
    server = HTTPServer((HOST, PORT), Handler)
    print(f"Phishing Detection and Prevention System running at http://{HOST}:{PORT}")
    server.serve_forever()


if __name__ == "__main__":
    main()
