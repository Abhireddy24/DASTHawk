#!/usr/bin/env python3
"""
DASTHawk v3 — Accurate DAST Scanner
Every finding is verified with at least two independent signals.
Run: python app.py  →  http://localhost:5000
"""
import json, queue, threading, uuid
from flask import Flask, render_template, request, jsonify, Response
from flask_cors import CORS
from scanner.engine import ScanEngine

app = Flask(__name__)
CORS(app)
scan_queues = {}

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan/start", methods=["POST"])
def start_scan():
    data      = request.json or {}
    target    = data.get("url", "").strip().rstrip("/")
    checks    = data.get("checks", ["sqli","xss","ssrf","idor","logic","headers"])
    depth     = int(data.get("depth", 2))
    rate      = data.get("rate", "medium")
    max_pages = int(data.get("max_pages", 20))
    if not target:
        return jsonify({"error": "No target URL"}), 400
    sid = str(uuid.uuid4())[:8]
    q   = queue.Queue()
    scan_queues[sid] = q
    engine = ScanEngine(target, checks, depth, rate, max_pages)
    threading.Thread(target=engine.run, args=(q,), daemon=True).start()
    return jsonify({"scan_id": sid})

@app.route("/api/scan/stream/<sid>")
def stream(sid):
    q = scan_queues.get(sid)
    if not q:
        return jsonify({"error": "Unknown scan"}), 404
    def gen():
        while True:
            try:
                msg = q.get(timeout=90)
                yield f"data: {json.dumps(msg)}\n\n"
                if msg.get("type") == "done":
                    break
            except queue.Empty:
                yield "data: {\"type\":\"ping\"}\n\n"
        scan_queues.pop(sid, None)
    return Response(gen(), mimetype="text/event-stream",
                    headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no"})

@app.route("/api/report", methods=["POST"])
def report():
    data = request.json or {}
    from scanner.report import build_report
    return jsonify({"report": build_report(data.get("target","?"), data.get("findings",[]))})

if __name__ == "__main__":
    print("\n" + "="*50)
    print("  DASTHawk v3  →  http://localhost:5000")
    print("="*50 + "\n")
    app.run(debug=True, host="0.0.0.0", port=5000, threaded=True)
