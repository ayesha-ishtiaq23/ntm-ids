import csv
import os
from collections import Counter
from flask import Flask, jsonify, render_template_string, redirect, url_for

import config

app = Flask(__name__)

# HTML Page mein humne ek RESET button aur styling add kar di hai
HTML_PAGE = """
<!DOCTYPE html>
<html>
<head>
  <title>NTM-IDS Live Dashboard</title>
  <meta charset="utf-8">
  <style>
    :root {
      --bg: #0d1117;
      --panel: #161b22;
      --border: #30363d;
      --text: #c9d1d9;
      --accent: #58a6ff;
      --danger: #f85149;
      --success: #3fb950;
      --warning: #d29922;
    }
    * { box-sizing: border-box; }
    body {
      background: var(--bg);
      color: var(--text);
      font-family: 'Segoe UI', Arial, sans-serif;
      margin: 0;
      padding: 24px;
    }
    .header-container {
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 4px;
    }
    h1 {
      font-size: 22px;
      margin: 0;
    }
    .reset-btn {
      background-color: var(--danger);
      color: white;
      border: none;
      padding: 8px 16px;
      border-radius: 6px;
      font-weight: 600;
      cursor: pointer;
      font-size: 13px;
      transition: background 0.2s;
    }
    .reset-btn:hover {
      background-color: #b63b36;
    }
    .subtitle {
      color: #8b949e;
      font-size: 13px;
      margin-bottom: 24px;
    }
    .status-dot {
      display: inline-block;
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--success);
      margin-right: 6px;
      animation: pulse 1.5s infinite;
    }
    @keyframes pulse {
      0% { opacity: 1; } 50% { opacity: 0.3; } 100% { opacity: 1; }
    }
    .cards {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 16px;
      margin-bottom: 24px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px;
    }
    .card .label {
      font-size: 12px;
      color: #8b949e;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }
    .card .value {
      font-size: 28px;
      font-weight: 600;
      margin-top: 4px;
    }
    .value.danger { color: var(--danger); }
    .value.warning { color: var(--warning); }
    .value.accent { color: var(--accent); }

    .panel {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px;
      margin-bottom: 24px;
    }
    .panel h2 {
      font-size: 14px;
      margin: 0 0 12px 0;
      color: #8b949e;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13px;
    }
    th, td {
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
    }
    th { color: #8b949e; font-weight: 500; }
    tr:last-child td { border-bottom: none; }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 600;
    }
    .badge.scan { background: rgba(210,153,34,0.15); color: var(--warning); }
    .badge.flood { background: rgba(248,81,73,0.15); color: var(--danger); }
    .badge.other { background: rgba(88,166,255,0.15); color: var(--accent); }
    .empty-state {
      color: #8b949e;
      font-style: italic;
      padding: 20px 0;
      text-align: center;
    }
    .bar-row { display: flex; align-items: center; gap: 10px; margin-bottom: 8px; }
    .bar-label { width: 220px; font-size: 13px; flex-shrink: 0; }
    .bar-track { flex: 1; background: #0d1117; border-radius: 4px; height: 18px; overflow: hidden; }
    .bar-fill { height: 100%; background: var(--accent); }
    .bar-count { width: 30px; text-align: right; font-size: 13px; color: #8b949e; }
  </style>
</head>
<body>
  <div class="header-container">
    <h1>NTM-IDS &mdash; Live Monitoring Dashboard</h1>
    <form action="/reset-logs" method="POST" onsubmit="return confirm('Kya aap sach mein saara data saaf (0) karna chahte hain?');">
      <button type="submit" class="reset-btn">Reset All Logs (0)</button>
    </form>
  </div>
  <div class="subtitle"><span class="status-dot"></span>Auto-refreshing every 2 seconds &mdash; reading from logs/alerts_log.csv</div>

  <div class="cards">
    <div class="card">
      <div class="label">Total Alerts</div>
      <div class="value accent" id="total-alerts">0</div>
    </div>
    <div class="card">
      <div class="label">Port Scans Detected</div>
      <div class="value warning" id="scan-count">0</div>
    </div>
    <div class="card">
      <div class="label">Flood Attacks Detected</div>
      <div class="value danger" id="flood-count">0</div>
    </div>
    <div class="card">
      <div class="label">Unique Source IPs</div>
      <div class="value" id="unique-ips">0</div>
    </div>
  </div>

  <div class="panel">
    <h2>Top Source IPs</h2>
    <div id="ip-bars"><div class="empty-state">No alerts yet&hellip;</div></div>
  </div>

  <div class="panel">
    <h2>Live Alert Feed (most recent first)</h2>
    <table>
      <thead>
        <tr><th>Time</th><th>Attack Type</th><th>Source IP</th><th>Destination IP</th><th>Details</th></tr>
      </thead>
      <tbody id="alert-table-body">
        <tr><td colspan="5" class="empty-state">Waiting for alerts&hellip;</td></tr>
      </tbody>
    </table>
  </div>

  <script>
    function badgeClass(attackType) {
      if (attackType.toLowerCase().includes('scan')) return 'scan';
      if (attackType.toLowerCase().includes('flood')) return 'flood';
      return 'other';
    }

    async function refresh() {
      try {
        const res = await fetch('/api/data');
        const data = await res.json();

        document.getElementById('total-alerts').textContent = data.total;
        document.getElementById('scan-count').textContent = data.scan_count;
        document.getElementById('flood-count').textContent = data.flood_count;
        document.getElementById('unique-ips').textContent = data.unique_ips;

        const ipBars = document.getElementById('ip-bars');
        if (data.top_ips.length === 0) {
          ipBars.innerHTML = '<div class="empty-state">No alerts yet&hellip;</div>';
        } else {
          const maxCount = data.top_ips[0][1];
          ipBars.innerHTML = data.top_ips.map(([ip, count]) => `
            <div class="bar-row">
              <div class="bar-label">${ip}</div>
              <div class="bar-track"><div class="bar-fill" style="width:${(count/maxCount*100)}%"></div></div>
              <div class="bar-count">${count}</div>
            </div>
          `).join('');
        }

        const tbody = document.getElementById('alert-table-body');
        if (data.alerts.length === 0) {
          tbody.innerHTML = '<tr><td colspan="5" class="empty-state">Waiting for alerts&hellip;</td></tr>';
        } else {
          tbody.innerHTML = data.alerts.slice().reverse().slice(0, 30).map(a => `
            <tr>
              <td>${a.Timestamp}</td>
              <td><span class="badge ${badgeClass(a['Attack Type'])}">${a['Attack Type']}</span></td>
              <td>${a['Source IP']}</td>
              <td>${a['Destination IP']}</td>
              <td>${a['Details']}</td>
            </tr>
          `).join('');
        }
      } catch (e) {
        console.error('Dashboard refresh failed:', e);
      }
    }

    refresh();
    setInterval(refresh, 2000);
  </script>
</body>
</html>
"""

def read_alerts():
    if not os.path.exists(config.LOG_CSV_PATH):
        return []
    with open(config.LOG_CSV_PATH, "r", newline="") as f:
        return list(csv.DictReader(f))

@app.route("/")
def index():
    return render_template_string(HTML_PAGE)

@app.route("/api/data")
def api_data():
    alerts = read_alerts()
    attack_counts = Counter(a["Attack Type"] for a in alerts)
    ip_counts = Counter(a["Source IP"] for a in alerts)

    scan_count = sum(v for k, v in attack_counts.items() if "scan" in k.lower())
    flood_count = sum(v for k, v in attack_counts.items() if "flood" in k.lower())

    return jsonify({
        "total": len(alerts),
        "scan_count": scan_count,
        "flood_count": flood_count,
        "unique_ips": len(ip_counts),
        "top_ips": ip_counts.most_common(8),
        "alerts": alerts,
    })

# Yeh naya route logs ko automatically delete/clear kar dega
@app.route("/reset-logs", methods=["POST"])
def reset_logs():
    if os.path.exists(config.LOG_CSV_PATH):
        os.remove(config.LOG_CSV_PATH)
    if os.path.exists(config.LOG_TXT_PATH):
        os.remove(config.LOG_TXT_PATH)
    print("[SUCCESS] Log files cleared via Dashboard Button!")
    return redirect(url_for('index'))

if __name__ == "__main__":
    app.run(debug=False, port=5000)
