"""
IntrudeX Web Dashboard
Run: python -m honeypot.dashboard   (separate terminal)
Visit: http://localhost:5000
"""

from flask import Flask, jsonify, render_template_string
from honeypot.logger import HoneypotLogger

app = Flask(__name__)
logger = HoneypotLogger()

# ------------------------------------------------------------------ #
#  HTML Template (single-file dashboard)                              #
# ------------------------------------------------------------------ #

DASHBOARD_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>IntrudeX - Threat Monitor</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Orbitron:wght@700&display=swap');

  :root {
    --bg:       #0a0e17;
    --panel:    #0f1623;
    --border:   #1e2d45;
    --green:    #00ff88;
    --yellow:   #ffcc00;
    --red:      #ff3355;
    --magenta:  #ff00ff;
    --blue:     #00aaff;
    --text:     #c8d8e8;
    --dim:      #556677;
  }

  * { box-sizing: border-box; margin: 0; padding: 0; }

  body {
    background: var(--bg);
    color: var(--text);
    font-family: 'Share Tech Mono', monospace;
    font-size: 13px;
    min-height: 100vh;
  }

  header {
    background: var(--panel);
    border-bottom: 1px solid var(--border);
    padding: 16px 24px;
    display: flex;
    align-items: center;
    gap: 16px;
  }

  header h1 {
    font-family: 'Orbitron', sans-serif;
    font-size: 22px;
    color: var(--green);
    letter-spacing: 4px;
    text-shadow: 0 0 12px var(--green);
  }

  .blink {
    width: 10px; height: 10px;
    background: var(--green);
    border-radius: 50%;
    box-shadow: 0 0 8px var(--green);
    animation: blink 1.2s infinite;
  }
  @keyframes blink { 0%,100%{opacity:1} 50%{opacity:0.1} }

  .subtitle { color: var(--dim); margin-left: auto; }

  main {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 12px;
    padding: 16px;
  }

  .stat-card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 16px;
    text-align: center;
  }
  .stat-card .label { color: var(--dim); font-size: 11px; margin-bottom: 8px; }
  .stat-card .value { font-family: 'Orbitron', sans-serif; font-size: 28px; color: var(--blue); }

  .full-width { grid-column: 1 / -1; }
  .half-width { grid-column: span 2; }

  .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 16px;
  }
  .panel h2 {
    font-family: 'Orbitron', sans-serif;
    font-size: 12px;
    color: var(--blue);
    letter-spacing: 2px;
    margin-bottom: 12px;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--border);
  }

  table { width: 100%; border-collapse: collapse; }
  th { color: var(--dim); font-size: 11px; text-align: left; padding: 4px 8px; }
  td { padding: 6px 8px; border-bottom: 1px solid var(--border); }
  tr:last-child td { border-bottom: none; }

  .badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 3px;
    font-size: 11px;
    font-weight: bold;
  }
  .LOW      { background: #003322; color: var(--green); border: 1px solid var(--green); }
  .MEDIUM   { background: #332200; color: var(--yellow); border: 1px solid var(--yellow); }
  .HIGH     { background: #330011; color: var(--red); border: 1px solid var(--red); }
  .CRITICAL { background: #220033; color: var(--magenta); border: 1px solid var(--magenta); animation: glow .8s infinite alternate; }
  @keyframes glow { from { box-shadow: 0 0 4px var(--magenta); } to { box-shadow: 0 0 14px var(--magenta); } }

  .bar-row { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; }
  .bar-label { width: 80px; color: var(--dim); }
  .bar-track { flex: 1; background: #1a2030; height: 8px; border-radius: 4px; overflow: hidden; }
  .bar-fill  { height: 100%; background: var(--blue); border-radius: 4px; transition: width .4s; }
  .bar-count { width: 30px; text-align: right; color: var(--text); }

  footer {
    text-align: center;
    padding: 12px;
    color: var(--dim);
    font-size: 11px;
    border-top: 1px solid var(--border);
  }
</style>
</head>
<body>

<header>
  <div class="blink"></div>
  <h1>INTRUDEX</h1>
  <span style="color:var(--dim)">Intelligent Honeypot Threat Monitor</span>
  <span class="subtitle" id="clock"></span>
</header>

<main>
  <!-- Stat cards -->
  <div class="stat-card">
    <div class="label">TOTAL INTRUSIONS</div>
    <div class="value" id="total">-</div>
  </div>
  <div class="stat-card">
    <div class="label">CRITICAL ALERTS</div>
    <div class="value" style="color:var(--magenta)" id="critical">-</div>
  </div>
  <div class="stat-card">
    <div class="label">UNIQUE IPs</div>
    <div class="value" style="color:var(--yellow)" id="unique_ips">-</div>
  </div>
  <div class="stat-card">
    <div class="label">TOP SERVICE HIT</div>
    <div class="value" style="color:var(--red);font-size:18px" id="top_service">-</div>
  </div>

  <!-- Recent events -->
  <div class="panel full-width">
    <h2>&#9888; LIVE INTRUSION FEED</h2>
    <table>
      <thead><tr>
        <th>TIMESTAMP</th><th>SRC IP</th><th>SERVICE</th>
        <th>THREAT</th><th>PAYLOAD PREVIEW</th>
      </tr></thead>
      <tbody id="events-body">
        <tr><td colspan="5" style="color:var(--dim);text-align:center">Waiting for intrusions...</td></tr>
      </tbody>
    </table>
  </div>

  <!-- Top IPs -->
  <div class="panel half-width">
    <h2>&#127754; TOP ATTACKER IPs</h2>
    <div id="top-ips"></div>
  </div>

  <!-- By service -->
  <div class="panel half-width">
    <h2>&#9881; ATTACKS BY SERVICE</h2>
    <div id="by-service"></div>
  </div>
</main>

<footer>IntrudeX v1.0 &mdash; Auto-refresh every 5s &mdash; All rights reserved</footer>

<script>
  // Clock
  setInterval(() => {
    document.getElementById('clock').textContent = new Date().toLocaleString();
  }, 1000);

  // Fetch stats
  async function refresh() {
    try {
      const res  = await fetch('/api/stats');
      const data = await res.json();

      document.getElementById('total').textContent = data.total_events;
      document.getElementById('critical').textContent = data.by_threat['CRITICAL'] || 0;
      document.getElementById('unique_ips').textContent = data.top_ips.length;

      const topSvc = Object.entries(data.by_service).sort((a,b)=>b[1]-a[1])[0];
      document.getElementById('top_service').textContent = topSvc ? topSvc[0] : '-';

      // Events table
      const tbody = document.getElementById('events-body');
      if (data.recent_events.length === 0) return;
      tbody.innerHTML = data.recent_events.map(e => `
        <tr>
          <td>${e.timestamp.replace('T',' ').slice(0,19)}</td>
          <td>${e.src_ip}</td>
          <td>${e.service}</td>
          <td><span class="badge ${e.threat_level}">${e.threat_level}</span></td>
          <td style="color:#889aaa;max-width:300px;overflow:hidden;text-overflow:ellipsis">${escHtml(e.payload)}</td>
        </tr>
      `).join('');

      // Top IPs bars
      const maxIp = data.top_ips[0]?.count || 1;
      document.getElementById('top-ips').innerHTML = data.top_ips.slice(0,8).map(ip => `
        <div class="bar-row">
          <div class="bar-label">${ip.ip}</div>
          <div class="bar-track"><div class="bar-fill" style="width:${(ip.count/maxIp*100).toFixed(1)}%;background:var(--red)"></div></div>
          <div class="bar-count">${ip.count}</div>
        </div>
      `).join('');

      // By service bars
      const svcEntries = Object.entries(data.by_service).sort((a,b)=>b[1]-a[1]);
      const maxSvc = svcEntries[0]?.[1] || 1;
      document.getElementById('by-service').innerHTML = svcEntries.map(([svc,cnt]) => `
        <div class="bar-row">
          <div class="bar-label">${svc}</div>
          <div class="bar-track"><div class="bar-fill" style="width:${(cnt/maxSvc*100).toFixed(1)}%"></div></div>
          <div class="bar-count">${cnt}</div>
        </div>
      `).join('');

    } catch(err) { console.error(err); }
  }

  function escHtml(s) {
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
  }

  refresh();
  setInterval(refresh, 5000);
</script>
</body>
</html>
"""


# ------------------------------------------------------------------ #
#  Routes                                                             #
# ------------------------------------------------------------------ #

@app.route("/")
def index():
    return render_template_string(DASHBOARD_HTML)


@app.route("/api/stats")
def stats():
    return jsonify(logger.get_stats())


def run_dashboard(host="0.0.0.0", port=5000, debug=False):
    print(f"\n[*] Dashboard running at http://localhost:{port}")
    app.run(host=host, port=port, debug=debug)


if __name__ == "__main__":
    run_dashboard()
