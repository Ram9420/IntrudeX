# 🛡️ IntrudeX — Intelligent Honeypot Threat Monitoring System

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?logo=python)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)
![Security](https://img.shields.io/badge/Domain-Cybersecurity-red)

> A Python-based honeypot system that captures, logs, and analyzes malicious network traffic in real time.

---

## 📌 Features

- **Multi-Port Honeypot Listeners** – Simulates SSH (22), FTP (21), Telnet (23), HTTP (80), MySQL (3306), VNC (5900), HTTP-Alt (8080)
- **Real-Time Threat Detection** – Classifies attacks as `LOW / MEDIUM / HIGH / CRITICAL`
- **Attack Tagging** – Identifies SQL Injection, Command Injection, Reverse Shells, Path Traversal, Brute Force, Web Shells, and more
- **Persistent Logging** – Events saved to JSON, plain log file, and SQLite database
- **Web Dashboard** – Live terminal-styled browser dashboard (auto-refreshes every 5s)
- **Attack Simulator** – Test your honeypot without real traffic

---

## 🗂️ Project Structure

```
IntrudeX/
├── main.py                  # Entry point
├── simulate_attack.py       # Attack simulator for testing
├── requirements.txt
├── .gitignore
├── README.md
└── honeypot/
    ├── __init__.py
    ├── server.py            # Multi-port listener threads
    ├── logger.py            # JSON + SQLite + file logging
    ├── analyzer.py          # Threat classification & tagging
    └── dashboard.py         # Flask web dashboard
```

---

## ⚙️ Setup

### 1. Clone the repo
```bash
git clone https://github.com/YOUR_USERNAME/IntrudeX.git
cd IntrudeX
```

### 2. Install dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the honeypot
```bash
# Ports below 1024 need sudo on Linux/Mac
sudo python main.py

# With live web dashboard
sudo python main.py --dashboard

# Custom ports only
python main.py --ports 8080 9090 4444
```

### 4. Open Dashboard
```
http://localhost:5000
```

### 5. Test with attack simulator (in another terminal)
```bash
python simulate_attack.py
```

---

## 📊 Dashboard Preview

The web dashboard shows:
- Total intrusion count
- Critical alert count  
- Live intrusion feed (last 20 events)
- Top attacker IPs with bar charts
- Attack distribution by service

---

## 🔍 Threat Levels

| Level    | Description                                      |
|----------|--------------------------------------------------|
| LOW      | Connection probe, no payload                     |
| MEDIUM   | Basic scans, user-agent fingerprinting           |
| HIGH     | Credential brute-force, path traversal, scanners |
| CRITICAL | Reverse shells, web shells, SQL DROP, RCE        |

---

## 🏷️ Attack Tags

`SQL_INJECTION` · `COMMAND_INJECTION` · `BRUTE_FORCE` · `PATH_TRAVERSAL`  
`REVERSE_SHELL` · `SCANNER` · `WEBSHELL` · `CREDENTIAL_STUFFING` · `XSS` · `LFI`

---

## 📁 Logs

| File                   | Format         | Contents                    |
|------------------------|----------------|-----------------------------|
| `logs/events.json`     | JSON Lines     | Every captured event        |
| `logs/intrude_x.log`   | Plain text     | Timestamped log file        |
| `logs/intrude_x.db`    | SQLite         | Queryable events + IP stats |

---

## ⚠️ Disclaimer

> This tool is intended for **educational and authorized security research only**.  
> Only deploy on systems and networks **you own or have explicit permission to monitor**.  
> Unauthorized use is illegal and unethical.

---

## 👨‍💻 Tech Stack

- **Python 3.8+** – Core language
- **Sockets** – Low-level TCP honeypot listeners
- **Threading** – Concurrent multi-port handling
- **SQLite** – Lightweight persistent storage
- **Flask** – Web dashboard backend
- **Regex** – Pattern-based threat detection

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
