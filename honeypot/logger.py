import json
import sqlite3
import logging
import os
from datetime import datetime
from threading import Lock


class HoneypotLogger:
    """
    Logs intrusion events to:
    - Console (color-coded by threat level)
    - logs/events.json  (append-only JSON lines)
    - logs/intrude_x.db (SQLite database)
    """

    LOG_DIR = "logs"
    JSON_LOG = "logs/events.json"
    DB_PATH  = "logs/intrude_x.db"

    COLORS = {
        "LOW":      "\033[32m",   # green
        "MEDIUM":   "\033[33m",   # yellow
        "HIGH":     "\033[31m",   # red
        "CRITICAL": "\033[35m",   # magenta
        "RESET":    "\033[0m",
    }

    def __init__(self):
        os.makedirs(self.LOG_DIR, exist_ok=True)
        self._lock = Lock()
        self._init_db()
        self._init_file_logger()
        self.event_count = 0

    # ------------------------------------------------------------------ #
    #  Setup                                                               #
    # ------------------------------------------------------------------ #

    def _init_db(self):
        conn = sqlite3.connect(self.DB_PATH)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp    TEXT,
                src_ip       TEXT,
                src_port     INTEGER,
                honeypot_port INTEGER,
                service      TEXT,
                payload      TEXT,
                threat_level TEXT,
                country      TEXT,
                tags         TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS ip_stats (
                ip           TEXT PRIMARY KEY,
                hit_count    INTEGER DEFAULT 0,
                first_seen   TEXT,
                last_seen    TEXT,
                max_threat   TEXT
            )
        """)
        conn.commit()
        conn.close()

    def _init_file_logger(self):
        logging.basicConfig(
            filename="logs/intrude_x.log",
            level=logging.INFO,
            format="%(asctime)s %(message)s"
        )
        self.file_logger = logging.getLogger("IntrudeX")

    # ------------------------------------------------------------------ #
    #  Public API                                                          #
    # ------------------------------------------------------------------ #

    def log_event(self, event: dict):
        with self._lock:
            self.event_count += 1
            self._print_event(event)
            self._write_json(event)
            self._write_db(event)
            self.file_logger.info(json.dumps(event))

    def get_stats(self) -> dict:
        conn = sqlite3.connect(self.DB_PATH)
        cur = conn.cursor()

        cur.execute("SELECT COUNT(*) FROM events")
        total = cur.fetchone()[0]

        cur.execute("""
            SELECT src_ip, COUNT(*) as cnt
            FROM events
            GROUP BY src_ip
            ORDER BY cnt DESC
            LIMIT 10
        """)
        top_ips = [{"ip": r[0], "count": r[1]} for r in cur.fetchall()]

        cur.execute("""
            SELECT service, COUNT(*) as cnt
            FROM events
            GROUP BY service
            ORDER BY cnt DESC
        """)
        by_service = {r[0]: r[1] for r in cur.fetchall()}

        cur.execute("""
            SELECT threat_level, COUNT(*) as cnt
            FROM events
            GROUP BY threat_level
        """)
        by_threat = {r[0]: r[1] for r in cur.fetchall()}

        cur.execute("""
            SELECT timestamp, src_ip, service, threat_level, payload
            FROM events
            ORDER BY id DESC
            LIMIT 20
        """)
        recent = [
            {
                "timestamp":    r[0],
                "src_ip":       r[1],
                "service":      r[2],
                "threat_level": r[3],
                "payload":      r[4][:80] if r[4] else "",
            }
            for r in cur.fetchall()
        ]

        conn.close()
        return {
            "total_events": total,
            "top_ips":       top_ips,
            "by_service":    by_service,
            "by_threat":     by_threat,
            "recent_events": recent,
        }

    # ------------------------------------------------------------------ #
    #  Internal writers                                                    #
    # ------------------------------------------------------------------ #

    def _print_event(self, event: dict):
        level  = event.get("threat_level", "LOW")
        color  = self.COLORS.get(level, "")
        reset  = self.COLORS["RESET"]
        ts     = event["timestamp"][:19]
        ip     = event["src_ip"]
        svc    = event["service"]
        tags   = ", ".join(event.get("tags", [])) or "none"
        payload = (event.get("payload","")[:60] + "...") if len(event.get("payload","")) > 60 else event.get("payload","")

        print(
            f"{color}[{ts}] {level:8s} | {ip:15s} | {svc:8s} | "
            f"Tags: {tags} | Payload: {payload}{reset}"
        )

    def _write_json(self, event: dict):
        with open(self.JSON_LOG, "a") as f:
            f.write(json.dumps(event) + "\n")

    def _write_db(self, event: dict):
        try:
            conn = sqlite3.connect(self.DB_PATH)
            conn.execute("""
                INSERT INTO events
                  (timestamp, src_ip, src_port, honeypot_port, service,
                   payload, threat_level, country, tags)
                VALUES (?,?,?,?,?,?,?,?,?)
            """, (
                event["timestamp"],
                event["src_ip"],
                event["src_port"],
                event["honeypot_port"],
                event["service"],
                event.get("payload", ""),
                event["threat_level"],
                event.get("country", "Unknown"),
                json.dumps(event.get("tags", [])),
            ))

            conn.execute("""
                INSERT INTO ip_stats (ip, hit_count, first_seen, last_seen, max_threat)
                VALUES (?, 1, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    hit_count = hit_count + 1,
                    last_seen = excluded.last_seen,
                    max_threat = CASE
                        WHEN excluded.max_threat = 'CRITICAL' THEN 'CRITICAL'
                        WHEN max_threat = 'CRITICAL' THEN 'CRITICAL'
                        WHEN excluded.max_threat = 'HIGH' THEN 'HIGH'
                        WHEN max_threat = 'HIGH' THEN 'HIGH'
                        WHEN excluded.max_threat = 'MEDIUM' THEN 'MEDIUM'
                        WHEN max_threat = 'MEDIUM' THEN 'MEDIUM'
                        ELSE 'LOW'
                    END
            """, (
                event["src_ip"],
                event["timestamp"],
                event["timestamp"],
                event["threat_level"],
            ))

            conn.commit()
            conn.close()
        except Exception as e:
            pass
