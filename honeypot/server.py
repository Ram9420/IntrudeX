import socket
import threading
import time
import json
from datetime import datetime
from honeypot.logger import HoneypotLogger
from honeypot.analyzer import ThreatAnalyzer

# Fake service banners to fool attackers
BANNERS = {
    22:  b"SSH-2.0-OpenSSH_7.4\r\n",
    21:  b"220 FTP Server Ready\r\n",
    23:  b"\xff\xfb\x01\xff\xfb\x03\xff\xfd\x18Welcome to router console\r\n",
    80:  b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.29\r\nContent-Length: 0\r\n\r\n",
    3306: b"\x4a\x00\x00\x00\x0a\x35\x2e\x37\x2e\x33\x31\x00MySQL Honeypot\r\n",
    5900: b"RFB 003.008\n",
    8080: b"HTTP/1.1 200 OK\r\nServer: nginx/1.14.0\r\n\r\n",
}

PORT_NAMES = {
    22: "SSH", 21: "FTP", 23: "Telnet",
    80: "HTTP", 3306: "MySQL", 5900: "VNC", 8080: "HTTP-Alt"
}


class HoneypotListener(threading.Thread):
    """Single port listener thread"""

    def __init__(self, port, logger, analyzer):
        super().__init__(daemon=True)
        self.port = port
        self.logger = logger
        self.analyzer = analyzer
        self.running = True
        self.server_socket = None

    def run(self):
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.settimeout(1.0)
            self.server_socket.bind(("0.0.0.0", self.port))
            self.server_socket.listen(5)
            service = PORT_NAMES.get(self.port, f"PORT-{self.port}")
            print(f"  [+] Listening on port {self.port} ({service})")

            while self.running:
                try:
                    conn, addr = self.server_socket.accept()
                    t = threading.Thread(
                        target=self.handle_connection,
                        args=(conn, addr),
                        daemon=True
                    )
                    t.start()
                except socket.timeout:
                    continue
                except Exception:
                    break
        except OSError as e:
            print(f"  [!] Port {self.port} unavailable: {e}")

    def handle_connection(self, conn, addr):
        ip, port = addr
        service = PORT_NAMES.get(self.port, "UNKNOWN")
        timestamp = datetime.now().isoformat()

        try:
            # Send fake banner
            banner = BANNERS.get(self.port, b"Welcome\r\n")
            conn.sendall(banner)
            conn.settimeout(5)

            # Capture attacker payload
            try:
                data = conn.recv(4096)
                payload = data.decode("utf-8", errors="replace").strip()
            except Exception:
                payload = ""

            # Build event
            event = {
                "timestamp": timestamp,
                "src_ip": ip,
                "src_port": port,
                "honeypot_port": self.port,
                "service": service,
                "payload": payload,
                "threat_level": self.analyzer.assess_threat(payload, service),
                "country": self.analyzer.geolocate(ip),
                "tags": self.analyzer.tag_attack(payload, service),
            }

            self.logger.log_event(event)

        except Exception as e:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def stop(self):
        self.running = False
        if self.server_socket:
            try:
                self.server_socket.close()
            except Exception:
                pass


class HoneypotServer:
    """Manages all honeypot listeners"""

    DEFAULT_PORTS = [21, 22, 23, 80, 3306, 5900, 8080]

    def __init__(self, ports=None, logger=None, analyzer=None):
        self.ports = ports or self.DEFAULT_PORTS
        self.logger = logger or HoneypotLogger()
        self.analyzer = analyzer or ThreatAnalyzer()
        self.listeners = []

    def start(self):
        print("\n" + "="*50)
        print("  IntrudeX Honeypot System - ACTIVE")
        print("="*50)

        for port in self.ports:
            listener = HoneypotListener(port, self.logger, self.analyzer)
            listener.start()
            self.listeners.append(listener)

        print(f"\n  Total listeners: {len(self.listeners)}")
        print("  Waiting for intruders...\n")

    def stop(self):
        print("\n[*] Shutting down honeypot...")
        for listener in self.listeners:
            listener.stop()
        print("[*] All listeners stopped.")
