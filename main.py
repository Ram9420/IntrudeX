#!/usr/bin/env python3
"""
IntrudeX: Intelligent Honeypot-Based Threat Monitoring System
=============================================================
Usage:
    sudo python main.py              # run honeypot only
    sudo python main.py --dashboard  # run honeypot + web dashboard
    python main.py --ports 22 80 443 # custom ports
"""

import argparse
import threading
import signal
import sys
import time

from honeypot.server    import HoneypotServer
from honeypot.logger    import HoneypotLogger
from honeypot.analyzer  import ThreatAnalyzer


BANNER = r"""
  ___       _                  _     __  __
 |_ _|_ __ | |_ _ __ _   _  __| | ___\ \/ /
  | || '_ \| __| '__| | | |/ _` |/ _ \\  /
  | || | | | |_| |  | |_| | (_| |  __//  \
 |___|_| |_|\__|_|   \__,_|\__,_|\___/_/\_\

  Intelligent Honeypot Threat Monitoring System v1.0
  =====================================================
"""


def parse_args():
    parser = argparse.ArgumentParser(description="IntrudeX Honeypot")
    parser.add_argument(
        "--ports", nargs="+", type=int,
        default=[21, 22, 23, 80, 3306, 5900, 8080],
        help="Ports to listen on (default: 21 22 23 80 3306 5900 8080)"
    )
    parser.add_argument(
        "--dashboard", action="store_true",
        help="Launch web dashboard at http://localhost:5000"
    )
    parser.add_argument(
        "--dashboard-port", type=int, default=5000,
        help="Dashboard port (default: 5000)"
    )
    return parser.parse_args()


def main():
    args = parse_args()

    print(BANNER)

    logger   = HoneypotLogger()
    analyzer = ThreatAnalyzer()
    server   = HoneypotServer(
        ports    = args.ports,
        logger   = logger,
        analyzer = analyzer,
    )

    # Start honeypot listeners
    server.start()

    # Optionally start web dashboard in background thread
    if args.dashboard:
        from honeypot.dashboard import run_dashboard
        dash_thread = threading.Thread(
            target=run_dashboard,
            kwargs={"port": args.dashboard_port},
            daemon=True,
        )
        dash_thread.start()
        print(f"[*] Dashboard: http://localhost:{args.dashboard_port}\n")

    # Graceful shutdown on Ctrl+C
    def shutdown(sig, frame):
        print("\n\n[!] Interrupt received.")
        server.stop()
        stats = logger.get_stats()
        print(f"\n{'='*40}")
        print(f"  Session Summary")
        print(f"{'='*40}")
        print(f"  Total Events  : {stats['total_events']}")
        print(f"  Unique IPs    : {len(stats['top_ips'])}")
        print(f"  Threat Levels : {stats['by_threat']}")
        print(f"  By Service    : {stats['by_service']}")
        print(f"{'='*40}\n")
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)

    # Keep main thread alive
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        shutdown(None, None)


if __name__ == "__main__":
    main()
