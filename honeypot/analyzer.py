import re
import socket
import ipaddress


class ThreatAnalyzer:
    """
    Analyzes captured payloads and assigns:
    - threat_level : LOW / MEDIUM / HIGH / CRITICAL
    - tags         : list of attack-type labels
    - country      : best-effort geolocation (no external API)
    """

    # ------------------------------------------------------------------ #
    #  Known-bad patterns                                                  #
    # ------------------------------------------------------------------ #

    CRITICAL_PATTERNS = [
        # Command injection
        r"(?:;|\||&&)\s*(?:cat|wget|curl|bash|sh|python|perl|nc|ncat|netcat)",
        # Reverse shells
        r"(?:bash|sh)\s+-i\s+>&?\s*/dev/tcp",
        r"nc\s+.*-e\s+/bin",
        # Web shells
        r"(?:eval|exec|system|passthru|shell_exec)\s*\(",
        r"<\?php.*(?:eval|system|exec)",
        # SQL injection with destructive ops
        r"(?:DROP|TRUNCATE|DELETE FROM)\s+\w+",
        # Metasploit marker
        r"MSFVENOM|meterpreter",
    ]

    HIGH_PATTERNS = [
        r"(?:UNION|SELECT|INSERT|UPDATE)\s+.*(?:FROM|INTO|SET)",
        r"(?:root|admin|administrator)\s*[:=]\s*\S+",  # cred brute
        r"(?:wget|curl)\s+https?://",
        r"/etc/(?:passwd|shadow|hosts)",
        r"(?:chmod|chown)\s+[0-7]{3,4}",
        r"\.\.\/\.\.\/",           # path traversal
        r"(?:nmap|masscan|zmap)",  # scanner fingerprints
    ]

    MEDIUM_PATTERNS = [
        r"(?:ls|dir|whoami|id|uname|ifconfig|ipconfig)",
        r"(?:GET|POST|PUT|DELETE)\s+/",
        r"User-Agent:.*(?:python|go-http|curl|wget|libwww)",
        r"(?:password|passwd|pwd)\s*[:=]",
        r"Authorization:\s*Basic",
    ]

    # Attack-type tagging rules  {tag: pattern}
    TAG_RULES = {
        "SQL_INJECTION":      r"(?:UNION|SELECT|INSERT|DROP|SLEEP\(|BENCHMARK)",
        "COMMAND_INJECTION":  r"(?:;|\|)\s*(?:ls|cat|whoami|id|sh|bash)",
        "BRUTE_FORCE":        r"(?:root|admin|test|guest|user)\s*[:=]\s*\S+",
        "PATH_TRAVERSAL":     r"\.\.\/|\.\.\\",
        "REVERSE_SHELL":      r"/dev/tcp|nc\s+-e|bash\s+-i",
        "SCANNER":            r"(?:nmap|masscan|zmap|shodan|censys)",
        "WEBSHELL":           r"<\?php|eval\(|system\(|exec\(",
        "CREDENTIAL_STUFFING":r"(?:login|auth|token)\s*[:=]\s*\S+",
        "PORT_SCAN":          r"",   # detected by service, not payload
        "XSS":                r"<script|javascript:|onerror\s*=",
        "LFI":                r"/etc/passwd|/proc/self|/var/log",
    }

    # Services that attract specific attacks
    SERVICE_THREAT_BOOST = {
        "SSH":    1,
        "FTP":    1,
        "MySQL":  2,
        "Telnet": 1,
        "VNC":    1,
    }

    # Private IP ranges
    _PRIVATE_NETS = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
    ]

    def __init__(self):
        self._compile_patterns()

    def _compile_patterns(self):
        flags = re.IGNORECASE | re.DOTALL
        self._critical = [re.compile(p, flags) for p in self.CRITICAL_PATTERNS]
        self._high     = [re.compile(p, flags) for p in self.HIGH_PATTERNS]
        self._medium   = [re.compile(p, flags) for p in self.MEDIUM_PATTERNS]
        self._tags     = {
            tag: re.compile(pat, flags)
            for tag, pat in self.TAG_RULES.items()
            if pat
        }

    # ------------------------------------------------------------------ #
    #  Public API                                                          #
    # ------------------------------------------------------------------ #

    def assess_threat(self, payload: str, service: str) -> str:
        if not payload:
            return "LOW"

        boost = self.SERVICE_THREAT_BOOST.get(service, 0)

        for pat in self._critical:
            if pat.search(payload):
                return "CRITICAL"

        for pat in self._high:
            if pat.search(payload):
                return "CRITICAL" if boost >= 2 else "HIGH"

        for pat in self._medium:
            if pat.search(payload):
                return "HIGH" if boost >= 1 else "MEDIUM"

        return "LOW"

    def tag_attack(self, payload: str, service: str) -> list:
        tags = []
        if not payload:
            tags.append("PORT_SCAN")
            return tags

        for tag, pattern in self._tags.items():
            if pattern.search(payload):
                tags.append(tag)

        if not tags:
            tags.append("PROBE")

        return tags

    def geolocate(self, ip: str) -> str:
        """
        Lightweight geo without external API.
        Returns 'Private', 'Loopback', or tries a reverse-DNS hint.
        """
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_loopback:
                return "Loopback"
            if addr.is_private:
                return "Private Network"
            if addr.is_multicast:
                return "Multicast"
            # Attempt reverse DNS for a country hint
            try:
                hostname = socket.gethostbyaddr(ip)[0]
                tld = hostname.rsplit(".", 1)[-1].upper()
                if len(tld) == 2:
                    return tld
                return "Unknown"
            except Exception:
                return "Unknown"
        except ValueError:
            return "Invalid IP"
