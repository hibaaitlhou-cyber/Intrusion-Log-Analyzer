from collections import defaultdict
from typing import List, Dict, Tuple
from datetime import datetime, timedelta

class IntrusionDetector:
    """
    Detects potential security threats based on parsed log entries.
    """

    def __init__(self, 
                 brute_force_threshold: int = 5, 
                 time_window_minutes: int = 2,
                 freq_threshold: int = 100):
        
        self.brute_force_threshold = brute_force_threshold
        self.time_window = timedelta(minutes=time_window_minutes)
        self.freq_threshold = freq_threshold
        
        # State tracking
        self.failed_logins: Dict[str, List[datetime]] = defaultdict(list)
        self.request_counts: Dict[str, int] = defaultdict(int)
        self.alerts: List[Dict] = []
        self.suspicious_ips = set()
        
        # Configuration
        self.sensitive_endpoints = {'/admin', '/login', '/config', '/.env', '/config.php'}
        self.blacklisted_ips = {'10.0.0.5', '192.168.1.99'} # Example blacklist

    def analyze(self, log_entry: Dict):
        """Analyzes a single log entry against detection rules."""
        if not log_entry:
             return

        ip = log_entry['ip']
        endpoint = log_entry['endpoint']
        status = log_entry['status']
        timestamp = log_entry['datetime']

        self.request_counts[ip] += 1

        self._check_blacklist(ip, timestamp)
        self._check_sensitive_access(ip, endpoint, timestamp)
        self._check_brute_force(ip, endpoint, status, timestamp)
        # Note: Frequency check is usually done after all logs are processed or periodically
        
    def finalize_analysis(self):
        """Perform checks that require all logs to be processed (e.g., total frequency)."""
        for ip, count in self.request_counts.items():
            if count >= self.freq_threshold:
                 self._add_alert("High Frequency", ip, f"{count} requests detected. Potential DoS or scanning.", "Medium", None)

    def _check_blacklist(self, ip: str, timestamp):
        """Detects if IP is in the blacklist."""
        if ip in self.blacklisted_ips:
            self._add_alert("Blacklisted IP", ip, "Access from known malicious IP.", "High", timestamp)

    def _check_sensitive_access(self, ip: str, endpoint: str, timestamp):
        """Detects access to sensitive files or administrative endpoints."""
        if endpoint in self.sensitive_endpoints:
            self._add_alert("Sensitive Endpoint Access", ip, f"Accessed {endpoint}", "Medium", timestamp)

    def _check_brute_force(self, ip: str, endpoint: str, status: int, timestamp):
        """Detects brute force attacks (multiple failed logins within a time window)."""
        if endpoint == '/login' and status == 401:
            if timestamp:
                self.failed_logins[ip].append(timestamp)
                self._clean_old_failed_logins(ip, timestamp)

                if len(self.failed_logins[ip]) >= self.brute_force_threshold:
                    self._add_alert("Brute Force Attack", ip, 
                                   f"{len(self.failed_logins[ip])} failed login attempts within time window.", 
                                   "High", timestamp)
                    # Clear to prevent continuous alerting for the same block, or keep to show persistence.
                    # self.failed_logins[ip].clear() 

    def _clean_old_failed_logins(self, ip: str, current_time):
        """Removes failed login timestamps that fall outside the time window."""
        valid_times = [t for t in self.failed_logins[ip] if current_time - t <= self.time_window]
        self.failed_logins[ip] = valid_times

    def _add_alert(self, attack_type: str, ip: str, message: str, severity: str, timestamp):
        """Helper to add an alert and mark IP as suspicious."""
        self.alerts.append({
            "timestamp": str(timestamp) if timestamp else "Unknown",
            "type": attack_type,
            "ip": ip,
            "severity": severity,
            "message": message
        })
        self.suspicious_ips.add(ip)

    def get_summary(self) -> Dict:
        """Generates a summary report of the analysis."""
        attack_types = defaultdict(int)
        for alert in self.alerts:
            attack_types[alert['type']] += 1

        top_ips = sorted(self.request_counts.items(), key=lambda item: item[1], reverse=True)[:5]

        return {
            "total_alerts": len(self.alerts),
            "suspicious_ips_count": len(self.suspicious_ips),
            "suspicious_ips": list(self.suspicious_ips),
            "attack_types": dict(attack_types),
            "top_requesting_ips": dict(top_ips)
        }
