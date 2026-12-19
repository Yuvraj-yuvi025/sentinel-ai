from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "sentinel_ai.db"
MODEL_PATH = DATA_DIR / "isolation_forest.joblib"
SAMPLE_CSV = DATA_DIR / "sample_security_logs.csv"
SAMPLE_CSV_PATH = str(SAMPLE_CSV)
APP_TITLE = "SENTINEL AI — Cybersecurity SOC Command"

COLORS = {
    "bg": "#070D1A", "panel": "#0F1B2E", "card": "#132238", "border": "#1E3A5F",
    "cyan": "#00E5FF", "blue": "#3B82F6", "text": "#E6F1FF", "muted": "#8FA6C9",
    "LOW": "#10B981", "MEDIUM": "#38BDF8", "HIGH": "#FFB020", "CRITICAL": "#FF3B5C",
}
SEVERITIES = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
SEVERITY_COLORS = {k: COLORS[k] for k in SEVERITIES}
TRIAGE = ["OPEN", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"]

FEATURES = [
    "failed_attempts", "bytes_transferred_kb", "requests_per_min", "hour_of_day",
    "is_off_hours", "privilege_level", "unique_ports_accessed", "geo_risk_score",
    "status_failed", "event_type_risk",
]
FEATURE_LABELS = {
    "failed_attempts": "Failed Logins", "bytes_transferred_kb": "Transfer (KB)",
    "requests_per_min": "Req/Min", "hour_of_day": "Hour (0-23)",
    "is_off_hours": "Off-Hours", "privilege_level": "Privilege Level",
    "unique_ports_accessed": "Unique Ports", "geo_risk_score": "Geo Risk Score",
    "status_failed": "Action Denied", "event_type_risk": "Event Sensitivity",
}
EVENT_RISK = {
    "USER_LOGIN": 1.0, "FILE_ACCESS": 1.2, "API_REQUEST": 1.1, "VPN_CONNECTION": 1.4,
    "CONFIG_CHANGE": 2.2, "DATA_TRANSFER": 2.0, "AUTH_FAILURE_BURST": 2.8,
    "PRIVILEGE_ESCALATION": 3.0, "PORT_SCAN_DETECTED": 3.2,
}
PLAYBOOKS = {
    "AUTH_FAILURE_BURST": ("T1110 - Brute Force Indicator", [
        "Confirm whether the user experienced SSO or password-sync issues.",
        "Verify Multi-Factor Authentication (MFA) is enforced on the account.",
        "Apply temporary rate limiting or lockout policy on the auth gateway.",
        "Audit source IP and review correlated VPN/IAM session logs.",
    ]),
    "DATA_TRANSFER": ("T1048 - Unusual Data Egress Indicator", [
        "Verify with the user/owner whether an authorized backup or export occurred.",
        "Inspect DLP and proxy logs for destination domain verification.",
        "Review file audit logs to see which datasets were read prior to egress.",
        "Apply egress alerts or isolate the host for review if unauthorized.",
    ]),
    "PRIVILEGE_ESCALATION": ("T1548 - Privileged Elevation Review", [
        "Check for an approved change ticket or scheduled maintenance window.",
        "Inspect IAM role assignments, sudo logs, and admin group changes.",
        "Revoke temporary elevated tokens if unverified and notify the owner.",
        "Enforce just-in-time (JIT) privileged access policies.",
    ]),
    "PORT_SCAN_DETECTED": ("T1046 - Network Service Discovery Indicator", [
        "Check if an authorized IT inventory or vulnerability scan is scheduled.",
        "Verify internal firewall and VLAN segmentation rules for the source host.",
        "Inspect running processes on the source host for unexpected utilities.",
        "Monitor adjacent hosts for follow-on authentication anomalies.",
    ]),
    "VPN_CONNECTION": ("T1078.004 - Anomalous Remote Access Indicator", [
        "Verify recent travel or remote work status out-of-band with the user.",
        "Compare endpoint device posture against managed corporate inventory.",
        "Require fresh MFA re-authentication and review active session tokens.",
        "Audit post-login actions for unexpected file or admin activity.",
    ]),
    "API_REQUEST": ("T1106 - Anomalous API Request Rate Indicator", [
        "Inspect API gateway logs to distinguish misconfigured scripts from probing.",
        "Enforce per-token rate limits and rotate keys if leakage is suspected.",
        "Review API authorization scopes to enforce least privilege.",
        "Enable alerting on sustained 401/403 authorization error bursts.",
    ]),
}