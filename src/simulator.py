from datetime import datetime, timezone
from pathlib import Path
import random
import uuid
import pandas as pd

USERS = ["a.sharma", "m.patel", "r.verma", "s.nair", "k.reddy", "j.chen", "svc_backup"]
ADMINS = ["admin_secops", "root_infra", "db_admin"]
INT_IPS = ["10.10.14.21", "10.10.18.102", "10.10.22.17", "192.168.10.54", "192.168.10.77"]
EXT_IPS = ["192.0.2.44", "198.51.100.23", "203.0.113.15", "203.0.113.92"]
HOSTS = ["auth-gw-01", "app-prod-02", "db-core-01", "filesrv-03", "vpn-edge-01", "bastion-01"]
LOCS = ["Bengaluru-HQ", "Mumbai-DC", "Hyderabad-Office", "Internal-VLAN"]
EXT_LOCS = ["Unfamiliar-Geo-A (Simulated)", "Anonymous-Proxy (Simulated)"]

SCENARIOS = [
    "brute_force",
    "data_exfiltration",
    "privilege_escalation",
    "port_scan",
    "geo_anomaly_vpn",
    "api_abuse",
]


class EventSimulator:
    def __init__(self, seed=None):
        self.rng = random.Random(seed)

    def generate_event(self, scenario=None, force_anomaly=False, anomaly_rate=0.25):
        is_anom = bool(force_anomaly or (self.rng.random() < anomaly_rate))
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        uid = f"EVT-{uuid.uuid4().hex[:8].upper()}"

        if not is_anom:
            hr = self.rng.choices(
                range(24),
                weights=[1] * 6 + [5, 9, 14, 18, 18, 18, 16, 18, 18, 16, 14, 10, 6, 3, 2, 1, 1, 1],
                k=1,
            )[0]
            et = self.rng.choices(
                ["USER_LOGIN", "FILE_ACCESS", "API_REQUEST", "VPN_CONNECTION", "DATA_TRANSFER"],
                [30, 25, 25, 12, 8],
            )[0]
            user = self.rng.choice(USERS)
            fa = self.rng.choices([0, 1, 2], [84, 13, 3])[0]
            status = "FAILED" if fa > 0 and self.rng.random() < 0.35 else "SUCCESS"
            kb = round(self.rng.uniform(250, 3200) if et == "DATA_TRANSFER" else self.rng.uniform(15, 900), 1)
            src_ip = self.rng.choice(INT_IPS)
            dst_host = self.rng.choice(HOSTS)
            loc = self.rng.choice(LOCS)
            rpm = round(self.rng.uniform(1, 20), 1)
            priv = 2 if user.startswith("svc_") else 1
            ports = self.rng.choices([1, 2, 3], [75, 20, 5])[0]
            geo = round(self.rng.uniform(0.01, 0.14), 3)
        else:
            sc = scenario or self.rng.choice(SCENARIOS)
            hr = self.rng.choice([1, 2, 3, 4, 23])
            src_ip = self.rng.choice(EXT_IPS)
            loc = self.rng.choice(EXT_LOCS)
            if sc == "brute_force":
                et, status, user, dst_host = "AUTH_FAILURE_BURST", "FAILED", self.rng.choice(ADMINS), "auth-gw-01"
                fa, kb, rpm, priv, ports, geo = self.rng.randint(20, 60), 65.0, 145.0, 3, 2, 0.92
            elif sc == "data_exfiltration":
                et, status, user, dst_host = "DATA_TRANSFER", "SUCCESS", self.rng.choice(ADMINS), "db-core-01"
                fa, kb, rpm, priv, ports, geo = 1, round(self.rng.uniform(55000, 190000), 1), 95.0, 2, 4, 0.81
            elif sc == "privilege_escalation":
                et, status, user, dst_host = "PRIVILEGE_ESCALATION", "SUCCESS", self.rng.choice(ADMINS), "bastion-01"
                fa, kb, rpm, priv, ports, geo = 9, 2400.0, 72.0, 3, 6, 0.78
            elif sc == "port_scan":
                et, status, user, dst_host = "PORT_SCAN_DETECTED", "FAILED", self.rng.choice(USERS), "vpn-edge-01"
                fa, kb, rpm, priv, ports, geo = 14, 180.0, 220.0, 1, self.rng.randint(35, 110), 0.90
            elif sc == "geo_anomaly_vpn":
                et, status, user, dst_host = "VPN_CONNECTION", "SUCCESS", self.rng.choice(USERS), "vpn-edge-01"
                fa, kb, rpm, priv, ports, geo = 8, 11500.0, 64.0, 2, 5, 0.96
            else:
                et, status, user, dst_host = "API_REQUEST", "FAILED", self.rng.choice(USERS), "app-prod-02"
                fa, kb, rpm, priv, ports, geo = 22, 19500.0, 260.0, 2, 4, 0.88

        off_hours = int(hr < 6 or hr >= 22)
        return {
            "event_uid": uid,
            "timestamp": ts,
            "source_ip": src_ip,
            "dest_host": dst_host,
            "username": user,
            "event_type": et,
            "status": status,
            "location": loc,
            "failed_attempts": fa,
            "bytes_transferred_kb": kb,
            "requests_per_min": rpm,
            "hour_of_day": hr,
            "is_off_hours": off_hours,
            "privilege_level": priv,
            "unique_ports_accessed": ports,
            "geo_risk_score": geo,
            "raw_message": f"{et} user={user} src={src_ip} dst={dst_host} status={status}",
        }


def generate_sample_csv(output_path, rows=120, seed=42):
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    sim = EventSimulator(seed=seed)
    n_anom = max(1, int(rows * 0.16))
    n_norm = max(1, rows - n_anom)
    records = [sim.generate_event(force_anomaly=False) for _ in range(n_norm)] + [
        sim.generate_event(scenario=SCENARIOS[i % len(SCENARIOS)], force_anomaly=True) for i in range(n_anom)
    ]
    pd.DataFrame(records).to_csv(out, index=False)
    return out