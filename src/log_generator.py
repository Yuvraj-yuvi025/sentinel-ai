import random, uuid
from datetime import datetime, timedelta
import pandas as pd
from src.config import EVENT_RISK, SAMPLE_CSV

USERS = ["a.sharma", "m.patel", "r.verma", "s.nair", "k.reddy", "j.chen", "svc_backup"]
ADMINS = ["admin_secops", "root_infra", "db_admin"]
INT_IPS = ["10.10.14.21", "10.10.18.102", "10.10.22.17", "192.168.10.54", "192.168.10.77"]
TEST_IPS = ["192.0.2.44", "198.51.100.23", "203.0.113.15", "203.0.113.92"]
HOSTS = ["auth-gw-01", "app-prod-02", "db-core-01", "filesrv-03", "vpn-edge-01", "bastion-01"]
LOCS = ["Bengaluru-HQ", "Mumbai-DC", "Hyderabad-Office", "Internal-VLAN"]
EXT_LOCS = ["Unfamiliar-Geo-A (Simulated)", "Anonymous-Proxy (Simulated)"]

def _uid(p): return f"{p}-{uuid.uuid4().hex[:8].upper()}"

def make_normal(ts=None, origin="SIMULATED"):
    ts = ts or datetime.now()
    hr = random.choices(range(24), weights=[1]*6+[5,9,14,18,18,18,16,18,18,16,14,10,6,3,2,1,1,1], k=1)[0]
    ts = ts.replace(hour=hr, minute=random.randint(0,59), second=random.randint(0,59))
    et = random.choices(["USER_LOGIN","FILE_ACCESS","API_REQUEST","VPN_CONNECTION","DATA_TRANSFER"], [30,25,25,12,8])[0]
    u, ip, h = random.choice(USERS), random.choice(INT_IPS), random.choice(HOSTS)
    fa = random.choices([0,1,2], [84,13,3])[0]
    st = "FAILED" if fa > 0 and random.random() < 0.35 else "SUCCESS"
    kb = round(random.uniform(250, 3200) if et=="DATA_TRANSFER" else random.uniform(15, 900), 1)
    return {
        "event_uid": _uid("SIM" if origin=="SIMULATED" else "LOG"),
        "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"), "data_origin": origin,
        "source_ip": ip, "dest_host": h, "username": u, "event_type": et, "status": st,
        "location": random.choice(LOCS), "failed_attempts": fa, "bytes_transferred_kb": kb,
        "requests_per_min": round(random.uniform(1, 20), 1), "hour_of_day": hr,
        "is_off_hours": int(hr < 6 or hr >= 22), "privilege_level": 2 if u.startswith("svc_") else 1,
        "unique_ports_accessed": random.choices([1,2,3],[75,20,5])[0],
        "geo_risk_score": round(random.uniform(0.01, 0.14), 3),
        "raw_message": f"[{origin}] {et} by {u} ({ip} -> {h}) status={st} failed={fa} bytes={kb}KB",
    }

def make_suspicious(scenario=None, ts=None, origin="SIMULATED"):
    ts = ts or datetime.now()
    sc = scenario or random.choice(["brute_force","data_exfiltration","privilege_escalation","port_scan","geo_anomaly_vpn","api_abuse"])
    hr = random.choice([1, 2, 3, 4, 23])
    ts = ts.replace(hour=hr, minute=random.randint(0,59), second=random.randint(0,59))
    base = {"event_uid": _uid("SIM"), "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"), "data_origin": origin, "hour_of_day": hr, "is_off_hours": 1}
    if sc == "brute_force":
        fa, ip, u = random.randint(20, 60), random.choice(TEST_IPS), random.choice(ADMINS)
        base.update(source_ip=ip, dest_host="auth-gw-01", username=u, event_type="AUTH_FAILURE_BURST", status="FAILED",
            location=random.choice(EXT_LOCS), failed_attempts=fa, bytes_transferred_kb=65.0, requests_per_min=145.0,
            privilege_level=3, unique_ports_accessed=2, geo_risk_score=0.92,
            raw_message=f"[{origin}] Potential brute-force pattern: {fa} failed logins for {u} from {ip}.")
    elif sc == "data_exfiltration":
        kb, ip, u = round(random.uniform(55000, 190000), 1), random.choice(INT_IPS), random.choice(USERS[:4])
        base.update(source_ip=ip, dest_host="db-core-01", username=u, event_type="DATA_TRANSFER", status="SUCCESS",
            location=random.choice(EXT_LOCS), failed_attempts=1, bytes_transferred_kb=kb, requests_per_min=95.0,
            privilege_level=2, unique_ports_accessed=4, geo_risk_score=0.81,
            raw_message=f"[{origin}] Unusual off-hours outbound data spike ({kb:,.1f} KB) by {u} from {ip}.")
    elif sc == "privilege_escalation":
        ip, u = random.choice(INT_IPS), random.choice(USERS[:4])
        base.update(source_ip=ip, dest_host="bastion-01", username=u, event_type="PRIVILEGE_ESCALATION", status="SUCCESS",
            location="Internal-VLAN", failed_attempts=9, bytes_transferred_kb=2400.0, requests_per_min=72.0,
            privilege_level=3, unique_ports_accessed=6, geo_risk_score=0.78,
            raw_message=f"[{origin}] Off-hours admin privilege elevation attempt by {u} on bastion-01.")
    elif sc == "port_scan":
        ports, ip = random.randint(35, 110), random.choice(TEST_IPS)
        base.update(source_ip=ip, dest_host="app-prod-02", username="unknown_probe", event_type="PORT_SCAN_DETECTED", status="FAILED",
            location=random.choice(EXT_LOCS), failed_attempts=14, bytes_transferred_kb=180.0, requests_per_min=220.0,
            privilege_level=1, unique_ports_accessed=ports, geo_risk_score=0.90,
            raw_message=f"[{origin}] High-velocity discovery probe: {ports} unique ports scanned from {ip}.")
    elif sc == "geo_anomaly_vpn":
        ip, u = random.choice(TEST_IPS), random.choice(USERS[:4])
        base.update(source_ip=ip, dest_host="vpn-edge-01", username=u, event_type="VPN_CONNECTION", status="SUCCESS",
            location=random.choice(EXT_LOCS), failed_attempts=8, bytes_transferred_kb=11500.0, requests_per_min=64.0,
            privilege_level=2, unique_ports_accessed=5, geo_risk_score=0.96,
            raw_message=f"[{origin}] Impossible-travel VPN sign-in for {u} from unfamiliar geolocation ({ip}).")
    else:
        ip = random.choice(TEST_IPS)
        base.update(source_ip=ip, dest_host="app-prod-02", username="svc_api_client", event_type="API_REQUEST", status="FAILED",
            location=random.choice(EXT_LOCS), failed_attempts=22, bytes_transferred_kb=19500.0, requests_per_min=260.0,
            privilege_level=2, unique_ports_accessed=4, geo_risk_score=0.88,
            raw_message=f"[{origin}] Sustained API request burst (260 req/min) with auth failures from {ip}.")
    return base

def make_stream_event(anom_prob=0.25):
    now = datetime.now()
    evt = make_suspicious(ts=now, origin="SIMULATED") if random.random() < anom_prob else make_normal(ts=now, origin="SIMULATED")
    evt["timestamp"] = now.strftime("%Y-%m-%d %H:%M:%S")
    return evt

def build_sample_csv(path=SAMPLE_CSV, rows=120, seed=42):
    state = random.getstate()
    random.seed(seed)
    try:
        base = datetime.now() - timedelta(hours=30)
        evts = [make_normal(base + timedelta(minutes=i*14), "LOCAL_LOG") for i in range(int(rows*0.84))]
        scs = ["brute_force","data_exfiltration","privilege_escalation","port_scan","geo_anomaly_vpn","api_abuse"]
        for j in range(rows - len(evts)):
            evts.append(make_suspicious(scs[j % len(scs)], base + timedelta(minutes=random.randint(30, rows*14)), "LOCAL_LOG"))
        df = pd.DataFrame(evts).sort_values("timestamp").reset_index(drop=True)
        df.to_csv(path, index=False)
        return df
    finally:
        random.setstate(state)

def normalize_df(df, origin="LOCAL_LOG"):
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    out = []
    for i, r in df.iterrows():
        et = str(r.get("event_type", "USER_LOGIN")).upper()
        if et not in EVENT_RISK: et = "USER_LOGIN"
        hr = int(r.get("hour_of_day", 12)) if pd.notna(r.get("hour_of_day")) else 12
        out.append({
            "event_uid": str(r.get("event_uid") or _uid("LOG")),
            "timestamp": str(r.get("timestamp") or now), "data_origin": origin,
            "source_ip": str(r.get("source_ip", "10.0.0.1")), "dest_host": str(r.get("dest_host", "local-host")),
            "username": str(r.get("username", "unknown")), "event_type": et,
            "status": str(r.get("status", "SUCCESS")).upper(), "location": str(r.get("location", "Local")),
            "failed_attempts": int(r.get("failed_attempts", 0) or 0),
            "bytes_transferred_kb": float(r.get("bytes_transferred_kb", 100.0) or 100.0),
            "requests_per_min": float(r.get("requests_per_min", 5.0) or 5.0),
            "hour_of_day": min(23, max(0, hr)),
            "is_off_hours": int(r.get("is_off_hours", int(hr < 6 or hr >= 22))),
            "privilege_level": int(r.get("privilege_level", 1) or 1),
            "unique_ports_accessed": int(r.get("unique_ports_accessed", 1) or 1),
            "geo_risk_score": float(r.get("geo_risk_score", 0.05) or 0.05),
            "raw_message": str(r.get("raw_message") or f"[{origin}] {et} event #{i}"),
        })
    return out
