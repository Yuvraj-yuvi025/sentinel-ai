import json, sqlite3
from datetime import datetime, timezone
from pathlib import Path
import pandas as pd
from src.config import DB_PATH


class SecurityDB:
    def __init__(self, path=DB_PATH):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        sql = (
            "CREATE TABLE IF NOT EXISTS security_events ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, event_uid TEXT UNIQUE NOT NULL, "
            "timestamp TEXT NOT NULL, data_origin TEXT NOT NULL, source_ip TEXT NOT NULL, "
            "dest_host TEXT NOT NULL, username TEXT NOT NULL, event_type TEXT NOT NULL, "
            "status TEXT NOT NULL, location TEXT NOT NULL, failed_attempts INTEGER, "
            "bytes_transferred_kb REAL, requests_per_min REAL, hour_of_day INTEGER, "
            "is_off_hours INTEGER, privilege_level INTEGER, unique_ports_accessed INTEGER, "
            "geo_risk_score REAL, raw_message TEXT, anomaly_score REAL, raw_ml_score REAL, "
            "is_anomaly INTEGER, threat_level TEXT, feature_contributions TEXT, "
            "ai_explanation TEXT, recommended_actions TEXT, mitre_reference TEXT, "
            "ai_engine TEXT, triage_status TEXT DEFAULT 'OPEN', analyst_notes TEXT DEFAULT '', "
            "created_at TEXT)"
        )
        with self._conn() as c:
            c.execute(sql)

    def _conn(self):
        conn = sqlite3.connect(str(self.path), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def insert_bulk(self, records):
        if not records:
            return 0
        now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        rows = [(
            r["event_uid"], r["timestamp"], r.get("data_origin", "SIMULATED"),
            r["source_ip"], r["dest_host"], r["username"], r["event_type"], r["status"],
            r.get("location", "HQ"), int(r.get("failed_attempts", 0)),
            float(r.get("bytes_transferred_kb", 0)), float(r.get("requests_per_min", 1)),
            int(r.get("hour_of_day", 12)), int(r.get("is_off_hours", 0)),
            int(r.get("privilege_level", 1)), int(r.get("unique_ports_accessed", 1)),
            float(r.get("geo_risk_score", 0.05)), r.get("raw_message", ""),
            float(r.get("anomaly_score", 0)), float(r.get("raw_ml_score", 0)),
            int(bool(r.get("is_anomaly", False))), r.get("threat_level", "LOW"),
            json.dumps(r.get("feature_contributions", {})), r.get("ai_explanation", ""),
            json.dumps(r.get("recommended_actions", [])), r.get("mitre_reference", ""),
            r.get("ai_engine", "Offline XAI"), r.get("triage_status", "OPEN"),
            r.get("analyst_notes", ""), now
        ) for r in records]
        sql = (
            "INSERT OR IGNORE INTO security_events ("
            "event_uid, timestamp, data_origin, source_ip, dest_host, username, event_type, "
            "status, location, failed_attempts, bytes_transferred_kb, requests_per_min, "
            "hour_of_day, is_off_hours, privilege_level, unique_ports_accessed, "
            "geo_risk_score, raw_message, anomaly_score, raw_ml_score, is_anomaly, "
            "threat_level, feature_contributions, ai_explanation, recommended_actions, "
            "mitre_reference, ai_engine, triage_status, analyst_notes, created_at"
            ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
        )
        with self._conn() as c:
            cur = c.executemany(sql, rows)
            return cur.rowcount

    def fetch_df(self, limit=400, levels=None, origin="ALL", anomalies_only=False, q=""):
        clauses, params = [], []
        if levels:
            clauses.append(f"threat_level IN ({','.join('?' for _ in levels)})")
            params.extend(levels)
        if origin != "ALL":
            clauses.append("data_origin = ?")
            params.append(origin)
        if anomalies_only:
            clauses.append("is_anomaly = 1")
        if q.strip():
            like = f"%{q.strip()}%"
            clauses.append("(source_ip LIKE ? OR username LIKE ? OR event_type LIKE ? OR event_uid LIKE ?)")
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(int(limit))
        with self._conn() as c:
            return pd.read_sql_query(f"SELECT * FROM security_events {where} ORDER BY id DESC LIMIT ?", c, params=params)

    def get_by_id(self, eid):
        with self._conn() as c:
            row = c.execute("SELECT * FROM security_events WHERE id = ?", (int(eid),)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["feature_contributions"] = json.loads(d.get("feature_contributions") or "{}")
        d["recommended_actions"] = json.loads(d.get("recommended_actions") or "[]")
        return d

    def update_triage(self, eid, status, notes):
        with self._conn() as c:
            c.execute("UPDATE security_events SET triage_status=?, analyst_notes=? WHERE id=?", (status, notes, int(eid)))

    def update_ai(self, eid, level, explanation, actions, mitre, engine):
        sql = (
            "UPDATE security_events SET threat_level=?, ai_explanation=?, "
            "recommended_actions=?, mitre_reference=?, ai_engine=? WHERE id=?"
        )
        with self._conn() as c:
            c.execute(sql, (level, explanation, json.dumps(actions), mitre, engine, int(eid)))

    def metrics(self):
        sql = (
            "SELECT COUNT(*) total, COALESCE(SUM(is_anomaly),0) anomalies, "
            "COALESCE(SUM(threat_level='CRITICAL'),0) critical, "
            "COALESCE(SUM(threat_level='HIGH'),0) high, "
            "COALESCE(SUM(failed_attempts),0) failed, "
            "COALESCE(AVG(anomaly_score),0) avg_score, "
            "COALESCE(SUM(data_origin='SIMULATED'),0) simulated, "
            "COALESCE(SUM(data_origin='LOCAL_LOG'),0) local_logs FROM security_events"
        )
        with self._conn() as c:
            r = c.execute(sql).fetchone()
        return dict(r)

    def clear(self):
        with self._conn() as c:
            c.execute("DELETE FROM security_events")


class SentinelDB(SecurityDB):
    """Compatibility adapter for app.py's SentinelDB interface."""

    def count_events(self):
        with self._conn() as c:
            return int(c.execute("SELECT COUNT(*) FROM security_events").fetchone()[0])

    def reset_db(self):
        self.clear()

    def insert_events(self, records):
        return self.insert_bulk(records)

    def fetch_events_df(self, limit=500):
        return self.fetch_df(limit=limit)

    def fetch_event_by_uid(self, uid):
        with self._conn() as c:
            row = c.execute("SELECT * FROM security_events WHERE event_uid = ?", (uid,)).fetchone()
        if not row:
            return {}
        d = dict(row)
        d["feature_contributions"] = json.loads(d.get("feature_contributions") or "{}")
        d["recommended_actions"] = json.loads(d.get("recommended_actions") or "[]")
        return d

    def update_triage(self, uid_or_id, status, notes):
        if isinstance(uid_or_id, int) or str(uid_or_id).isdigit():
            super().update_triage(int(uid_or_id), status, notes)
            return
        with self._conn() as c:
            c.execute(
                "UPDATE security_events SET triage_status=?, analyst_notes=? WHERE event_uid=?",
                (status, notes, str(uid_or_id)),
            )

    def update_ai_analysis(self, uid, level, explanation, actions, engine):
        with self._conn() as c:
            c.execute(
                "UPDATE security_events SET threat_level=?, ai_explanation=?, recommended_actions=?, ai_engine=? WHERE event_uid=?",
                (level, explanation, json.dumps(actions), engine, str(uid)),
            )

    def summary_stats(self):
        m = self.metrics()
        total = int(m.get("total", 0))
        sim_events = int(m.get("simulated", 0))
        return {
            "total": total,
            "local_events": max(0, total - sim_events),
            "sim_events": sim_events,
            "anomalies": int(m.get("anomalies", 0)),
            "critical": int(m.get("critical", 0)),
            "high": int(m.get("high", 0)),
            "failed_logins": int(m.get("failed", 0)),
            "mean_score": float(m.get("avg_score", 0.0)),
        }