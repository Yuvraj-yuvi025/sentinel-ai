import random
from pathlib import Path
import joblib, numpy as np, pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from src.config import EVENT_RISK, FEATURES, MODEL_PATH
from src.log_generator import make_normal, make_suspicious


class AnomalyEngine:
    def __init__(self, path=MODEL_PATH, contamination=0.14):
        self.path = Path(path)
        self.contamination = contamination
        self.scaler = StandardScaler()
        self.model = IsolationForest(n_estimators=150, contamination=contamination, random_state=42)
        self.means, self.stds, self.smin, self.smax = {}, {}, -0.25, 0.25
        if not self.load(self.path):
            self.train_bootstrap()

    def load(self, path=None):
        p = Path(path or self.path)
        if not p.exists():
            return False
        try:
            d = joblib.load(p)
            if isinstance(d, dict) and "model" in d:
                self.scaler = d.get("scaler", self.scaler)
                self.model = d["model"]
                self.means = d.get("means", {})
                self.stds = d.get("stds", {})
                self.smin = float(d.get("smin", -0.25))
                self.smax = float(d.get("smax", 0.25))
                return self.model is not None
            return False
        except Exception:
            return False

    def save(self, path=None):
        p = Path(path or self.path)
        p.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(
            {
                "scaler": self.scaler,
                "model": self.model,
                "means": self.means,
                "stds": self.stds,
                "smin": self.smin,
                "smax": self.smax,
            },
            p,
        )

    @staticmethod
    def to_matrix(events):
        df = events.copy() if isinstance(events, pd.DataFrame) else pd.DataFrame(events)
        m = pd.DataFrame(index=df.index)
        for col, default in [
            ("failed_attempts", 0), ("bytes_transferred_kb", 0), ("requests_per_min", 1),
            ("hour_of_day", 12), ("is_off_hours", 0), ("privilege_level", 1),
            ("unique_ports_accessed", 1), ("geo_risk_score", 0.05)
        ]:
            m[col] = pd.to_numeric(df.get(col, default), errors="coerce").fillna(default)
        m["status_failed"] = (df.get("status", "SUCCESS").astype(str).str.upper() != "SUCCESS").astype(float)
        m["event_type_risk"] = df.get("event_type", "USER_LOGIN").astype(str).str.upper().map(EVENT_RISK).fillna(1.0)
        return m[FEATURES]

    def train(self, events):
        X = self.to_matrix(events)
        Xs = self.scaler.fit_transform(X.values)
        self.model = IsolationForest(n_estimators=150, contamination=self.contamination, random_state=42)
        self.model.fit(Xs)
        preds = self.model.predict(Xs)
        norm = X[preds == 1] if (preds == 1).sum() >= 10 else X
        self.means = {c: float(norm[c].mean()) for c in FEATURES}
        self.stds = {c: float(max(norm[c].std(ddof=0), 0.15)) for c in FEATURES}
        raw = self.model.decision_function(Xs)
        self.smin, self.smax = float(np.percentile(raw, 1)), float(np.percentile(raw, 99))
        self.save(self.path)
        return {"samples": len(X), "outliers": int((preds == -1).sum())}

    def fit_baseline(self, df):
        records = df.to_dict(orient="records") if isinstance(df, pd.DataFrame) else list(df)
        return self.train(records)

    def train_bootstrap(self):
        st = random.getstate()
        random.seed(42)
        try:
            scs = ["brute_force","data_exfiltration","privilege_escalation","port_scan","geo_anomaly_vpn","api_abuse"]
            data = [make_normal() for _ in range(280)] + [make_suspicious(scs[i % 6]) for i in range(42)]
            return self.train(data)
        finally:
            random.setstate(st)

    def score(self, events):
        if not events:
            return []
        X = self.to_matrix(events)
        Xs = self.scaler.transform(X.values)
        raw, preds = self.model.decision_function(Xs), self.model.predict(Xs)
        span = max(self.smax - self.smin, 0.15)
        out = []
        for i, e in enumerate(events):
            item = dict(e)
            cal = round(float(np.clip(100.0 / (1.0 + np.exp(-(-raw[i] / (span * 0.42) + 0.32))), 1.0, 99.9)), 2)
            item["raw_ml_score"] = round(float(raw[i]), 4)
            item["anomaly_score"] = cal
            item["is_anomaly"] = bool(preds[i] == -1 or cal >= 60.0)
            item["feature_contributions"] = {
                c: round(float((X.iloc[i][c] - self.means.get(c, 0)) / self.stds.get(c, 1)), 2) for c in FEATURES
            }
            out.append(item)
        return out

    def score_dataframe(self, df, origin="SIMULATED"):
        records = df.to_dict(orient="records") if isinstance(df, pd.DataFrame) else list(df)
        scored = self.score(records)
        for item in scored:
            item["data_origin"] = origin
        return scored