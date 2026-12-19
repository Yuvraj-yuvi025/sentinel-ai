import json, os, re, urllib.error, urllib.request
from src.config import FEATURE_LABELS, PLAYBOOKS

# OpenRouter model IDs: "google/gemma-4-26b-a4b-it" or "google/gemma-4-31b-it"
OPENROUTER_MODEL = "google/gemma-4-26b-a4b-it"
GEMINI_MODEL = "gemma-4-26b-a4b-it"


class ThreatAgent:
    def __init__(self, api_key=""):
        self.api_key = (api_key or os.getenv("OPENROUTER_API_KEY") or os.getenv("GEMINI_API_KEY", "")).strip()

    def classify(self, e):
        s, boost = float(e.get("anomaly_score", 0)), 0.0
        if int(e.get("failed_attempts", 0)) >= 25: boost += 9
        if float(e.get("bytes_transferred_kb", 0)) >= 90000: boost += 9
        if int(e.get("unique_ports_accessed", 1)) >= 60: boost += 6
        if float(e.get("geo_risk_score", 0)) >= 0.85: boost += 3
        if int(e.get("privilege_level", 1)) >= 3 and int(e.get("is_off_hours", 0)): boost += 7
        eff = min(100.0, s + (boost if e.get("is_anomaly") else boost * 0.25))
        return "CRITICAL" if eff >= 90 else "HIGH" if eff >= 75 else "MEDIUM" if (eff >= 55 or e.get("is_anomaly")) else "LOW"

    @staticmethod
    def _parse_json(raw_text):
        match = re.search(r"\{.*\}", raw_text or "", re.DOTALL)
        if not match:
            return {}
        return json.loads(match.group(0))

    def _call_openrouter(self, prompt):
        models_to_try = [OPENROUTER_MODEL]
        if not OPENROUTER_MODEL.endswith(":free"):
            models_to_try.append(f"{OPENROUTER_MODEL}:free")

        last_err = None
        for model_id in models_to_try:
            payload = json.dumps({
                "model": model_id,
                "temperature": 0.2,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are a defensive SOC Tier-2 analyst. Respond ONLY with a valid JSON object "
                            "having keys 'explanation' (string, 2-3 crisp sentences) and 'recommended_actions' "
                            "(list of 3 concrete defensive steps). No markdown fences or extra text."
                        ),
                    },
                    {"role": "user", "content": prompt},
                ],
            }).encode("utf-8")

            req = urllib.request.Request(
                "https://openrouter.ai/api/v1/chat/completions",
                data=payload,
                headers={
                    "Authorization": f"Bearer {self.api_key}",
                    "Content-Type": "application/json",
                    "HTTP-Referer": "http://localhost:8501",
                    "X-OpenRouter-Title": "SENTINEL AI SOC",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=25) as resp:
                    body = json.loads(resp.read().decode("utf-8"))
                content = body["choices"][0]["message"]["content"]
                parsed = self._parse_json(content)
                if parsed.get("explanation") and parsed.get("recommended_actions"):
                    return parsed, f"OpenRouter ({model_id})"
            except urllib.error.HTTPError as err:
                detail = err.read().decode("utf-8", errors="ignore")
                last_err = f"HTTP {err.code} on {model_id}: {detail[:200]}"
                print(f"[SENTINEL AI] {last_err}")
                if err.code == 401:
                    break
            except Exception as exc:
                last_err = f"{model_id}: {exc}"
                print(f"[SENTINEL AI] OpenRouter error: {last_err}")
        return None, last_err

    def _call_gemini(self, prompt):
        from google import genai
        from google.genai import types

        client = genai.Client(api_key=self.api_key)
        resp = client.models.generate_content(
            model=GEMINI_MODEL,
            contents=prompt,
            config=types.GenerateContentConfig(response_mime_type="application/json", temperature=0.2),
        )
        parsed = self._parse_json(resp.text)
        if parsed.get("explanation") and parsed.get("recommended_actions"):
            return parsed, f"Gemini API ({GEMINI_MODEL})"
        return None, "Empty Gemini JSON"

    def analyze(self, e, use_gemini=False):
        lvl = self.classify(e)
        et = str(e.get("event_type", "USER_LOGIN")).upper()
        mitre, acts = PLAYBOOKS.get(et, ("T1078 - Behavioral Review", [
            "Verify authentication context in identity provider logs.",
            "Confirm activity out-of-band with the account owner.",
            "Monitor follow-on session events for unusual transfers or privilege changes.",
        ]))

        if use_gemini and self.api_key:
            prompt = (
                f"Analyze this security event (origin={e.get('data_origin')}). "
                f"Explicitly note that anomalies are suspicious indicators requiring analyst verification, "
                f"not confirmed attacks. Return ONLY JSON with 'explanation' and 'recommended_actions'. "
                f"Event: {json.dumps(e, default=str)}"
            )
            try:
                if self.api_key.startswith("sk-or-"):
                    parsed, engine = self._call_openrouter(prompt)
                else:
                    parsed, engine = self._call_gemini(prompt)
                if parsed:
                    return {
                        **e,
                        "threat_level": lvl,
                        "ai_explanation": parsed["explanation"],
                        "recommended_actions": parsed["recommended_actions"][:4],
                        "mitre_reference": mitre,
                        "ai_engine": engine,
                    }
            except Exception as exc:
                print(f"[SENTINEL AI] API fallback triggered: {exc}")

        origin = e.get("data_origin", "SIMULATED")
        contribs = e.get("feature_contributions", {})
        top = sorted(contribs.items(), key=lambda x: abs(float(x[1])), reverse=True)[:3]
        drivers = "; ".join(f"{FEATURE_LABELS.get(k, k)} ({v:+.1f} std)" for k, v in top if abs(float(v)) >= 0.8)
        if lvl == "LOW":
            exp = f"[{origin}] Routine baseline activity for '{e['username']}' ({e['source_ip']} -> {e['dest_host']}). Anomaly score {e['anomaly_score']:.1f}/100; continue passive logging."
            acts = ["No intervention needed; retain in SQLite audit log."]
        else:
            exp = (
                f"[{origin} | Potential Anomaly - Review Required] Isolation Forest flagged {et} by '{e['username']}' "
                f"({e['source_ip']} -> {e['dest_host']}) at score {e['anomaly_score']:.1f}/100 ({lvl}). "
                f"Key deviations: {drivers or 'multi-feature outlier'}. "
                f"Anomalies are suspicious indicators and do not confirm an attack until verified by an analyst."
            )
        return {
            **e,
            "threat_level": lvl,
            "ai_explanation": exp,
            "recommended_actions": acts,
            "mitre_reference": mitre,
            "ai_engine": "Offline Heuristic + XAI",
        }