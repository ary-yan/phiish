from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import joblib
import numpy as np
from urllib.parse import urlparse

# Import your custom modules
from feature_extractor import make_features, parse_url
from cti_engine import check_urlhaus, check_virustotal, get_whois_forensics

app = FastAPI(title="PhishGuard REST API Backend", version="1.0")

# 1. Load the serialized artifacts on startup
try:
    model_data = joblib.load("/Users/aryansrivastava/Desktop/PhishGuard/phishguard-backend/phishing_model.pkl")
    rf_bin = model_data["rf_binary"]
    rf_mul = model_data["rf_multi"]
    best_t = model_data["threshold"]
    FEAT_NAMES = model_data["feature_names"]
    CLASS_NAMES = model_data["class_names"]
    TOP1M = model_data["top1m"]
    print("Successfully loaded phishing_model.pkl artifacts.")
except Exception as e:
    print(f"Error loading model: {e}")
    raise RuntimeError("Ensure phishing_model.pkl is in the root directory.")

# Request Schema expected from the Chrome Extension
class URLScanRequest(BaseModel):
    url: str

@app.post("/api/v1/analyze")
async def analyze_url(request: URLScanRequest):
    url = request.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="URL cannot be empty")

    # Extract base domain for forensics
    host, domain, sub, tld, path, query, scheme = parse_url(url)

    # --- STEP 1: Feature Extraction & ML Inference ---
    fts = make_features(url, TOP1M)
    vec = np.array([fts[k] for k in FEAT_NAMES]).reshape(1, -1)
    
    ml_prob = float(rf_bin.predict_proba(vec)[0, 1])
    ml_cat = CLASS_NAMES[rf_mul.predict(vec)[0]]

    # --- STEP 2: Heuristic Override Engine ---
    is_malicious = False
    override_reason = "[ML Prediction]"
    final_prob = ml_prob

    if fts.get("risky_tld", 0) == 1 and fts.get("domain_hyphens", 0) >= 1:
        is_malicious = True
        final_prob = 0.99
        override_reason = "[RULE: Risky TLD + Hyphens]"
        ml_cat = "phishing"
    elif fts.get("kw_count", 0) >= 3 and fts.get("in_top1m", 0) == 0:
        is_malicious = True
        final_prob = 0.95
        override_reason = "[RULE: Keyword Stuffing on Unknown Domain]"
        ml_cat = "phishing"
    elif fts.get("has_ip", 0) == 1:
        is_malicious = True
        final_prob = 0.98
        override_reason = "[RULE: Raw IP Address exposed]"
        ml_cat = "malware"
    elif fts.get("in_top1m", 0) == 1 and fts.get("kw_count", 0) == 0 and fts.get("path_depth", 0) <= 1:
        is_malicious = False
        final_prob = 0.01
        override_reason = "[RULE: Clean Top 1M Root Domain]"
        ml_cat = "benign"
    else:
        is_malicious = bool(ml_prob >= best_t)

    # --- STEP 3: Live Cyber Threat Intelligence Integration ---
    # Fetch live threat intelligence to augment the analyst report
    urlhaus_report = check_urlhaus(url)
    vt_report = check_virustotal(domain)
    whois_report = get_whois_forensics(domain)

    # If active feeds confirm malicious activity, ensure the system catches it
    if urlhaus_report["listed"] or vt_report.get("malicious_votes", 0) > 2:
        is_malicious = True
        override_reason += " + [CTI Feed Flagged Malicious]"
        final_prob = max(final_prob, 0.96)

    # --- STEP 4: Return Structured JSON IOC Report ---
    return {
        "url": url,
        "status": "MALICIOUS" if is_malicious else "BENIGN",
        "confidence_score": round(final_prob, 4),
        "threat_category": ml_cat,
        "decision_engine": override_reason,
        "forensics": {
            "domain": domain,
            "whois_data": whois_report,
        },
        "threat_intelligence": {
            "urlhaus": urlhaus_report,
            "virustotal": vt_report
        }
    }

# Run locally for testing
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)