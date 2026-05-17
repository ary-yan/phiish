import requests
import whois
import dns.resolver
from urllib.parse import urlparse

# NOTE: Replace with your actual free API keys
VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY"

def check_urlhaus(url: str) -> dict:
    """Queries the live URLhaus database for known malicious URLs."""
    try:
        # URLhaus provides a free, fast payload endpoint
        data = {'url': url}
        response = requests.post('https://urlhaus-api.abuse.ch/v1/url/', data=data, timeout=3)
        if response.status_code == 200:
            res = response.json()
            return {
                "listed": res.get("query_status") == "ok",
                "threat": res.get("threat", "none"),
                "tags": res.get("tags", [])
            }
    except Exception as e:
        pass
    return {"listed": False, "threat": "none", "tags": []}

def check_virustotal(url: str) -> dict:
    """Queries VirusTotal to see if security vendors flagged the domain."""
    if VT_API_KEY == "YOUR_VIRUSTOTAL_API_KEY":
        return {"error": "API key not configured", "malicious_votes": 0}
    
    try:
        headers = {"x-apikey": VT_API_KEY}
        # Using VT v3 API endpoint for URL analysis
        endpoint = f"https://www.virustotal.com/api/v3/search?query={url}"
        response = requests.get(endpoint, headers=headers, timeout=3)
        if response.status_code == 200:
            stats = response.json().get("data", [{}])[0].get("attributes", {}).get("last_analysis_stats", {})
            return {
                "malicious_votes": stats.get("malicious", 0),
                "suspicious_votes": stats.get("suspicious", 0),
                "harmless_votes": stats.get("harmless", 0)
            }
    except Exception:
        pass
    return {"malicious_votes": 0, "suspicious_votes": 0, "harmless_votes": 0}

def get_whois_forensics(domain: str) -> dict:
    """Performs passive WHOIS lookups to detect newly registered domains."""
    try:
        w = whois.whois(domain)
        creation_date = w.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        
        return {
            "registrar": w.registrar,
            "creation_date": str(creation_date) if creation_date else "Unknown"
        }
    except Exception:
        return {"registrar": "Unknown", "creation_date": "Unknown"}