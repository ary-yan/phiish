import re
import math
from collections import Counter
from urllib.parse import urlparse

# --- CONSTANTS ---
SUSPICIOUS_KW = [
    "login", "signin", "verify", "update", "secure", "account", "banking", "confirm",
    "paypal", "ebay", "amazon", "apple", "microsoft", "free", "winner", "password",
    "credential", "support", "alert", "suspended", "validate", "webscr", "token",
    "billing", "invoice", "refund", "urgent", "authenticate", "checkout"
]

TRUSTED_BRANDS = [
    "paypal", "apple", "google", "microsoft", "amazon", "facebook",
    "instagram", "netflix", "twitter", "linkedin", "dropbox", "iitg"
]

SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "ow.ly", "t.co", "is.gd",
    "buff.ly", "adf.ly", "shorte.st", "cutt.ly", "tiny.cc"
}

RISKY_TLDS = {
    "xyz", "tk", "ml", "ga", "cf", "gq", "pw", "top", "club", "work",
    "date", "download", "stream", "racing", "review", "science", "icu"
}

TRUSTED_TLDS = {
    "com", "org", "net", "edu", "gov", "mil", "io", "co", "uk", "de", "fr", "jp", "ca", "in",
    "ac.in", "gov.in"
}

# --- HELPERS ---
def to_full(url):
    url = str(url).strip()
    return url if url.startswith(("http://", "https://")) else "http://" + url

def shannon(s):
    if not s: return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def parse_url(url):
    try:
        p = urlparse(to_full(url))
        host = re.sub(r":\d+$", "", p.netloc or "").lower().lstrip("www.")
        path = p.path or ""
        query = p.query or ""
        scheme = p.scheme or ""
    except Exception:
        host = path = query = scheme = ""
        
    parts = host.split(".")
    tld = parts[-1] if len(parts) >= 2 else host
    domain = ".".join(parts[-2:]) if len(parts) >= 2 else ""
    sub = ".".join(parts[:-2]) if len(parts) > 2 else ""
    
    return host, domain, sub, tld, path, query, scheme

def make_features(url, top1m):
    host, domain, sub, tld, path, query, scheme = parse_url(url)
    dlabel = domain.split(".")[0] if domain else ""
    ul = url.lower()
    
    f = {}
    
    # Domain structure
    f["sub_count"] = len(sub.split(".")) if sub else 0
    f["sub_len"] = len(sub)
    f["dlabel_len"] = len(dlabel)
    f["dlabel_entropy"] = shannon(dlabel)
    f["domain_hyphens"] = domain.count("-")
    f["domain_has_hyphen"] = int("-" in domain)
    f["host_dots"] = host.count(".")
    f["domain_tokens"] = len(re.split(r"[\.\-]", domain))
    f["host_entropy"] = shannon(host)
    
    # IP and Ports
    f["has_ip"] = int(bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host)))
    f["has_port"] = int(bool(re.search(r":(?!(80$|443$))\d{2,5}", url)))
    
    # TLD and Reputation
    f["risky_tld"] = int(tld in RISKY_TLDS)
    f["trusted_tld"] = int(tld in TRUSTED_TLDS)
    f["tld_len"] = len(tld)
    f["in_top1m"] = int(domain in top1m) + int(".edu" in domain) + int(".gov" in domain) + int(".ac.in" in domain)
    f["is_shortener"] = int(domain in SHORTENERS)
    
    # Brand Abuse
    f["brand_in_sub"] = int(any(b in sub for b in TRUSTED_BRANDS) and not any(b in domain for b in TRUSTED_BRANDS))
    
    # Path/Query/Symbols
    f["path_depth"] = path.count("/")
    f["path_entropy"] = shannon(path)
    f["query_params"] = len(query.split("&")) if query else 0
    f["query_ratio"] = len(query) / max(len(url), 1)
    f["has_exe"] = int(bool(re.search(r"\.(exe|php|bat|sh|cmd|vbs)$", path.lower())))
    f["has_at"] = int("@" in url)
    f["hex_ratio"] = url.count("%") / max(len(url), 1)
    f["digit_ratio_host"] = sum(c.isdigit() for c in host) / max(len(host), 1)
    
    # Keywords
    f["kw_count"] = sum(kw in ul for kw in SUSPICIOUS_KW)
    f["has_kw"] = int(sum(kw in ul for kw in SUSPICIOUS_KW) > 0)
    
    return f