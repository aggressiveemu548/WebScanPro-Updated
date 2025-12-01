import requests
from bs4 import BeautifulSoup

def run_passive_scan(url):
    result = {
        "url": url,
        "status": None,
        "header_findings": [],
        "cookie_findings": [],
        "tls": None
    }

    try:
        response = requests.get(url, timeout=10)
        result["status"] = response.status_code

        headers = {k.lower(): v for k, v in response.headers.items()}
        _check_security_headers(headers, result)

        _check_cookies(response.cookies, result)

    except Exception as e:
        result["error"] = str(e)

    return result


# --------------------------
# SECURITY HEADER CHECKS
# --------------------------

def _check_security_headers(headers, result):
    required_headers = {
        "content-security-policy": "CSP helps prevent XSS.",
        "strict-transport-security": "HSTS enforces HTTPS.",
        "x-frame-options": "Prevents clickjacking.",
        "x-content-type-options": "Prevents MIME sniffing.",
        "referrer-policy": "Controls Referer header.",
        "permissions-policy": "Controls browser features."
    }

    for h, desc in required_headers.items():
        if h not in headers:
            result["header_findings"].append({
                "type": "header",
                "name": h,
                "status": "missing",
                "details": desc
            })
        else:
            result["header_findings"].append({
                "type": "header",
                "name": h,
                "status": "ok",
                "details": headers[h]
            })


# --------------------------
# COOKIE CHECKS
# --------------------------

def _check_cookies(cookies, result):
    for cookie in cookies:
        flags = []
        if not cookie.secure:
            flags.append("Missing Secure flag")
        if "httponly" not in str(cookie._rest).lower():
            flags.append("Missing HttpOnly flag")

        result["cookie_findings"].append({
            "cookie": cookie.name,
            "issues": flags or ["OK"]
        })
