import pytest
from scanners import passive
import datetime

def test_header_analysis_missing():
    headers = {}
    findings = passive.analyze_headers(headers)
    # expected: high-priority headers missing (CSP, HSTS, X-Frame-Options, X-Content-Type-Options)
    names = {f["name"] for f in findings}
    assert "content-security-policy" in names
    assert "strict-transport-security" in names
    assert "x-frame-options" in names
    assert "x-content-type-options" in names

def test_cookie_analysis_ok():
    headers = {"Set-Cookie": "sessionid=abc123; Secure; HttpOnly; SameSite=Lax"}
    findings = passive.analyze_set_cookie(headers)
    assert len(findings) == 1
    f = findings[0]
    assert f["secure"] == True
    assert f["httponly"] == True
    assert f["samesite"].lower() == "lax"

def test_tls_check_localhost_error():
    # likely localhost will not have TLS; ensure it returns errors rather than crashing
    res = passive.check_tls("localhost", port=443, timeout=1.0)
    assert "errors" in res
