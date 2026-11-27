from unittest.mock import MagicMock, patch

from cybershield.web_checker import _check_headers, SECURITY_HEADERS


def test_missing_security_headers_detected():
    mock_resp = MagicMock()
    mock_resp.headers = {}
    with patch("cybershield.web_checker.requests.get", return_value=mock_resp):
        findings, headers = _check_headers("https://example-test.local")
    titles = {f.title for f in findings}
    for header in SECURITY_HEADERS:
        assert f"Missing Security Header: {header}" in titles


def test_present_security_headers_not_flagged():
    mock_resp = MagicMock()
    mock_resp.headers = {h: "present" for h in SECURITY_HEADERS}
    with patch("cybershield.web_checker.requests.get", return_value=mock_resp):
        findings, _ = _check_headers("https://example-test.local")
    assert findings == []
