import pytest
import uuid
from app.services.url_detector.extractor import extract_url_features, shannon_entropy
from app.services.url_detector.domain_analyzer import analyze_domain
from app.services.url_detector.classifier import url_classifier
from app.security.jwt import create_access_token


def test_shannon_entropy():
    # Regular text has lower entropy, random text has higher entropy
    low = shannon_entropy("google.com")
    high = shannon_entropy("asdkjhasd89123jknasd89123")
    assert high > low
    assert shannon_entropy("") == 0.0


def test_url_feature_extraction_ip_address():
    res = extract_url_features("http://192.168.1.100/login/auth.php")
    feats = res["features"]
    assert feats["is_ip_address"] == 1
    assert "IP address" in " ".join(res["indicators"])


def test_url_feature_extraction_brand_impersonation():
    res = extract_url_features("http://paypal-security-update.xyz/login/verify.php")
    feats = res["features"]
    assert feats["brand_impersonation"] == 1
    assert feats["has_suspicious_tld"] == 1
    assert any("impersonation" in ind.lower() for ind in res["indicators"])


def test_url_feature_extraction_shortened():
    res = extract_url_features("https://bit.ly/3xFakeLogin")
    feats = res["features"]
    assert feats["is_shortened"] == 1
    assert any("shortener" in ind.lower() for ind in res["indicators"])


def test_url_feature_extraction_punycode():
    res = extract_url_features("http://xn--pypal-4ve.com/signin")
    feats = res["features"]
    assert feats["is_punycode"] == 1
    assert any("punycode" in ind.lower() for ind in res["indicators"])


def test_domain_analyzer():
    res = analyze_domain("secure-apple-id.top")
    assert res["tld"] == "top"
    assert res["risk_level"] in ("medium", "high")
    assert "Not configured" in res["external_reputation_source"]

    # Benign domain
    res_benign = analyze_domain("https://www.github.com/torvalds")
    assert res_benign["domain_name"] == "github.com"
    assert res_benign["risk_level"] == "low"


def test_url_classifier_predictions():
    # Benign URL
    benign_pred = url_classifier.predict("https://www.wikipedia.org/wiki/Computer_security")
    assert benign_pred["predicted_class"] == "safe"
    assert benign_pred["risk_score"] < 40.0

    # Malicious URL
    malicious_pred = url_classifier.predict("http://185.220.101.5/paypal-login/verify.php?session=evil")
    assert malicious_pred["predicted_class"] in ("suspicious", "malicious")
    assert malicious_pred["risk_score"] >= 65.0


@pytest.mark.asyncio
async def test_url_scan_api(client, db_session):
    test_user_id = uuid.uuid4()
    token = create_access_token(test_user_id, "analyst@phishguard.local", "security_analyst")

    payload = {"url": "http://chase-bank-verify-account.xyz/login"}
    resp = await client.post(
        "/api/url/scan",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert "scan_id" in data
    assert "risk_score" in data
    assert data["predicted_class"] in ("suspicious", "malicious")
    assert len(data["suspicious_indicators"]) > 0


@pytest.mark.asyncio
async def test_url_batch_scan_api(client, db_session):
    test_user_id = uuid.uuid4()
    token = create_access_token(test_user_id, "analyst@phishguard.local", "security_analyst")

    payload = {
        "urls": [
            "https://docs.python.org/3/",
            "http://apple-id-verify.top/login.php",
            "http://192.168.1.1/admin",
        ]
    }
    resp = await client.post(
        "/api/url/batch-scan",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_scanned"] == 3
    assert len(data["results"]) == 3
    assert "average_risk_score" in data


@pytest.mark.asyncio
async def test_url_history_api(client, db_session):
    test_user_id = uuid.uuid4()
    token = create_access_token(test_user_id, "analyst@phishguard.local", "security_analyst")

    await client.post(
        "/api/url/scan",
        json={"url": "https://python.org"},
        headers={"Authorization": f"Bearer {token}"},
    )

    resp = await client.get(
        "/api/url/history",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    items = resp.json()
    assert len(items) >= 1
    assert "url" in items[0]
