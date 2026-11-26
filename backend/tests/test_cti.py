"""
Phase 5 — Collaborative Threat Intelligence Sharing (CTI) Test Suite.
Tests indicator normalization, STIX 2.1 serialization/parsing, transparent reputation scoring,
cross-silo deduplication, revocation, detection engine integration, and CTI REST APIs.
"""

import pytest
import uuid
from datetime import datetime, timezone, timedelta

from types import SimpleNamespace
from app.services.cti.normalizer import (
    normalize_indicator,
    ValidationError,
)
from app.services.cti.stix import (
    indicator_to_stix,
    create_stix_bundle,
    parse_stix_bundle,
    build_stix_pattern,
)
from app.services.cti.reputation import (
    calculate_reputation_score,
)
from app.services.cti.cti_service import cti_service
from app.services.risk_scorer import compute_unified_risk_score
from app.security.jwt import create_access_token


# ---------------------------------------------------------------------------
# 1. Normalization & Validation Unit Tests
# ---------------------------------------------------------------------------

def test_normalize_indicator_url():
    orig, norm = normalize_indicator("url", "HTTPS://Phish-Login.example.com:443/auth/login#section1")
    assert norm == "https://phish-login.example.com/auth/login"
    assert "https://" in norm
    assert "#section1" not in norm


def test_normalize_indicator_domain():
    orig, norm = normalize_indicator("domain", "HTTP://Evil-Domain.XYZ:8080/path?query=1")
    assert norm == "evil-domain.xyz"


def test_normalize_indicator_ip():
    orig, norm = normalize_indicator("ip", " 192.0.2.1 ")
    assert norm == "192.0.2.1"

    _, norm_v6 = normalize_indicator("ip", "2001:0db8:85a3:0000:0000:8a2e:0370:7334")
    assert ":" in norm_v6


def test_normalize_indicator_file_hash():
    valid_hash = "a" * 64
    orig, norm = normalize_indicator("file_hash", valid_hash.upper())
    assert norm == valid_hash.lower()

    with pytest.raises(ValidationError):
        normalize_indicator("file_hash", "invalid-short-hash")

    with pytest.raises(ValidationError):
        normalize_indicator("file_hash", "g" * 64)  # non-hex character


def test_normalize_indicator_email():
    orig, norm = normalize_indicator("email_sender", " Attacker@BAD-DOMAIN.org ")
    assert norm == "attacker@bad-domain.org"


def test_normalize_indicator_invalid_type():
    with pytest.raises(ValidationError):
        normalize_indicator("unknown_type", "anything")


# ---------------------------------------------------------------------------
# 2. STIX 2.1 Serialization & Parsing Unit Tests
# ---------------------------------------------------------------------------

def _make_mock_indicator(id_val, itype, ival, cat, conf):
    now = datetime.now(timezone.utc)
    return SimpleNamespace(
        id=id_val,
        stix_id=f"indicator--{id_val}",
        indicator_type=itype,
        indicator_value=ival,
        threat_category=cat,
        classification="malicious",
        severity="high",
        confidence_score=conf,
        reputation_score=conf,
        source_organisation="Organisation A",
        description="Test indicator",
        tlp_marking="amber",
        first_observed=now,
        expiration_timestamp=None,
        report_count=1,
        created_at=now,
        updated_at=now,
    )


def test_stix_indicator_serialization():
    ind = _make_mock_indicator("ind-12345", "url", "https://bad-site.com/login", "phishing", 85.0)
    stix_obj = indicator_to_stix(ind)

    assert stix_obj["type"] == "indicator"
    assert stix_obj["spec_version"] == "2.1"
    assert "[url:value = 'https://bad-site.com/login']" in stix_obj["pattern"]
    assert stix_obj["pattern_type"] == "stix"
    assert stix_obj["confidence"] == 85
    assert "malicious-activity" in stix_obj["indicator_types"]


def test_stix_bundle_creation_and_parsing():
    ind1 = _make_mock_indicator("1", "url", "https://site1.com", "phishing", 80.0)
    ind2 = _make_mock_indicator("2", "domain", "evil.org", "c2", 90.0)

    bundle = create_stix_bundle([ind1, ind2])
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert len(bundle["objects"]) == 2

    parsed_list = parse_stix_bundle(bundle)
    assert len(parsed_list) == 2
    assert parsed_list[0]["indicator_type"] == "url"
    assert parsed_list[1]["indicator_type"] == "domain"


def test_stix_bundle_parsing_rejects_malformed_objects():
    bundle = {
        "type": "bundle",
        "spec_version": "2.1",
        "id": "bundle--test",
        "objects": [
            {"type": "indicator", "pattern": "malformed pattern without brackets"},
        ],
    }
    with pytest.raises(ValueError):
        parse_stix_bundle(bundle)


# ---------------------------------------------------------------------------
# 3. Transparent Reputation Scoring Unit Tests
# ---------------------------------------------------------------------------

def test_reputation_scoring_formula():
    now = datetime.now(timezone.utc)

    # Single organisation, base confidence 80
    res1 = calculate_reputation_score(
        base_confidence=80,
        unique_reporting_orgs=1,
        verification_status="unverified",
        last_observed=now,
    )
    # Diversity scaling for 1 org = 0.60
    # Expected: 80 * 0.60 * 1.0 = 48.0
    assert res1["reputation_score"] == pytest.approx(48.0, abs=1.0)
    assert res1["classification"] == "suspicious"

    # Multi-organisation corroboration (3 orgs), base confidence 80, analyst verified
    res3 = calculate_reputation_score(
        base_confidence=80,
        unique_reporting_orgs=3,
        verification_status="analyst_verified",
        last_observed=now,
    )
    # Diversity scaling for 3 orgs = 1.0
    # Verification bonus = +15
    # Expected: 80 * 1.0 * 1.0 + 15 = 95.0
    assert res3["reputation_score"] == pytest.approx(95.0, abs=1.0)
    assert res3["classification"] == "malicious"


def test_reputation_scoring_expired_and_disputed():
    now = datetime.now(timezone.utc)
    expired_dt = now - timedelta(days=5)

    res_exp = calculate_reputation_score(
        base_confidence=90,
        unique_reporting_orgs=2,
        verification_status="unverified",
        last_observed=now,
        expiration_timestamp=expired_dt,
    )
    # Expired indicators are capped at <= 10.0
    assert res_exp["reputation_score"] <= 10.0
    assert res_exp["is_expired"] is True

    # Disputed indicator
    res_disp = calculate_reputation_score(
        base_confidence=80,
        unique_reporting_orgs=1,
        verification_status="disputed",
        last_observed=now,
    )
    # Dispute penalty = -30
    assert res_disp["reputation_score"] < 48.0


# ---------------------------------------------------------------------------
# 4. Service-Level Ingestion & Deduplication Integration Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_indicator_ingestion_and_cross_silo_deduplication(db_session):
    # Org A registers an indicator
    ind1 = await cti_service.ingest_indicator(
        db=db_session,
        indicator_type="url",
        indicator_value="https://phish.example.com/login",
        threat_category="phishing",
        severity="high",
        confidence_score=80.0,
        source_organisation="Organisation A",
        description="First observation by Org A",
    )
    assert ind1.report_count == 1
    assert ind1.source_organisation == "Organisation A"
    first_rep = ind1.reputation_score

    # Org B registers the exact same indicator (with slight casing/whitespace difference)
    ind2 = await cti_service.ingest_indicator(
        db=db_session,
        indicator_type="url",
        indicator_value="HTTPS://PHISH.example.com/login/",
        threat_category="phishing",
        severity="high",
        confidence_score=85.0,
        source_organisation="Organisation B",
        description="Second observation by Org B",
    )

    # Must deduplicate to the SAME database record
    assert ind1.id == ind2.id
    assert ind2.report_count == 2
    # Reputation must increase due to multi-source cross-silo corroboration
    assert ind2.reputation_score > first_rep


@pytest.mark.asyncio
async def test_indicator_revocation_permissions(db_session):
    ind = await cti_service.ingest_indicator(
        db=db_session,
        indicator_type="domain",
        indicator_value="bad-gateway.com",
        threat_category="malware",
        severity="critical",
        confidence_score=90.0,
        source_organisation="Organisation A",
    )

    # Unauthorized organisation tries to revoke
    with pytest.raises(PermissionError):
        await cti_service.revoke_indicator(
            db=db_session,
            indicator_id=ind.id,
            revoking_org="Organisation B",
            reason="False positive",
        )

    # Originating organisation revokes
    revoked = await cti_service.revoke_indicator(
        db=db_session,
        indicator_id=ind.id,
        revoking_org="Organisation A",
        reason="Verified domain cleared",
    )
    assert revoked.is_revoked is True
    assert revoked.reputation_score == 0.0
    assert revoked.sharing_status == "revoked"


# ---------------------------------------------------------------------------
# 5. Non-Intrusive Reputation Check & Detection Engine Escalation
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_fast_check_indicator(db_session):
    # Ingest and publish a known malicious domain
    ind = await cti_service.ingest_indicator(
        db=db_session,
        indicator_type="domain",
        indicator_value="known-malicious-domain.xyz",
        threat_category="c2",
        severity="critical",
        confidence_score=95.0,
        source_organisation="Organisation A",
    )
    await cti_service.approve_indicator(db_session, ind.id, "Organisation A")

    # Fast lookup from Organisation B
    check_res = await cti_service.check_indicator(
        db=db_session,
        value="known-malicious-domain.xyz",
        indicator_type="domain",
        requesting_org="Organisation B",
    )
    assert check_res["matched"] is True
    assert check_res["threat_category"] == "c2"
    assert check_res["source_organisation"] == "Organisation A"

    # Lookup for unknown indicator
    unknown_res = await cti_service.check_indicator(
        db=db_session,
        value="clean-domain.org",
        indicator_type="domain",
    )
    assert unknown_res["matched"] is False


def test_unified_risk_scorer_cti_escalation():
    # Email ML thinks text is benign (0.1), no malicious links or attachments
    baseline_res = compute_unified_risk_score(
        email_ml_prob=0.1,
        sender_heuristic_score=0.0,
        url_scan_results=[],
        attachment_scan_results=[],
        cti_results=[],
    )
    assert baseline_res["classification"] == "safe"
    assert baseline_res["overall_risk_score"] < 35.0

    # Passing confirmed malicious CTI match escalates classification to malicious
    cti_hit = [{
        "matched": True,
        "value": "http://evil-link.com",
        "threat_category": "phishing",
        "classification": "malicious",
        "reputation_score": 85.0,
        "source_organisation": "Organisation A",
    }]
    escalated_res = compute_unified_risk_score(
        email_ml_prob=0.1,
        sender_heuristic_score=0.0,
        url_scan_results=[],
        attachment_scan_results=[],
        cti_results=cti_hit,
    )
    assert escalated_res["classification"] == "malicious"
    assert escalated_res["overall_risk_score"] >= 80.0
    assert any("collaborative threat intelligence" in t.lower() for t in escalated_res["critical_triggers"])


# ---------------------------------------------------------------------------
# 6. REST API Endpoint Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_cti_api_flow(client):
    token = create_access_token(
        user_id=uuid.uuid4(),
        email="analyst@orgA.com",
        role="analyst",
        organisation_name="Organisation A",
    )
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Statistics endpoint
    stats_res = await client.get("/api/v1/cti/statistics", headers=headers)
    assert stats_res.status_code == 200
    data = stats_res.json()
    assert "total_indicators" in data
    assert "malicious_indicators" in data

    # 2. Create indicator
    create_payload = {
        "indicator_type": "url",
        "indicator_value": "https://threat-test-api.org/login",
        "threat_category": "phishing",
        "severity": "high",
        "confidence_score": 88,
        "description": "API submission test",
        "share_with_collaborators": True,
    }
    create_res = await client.post("/api/v1/cti/indicators", json=create_payload, headers=headers)
    assert create_res.status_code == 201
    created_ind = create_res.json()
    assert created_ind["indicator_value"] == "https://threat-test-api.org/login"
    assert created_ind["sharing_status"] == "published"
    ind_id = created_ind["id"]

    # 3. Check indicator endpoint
    check_payload = {"value": "https://threat-test-api.org/login", "indicator_type": "url"}
    check_res = await client.post("/api/v1/cti/check-indicator", json=check_payload, headers=headers)
    assert check_res.status_code == 200
    check_data = check_res.json()
    assert check_data["matched"] is True

    # 4. STIX 2.1 Export
    export_res = await client.get("/api/v1/cti/export", headers=headers)
    assert export_res.status_code == 200
    bundle = export_res.json()
    assert bundle["type"] == "bundle"
    assert bundle["spec_version"] == "2.1"
    assert len(bundle["objects"]) >= 1

    # 5. Revoke indicator
    revoke_res = await client.post(
        f"/api/v1/cti/indicators/{ind_id}/revoke",
        json={"reason": "Test revocation"},
        headers=headers,
    )
    assert revoke_res.status_code == 200
    revoked_data = revoke_res.json()
    assert revoked_data["is_revoked"] is True
