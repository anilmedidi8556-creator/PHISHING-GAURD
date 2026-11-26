import pytest
import uuid
from app.services.risk_scorer import compute_unified_risk_score
from app.services.model_training import (
    train_email_phishing_model,
    train_url_detection_model,
)
from app.services.explainability import (
    generate_email_explanation,
    generate_url_explanation,
)
from app.security.jwt import create_access_token


# Unit and integration tests for risk scoring and models


def test_unified_risk_scoring_safe():
    res = compute_unified_risk_score(
        email_ml_prob=0.05,
        sender_heuristic_score=0.0,
        url_scan_results=[{"risk_score": 10.0, "predicted_class": "safe"}],
        attachment_scan_results=[{"risk_score": 5.0, "classification": "safe"}],
    )
    assert res["classification"] == "safe"
    assert res["overall_risk_score"] < 35.0


def test_unified_risk_scoring_critical_escalation():
    # Even if email ML thinks text is benign (0.1), a malicious attachment escalates to malicious
    res = compute_unified_risk_score(
        email_ml_prob=0.1,
        sender_heuristic_score=0.0,
        url_scan_results=[],
        attachment_scan_results=[{"risk_score": 90.0, "classification": "malicious"}],
    )
    assert res["classification"] == "malicious"
    assert res["overall_risk_score"] >= 75.0
    assert len(res["critical_triggers"]) > 0


def test_model_training_and_evaluation_metrics():
    email_res = train_email_phishing_model(algorithm="logistic_regression")
    assert "metrics" in email_res
    m = email_res["metrics"]
    assert "accuracy" in m
    assert "precision" in m
    assert "recall" in m
    assert "f1_score" in m
    assert "confusion_matrix" in m
    assert "false_positive_rate" in m
    assert "false_negative_rate" in m
    assert m["accuracy"] >= 0.85
    assert m["f1_score"] >= 0.85

    url_res = train_url_detection_model(algorithm="random_forest")
    assert "metrics" in url_res
    um = url_res["metrics"]
    assert um["accuracy"] >= 0.85
    assert um["f1_score"] >= 0.85


def test_explainability_generation():
    fake_scan_id = uuid.uuid4()
    contributions = [
        {"feature": "word:urgent", "display_name": 'Keyword: "urgent"', "value": 0.8, "contribution": 0.35, "direction": "increases_risk"},
        {"feature": "sender_reply_to_mismatch", "display_name": "Sender Reply To Mismatch", "value": 1.0, "contribution": 0.40, "direction": "increases_risk"},
        {"feature": "word:sprint", "display_name": 'Keyword: "sprint"', "value": 0.5, "contribution": -0.20, "direction": "decreases_risk"},
    ]
    exp = generate_email_explanation(
        scan_id=fake_scan_id,
        feature_contributions=contributions,
        predicted_class="malicious",
        overall_risk_score=85.0,
        confidence=0.92,
        sender_analysis={"domain_mismatch": True},
        detection_reasons=["Sender mismatch detected"],
    )
    assert exp["scan_id"] == fake_scan_id
    assert len(exp["top_positive_contributors"]) >= 2
    assert len(exp["top_negative_contributors"]) >= 1
    assert "MALICIOUS" in exp["explanation_summary"]


@pytest.mark.asyncio
async def test_models_api_list_and_metrics(client, db_session):
    test_user_id = uuid.uuid4()
    token = create_access_token(test_user_id, "analyst@phishguard.local", "security_analyst")

    # List models
    resp = await client.get("/api/models", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    models = resp.json()
    assert len(models) >= 2
    assert any(m["model_type"] == "email_phishing" for m in models)
    assert any(m["model_type"] == "url_detection" for m in models)

    # Metrics comparison
    resp_met = await client.get("/api/models/metrics", headers={"Authorization": f"Bearer {token}"})
    assert resp_met.status_code == 200
    metrics = resp_met.json()
    assert "email_models" in metrics
    assert "url_models" in metrics
    assert "logistic_regression" in metrics["email_models"]
    assert "random_forest" in metrics["email_models"]


@pytest.mark.asyncio
async def test_models_api_train_trigger(client, db_session):
    test_user_id = uuid.uuid4()
    token = create_access_token(test_user_id, "analyst@phishguard.local", "security_analyst")

    payload = {
        "model_type": "url_detection",
        "algorithm": "logistic_regression",
    }
    resp = await client.post(
        "/api/models/train",
        json=payload,
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "completed"
    assert "job_id" in data


@pytest.mark.asyncio
async def test_explainability_api(client, db_session):
    test_user_id = uuid.uuid4()
    token = create_access_token(test_user_id, "analyst@phishguard.local", "security_analyst")

    # Run scan
    scan_resp = await client.post(
        "/api/email/scan",
        json={"sender": "spoof@paypa1.com", "subject": "Account alert", "body": "Verify your password immediately."},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert scan_resp.status_code == 200
    scan_id = scan_resp.json()["scan_id"]

    # Fetch explanation
    exp_resp = await client.get(
        f"/api/explainability/email/{scan_id}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert exp_resp.status_code == 200
    exp_data = exp_resp.json()
    assert exp_data["scan_id"] == scan_id
    assert "explanation_summary" in exp_data
    assert "top_positive_contributors" in exp_data
