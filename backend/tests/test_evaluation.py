"""
Phase 6 — Advanced Security Evaluation, Performance Testing, and Research Test Suite.
Tests ML model evaluation, federated strategy comparison, CTI effectiveness,
security test verification, performance benchmarking, ablation analysis,
PDF/CSV research report generation, and FastAPI evaluation endpoints.
"""

import os
import uuid
import pytest
from datetime import datetime, timezone

from app.services.evaluation.ml_evaluator import ml_evaluator
from app.services.evaluation.security_tester import security_tester
from app.services.evaluation.performance_tester import performance_tester
from app.services.evaluation.report_generator import report_generator
from app.services.evaluation.experiment_runner import experiment_runner
from app.models.evaluation import Experiment, ExperimentStatus, ExperimentType
from app.security.jwt import create_access_token


# ---------------------------------------------------------------------------
# 1. Dataset Profiling & Verification Tests
# ---------------------------------------------------------------------------

def test_dataset_profiles_verification():
    """Verify that URL and Email benchmark datasets are real, accessible, and balanced."""
    profiles = ml_evaluator.get_dataset_profiles()
    assert "url_dataset" in profiles
    assert "email_dataset" in profiles

    url_prof = profiles["url_dataset"]
    assert url_prof["verified"] is True
    assert url_prof["total_samples"] >= 300
    assert "url" in url_prof["columns"]
    assert "label" in url_prof["columns"]
    # Verify balance
    assert url_prof["class_balance_ratio"] >= 0.80

    email_prof = profiles["email_dataset"]
    assert email_prof["verified"] is True
    assert email_prof["total_samples"] >= 200
    assert "body" in email_prof["columns"]


# ---------------------------------------------------------------------------
# 2. Machine Learning Model Evaluation Tests
# ---------------------------------------------------------------------------

def test_url_model_evaluation_metrics():
    """Evaluate URL classification models and verify genuine metric computation."""
    res = ml_evaluator.evaluate_url_models(test_size=0.2, random_seed=42)
    assert res["task"] == "url_detection"
    assert "models" in res
    assert "random_forest" in res["models"]
    assert "logistic_regression" in res["models"]

    rf_m = res["models"]["random_forest"]
    assert 0.85 <= rf_m["accuracy"] <= 1.0
    assert 0.85 <= rf_m["f1_score"] <= 1.0
    assert "confusion_matrix" in rf_m
    assert rf_m["confusion_matrix"]["tp"] > 0
    assert rf_m["confusion_matrix"]["tn"] > 0
    assert rf_m["roc_auc"] is not None and rf_m["roc_auc"] >= 0.85
    assert rf_m["pr_auc"] is not None and rf_m["pr_auc"] >= 0.85
    assert len(rf_m["roc_curve"]) > 0


def test_email_model_evaluation_metrics():
    """Evaluate Email phishing classification models on real text + metadata features."""
    res = ml_evaluator.evaluate_email_models(test_size=0.2, random_seed=42)
    assert res["task"] == "email_phishing_detection"
    assert "random_forest" in res["models"]
    assert "logistic_regression" in res["models"]

    lr_m = res["models"]["logistic_regression"]
    assert 0.80 <= lr_m["accuracy"] <= 1.0
    assert 0.80 <= lr_m["f1_score"] <= 1.0
    assert lr_m["false_positive_rate"] < 0.20
    assert lr_m["false_negative_rate"] < 0.20


def test_defense_layer_ablation_study():
    """Verify that Defense-in-Depth ablation study executes across all 4 configurations."""
    ablation = ml_evaluator.evaluate_ablation(random_seed=42)
    assert "configurations" in ablation
    cfgs = ablation["configurations"]
    assert "config_a_ml_only" in cfgs
    assert "config_b_ml_heuristic" in cfgs
    assert "config_c_ml_cti" in cfgs
    assert "config_d_full_system" in cfgs

    # Verify that Full System (D) achieves highest or equal recall compared to ML only (A)
    recall_a = cfgs["config_a_ml_only"]["recall"]
    recall_d = cfgs["config_d_full_system"]["recall"]
    assert recall_d >= recall_a


def test_explainability_feature_attribution():
    """Verify global feature importances and local risk driver generation."""
    exp = ml_evaluator.evaluate_explainability()
    assert "global_feature_importances" in exp
    assert len(exp["global_feature_importances"]) == 10
    assert "sample_explanations" in exp
    assert "phishing_url" in exp["sample_explanations"]
    assert "benign_url" in exp["sample_explanations"]


def test_temporal_drift_limitation_statement():
    """Verify that ethical limitation on synthetic timestamps is reported clearly."""
    drift = ml_evaluator.evaluate_temporal_drift()
    assert drift["status"] == "not_supported"
    assert "synthetic" in drift["reason"].lower()


# ---------------------------------------------------------------------------
# 3. Security Verification Test Suite
# ---------------------------------------------------------------------------

def test_automated_security_verification_suite():
    """Execute all automated security test cases and verify high pass rate."""
    tests = security_tester.run_all_security_tests()
    assert len(tests) >= 12

    passed_count = sum(1 for t in tests if t["passed"])
    pass_pct = (passed_count / len(tests)) * 100.0
    assert pass_pct >= 90.0

    categories = {t["category"] for t in tests}
    assert "authentication" in categories
    assert "authorisation" in categories
    assert "cti" in categories
    assert "file_handling" in categories


# ---------------------------------------------------------------------------
# 4. Performance & Scalability Benchmarks
# ---------------------------------------------------------------------------

def test_performance_benchmarks_collection():
    """Verify that empirical latency and throughput measurements are collected."""
    url_perf = performance_tester.measure_url_detection(n_samples=20)
    assert url_perf["sample_count"] == 20
    assert url_perf["avg_ms"] > 0.0
    assert url_perf["p95_ms"] >= url_perf["median_ms"]
    assert url_perf["throughput_rps"] > 0.0

    cti_perf = performance_tester.measure_cti_operations(n_samples=20)
    assert cti_perf["avg_ms"] > 0.0


# ---------------------------------------------------------------------------
# 5. Report Generation Tests (PDF and CSV)
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_pdf_report_compilation(db_session):
    """Generate publication-grade PDF research report using ReportLab and verify file exists."""
    rep_id = str(uuid.uuid4())
    pdf_path = await report_generator.generate_pdf_report(db_session, rep_id, [])
    assert os.path.exists(pdf_path)
    assert os.path.getsize(pdf_path) > 1000  # Should be non-trivial binary PDF

    # Verify PDF magic bytes
    with open(pdf_path, "rb") as f:
        header = f.read(4)
        assert header == b"%PDF"


@pytest.mark.asyncio
async def test_csv_report_export(db_session):
    """Export benchmark data to CSV and verify header and structure."""
    rep_id = str(uuid.uuid4())
    csv_path = await report_generator.generate_csv_report(db_session, rep_id, [])
    assert os.path.exists(csv_path)
    with open(csv_path, "r", encoding="utf-8") as f:
        content = f.read()
        assert "PHISHGUARD AI" in content
        assert "EVALUATION METRICS" in content


# ---------------------------------------------------------------------------
# 6. REST API Endpoints & Experiment Lifecycle
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_evaluation_api_flow(client):
    """Verify complete evaluation REST API lifecycle."""
    token = create_access_token(
        user_id=uuid.uuid4(), email="analyst@enterprise.com", role="security_analyst"
    )
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Overview
    overview_res = await client.get("/api/v1/evaluation/overview", headers=headers)
    assert overview_res.status_code == 200
    ov_data = overview_res.json()
    assert "total_experiments" in ov_data
    assert "by_type" in ov_data

    # 2. Create Experiment
    payload = {
        "name": "Phase 6 URL Detection Benchmark",
        "experiment_type": "ml_evaluation",
        "dataset_name": "malicious_url_dataset.csv",
        "random_seed": 42,
    }
    create_res = await client.post("/api/v1/evaluation/experiments", json=payload, headers=headers)
    assert create_res.status_code == 201
    exp_data = create_res.json()
    assert exp_data["name"] == "Phase 6 URL Detection Benchmark"
    assert exp_data["status"] == "pending"
    exp_id = exp_data["id"]

    # 3. List Experiments
    list_res = await client.get("/api/v1/evaluation/experiments", headers=headers)
    assert list_res.status_code == 200
    assert any(e["id"] == exp_id for e in list_res.json())

    # 4. Get Status
    status_res = await client.get(f"/api/v1/evaluation/experiments/{exp_id}/status", headers=headers)
    assert status_res.status_code == 200
    assert status_res.json()["status"] == "pending"

    # 5. Security Tests Endpoint
    sec_res = await client.get("/api/v1/evaluation/security-tests", headers=headers)
    assert sec_res.status_code == 200
    sec_data = sec_res.json()
    assert "total_tests" in sec_data
    assert sec_data["passed"] > 0

    # 6. Model Metrics Endpoint
    mm_res = await client.get("/api/v1/evaluation/model-metrics", headers=headers)
    assert mm_res.status_code == 200
    mm_data = mm_res.json()
    assert "url_models" in mm_data
    assert "email_models" in mm_data

    # 7. Generate Report Endpoint
    rep_res = await client.post(
        "/api/v1/reports/generate",
        json={"report_name": "Test Academic Report", "report_type": "pdf", "experiment_ids": [exp_id]},
        headers=headers,
    )
    assert rep_res.status_code == 201
    assert rep_res.json()["report_type"] == "pdf"


@pytest.mark.asyncio
async def test_experiment_runner_synchronous_execution(db_session):
    """Execute an experiment end-to-end and verify results persist in database."""
    exp = Experiment(
        id=str(uuid.uuid4()),
        name="Unit Test ML Evaluation Run",
        experiment_type=ExperimentType.ml_evaluation.value,
        status=ExperimentStatus.pending.value,
        random_seed=42,
        created_at=datetime.now(timezone.utc),
        updated_at=datetime.now(timezone.utc),
    )
    db_session.add(exp)
    await db_session.commit()

    # Execute experiment runner
    await experiment_runner.run_experiment(db_session, exp.id)

    # Check status updated to completed
    await db_session.refresh(exp)
    assert exp.status == ExperimentStatus.completed.value
    assert exp.started_at is not None
    assert exp.completed_at is not None
    assert len(exp.metrics) > 0
    assert len(exp.logs) > 0
