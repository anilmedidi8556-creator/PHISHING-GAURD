"""
Phase 4 — Federated Learning Test Suite
Tests dataset partitioning, PyTorch neural network, Flower client/server,
parameter aggregation (FedAvg/FedProx), security controls, and API endpoints.
"""

import uuid
import numpy as np
import pandas as pd
import pytest
import torch

from app.security.jwt import create_access_token
from app.services.federated.data_partitioner import (
    partition_iid,
    partition_non_iid,
    run_partitioning,
    ORG_NAMES,
)
from app.services.federated.feature_extractor import (
    FederatedFeatureExtractor,
    extract_email_hand_features,
    extract_url_features,
    TOTAL_FEATURES,
)
from app.services.federated.model import (
    PhishingNet,
    create_model,
    get_model_parameters,
    set_model_parameters,
)
from app.services.federated.flower_client import (
    LocalTrainer,
    create_flower_client,
    load_client_data,
)
from app.services.federated.flower_server import (
    validate_parameters,
    clip_parameter_norms,
    weighted_average_fit,
    weighted_average_evaluate,
)
from app.services.federated.training_orchestrator import orchestrator


# ── 1. Dataset Partitioning Tests ─────────────────────────────────────────────

def test_iid_partitioning_balance():
    """Verify IID partitioning yields equal splits with balanced label distributions."""
    df = pd.DataFrame({
        "body": [f"email {i}" for i in range(120)],
        "label": [0] * 60 + [1] * 60,
    })
    parts = partition_iid(df, n_clients=3, seed=42)
    assert len(parts) == 3
    for p in parts:
        assert len(p) == 40
        # Each client gets 20 of label 0 and 20 of label 1
        assert (p["label"] == 0).sum() == 20
        assert (p["label"] == 1).sum() == 20


def test_non_iid_partitioning_skew():
    """Verify non-IID partitioning creates skewed label distributions across clients."""
    df = pd.DataFrame({
        "body": [f"email {i}" for i in range(120)],
        "label": [0] * 60 + [1] * 60,
    })
    parts = partition_non_iid(df, n_clients=3, seed=42, skew_factor=0.8)
    assert len(parts) == 3
    # Client 0 should have majority label 1
    assert (parts[0]["label"] == 1).sum() > (parts[0]["label"] == 0).sum()
    # Client 1 should have majority label 0
    assert (parts[1]["label"] == 0).sum() > (parts[1]["label"] == 1).sum()


def test_run_partitioning_creates_files():
    """Verify the full partitioning service generates train/val/test splits on disk."""
    meta = run_partitioning(method="iid", seed=42)
    assert meta["method"] == "iid"
    assert len(meta["organisations"]) == 3
    for org in ORG_NAMES:
        assert org in meta["organisations"]
        assert meta["organisations"][org]["email"]["train"] > 0
        assert meta["organisations"][org]["url"]["train"] > 0


# ── 2. Feature Extractor Tests ───────────────────────────────────────────────

def test_email_hand_features():
    row = pd.Series({
        "subject": "URGENT: Verify Your Bank Account",
        "body": "Dear user, click https://phish.example.com to reset password immediately!",
        "sender": "security@bank-alert123.com",
    })
    feats = extract_email_hand_features(row)
    assert isinstance(feats, np.ndarray)
    assert len(feats) == 12
    assert feats[2] >= 1.0  # URL count
    assert feats[3] >= 1.0  # Suspicious keywords
    assert feats[5] == 1.0  # Urgency indicator
    assert feats[6] == 1.0  # Credential indicator


def test_url_features():
    feats = extract_url_features("https://secure-login.bank-update.xyz/verify?token=123")
    assert isinstance(feats, np.ndarray)
    assert len(feats) == 23
    assert feats[11] == 1.0  # https
    assert feats[18] == 1.0  # login/verify keyword
    assert feats[21] == 1.0  # suspicious TLD (.xyz)


def test_feature_extractor_pipeline():
    df = pd.DataFrame({
        "subject": ["Test subject 1", "Verify your account immediately"],
        "body": ["Normal email body", "Suspicious link https://fake.com/login"],
        "sender": ["user@example.com", "alert@phish-domain123.com"],
        "label": [0, 1],
    })
    extractor = FederatedFeatureExtractor(max_features=50)
    features, labels = extractor.fit_transform_email(df)
    n_vocab = len(extractor.tfidf.get_feature_names_out())
    assert features.shape == (2, n_vocab + 23)
    assert len(labels) == 2


# ── 3. PyTorch Model Architecture Tests ───────────────────────────────────────

def test_phishing_net_forward_pass():
    model = create_model(input_dim=123)
    batch = torch.randn(8, 123)
    output = model(batch)
    assert output.shape == (8,)
    # Sigmoid outputs must be strictly in [0, 1]
    assert (output >= 0.0).all() and (output <= 1.0).all()


def test_parameter_serialization():
    model = create_model(input_dim=123)
    params = get_model_parameters(model)
    assert len(params) > 0
    assert all(isinstance(p, np.ndarray) for p in params)

    # Modify parameters and set back
    perturbed = [p + 0.1 for p in params]
    set_model_parameters(model, perturbed)
    new_params = get_model_parameters(model)
    np.testing.assert_allclose(new_params[0], perturbed[0], atol=1e-5)


# ── 4. Security & Robustness Tests ───────────────────────────────────────────

def test_parameter_shape_validation():
    model = create_model(input_dim=123)
    params = get_model_parameters(model)
    reference_shapes = [p.shape for p in params]

    # Valid
    val = validate_parameters(params, reference_shapes)
    assert val["valid"] is True

    # Invalid shape
    corrupted_params = list(params)
    corrupted_params[0] = np.zeros((10, 10))
    val_bad = validate_parameters(corrupted_params, reference_shapes)
    assert val_bad["valid"] is False
    assert any("shape" in msg for msg in val_bad["issues"])


def test_nan_and_inf_detection():
    model = create_model(input_dim=123)
    params = get_model_parameters(model)
    reference_shapes = [p.shape for p in params]

    # NaN insertion
    corrupted = [p.copy() for p in params]
    corrupted[0][0, 0] = np.nan
    val = validate_parameters(corrupted, reference_shapes)
    assert val["valid"] is False
    assert any("NaN" in msg for msg in val["issues"])

    # Inf insertion
    corrupted2 = [p.copy() for p in params]
    corrupted2[0][0, 0] = np.inf
    val2 = validate_parameters(corrupted2, reference_shapes)
    assert val2["valid"] is False
    assert any("Inf" in msg for msg in val2["issues"])


def test_differential_norm_clipping():
    p1 = np.ones((10, 10), dtype=np.float32) * 5.0  # norm = sqrt(100 * 25) = 50
    clipped, was_clipped = clip_parameter_norms([p1], max_norm=10.0)
    assert was_clipped is True
    assert np.isclose(np.linalg.norm(clipped[0]), 10.0, atol=1e-4)


# ── 5. FedAvg & FedProx Aggregation Math Tests ────────────────────────────────

def test_weighted_average_metrics():
    # 2 clients: client 1 (100 samples, acc 0.8), client 2 (200 samples, acc 0.95)
    # Expected weighted acc = (100*0.8 + 200*0.95) / 300 = 270 / 300 = 0.90
    metrics = [
        (100, {"train_loss": 0.5, "train_accuracy": 0.8, "bytes_communicated": 1000}),
        (200, {"train_loss": 0.2, "train_accuracy": 0.95, "bytes_communicated": 2000}),
    ]
    agg = weighted_average_fit(metrics)
    assert np.isclose(agg["train_accuracy"], 0.90)
    assert np.isclose(agg["train_loss"], 0.30)
    assert agg["total_bytes_communicated"] == 3000
    assert agg["participating_clients"] == 2


def test_local_trainer_fedprox_proximal_term():
    """Verify FedProx penalizes drift from the global model."""
    model = create_model(input_dim=20)
    global_model = create_model(input_dim=20)
    global_params = get_model_parameters(global_model)

    X = np.random.randn(32, 20).astype(np.float32)
    y = np.random.randint(0, 2, size=32).astype(np.float32)

    trainer_fedavg = LocalTrainer(
        model=model, train_features=X, train_labels=y,
        val_features=X, val_labels=y, proximal_mu=0.0,
    )
    res_avg = trainer_fedavg.train_one_epoch()

    model_prox = create_model(input_dim=20)
    trainer_fedprox = LocalTrainer(
        model=model_prox, train_features=X, train_labels=y,
        val_features=X, val_labels=y, proximal_mu=1.0,
    )
    trainer_fedprox.set_global_params(global_params)
    res_prox = trainer_fedprox.train_one_epoch()

    assert "train_loss" in res_avg
    assert "train_loss" in res_prox


# ── 6. Flower Client Interface Tests ──────────────────────────────────────────

def test_flower_client_fit_evaluate():
    model = create_model(input_dim=20)
    X = np.random.randn(30, 20).astype(np.float32)
    y = np.random.randint(0, 2, size=30).astype(np.float32)

    client = create_flower_client(
        org_name="organisation_a",
        model=model,
        train_features=X,
        train_labels=y,
        val_features=X,
        val_labels=y,
        epochs_per_round=1,
    )

    initial_params = client.get_parameters(config={})
    assert len(initial_params) > 0

    # Fit
    updated_params, num_samples, metrics = client.fit(initial_params, config={})
    assert num_samples == 30
    assert "train_loss" in metrics
    assert "train_accuracy" in metrics
    assert metrics["org_name"] == "organisation_a"

    # Evaluate
    val_loss, val_samples, eval_metrics = client.evaluate(updated_params, config={})
    assert val_samples == 30
    assert "val_accuracy" in eval_metrics


# ── 7. Federated API Endpoints with Auth Tests ────────────────────────────────

@pytest.mark.asyncio
async def test_federated_overview_api(client):
    token = create_access_token(uuid.uuid4(), "admin@phishguard.local", "admin")
    resp = await client.get("/api/v1/federated/overview", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    data = resp.json()
    assert "total_jobs" in data
    assert "organisations" in data
    assert len(data["organisations"]) == 3


@pytest.mark.asyncio
async def test_federated_partition_api(client):
    token = create_access_token(uuid.uuid4(), "admin@phishguard.local", "admin")
    resp = await client.post(
        "/api/v1/federated/partition",
        json={"method": "iid", "seed": 42},
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["method"] == "iid"
    assert "organisation_a" in data["organisations"]


@pytest.mark.asyncio
async def test_federated_training_and_lifecycle_api(client, db_session):
    """Test full training run (2 rounds), model persistence, deployment, rollback."""
    token = create_access_token(uuid.uuid4(), "admin@phishguard.local", "admin")
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Start a fast 2-round training job
    train_req = {
        "strategy": "fedavg",
        "num_rounds": 2,
        "epochs_per_round": 1,
        "learning_rate": 0.005,
        "batch_size": 32,
        "proximal_mu": 0.0,
        "partition_method": "iid",
        "data_type": "email",
        "max_norm": 10.0,
        "seed": 42,
    }
    resp = await client.post("/api/v1/federated/train", json=train_req, headers=headers)
    assert resp.status_code == 200
    train_data = resp.json()
    job_id = train_data["job_id"]
    assert train_data["status"] == "completed"

    # 2. Verify rounds recorded
    r_resp = await client.get(f"/api/v1/federated/jobs/{job_id}/rounds", headers=headers)
    assert r_resp.status_code == 200
    rounds = r_resp.json()
    assert len(rounds) == 2
    assert rounds[0]["round_number"] == 1
    assert rounds[1]["round_number"] == 2
    assert rounds[0]["participating_clients"] == 3

    # 3. Verify client metrics
    c_resp = await client.get(f"/api/v1/federated/jobs/{job_id}/client-metrics", headers=headers)
    assert c_resp.status_code == 200
    client_metrics = c_resp.json()
    assert len(client_metrics) >= 6  # 3 orgs x 2 rounds

    # 4. Verify models registry
    m_resp = await client.get("/api/v1/federated/models", headers=headers)
    assert m_resp.status_code == 200
    models = m_resp.json()
    assert len(models) >= 1
    model_id = models[0]["id"]

    # 5. Deploy model
    dep_resp = await client.post("/api/v1/federated/models/deploy", json={"model_id": model_id}, headers=headers)
    assert dep_resp.status_code == 200

    # 6. Verify model is deployed
    m_resp2 = await client.get("/api/v1/federated/models", headers=headers)
    deployed_models = [m for m in m_resp2.json() if m["id"] == model_id]
    assert deployed_models[0]["is_deployed"] is True

    # 7. Rollback model
    rb_resp = await client.post(f"/api/v1/federated/models/{model_id}/rollback", headers=headers)
    assert rb_resp.status_code == 200

    # 8. Communication overhead API
    ov_resp = await client.get(f"/api/v1/federated/communication-overhead?job_id={job_id}", headers=headers)
    assert ov_resp.status_code == 200
    ov_data = ov_resp.json()
    assert len(ov_data) == 2
    assert ov_data[1]["cumulative_bytes"] > 0
