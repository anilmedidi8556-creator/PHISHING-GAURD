"""
Federated Learning — Training Orchestrator
Bridges FastAPI with Flower: manages training jobs, persists metrics,
and runs federated training in-process using Flower simulation.
"""

import asyncio
import json
import logging
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Literal

import numpy as np
import pandas as pd

try:
    import torch
    TORCH_AVAILABLE = True
except (ImportError, OSError, Exception):
    torch = None  # type: ignore
    TORCH_AVAILABLE = False

try:
    import flwr as fl
    from flwr.common import ndarrays_to_parameters
    from flwr.server import ServerConfig
    FLWR_AVAILABLE = True
except ImportError:
    FLWR_AVAILABLE = False

from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func

from app.services.federated.model import (
    PhishingNet, create_model, get_model_parameters, set_model_parameters,
)
from app.services.federated.feature_extractor import FederatedFeatureExtractor
from app.services.federated.data_partitioner import (
    run_partitioning, FEDERATED_DATA_DIR, ORG_NAMES,
)
from app.services.federated.flower_client import load_client_data, LocalTrainer
from app.services.federated.flower_server import (
    validate_parameters, clip_parameter_norms,
    weighted_average_fit, weighted_average_evaluate,
)

logger = logging.getLogger(__name__)

MODEL_ARTIFACTS_DIR = Path(__file__).resolve().parent.parent.parent / "ml" / "federated" / "models"


class TrainingOrchestrator:
    """
    Manages the full federated learning lifecycle:
    - Dataset partitioning
    - Client preparation
    - In-process federated training (no separate gRPC server needed)
    - Metric collection and persistence
    - Model saving
    """

    def __init__(self):
        self._active_job: Optional[dict] = None
        self._is_training = False
        self._stop_requested = False

    @property
    def is_training(self) -> bool:
        return self._is_training

    def request_stop(self):
        self._stop_requested = True

    async def partition_data(
        self,
        method: Literal["iid", "non_iid"] = "iid",
        seed: int = 42,
        skew_factor: float = 0.7,
    ) -> dict:
        """Run dataset partitioning in a thread to avoid blocking."""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None, run_partitioning, method, seed, skew_factor
        )

    async def run_training(
        self,
        db: AsyncSession,
        strategy: Literal["fedavg", "fedprox"] = "fedavg",
        num_rounds: int = 10,
        epochs_per_round: int = 3,
        learning_rate: float = 0.001,
        batch_size: int = 32,
        proximal_mu: float = 0.1,
        partition_method: Literal["iid", "non_iid"] = "iid",
        data_type: str = "email",
        max_norm: float = 10.0,
        seed: int = 42,
    ) -> dict:
        """
        Execute a full federated training job.

        This runs training in-process (no gRPC) to keep it simple
        and compatible with Windows + single-machine demo.

        Steps:
        1. Partition dataset (if not already done)
        2. Prepare feature extractors and data for each org
        3. Create a global model
        4. For each round:
           a. Send global params to each client
           b. Each client trains locally
           c. Aggregate updates (FedAvg or FedProx)
           d. Evaluate global model
           e. Record metrics
        5. Save final global model
        """
        from app.models.federated import (
            FederatedTrainingJob, FederatedRound, FederatedClientMetric,
            FederatedModel, FederatedSecurityEvent, FederatedClient,
        )

        if self._is_training:
            raise RuntimeError("A training job is already running")

        self._is_training = True
        self._stop_requested = False
        job_id = str(uuid.uuid4())
        start_time = datetime.now(timezone.utc)

        try:
            # 1. Record training job
            job = FederatedTrainingJob(
                id=job_id,
                strategy=strategy,
                num_rounds=num_rounds,
                epochs_per_round=epochs_per_round,
                learning_rate=learning_rate,
                batch_size=batch_size,
                proximal_mu=proximal_mu if strategy == "fedprox" else 0.0,
                partition_method=partition_method,
                data_type=data_type,
                status="running",
                started_at=start_time,
            )
            db.add(job)
            await db.commit()

            # 2. Partition data
            logger.info("Partitioning data: method=%s, type=%s", partition_method, data_type)
            partition_meta = await self.partition_data(partition_method, seed)

            # 3. Prepare client data
            clients_data = {}
            for org_name in ORG_NAMES:
                train_df, val_df, test_df = load_client_data(org_name, data_type)

                extractor = FederatedFeatureExtractor()

                if data_type == "email":
                    train_X, train_y = extractor.fit_transform_email(train_df)
                    val_X, val_y = (
                        extractor.transform_email(val_df)
                        if len(val_df) > 0 else (np.zeros((0, extractor.feature_dim), dtype=np.float32), np.zeros(0, dtype=np.float32))
                    )
                else:
                    train_X, train_y = extractor.fit_transform_url(train_df)
                    val_X, val_y = (
                        extractor.transform_url(val_df)
                        if len(val_df) > 0 else (np.zeros((0, extractor.feature_dim), dtype=np.float32), np.zeros(0, dtype=np.float32))
                    )

                clients_data[org_name] = {
                    "train_X": train_X, "train_y": train_y,
                    "val_X": val_X, "val_y": val_y,
                    "extractor": extractor,
                    "num_samples": len(train_df),
                }

                # Persist client record
                client_rec = FederatedClient(
                    id=str(uuid.uuid4()),
                    org_name=org_name,
                    job_id=job_id,
                    num_samples=len(train_df),
                    status="active",
                )
                db.add(client_rec)

            await db.commit()

            # 4. Create global model
            input_dim = list(clients_data.values())[0]["train_X"].shape[1]
            global_model = create_model(input_dim=input_dim)
            global_params = get_model_parameters(global_model)
            reference_shapes = [p.shape for p in global_params]

            # 5. Training loop
            round_metrics_history = []
            total_bytes_communicated = 0

            for round_num in range(1, num_rounds + 1):
                if self._stop_requested:
                    logger.info("Training stopped by user at round %d", round_num)
                    break

                round_start = time.time()
                client_fit_results = []
                client_eval_results = []
                round_security_events = []

                # 5a. Each client trains locally
                for org_name, cdata in clients_data.items():
                    client_model = create_model(input_dim=input_dim)
                    set_model_parameters(client_model, global_params)

                    mu = proximal_mu if strategy == "fedprox" else 0.0
                    trainer = LocalTrainer(
                        model=client_model,
                        train_features=cdata["train_X"],
                        train_labels=cdata["train_y"],
                        val_features=cdata["val_X"],
                        val_labels=cdata["val_y"],
                        learning_rate=learning_rate,
                        batch_size=batch_size,
                        proximal_mu=mu,
                    )
                    if mu > 0.0:
                        trainer.set_global_params(global_params)

                    # Local training epochs
                    train_metrics = {}
                    for _ in range(epochs_per_round):
                        train_metrics = trainer.train_one_epoch()

                    # Get updated parameters
                    updated_params = get_model_parameters(client_model)

                    # 5b. Security validation
                    validation = validate_parameters(updated_params, reference_shapes)
                    if not validation["valid"]:
                        event = FederatedSecurityEvent(
                            id=str(uuid.uuid4()),
                            job_id=job_id,
                            round_number=round_num,
                            org_name=org_name,
                            event_type="validation_failure",
                            details=json.dumps(validation["issues"]),
                            created_at=datetime.now(timezone.utc),
                        )
                        db.add(event)
                        round_security_events.append(event)
                        continue

                    # Norm clipping
                    clipped_params, was_clipped = clip_parameter_norms(updated_params, max_norm)
                    if was_clipped:
                        event = FederatedSecurityEvent(
                            id=str(uuid.uuid4()),
                            job_id=job_id,
                            round_number=round_num,
                            org_name=org_name,
                            event_type="norm_clipped",
                            details=f"Parameters clipped to max_norm={max_norm}",
                            created_at=datetime.now(timezone.utc),
                        )
                        db.add(event)

                    # Evaluate
                    eval_metrics = trainer.evaluate()

                    client_fit_results.append({
                        "org_name": org_name,
                        "parameters": clipped_params,
                        "num_samples": cdata["num_samples"],
                        "train_loss": train_metrics.get("train_loss", 0),
                        "train_accuracy": train_metrics.get("train_accuracy", 0),
                        "bytes": train_metrics.get("bytes_communicated", 0),
                    })
                    client_eval_results.append({
                        "org_name": org_name,
                        "num_samples": len(cdata["val_X"]),
                        **eval_metrics,
                    })
                    total_bytes_communicated += train_metrics.get("bytes_communicated", 0)

                    # Persist client round metrics
                    cm = FederatedClientMetric(
                        id=str(uuid.uuid4()),
                        job_id=job_id,
                        round_number=round_num,
                        org_name=org_name,
                        train_loss=train_metrics.get("train_loss", 0),
                        train_accuracy=train_metrics.get("train_accuracy", 0),
                        val_loss=eval_metrics.get("val_loss", 0),
                        val_accuracy=eval_metrics.get("val_accuracy", 0),
                        precision=eval_metrics.get("precision", 0),
                        recall=eval_metrics.get("recall", 0),
                        f1_score=eval_metrics.get("f1_score", 0),
                        num_samples=cdata["num_samples"],
                    )
                    db.add(cm)

                if not client_fit_results:
                    logger.warning("No valid client updates in round %d", round_num)
                    continue

                # 5c. Aggregate (FedAvg / FedProx — same aggregation, difference is in client training)
                total_samples = sum(r["num_samples"] for r in client_fit_results)
                aggregated_params = []
                for layer_idx in range(len(global_params)):
                    weighted_sum = sum(
                        r["parameters"][layer_idx] * (r["num_samples"] / total_samples)
                        for r in client_fit_results
                    )
                    aggregated_params.append(weighted_sum)

                global_params = aggregated_params
                set_model_parameters(global_model, global_params)

                # 5d. Aggregate round metrics
                agg_train_loss = sum(r["train_loss"] * r["num_samples"] for r in client_fit_results) / total_samples
                agg_train_acc = sum(r["train_accuracy"] * r["num_samples"] for r in client_fit_results) / total_samples
                total_val = sum(r["num_samples"] for r in client_eval_results) or 1
                agg_val_loss = sum(r.get("val_loss", 0) * r["num_samples"] for r in client_eval_results) / total_val
                agg_val_acc = sum(r.get("val_accuracy", 0) * r["num_samples"] for r in client_eval_results) / total_val
                agg_precision = sum(r.get("precision", 0) * r["num_samples"] for r in client_eval_results) / total_val
                agg_recall = sum(r.get("recall", 0) * r["num_samples"] for r in client_eval_results) / total_val
                agg_f1 = sum(r.get("f1_score", 0) * r["num_samples"] for r in client_eval_results) / total_val

                round_duration = time.time() - round_start

                # Persist round record
                round_rec = FederatedRound(
                    id=str(uuid.uuid4()),
                    job_id=job_id,
                    round_number=round_num,
                    train_loss=agg_train_loss,
                    train_accuracy=agg_train_acc,
                    val_loss=agg_val_loss,
                    val_accuracy=agg_val_acc,
                    precision=agg_precision,
                    recall=agg_recall,
                    f1_score=agg_f1,
                    participating_clients=len(client_fit_results),
                    bytes_communicated=sum(r["bytes"] for r in client_fit_results),
                    duration_seconds=round_duration,
                )
                db.add(round_rec)
                await db.commit()

                round_metrics_history.append({
                    "round": round_num,
                    "train_loss": agg_train_loss,
                    "train_accuracy": agg_train_acc,
                    "val_loss": agg_val_loss,
                    "val_accuracy": agg_val_acc,
                    "precision": agg_precision,
                    "recall": agg_recall,
                    "f1_score": agg_f1,
                    "duration": round_duration,
                })

                logger.info(
                    "Round %d/%d — loss=%.4f acc=%.4f val_acc=%.4f (%.1fs)",
                    round_num, num_rounds, agg_train_loss, agg_train_acc,
                    agg_val_acc, round_duration,
                )

            # 6. Save final model
            MODEL_ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
            model_id = str(uuid.uuid4())
            model_path = MODEL_ARTIFACTS_DIR / f"federated_model_{strategy}_{model_id[:8]}.pt"

            if torch is not None:
                torch.save({
                    "model_state_dict": global_model.state_dict(),
                    "input_dim": input_dim,
                    "strategy": strategy,
                    "num_rounds": len(round_metrics_history),
                    "partition_method": partition_method,
                    "data_type": data_type,
                }, str(model_path))

            # Persist model record
            final_metrics = round_metrics_history[-1] if round_metrics_history else {}
            model_rec = FederatedModel(
                id=model_id,
                job_id=job_id,
                strategy=strategy,
                version=f"fl-{strategy}-{datetime.now(timezone.utc).strftime('%Y%m%d%H%M')}",
                file_path=str(model_path),
                input_dim=input_dim,
                accuracy=final_metrics.get("val_accuracy", 0),
                f1_score=final_metrics.get("f1_score", 0),
                is_deployed=False,
            )
            db.add(model_rec)

            # Update job status
            end_time = datetime.now(timezone.utc)
            job.status = "completed" if not self._stop_requested else "stopped"
            job.completed_at = end_time
            job.total_bytes_communicated = total_bytes_communicated
            job.final_accuracy = final_metrics.get("val_accuracy", 0)
            job.final_f1_score = final_metrics.get("f1_score", 0)
            await db.commit()

            result = {
                "job_id": job_id,
                "status": job.status,
                "strategy": strategy,
                "num_rounds_completed": len(round_metrics_history),
                "num_rounds_requested": num_rounds,
                "partition_method": partition_method,
                "data_type": data_type,
                "model_id": model_id,
                "model_path": str(model_path),
                "final_metrics": final_metrics,
                "total_bytes_communicated": total_bytes_communicated,
                "duration_seconds": (end_time - start_time).total_seconds(),
                "round_metrics": round_metrics_history,
                "partition_metadata": partition_meta,
            }

            return result

        except Exception as e:
            logger.exception("Federated training failed: %s", e)
            try:
                job.status = "failed"
                job.completed_at = datetime.now(timezone.utc)
                await db.commit()
            except Exception:
                pass
            raise
        finally:
            self._is_training = False
            self._stop_requested = False


# Module-level singleton
orchestrator = TrainingOrchestrator()
