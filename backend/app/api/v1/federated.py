"""
Phase 4 — Federated Learning API Router
All endpoints require JWT authentication.
"""

import asyncio
import logging
from datetime import datetime, timezone
from typing import Optional, Literal

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, desc

from app.database.session import get_db
from app.security.jwt import get_current_user_payload
from app.models.federated import (
    FederatedTrainingJob,
    FederatedRound,
    FederatedClientMetric,
    FederatedModel,
    FederatedSecurityEvent,
    FederatedClient,
)
from app.services.federated.data_partitioner import ORG_NAMES

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/federated", tags=["Federated Learning"])

# Lazy-loaded singleton to keep server startup memory well below 512MB on Render Free
_orchestrator = None


def get_orchestrator():
    """Lazily load Flower and PyTorch training orchestrator only when needed."""
    global _orchestrator
    if _orchestrator is None:
        from app.services.federated.training_orchestrator import orchestrator as orch
        _orchestrator = orch
    return _orchestrator


def is_orchestrator_training() -> bool:
    """Check training state without importing heavy Flower/PyTorch packages if idle."""
    global _orchestrator
    if _orchestrator is None:
        return False
    return bool(_orchestrator.is_training)


# ── Pydantic Schemas ──────────────────────────────────────────────────────────

class PartitionRequest(BaseModel):
    method: Literal["iid", "non_iid"] = "iid"
    seed: int = 42
    skew_factor: float = Field(0.7, ge=0.5, le=0.95)


class PartitionResponse(BaseModel):
    method: str
    seed: int
    organisations: dict


class TrainingRequest(BaseModel):
    strategy: Literal["fedavg", "fedprox"] = "fedavg"
    num_rounds: int = Field(10, ge=1, le=100)
    epochs_per_round: int = Field(3, ge=1, le=20)
    learning_rate: float = Field(0.001, gt=0, le=1.0)
    batch_size: int = Field(32, ge=4, le=256)
    proximal_mu: float = Field(0.1, ge=0.0, le=10.0)
    partition_method: Literal["iid", "non_iid"] = "iid"
    data_type: Literal["email", "url"] = "email"
    max_norm: float = Field(10.0, ge=0.1, le=100.0)
    seed: int = 42


class TrainingJobResponse(BaseModel):
    job_id: str
    status: str
    message: str


class RoundMetrics(BaseModel):
    round_number: int
    train_loss: Optional[float] = None
    train_accuracy: Optional[float] = None
    val_loss: Optional[float] = None
    val_accuracy: Optional[float] = None
    precision: Optional[float] = None
    recall: Optional[float] = None
    f1_score: Optional[float] = None
    participating_clients: int = 0
    bytes_communicated: int = 0
    duration_seconds: Optional[float] = None


class ClientMetricsResponse(BaseModel):
    org_name: str
    round_number: int
    train_loss: Optional[float] = None
    train_accuracy: Optional[float] = None
    val_loss: Optional[float] = None
    val_accuracy: Optional[float] = None
    precision: Optional[float] = None
    recall: Optional[float] = None
    f1_score: Optional[float] = None
    num_samples: int = 0


class ModelResponse(BaseModel):
    id: str
    job_id: str
    strategy: str
    version: str
    accuracy: Optional[float] = None
    f1_score: Optional[float] = None
    is_deployed: bool = False
    created_at: Optional[str] = None


class SecurityEventResponse(BaseModel):
    id: str
    job_id: str
    round_number: Optional[int] = None
    org_name: Optional[str] = None
    event_type: str
    details: Optional[str] = None
    created_at: Optional[str] = None


class DeployRequest(BaseModel):
    model_id: str


class ComparisonResponse(BaseModel):
    fedavg: Optional[dict] = None
    fedprox: Optional[dict] = None


# ── Background training task ──────────────────────────────────────────────────

async def _run_training_background(config: TrainingRequest, db_url: str):
    """Run training in background with its own DB session."""
    from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
    engine = create_async_engine(db_url, echo=False)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        try:
            await get_orchestrator().run_training(
                db=session,
                strategy=config.strategy,
                num_rounds=config.num_rounds,
                epochs_per_round=config.epochs_per_round,
                learning_rate=config.learning_rate,
                batch_size=config.batch_size,
                proximal_mu=config.proximal_mu,
                partition_method=config.partition_method,
                data_type=config.data_type,
                max_norm=config.max_norm,
                seed=config.seed,
            )
        except Exception as e:
            logger.exception("Background training failed: %s", e)
    await engine.dispose()


# ── API Endpoints ─────────────────────────────────────────────────────────────

@router.post("/partition", response_model=PartitionResponse)
async def partition_datasets(
    req: PartitionRequest,
    payload: dict = Depends(get_current_user_payload),
):
    """Partition datasets into IID or non-IID splits for three organisations."""
    try:
        result = await get_orchestrator().partition_data(
            method=req.method, seed=req.seed, skew_factor=req.skew_factor
        )
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/train", response_model=TrainingJobResponse)
async def start_training(
    req: TrainingRequest,
    background_tasks: BackgroundTasks,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Start a federated training job. Runs in background."""
    if is_orchestrator_training():
        raise HTTPException(status_code=409, detail="A training job is already running")

    try:
        result = await get_orchestrator().run_training(
            db=db,
            strategy=req.strategy,
            num_rounds=req.num_rounds,
            epochs_per_round=req.epochs_per_round,
            learning_rate=req.learning_rate,
            batch_size=req.batch_size,
            proximal_mu=req.proximal_mu,
            partition_method=req.partition_method,
            data_type=req.data_type,
            max_norm=req.max_norm,
            seed=req.seed,
        )
        return TrainingJobResponse(
            job_id=result["job_id"],
            status=result["status"],
            message=f"Training completed: {result['num_rounds_completed']} rounds, "
                    f"val_accuracy={result['final_metrics'].get('val_accuracy', 0):.4f}",
        )
    except RuntimeError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except Exception as e:
        logger.exception("Training failed: %s", e)
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/train/stop")
async def stop_training(payload: dict = Depends(get_current_user_payload)):
    """Request graceful stop of the current training job."""
    if not is_orchestrator_training():
        raise HTTPException(status_code=404, detail="No training job is running")
    get_orchestrator().request_stop()
    return {"message": "Stop requested. Training will stop after current round."}


@router.get("/training/status")
async def training_status(payload: dict = Depends(get_current_user_payload)):
    """Get current training status."""
    return {"is_training": is_orchestrator_training()}


@router.get("/jobs")
async def list_jobs(
    limit: int = 20,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List all training jobs, newest first."""
    result = await db.execute(
        select(FederatedTrainingJob)
        .order_by(desc(FederatedTrainingJob.created_at))
        .limit(limit)
    )
    jobs = result.scalars().all()
    return [
        {
            "id": j.id,
            "strategy": j.strategy,
            "num_rounds": j.num_rounds,
            "partition_method": j.partition_method,
            "data_type": j.data_type,
            "status": j.status,
            "final_accuracy": j.final_accuracy,
            "final_f1_score": j.final_f1_score,
            "total_bytes_communicated": j.total_bytes_communicated,
            "started_at": j.started_at.isoformat() if j.started_at else None,
            "completed_at": j.completed_at.isoformat() if j.completed_at else None,
        }
        for j in jobs
    ]


@router.get("/jobs/{job_id}")
async def get_job(
    job_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Get details for a specific training job."""
    result = await db.execute(select(FederatedTrainingJob).where(FederatedTrainingJob.id == job_id))
    job = result.scalar_one_or_none()
    if not job:
        raise HTTPException(status_code=404, detail="Job not found")

    return {
        "id": job.id,
        "strategy": job.strategy,
        "num_rounds": job.num_rounds,
        "epochs_per_round": job.epochs_per_round,
        "learning_rate": job.learning_rate,
        "batch_size": job.batch_size,
        "proximal_mu": job.proximal_mu,
        "partition_method": job.partition_method,
        "data_type": job.data_type,
        "status": job.status,
        "final_accuracy": job.final_accuracy,
        "final_f1_score": job.final_f1_score,
        "total_bytes_communicated": job.total_bytes_communicated,
        "started_at": job.started_at.isoformat() if job.started_at else None,
        "completed_at": job.completed_at.isoformat() if job.completed_at else None,
    }


@router.get("/jobs/{job_id}/rounds")
async def get_rounds(
    job_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Get round-by-round metrics for a training job."""
    result = await db.execute(
        select(FederatedRound)
        .where(FederatedRound.job_id == job_id)
        .order_by(FederatedRound.round_number)
    )
    rounds = result.scalars().all()
    return [
        {
            "round_number": r.round_number,
            "train_loss": r.train_loss,
            "train_accuracy": r.train_accuracy,
            "val_loss": r.val_loss,
            "val_accuracy": r.val_accuracy,
            "precision": r.precision,
            "recall": r.recall,
            "f1_score": r.f1_score,
            "participating_clients": r.participating_clients,
            "bytes_communicated": r.bytes_communicated,
            "duration_seconds": r.duration_seconds,
        }
        for r in rounds
    ]


@router.get("/jobs/{job_id}/client-metrics")
async def get_client_metrics(
    job_id: str,
    org_name: Optional[str] = None,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Get per-client metrics for a training job."""
    q = select(FederatedClientMetric).where(FederatedClientMetric.job_id == job_id)
    if org_name:
        q = q.where(FederatedClientMetric.org_name == org_name)
    q = q.order_by(FederatedClientMetric.round_number)
    result = await db.execute(q)
    metrics = result.scalars().all()
    return [
        {
            "org_name": m.org_name,
            "round_number": m.round_number,
            "train_loss": m.train_loss,
            "train_accuracy": m.train_accuracy,
            "val_loss": m.val_loss,
            "val_accuracy": m.val_accuracy,
            "precision": m.precision,
            "recall": m.recall,
            "f1_score": m.f1_score,
            "num_samples": m.num_samples,
        }
        for m in metrics
    ]


@router.get("/jobs/{job_id}/clients")
async def get_job_clients(
    job_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Get participating clients for a training job."""
    result = await db.execute(
        select(FederatedClient).where(FederatedClient.job_id == job_id)
    )
    clients = result.scalars().all()
    return [
        {
            "id": c.id,
            "org_name": c.org_name,
            "num_samples": c.num_samples,
            "status": c.status,
        }
        for c in clients
    ]


@router.get("/models")
async def list_models(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List all trained federated models."""
    result = await db.execute(
        select(FederatedModel).order_by(desc(FederatedModel.created_at))
    )
    models = result.scalars().all()
    return [
        {
            "id": m.id,
            "job_id": m.job_id,
            "strategy": m.strategy,
            "version": m.version,
            "accuracy": m.accuracy,
            "f1_score": m.f1_score,
            "is_deployed": m.is_deployed,
            "created_at": m.created_at.isoformat() if m.created_at else None,
        }
        for m in models
    ]


@router.post("/models/deploy")
async def deploy_model(
    req: DeployRequest,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Deploy a specific federated model (undeploy all others)."""
    # Undeploy all current
    result = await db.execute(select(FederatedModel).where(FederatedModel.is_deployed == True))
    for m in result.scalars().all():
        m.is_deployed = False

    # Deploy requested
    result = await db.execute(select(FederatedModel).where(FederatedModel.id == req.model_id))
    model = result.scalar_one_or_none()
    if not model:
        raise HTTPException(status_code=404, detail="Model not found")

    model.is_deployed = True
    model.deployed_at = datetime.now(timezone.utc)
    await db.commit()
    return {"message": f"Model {model.version} deployed", "model_id": model.id}


@router.post("/models/{model_id}/rollback")
async def rollback_model(
    model_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Undeploy the specified model."""
    result = await db.execute(select(FederatedModel).where(FederatedModel.id == model_id))
    model = result.scalar_one_or_none()
    if not model:
        raise HTTPException(status_code=404, detail="Model not found")

    model.is_deployed = False
    model.deployed_at = None
    await db.commit()
    return {"message": f"Model {model.version} rolled back"}


@router.get("/security-events")
async def list_security_events(
    job_id: Optional[str] = None,
    limit: int = 50,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List federated security events."""
    q = select(FederatedSecurityEvent)
    if job_id:
        q = q.where(FederatedSecurityEvent.job_id == job_id)
    q = q.order_by(desc(FederatedSecurityEvent.created_at)).limit(limit)
    result = await db.execute(q)
    events = result.scalars().all()
    return [
        {
            "id": e.id,
            "job_id": e.job_id,
            "round_number": e.round_number,
            "org_name": e.org_name,
            "event_type": e.event_type,
            "details": e.details,
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in events
    ]


@router.get("/comparison")
async def compare_strategies(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Compare FedAvg vs FedProx from the latest completed jobs."""
    result_data = {}
    for strat in ["fedavg", "fedprox"]:
        result = await db.execute(
            select(FederatedTrainingJob)
            .where(
                FederatedTrainingJob.strategy == strat,
                FederatedTrainingJob.status == "completed",
            )
            .order_by(desc(FederatedTrainingJob.completed_at))
            .limit(1)
        )
        job = result.scalar_one_or_none()
        if job:
            # Get rounds
            rounds_result = await db.execute(
                select(FederatedRound)
                .where(FederatedRound.job_id == job.id)
                .order_by(FederatedRound.round_number)
            )
            rounds = rounds_result.scalars().all()

            result_data[strat] = {
                "job_id": job.id,
                "num_rounds": job.num_rounds,
                "final_accuracy": job.final_accuracy,
                "final_f1_score": job.final_f1_score,
                "total_bytes_communicated": job.total_bytes_communicated,
                "rounds": [
                    {
                        "round_number": r.round_number,
                        "train_loss": r.train_loss,
                        "train_accuracy": r.train_accuracy,
                        "val_accuracy": r.val_accuracy,
                        "f1_score": r.f1_score,
                    }
                    for r in rounds
                ],
            }

    return result_data


@router.get("/overview")
async def federated_overview(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Dashboard overview: counts, latest job, deployed model."""
    # Total jobs
    total_jobs = (await db.execute(select(func.count(FederatedTrainingJob.id)))).scalar() or 0
    completed_jobs = (
        await db.execute(
            select(func.count(FederatedTrainingJob.id))
            .where(FederatedTrainingJob.status == "completed")
        )
    ).scalar() or 0

    # Total rounds
    total_rounds = (await db.execute(select(func.count(FederatedRound.id)))).scalar() or 0

    # Deployed model
    deployed_result = await db.execute(
        select(FederatedModel).where(FederatedModel.is_deployed == True)
    )
    deployed = deployed_result.scalar_one_or_none()

    # Latest completed job
    latest_result = await db.execute(
        select(FederatedTrainingJob)
        .where(FederatedTrainingJob.status == "completed")
        .order_by(desc(FederatedTrainingJob.completed_at))
        .limit(1)
    )
    latest_job = latest_result.scalar_one_or_none()

    # Security events count
    security_count = (await db.execute(select(func.count(FederatedSecurityEvent.id)))).scalar() or 0

    # Total models
    total_models = (await db.execute(select(func.count(FederatedModel.id)))).scalar() or 0

    return {
        "total_jobs": total_jobs,
        "completed_jobs": completed_jobs,
        "total_rounds": total_rounds,
        "total_models": total_models,
        "security_events_count": security_count,
        "is_training": is_orchestrator_training(),
        "organisations": ORG_NAMES,
        "deployed_model": {
            "id": deployed.id,
            "version": deployed.version,
            "strategy": deployed.strategy,
            "accuracy": deployed.accuracy,
            "f1_score": deployed.f1_score,
        } if deployed else None,
        "latest_job": {
            "id": latest_job.id,
            "strategy": latest_job.strategy,
            "final_accuracy": latest_job.final_accuracy,
            "final_f1_score": latest_job.final_f1_score,
            "completed_at": latest_job.completed_at.isoformat() if latest_job.completed_at else None,
        } if latest_job else None,
    }


@router.get("/communication-overhead")
async def communication_overhead(
    job_id: Optional[str] = None,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Get communication overhead metrics per round."""
    q = select(FederatedRound)
    if job_id:
        q = q.where(FederatedRound.job_id == job_id)
    q = q.order_by(FederatedRound.round_number)
    result = await db.execute(q)
    rounds = result.scalars().all()

    cumulative = 0
    data = []
    for r in rounds:
        cumulative += r.bytes_communicated or 0
        data.append({
            "round_number": r.round_number,
            "bytes_this_round": r.bytes_communicated or 0,
            "cumulative_bytes": cumulative,
            "bytes_this_round_kb": round((r.bytes_communicated or 0) / 1024, 2),
            "cumulative_kb": round(cumulative / 1024, 2),
        })
    return data
