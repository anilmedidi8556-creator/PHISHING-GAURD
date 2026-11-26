"""
Phase 6 — Evaluation and Research API Router.
Provides endpoints for experiment execution, metrics retrieval, security verification,
performance benchmarking, ablation analysis, and explainability evaluation.
"""

import uuid
import logging
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

from fastapi import APIRouter, Depends, HTTPException, Query, status, BackgroundTasks
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc, func, and_

from app.database.session import get_db, AsyncSessionLocal
from app.security.jwt import get_current_user_payload
from app.models.evaluation import (
    Experiment, ExperimentMetric, ExperimentLog,
    SecurityTestResult, PerformanceResult,
    ExperimentStatus, ExperimentType
)
from app.schemas.evaluation import (
    CreateExperimentRequest,
    ExperimentResponse,
    ExperimentMetricResponse,
    SecurityTestResultResponse,
    PerformanceResultResponse,
    EvaluationOverviewResponse,
    CompareExperimentsRequest,
)
from app.services.evaluation.experiment_runner import experiment_runner
from app.services.evaluation.ml_evaluator import ml_evaluator
from app.services.evaluation.security_tester import security_tester
from app.services.evaluation.performance_tester import performance_tester

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/evaluation", tags=["Phase 6 — Research & Evaluation"])


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


async def _run_experiment_background(experiment_id: str):
    """Background task runner providing an isolated DB session."""
    try:
        async with AsyncSessionLocal() as session:
            await experiment_runner.run_experiment(session, experiment_id)
    except Exception as exc:
        logger.exception(f"Background experiment {experiment_id} failed: {exc}")


# ── Experiment Management ───────────────────────────────────────────────────

@router.post("/experiments", response_model=ExperimentResponse, status_code=status.HTTP_201_CREATED)
async def create_experiment(
    data: CreateExperimentRequest,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Create a new reproducible evaluation experiment configuration."""
    user_email = payload.get("email", "researcher@phishguard.ai")

    exp = Experiment(
        id=_uuid(),
        name=data.name,
        experiment_type=data.experiment_type,
        status=ExperimentStatus.pending.value,
        dataset_name=data.dataset_name,
        model_type=data.model_type,
        hyperparameters=data.hyperparameters or {},
        random_seed=data.random_seed,
        config=data.config or {},
        created_by=user_email,
        created_at=_utcnow(),
        updated_at=_utcnow(),
    )
    db.add(exp)
    await db.commit()
    await db.refresh(exp)
    return exp


@router.get("/experiments", response_model=List[ExperimentResponse])
async def list_experiments(
    experiment_type: Optional[str] = None,
    status_filter: Optional[str] = Query(None, alias="status"),
    limit: int = Query(50, ge=1, le=200),
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """List all registered evaluation experiments with optional filtering."""
    q = select(Experiment).order_by(desc(Experiment.created_at)).limit(limit)
    if experiment_type:
        q = q.where(Experiment.experiment_type == experiment_type)
    if status_filter:
        q = q.where(Experiment.status == status_filter)

    result = await db.execute(q)
    return result.scalars().all()


@router.get("/experiments/{experiment_id}", response_model=ExperimentResponse)
async def get_experiment(
    experiment_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Get single experiment by ID."""
    stmt = select(Experiment).where(Experiment.id == experiment_id)
    exp = (await db.execute(stmt)).scalar_one_or_none()
    if not exp:
        raise HTTPException(status_code=404, detail=f"Experiment '{experiment_id}' not found.")
    return exp


@router.post("/experiments/{experiment_id}/start")
async def start_experiment(
    experiment_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Launch execution of a pending experiment."""
    stmt = select(Experiment).where(Experiment.id == experiment_id)
    exp = (await db.execute(stmt)).scalar_one_or_none()
    if not exp:
        raise HTTPException(status_code=404, detail=f"Experiment '{experiment_id}' not found.")

    if exp.status == ExperimentStatus.running.value:
        return {"message": "Experiment is already running.", "status": exp.status}

    exp.status = ExperimentStatus.running.value
    await db.commit()

    try:
        await experiment_runner.run_experiment(db, experiment_id)
        await db.refresh(exp)
        return {"message": f"Experiment '{exp.name}' executed successfully.", "status": exp.status, "id": exp.id}
    except Exception as exc:
        logger.exception(f"Experiment execution error: {exc}")
        exp.status = ExperimentStatus.failed.value
        exp.error_message = str(exc)
        await db.commit()
        return {"message": f"Experiment failed: {exc}", "status": exp.status, "id": exp.id}


@router.get("/experiments/{experiment_id}/status")
async def get_experiment_status(
    experiment_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Poll execution status and duration of an experiment."""
    stmt = select(Experiment).where(Experiment.id == experiment_id)
    exp = (await db.execute(stmt)).scalar_one_or_none()
    if not exp:
        raise HTTPException(status_code=404, detail="Experiment not found.")

    duration_s = None
    if exp.started_at:
        end_time = exp.completed_at or _utcnow()
        duration_s = round((end_time - exp.started_at).total_seconds(), 2)

    return {
        "id": exp.id,
        "name": exp.name,
        "status": exp.status,
        "started_at": exp.started_at,
        "completed_at": exp.completed_at,
        "duration_seconds": duration_s,
        "error_message": exp.error_message,
    }


@router.get("/experiments/{experiment_id}/results")
async def get_experiment_results(
    experiment_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve detailed numerical and structural metrics for an experiment."""
    stmt = select(Experiment).where(Experiment.id == experiment_id)
    exp = (await db.execute(stmt)).scalar_one_or_none()
    if not exp:
        raise HTTPException(status_code=404, detail="Experiment not found.")

    metrics_q = select(ExperimentMetric).where(ExperimentMetric.experiment_id == experiment_id)
    metrics = (await db.execute(metrics_q)).scalars().all()

    sec_q = select(SecurityTestResult).where(SecurityTestResult.experiment_id == experiment_id)
    sec_tests = (await db.execute(sec_q)).scalars().all()

    perf_q = select(PerformanceResult).where(PerformanceResult.experiment_id == experiment_id)
    perf_res = (await db.execute(perf_q)).scalars().all()

    return {
        "experiment": {
            "id": exp.id,
            "name": exp.name,
            "experiment_type": exp.experiment_type,
            "status": exp.status,
            "started_at": exp.started_at,
            "completed_at": exp.completed_at,
        },
        "metrics": [
            {
                "id": m.id,
                "task": m.task,
                "metric_name": m.metric_name,
                "metric_value": m.metric_value,
                "metric_data": m.metric_data,
            }
            for m in metrics
        ],
        "security_tests": sec_tests,
        "performance_results": perf_res,
    }


@router.get("/experiments/{experiment_id}/logs")
async def get_experiment_logs(
    experiment_id: str,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Retrieve execution log stream for an experiment."""
    q = select(ExperimentLog).where(ExperimentLog.experiment_id == experiment_id).order_by(ExperimentLog.created_at)
    logs = (await db.execute(q)).scalars().all()
    return [{"id": l.id, "level": l.level, "message": l.message, "created_at": l.created_at} for l in logs]


# ── Analytics & Domain Metrics ──────────────────────────────────────────────

@router.get("/overview", response_model=EvaluationOverviewResponse)
async def get_evaluation_overview(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Summary counts and status across all Phase 6 experiments."""
    total = (await db.execute(select(func.count(Experiment.id)))).scalar() or 0
    completed = (await db.execute(select(func.count(Experiment.id)).where(Experiment.status == ExperimentStatus.completed.value))).scalar() or 0
    failed = (await db.execute(select(func.count(Experiment.id)).where(Experiment.status == ExperimentStatus.failed.value))).scalar() or 0
    running = (await db.execute(select(func.count(Experiment.id)).where(Experiment.status == ExperimentStatus.running.value))).scalar() or 0
    pending = (await db.execute(select(func.count(Experiment.id)).where(Experiment.status == ExperimentStatus.pending.value))).scalar() or 0

    type_counts = {}
    for et in ExperimentType:
        c = (await db.execute(select(func.count(Experiment.id)).where(Experiment.experiment_type == et.value))).scalar() or 0
        type_counts[et.value] = c

    # Latest F1 scores if available
    latest_metrics = {}
    stmt = (
        select(ExperimentMetric)
        .where(ExperimentMetric.metric_name.like("%_f1_score"))
        .order_by(desc(ExperimentMetric.created_at))
        .limit(4)
    )
    for m in (await db.execute(stmt)).scalars().all():
        latest_metrics[f"{m.task}_{m.metric_name}"] = m.metric_value

    return {
        "total_experiments": total,
        "completed_experiments": completed,
        "failed_experiments": failed,
        "running_experiments": running,
        "pending_experiments": pending,
        "by_type": type_counts,
        "latest_metrics": latest_metrics,
    }


@router.get("/model-metrics")
async def get_model_metrics(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Returns real-time or latest evaluated ML model metrics."""
    # Run a fresh evaluation if no stored records exist
    res = ml_evaluator.evaluate_url_models()
    email_res = ml_evaluator.evaluate_email_models()
    profiles = ml_evaluator.get_dataset_profiles()

    return {
        "url_models": res,
        "email_models": email_res,
        "datasets": profiles,
    }


@router.get("/federated-metrics")
async def get_federated_metrics(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Returns comparative metrics across federated training strategies."""
    res = await experiment_runner._run_federated_comparison()
    return res


@router.get("/cti-metrics")
async def get_cti_metrics(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Returns comparative detection metrics before and after CTI integration."""
    return experiment_runner._evaluate_cti_effectiveness()


@router.get("/security-tests")
async def get_security_tests(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Executes and returns the full automated security test suite."""
    tests = security_tester.run_all_security_tests()
    passed = sum(1 for t in tests if t["passed"])
    return {
        "total_tests": len(tests),
        "passed": passed,
        "failed": len(tests) - passed,
        "compliance_rate_pct": round((passed / max(1, len(tests))) * 100.0, 1),
        "tests": tests,
    }


@router.get("/performance")
async def get_performance_benchmarks(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Runs and returns real empirical latency and throughput benchmarks."""
    benchmarks = performance_tester.run_all_benchmarks()
    return {"benchmarks": benchmarks}


@router.get("/ablation")
async def get_ablation_study(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Returns empirical defense layer ablation study."""
    return ml_evaluator.evaluate_ablation()


@router.get("/explainability")
async def get_explainability(
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Returns global feature importances and local prediction explanations."""
    return ml_evaluator.evaluate_explainability()


@router.post("/compare")
async def compare_experiments(
    data: CompareExperimentsRequest,
    payload: dict = Depends(get_current_user_payload),
    db: AsyncSession = Depends(get_db),
):
    """Side-by-side comparison of 2 to 5 experiments."""
    stmt = select(Experiment).where(Experiment.id.in_(data.experiment_ids))
    exps = (await db.execute(stmt)).scalars().all()

    comparison = []
    for exp in exps:
        metrics_stmt = select(ExperimentMetric).where(ExperimentMetric.experiment_id == exp.id)
        metrics = (await db.execute(metrics_stmt)).scalars().all()
        m_dict = {m.metric_name: m.metric_value for m in metrics if m.metric_value is not None}
        comparison.append({
            "id": exp.id,
            "name": exp.name,
            "type": exp.experiment_type,
            "status": exp.status,
            "metrics": m_dict,
        })

    return {"experiments": comparison}
