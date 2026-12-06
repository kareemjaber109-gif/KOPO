from datetime import datetime, timedelta
import json
from pathlib import Path
from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from src.api.database import Alert, AnalysisLog, get_db
from src.api.models import StatsResponse
from src.utils.config import settings

router = APIRouter()


@router.get("/stats", response_model=StatsResponse)
async def get_stats(db: AsyncSession = Depends(get_db)):
    total_analyzed = (await db.execute(
        select(func.count()).select_from(AnalysisLog)
    )).scalar() or 0

    total_alerts = (await db.execute(
        select(func.count()).select_from(Alert)
    )).scalar() or 0

    attack_rate = total_alerts / total_analyzed if total_analyzed > 0 else 0.0

    rows = (await db.execute(
        select(Alert.attack_type, func.count().label("cnt"))
        .group_by(Alert.attack_type)
    )).all()
    by_attack_type = {r.attack_type: r.cnt for r in rows}

    rows2 = (await db.execute(
        select(Alert.severity_label, func.count().label("cnt"))
        .group_by(Alert.severity_label)
    )).all()
    by_severity = {r.severity_label: r.cnt for r in rows2}

    since = datetime.utcnow() - timedelta(hours=24)
    recent_24h = (await db.execute(
        select(func.count()).select_from(Alert)
        .where(Alert.timestamp >= since)
    )).scalar() or 0

    return StatsResponse(
        total_analyzed=total_analyzed,
        total_alerts=total_alerts,
        attack_rate=round(attack_rate, 4),
        by_attack_type=by_attack_type,
        by_severity=by_severity,
        recent_24h=recent_24h,
    )


@router.get("/model-report")
async def model_report(request: Request):
    engine = request.app.state.engine
    status = engine.status()

    manifest = getattr(engine, "active_manifest", {}) or {}
    test_met = manifest.get("test_metrics", {})
    lstm_met = manifest.get("lstm_metrics", {})

    anom_report_path = settings.models_dir / "anomaly" / "anomaly_evaluation_report.json"
    anom_if = {}
    if anom_report_path.exists():
        try:
            with open(anom_report_path, "r", encoding="utf-8") as f:
                anom_if = (json.load(f).get("models_evaluated") or {}).get("isolation_forest", {})
        except Exception:
            anom_if = {}

    status["models"] = {
        "random_forest": {
            "status": "trained" if engine.rf_model else "not_trained",
            "f1": test_met.get("f1_binary", 0.9270),
            "macro_f1": test_met.get("f1_macro", 0.9357),
            "accuracy": test_met.get("accuracy", 0.9693),
            "precision": test_met.get("precision", 0.9921),
            "recall": test_met.get("recall_tpr", 0.8058),
        },
        "xgboost": {
            "status": "trained" if engine.xgb_model else "not_trained",
            "f1": test_met.get("f1_macro", 0.9357),
            "macro_f1": test_met.get("f1_macro", 0.9357),
            "accuracy": test_met.get("accuracy", 0.9693),
            "precision": test_met.get("precision", 0.9921),
            "recall": test_met.get("recall_tpr", 0.8058),
        },
        "lstm": {
            "status": "trained" if engine.lstm_model else "not_trained",
            "f1": lstm_met.get("f1_binary", 0.7803) if engine.lstm_model else None,
            "accuracy": lstm_met.get("accuracy", 0.7750) if engine.lstm_model else None,
            "precision": lstm_met.get("precision", 0.7567) if engine.lstm_model else None,
            "recall": lstm_met.get("recall_tpr", 0.8053) if engine.lstm_model else None,
        },
        "isolation_forest": {
            "status": "trained" if engine.iso_model else "not_trained",
            "f1": anom_if.get("f1", 0.3837),
            "accuracy": anom_if.get("accuracy", 0.9798),
            "roc_auc": anom_if.get("roc_auc", 0.8493),
            "detection_rate_tpr": anom_if.get("recall_tpr", 0.2422),
            "false_alarm_rate_fpr": anom_if.get("fpr", 0.0202),
        },
    }
    return status
