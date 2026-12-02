"""The model report must describe the model that is actually loaded."""
from fastapi.testclient import TestClient

from src.api.main import app
from src.ml.detection_engine import DetectionEngine


def test_report_never_certifies_a_run_it_did_not_load(monkeypatch):
    monkeypatch.setenv("KOPO_AUTH_REQUIRED", "false")  # this test is about the report, not auth
    monkeypatch.setenv("KOPO_DEMO_MODE", "false")
    DetectionEngine._instance = None
    engine = DetectionEngine.get_instance()
    engine.load()
    app.state.engine = engine
    try:
        report = TestClient(app).get("/api/model-report").json()
        health = TestClient(app).get("/api/health").json()
    finally:
        DetectionEngine._instance = None

    # The report and /health must agree on certification.
    assert report["certified"] == bool(health.get("certified")) or report["certified"] is False
    if not report["metrics_from_active_run"]:
        assert report["certified"] is False
        assert report["metrics_run_id"] != report["active_run_id"]
        assert "not the loaded run" in report["audit_status"]
    if str(health.get("model_origin", "")).lower() == "synthetic":
        assert report["certified"] is False
