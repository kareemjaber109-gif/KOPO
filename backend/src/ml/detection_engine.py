import json
import pickle
from pathlib import Path
from typing import Optional
import numpy as np
from src.utils.config import settings
from src.utils.logger import logger

ATTACK_SEVERITY = {
    "BENIGN":       0,
    "DoS":          4,
    "DDoS":         5,
    "BruteForce":   3,
    "WebAttack":    3,
    "PortScan":     2,
    "Bot":          4,
    "Infiltration": 5,
    "ATTACK":       3,
    "ANOMALY":      3,
}

SEVERITY_LABELS = {
    0: "None",
    1: "Info",
    2: "Low",
    3: "Medium",
    4: "High",
    5: "Critical",
}


class DetectionEngine:

    _instance: Optional["DetectionEngine"] = None

    FEATURE_ALIASES = {
        "Total Length of Fwd Packets": "Fwd Packets Length Total",
        "Total Length of Bwd Packets": "Bwd Packets Length Total",
        "Average Packet Size": "Avg Packet Size",
        "Init_Win_bytes_forward": "Init Fwd Win Bytes",
        "Init_Win_bytes_backward": "Init Bwd Win Bytes",
        "act_data_pkt_fwd": "Fwd Act Data Packets",
        "min_seg_size_forward": "Fwd Seg Size Min",
        "Fwd Header Length.1": "Fwd Header Length",
    }

    def __init__(self):
        self.scaler          = None
        self.rf_model        = None
        self.xgb_model       = None
        self.lstm_model      = None
        self.iso_model       = None
        self.feature_cols    = []
        self.class_names     = []
        self.active_run_id   = "default"
        self.data_origin     = "real"
        self.active_manifest = {}
        self._loaded         = False

    @classmethod
    def get_instance(cls) -> "DetectionEngine":
        if cls._instance is None:
            cls._instance = cls()
            cls._instance.load()
        return cls._instance

    def _resolve_active_models_dir(self, base_models_dir: Path) -> Path:
        current_config = base_models_dir / "current.json"
        if not current_config.exists():
            return base_models_dir
        try:
            with open(current_config, "r", encoding="utf-8") as f:
                cfg = json.load(f)
            self.data_origin = cfg.get("data_origin", "real")
            self.active_run_id = cfg.get("active_run_id", "default")
            run_dir_str = cfg.get("run_dir", "")
            if run_dir_str:
                kopo_root = base_models_dir.parent.parent
                for cand in [Path(run_dir_str), kopo_root / run_dir_str, Path.cwd() / run_dir_str]:
                    if cand.exists():
                        logger.info(f"Using active KOPO run '{self.active_run_id}' from {cand}")
                        return cand
        except Exception as e:
            logger.warning(f"Failed to read current.json: {e}")
        return base_models_dir

    def load(self):
        processed       = settings.data_processed_dir
        base_models_dir = settings.models_dir
        active_dir      = self._resolve_active_models_dir(base_models_dir)

        manifest_path = active_dir / "manifest.json"
        if manifest_path.exists():
            try:
                with open(manifest_path, "r", encoding="utf-8") as f:
                    self.active_manifest = json.load(f)
            except Exception as e:
                logger.warning(f"Failed to read manifest.json: {e}")

        scaler_path = next(
            (p for p in [active_dir / "scaler.pkl", base_models_dir / "scaler.pkl", processed / "scaler.pkl"] if p.exists()),
            None,
        )
        meta_path = next(
            (p for p in [manifest_path, processed / "metadata.json"] if p.exists()),
            None,
        )

        if scaler_path is None or meta_path is None:
            logger.warning("Scaler or metadata missing — run preprocessor first")
            return

        with open(scaler_path, "rb") as f:
            self.scaler = pickle.load(f)

        with open(meta_path, "r", encoding="utf-8") as f:
            meta = json.load(f)

        self.feature_cols = meta.get("feature_columns", [])
        self.class_names  = meta.get("class_names", [])

        # Load Random Forest
        rf_path = active_dir / "random_forest.pkl" if (active_dir / "random_forest.pkl").exists() else base_models_dir / "random_forest.pkl"
        if rf_path.exists():
            try:
                from src.ml.models.random_forest import RFModel
                self.rf_model = RFModel().load(rf_path)
                self.rf_model.class_names = self.class_names
                logger.info("  Random Forest    : loaded")
            except Exception as e:
                logger.warning(f"  Random Forest load failed: {e}")

        # Load XGBoost
        xgb_path = active_dir / "xgboost.pkl" if (active_dir / "xgboost.pkl").exists() else base_models_dir / "xgboost.pkl"
        if xgb_path.exists():
            try:
                from src.ml.models.xgboost_model import XGBModel
                self.xgb_model = XGBModel.load(xgb_path)
                self.xgb_model.class_names = self.class_names
                logger.info("  XGBoost          : loaded")
            except Exception as e:
                logger.warning(f"  XGBoost load failed: {e}")

        # Load LSTM
        lstm_path = active_dir / "lstm.pt" if (active_dir / "lstm.pt").exists() else base_models_dir / "lstm.pt"
        if lstm_path.exists():
            try:
                from src.ml.models.lstm_model import LSTMModel
                self.lstm_model = LSTMModel.load(lstm_path)
                logger.info("  LSTM             : loaded")
            except Exception as e:
                logger.warning(f"  LSTM load failed: {e}")

        # Load Isolation Forest
        iso_path = active_dir / "isolation_forest.pkl" if (active_dir / "isolation_forest.pkl").exists() else base_models_dir / "isolation_forest.pkl"
        if iso_path.exists():
            try:
                from src.ml.models.isolation_forest import IsolationForestModel
                self.iso_model = IsolationForestModel.load(iso_path)
                logger.info("  Isolation Forest : loaded")
            except Exception as e:
                logger.warning(f"  Isolation Forest load failed: {e}")

        self._loaded = True
        n = sum([
            self.rf_model   is not None,
            self.xgb_model  is not None,
            self.lstm_model is not None,
            self.iso_model  is not None,
        ])
        logger.success(f"Detection Engine ready — {n}/4 models loaded")

    def _normalize_feature_dict(self, flow: dict) -> dict:
        f = dict(flow)
        for alias, canonical in self.FEATURE_ALIASES.items():
            if canonical not in f and alias in f:
                f[canonical] = f[alias]
            elif alias not in f and canonical in f:
                f[alias] = f[canonical]
        return f

    @staticmethod
    def _complete_partial_features(flow: dict) -> dict:
        """Complete derived flow metrics when a partial feature dict is supplied."""
        f = dict(flow)
        fwd = float(f.get("Total Fwd Packets", f.get("Tot Fwd Pkts", 1)))
        bwd = float(f.get("Total Backward Packets", f.get("Tot Bwd Pkts", 0)))
        dur = float(f.get("Flow Duration", 1000))
        dur_sec = max(dur / 1e6, 1e-6)
        fwd_max = float(f.get("Fwd Packet Length Max", f.get("Fwd Pkt Len Max", 0)))
        avg_pkt = float(f.get("Avg Packet Size", f.get("Average Packet Size", fwd_max)))

        if "Fwd Packets Length Total" not in f and "Total Length of Fwd Packets" not in f:
            total_fwd_bytes = fwd * avg_pkt
            f["Fwd Packets Length Total"] = total_fwd_bytes
            f["Total Length of Fwd Packets"] = total_fwd_bytes
        else:
            total_fwd_bytes = float(f.get("Fwd Packets Length Total", f.get("Total Length of Fwd Packets", 0)))

        if "Bwd Packets Length Total" not in f and "Total Length of Bwd Packets" not in f:
            total_bwd_bytes = bwd * (60.0 if bwd else 0.0)
            f["Bwd Packets Length Total"] = total_bwd_bytes
            f["Total Length of Bwd Packets"] = total_bwd_bytes
        else:
            total_bwd_bytes = float(f.get("Bwd Packets Length Total", f.get("Total Length of Bwd Packets", 0)))

        if "Flow Bytes/s" not in f:
            f["Flow Bytes/s"] = (total_fwd_bytes + total_bwd_bytes) / dur_sec
        if "Flow Packets/s" not in f:
            f["Flow Packets/s"] = (fwd + bwd) / dur_sec
        if "Fwd Packet Length Mean" not in f:
            f["Fwd Packet Length Mean"] = avg_pkt
        if "Packet Length Mean" not in f:
            f["Packet Length Mean"] = (total_fwd_bytes + total_bwd_bytes) / max(1.0, fwd + bwd)
        if "Packet Length Max" not in f:
            f["Packet Length Max"] = fwd_max
        if "Avg Fwd Segment Size" not in f:
            f["Avg Fwd Segment Size"] = avg_pkt
        if "Average Packet Size" not in f:
            f["Average Packet Size"] = avg_pkt
        if "Avg Packet Size" not in f:
            f["Avg Packet Size"] = avg_pkt

        proto = int(f.get("Protocol", 6))
        hdr_size = 8.0 if proto == 17 else 20.0
        f.setdefault("Fwd Header Length", fwd * hdr_size)
        f.setdefault("Bwd Header Length", bwd * hdr_size)
        f.setdefault("Subflow Fwd Packets", fwd)
        f.setdefault("Subflow Fwd Bytes", total_fwd_bytes)
        f.setdefault("Subflow Bwd Packets", bwd)
        f.setdefault("Subflow Bwd Bytes", total_bwd_bytes)
        f.setdefault("Flow IAT Mean", dur / max(1.0, fwd + bwd))
        f.setdefault("Fwd IAT Mean", dur / max(1.0, fwd))
        f.setdefault("Fwd IAT Total", dur)
        f.setdefault("Fwd Seg Size Min", 20.0 if proto == 6 else 8.0)
        f.setdefault("Init Fwd Win Bytes", 29200.0 if proto == 6 else -1.0)
        f.setdefault("Init Bwd Win Bytes", 227.0 if (bwd > 0 and proto == 6) else -1.0)
        f.setdefault("Fwd Act Data Packets", max(fwd - 1.0, 0.0))
        f.setdefault("Destination Port", 80.0 if proto == 6 else 53.0)
        f.setdefault("Down/Up Ratio", round(bwd / max(fwd, 1.0), 5))
        return f

    def _preprocess(self, features: dict | list | np.ndarray) -> np.ndarray:
        if isinstance(features, dict):
            features = self._normalize_feature_dict(features)
            if len(features) < 40:
                features = self._complete_partial_features(features)
                features = self._normalize_feature_dict(features)
            arr = np.array(
                [features.get(col, 0.0) for col in self.feature_cols],
                dtype=np.float32,
            )
        elif isinstance(features, list):
            arr = np.array(features, dtype=np.float32)
        else:
            arr = features.astype(np.float32)

        arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)

        if self.scaler is not None:
            arr = self.scaler.transform(arr.reshape(1, -1))[0]

        return arr

    def _severity(self, attack_type: str, confidence: float) -> dict:
        base     = ATTACK_SEVERITY.get(attack_type, 3)
        boosted  = min(5, base + 1) if confidence > settings.high_severity_threshold else base
        is_attack = attack_type != "BENIGN"
        score    = boosted if is_attack else 0
        return {
            "severity_score": score,
            "severity_label": SEVERITY_LABELS[score],
            "is_attack":      is_attack,
        }

    def predict(self, features: dict | list | np.ndarray) -> dict:
        if not self._loaded:
            raise RuntimeError("Engine not loaded — call load() first")

        arr     = self._preprocess(features)
        results = {}

        if self.rf_model:
            results["rf"] = self.rf_model.predict_single(arr)

        if self.xgb_model:
            if hasattr(self.xgb_model, "predict_single"):
                results["xgb"] = self.xgb_model.predict_single(arr)
            else:
                probs = self.xgb_model.predict_proba(arr.reshape(1, -1))[0]
                pred_idx = int(np.argmax(probs))
                cname = self.class_names[pred_idx] if pred_idx < len(self.class_names) else str(pred_idx)
                results["xgb"] = {
                    "prediction": pred_idx,
                    "label": cname,
                    "confidence": float(probs[pred_idx]),
                    "is_attack": cname != "BENIGN",
                    "all_probabilities": {
                        self.class_names[i]: float(probs[i])
                        for i in range(min(len(self.class_names), len(probs)))
                    },
                }

        if self.lstm_model:
            results["lstm"] = self.lstm_model.predict_single(arr)

        if self.iso_model:
            results["iso"] = self.iso_model.predict_single(arr)

        # Ensemble voting & resolution across all 4 models
        attack_votes = sum(
            1 for r in results.values()
            if r.get("is_attack", r.get("label") in ["ATTACK", "ANOMALY"])
        )
        total_votes = len(results)

        xgb_res = results.get("xgb", {})
        rf_res = results.get("rf", {})
        iso_res = results.get("iso", {})
        lstm_res = results.get("lstm", {})

        xgb_attack = xgb_res.get("is_attack", False) and xgb_res.get("label") != "BENIGN"
        rf_attack = rf_res.get("is_attack", False)
        lstm_attack = lstm_res.get("is_attack", False)
        supervised_attacks = sum([xgb_attack, rf_attack, lstm_attack])

        # In Enterprise IDS:
        # 1. Majority consensus (>= 3/4 models) or >= 2 supervised models agree.
        # 2. High-confidence supervised attack from XGBoost (>= 55%) or RF (>= 70%).
        # 3. High-confidence statistical anomaly flagged by Isolation Forest (>= 65%).
        ensemble_attack = (
            attack_votes >= 3 or
            supervised_attacks >= 2 or
            (xgb_attack and xgb_res.get("confidence", 0) >= 0.55) or
            (rf_attack and rf_res.get("confidence", 0) >= 0.70) or
            (iso_res.get("is_attack", False) and iso_res.get("confidence", 0) >= 0.65)
        )

        if ensemble_attack:
            if xgb_attack:
                attack_type = xgb_res.get("label")
                confidence = xgb_res.get("confidence", 0.0)
            elif rf_attack:
                attack_type = rf_res.get("attack_type") or "ATTACK"
                confidence = rf_res.get("confidence", 0.0)
            elif iso_res.get("is_attack", False):
                attack_type = "ANOMALY"
                confidence = iso_res.get("confidence", 0.0)
            elif lstm_res.get("is_attack", False):
                attack_type = "ATTACK"
                confidence = lstm_res.get("confidence", 0.0)
            else:
                attack_type = "ATTACK"
                confidence = 0.75
        else:
            attack_type = "BENIGN"
            confidence = xgb_res.get("confidence", 1.0) if not xgb_attack else 0.95

        should_alert = ensemble_attack and confidence >= 0.50

        severity = self._severity(attack_type, confidence)

        return {
            "is_attack":      ensemble_attack,
            "attack_type":    attack_type,
            "confidence":     round(confidence, 4),
            "should_alert":   should_alert,
            "model_results":  results,
            "ensemble_votes": {"attack": attack_votes, "total": total_votes},
            **severity,
        }

    @property
    def is_ready(self) -> bool:
        return self._loaded and any([
            self.rf_model, self.xgb_model, self.lstm_model, self.iso_model
        ])

    def status(self) -> dict:
        manifest = getattr(self, "active_manifest", {}) or {}
        return {
            "loaded": self._loaded,
            "active_run_id": self.active_run_id,
            "data_origin": self.data_origin,
            "training_dataset": manifest.get("training_dataset", "CIC-IDS2017"),
            "models": {
                "random_forest":    self.rf_model   is not None,
                "xgboost":          self.xgb_model  is not None,
                "lstm":             self.lstm_model is not None,
                "isolation_forest": self.iso_model  is not None,
            },
            "n_features":  len(self.feature_cols),
            "class_names": self.class_names,
        }
