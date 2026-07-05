import json
import logging
import os
import pickle
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

try:
    from sklearn.ensemble import IsolationForest
    from sklearn.svm import OneClassSVM
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False


class ModelLoader:
    def __init__(self, models_dir: Optional[str] = None):
        self.models_dir = models_dir or str(Path(__file__).parent.parent.parent / "models")
        self.models: Dict[str, Any] = {}
        self.metadata: Dict[str, Dict[str, Any]] = {}

    def load_model(self, name: str) -> Optional[Any]:
        model_paths = [
            Path(self.models_dir) / "pretrained" / f"{name}.pkl",
            Path(self.models_dir) / "fine_tuned" / f"{name}.pkl",
        ]
        for path in model_paths:
            if path.exists():
                try:
                    with open(path, "rb") as f:
                        model = pickle.load(f)
                    self.models[name] = model
                    logger.info(f"Loaded model: {name} from {path}")
                    return model
                except Exception as e:
                    logger.warning(f"Failed to load {name} from {path}: {e}")
        fallback = self._create_fallback_model(name)
        if fallback:
            self.models[name] = fallback
            return fallback
        return None

    def _create_fallback_model(self, name: str) -> Optional[Any]:
        if not HAS_SKLEARN:
            return None
        if "anomaly" in name or "outlier" in name:
            return IsolationForest(contamination=0.05, random_state=42)
        if "novelty" in name:
            return OneClassSVM(nu=0.1, kernel="rbf", gamma="auto")
        return None

    def save_model(self, name: str, model: Any, metadata: Optional[Dict[str, Any]] = None) -> bool:
        save_dir = Path(self.models_dir) / "fine_tuned"
        save_dir.mkdir(parents=True, exist_ok=True)
        path = save_dir / f"{name}.pkl"
        try:
            with open(path, "wb") as f:
                pickle.dump(model, f)
            if metadata:
                meta_path = save_dir / f"{name}_metadata.json"
                with open(meta_path, "w") as f:
                    json.dump(metadata, f, indent=2)
            self.models[name] = model
            logger.info(f"Saved model: {name} to {path}")
            return True
        except Exception as e:
            logger.error(f"Failed to save model {name}: {e}")
            return False

    def unload_model(self, name: str) -> bool:
        if name in self.models:
            del self.models[name]
            return True
        return False

    def get_loaded_models(self) -> Dict[str, str]:
        return {name: type(model).__name__ for name, model in self.models.items()}

    def predict(self, model_name: str, data: Any) -> Optional[Any]:
        model = self.models.get(model_name)
        if model is None:
            logger.warning(f"Model {model_name} not loaded")
            return None
        try:
            if hasattr(model, "predict"):
                return model.predict(data)
            if hasattr(model, "score"):
                return model.score(data)
            return model(data)
        except Exception as e:
            logger.error(f"Prediction failed for {model_name}: {e}")
            return None

    def ensemble_predict(
        self, model_names: List[str], data: Any, weights: Optional[List[float]] = None
    ) -> Optional[Dict[str, Any]]:
        predictions = {}
        for name in model_names:
            pred = self.predict(name, data)
            if pred is not None:
                predictions[name] = pred
        if not predictions:
            return None
        if weights and len(weights) == len(predictions):
            weighted = sum(p * w for p, w in zip(predictions.values(), weights))
            return {
                "individual": predictions,
                "weighted_average": weighted / sum(weights),
                "models_used": len(predictions),
            }
        values = [p for p in predictions.values() if isinstance(p, (int, float))]
        if values:
            return {
                "individual": predictions,
                "average": sum(values) / len(values),
                "min": min(values),
                "max": max(values),
                "models_used": len(predictions),
            }
        return {"individual": predictions, "models_used": len(predictions)}
