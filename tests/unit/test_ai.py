import pytest
from src.ai.model_loader import ModelLoader
from src.ai.anomaly_detector import AnomalyDetector
from src.ai.pattern_recognizer import PatternRecognizer
from src.ai.exploitation_ai import ExploitationAI
from src.ai.training_pipeline import TrainingPipeline


class TestModelLoader:
    def test_create_fallback_anomaly(self):
        from src.ai.model_loader import HAS_SKLEARN
        loader = ModelLoader()
        model = loader._create_fallback_model("anomaly_detector")
        if HAS_SKLEARN:
            assert model is not None
        else:
            assert model is None

    def test_create_fallback_novelty(self):
        from src.ai.model_loader import HAS_SKLEARN
        loader = ModelLoader()
        model = loader._create_fallback_model("novelty_detector")
        if HAS_SKLEARN:
            assert model is not None
        else:
            assert model is None

    def test_get_loaded_models_empty(self):
        loader = ModelLoader()
        assert loader.get_loaded_models() == {}

    def test_save_and_load_cycle(self):
        loader = ModelLoader()
        model = {"test": "model"}
        assert loader.save_model("test_model", model)
        assert "test_model" in loader.models


class TestAnomalyDetector:
    def test_extract_data_points(self):
        detector = AnomalyDetector()
        flow = {
            "steps": [
                {"url": "/reset", "response_status": 200, "response_headers": {"content-length": "100"}, "response_indicators": ["ok"]}
            ]
        }
        points = detector._extract_data_points(flow, {"test": 1})
        assert len(points) > 0

    def test_detect_zero_day(self):
        detector = AnomalyDetector()
        suspicions = detector._detect_zero_day_patterns(
            {"steps": []}, {"error": "Traceback (most recent call last):"}
        )
        assert len(suspicions) > 0


class TestExploitationAI:
    def test_identify_techniques(self, sample_findings):
        ai = ExploitationAI()
        techniques = ai._identify_techniques(sample_findings)
        assert len(techniques) > 0

    def test_recommend_techniques(self):
        ai = ExploitationAI()
        candidates = [
            {"technique": "test", "safe_to_run": True, "success_probability": 0.8, "risk_level": "low"},
            {"technique": "test2", "safe_to_run": False, "success_probability": 0.6, "risk_level": "high"},
        ]
        recs = ai._recommend_techniques(candidates)
        assert len(recs) > 0


class TestTrainingPipeline:
    def test_extract_examples(self, sample_findings):
        pipeline = TrainingPipeline()
        examples = pipeline._extract_examples(sample_findings)
        assert len(examples) > 0

    def test_vectorize(self, sample_findings):
        pipeline = TrainingPipeline()
        examples = pipeline._extract_examples(sample_findings)
        pipeline.training_data = examples
        features, labels = pipeline._vectorize()
        assert len(features) == len(examples)
        assert len(labels) == len(examples)
