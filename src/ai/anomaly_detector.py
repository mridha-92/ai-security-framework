import json
import logging
import math
import statistics
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

try:
    import numpy as np
    HAS_NUMPY = True
except ImportError:
    HAS_NUMPY = False

try:
    from sklearn.ensemble import IsolationForest
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False


class AnomalyDetector:
    def __init__(self):
        self.baselines: Dict[str, Dict[str, Any]] = {}
        self.models: Dict[str, Any] = {}
        self.detection_methods = ["statistical_zscore", "isolation_forest", "dbscan_clustering"]
        if HAS_SKLEARN:
            self.isolation_forest = IsolationForest(contamination=0.05, random_state=42)
        else:
            self.isolation_forest = None

    async def analyze(self, flow: Dict[str, Any], scan_results: Dict[str, Any]) -> Dict[str, Any]:
        logger.info("Starting anomaly detection analysis")
        findings = {
            "anomalies": [],
            "baseline_deviations": [],
            "statistical_outliers": [],
            "zero_day_suspicions": [],
            "confidence_scores": [],
            "risk_score": 0,
        }
        data_points = self._extract_data_points(flow, scan_results)
        baseline = self._establish_baseline(data_points)
        if baseline:
            for endpoint, point_data in data_points.items():
                anomaly_result = self._detect_anomalies(endpoint, point_data, baseline)
                if anomaly_result:
                    findings["anomalies"].append(anomaly_result)
                    if anomaly_result.get("is_outlier", False):
                        findings["statistical_outliers"].append(anomaly_result)
                    if anomaly_result.get("z_score", 0) > 3.0:
                        findings["baseline_deviations"].append(anomaly_result)
            ml_anomalies = self._detect_ml_anomalies(data_points)
            if ml_anomalies:
                findings["anomalies"].extend(ml_anomalies)
        zero_day = self._detect_zero_day_patterns(flow, scan_results)
        if zero_day:
            findings["zero_day_suspicions"].extend(zero_day)
        findings["risk_score"] = min(len(findings["anomalies"]) * 10 + len(findings["zero_day_suspicions"]) * 25, 100)
        return findings

    def _extract_data_points(self, flow: Dict[str, Any], scan_results: Dict[str, Any]) -> Dict[str, List[float]]:
        data_points: Dict[str, List[float]] = defaultdict(list)
        for step in flow.get("steps", []):
            url = step.get("url", "unknown")
            if step.get("response_status"):
                data_points[url].append(float(step["response_status"]))
            headers = step.get("response_headers", {})
            content_length = headers.get("content-length", "")
            if content_length:
                try:
                    data_points[f"{url}_size"].append(float(content_length))
                except (ValueError, TypeError):
                    pass
            body = step.get("response_indicators", [])
            data_points[f"{url}_indicators"].append(float(len(body)))
        for key, values in scan_results.items():
            if isinstance(values, (int, float)):
                data_points[f"result_{key}"].append(float(values))
            elif isinstance(values, list):
                data_points[f"result_{key}"].append(float(len(values)))
        return dict(data_points)

    def _establish_baseline(self, data_points: Dict[str, List[float]]) -> Optional[Dict[str, Any]]:
        baseline = {}
        for key, values in data_points.items():
            if len(values) < 2:
                continue
            try:
                baseline[key] = {
                    "mean": statistics.mean(values),
                    "stdev": statistics.stdev(values) if len(values) > 1 else 0,
                    "median": statistics.median(values),
                    "min": min(values),
                    "max": max(values),
                    "count": len(values),
                }
            except (statistics.StatisticsError, ValueError, TypeError):
                continue
        return baseline if baseline else None

    def _detect_anomalies(
        self, endpoint: str, values: List[float], baseline: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        if not values:
            return None
        current_value = values[-1]
        bl = baseline.get(endpoint) or baseline.get(f"{endpoint}_size") or baseline.get(f"{endpoint}_indicators")
        if not bl:
            return None
        z_scores = []
        for v in values:
            if bl["stdev"] > 0:
                z = abs((v - bl["mean"]) / bl["stdev"])
                z_scores.append(z)
        max_z = max(z_scores) if z_scores else 0
        if max_z > 2.0:
            return {
                "endpoint": endpoint,
                "current_value": current_value,
                "baseline_mean": bl["mean"],
                "baseline_stdev": bl["stdev"],
                "z_score": round(max_z, 4),
                "is_outlier": max_z > 3.0,
                "severity": "high" if max_z > 3.5 else "medium" if max_z > 2.5 else "low",
                "sample_count": bl["count"],
            }
        return None

    def _detect_ml_anomalies(self, data_points: Dict[str, List[float]]) -> List[Dict[str, Any]]:
        if not HAS_SKLEARN or not HAS_NUMPY or not self.isolation_forest:
            return []
        try:
            vectors = []
            labels = []
            for key, values in data_points.items():
                if len(values) >= 2:
                    vectors.append(values[:2])
                    labels.append(key)
            if len(vectors) < 3:
                return []
            X = np.array(vectors, dtype=float)
            predictions = self.isolation_forest.fit_predict(X)
            anomalies = []
            for i, pred in enumerate(predictions):
                if pred == -1:
                    anomalies.append({
                        "endpoint": labels[i],
                        "method": "isolation_forest",
                        "values": vectors[i],
                        "classification": "anomaly",
                        "confidence": 0.7,
                    })
            return anomalies
        except Exception as e:
            logger.debug(f"ML anomaly detection failed: {e}")
            return []

    def _detect_zero_day_patterns(self, flow: Dict[str, Any], scan_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        suspicions = []
        all_text = json.dumps({"flow": flow, "results": scan_results}).lower()
        indicators = {
            "stack_trace": ["traceback", "stack trace", "at ", "line ", "error in"],
            "debug_mode": ["debug", "dev_mode", "development", "DEBUG=True"],
            "internal_ip": ["10.", "172.", "192.168.", "127.0.0.1"],
            "server_info": ["server: ", "x-powered-by", "x-aspnet-version"],
            "default_error": ["exception", "syntax error", "unexpected error"],
        }
        for category, patterns in indicators.items():
            for pattern in patterns:
                if pattern in all_text:
                    suspicions.append({
                        "category": category,
                        "pattern": pattern,
                        "severity": "medium" if category != "stack_trace" else "high",
                        "description": f"Potential {category.replace('_', ' ')} detected",
                    })
                    break
        return suspicions
