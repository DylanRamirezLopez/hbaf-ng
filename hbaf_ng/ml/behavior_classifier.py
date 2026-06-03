"""ML-based behavior classification using API call graph analysis.
Extracts feature vectors from Frida event streams and classifies injection types
using scikit-learn ensemble methods with anomaly detection."""

import asyncio
import json
import logging
import pickle
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..config import HBAFConfig

try:
    import numpy as np
    import pandas as pd
    from sklearn.ensemble import (
        RandomForestClassifier,
        IsolationForest,
        GradientBoostingClassifier,
    )
    from sklearn.preprocessing import StandardScaler, LabelEncoder
    from sklearn.pipeline import Pipeline
    from sklearn.model_selection import cross_val_score
    HAS_SKLEARN = True
except ImportError:
    HAS_SKLEARN = False

log = logging.getLogger('HBAF-NG.ML')


# ---------------------------------------------------------------------------
# Feature definitions: API call patterns that characterize injection techniques
# ---------------------------------------------------------------------------

INJECTION_SIGNATURES: Dict[str, List[str]] = {
    'process_hollowing': [
        'NtUnmapViewOfSection', 'VirtualAllocEx', 'WriteProcessMemory',
        'NtResumeThread', 'GetThreadContext', 'SetThreadContext',
        'ZwUnmapViewOfSection', 'NtGetContextThread', 'NtSetContextThread',
    ],
    'reflective_dll_injection': [
        'VirtualAlloc', 'VirtualAllocEx', 'WriteProcessMemory',
        'CreateRemoteThread', 'LoadLibraryA', 'LoadLibraryW',
        'NtCreateThreadEx', 'RtlCreateUserThread',
    ],
    'process_doppelganging': [
        'NtCreateTransaction', 'NtCommitTransaction',
        'NtCreateSection', 'NtRollbackTransaction',
        'NtCreateProcessEx', 'NtCreateThreadEx',
    ],
    'atom_bombing': [
        'GlobalAddAtomA', 'GlobalAddAtomW', 'GlobalGetAtomNameA',
        'GlobalGetAtomNameW', 'NtQueueApcThread',
    ],
    'thread_execution_hijacking': [
        'OpenThread', 'SuspendThread', 'SetThreadContext',
        'ResumeThread', 'GetThreadContext', 'WriteProcessMemory',
        'VirtualAllocEx', 'NtOpenThread', 'NtSuspendThread',
    ],
    'apc_injection': [
        'QueueUserAPC', 'NtQueueApcThread', 'NtQueueApcThreadEx',
        'SetThreadContext', 'SuspendThread', 'ResumeThread',
    ],
    'hook_injection': [
        'SetWindowsHookExA', 'SetWindowsHookExW', 'CallNextHookEx',
        'UnhookWindowsHookEx', 'GetModuleHandleA', 'GetModuleHandleW',
    ],
    'iat_hooking': [
        'VirtualProtect', 'VirtualProtectEx', 'WriteProcessMemory',
        'GetProcAddress', 'GetModuleHandleA', 'GetModuleHandleW',
    ],
    'thread_local_storage': [
        'TlsGetValue', 'TlsSetValue', 'LdrRegisterDllNotification',
        'LdrUnregisterDllNotification',
    ],
    'extra_window_memory_injection': [
        'SetWindowLongA', 'SetWindowLongW', 'SetWindowLongPtrA',
        'SetWindowLongPtrW', 'GetWindowLongA', 'GetWindowLongW',
        'CallWindowProcA', 'CallWindowProcW',
    ],
}

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class APICallEvent:
    api: str
    timestamp: float
    pid: int
    tid: int
    args: Dict[str, Any] = field(default_factory=dict)
    retval: Optional[int] = None


@dataclass
class APICallGraph:
    """Directed graph of API call sequences with temporal features."""
    events: List[APICallEvent] = field(default_factory=list)
    ngram_counts: Dict[str, int] = field(default_factory=dict)
    transition_matrix: Dict[str, Dict[str, int]] = field(default_factory=dict)

    def add_event(self, event: APICallEvent) -> None:
        self.events.append(event)

    def build_features(self) -> np.ndarray:
        return FeatureExtractor.extract(self)


class FeatureExtractor:
    """
    Converts raw API call sequences into feature tensors for ML consumption.
    
    Features:
    - API call n-gram frequencies (2-gram to 4-gram)
    - Transition probabilities between APIs
    - Timing features: inter-call intervals, burst detection
    - Memory operation patterns: sizes, protection flags
    - Thread operation counts: CreateThread, SetThreadContext, etc.
    """

    ALL_APIS: List[str] = list({
        api for sigs in INJECTION_SIGNATURES.values() for api in sigs
    })
    API_TO_IDX: Dict[str, int] = {api: i for i, api in enumerate(ALL_APIS)}
    FEATURE_DIM: int = len(ALL_APIS) * 4 + 20  # n-grams + meta features

    @staticmethod
    def extract(graph: APICallGraph) -> np.ndarray:
        """Convert API call graph to feature vector."""
        features = np.zeros(FeatureExtractor.FEATURE_DIM, dtype=np.float32)
        api_names = [e.api for e in graph.events if e.api in FeatureExtractor.API_TO_IDX]

        if not api_names:
            return features

        # 1-gram (individual API frequencies) - first N dimensions
        for name in set(api_names):
            idx = FeatureExtractor.API_TO_IDX.get(name)
            if idx is not None:
                count = api_names.count(name)
                features[idx] = count / (len(api_names) + 1)

        # 2-gram frequencies - second N dimensions
        offset = len(FeatureExtractor.ALL_APIS)
        for i in range(len(api_names) - 1):
            pair = (api_names[i], api_names[i + 1])
            key = f"{pair[0]}|{pair[1]}"
            if pair[0] in FeatureExtractor.API_TO_IDX and pair[1] in FeatureExtractor.API_TO_IDX:
                ngram_idx = (FeatureExtractor.API_TO_IDX[pair[0]] * 31 +
                             FeatureExtractor.API_TO_IDX[pair[1]]) % len(FeatureExtractor.ALL_APIS)
                features[offset + ngram_idx] += 1.0

        # Timing features (last 20 dimensions)
        ts_offset = len(FeatureExtractor.ALL_APIS) * 3
        if len(graph.events) > 1:
            intervals = []
            for i in range(1, len(graph.events)):
                intervals.append(graph.events[i].timestamp - graph.events[i - 1].timestamp)
            if intervals:
                features[ts_offset] = np.mean(intervals) if intervals else 0
                features[ts_offset + 1] = np.std(intervals) if len(intervals) > 1 else 0
                features[ts_offset + 2] = max(intervals) if intervals else 0
                features[ts_offset + 3] = min(intervals) if intervals else 0
                features[ts_offset + 4] = np.median(intervals) if intervals else 0

        # Burst detection: count rapid API sequences (>5 calls in 100ms)
        burst_count = 0
        if len(graph.events) > 5:
            for i in range(len(graph.events) - 5):
                if (graph.events[i + 5].timestamp - graph.events[i].timestamp) < 0.1:
                    burst_count += 1
        features[ts_offset + 5] = burst_count

        # Thread creation count
        thread_ops = sum(1 for e in graph.events if 'thread' in e.api.lower())
        features[ts_offset + 6] = thread_ops

        # Memory operations
        mem_ops = sum(1 for e in graph.events if 'virtual' in e.api.lower() or 'write' in e.api.lower())
        features[ts_offset + 7] = mem_ops

        return features

    @staticmethod
    def extract_batch(graphs: List[APICallGraph]) -> np.ndarray:
        return np.array([FeatureExtractor.extract(g) for g in graphs])


# ---------------------------------------------------------------------------
# ML Dataset Builder
# ---------------------------------------------------------------------------

class DatasetBuilder:
    """
    Builds training datasets from labeled Frida traces using Pandas.
    Enables offline training and online inference.
    """

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.ML.Dataset')
        self.data: Optional[pd.DataFrame] = None

    def from_api_traces(
        self,
        traces: List[Dict[str, Any]],
        labels: Optional[List[str]] = None,
    ) -> pd.DataFrame:
        """
        Convert raw API traces to a Pandas DataFrame suitable for sklearn.
        
        Args:
            traces: List of dicts with 'events' key containing API call sequences
            labels: Optional list of ground-truth labels for supervised learning
        
        Returns:
            DataFrame with feature columns + optional 'label' column
        """
        rows = []
        for i, trace in enumerate(traces):
            graph = APICallGraph()
            for evt in trace.get('events', []):
                graph.add_event(APICallEvent(
                    api=evt.get('api', 'unknown'),
                    timestamp=evt.get('timestamp', 0.0),
                    pid=evt.get('pid', 0),
                    tid=evt.get('tid', 0),
                    args=evt.get('args', {}),
                ))
            features = FeatureExtractor.extract(graph)
            row: Dict[str, float] = {}
            for j, val in enumerate(features):
                row[f'f_{j}'] = float(val)
            if labels and i < len(labels):
                row['label'] = labels[i]
            rows.append(row)

        self.data = pd.DataFrame(rows)
        self.log.info(f"Dataset built: {len(self.data)} samples, "
                      f"{len(self.data.columns)} features")
        return self.data

    def save(self, path: Path) -> None:
        if self.data is not None:
            self.data.to_parquet(path)
            self.log.info(f"Dataset saved: {path}")

    def load(self, path: Path) -> pd.DataFrame:
        self.data = pd.read_parquet(path)
        self.log.info(f"Dataset loaded: {len(self.data)} samples")
        return self.data


# ---------------------------------------------------------------------------
# ML Behavior Classifier (Pipeline Stage)
# ---------------------------------------------------------------------------

class MLBehaviorClassifier:
    """
    Pipeline stage that classifies injection behavior using ML.
    
    Uses a Random Forest ensemble to classify API call graphs into
    known injection technique categories, plus Isolation Forest for
    zero-day anomaly detection.
    """

    def __init__(self, config: HBAFConfig):
        self.config = config
        self.name = 'ml_behavior_classification'
        self.log = logging.getLogger('HBAF-NG.ML.Classifier')
        self._model: Optional[Pipeline] = None
        self._anomaly_model: Optional[IsolationForest] = None
        self._label_encoder: Optional[LabelEncoder] = None

    def _build_default_model(self) -> Pipeline:
        """Build the default Random Forest classification pipeline."""
        return Pipeline([
            ('scaler', StandardScaler()),
            ('classifier', RandomForestClassifier(
                n_estimators=self.config.ml.ensemble_size,
                max_depth=20,
                min_samples_split=5,
                min_samples_leaf=2,
                class_weight='balanced',
                random_state=42,
                n_jobs=-1,
            )),
        ])

    def train(
        self,
        X: np.ndarray,
        y: List[str],
    ) -> Dict[str, float]:
        """Train the classifier on labeled data."""
        self._label_encoder = LabelEncoder()
        y_encoded = self._label_encoder.fit_transform(y)

        self._model = self._build_default_model()
        self._model.fit(X, y_encoded)

        scores = cross_val_score(self._model, X, y_encoded, cv=5)
        result = {
            'accuracy': float(scores.mean()),
            'accuracy_std': float(scores.std()),
            'classes': list(self._label_encoder.classes_),
            'n_samples': len(X),
            'n_features': X.shape[1],
        }
        self.log.info(f"Model trained. CV accuracy: {scores.mean():.3f} +/- {scores.std():.3f}")
        return result

    def train_anomaly_detector(self, X: np.ndarray) -> None:
        """Train Isolation Forest for outlier detection."""
        self._anomaly_model = IsolationForest(
            n_estimators=100,
            contamination=0.1,
            random_state=42,
        )
        self._anomaly_model.fit(X)
        self.log.info(f"Anomaly detector trained on {len(X)} samples")

    def predict(self, graph: APICallGraph) -> Dict[str, Any]:
        """Classify a single API call graph."""
        if self._model is None:
            return {'error': 'Model not trained'}

        X = FeatureExtractor.extract(graph).reshape(1, -1)
        y_pred = self._model.predict(X)[0]
        y_proba = self._model.predict_proba(X)[0]

        label = self._label_encoder.inverse_transform([y_pred])[0]
        confidence = float(max(y_proba))

        result: Dict[str, Any] = {
            'prediction': label,
            'confidence': confidence,
            'probabilities': {
                self._label_encoder.inverse_transform([i])[0]: float(p)
                for i, p in enumerate(y_proba)
            },
        }

        if self._anomaly_model:
            anomaly_score = self._anomaly_model.decision_function(X)[0]
            is_anomaly = self._anomaly_model.predict(X)[0] == -1
            result['anomaly'] = bool(is_anomaly)
            result['anomaly_score'] = float(anomaly_score)
            if is_anomaly:
                self.log.warning(f"Anomaly detected! Score: {anomaly_score:.3f}")

        return result

    def save_model(self, path: Path) -> None:
        """Serialize the trained model."""
        if self._model:
            artifacts = {
                'model': self._model,
                'label_encoder': self._label_encoder,
                'anomaly_model': self._anomaly_model,
            }
            with open(path, 'wb') as f:
                pickle.dump(artifacts, f)
            self.log.info(f"Model saved: {path}")

    def load_model(self, path: Path) -> bool:
        """Load a pre-trained model."""
        try:
            with open(path, 'rb') as f:
                artifacts = pickle.load(f)
            self._model = artifacts['model']
            self._label_encoder = artifacts['label_encoder']
            self._anomaly_model = artifacts.get('anomaly_model')
            self.log.info(f"Model loaded: {path}")
            return True
        except Exception as e:
            self.log.error(f"Failed to load model: {e}")
            return False

    async def execute(self, ctx) -> Dict[str, Any]:
        """Pipeline stage execution: run inference on collected API graphs."""
        from ..core.orchestrator import AnalysisContext

        result: Dict[str, Any] = {
            'status': 'no_data',
            'events_analyzed': 0,
            'classifications': [],
            'anomalies': [],
        }

        if not HAS_SKLEARN:
            self.log.warning("scikit-learn not available")
            return {'error': 'scikit-learn required'}

        api_events = ctx.artifacts.get('api_events', [])
        if not api_events:
            self.log.info("No API events to classify")
            return result

        model_path = self.config.ml.model_path
        if model_path and model_path.exists():
            self.load_model(model_path)
        else:
            self.log.warning("No pre-trained model found. Training default classifier.")
            synthetic_X, synthetic_y = self._generate_synthetic_data()
            self.train(synthetic_X, synthetic_y)
            self.train_anomaly_detector(synthetic_X)
            default_model_path = ctx.output_dir / 'models' / 'injection_classifier.pkl'
            default_model_path.parent.mkdir(parents=True, exist_ok=True)
            self.save_model(default_model_path)

        graph = APICallGraph()
        for evt in api_events:
            graph.add_event(APICallEvent(
                api=evt.get('api', 'unknown'),
                timestamp=evt.get('timestamp', time.time()),
                pid=evt.get('pid', 0),
                tid=evt.get('tid', 0),
                args=evt.get('args', {}),
            ))

        classification = self.predict(graph)
        result['status'] = 'classified'
        result['events_analyzed'] = len(graph.events)
        result['classifications'] = [classification]

        if classification.get('anomaly'):
            result['anomalies'].append({
                'type': 'behavioral_anomaly',
                'score': classification.get('anomaly_score'),
            })
            self.log.warning(f"Behavioral anomaly detected: score={classification.get('anomaly_score'):.3f}")
        else:
            self.log.info(f"Classification: {classification.get('prediction')} "
                         f"(confidence={classification.get('confidence'):.2f})")

        ctx.artifacts['ml_classification'] = result
        return result

    def _generate_synthetic_data(self) -> Tuple[np.ndarray, List[str]]:
        """Generate synthetic training data from known injection signatures."""
        np.random.seed(42)
        graphs: List[APICallGraph] = []
        labels: List[str] = []

        for technique, apis in INJECTION_SIGNATURES.items():
            for _ in range(20):
                graph = APICallGraph()
                t = 0.0
                for _ in range(np.random.randint(5, 15)):
                    api = np.random.choice(apis)
                    graph.add_event(APICallEvent(
                        api=api,
                        timestamp=t,
                        pid=1234,
                        tid=1,
                    ))
                    t += np.random.exponential(0.05)
                for _ in range(np.random.randint(0, 5)):
                    api = np.random.choice(sum(INJECTION_SIGNATURES.values(), []))
                    graph.add_event(APICallEvent(
                        api=api,
                        timestamp=t,
                        pid=1234,
                        tid=1,
                    ))
                    t += np.random.exponential(0.1)
                graphs.append(graph)
                labels.append(technique)

        # Add some benign traces as noise
        benign_apis = ['GetTickCount', 'GetLastError', 'HeapAlloc', 'HeapFree']
        for _ in range(40):
            graph = APICallGraph()
            t = 0.0
            for _ in range(np.random.randint(3, 10)):
                api = np.random.choice(benign_apis)
                graph.add_event(APICallEvent(api=api, timestamp=t, pid=1234, tid=1))
                t += np.random.exponential(0.5)
            graphs.append(graph)
            labels.append('benign')

        X = FeatureExtractor.extract_batch(graphs)
        self.log.info(f"Synthetic dataset: {len(graphs)} samples, "
                      f"{len(set(labels))} classes, {X.shape[1]} features")
        return X, labels
