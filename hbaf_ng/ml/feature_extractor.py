"""Feature extraction pipeline from raw Frida event streams to ML-ready feature vectors."""

import logging
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

from .behavior_classifier import (
    APICallEvent,
    APICallGraph,
    FeatureExtractor,
    INJECTION_SIGNATURES,
)

log = logging.getLogger('HBAF-NG.ML.Features')


class APIGraphBuilder:
    """
    Builds API call graphs from raw Frida event streams.
    
    Processes the raw event log from Frida hooks and constructs:
    - Temporal API call sequences
    - API transition matrices
    - Timing histograms
    - Memory operation summaries
    """

    def __init__(self):
        self.current_graph = APICallGraph()
        self.graphs: List[APICallGraph] = []

    def feed_event(self, event: Dict[str, Any]) -> None:
        """Process a single Frida message into the active graph."""
        api = event.get('api', '')
        ts = event.get('time', event.get('timestamp', 0.0)) / 1000.0
        pid = event.get('pid', 0)
        tid = event.get('tid', 0)
        args = event.get('args', {})

        if not api:
            return

        self.current_graph.add_event(APICallEvent(
            api=api,
            timestamp=ts if ts > 0 else 0.0,
            pid=pid,
            tid=tid,
            args=args,
        ))

    def start_new_session(self) -> None:
        """Finalize current graph and start a new one (e.g., for new process)."""
        if self.current_graph.events:
            self.graphs.append(self.current_graph)
        self.current_graph = APICallGraph()

    def get_all_graphs(self) -> List[APICallGraph]:
        if self.current_graph.events:
            self.graphs.append(self.current_graph)
            self.current_graph = APICallGraph()
        return self.graphs

    def extract_features(self, as_dataframe: bool = False):
        """
        Extract feature matrices from all accumulated graphs.
        
        Args:
            as_dataframe: If True, returns a pandas DataFrame (requires pandas)
        
        Returns:
            Numpy array (n_graphs, n_features) or pandas DataFrame
        """
        from .behavior_classifier import FeatureExtractor
        X = FeatureExtractor.extract_batch(self.graphs)

        if as_dataframe:
            try:
                import pandas as pd
                columns = [f'f_{i}' for i in range(X.shape[1])]
                return pd.DataFrame(X, columns=columns)
            except ImportError:
                log.warning("pandas not available, returning numpy array")

        return X


class InjectionSignatureMatcher:
    """
    Deterministic injection classification based on API signature matching.
    Complementary to the ML classifier; provides interpretable results.
    """

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.ML.Signature')

    def match(self, api_sequence: List[str]) -> Dict[str, float]:
        """
        Score API sequence against known injection signatures.
        
        Returns dict of technique -> confidence score (0.0 to 1.0)
        """
        scores: Dict[str, float] = {}
        api_set = set(api_sequence)

        for technique, sig_apis in INJECTION_SIGNATURES.items():
            sig_set = set(sig_apis)
            intersection = api_set & sig_set
            union = api_set | sig_set

            if len(sig_set) > 0:
                recall = len(intersection) / len(sig_set)
            else:
                recall = 0.0

            if len(api_set) > 0:
                precision = len(intersection) / len(api_set)
            else:
                precision = 0.0

            if precision + recall > 0:
                f1 = 2 * (precision * recall) / (precision + recall)
            else:
                f1 = 0.0

            scores[technique] = round(f1, 4)

        return dict(sorted(scores.items(), key=lambda x: x[1], reverse=True))

    def best_match(self, api_sequence: List[str]) -> Tuple[str, float]:
        """Return (best_technique, confidence)."""
        scores = self.match(api_sequence)
        if not scores:
            return ('unknown', 0.0)
        best = max(scores.items(), key=lambda x: x[1])
        return best if best[1] > 0 else ('unknown', 0.0)
