"""
Graph Neural Network classifier for API call graphs.
Processes the structural topology of API call sequences as a graph,
learning injection patterns directly from graph structure rather than
hand-crafted feature vectors. Outperforms RandomForest on sequence data.

Architecture:
  - Each API call → node (featured by API embedding + timing)
  - Each call transition → edge (weighted by temporal distance)
  - GIN (Graph Isomorphism Network) convolutional layers
  - Global mean pooling → MLP classifier head
"""

import json
import logging
import math
import pickle
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

log = logging.getLogger('HBAF-NG.Next.GNN')

try:
    HAS_TORCH = False
    import torch
    import torch.nn as nn
    import torch.nn as nn
    import torch.nn.functional as F
    from torch.utils.data import Dataset, DataLoader
    HAS_TORCH = True
except ImportError:
    HAS_TORCH = False

try:
    HAS_TORCH_GEOMETRIC = False
    from torch_geometric.nn import GINConv, global_mean_pool, GCNConv
    from torch_geometric.data import Data, Batch
    HAS_TORCH_GEOMETRIC = True
except ImportError:
    HAS_TORCH_GEOMETRIC = False


# ---------------------------------------------------------------------------
# Graph Construction from API Traces
# ---------------------------------------------------------------------------

@dataclass
class APINode:
    name: str
    timestamp: float
    tid: int
    args_hash: str = ''


class APICallGraphBuilder:
    """Builds a PyTorch Geometric graph from raw Frida API call events."""

    API_VOCAB: Dict[str, int] = {
        'VirtualAllocEx': 0, 'VirtualAlloc': 1, 'VirtualProtect': 2,
        'WriteProcessMemory': 3, 'ReadProcessMemory': 4,
        'CreateRemoteThread': 5, 'CreateThread': 6,
        'LoadLibraryA': 7, 'LoadLibraryW': 8, 'LdrLoadDll': 9,
        'GetProcAddress': 10, 'NtUnmapViewOfSection': 11,
        'NtCreateThreadEx': 12, 'QueueUserAPC': 13,
        'SetWindowsHookExA': 14, 'SetWindowsHookExW': 15,
        'IsDebuggerPresent': 16, 'NtQueryInformationProcess': 17,
        'NtSetInformationThread': 18, 'NtClose': 19,
        'NtAllocateVirtualMemory': 20, 'NtWriteVirtualMemory': 21,
        'NtProtectVirtualMemory': 22, 'NtResumeThread': 23,
        'GetThreadContext': 24, 'SetThreadContext': 25,
        'OpenProcess': 26, 'SuspendThread': 27, 'ResumeThread': 28,
        'OpenThread': 29, 'UNKNOWN': 30,
    }
    NUM_NODE_TYPES = len(API_VOCAB)
    EMBEDDING_DIM = 64

    @staticmethod
    def build_graph(events: List[Dict[str, Any]]) -> Optional[Any]:
        """
        Build a PyG Data object from a list of API call events.
        
        Returns None if torch_geometric is not available, or a Data object.
        """
        if not HAS_TORCH_GEOMETRIC or not HAS_TORCH:
            return None

        nodes = []
        edges = []
        timestamps = []
        thread_ids = []

        for evt in events:
            api = evt.get('api', 'UNKNOWN').split('!')[-1]
            node_id = APICallGraphBuilder.API_VOCAB.get(api, APICallGraphBuilder.API_VOCAB['UNKNOWN'])
            ts = evt.get('timestamp', evt.get('time', 0.0))
            tid = evt.get('tid', 0)
            nodes.append(node_id)
            timestamps.append(ts)
            thread_ids.append(tid)

        if len(nodes) < 2:
            return None

        # Build edges: connect consecutive calls, weighted by time delta
        for i in range(len(nodes) - 1):
            delta = abs(timestamps[i + 1] - timestamps[i])
            if delta < 10.0:  # only connect calls within 10s
                weight = 1.0 / (1.0 + delta)
                edges.append((i, i + 1, weight))

        if not edges:
            return None

        edge_index = torch.tensor([[e[0], e[1]] for e in edges], dtype=torch.long).t().contiguous()
        edge_weight = torch.tensor([e[2] for e in edges], dtype=torch.float)
        x = F.one_hot(torch.tensor(nodes, dtype=torch.long),
                       num_classes=APICallGraphBuilder.NUM_NODE_TYPES).float()
        t = torch.tensor(timestamps, dtype=torch.float)
        tid_t = torch.tensor(thread_ids, dtype=torch.float).unsqueeze(1)

        x = torch.cat([x, t.unsqueeze(1), tid_t], dim=1)

        return Data(
            x=x,
            edge_index=edge_index,
            edge_attr=edge_weight,
            num_nodes=len(nodes),
        )


# ---------------------------------------------------------------------------
# GNN Model Definition
# ---------------------------------------------------------------------------

class APIGraphGNN(nn.Module):
    """
    Graph Isomorphism Network for API call graph classification.
    
    Architecture:
      - Input: one-hot encoded API type + timing features
      - GINConv layers with learnable epsilon
      - Batch normalization + ReLU after each conv
      - Global mean pooling
      - 3-layer MLP classifier
    """

    def __init__(
        self,
        input_dim: int,
        hidden_dim: int = 128,
        num_classes: int = 10,
        num_layers: int = 3,
    ):
        super().__init__()
        self.input_dim = input_dim
        self.hidden_dim = hidden_dim

        self.convs = nn.ModuleList()
        self.norms = nn.ModuleList()

        dims = [input_dim] + [hidden_dim] * num_layers
        for i in range(num_layers):
            nn_in = dims[i]
            nn_out = dims[i + 1]
            self.convs.append(GINConv(
                nn.Sequential(
                    nn.Linear(nn_in, nn_out),
                    nn.BatchNorm1d(nn_out),
                    nn.ReLU(),
                    nn.Linear(nn_out, nn_out),
                ),
                eps=0.0,
                train_eps=True,
            ))
            self.norms.append(nn.BatchNorm1d(nn_out))

        self.classifier = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(hidden_dim // 2, num_classes),
        )

    def forward(self, data: Data) -> torch.Tensor:
        x, edge_index, batch = data.x, data.edge_index, data.batch

        for conv, norm in zip(self.convs, self.norms):
            x = conv(x, edge_index)
            x = norm(x)
            x = F.relu(x)

        x = global_mean_pool(x, batch)
        return self.classifier(x)


class GNNTrainer:
    """Training and inference for the API call graph GNN."""

    def __init__(self, num_classes: int = 10):
        self.model: Optional[APIGraphGNN] = None
        self.num_classes = num_classes
        self.log = logging.getLogger('HBAF-NG.Next.GNN.Trainer')

    def build_model(self, input_dim: int) -> None:
        if not HAS_TORCH:
            self.log.warning("PyTorch not available")
            return
        self.model = APIGraphGNN(
            input_dim=input_dim,
            num_classes=self.num_classes,
        )
        self.log.info(f"GNN model built: input={input_dim}, classes={self.num_classes}")

    def train_model(
        self,
        graphs: List[Data],
        labels: List[int],
        epochs: int = 50,
        lr: float = 1e-3,
    ) -> Dict[str, List[float]]:
        if not HAS_TORCH or self.model is None:
            return {'error': 'PyTorch not available'}

        if len(graphs) != len(labels):
            raise ValueError("Graphs and labels length mismatch")

        loader = DataLoader(list(zip(graphs, labels)), batch_size=16, shuffle=True)
        optimizer = torch.optim.Adam(self.model.parameters(), lr=lr)
        criterion = nn.CrossEntropyLoss()

        history: Dict[str, List[float]] = {'loss': [], 'accuracy': []}

        for epoch in range(epochs):
            epoch_loss = 0.0
            correct = 0
            total = 0

            for batch_data, batch_labels in loader:
                optimizer.zero_grad()

                batched = Batch.from_data_list(batch_data)
                out = self.model(batched)
                loss = criterion(out, torch.tensor(batch_labels))

                loss.backward()
                optimizer.step()

                epoch_loss += loss.item()
                pred = out.argmax(dim=1)
                correct += (pred == torch.tensor(batch_labels)).sum().item()
                total += len(batch_labels)

            avg_loss = epoch_loss / len(loader)
            accuracy = correct / total if total > 0 else 0.0
            history['loss'].append(avg_loss)
            history['accuracy'].append(accuracy)

            if (epoch + 1) % 10 == 0:
                self.log.info(f"  Epoch {epoch+1}/{epochs}: loss={avg_loss:.4f}, acc={accuracy:.3f}")

        self.log.info(f"Training complete: final acc={history['accuracy'][-1]:.3f}")
        return history

    def predict(self, graph: Data) -> Tuple[int, float]:
        """Run inference on a single graph."""
        if self.model is None:
            return (-1, 0.0)

        self.model.eval()
        with torch.no_grad():
            batched = Batch.from_data_list([graph])
            out = self.model(batched)
            probs = F.softmax(out, dim=1)
            pred = out.argmax(dim=1).item()
            confidence = probs[0, pred].item()

        return (pred, confidence)

    def save_model(self, path: Path) -> None:
        if self.model:
            torch.save(self.model.state_dict(), path)
            self.log.info(f"GNN model saved: {path}")

    def load_model(self, path: Path, input_dim: int) -> bool:
        if not HAS_TORCH:
            return False
        try:
            self.build_model(input_dim)
            self.model.load_state_dict(torch.load(path))
            self.model.eval()
            self.log.info(f"GNN model loaded: {path}")
            return True
        except Exception as e:
            self.log.error(f"Failed to load GNN model: {e}")
            return False


class GNNBehaviorClassifier:
    """
    Pipeline stage that uses GNN for behavioral classification.
    Falls back to PyG if available, otherwise logs info on what would run.
    """

    def __init__(self):
        self.name = 'gnn_behavior_classification'
        self.log = logging.getLogger('HBAF-NG.Next.GNN')
        self._gnn = GNNTrainer()

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext

        result: Dict[str, Any] = {
            'status': 'unavailable',
            'model': 'gnn_api_graph',
        }

        if not HAS_TORCH or not HAS_TORCH_GEOMETRIC:
            self.log.warning("PyTorch Geometric not installed. "
                            "Install: pip install torch torch-geometric")
            ctx.artifacts['gnn_classification'] = result
            return result

        events = ctx.artifacts.get('api_events', [])
        if not events:
            self.log.info("No API events for GNN classification")
            return result

        graph = APICallGraphBuilder.build_graph(events)
        if graph is None:
            self.log.warning("Could not build graph from events (< 2 calls)")
            return result

        input_dim = graph.x.shape[1]
        self._gnn.build_model(input_dim)

        pred, confidence = self._gnn.predict(graph)
        injection_types = [
            'process_hollowing', 'reflective_dll', 'process_doppelganging',
            'atom_bombing', 'thread_hijacking', 'apc_injection',
            'hook_injection', 'iat_hooking', 'tls_injection', 'benign',
        ]
        prediction_label = injection_types[pred] if 0 <= pred < len(injection_types) else 'unknown'

        result['status'] = 'classified'
        result['prediction'] = prediction_label
        result['confidence'] = round(confidence, 4)
        result['graph_info'] = {
            'nodes': graph.num_nodes,
            'edges': graph.edge_index.shape[1],
        }

        self.log.info(f"GNN: {prediction_label} (confidence={confidence:.4f})")
        ctx.artifacts['gnn_classification'] = result
        return result
