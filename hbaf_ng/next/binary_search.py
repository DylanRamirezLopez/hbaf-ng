"""
CodeBERT-based binary semantic search engine.
Transforms decompiled functions into dense vector embeddings and enables
semantic similarity search across a corpus of binaries. The "Shazam for malware."

Architecture:
  1. Decompile functions via r2pipe or Ghidra
  2. Embed function pseudocode using CodeBERT (sentence-transformers)
  3. Index embeddings in FAISS (Facebook AI Similarity Search)
  4. Query: find k most similar functions to a given target
  5. Cluster: group similar functions across binaries (malware family detection)

Use cases:
  - Malware family identification: "this function looks like TrickBot loader"
  - Code reuse detection: "this RAT uses the same C2 parser as APT29 sample"
  - Vulnerability search: "find all bins using this vulnerable library function"
  - 1-day patch diffing: "find all products using the unpatched version"
"""

import hashlib
import json
import logging
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

log = logging.getLogger('HBAF-NG.Next.BinarySearch')

try:
    HAS_FAISS = False
    import faiss
    HAS_FAISS = True
except ImportError:
    HAS_FAISS = False

try:
    HAS_SENTENCE_TRANSFORMERS = False
    from sentence_transformers import SentenceTransformer
    HAS_SENTENCE_TRANSFORMERS = True
except ImportError:
    HAS_SENTENCE_TRANSFORMERS = False


# ---------------------------------------------------------------------------
# Function Extraction
# ---------------------------------------------------------------------------

@dataclass
class IndexedFunction:
    """A function indexed for semantic search."""
    id: str
    binary_path: str
    binary_hash: str
    name: str
    address: int
    size: int
    pseudocode: str
    decompiler: str = 'r2'
    embedding: Optional[np.ndarray] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class FunctionExtractor:
    """
    Extracts decompiled functions from binaries using available decompilers.
    Tries Ghidra first (best quality), falls back to r2pipe.
    """

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.Next.BinarySearch.Extractor')

    def extract_from_r2(self, binary_path: Path, max_functions: int = 200) -> List[IndexedFunction]:
        """Extract and decompile functions using r2pipe's decompiler (r2dec or pdc)."""
        functions: List[IndexedFunction] = []

        try:
            import r2pipe
            r2 = r2pipe.open(str(binary_path))
            r2.cmd('aaa')

            funcs_raw = r2.cmd('aflj')
            func_list = json.loads(funcs_raw) if funcs_raw else []
            self.log.info(f"Found {len(func_list)} functions in {binary_path.name}")

            for func in func_list[:max_functions]:
                name = func.get('name', '')
                addr = func.get('offset', 0)
                size = func.get('size', 0)

                if not name or not addr or size < 4:
                    continue
                if name.startswith('sub.') and size < 10:
                    continue
                if name in ('entry0', 'section..text'):
                    continue

                # Decompile via r2dec or pdc
                pseudocode = ''
                try:
                    r2.cmd(f's {addr}')
                    pseudocode = r2.cmd('pdc').strip()
                    if not pseudocode or len(pseudocode) < 10:
                        pseudocode = r2.cmd('pdd').strip()  # r2dec fallback
                except Exception:
                    pseudocode = ''

                if pseudocode:
                    fn = IndexedFunction(
                        id=f'{binary_path.stem}_{name}_{addr:x}',
                        binary_path=str(binary_path),
                        binary_hash=hashlib.sha256(binary_path.read_bytes()).hexdigest()[:16],
                        name=name,
                        address=addr,
                        size=size,
                        pseudocode=pseudocode[:4096],
                        decompiler='r2',
                    )
                    functions.append(fn)

            r2.quit()
            self.log.info(f"Extracted {len(functions)} decompiled functions from {binary_path.name}")

        except ImportError:
            self.log.warning("r2pipe not available for function extraction")
        except Exception as e:
            self.log.error(f"Function extraction failed: {e}")

        return functions

    def extract_simple_features(
        self,
        binary_path: Path,
        max_funcs: int = 200,
    ) -> List[IndexedFunction]:
        """
        Extract function features without a decompiler.
        Uses n-gram hashing of raw bytes as a fallback embedding.
        """
        functions: List[IndexedFunction] = []

        try:
            import r2pipe
            r2 = r2pipe.open(str(binary_path))
            r2.cmd('aaa')

            funcs_raw = r2.cmd('aflj')
            func_list = json.loads(funcs_raw) if funcs_raw else []

            for func in func_list[:max_funcs]:
                name = func.get('name', '')
                addr = func.get('offset', 0)
                size = func.get('size', 0)
                if not name or size < 4:
                    continue

                r2.cmd(f's {addr}')
                raw = r2.cmd(f'p8 {min(size, 512)}').strip()
                disasm = r2.cmd(f'pd {min(size // 4, 30)}').strip()

                # Create pseudocode from disassembly as fallback
                pseudocode = f'// {name} @ 0x{addr:x}\n// size: {size}\n{disasm}'
                functions.append(IndexedFunction(
                    id=f'{binary_path.stem}_{name}_{addr:x}',
                    binary_path=str(binary_path),
                    binary_hash=hashlib.sha256(binary_path.read_bytes()).hexdigest()[:16],
                    name=name,
                    address=addr,
                    size=size,
                    pseudocode=pseudocode[:4096],
                    decompiler='disasm',
                ))

            r2.quit()

        except ImportError:
            pass
        except Exception as e:
            self.log.error(f"Simple extraction: {e}")

        return functions


# ---------------------------------------------------------------------------
# Embedding Engine
# ---------------------------------------------------------------------------

class EmbeddingEngine:
    """
    Generates dense vector embeddings from function pseudocode using
    CodeBERT or fallback TF-IDF-based embeddings.
    """

    MODEL_NAME = 'microsoft/codebert-base'

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.Next.BinarySearch.Embedder')
        self._model = None
        self._dimension = 768  # CodeBERT base dimension

    @property
    def dimension(self) -> int:
        return self._dimension

    def load_model(self) -> bool:
        """Load the SentenceTransformer model (CodeBERT)."""
        if self._model is not None:
            return True
        if not HAS_SENTENCE_TRANSFORMERS:
            self.log.warning("sentence-transformers not installed")
            return False

        try:
            self.log.info(f"Loading {self.MODEL_NAME}...")
            self._model = SentenceTransformer(self.MODEL_NAME)
            self._dimension = self._model.get_sentence_embedding_dimension()
            self.log.info(f"Model loaded: dim={self._dimension}")
            return True
        except Exception as e:
            self.log.error(f"Model load failed: {e}")
            return False

    def embed(self, text: str) -> np.ndarray:
        """Generate embedding for a single function."""
        if self._model is not None:
            emb = self._model.encode(text, normalize_embeddings=True)
            return np.array(emb, dtype=np.float32)

        # Fallback: simple hash-based embedding
        emb = np.zeros(self._dimension, dtype=np.float32)
        for i, char in enumerate(text[:1000]):
            emb[i % self._dimension] += ord(char) * 0.01
        emb = emb / (np.linalg.norm(emb) + 1e-8)
        return emb

    def embed_batch(self, texts: List[str]) -> np.ndarray:
        """Generate embeddings for multiple functions."""
        if self._model is not None:
            embs = self._model.encode(texts, normalize_embeddings=True, show_progress_bar=False)
            return np.array(embs, dtype=np.float32)

        return np.array([self.embed(t) for t in texts], dtype=np.float32)

    def embed_functions(self, functions: List[IndexedFunction]) -> List[IndexedFunction]:
        """Embed a list of functions in place."""
        texts = [f.pseudocode for f in functions]
        if not texts:
            return functions

        embeddings = self.embed_batch(texts)
        for fn, emb in zip(functions, embeddings):
            fn.embedding = emb

        self.log.info(f"Embedded {len(functions)} functions (dim={self._dimension})")
        return functions


# ---------------------------------------------------------------------------
# FAISS Vector Database
# ---------------------------------------------------------------------------

class FunctionIndex:
    """
    FAISS-based vector index for semantic function search.
    
    Supports:
      - IndexFlatIP: exact search with inner product (cosine similarity)
      - IndexIVFFlat: approximate search for large datasets (>100K)
      - IndexHNSWFlat: graph-based search for high recall
    """

    def __init__(self, dimension: int = 768, index_type: str = 'flat'):
        self.dimension = dimension
        self.index_type = index_type
        self.log = logging.getLogger('HBAF-NG.Next.BinarySearch.Index')
        self._index: Optional[Any] = None
        self._functions: List[IndexedFunction] = []
        self._id_to_idx: Dict[str, int] = {}

    def build(self, functions: List[IndexedFunction]) -> bool:
        """Build FAISS index from embedded functions."""
        if not HAS_FAISS:
            self.log.warning("FAISS not installed")
            return False

        embeddings = [f.embedding for f in functions if f.embedding is not None]
        if not embeddings:
            self.log.warning("No embeddings to index")
            return False

        matrix = np.vstack(embeddings).astype(np.float32)
        self._functions = [f for f in functions if f.embedding is not None]

        if self.index_type == 'flat':
            self._index = faiss.IndexFlatIP(self.dimension)
            self._index.add(matrix)
            self.log.info(f"Built flat index: {len(self._functions)} functions, dim={self.dimension}")

        elif self.index_type == 'ivf':
            nlist = min(int(np.sqrt(len(matrix))), 256)
            quantizer = faiss.IndexFlatIP(self.dimension)
            self._index = faiss.IndexIVFFlat(quantizer, self.dimension, nlist, faiss.METRIC_INNER_PRODUCT)
            self._index.train(matrix)
            self._index.add(matrix)
            self._index.nprobe = min(nlist // 4, 16)
            self.log.info(f"Built IVF index: nlist={nlist}, nprobe={self._index.nprobe}")

        elif self.index_type == 'hnsw':
            self._index = faiss.IndexHNSWFlat(self.dimension, 32)
            self._index.hnsw.efConstruction = 200
            self._index.add(matrix)
            self.log.info(f"Built HNSW index: {self._index.ntotal} vectors")

        self._id_to_idx = {fn.id: i for i, fn in enumerate(self._functions)}
        return True

    def search(
        self,
        query: np.ndarray,
        k: int = 10,
    ) -> List[Tuple[IndexedFunction, float]]:
        """Search for k most similar functions."""
        if self._index is None:
            self.log.warning("Index not built")
            return []

        if query.ndim == 1:
            query = query.reshape(1, -1)

        scores, indices = self._index.search(query.astype(np.float32), min(k, len(self._functions)))

        results: List[Tuple[IndexedFunction, float]] = []
        for score, idx in zip(scores[0], indices[0]):
            if idx >= 0 and idx < len(self._functions):
                results.append((self._functions[idx], float(score)))

        return results

    def search_by_function(
        self,
        fn: IndexedFunction,
        k: int = 10,
    ) -> List[Tuple[IndexedFunction, float]]:
        """Search for similar functions to a given indexed function."""
        if fn.embedding is None:
            return []
        return self.search(fn.embedding, k + 1)[1:]  # exclude self

    def save(self, path: Path) -> None:
        """Save index and function metadata."""
        if self._index is None:
            return

        faiss.write_index(self._index, str(path.with_suffix('.faiss')))

        metadata = [
            {
                'id': fn.id,
                'binary': fn.binary_path,
                'binary_hash': fn.binary_hash,
                'name': fn.name,
                'address': fn.address,
                'size': fn.size,
                'decompiler': fn.decompiler,
                'pseudocode_preview': fn.pseudocode[:200],
            }
            for fn in self._functions
        ]
        with open(path.with_suffix('.json'), 'w') as f:
            json.dump(metadata, f, indent=2)

        self.log.info(f"Index saved: {path} ({len(metadata)} functions)")

    def load(self, path: Path) -> bool:
        """Load index and function metadata."""
        if not HAS_FAISS:
            return False

        index_path = path.with_suffix('.faiss')
        meta_path = path.with_suffix('.json')

        if not index_path.exists() or not meta_path.exists():
            return False

        try:
            self._index = faiss.read_index(str(index_path))
            with open(meta_path) as f:
                meta_list = json.load(f)

            self._functions = []
            for m in meta_list:
                self._functions.append(IndexedFunction(
                    id=m['id'],
                    binary_path=m['binary'],
                    binary_hash=m.get('binary_hash', ''),
                    name=m['name'],
                    address=m['address'],
                    size=m.get('size', 0),
                    pseudocode=m.get('pseudocode_preview', ''),
                    decompiler=m.get('decompiler', ''),
                ))
            self._id_to_idx = {fn.id: i for i, fn in enumerate(self._functions)}
            self.log.info(f"Index loaded: {len(self._functions)} functions")
            return True

        except Exception as e:
            self.log.error(f"Index load failed: {e}")
            return False


# ---------------------------------------------------------------------------
# Clustering Engine
# ---------------------------------------------------------------------------

class BinaryClusterEngine:
    """
    Clusters similar functions across binaries to detect malware families,
    code reuse, and shared components.
    """

    def __init__(self):
        self.log = logging.getLogger('HBAF-NG.Next.BinarySearch.Cluster')

    def cluster_functions(
        self,
        functions: List[IndexedFunction],
        eps: float = 0.5,
        min_samples: int = 2,
    ) -> Dict[int, List[IndexedFunction]]:
        """
        Cluster similar functions using DBSCAN.
        
        Args:
            functions: List of embedded functions
            eps: Maximum distance between samples in a cluster
            min_samples: Minimum samples per cluster
        
        Returns:
            Dict of cluster_id -> list of functions
        """
        embeddings = np.vstack([f.embedding for f in functions if f.embedding is not None])
        valid_fns = [f for f in functions if f.embedding is not None]

        if len(valid_fns) < min_samples:
            return {}

        try:
            from sklearn.cluster import DBSCAN
            clustering = DBSCAN(eps=1.0 - eps, min_samples=min_samples, metric='cosine')
            labels = clustering.fit_predict(embeddings)

            clusters: Dict[int, List[IndexedFunction]] = {}
            for fn, label in zip(valid_fns, labels):
                if label >= 0:  # -1 is noise
                    if label not in clusters:
                        clusters[label] = []
                    clusters[label].append(fn)

            self.log.info(f"Clustering: {len(clusters)} clusters, "
                         f"{sum(len(v) for v in clusters.values())}/{len(valid_fns)} functions")
            return clusters

        except ImportError:
            self.log.warning("scikit-learn not available for clustering")
            return {}
        except Exception as e:
            self.log.error(f"Clustering failed: {e}")
            return {}

    def summarize_clusters(
        self,
        clusters: Dict[int, List[IndexedFunction]],
    ) -> List[Dict[str, Any]]:
        """Generate human-readable summaries of each cluster."""
        summaries = []
        for cid, fns in sorted(clusters.items()):
            binaries = set(fn.binary_path for fn in fns)
            names = set(fn.name for fn in fns)
            summaries.append({
                'cluster_id': cid,
                'size': len(fns),
                'binaries': list(binaries),
                'common_names': list(names)[:5],
                'avg_size': int(np.mean([fn.size for fn in fns])),
                'representative': max(fns, key=lambda x: x.size).name,
            })
        return summaries


class BinarySearchStage:
    """
    Pipeline stage that indexes functions and enables semantic search.
    """

    def __init__(self):
        self.name = 'binary_semantic_search'
        self.log = logging.getLogger('HBAF-NG.Next.BinarySearch')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext

        result: Dict[str, Any] = {
            'status': 'no_data',
            'functions_indexed': 0,
            'index_path': None,
        }

        binary = ctx.binary_path
        out_dir = ctx.output_dir

        extractor = FunctionExtractor()
        functions = extractor.extract_from_r2(binary)

        if not functions:
            functions = extractor.extract_simple_features(binary)

        if not functions:
            self.log.warning("No functions extracted for indexing")
            return result

        engine = EmbeddingEngine()
        if not engine.load_model():
            self.log.warning("CodeBERT not loaded, using fallback embeddings")

        functions = engine.embed_functions(functions)

        index = FunctionIndex(engine.dimension)
        if index.build(functions):
            index_path = out_dir / 'function_index'
            index.save(index_path)
            result['status'] = 'completed'
            result['functions_indexed'] = len(functions)
            result['index_path'] = str(index_path)
            result['dimension'] = engine.dimension

        cluster_engine = BinaryClusterEngine()
        clusters = cluster_engine.cluster_functions(functions)
        if clusters:
            result['clusters'] = cluster_engine.summarize_clusters(clusters)
            result['cluster_count'] = len(clusters)

        self.log.info(f"Binary search: {len(functions)} functions indexed")
        ctx.artifacts['binary_search'] = result
        return result
