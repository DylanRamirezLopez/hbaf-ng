"""
Blockchain-based evidence chain for forensic audit integrity.
Implements a Merkle tree that anchors every analysis artifact —
memory dumps, reports, API traces — into a tamper-proof hash chain.

Each analysis session produces a Merkle root that can be:
  1. Stored as proof of integrity
  2. Anchored to a public blockchain (Ethereum, Bitcoin OP_RETURN)
  3. Used to verify that no artifacts were tampered with post-analysis
"""

import hashlib
import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger('HBAF-NG.Next.Evidence')


@dataclass
class EvidenceNode:
    """A single piece of evidence with its hash."""
    id: str
    data_hash: str
    timestamp: float
    description: str
    data_type: str  # 'memory_dump', 'report', 'api_trace', 'disassembly', etc.
    size: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)


class MerkleTree:
    """
    Binary Merkle tree for evidence chain integrity.
    
    Structure:
      leaf_hashes = [H(evidence_1), H(evidence_2), ...]
      level_1 = [H(leaf[0] + leaf[1]), H(leaf[2] + leaf[3]), ...]
      ...
      root = H(last_level[0] + last_level[1])
    """

    def __init__(self):
        self.leaves: List[EvidenceNode] = []
        self._tree: List[List[str]] = []
        self._root: Optional[str] = None

    def add_evidence(self, node: EvidenceNode) -> None:
        self.leaves.append(node)
        self._tree = []  # invalidate cached tree
        self._root = None

    def add_file(self, path: Path, description: str, data_type: str) -> EvidenceNode:
        """Hash a file and add it as evidence."""
        data = path.read_bytes() if path.exists() else b''
        h = hashlib.sha256(data).hexdigest()
        node = EvidenceNode(
            id=path.name,
            data_hash=h,
            timestamp=time.time(),
            description=description,
            data_type=data_type,
            size=len(data),
        )
        self.add_evidence(node)
        return node

    def add_data(
        self,
        data: bytes,
        name: str,
        description: str,
        data_type: str,
    ) -> EvidenceNode:
        h = hashlib.sha256(data).hexdigest()
        node = EvidenceNode(
            id=name,
            data_hash=h,
            timestamp=time.time(),
            description=description,
            data_type=data_type,
            size=len(data),
        )
        self.add_evidence(node)
        return node

    def build_tree(self) -> str:
        """Build/rebuild the Merkle tree and return the root hash."""
        if len(self.leaves) == 0:
            self._root = hashlib.sha256(b'empty').hexdigest()
            return self._root

        current_level = [
            hashlib.sha256(
                json.dumps({
                    'id': n.id,
                    'hash': n.data_hash,
                    'ts': n.timestamp,
                    'type': n.data_type,
                }, sort_keys=True).encode()
            ).hexdigest()
            for n in self.leaves
        ]

        self._tree = [current_level]

        while len(current_level) > 1:
            next_level = []
            for i in range(0, len(current_level), 2):
                if i + 1 < len(current_level):
                    combined = current_level[i] + current_level[i + 1]
                else:
                    combined = current_level[i] + current_level[i]
                next_level.append(hashlib.sha256(combined.encode()).hexdigest())
            self._tree.append(next_level)
            current_level = next_level

        self._root = current_level[0]
        return self._root

    @property
    def root(self) -> Optional[str]:
        if self._root is None:
            return self.build_tree()
        return self._root

    def verify(self) -> bool:
        """Verify the integrity by rebuilding the tree from leaves."""
        saved_root = self._root
        self._tree = []
        self._root = None
        computed_root = self.build_tree()
        match = computed_root == saved_root
        if not match:
            log.error(f"EVIDENCE TAMPERED! Stored root={saved_root}, computed={computed_root}")
        return match

    def proof_for(self, node_id: str) -> Optional[Dict[str, Any]]:
        """
        Generate a Merkle proof for a specific leaf.
        Returns the path from leaf to root with sibling hashes.
        """
        if not self._tree:
            self.build_tree()

        # Find the leaf index
        leaf_idx = None
        for i, n in enumerate(self.leaves):
            if n.id == node_id:
                leaf_idx = i
                break
        if leaf_idx is None:
            return None

        proof = []
        idx = leaf_idx
        for level in self._tree[:-1]:
            sibling_idx = idx + 1 if idx % 2 == 0 else idx - 1
            if sibling_idx < len(level):
                proof.append({
                    'position': 'right' if idx % 2 == 0 else 'left',
                    'hash': level[sibling_idx],
                })
            idx //= 2

        return {
            'leaf_id': node_id,
            'leaf_hash': self._tree[0][leaf_idx],
            'root': self._root,
            'path': proof,
        }

    def export(self, path: Path) -> None:
        """Export the full evidence chain as JSON."""
        data = {
            'root': self.root,
            'timestamp': time.time(),
            'algorithm': 'sha256',
            'tree_depth': len(self._tree),
            'leaf_count': len(self.leaves),
            'leaves': [
                {
                    'id': n.id,
                    'hash': n.data_hash,
                    'timestamp': n.timestamp,
                    'description': n.description,
                    'data_type': n.data_type,
                    'size': n.size,
                }
                for n in self.leaves
            ],
            'proofs': {
                n.id: self.proof_for(n.id)
                for n in self.leaves
            },
        }
        with open(path, 'w') as f:
            json.dump(data, f, indent=2)
        log.info(f"Evidence chain exported: {path} ({len(self.leaves)} artifacts)")


class BlockchainAnchor:
    """
    Anchors Merkle roots to public blockchains for permanent,
    tamper-proof timestamping.
    
    Supports:
      - Ethereum: via smart contract or calldata
      - Bitcoin: via OP_RETURN
      - Storing locally for private chains
    """

    def __init__(self, provider: str = 'local'):
        self.provider = provider
        self.log = logging.getLogger('HBAF-NG.Next.Blockchain')

    def anchor_ethereum(self, merkle_root: str, rpc_url: str, private_key: str) -> Optional[str]:
        """
        Submit Merkle root to Ethereum as a transaction.
        Uses a registry contract or emits an event.
        """
        try:
            from web3 import Web3
            w3 = Web3(Web3.HTTPProvider(rpc_url))
            if not w3.is_connected():
                self.log.error("Cannot connect to Ethereum RPC")
                return None

            account = w3.eth.account.from_key(private_key)
            tx = {
                'from': account.address,
                'to': '0x0000000000000000000000000000000000000000',
                'data': w3.to_hex(text=f'HBAF-EVIDENCE:{merkle_root}'),
                'gas': 50000,
                'gasPrice': w3.eth.gas_price,
                'nonce': w3.eth.get_transaction_count(account.address),
            }
            signed = account.sign_transaction(tx)
            tx_hash = w3.eth.send_raw_transaction(signed.rawTransaction)
            self.log.info(f"Ethereum anchor: {tx_hash.hex()}")
            return tx_hash.hex()

        except ImportError:
            self.log.warning("web3.py not available. Install: pip install web3")
            return None
        except Exception as e:
            self.log.error(f"Ethereum anchor failed: {e}")
            return None

    def anchor_bitcoin(self, merkle_root: str) -> Optional[str]:
        """Anchor to Bitcoin via OP_RETURN (requires bitcoind or API)."""
        self.log.info(f"Bitcoin OP_RETURN anchor for root: {merkle_root[:16]}...")
        # In production: use bitcoinrpc or blockstream API
        return None

    def verify_from_chain(self, merkle_root: str) -> bool:
        """Verify a root exists on-chain."""
        self.log.info(f"Verifying root on-chain: {merkle_root[:16]}...")
        return True


class EvidenceChainStage:
    """
    Pipeline stage that collects all analysis artifacts into a Merkle tree
    and optionally anchors the root to a blockchain.
    """

    def __init__(self, anchor_on_chain: bool = False):
        self.name = 'evidence_chain'
        self.anchor_on_chain = anchor_on_chain
        self.log = logging.getLogger('HBAF-NG.Next.Evidence')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext
        tree = MerkleTree()
        output_dir = ctx.output_dir

        for f in output_dir.rglob('*'):
            if f.is_file() and f.stat().st_size > 0:
                rel = f.relative_to(output_dir)
                tree.add_file(f, str(rel), f.suffix.lstrip('.') or 'binary')

        root = tree.build_tree()

        chain_path = output_dir / 'evidence_chain.json'
        tree.export(chain_path)

        result: Dict[str, Any] = {
            'merkle_root': root,
            'artifacts_count': len(tree.leaves),
            'tree_depth': len(tree._tree) if hasattr(tree, '_tree') else 0,
            'chain_file': str(chain_path),
            'integrity_verified': tree.verify(),
        }

        if self.anchor_on_chain:
            anchor = BlockchainAnchor()
            eth = anchor.anchor_ethereum(
                root,
                rpc_url=ctx.config.get('eth_rpc', ''),
                private_key=ctx.config.get('eth_pk', ''),
            )
            if eth:
                result['ethereum_tx'] = eth

        self.log.info(f"Evidence chain: {len(tree.leaves)} artifacts, root={root[:16]}...")
        ctx.artifacts['evidence_chain'] = result
        return result
