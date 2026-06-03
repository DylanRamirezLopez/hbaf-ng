"""
Natural Language Report Generator using Large Language Models.
Transforms raw analysis data (static, dynamic, ML, symbolic, VMI) into
professional, readable penetration test reports.

Supports:
  - Local models via llama.cpp / Ollama
  - Cloud APIs: OpenAI GPT-4, Anthropic Claude, Google Gemini
  - Structured prompts from analysis context
  - Custom report templates
  - Markdown, HTML, PDF output
"""

import json
import logging
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger('HBAF-NG.Next.LLM')


@dataclass
class ReportSection:
    title: str
    content: str
    severity: str = 'info'  # 'critical', 'high', 'medium', 'low', 'info'


class LLMReporter:
    """
    Generates natural language reports from analysis context.
    
    Architecture:
      1. Collect all artifacts from AnalysisContext
      2. Build a structured prompt with findings
      3. Send to LLM (local or API)
      4. Parse and format the response
      5. Output to markdown/HTML/PDF
    """

    def __init__(self, provider: str = 'local'):
        self.provider = provider
        self.log = logging.getLogger('HBAF-NG.Next.LLM')

    def build_prompt(self, ctx) -> str:
        """Build a structured prompt from all analysis artifacts."""
        artifacts = ctx.artifacts

        sections = []
        sections.append("# HBAF-NG Analysis Report\n")
        sections.append(f"**Binary**: {ctx.binary_path.name}\n")
        sections.append(f"**Time**: {time.strftime('%Y-%m-%d %H:%M:%S')}\n\n")

        # Static analysis
        pe = artifacts.get('pe_analysis', {})
        if pe:
            sections.append("## 1. Static Analysis\n")
            sections.append(f"- Format: {pe.get('format', 'PE')}\n")
            sections.append(f"- Entry Point: {pe.get('nt_header', {}).get('optional_header', {}).get('entry_point', 'N/A')}\n")
            sections.append(f"- Compile Time: {pe.get('nt_header', {}).get('timestamp', 'N/A')}\n")
            packed = pe.get('sections', [])
            if packed:
                high_entropy = [s for s in packed if s.get('is_packed')]
                if high_entropy:
                    sections.append(f"- **Packed sections detected**: {len(high_entropy)}\n")
                    for s in high_entropy:
                        sections.append(f"  - {s['name']}: entropy={s['entropy']:.2f}\n")
            suspicious = pe.get('suspicious_apis', [])
            if suspicious:
                sections.append(f"- **Suspicious APIs**: {', '.join(suspicious[:10])}\n")

        # Symbolic deobfuscation
        sym = artifacts.get('symbolic', {})
        if sym:
            sections.append("\n## 2. Symbolic Deobfuscation\n")
            ops = sym.get('opaque_predicates', [])
            cffs = sym.get('cff_detections', [])
            sections.append(f"- Functions analyzed: {sym.get('functions_analyzed', 0)}\n")
            sections.append(f"- Opaque predicates resolved: {len(ops)}\n")
            sections.append(f"- CFF detections: {len(cffs)}\n")
            if ops:
                sections.append("- **Opaque predicate example**:\n")
                for op in ops[:3]:
                    sections.append(f"  - @ 0x{op['address']:x}: always {op.get('always_takes')}\n")

        # ML classification
        ml = artifacts.get('ml_classification', {})
        if ml:
            sections.append("\n## 3. ML Behavior Classification\n")
            sections.append(f"- Prediction: {ml.get('prediction', ml.get('classifications', [{}])[0].get('prediction', 'N/A'))}\n")
            sections.append(f"- Confidence: {ml.get('confidence', 0):.2%}\n")

        gnn = artifacts.get('gnn_classification', {})
        if gnn:
            sections.append(f"- GNN Prediction: {gnn.get('prediction', 'N/A')}\n")
            sections.append(f"- GNN Confidence: {gnn.get('confidence', 0):.2%}\n")

        # Dynamic / Injection
        dyn = artifacts.get('dynamic', {})
        if dyn:
            sections.append("\n## 4. Dynamic Analysis\n")
            inj_report = dyn.get('injection_report', {})
            sections.append(f"- Injection status: {inj_report.get('status', 'N/A')}\n")
            sections.append(f"- Events: {inj_report.get('events_count', 0)}\n")
            sections.append(f"- Unique APIs: {inj_report.get('unique_apis', [])}\n")

        # OEP
        oep = artifacts.get('oep_finder', {})
        if oep:
            sections.append("\n## 5. Original Entry Point\n")
            sections.append(f"- Top candidate: {oep.get('top_candidate', 'N/A')}\n")
            for c in oep.get('candidates', [])[:3]:
                sections.append(f"  - 0x{c['address']}: score={c['score']}\n")

        # IAT rebuild
        iat = artifacts.get('iat_rebuild', {})
        if iat:
            sections.append("\n## 6. IAT Reconstruction\n")
            sections.append(f"- Imports resolved: {iat.get('imports_resolved', 0)}\n")
            sections.append(f"- Unresolved: {iat.get('imports_unresolved', 0)}\n")
            if iat.get('output_pe'):
                sections.append(f"- Reconstructed PE: {iat['output_pe']}\n")

        # Threat Intel
        ti = artifacts.get('threat_intel', {})
        if ti:
            sections.append("\n## 7. Threat Intelligence\n")
            sections.append(f"- Total IoCs: {ti.get('total_iocs', 0)}\n")
            sections.append(f"- Malicious: {len(ti.get('malicious_iocs', []))}\n")
            sections.append(f"- Suspicious: {len(ti.get('suspicious_iocs', []))}\n")

        # Evidence Chain
        ev = artifacts.get('evidence_chain', {})
        if ev:
            sections.append("\n## 8. Evidence Chain\n")
            sections.append(f"- Merkle Root: {ev.get('merkle_root', 'N/A')[:16]}...\n")
            sections.append(f"- Artifacts: {ev.get('artifacts_count', 0)}\n")
            sections.append(f"- Integrity: {'PASS' if ev.get('integrity_verified') else 'FAIL'}\n")

        sections.append("\n## 9. Risk Assessment & Recommendations\n")
        sections.append("Please analyze the above findings and provide:\n")
        sections.append("1. **Risk Level**: Critical / High / Medium / Low\n")
        sections.append("2. **Key Findings**: Top 3 most important findings\n")
        sections.append("3. **Malware Classification**: Type, family if identifiable\n")
        sections.append("4. **IoCs Summary**: List all indicators with context\n")
        sections.append("5. **Remediation Steps**: What to do about this binary\n")
        sections.append("6. **Technical Deep Dive**: Analysis of obfuscation techniques\n")

        return ''.join(sections)

    async def generate(
        self,
        ctx,
        output_path: Optional[Path] = None,
        model: str = 'gpt-4',
    ) -> str:
        """Generate a natural language report."""
        prompt = self.build_prompt(ctx)
        report = ""

        try:
            if self.provider == 'openai':
                report = await self._query_openai(prompt, model)
            elif self.provider == 'local':
                report = self._query_local_ollama(prompt, model)
            else:
                report = self._generate_fallback(prompt)
        except Exception as e:
            self.log.error(f"LLM report generation failed: {e}")
            report = self._generate_fallback(prompt)

        if output_path:
            output_path.write_text(report)
            self.log.info(f"Report written: {output_path}")

        return report

    async def _query_openai(self, prompt: str, model: str) -> str:
        """Query OpenAI API."""
        try:
            import openai
            client = openai.AsyncOpenAI(api_key=os.getenv('OPENAI_API_KEY'))
            resp = await client.chat.completions.create(
                model=model,
                messages=[
                    {
                        'role': 'system',
                        'content': (
                            'You are a senior malware analyst and reverse engineer. '
                            'Generate a professional penetration test report based on '
                            'the analysis data provided. Be technical, precise, and '
                            'actionable. Use markdown formatting.'
                        ),
                    },
                    {'role': 'user', 'content': prompt},
                ],
                temperature=0.2,
                max_tokens=4096,
            )
            return resp.choices[0].message.content or prompt
        except ImportError:
            self.log.warning("openai not installed")
            return self._generate_fallback(prompt)
        except Exception as e:
            self.log.error(f"OpenAI query failed: {e}")
            return self._generate_fallback(prompt)

    def _query_local_ollama(self, prompt: str, model: str) -> str:
        """Query local Ollama instance."""
        try:
            import requests
            resp = requests.post(
                'http://localhost:11434/api/generate',
                json={
                    'model': model or 'llama3',
                    'prompt': f'You are a malware analyst. Generate a concise report:\n\n{prompt}',
                    'stream': False,
                },
                timeout=120,
            )
            if resp.status_code == 200:
                return resp.json().get('response', prompt)
        except Exception as e:
            self.log.warning(f"Ollama query failed: {e}")
        return self._generate_fallback(prompt)

    def _generate_fallback(self, prompt: str) -> str:
        """Generate a deterministic report without LLM."""
        lines = []
        lines.append("# HBAF-NG Analysis Report (Auto-Generated)\n")
        lines.append("*Note: LLM was unavailable. This is a structured summary.*\n")
        lines.append("---\n")

        in_section = False
        for line in prompt.split('\n'):
            if line.startswith('##'):
                in_section = True
            if in_section and line.strip():
                if not line.startswith('Please analyze'):
                    lines.append(line + '\n')

        return ''.join(lines)


class LLMReportStage:
    """Pipeline stage for LLM report generation."""

    def __init__(self, provider: str = 'local', model: str = 'gpt-4'):
        self.name = 'llm_report'
        self.provider = provider
        self.model = model
        self.log = logging.getLogger('HBAF-NG.Next.LLM')

    async def execute(self, ctx) -> Dict[str, Any]:
        from ..core.orchestrator import AnalysisContext

        reporter = LLMReporter(self.provider)
        output_path = ctx.output_dir / 'report.md'

        try:
            report_text = await reporter.generate(ctx, output_path, self.model)
            result = {
                'report_path': str(output_path),
                'provider': self.provider,
                'model': self.model,
                'length': len(report_text),
            }
            self.log.info(f"LLM report generated: {output_path} ({len(report_text)} chars)")
        except Exception as e:
            self.log.error(f"LLM report failed: {e}")
            result = {'error': str(e)}

        ctx.artifacts['llm_report'] = result
        return result
