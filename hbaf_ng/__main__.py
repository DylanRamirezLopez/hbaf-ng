"""Entry point for hbaf_ng. Usage: python -m hbaf_ng [options] <binary>"""

import argparse
import asyncio
import sys
from pathlib import Path

from .config import HBAFConfig, LogLevel
from .core.orchestrator import Orchestrator


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description='HBAF Next-Gen - Hybrid Binary Analysis Framework v2',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python -m hbaf_ng target.exe -f                    # Full next-gen analysis
  python -m hbaf_ng target.exe --symbolic             # Symbolic deobfuscation only
  python -m hbaf_ng target.exe --ml                   # ML behavior classification
  python -m hbaf_ng target.exe --vmi                  # VMI-based Ring -1 analysis
  python -m hbaf_ng target.exe --rebuild-iat          # Rebuild IAT on dumped bin
  python -m hbaf_ng target.exe -j 8                   # 8 concurrent analysis jobs
        """,
    )
    p.add_argument('binary', type=str, help='Target PE binary or dump')
    p.add_argument('-f', '--full', action='store_true', help='Full analysis pipeline')
    p.add_argument('--symbolic', action='store_true', help='Symbolic deobfuscation')
    p.add_argument('--ml', action='store_true', help='ML behavior classification')
    p.add_argument('--vmi', action='store_true', help='VMI-based analysis')
    p.add_argument('--rebuild-iat', action='store_true', help='Rebuild IAT on dump')
    p.add_argument('--static', action='store_true', help='Enhanced static analysis')
    p.add_argument('-j', '--jobs', type=int, default=4, help='Max concurrent jobs')
    p.add_argument('-t', '--timeout', type=int, default=60, help='Dynamic timeout (s)')
    p.add_argument('-o', '--output', type=str, help='Output directory')
    p.add_argument('-v', '--verbose', action='store_true', help='Verbose logging')
    return p


async def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    binary = Path(args.binary)
    if not binary.exists():
        print(f"[FATAL] Binary not found: {binary}")
        sys.exit(1)

    cfg = HBAFConfig.default(str(binary))
    cfg.max_concurrent_jobs = args.jobs
    cfg.dynamic.timeout = args.timeout
    cfg.log_level = LogLevel.DEBUG if args.verbose else LogLevel.INFO
    if args.output:
        cfg.output.directory = Path(args.output)

    if not any([args.full, args.symbolic, args.ml, args.vmi, args.rebuild_iat, args.static]):
        args.full = True

    orchestrator = Orchestrator(cfg)
    report = await orchestrator.run_pipeline(
        symbolic=args.full or args.symbolic,
        ml=args.full or args.ml,
        vmi=args.full or args.vmi,
        rebuild_iat=args.full or args.rebuild_iat,
        static=args.full or args.static,
    )

    print(f"\n[SUCCESS] Analysis complete. Report: {cfg.output.directory / 'report.json'}")
    print(f"[SUMMARY] {report.summary()}")


if __name__ == '__main__':
    asyncio.run(main())
