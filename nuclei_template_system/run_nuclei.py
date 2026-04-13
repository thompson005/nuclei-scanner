"""Batch nuclei invocation using phase list files (newline-separated template paths)."""

from __future__ import annotations

import argparse
import logging
import subprocess
import sys
from pathlib import Path

logger = logging.getLogger(__name__)

PHASE_RATE_LIMITS = {
    1: ("200", "50"),
    2: ("150", "40"),
    3: ("100", "30"),
}


def load_template_paths(list_file: Path) -> list[str]:
    lines = list_file.read_text(encoding="utf-8").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


def build_nuclei_cmd(
    template_paths: list[str],
    targets_file: Path | None,
    rate_limit: str,
    concurrency: str,
    extra_args: list[str],
) -> list[str]:
    cmd = ["nuclei"]
    for p in template_paths:
        cmd.extend(["-t", p])
    if targets_file is not None:
        cmd.extend(["-l", str(targets_file)])
    cmd.extend(["-rl", rate_limit, "-c", concurrency])
    cmd.extend(extra_args)
    return cmd


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run nuclei with phase template list files.")
    parser.add_argument("--phase", type=int, choices=(1, 2, 3), required=True)
    parser.add_argument(
        "--list-file",
        type=Path,
        help="Override phase list file (default: output_dir/phase{N}.txt)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("output"),
        help="Directory containing phase1.txt, phase2.txt, phase3.txt",
    )
    parser.add_argument("--targets", "-l", type=Path, help="targets.txt for nuclei -l")
    parser.add_argument("--dry-run", action="store_true", help="Print command only")
    parser.add_argument("extra", nargs=argparse.REMAINDER, help="Extra nuclei args after --")
    args = parser.parse_args(argv)

    list_file = args.list_file or (args.output_dir / f"phase{args.phase}.txt")
    if not list_file.is_file():
        logger.error("List file not found: %s", list_file)
        return 2

    paths = load_template_paths(list_file)
    if not paths:
        logger.error("No template paths in %s", list_file)
        return 2

    rl, conc = PHASE_RATE_LIMITS[args.phase]
    extra = args.extra
    if extra and extra[0] == "--":
        extra = extra[1:]

    cmd = build_nuclei_cmd(paths, args.targets, rl, conc, extra)
    if args.dry_run:
        print(subprocess.list2cmdline(cmd))
        return 0

    logger.info("Running nuclei with %d template paths", len(paths))
    try:
        return subprocess.call(cmd)
    except FileNotFoundError:
        logger.error("nuclei executable not found in PATH")
        return 127


if __name__ == "__main__":
    raise SystemExit(main())
