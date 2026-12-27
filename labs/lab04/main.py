"""CLI entry point for Lab 04 NVD CVE analyzer."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")


def load_response(path: Path) -> Any:
    """Load an NVD JSON response from a UTF-8 file."""
    try:
        content = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Не вдалося прочитати файл: {path}.") from exc

    try:
        return json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError("Локальний файл не є коректним JSON.") from exc


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Аналізатор записів CVE з NVD API 2.0."
    )
    parser.add_argument(
        "--cve",
        required=True,
        help="Ідентифікатор CVE у форматі CVE-YYYY-NNNN.",
    )
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="Шлях до локального JSON-файла відповіді NVD (офлайн-режим).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse arguments, fetch or load data, analyze, and print JSON report."""
    try:
        variant = analysis.validate_variant(VARIANT_NUMBER)
    except ValueError as exc:
        print(f"Помилка варіанта: {exc}", file=sys.stderr)
        return 2

    parser = _build_parser()
    args = parser.parse_args(argv)

    if not CVE_PATTERN.fullmatch(args.cve):
        print(
            "Помилка аргументу --cve: очікується формат CVE-YYYY-NNNN (мінімум 4 цифри).",
            file=sys.stderr,
        )
        return 2

    try:
        if args.input is not None:
            payload = load_response(args.input)
        else:
            payload = api_client.fetch_response(args.cve)
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, variant)
    except (api_client.NvdClientError, ValueError) as exc:
        print(f"Помилка: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
