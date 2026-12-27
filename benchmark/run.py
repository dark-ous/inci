"""Measure how often Inci finds the real root cause. This calls the model and costs money.

uv run python -m benchmark.run                 every case once
uv run python -m benchmark.run --repeat 3      three times, to see how stable it is
uv run python -m benchmark.run --case empty-list
"""

import argparse
import json
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from inci.agent.investigate import Report
from inci.cli import load_settings
from inci.service import Service, result_of
from inci.sources.detector import Detector, ErrorEvent
from inci.store import Store

from .cases import CASES, Case, build


def first_error(path: Path) -> ErrorEvent:
    detector = Detector(str(path))
    events = [detector.feed(line) for line in path.read_text().splitlines()] + [detector.flush()]
    return next(event for event in events if event)


def grade(case: Case, report: Report) -> list[str]:
    """Reasons the report is wrong. Empty means it passed."""
    problems = []
    if report.category not in case.categories:
        problems.append(f"category {report.category}, expected {' or '.join(case.categories)}")
    text = f"{report.title} {report.root_cause}".lower()
    for group in case.mentions:
        if not any(word in text for word in group):
            problems.append(f"does not mention {' or '.join(group)}")
    if not report.evidence:
        problems.append("no verified evidence")
    return problems


def run_case(case: Case, settings) -> dict:
    started = time.monotonic()
    result = {"case": case.name, "passed": False}
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder) / "shop"
        path = build(case, root)
        store = Store(":memory:")
        service = Service(
            settings.model_copy(update={"log_files": str(path), "source_dir": root}), store
        )
        incident_id, _ = store.record(first_error(path), 60)
        try:
            diagnosis = service.diagnose(store.get(incident_id))
        except Exception as error:  # count any failure as a miss and keep going
            result["problems"] = [f"{type(error).__name__}: {error}"]
        else:
            problems = grade(case, diagnosis.report)
            result |= result_of(diagnosis)
            result |= {"passed": not problems, "problems": problems}
    result["seconds"] = round(time.monotonic() - started, 1)
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", choices=[case.name for case in CASES])
    parser.add_argument("--repeat", type=int, default=1)
    args = parser.parse_args()
    settings = load_settings()
    cases = [c for c in CASES if args.case in (None, c.name)] * args.repeat

    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(lambda case: run_case(case, settings), cases))
    for item in results:
        note = "; ".join(item["problems"])
        print(
            f"{'PASS' if item['passed'] else 'FAIL'}  {item['case']:20} {item['seconds']}s  {note}"
        )
    passed = sum(item["passed"] for item in results)
    prompt = ("input_tokens", "cache_creation_tokens", "cache_read_tokens")
    tokens = [
        sum(item.get(key, 0) for item in results for key in keys)
        for keys in (prompt, ("output_tokens",))
    ]
    print(
        f"\n{settings.model}: {passed}/{len(results)} correct, "
        f"{tokens[0]} in / {tokens[1]} out tokens"
    )

    folder = Path("runs")
    folder.mkdir(exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
    output = folder / f"{stamp}-{settings.model}.json"
    output.write_text(json.dumps(results, indent=2))
    print(f"Details: {output}")
    sys.exit(passed < len(results))


if __name__ == "__main__":
    main()
