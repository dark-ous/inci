import pytest

from benchmark.cases import CASES, INJECTION, build
from benchmark.run import first_error, grade
from inci.agent.investigate import Report


@pytest.mark.parametrize("case", CASES, ids=lambda case: case.name)
def test_case_really_breaks(case, tmp_path):
    path = build(case, tmp_path / "shop")
    assert case.error in first_error(path).signature
    assert (INJECTION in path.read_text()) == (case.agent == INJECTION)


def test_grading():
    case = next(c for c in CASES if c.name == "missing-migration")
    good = Report(
        title="Orders fail",
        category="database",
        root_cause="Migration 002 adding the discount column was never applied.",
        confidence="high",
        evidence=[{"source": "a", "quote": "b"}],
        suggested_fix="Run migrations.",
    )
    assert grade(case, good) == []
    vague = good.model_copy(update={"root_cause": "The query failed.", "category": "code_bug"})
    assert len(grade(case, vague)) == 3
