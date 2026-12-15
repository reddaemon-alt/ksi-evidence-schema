"""Tests that keep the checks, samples, and README honest.

Run:  python -m pytest

- Every scenario in tests/cases/<check>.yaml gives its expected result and
  rationale, and the record it produces is schema-valid.
- Every check in checks/ has a scenario file.
- Every sample in samples/ is regenerated from samples/inputs/ and matches
  byte for byte (same as python tools/samples.py --check).
- The sample output shown in README.md matches what validate.py prints.
"""

import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import samples  # noqa: E402
from validate import load_schema  # noqa: E402

CASES_DIR = ROOT / "tests" / "cases"
RESULT_NAMES = {True: "true", False: "false", None: "null"}


def load_cases():
    params = []
    for path in sorted(CASES_DIR.glob("*.yaml")):
        spec = yaml.safe_load(path.read_text())
        for case in spec["cases"]:
            params.append(pytest.param(path, spec, case, id=f"{path.stem}: {case['name']}"))
    return params


@pytest.mark.parametrize("path, spec, case", load_cases())
def test_case(path, spec, case):
    assert Path(spec["check"]).stem == path.stem, f"{path.name} must test checks/{path.stem}.yaml"
    assert ("response" in case) != ("fetch_error" in case), "give exactly one of response or fetch_error"

    record = samples.run(samples.load_check(spec["check"]), case, spec["collected_at"])

    assert record["result"] is case["expect"], (
        f"expected {RESULT_NAMES[case['expect']]}, got {RESULT_NAMES[record['result']]}: {record['rationale']}"
    )
    assert case["rationale_contains"] in record["rationale"]
    errors = [e.message for e in load_schema().iter_errors(record)]
    assert not errors, errors


def test_every_check_has_cases():
    checks = {p.stem for p in (ROOT / "checks").glob("ksi-*.yaml")}
    cases = {p.stem for p in CASES_DIR.glob("*.yaml")}
    assert not checks - cases, f"checks without tests/cases: {sorted(checks - cases)}"
    assert not cases - checks, f"tests/cases without a check: {sorted(cases - checks)}"


def test_every_sample_has_input():
    sample_names = {p.name for p in samples.SAMPLES_DIR.glob("*.json")}
    input_names = {p.name for p in samples.INPUTS_DIR.glob("*.json")}
    assert sample_names == input_names, (
        f"samples without input: {sorted(sample_names - input_names)}; "
        f"inputs without sample: {sorted(input_names - sample_names)}"
    )


@pytest.mark.parametrize("input_path", sorted(samples.INPUTS_DIR.glob("*.json")), ids=lambda p: p.name)
def test_sample_matches_input(input_path):
    sample_path, expected = samples.build(input_path)
    assert sample_path.exists(), f"{sample_path.name} is missing; run python tools/samples.py --write"
    assert sample_path.read_text() == expected, (
        f"{sample_path.name} differs from what its input produces; run python tools/samples.py --write and review the diff"
    )


def test_readme_output_matches_validate():
    readme = (ROOT / "README.md").read_text()
    block = re.search(r"Output:\n\n```\n(.*?)```", readme, re.S)
    assert block, "README.md has no Output: code block"
    shown = block.group(1).rstrip("\n").splitlines()

    actual = subprocess.run(
        [sys.executable, "validate.py"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.rstrip("\n").splitlines()

    assert len(shown) == len(actual), "README output has a different number of lines than validate.py prints"
    for want, got in zip(shown, actual):
        # README truncates long rationales with " ..."; the shown prefix must still match.
        if want.endswith(" ..."):
            assert got.startswith(want[:-4]), f"README line no longer matches:\n  README: {want}\n  actual: {got}"
        else:
            assert got == want, f"README line no longer matches:\n  README: {want}\n  actual: {got}"
