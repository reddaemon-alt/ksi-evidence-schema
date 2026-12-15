"""Regenerate samples/*.json from the recorded inputs in samples/inputs/.

Every sample record is produced by running its check through collector.py
against a committed input, never written by hand. That makes each sample
reproducible and its artifact_sha256 verifiable: hash the input's response
the way collector.py does and you get the same value.

An input file has the same name as the sample it produces:

    {
      "check": "checks/ksi-mla-evc.yaml",
      "collected_at": "2026-11-01T06:00:00Z",
      "response": { ... what the source system returned ... }
    }

Use "fetch_error": "<message>" instead of "response" to record a collection
failure; the sample is then a null record with that message as its reason.

Usage:
    python tools/samples.py --check   # exit 1 if any sample differs from its input (CI)
    python tools/samples.py --write   # rewrite samples from inputs
"""

import argparse
import copy
import difflib
import json
import sys
from datetime import datetime
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import collector  # noqa: E402
from sync_ksi import controls_block  # noqa: E402

SAMPLES_DIR = ROOT / "samples"
INPUTS_DIR = SAMPLES_DIR / "inputs"


def load_check(path):
    with (ROOT / path).open() as f:
        return yaml.safe_load(f)


def parse_time(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def example_store(check, artifact_bytes, sha256, now):
    """Stand-in evidence store: a deterministic URI per KSI and collection time."""
    short = check["ksi_id"].lower().removeprefix("ksi-")
    return f"https://evidence.example.internal/ksi/{short}/{now:%Y-%m-%dT%H%MZ}.json"


def run(check, fixture, collected_at):
    """Run check against a recorded response (or recorded fetch error)."""

    def fetch(source, timeout_seconds):
        if "fetch_error" in fixture:
            raise collector.CollectionError(fixture["fetch_error"])
        return copy.deepcopy(fixture["response"])

    return collector.collect(check, fetch, now=parse_time(collected_at), store=example_store)


def render(record):
    """Serialize a record in the repo's style: 2-space JSON, compact controls list."""
    text = json.dumps(record, indent=2, ensure_ascii=False)
    full = json.dumps(record["related_800_53_controls"], indent=4)
    full = '  "related_800_53_controls": ' + full.replace("\n]", "\n  ]")
    compact = controls_block('"related_800_53_controls"', record["related_800_53_controls"], 2)
    if full not in text:
        raise RuntimeError("could not locate related_800_53_controls in rendered record")
    return text.replace(full, compact) + "\n"


def build(input_path):
    """Return (sample_path, expected_text) for one input file."""
    with input_path.open() as f:
        fixture = json.load(f)
    record = run(load_check(fixture["check"]), fixture, fixture["collected_at"])
    return SAMPLES_DIR / input_path.name, render(record)


def main():
    parser = argparse.ArgumentParser(description="Regenerate samples from recorded inputs.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="exit 1 if any sample differs from its input")
    mode.add_argument("--write", action="store_true", help="rewrite samples from inputs")
    args = parser.parse_args()

    inputs = sorted(INPUTS_DIR.glob("*.json"))
    samples = sorted(p.name for p in SAMPLES_DIR.glob("*.json"))
    orphans = sorted(set(samples) - {p.name for p in inputs})

    stale = 0
    for input_path in inputs:
        sample_path, expected = build(input_path)
        actual = sample_path.read_text() if sample_path.exists() else ""
        if actual == expected:
            continue
        stale += 1
        rel = sample_path.relative_to(ROOT)
        if args.write:
            sample_path.write_text(expected)
            print(f"wrote {rel}")
        else:
            print(f"{rel} does not match its input:")
            sys.stdout.writelines(
                difflib.unified_diff(actual.splitlines(True), expected.splitlines(True), "committed", "generated")
            )

    for name in orphans:
        print(f"error: samples/{name} has no input in samples/inputs/", file=sys.stderr)

    print(f"{len(inputs)} inputs, {stale} sample(s) {'rewritten' if args.write else 'out of date'}, {len(orphans)} without input")
    if orphans or (args.check and stale):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
