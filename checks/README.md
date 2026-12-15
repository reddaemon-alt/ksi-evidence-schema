# checks/

One YAML file per KSI. Each file is the check definition: what to query, how often, the rule that decides true / false / null, and the wording of the result. `schema.json` is the JSON Schema those files must satisfy.

## Who owns what

| Part | Owner | Why |
|---|---|---|
| `evaluate.pass_when`, `evaluate.null_when`, `evaluate.parameters`, `rationale` | Compliance | Deciding what counts as "met" is a FedRAMP interpretation. Changing it is a reviewed change to this file, not a code change. |
| The collector that runs `source.query` against the real system | Engineering | Only the team that runs the system knows how to authenticate to it, page through it, and handle its errors. |

Engineering does not edit the rule. Compliance does not write the API client. The check file is the contract between them.

## Collector contract

- Emit exactly one record per check per `collect.interval`. Every record must validate against `../schema/ksi-evidence.schema.json`.
- Set `next_collection_due` to `collected_at` plus `collect.interval`.
- When collection fails for any reason (error, timeout after `collect.timeout`, unexpected response shape, or any case listed in `null_when`), still emit the record, with `result: null` and the `null` rationale template filled with `{failure_reason}`. A missing record is never acceptable; a null record is the finding.
- Fill the `pass` or `fail` template with the placeholders listed at the top of each check file. Do not write free-form rationale.
- Treat a response missing a section the check extracts from as "not the expected shape" (null), never as an empty list. An empty list can read as false, or worse, as a pass.
- Keep the raw response in the evidence store and put its URI and SHA-256 on the record. `collect()` takes a `store` function for this; if storing fails, the result is null.

`../collector.py` is a reference implementation of this contract.

## Validate

```bash
python validate.py --checks
```

## Test

Every check has a scenario file, `../tests/cases/<check>.yaml`. Each scenario is a response the source system could return and the result the check must give for it:

```yaml
- name: plan evaluated only after it was applied
  why: Clause (2). Testing after the change landed is not testing before it.
  expect: false
  rationale_contains: "without a prior evaluation of their plan"
  response: { ... }          # or fetch_error: "<message>" for a collection failure
```

Cover at least: one true case, one false case per clause of `pass_when`, one null case per condition in `null_when`, a response missing a section, and a fetch error. `python -m pytest` runs them all and fails if a check has no scenario file.

Samples are generated, not written: `../samples/inputs/<sample>.json` holds the recorded response and `collected_at`, and `python tools/samples.py --write` produces `../samples/<sample>.json` from it. CI fails if a sample no longer matches what its input produces.
