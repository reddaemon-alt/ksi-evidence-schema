#!/usr/bin/env python3
"""Reference collector: turn one check definition into one KSI evidence record.

Usage:
    python collector.py checks/ksi-iam-apm.yaml

Loads the check, calls the fetch function registered for its source system,
evaluates pass_when, renders the matching rationale template, and writes one
record to stdout. Any failure to fetch or evaluate produces result null with
the null rationale; a missing record is never an outcome.

The only fetch functions shipped here are fakes for the identity provider,
the configuration evaluation service, and the deployment pipeline.
An engineering team replaces FETCHERS with functions that call their real
systems. Everything else stays as is.

Exit code is 0 when the emitted record is schema-valid, 1 otherwise. As with
validate.py, a false or null result is reported, not enforced.
"""

import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone

import yaml

from validate import load_check_schema, load_schema


class CollectionError(Exception):
    """Evidence could not be collected or evaluated. The message becomes {failure_reason}."""


# Fetch functions: fetch(source, timeout_seconds) -> parsed JSON response.
# A real fetch must enforce timeout_seconds itself and raise on expiry.

def fake_identity_provider(source, timeout_seconds):
    return {
        "policies": [
            {"id": "pol-01", "name": "workforce-default", "in_scope": True, "permitted_methods": ["fido2", "piv"]},
            {"id": "pol-02", "name": "privileged-admin", "in_scope": True, "permitted_methods": ["piv"]},
            {"id": "pol-03", "name": "break-glass", "in_scope": True, "permitted_methods": ["fido2"]},
            {"id": "pol-04", "name": "service-desk", "in_scope": True, "permitted_methods": ["fido2", "piv"]},
        ]
    }


def fake_config_evaluation(source, timeout_seconds):
    now = datetime.now(timezone.utc)

    def ago(hours):
        return (now - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "targets": [
            {"id": "stack/network-core", "kind": "iac_stack", "in_scope": True},
            {"id": "stack/app-platform", "kind": "iac_stack", "in_scope": True},
            {"id": "stack/data-services", "kind": "iac_stack", "in_scope": True},
            {"id": "account/prod-workloads", "kind": "cloud_account", "in_scope": True},
            {"id": "account/prod-security", "kind": "cloud_account", "in_scope": True},
            {"id": "account/sandbox", "kind": "cloud_account", "in_scope": False},
        ],
        "evaluation_runs": [
            {"id": "run-101", "target_id": "stack/network-core", "status": "completed", "completed_at": ago(20), "rules_evaluated": 184, "plan_id": "plan-7701"},
            {"id": "run-102", "target_id": "stack/app-platform", "status": "completed", "completed_at": ago(9), "rules_evaluated": 211, "plan_id": "plan-7702"},
            {"id": "run-103", "target_id": "stack/app-platform", "status": "errored", "completed_at": ago(8), "rules_evaluated": 0, "plan_id": "plan-7703"},
            {"id": "run-104", "target_id": "stack/app-platform", "status": "completed", "completed_at": ago(7), "rules_evaluated": 211, "plan_id": "plan-7704"},
            {"id": "run-105", "target_id": "stack/data-services", "status": "completed", "completed_at": ago(3), "rules_evaluated": 167},
            {"id": "run-106", "target_id": "account/prod-workloads", "status": "completed", "completed_at": ago(2), "rules_evaluated": 342},
            {"id": "run-107", "target_id": "account/prod-security", "status": "completed", "completed_at": ago(2), "rules_evaluated": 298},
        ],
        "applies": [
            {"id": "apply-501", "stack_id": "stack/network-core", "plan_id": "plan-7701", "applied_at": ago(19)},
            {"id": "apply-502", "stack_id": "stack/app-platform", "plan_id": "plan-7702", "applied_at": ago(8.5)},
            {"id": "apply-503", "stack_id": "stack/app-platform", "plan_id": "plan-7704", "applied_at": ago(6)},
        ],
    }


def fake_deployment_pipeline(source, timeout_seconds):
    now = datetime.now(timezone.utc)

    def ago(hours):
        return (now - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")

    deployments, validations = [], []
    for n, (service, hours) in enumerate(
        [("api-gateway", 140), ("billing", 97), ("api-gateway", 51), ("web-frontend", 30), ("billing", 5)], start=1
    ):
        dep = f"dep-{900 + n}"
        deployments.append(
            {"id": dep, "service": service, "environment": "production", "triggered_by": "pipeline", "deployed_at": ago(hours)}
        )
        validations += [
            {"id": f"val-{n}a", "deployment_id": dep, "stage": "pre_deploy", "trigger": "automatic", "status": "passed", "tests_run": 412, "completed_at": ago(hours + 0.5)},
            {"id": f"val-{n}b", "deployment_id": dep, "stage": "post_deploy", "trigger": "automatic", "status": "passed", "tests_run": 38, "completed_at": ago(hours - 0.2)},
        ]
    deployments.append(
        {"id": "dep-950", "service": "billing", "environment": "staging", "triggered_by": "manual", "deployed_at": ago(12)}
    )
    return {"deployments": deployments, "validations": validations}


FETCHERS = {
    "identity-provider": fake_identity_provider,
    "config-evaluation": fake_config_evaluation,
    "deployment-pipeline": fake_deployment_pipeline,
}


# Evaluators: one per KSI, implementing that check's pass_when and null_when.
# evaluator(values, parameters, now) -> (result, placeholders), where now is
# the record's collected_at. Raise
# CollectionError for any null_when condition.

def evaluate_iam_apm(values, params, now):
    policies = values["in_scope_policies"]
    if not policies:
        raise CollectionError("Identity provider returned zero in-scope authentication policies")
    allowed = params["allowed_methods"]
    violations = []
    for policy in policies:
        methods = {m.lower() for m in policy.get("permitted_methods") or []}
        if not methods:
            raise CollectionError(f"Policy {policy.get('name', '?')} lists no permitted methods")
        outside = sorted(methods - set(allowed))
        if outside:
            violations.append(f"{policy['name']} permits {', '.join(outside)}")

    permitted = {m.lower() for m in values["permitted_methods"]}
    in_use = [m for m in allowed if m in permitted]
    return permitted <= set(allowed), {
        "policy_count": len(policies),
        "methods_in_use": " or ".join(params["method_labels"][m] for m in in_use),
        "violation_count": len(violations),
        "violations": "; ".join(violations),
    }


def _describe(ids, inventory):
    counts = Counter(inventory[i]["type"] for i in ids)
    return ", ".join(
        f"{n} {kind.replace('_', ' ')}{'' if n == 1 else 's'}" for kind, n in sorted(counts.items())
    )


def evaluate_piy_giv(values, params, now):
    cloud = {r["id"]: r for r in values["cloud_resources"]}
    iac = {r["id"]: r for r in values["iac_resources"]}
    if not cloud and not iac:
        raise CollectionError("Cloud API and IaC state both returned zero resources")
    approved = set()
    for change in values["approved_changes"]:
        start = _timestamp(change, "window_start", "Change record")
        end = _timestamp(change, "window_end", "Change record")
        if start <= now <= end:
            approved.update(change.get("resource_ids") or [])
    difference = cloud.keys() ^ iac.keys()
    unexplained = difference - approved

    parts = []
    cloud_only = sorted(unexplained & cloud.keys())
    iac_only = sorted(unexplained & iac.keys())
    if cloud_only:
        parts.append(f"Cloud API reports {_describe(cloud_only, cloud)} not present in IaC state")
    if iac_only:
        parts.append(f"IaC state declares {_describe(iac_only, iac)} not reported by the cloud API")
    return not unexplained, {
        "resource_count": len(cloud.keys() | iac.keys()),
        "explained_count": len(difference) - len(unexplained),
        "drift_summary": "; ".join(parts),
    }


def evaluate_mla_osm(values, params, now):
    expected = set(values["in_scope_sources"])
    if not expected:
        raise CollectionError("Asset inventory returned zero in-scope log sources")
    if not values["immutability_enabled"]:
        raise CollectionError("Log store did not report its immutability setting")
    silent = sorted(expected - set(values["reporting_sources"]))
    immutable = values["immutability_enabled"][0] is True

    parts = []
    if silent:
        parts.append(
            f"{len(silent)} of {len(expected)} in-scope log sources emitted no events "
            f"in the last {params['window']} ({', '.join(silent)})"
        )
    if not immutable:
        parts.append("the log store reports immutability disabled")
    summary = " and ".join(parts)
    return not silent and immutable, {
        "source_count": len(expected),
        "window": params["window"],
        "fail_summary": summary[:1].upper() + summary[1:],
    }


def _timestamp(item, field, what):
    value = item.get(field)
    if not isinstance(value, str):
        raise CollectionError(f"{what} {item.get('id', '?')} has no {field}")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise CollectionError(f"{what} {item.get('id', '?')} has an unreadable {field} {value!r}")
    if parsed.tzinfo is None:
        raise CollectionError(f"{what} {item.get('id', '?')} {field} has no timezone")
    return parsed


def _duration_label(text):
    """Short label for a duration: P7D -> 7d, PT24H -> 24h, PT90M -> 90m."""
    seconds = int(parse_duration(text).total_seconds())
    if seconds >= 2 * 86400 and seconds % 86400 == 0:
        return f"{seconds // 86400}d"
    for unit, size in (("h", 3600), ("m", 60)):
        if seconds % size == 0:
            return f"{seconds // size}{unit}"
    return f"{seconds}s"


def evaluate_mla_evc(values, params, now):
    targets = values["in_scope_targets"]
    if not targets:
        raise CollectionError("Asset inventory returned zero in-scope configuration evaluation targets")
    if any("id" not in t for t in targets):
        raise CollectionError("An in-scope evaluation target has no id")
    window_start = now - parse_duration(params["max_age"])
    label = _duration_label(params["max_age"])

    runs = []
    for run in values["completed_runs"]:
        if "target_id" not in run:
            raise CollectionError(f"Evaluation run {run.get('id', '?')} has no target_id")
        completed = _timestamp(run, "completed_at", "Evaluation run")
        # A run that applied no rules is not an evaluation.
        if (run.get("rules_evaluated") or 0) >= 1:
            runs.append((run, completed))

    evaluated = {run["target_id"] for run, completed in runs if window_start <= completed <= now}
    stale = sorted(t["id"] for t in targets if t["id"] not in evaluated)

    recent_applies, untested = 0, []
    for apply in values["applies"]:
        if "stack_id" not in apply or "plan_id" not in apply:
            raise CollectionError(f"Apply {apply.get('id', '?')} has no stack_id or plan_id")
        applied = _timestamp(apply, "applied_at", "Apply")
        if not window_start <= applied <= now:
            continue
        recent_applies += 1
        if not any(run.get("plan_id") == apply["plan_id"] and completed <= applied for run, completed in runs):
            untested.append(f"{apply['plan_id']} on {apply['stack_id']}")

    parts = []
    if stale:
        parts.append(
            f"{len(stale)} of {len(targets)} in-scope configuration targets had no completed "
            f"evaluation in the last {label} ({', '.join(stale)})"
        )
    if untested:
        parts.append(
            f"{len(untested)} of {recent_applies} IaC applies in the last {label} were made "
            f"without a prior evaluation of their plan ({', '.join(untested)})"
        )
    summary = " and ".join(parts)
    return not parts, {
        "target_count": len(targets),
        "max_age": label,
        "apply_count": recent_applies,
        "fail_summary": summary[:1].upper() + summary[1:],
    }


_STAGE_LABELS = {"pre_deploy": "pre-deploy", "post_deploy": "post-deploy"}


def evaluate_cmt_vtd(values, params, now):
    window_start = now - parse_duration(params["window"])
    label = _duration_label(params["window"])

    deployments = []
    for dep in values["deployments"]:
        if "id" not in dep:
            raise CollectionError("A production deployment has no id")
        deployed = _timestamp(dep, "deployed_at", "Deployment")
        if window_start <= deployed <= now:
            deployments.append((dep, deployed))
    if not deployments:
        raise CollectionError(f"No production deployments in the last {label}; automated validation could not be observed")

    by_deployment = {}
    for val in values["validations"]:
        if "deployment_id" not in val or "stage" not in val:
            raise CollectionError(f"Validation {val.get('id', '?')} has no deployment_id or stage")
        completed = _timestamp(val, "completed_at", "Validation")
        # Only automatic runs that completed and executed something count.
        if (
            val.get("trigger") == "automatic"
            and val.get("status") in ("passed", "failed")
            and (val.get("tests_run") or 0) >= 1
        ):
            by_deployment.setdefault(val["deployment_id"], []).append((val, completed))

    problems = []
    for dep, deployed in sorted(deployments, key=lambda d: d[1]):
        name = f"{dep['id']} ({dep.get('service', '?')})"
        runs = by_deployment.get(dep["id"], [])
        issues = []
        if dep.get("triggered_by") != "pipeline":
            issues.append("was deployed outside the pipeline")
        for stage in params["required_stages"]:
            stage_label = _STAGE_LABELS.get(stage, stage)
            if stage == "pre_deploy":
                before = sorted(
                    ((v, c) for v, c in runs if v["stage"] == stage and c <= deployed), key=lambda run: run[1]
                )
                if not before:
                    issues.append(f"had no automated {stage_label} validation")
                elif before[-1][0]["status"] != "passed":
                    issues.append(f"proceeded after a failed {stage_label} validation")
            elif stage == "post_deploy":
                if not any(v["stage"] == stage and c >= deployed for v, c in runs):
                    issues.append(f"had no automated {stage_label} validation")
            elif not any(v["stage"] == stage for v, c in runs):
                issues.append(f"had no automated {stage_label} validation")
        if issues:
            problems.append(f"{name} {' and '.join(issues)}")

    summary = f"Gaps in {len(problems)} of {len(deployments)} production deployments in the last {label}: {'; '.join(problems)}"
    return not problems, {
        "deployment_count": len(deployments),
        "window": label,
        "fail_summary": summary,
    }


EVALUATORS = {
    "KSI-IAM-APM": evaluate_iam_apm,
    "KSI-PIY-GIV": evaluate_piy_giv,
    "KSI-MLA-OSM": evaluate_mla_osm,
    "KSI-MLA-EVC": evaluate_mla_evc,
    "KSI-CMT-VTD": evaluate_cmt_vtd,
}


# Minimal JSONPath: $, .key, [*], and [?(@.key OP literal)] with
# OP in == != > >= < <=. Enough for the paths in checks/; anything else is
# rejected rather than guessed at.

_PATH_TOKEN = re.compile(
    r"\.(?P<key>[A-Za-z_][A-Za-z0-9_]*)"
    r"|(?P<star>\[\*\])"
    r"|\[\?\(@\.(?P<field>[A-Za-z_][A-Za-z0-9_]*)\s*(?P<op>==|!=|>=|<=|>|<)\s*(?P<literal>[^)]+?)\s*\)\]"
)
_OPS = {
    "==": lambda a, b: a == b,
    "!=": lambda a, b: a != b,
    ">": lambda a, b: a > b,
    ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b,
    "<=": lambda a, b: a <= b,
}


_TOP_KEY = re.compile(r"^\$\.([A-Za-z_][A-Za-z0-9_]*)")


def _literal(text):
    if len(text) >= 2 and text[0] == text[-1] == "'":
        return text[1:-1]
    return json.loads(text)


def jsonpath(document, path):
    if not path.startswith("$"):
        raise ValueError(f"unsupported JSONPath {path!r}")
    nodes, pos = [document], 1
    while pos < len(path):
        m = _PATH_TOKEN.match(path, pos)
        if not m:
            raise ValueError(f"unsupported JSONPath {path!r} at offset {pos}")
        pos = m.end()
        if m["key"]:
            nodes = [n[m["key"]] for n in nodes if isinstance(n, dict) and m["key"] in n]
        elif m["star"]:
            nodes = [child for n in nodes if isinstance(n, list) for child in n]
        else:
            op, value = _OPS[m["op"]], _literal(m["literal"])
            nodes = [
                child for n in nodes if isinstance(n, list) for child in n
                if isinstance(child, dict) and m["field"] in child and op(child[m["field"]], value)
            ]
    return nodes


def parse_duration(text):
    m = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?", text)
    days, hours, minutes, seconds = (int(g or 0) for g in m.groups())
    return timedelta(days=days, hours=hours, minutes=minutes, seconds=seconds)


def _failure_reason(exc, system):
    if isinstance(exc, CollectionError):
        reason = str(exc)
    else:
        reason = f"Collection from {system} failed with {type(exc).__name__}: {exc}"
    return reason.rstrip(".")


def missing_fetcher(source, timeout_seconds):
    raise CollectionError(f"No fetch function is registered for source system {source['system']}")


def collect(check, fetch, now=None, store=None):
    """Run one check and return one record.

    fetch(source, timeout_seconds) returns the parsed response.
    store(check, artifact_bytes, sha256, now) is optional: it keeps the raw
    response in the evidence store and returns its URI, which becomes
    source.artifact_uri. A store failure makes the result null, because a
    record whose artifact was not kept cannot be verified later.
    """
    now = now or datetime.now(timezone.utc).replace(microsecond=0)
    source = {"system": check["source"]["system"], "query": check["source"]["query"]}
    evaluate = check["evaluate"]

    try:
        timeout = parse_duration(check["collect"]["timeout"]).total_seconds()
        response = fetch(dict(source), timeout)
        values = {}
        for item in evaluate["extract"]:
            if "jsonpath" not in item:
                raise CollectionError(f"Extraction {item['name']} has no jsonpath; this collector needs a custom extractor for it")
            # A missing top-level section means the response is not the
            # expected shape (null), not that the section is empty (which
            # could read as false or, worse, as a pass).
            top = _TOP_KEY.match(item["jsonpath"])
            if top and not (isinstance(response, dict) and top.group(1) in response):
                raise CollectionError(f"Response from {source['system']} has no {top.group(1)}; not the expected shape")
            values[item["name"]] = jsonpath(response, item["jsonpath"])
        evaluator = EVALUATORS.get(check["ksi_id"])
        if evaluator is None:
            raise CollectionError(f"No evaluator is implemented for {check['ksi_id']}")
        result, placeholders = evaluator(values, evaluate.get("parameters", {}), now)
        canonical = json.dumps(response, sort_keys=True, separators=(",", ":")).encode()
        digest = hashlib.sha256(canonical).hexdigest()
        if store is not None:
            source["artifact_uri"] = store(check, canonical, digest, now)
        source["artifact_sha256"] = digest
    except Exception as exc:
        result, placeholders = None, {"failure_reason": _failure_reason(exc, source["system"])}

    template = check["rationale"][{True: "pass", False: "fail", None: "null"}[result]]
    return {
        "ksi_id": check["ksi_id"],
        "statement": check["statement"],
        "class": check["class"],
        "evidence_type": check["evidence_type"],
        "source": source,
        "collected_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "result": result,
        "rationale": template.format(**placeholders),
        "owner": check["owner"],
        "related_800_53_controls": check["related_800_53_controls"],
        "next_collection_due": (now + parse_duration(check["collect"]["interval"])).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def main(argv):
    if len(argv) != 1:
        print("usage: python collector.py checks/<ksi>.yaml", file=sys.stderr)
        return 1

    with open(argv[0]) as f:
        check = yaml.safe_load(f)
    check_errors = list(load_check_schema().iter_errors(check))
    if check_errors:
        for e in check_errors:
            print(f"check definition invalid: {'/'.join(str(p) for p in e.path) or '<root>'}: {e.message}", file=sys.stderr)
        return 1

    record = collect(check, FETCHERS.get(check["source"]["system"], missing_fetcher))
    print(json.dumps(record, indent=2))

    record_errors = list(load_schema().iter_errors(record))
    for e in record_errors:
        print(f"record invalid: {'/'.join(str(p) for p in e.path) or '<root>'}: {e.message}", file=sys.stderr)
    return 1 if record_errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
