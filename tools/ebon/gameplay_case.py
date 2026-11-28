"""Export observed gameplay state and compare a MintServer test with a reference case."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import re

from .character_capture import audit_character_captures
from .battle_assets import _package
from .containers import ContainerError, _relative_path
from .gameplay_audit import _json
from .network_coverage import build_coverage_report
from .resource_bodies import CATEGORIES, _json_lines, _unresolved_count
from .sdk_codegen import CodegenError


MAX_DATA_BYTES = 32 * 1024 * 1024
MISSING = object()


def _under(root, relative):
    path = root / _relative_path(relative)
    if path.resolve() != path or not path.is_relative_to(root):
        raise CodegenError(f"linked or escaping capture path: {relative}")
    return path


def matches_target(identity, target):
    return not target or identity == target or (
        identity.startswith(target) and (target.endswith("/") or identity[len(target)] in "/.:"))


def _normalize(value):
    if isinstance(value, dict):
        if "_unresolved" in value:
            return {"_unresolved": value["_unresolved"]}
        if set(value) == {"object", "index"} and isinstance(value["object"], str):
            return {"object": value["object"]}
        return {key: _normalize(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_normalize(item) for item in value]
    return value


def _load_resource_body(root, record, remaining):
    relative = _relative_path(record["file"])
    if not relative.startswith("data/"):
        raise CodegenError("expected body in the capture's data directory")
    path = _under(root, relative)
    with path.open("rb") as stream:
        data = stream.read(remaining + 1)
    if len(data) > remaining:
        raise CodegenError("selected bodies exceed 32 MiB; narrow the target or category")
    lines = iter(_json_lines(io.BytesIO(data), MAX_DATA_BYTES))
    header = next(lines, {})
    kind = header.get("kind")
    if header.get("object") != record["object"] or kind != record["kind"]:
        raise CodegenError(f"body identity differs from manifest: {relative}")
    values = {}
    if kind in {"DataTable", "StringTable"}:
        for item in lines:
            name = item.get("row" if kind == "DataTable" else "key")
            value = item.get("values") if kind == "DataTable" else item.get("source_candidates")
            expected_type = dict if kind == "DataTable" else list
            if not isinstance(name, str) or name in values or not isinstance(value, expected_type):
                raise CodegenError(f"invalid or duplicate resource row: {relative}")
            values[name] = _normalize(value)
    else:
        value = header.get("values")
        if not isinstance(value, dict) or next(lines, None) is not None:
            raise CodegenError(f"invalid object body: {relative}")
        values[None] = _normalize(value)
    sha = hashlib.sha256(data).hexdigest()
    if record.get("sha256") is not None and record["sha256"] != sha:
        raise CodegenError(f"body fingerprint differs from manifest: {relative}")
    return dict(object=record["object"], kind=kind, file=relative, sha256=sha,
                class_path=header.get("class"), is_default=bool(header.get("is_default")),
                partial=bool(record.get("partial") or len(values) != record.get("records")),
                rows=[dict(row=name, values=value) for name, value in values.items()]), len(data)


def selected_resources(capture, *, target="", category="", tables_only=False):
    if target and (not target.startswith("/") or "\\" in target):
        raise CodegenError("target must be an Unreal path")
    if category and category not in CATEGORIES:
        raise CodegenError(f"unknown resource category: {category}")
    root = Path(capture).resolve()
    state_path = _under(root, "resource_state.json")
    if not state_path.exists():
        state_path = _under(root, "resource_bodies_state.json")
    state = _json(state_path)
    if not isinstance(state, dict):
        raise CodegenError(f"invalid resource state: {root}")
    build = state.get("build_sha256")
    if (state.get("format") not in {"EbonResources-v1", "EbonResourceBodies-v1"}
            or not isinstance(build, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", build)):
        raise CodegenError(f"invalid F10 resource build identity: {root}")
    if state.get("status") not in {"complete", "complete_with_unresolved", "failed", "no_resources"}:
        raise CodegenError(f"resource capture is still running; use the recovery export if it has stopped: {root}")
    info_path = _under(root, "resource_capture_info.json")
    info = _json(info_path) if info_path.is_file() else {}
    if info and (info.get("format") != "EbonResourceCaptureInfo-v1" or info.get("build_sha256") != build):
        raise CodegenError(f"capture marker build differs from the resource state: {root}")
    bodies, identities = [], set()
    remaining = MAX_DATA_BYTES
    manifest = _under(root, "resource_manifest.jsonl")
    if manifest.is_file():
        if manifest.stat().st_size > MAX_DATA_BYTES:
            raise CodegenError("resource manifest exceeds 32 MiB")
        with manifest.open("rb") as stream:
            for record in _json_lines(stream, 1024 * 1024):
                identity = record.get("object")
                if not isinstance(identity, str):
                    raise CodegenError("resource manifest lacks object identity")
                if identity in identities:
                    raise CodegenError(f"duplicate resource identity: {identity}")
                identities.add(identity)
                groups = record.get("categories")
                if not matches_target(identity, target) or (category and (not isinstance(groups, list) or category not in groups)):
                    continue
                if tables_only and record.get("kind") not in {"DataTable", "StringTable"}:
                    continue
                body, size = _load_resource_body(root, record, remaining)
                bodies.append(body)
                remaining -= size
    return dict(capture=str(root), build_sha256=build.lower(), status=state["status"], marker=info,
                source_complete=state.get("source_capture_success", state.get("success")) is True,
                bodies=bodies, missing_packages=_missing_packages(bodies, identities))


def _missing_packages(bodies, indexed):
    references = set()
    pending = [row["values"] for body in bodies for row in body["rows"]]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            for key in ("asset_path", "object"):
                path = value.get(key)
                if isinstance(path, str) and path not in indexed:
                    try:
                        package = _package(path)
                    except ContainerError:
                        continue
                    if package:
                        references.add("/Game/" + package)
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    return sorted(references)


def _rows_by_identity(snapshot):
    return {(body["object"], row["row"]): row["values"]
            for body in snapshot["bodies"] if not body["partial"] for row in body["rows"]}


def _value_at(value, pointer):
    for escaped in pointer.split("/")[1:]:
        key = escaped.replace("~1", "/").replace("~0", "~")
        if isinstance(value, dict) and "_unresolved" not in value:
            value = value.get(key, MISSING)
        elif isinstance(value, list) and re.fullmatch(r"0|[1-9][0-9]{0,8}", key) and int(key) < len(value):
            value = value[int(key)]
        else:
            return MISSING
    return value


def _compare_rows(before, after, fields):
    left, right = _rows_by_identity(before), _rows_by_identity(after)
    changes, unknown = [], []
    for step, snapshot in (("before", before), ("after", after)):
        if not snapshot["bodies"]:
            unknown.append(dict(step=step, reason="target_not_observed"))
        unknown.extend(dict(step=step, object=body["object"], reason="partial_resource_body")
                       for body in snapshot["bodies"] if body["partial"])
    for identity in sorted(left.keys() | right.keys(), key=lambda key: (key[0], key[1] or "")):
        name, row = identity
        if identity not in left or identity not in right:
            unknown.append(dict(object=name, row=row, reason="row_not_observed_in_both"))
            continue
        a, b = left[identity], right[identity]
        pointers = fields or (["/" + key.replace("~", "~0").replace("/", "~1")
                               for key in sorted(a.keys() | b.keys())] if isinstance(a, dict) and isinstance(b, dict) else [""])
        for field in pointers:
            av, bv = _value_at(a, field), _value_at(b, field)
            if av is MISSING or bv is MISSING or any(_unresolved_count(v) for v in (av, bv)):
                unknown.append(dict(object=name, row=row, field=field, reason="field_not_resolved_in_both"))
            elif json.dumps(av, sort_keys=True) != json.dumps(bv, sort_keys=True):
                changes.append(dict(object=name, row=row, field=field, before=av, after=bv))
    return changes, unknown


def observed_network(capture):
    root = Path(capture).resolve()
    if (root / "reflection" / "dump_state.json").is_file():
        root /= "reflection"
    report = build_coverage_report(root, include_records=True)
    records = report["validated_records"]
    return dict(source=str(root), build_sha256=report["module_sha256"],
                evidence_source=report["evidence_source"],
                layout_coverage=[{k: v for k, v in row.items() if k != "address"} for row in report["layouts"]],
                **{kind: [{k: v for k, v in row.items() if not k.endswith("_address")} for row in records[kind]]
                   for kind in ("field_indices", "handles")}, packet_mapping_verified=False)


def export_gameplay_case(before, after, *, scenario, target="", category="", fields=(),
                         stages=(), character=None, network_capture=None):
    if not scenario.strip() or not (target or category):
        raise CodegenError("choose a scenario and a target or category")
    if any(not re.fullmatch(r"(?:/(?:[^~/]|~[01])*)*", field) for field in fields):
        raise CodegenError("field selectors must be JSON pointers relative to a resource row's values")
    if any(not step for step in stages) or len(set(stages)) != len(stages):
        raise CodegenError("server trace stages must be nonempty and unique")
    before, after = (selected_resources(path, target=target, category=category) for path in (before, after))
    build = before["build_sha256"]
    if after["build_sha256"] != build:
        raise CodegenError("operation snapshots must use the same client build")
    for label, snapshot in (("before", before), ("after", after)):
        marker = snapshot["marker"]
        if marker.get("scenario") and marker["scenario"] != scenario:
            raise CodegenError(f"{label} snapshot belongs to a different scenario")
        if marker.get("step") in ("before", "after") and marker["step"] != label:
            raise CodegenError(f"{label} snapshot has the opposite step marker")
    changes, unknown = _compare_rows(before, after, fields)
    result = dict(format="EbonGameplayCase-v1", scenario=scenario, build_sha256=build,
                  target=target, category=category, fields=list(fields), stages=list(stages) or [scenario],
                  before=before, after=after, changes=changes, unobserved=unknown,
                  status="observed_changes" if changes else "no_comparable_changes",
                  missing_packages=sorted(set(before["missing_packages"]) | set(after["missing_packages"])),
                  packet_mapping_verified=False)
    if character:
        result["character_audit"] = audit_character_captures([Path(after["capture"])], character, include_network=False)
    if network_capture:
        result["network"] = observed_network(network_capture)
        if result["network"]["build_sha256"] != build:
            raise CodegenError("network layout evidence belongs to a different client build")
    return result


def verify_gameplay_case(reference, test, trace):
    if not all(isinstance(value, dict) for value in (reference, test, trace)):
        raise CodegenError("gameplay case and trace inputs must be JSON objects")
    if reference.get("format") != "EbonGameplayCase-v1" or test.get("format") != reference["format"]:
        raise CodegenError("expected two EbonGameplayCase-v1 reports")
    for key in ("build_sha256", "scenario", "target", "category", "fields"):
        if reference.get(key) != test.get(key):
            raise CodegenError(f"test does not match reference {key}")
    if (trace.get("format") != "EbonServerTrace-v1" or trace.get("scenario") != reference["scenario"]
            or trace.get("build_sha256") != reference["build_sha256"] or not isinstance(trace.get("events"), list)):
        raise CodegenError("server trace must identify the same scenario and client build")
    stages = reference["stages"]
    expected = 0
    events = []
    for event in trace["events"]:
        if (not isinstance(event, dict) or not isinstance(event.get("stage"), str)
                or event.get("status") not in {"passed", "failed"}):
            raise CodegenError("each trace event requires a stage and passed or failed status")
        if event["stage"] not in stages:
            continue
        events.append({key: event[key] for key in ("stage", "status", "direction", "message") if key in event})
        if expected == len(stages) or event["stage"] != stages[expected] or event["status"] != "passed":
            break
        expected += 1
    left, right = _rows_by_identity(test["before"]), _rows_by_identity(test["after"])
    mismatches = []
    for change in reference["changes"]:
        key = (change["object"], change["row"])
        for label, values in (("before", left), ("after", right)):
            actual = _value_at(values.get(key, MISSING), change["field"])
            if actual is MISSING or _unresolved_count(actual):
                mismatches.append(dict(object=key[0], row=key[1], field=change["field"], step=label, reason="not_observed"))
            elif json.dumps(actual, sort_keys=True) != json.dumps(change[label], sort_keys=True):
                mismatches.append(dict(object=key[0], row=key[1], field=change["field"], step=label,
                                       expected=change[label], actual=actual, reason="different_value"))
    passed_trace = expected == len(stages) and len(events) == len(stages)
    passed = bool(passed_trace and reference["changes"] and not mismatches)
    return dict(format="EbonGameplayVerification-v1", scenario=reference["scenario"],
                build_sha256=reference["build_sha256"], status="matched" if passed else "incomplete_or_different",
                success=passed, trace_matched=passed_trace, events=events, expected_stages=stages,
                next_unmatched_stage=stages[expected] if expected < len(stages) else None,
                checked_reference_changes=len(reference["changes"]), mismatches=mismatches,
                packet_mapping_verified=False)
