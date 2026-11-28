"""Compare observed RPC contracts, replication evidence and table values between client builds."""
from collections import defaultdict
import json
from pathlib import Path
import re

from .gameplay_audit import _json, _rows
from .gameplay_case import _compare_rows, observed_network, selected_resources
from .network_version import checked_network_version
from .profile_update import _profile_values
from .sdk_codegen import CodegenError


def _stable_fields(field):
    return {key: field[key] for key in (
        "name", "type", "role", "offset", "array_dim", "element_size", "flags", "target",
        "bool_mask", "rep_notify",
    ) if key in field}


def _reflection(capture):
    root = Path(capture).resolve()
    if (root / "reflection" / "dump_state.json").is_file():
        root /= "reflection"
    state = _json(root / "dump_state.json")
    build = state.get("build", {}).get("sha256")
    if (not isinstance(build, str) or not re.fullmatch(r"[0-9a-f]{64}", build)
            or state.get("layout_verified") is not True or state.get("property_layout_verified") is not True):
        raise CodegenError(f"build diff requires validated reflection layouts: {root}")
    metadata = _json(root / "network_metadata.json")
    rpcs = {row["path"]: row for row in metadata["rpcs"]}
    signatures = {}
    incomplete = []
    for row in _rows(root / "types.jsonl"):
        path = row.get("path")
        if path not in rpcs or row.get("kind") != "function":
            continue
        if row.get("complete") is False:
            incomplete.append(path)
            continue
        if path in signatures:
            raise CodegenError(f"duplicate RPC identity: {path}")
        rpc = rpcs[path]
        signatures[path] = dict(
            direction=rpc.get("direction"), reliable=rpc.get("reliable"),
            parameters=[_stable_fields(field) for field in row.get("fields", [])],
            params_size=row.get("params_size", row.get("parameter_size")),
        )
    return dict(root=root, build=build, signatures=signatures, incomplete_rpcs=sorted(incomplete),
                network_version=checked_network_version(root, build))


def _diff(before, after):
    return dict(observed_before=len(before), observed_after=len(after),
                changes=[dict(identity=key, before=before[key], after=after[key])
                         for key in sorted(before.keys() & after.keys()) if before[key] != after[key]],
                only_before=sorted(before.keys() - after.keys()), only_after=sorted(after.keys() - before.keys()))


def _runtime_records(network, kind):
    grouped = defaultdict(set)
    for record in network[kind]:
        key = (record["class"], record["path"])
        grouped[" | ".join(key)].add(json.dumps(record, sort_keys=True))
    return {key: [json.loads(value) for value in sorted(values)] for key, values in grouped.items()}


def _requirements(after, profile, network):
    values = _profile_values(Path(profile).read_text(encoding="utf-8-sig")) if profile else {}
    if values and values.get("exe_sha256", "").lower() != after["build"]:
        raise CodegenError("new profile does not match the after snapshot")
    return {
        "reflection": "verified",
        "network_version": "observed" if after["network_version"]["verified"] else "not_observed",
        "rpc_field_indices": "observed" if network and network["field_indices"] else "not_observed",
        "replication_handles": "observed" if network and network["handles"] else "not_observed",
        "f8_rpc_sampling": ("disabled_in_profile" if values.get("game_rpc_sample_capture", "0") == "0"
                            else "runtime_validation_required") if profile else "profile_not_supplied",
        "character_loading": ("disabled_in_profile" if values.get("character_load_enabled", "0") == "0"
                              else "runtime_validation_required") if profile else "profile_not_supplied",
        "client_compatibility": "runtime_validation_required",
    }


def compare_client_builds(before, after, *, before_resources=None, after_resources=None,
                          target="", category="", after_profile=None, include_runtime=False):
    before, after = _reflection(before), _reflection(after)
    if before["build"] == after["build"]:
        raise CodegenError("build diff requires two different client hashes")
    runtime = [observed_network(item["root"]) for item in (before, after)] if include_runtime else [None, None]
    result = dict(
        format="EbonClientBuildDiff-v1",
        before=dict(capture=str(before["root"]), build_sha256=before["build"],
                    network_version=before["network_version"], incomplete_rpcs=before["incomplete_rpcs"]),
        after=dict(capture=str(after["root"]), build_sha256=after["build"],
                   network_version=after["network_version"], incomplete_rpcs=after["incomplete_rpcs"]),
        rpc_signatures=_diff(before["signatures"], after["signatures"]),
        revalidation=_requirements(after, after_profile, runtime[1]),
        packet_mapping_verified=False,
    )
    if include_runtime:
        result["runtime_evidence"] = dict(
            before=runtime[0]["evidence_source"], after=runtime[1]["evidence_source"],
            **{kind: _diff(*(_runtime_records(item, kind) for item in runtime))
               for kind in ("field_indices", "handles")},
        )
    if before_resources or after_resources:
        if not (before_resources and after_resources and (target or category)):
            raise CodegenError("table comparison requires both resource captures and a target or category")
        left, right = (selected_resources(path, target=target, category=category, tables_only=True)
                       for path in (before_resources, after_resources))
        if left["build_sha256"] != before["build"] or right["build_sha256"] != after["build"]:
            raise CodegenError("resource captures do not match their respective client builds")
        changes, unknown = _compare_rows(left, right, ())
        result["table_rows"] = dict(before=left["capture"], after=right["capture"], changes=changes, unobserved=unknown)
    return result
