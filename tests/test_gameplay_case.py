"""Exercise the reference-to-MintServer workflow through the CLI."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.ebon_cli import main


BUILD = "a" * 64
TARGET = "/Game/DataTable/DT_Team.DT_Team"


def write_json(path, data):
    path.write_text(json.dumps(data) + "\n", encoding="utf-8")


def capture(root, name, step, role, *, build=BUILD, index=10):
    output = root / name
    (output / "data").mkdir(parents=True)
    write_json(output / "resource_state.json", {
        "format": "EbonResources-v1", "success": True, "status": "complete", "build_sha256": build,
    })
    write_json(output / "resource_capture_info.json", {
        "format": "EbonResourceCaptureInfo-v1", "scenario": "swap", "step": step, "build_sha256": build,
    })
    write_json(output / "resource_manifest.jsonl", {
        "object": TARGET, "kind": "DataTable", "categories": ["characters"], "records": 1,
        "file": "data/DT_Team.jsonl",
    })
    with (output / "data/DT_Team.jsonl").open("w", encoding="utf-8") as stream:
        for record in ({"kind": "DataTable", "object": TARGET}, {"row": "active", "values": {
            "Role": role, "Reference": {"object": "/Game/Team.BP_Team", "index": index},
            "Unknown": {"_unresolved": "test", "address": "0x123"},
        }}):
            stream.write(json.dumps(record) + "\n")
    return output


def reflection(root, name, build, offset):
    output = root / name
    output.mkdir()
    rpc = "/Script/Example.PlayerState.ServerSwap"
    write_json(output / "dump_state.json", {
        "build": {"sha256": build}, "layout_verified": True, "property_layout_verified": True,
    })
    write_json(output / "network_metadata.json", {"rpcs": [{"path": rpc, "direction": "server", "reliable": True}]})
    write_json(output / "types.jsonl", {
        "path": rpc, "kind": "function", "complete": True, "parameter_size": 8,
        "fields": [{"name": "RoleId", "type": "IntProperty", "offset": offset, "address": "0x123"}],
    })
    return output


class GameplayCaseTests(unittest.TestCase):
    def test_reference_case_compares_only_observed_values_and_checks_trace(self):
        with tempfile.TemporaryDirectory() as temporary, patch("builtins.print"):
            root = Path(temporary)
            before = capture(root, "before", "before", 1, index=1)
            after = capture(root, "after", "after", 2, index=2)
            reference = root / "reference.json"
            options = ["--scenario", "swap", "--target", TARGET, "--stage", "processed", "--stage", "sent"]
            self.assertEqual(main(["export-gameplay-case", "--before", str(before), "--after", str(after),
                                   "--out", str(reference), *options]), 0)
            case = json.loads(reference.read_text(encoding="utf-8"))
            self.assertEqual([change["field"] for change in case["changes"]], ["/Role"])
            self.assertTrue(any(row.get("field") == "/Unknown" for row in case["unobserved"]))
            self.assertEqual(case["missing_packages"], ["/Game/Team"])
            client = root / "client" / "Content"
            client.mkdir(parents=True)
            (client / "Team.uasset").write_bytes(b"team fixture")
            (client / "Other.uasset").write_bytes(b"unrelated fixture")
            disk = root / "disk"
            self.assertEqual(main(["dump-res", "--client", str(client), "--out", str(disk),
                                   "--case-missing-assets", str(reference)]), 0)
            self.assertEqual([p.name for p in disk.rglob("*.uasset")], ["Team.uasset"])
            test_before = capture(root, "test_before", "before", 1)
            test_after = capture(root, "test_after", "after", 2)
            test = root / "test.json"
            self.assertEqual(main(["export-gameplay-case", "--before", str(test_before), "--after", str(test_after),
                                   "--out", str(test), *options]), 0)
            trace = root / "trace.json"
            events = [{"stage": "processed", "status": "passed"}, {"stage": "sent", "status": "passed"}]
            trace_data = dict(format="EbonServerTrace-v1", scenario="swap", build_sha256=BUILD, events=events)
            write_json(trace, trace_data)
            verify_args = ["verify-gameplay-case", "--reference", str(reference), "--test", str(test), "--trace", str(trace)]
            verdict = root / "verdict.json"
            self.assertEqual(main([*verify_args, "--out", str(verdict)]), 0)
            self.assertFalse(json.loads(verdict.read_text())["packet_mapping_verified"])
            write_json(trace, {**trace_data, "events": list(reversed(events))})
            self.assertEqual(main([*verify_args, "--out", str(root / "wrong-order.json")]), 1)
            self.assertEqual(main(["export-gameplay-case", "--before", str(after), "--after", str(before),
                                   "--out", str(root / "reversed.json"), *options]), 2)

    def test_build_diff_uses_stable_rpc_and_row_identity(self):
        with tempfile.TemporaryDirectory() as temporary, patch("builtins.print"):
            root = Path(temporary)
            new_build = "b" * 64
            left = reflection(root, "old", BUILD, 0)
            right = reflection(root, "new", new_build, 4)
            before = capture(root, "before", "before", 1)
            after = capture(root, "after", "after", 2, build=new_build)
            profile = root / "new.ini"
            profile.write_text(f"exe_sha256={new_build}\ngame_rpc_sample_capture=0\ncharacter_load_enabled=1\n")
            output = root / "report.json"
            self.assertEqual(main(["compare-client-builds", "--before", str(left), "--after", str(right),
                                   "--before-resources", str(before), "--after-resources", str(after),
                                   "--target", TARGET, "--after-profile", str(profile), "--out", str(output)]), 0)
            report = json.loads(output.read_text())
            self.assertEqual(report["rpc_signatures"]["changes"][0]["after"]["parameters"][0]["offset"], 4)
            self.assertEqual(report["table_rows"]["changes"][0]["row"], "active")
            self.assertEqual(report["revalidation"]["f8_rpc_sampling"], "disabled_in_profile")
            self.assertEqual(report["revalidation"]["character_loading"], "runtime_validation_required")
