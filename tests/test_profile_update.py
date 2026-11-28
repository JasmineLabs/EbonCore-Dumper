import hashlib
import json
from pathlib import Path
import struct
import tempfile
import unittest

from tools.ebon.profile_update import prepare_profile_update
from tools.ebon.sdk_codegen import CodegenError


class ProfileUpdateTests(unittest.TestCase):
    def fixture(self, root):
        client = root / "client"
        client.mkdir()
        image = client / "HTGame.exe"
        data = bytearray(256)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 60, 128)
        data[128:132] = b"PE\0\0"
        struct.pack_into("<H", data, 132, 0x8664)
        struct.pack_into("<H", data, 152, 0x20b)
        image.write_bytes(data)
        profile = root / "old.ini"
        profile.write_text(
            "# operator settings\nmodule=HTGame.exe\nclient_root=" + str(client) +
            "\nexe_sha256=" + "a" * 64 +
            "\nname_pool_rva=0x1234\nobject_array_rva=0x4567\n"
            "network_version_collect=1\nnetwork_version_getter_rva=0x1000\n"
            "process_event_vtable_index=76\nprocess_event_rva=0x2000\n"
            "game_rpc_sample_capture=1\ngame_rpc_native_capture=1\n"
            "character_load_enabled=1\ncharacter_make_path_prefix=abcd\n"
            "field_next_offset=24\nsdk_hotkey=1\nsdk_live_hotkey=1\nsdk_timeout_seconds=600\n",
            encoding="utf-8",
        )
        return image, profile

    def test_update_resets_addresses_and_calls_preserving_operator_settings(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            image, profile = self.fixture(root)
            before = profile.read_bytes()
            output = root / "updated.ini"
            result = prepare_profile_update(image, profile, output)
            values = dict(line.split("=", 1) for line in output.read_text().splitlines()
                          if line and line[0] != "#")
            self.assertEqual(result["exe_sha256"], hashlib.sha256(image.read_bytes()).hexdigest())
            self.assertFalse(result["layout_verified"])
            self.assertEqual(result["status"], "runtime_validation_required")
            for key in ("name_pool_rva", "object_array_rva", "process_event_rva",
                        "network_version_getter_rva", "network_version_collect",
                        "game_rpc_sample_capture", "game_rpc_native_capture", "character_load_enabled"):
                self.assertEqual(values[key], "0", key)
            self.assertEqual(values["process_event_vtable_index"], "-1")
            self.assertEqual(values["character_make_path_prefix"], "")
            self.assertEqual(values["field_next_offset"], "24")
            self.assertEqual(values["sdk_live_hotkey"], "1")
            self.assertEqual(profile.read_bytes(), before)

    def test_rejects_wrong_image_output_and_unchanged_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            image, profile = self.fixture(root)
            with self.assertRaisesRegex(CodegenError, "outside"):
                prepare_profile_update(image, profile, image.parent / "new.ini")
            with self.assertRaisesRegex(CodegenError, "separate"):
                prepare_profile_update(image, profile, profile)
            output = root / "new.ini"
            prepare_profile_update(image, profile, output)
            with self.assertRaisesRegex(CodegenError, "already exists"):
                prepare_profile_update(image, profile, output)
            with self.assertRaisesRegex(CodegenError, "already matches"):
                prepare_profile_update(image, output, root / "same.ini")
            image.write_bytes(b"invalid")
            with self.assertRaisesRegex(CodegenError, "PE image"):
                prepare_profile_update(image, profile, root / "invalid.ini")

    def test_cli_emits_reviewable_profile_update(self):
        from contextlib import redirect_stdout
        import io
        from tools.ebon_cli import main
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            image, profile = self.fixture(root)
            with redirect_stdout(io.StringIO()) as stream:
                code = main(["prepare-profile-update", "--exe", str(image),
                             "--profile", str(profile), "--out", str(root / "new.ini")])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(stream.getvalue())["status"], "runtime_validation_required")
