"""Runs the actual DLL in an isolated, hidden host; never targets the game."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from tools.ebon.sdk_codegen import generate_sdk

ROOT = Path(__file__).resolve().parents[1]
BUILD = Path(os.environ.get("EBON_TEST_BUILD_DIR", ROOT / "build"))
HOST = BUILD / "EbonDllSelfTest.exe"
DLL = BUILD / "EbonDumper.dll"
CONSOLE = BUILD / "EbonLogConsole.exe"

KEY_INPUT_SCRIPT = r'''
import ctypes
from ctypes import wintypes as w
import json
import sys
import time
k = ctypes.WinDLL("kernel32", use_last_error=True)
class Key(ctypes.Structure):
    _fields_ = [("down", w.BOOL), ("repeat", w.WORD), ("vk", w.WORD),
                ("scan", w.WORD), ("char", w.WCHAR), ("control", w.DWORD)]
class Event(ctypes.Union):
    _fields_ = [("key", Key), ("padding", ctypes.c_byte * 16)]
class Record(ctypes.Structure):
    _fields_ = [("kind", w.WORD), ("event", Event)]
k.AttachConsole.argtypes = [w.DWORD]
k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
k.CreateFileW.restype = w.HANDLE
k.WriteConsoleInputW.argtypes = [w.HANDLE, ctypes.POINTER(Record), w.DWORD, ctypes.POINTER(w.DWORD)]
k.CloseHandle.argtypes = [w.HANDLE]
class Coord(ctypes.Structure):
    _fields_ = [("x", w.SHORT), ("y", w.SHORT)]
k.ReadConsoleOutputCharacterW.argtypes = [w.HANDLE, w.LPWSTR, w.DWORD, Coord, ctypes.POINTER(w.DWORD)]
k.FreeConsole()
if not k.AttachConsole(int(sys.argv[1])):
    raise ctypes.WinError(ctypes.get_last_error())
h = k.CreateFileW("CONIN$", 0xC0000000, 3, None, 3, 0, None)
if h == w.HANDLE(-1).value:
    raise ctypes.WinError(ctypes.get_last_error())
records = (Record * 10)()
for row, (vk, down) in zip(records, [(0x74, True), (0x74, True), (0x74, False),
                                    (0x78, True), (0x78, False), (0x75, True),
                                    (0x75, True), (0x75, False), (0x75, True), (0x75, False)]):
    row.kind = 1
    row.event.key = Key(down, 4 if down else 1, vk, 0, "\0", 0)
written = w.DWORD()
if not k.WriteConsoleInputW(h, records, len(records), ctypes.byref(written)) or written.value != len(records):
    raise ctypes.WinError(ctypes.get_last_error())
k.CloseHandle(h)
h = k.CreateFileW("CONOUT$", 0x80000000, 3, None, 3, 0, None)
screen = ctypes.create_unicode_buffer(32768)
deadline = time.monotonic() + 5
while True:
    if not k.ReadConsoleOutputCharacterW(h, screen, len(screen) - 1, Coord(0, 0), ctypes.byref(written)):
        raise ctypes.WinError(ctypes.get_last_error())
    text = screen[:written.value]
    if "F5 queued" in text and "F9 queued" in text and text.count("F6 queued") >= 2:
        print(json.dumps({"f5": text.count("F5 queued"), "f6": text.count("F6 queued"), "f9": text.count("F9 queued")}))
        break
    if time.monotonic() >= deadline:
        raise RuntimeError("Console did not display both hotkey requests")
    time.sleep(0.05)
k.CloseHandle(h)
k.FreeConsole()
'''


@unittest.skipUnless(os.name == "nt" and HOST.is_file() and DLL.is_file(), "build the Windows DLL self-test first")
class DllCaptureTests(unittest.TestCase):
    def run_capture(self, root: Path, mode: str, capture_name: str = "capture") -> Path:
        dll = root / "EbonDumper.dll"
        shutil.copy2(DLL, dll)
        output = root / capture_name
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        startup.wShowWindow = 0
        result = subprocess.run(
            [str(HOST), mode, str(dll), str(output)],
            capture_output=True, text=True, timeout=15,
            startupinfo=startup, creationflags=subprocess.CREATE_NEW_CONSOLE,
        )
        log = (root / "fixture.log").read_text(encoding="utf-8") if (root / "fixture.log").is_file() else ""
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr + log)
        return output

    def test_updated_hash_binding_still_requires_validated_reflection(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-hash-bound-") as temporary:
            output = self.run_capture(Path(temporary), "hash_bound")
            binding = json.loads((output / "module_validation.json").read_text())
            state = json.loads((output / "dump_state.json").read_text())
            self.assertEqual(binding["status"], "matched")
            self.assertEqual(binding["expected_sha256"], binding["actual_sha256"])
            self.assertFalse(binding["layout_verified"])
            self.assertTrue(state["success"])
            self.assertTrue(state["layout_verified"])
            self.assertTrue(state["property_layout_verified"])

    def test_new_build_discovers_cleared_bindings_and_reuses_validated_profile_cache(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-hash-mismatch-") as temporary:
            root = Path(temporary)
            output = self.run_capture(root, "hash_mismatch", "capture-first")
            binding = json.loads((output / "module_validation.json").read_text(encoding="utf-8"))
            state = json.loads((output / "dump_state.json").read_text(encoding="utf-8"))
            self.assertEqual(binding["status"], "matched")
            self.assertTrue(binding["automatic_profile"])
            self.assertFalse(binding["profile_cache_loaded"])
            self.assertEqual(binding["template_sha256"], "0" * 64)
            self.assertEqual(binding["expected_sha256"], binding["actual_sha256"])
            self.assertIn(state["status"], ("complete", "complete_with_unresolved"))
            self.assertTrue(state["layout_verified"])
            self.assertTrue(state["property_layout_verified"])
            self.assertTrue(state["function_layout_verified"])
            self.assertTrue(state["function_layout_inferred"])
            functions = [row for row in map(json.loads, (output / "types.jsonl").read_text().splitlines())
                         if row["kind"] == "function"]
            loader = json.loads((output / 'character_loader_ready.json').read_text())
            self.assertFalse(loader['enabled'])
            self.assertEqual(loader['status'], 'unavailable')
            self.assertIn('unverified', loader['error'])
            self.assertEqual(len(functions), 16)
            self.assertEqual({row["parameter_size"] for row in functions}, {0, 4, 8, 12})
            self.assertTrue(all(row["flags"] is not None and row["native_rva"] is not None for row in functions))
            cache = Path(binding["profile_cache_path"])
            self.assertTrue(cache.is_file())
            cache_text = cache.read_text(encoding="utf-8")
            self.assertIn(binding["actual_sha256"], cache_text)
            self.assertIn("name_pool_rva=", cache_text)
            self.assertIn("function_params_size_offset=182", cache_text)
            second = self.run_capture(root, "hash_mismatch_repeat", "capture-second")
            second_binding = json.loads((second / "module_validation.json").read_text(encoding="utf-8"))
            second_state = json.loads((second / "dump_state.json").read_text(encoding="utf-8"))
            self.assertTrue(second_binding["automatic_profile"])
            self.assertTrue(second_binding["profile_cache_loaded"])
            self.assertTrue(second_state["success"])
            self.assertTrue(second_state["function_layout_verified"])
            self.assertFalse(second_state["function_layout_inferred"])
            self.assertEqual(second_binding["profile_cache_path"], str(cache))

    def test_new_build_discovers_shifted_function_layout(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-shifted-functions-") as temporary:
            output = self.run_capture(Path(temporary), "hash_mismatch_shifted")
            state = json.loads((output / "dump_state.json").read_text())
            self.assertTrue(state["success"])
            self.assertTrue(state["function_layout_verified"])
            self.assertEqual(state["function_layout"]["flags"], 184)
            self.assertEqual(state["function_layout"]["parameter_size"], 190)
            self.assertEqual(state["function_layout"]["native"], 224)
            generate_sdk(output, Path(temporary) / "sdk")

    def test_ambiguous_function_layout_stops_without_repeated_capture(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-ambiguous-functions-") as temporary:
            root = Path(temporary)
            output = self.run_capture(root, "hash_mismatch_ambiguous")
            state = json.loads((output / "dump_state.json").read_text())
            self.assertFalse(state["success"])
            self.assertFalse(state["function_layout_verified"])
            self.assertIn("ambiguous", state["function_layout_error"])
            self.assertEqual((root / "fixture.log").read_text().count("discovery attempt"), 1)

    def test_obsolete_cache_is_ignored_and_replaced(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-legacy-function-cache-") as temporary:
            root = Path(temporary)
            first = self.run_capture(root, "hash_mismatch", "first")
            binding = json.loads((first / "module_validation.json").read_text())
            cache = Path(binding["profile_cache_path"])
            lines = [line.replace("EbonCurrentBuild-v1", "ObsoleteCache-v1")
                     for line in cache.read_text().splitlines() if not line.startswith("function_")]
            cache.write_text("\n".join(lines) + "\n")
            second = self.run_capture(root, "hash_mismatch", "second")
            state = json.loads((second / "dump_state.json").read_text())
            self.assertTrue(state["success"])
            self.assertTrue(state["function_layout_inferred"])
            self.assertIn("format=EbonCurrentBuild-v1", cache.read_text())

    def test_wrong_cached_function_offset_is_revalidated(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-wrong-function-cache-") as temporary:
            root = Path(temporary)
            first = self.run_capture(root, "hash_mismatch", "first")
            binding = json.loads((first / "module_validation.json").read_text())
            cache = Path(binding["profile_cache_path"])
            cache.write_text(cache.read_text().replace("function_params_size_offset=182", "function_params_size_offset=184"))
            second = self.run_capture(root, "hash_mismatch_repeat", "second")
            state = json.loads((second / "dump_state.json").read_text())
            self.assertTrue(state["success"])
            self.assertTrue(state["function_layout_inferred"])
            self.assertEqual(state["function_layout"]["parameter_size"], 182)

    def test_current_cache_wrong_globals_fall_back_and_new_hash_overwrites_same_file(self):
        with tempfile.TemporaryDirectory(prefix="ebon-current-cache-") as temporary:
            root = Path(temporary)
            first = self.run_capture(root, "hash_mismatch", "first")
            binding = json.loads((first / 'module_validation.json').read_text())
            cache = Path(binding['profile_cache_path'])
            from tools.ebon.config import load_profile
            values = load_profile(cache)
            values['name_pool_rva'] = '0x1000'
            values['object_array_rva'] = '0x2000'
            cache.write_text(''.join(f'{key}={value}\n' for key, value in values.items()))
            second = self.run_capture(root, 'hash_mismatch_repeat', 'second')
            self.assertTrue(json.loads((second/'dump_state.json').read_text())['success'])
            values = load_profile(cache)
            self.assertNotEqual(values['name_pool_rva'], '0x1000')
            values['exe_sha256'] = 'f' * 64
            cache.write_text(''.join(f'{key}={value}\n' for key, value in values.items()))
            third = self.run_capture(root, 'hash_mismatch', 'third')
            self.assertFalse(json.loads((third/'module_validation.json').read_text())['profile_cache_loaded'])
            self.assertEqual(load_profile(cache)['exe_sha256'], binding['actual_sha256'])
            self.assertFalse((root/'.versions').exists())
            self.assertEqual(list(root.glob('.current_build.*')), [cache])

    def test_dll_discovers_collects_and_generates_sdk(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-complete-") as temporary:
            root = Path(temporary)
            output = self.run_capture(root, "complete")
            state = json.loads((output / "dump_state.json").read_text(encoding="utf-8"))
            self.assertTrue(state["success"])
            self.assertEqual(state["objects"], 6)
            self.assertGreater(state["properties"], 0)
            generate_sdk(output, root / "sdk")
            self.assertTrue((root / "sdk" / "SDK.hpp").is_file())

    def test_sdk_waits_for_f5_and_repeat_keeps_the_first_capture(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-sdk-hotkey-") as temporary:
            root = Path(temporary)
            output = self.run_capture(root, "sdk_hotkey")
            listener = json.loads((output / "sdk_hotkey_state.json").read_text())
            self.assertEqual(listener["status"], "armed")
            self.assertEqual(listener["key"], "F5")
            self.assertEqual(listener["runs"], 2)
            self.assertTrue(listener["last_success"])
            for capture, sdk in ((output, root / "sdk"), (output / "sdk_snapshot_1", root / "sdk-repeat")):
                generate_sdk(capture, sdk)
                self.assertTrue((sdk / "SDK.hpp").is_file())
            self.assertFalse((output / "sdk_snapshot_2").exists())

    def test_failed_f5_capture_can_retry_without_reinjecting(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-sdk-retry-") as temporary:
            output = self.run_capture(Path(temporary), "sdk_hotkey_retry")
            failure = json.loads((output / "dump_state.failed_1.json").read_text())
            self.assertFalse(failure["success"])
            listener = json.loads((output / "sdk_hotkey_state.json").read_text())
            self.assertEqual(listener["runs"], 3)
            self.assertTrue(listener["last_success"])

    def test_f6_capture_ignores_f5_timeout_and_stops_on_second_press(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-sdk-live-") as temporary:
            output = self.run_capture(Path(temporary), "sdk_live_cancel")
            live = json.loads((output / "sdk_live_state.json").read_text())
            listener = json.loads((output / "sdk_hotkey_state.json").read_text())
            self.assertEqual(live["status"], "stopped")
            self.assertEqual(live["key"], "F6")
            self.assertEqual(live["runs"], 1)
            self.assertFalse(live["last_success"])
            self.assertEqual(listener["status"], "armed")
            stopped = json.loads((output / "dump_state.cancelled_1.json").read_text())
            self.assertEqual(stopped["status"], "cancelled")
            self.assertTrue(stopped["unbounded_capture"])

    def test_f6_unbounded_capture_completes_and_generates_sdk(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-sdk-live-complete-") as temporary:
            root = Path(temporary)
            output = self.run_capture(root, "sdk_live_complete")
            live = json.loads((output / "sdk_live_state.json").read_text())
            listener = json.loads((output / "sdk_hotkey_state.json").read_text())
            capture = json.loads((output / "dump_state.json").read_text())
            self.assertEqual(live["status"], "complete")
            self.assertTrue(live["last_success"])
            self.assertEqual(listener["runs"], 1)
            self.assertTrue(listener["last_success"])
            self.assertTrue(capture["unbounded_capture"])
            self.assertIsNone(capture["capture_timeout_seconds"])
            progress = capture["network_scan_progress"]
            scan = json.loads((output / "network_metadata.json").read_text())["runtime_scan"]
            self.assertEqual(progress["nodes"], scan["nodes"])
            self.assertEqual(progress["pending_nodes"], 0)
            self.assertEqual(progress["traversal_bytes"], scan["traversal_bytes"])
            generate_sdk(output, root / "sdk")
            self.assertTrue((root / "sdk" / "SDK.hpp").is_file())

    def test_f6_can_cancel_a_repeat_capture_after_f5_startup(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-sdk-live-repeat-") as temporary:
            output = self.run_capture(Path(temporary), "sdk_live_repeat_cancel")
            live = json.loads((output / "sdk_live_state.json").read_text())
            listener = json.loads((output / "sdk_hotkey_state.json").read_text())
            snapshot = json.loads((output / "sdk_snapshot_1" / "dump_state.json").read_text())
            self.assertEqual(live["status"], "stopped")
            self.assertEqual(live["runs"], 1)
            self.assertEqual(listener["runs"], 2)
            self.assertFalse(listener["last_success"])
            self.assertEqual(snapshot["status"], "cancelled")

    @unittest.skipUnless(CONSOLE.is_file(), "build the log console first")
    def test_log_console_generates_and_updates_cpp_sdk_body_without_injection_cli(self):
        with tempfile.TemporaryDirectory(prefix="ebon-sdk-body-") as temporary:
            root = Path(temporary)
            output = self.run_capture(root, "sdk_hotkey")
            sdk = root / "CppSDK"
            log = root / "publisher.log"
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = 0
            viewer = subprocess.Popen([str(CONSOLE), "--pid", str(os.getpid()), "--log", str(log),
                                       "--request-dir", str(output), "--sdk-output", str(sdk)],
                                      startupinfo=startup, creationflags=subprocess.CREATE_NEW_CONSOLE)
            publisher_pid = None
            def wait_body(run):
                nonlocal publisher_pid
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    try:
                        state = json.loads((output / "sdk_body_state.json").read_text())
                        publisher_pid = state["publisher_pid"]
                        if state.get("runs") == run and state["status"] in {"complete", "failed"}:
                            self.assertTrue(state["success"], state)
                            return state
                    except (OSError, json.JSONDecodeError):
                        pass
                    time.sleep(0.05)
                self.fail("C++ SDK body publisher did not finish: " + (log.read_text() if log.exists() else "no publisher log"))
            try:
                wait_body(2)
                for name in ("SDK.hpp", "Types.hpp", "Runtime.cpp", "sdk_manifest.json"):
                    self.assertTrue((sdk / name).is_file())
                (sdk / "keep.txt").write_text("previous output")
                listener_path = output / "sdk_hotkey_state.json"
                listener = json.loads(listener_path.read_text())
                listener.update(runs=3, last_output=str(output))
                listener_path.write_text(json.dumps(listener))
                state = wait_body(3)
                self.assertIsNone(state["backup_directory"])
                self.assertEqual(list(sdk.parent.glob("CppSDK.previous_*")), [])
                self.assertEqual(json.loads((sdk / "sdk_manifest.json").read_text())["source_capture"], str(output))
            finally:
                viewer.terminate()
                viewer.wait(timeout=5)
                if publisher_pid:
                    from tools.watch_sdk import ProcessWatch
                    publisher = ProcessWatch(publisher_pid)
                    try:
                        deadline = time.monotonic() + 5
                        while publisher.alive() and time.monotonic() < deadline:
                            time.sleep(0.05)
                    finally:
                        publisher.close()

    @unittest.skipUnless(CONSOLE.is_file(), "build the log console first")
    def test_terminal_routes_f5_and_f9_and_ignores_held_key_repeats(self):
        with tempfile.TemporaryDirectory(prefix="ebon-console-hotkeys-") as temporary:
            root = Path(temporary)
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = 0
            viewer = subprocess.Popen(
                [str(CONSOLE), "--pid", str(os.getpid()), "--log", str(root / "console.log"),
                 "--request-dir", str(root)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                startupinfo=startup, creationflags=subprocess.CREATE_NEW_CONSOLE,
            )
            try:
                # Wait for the viewer to own its console input before writing events.
                time.sleep(0.5)
                result = subprocess.run([sys.executable, "-c", KEY_INPUT_SCRIPT, str(viewer.pid)],
                                        capture_output=True, text=True, timeout=5,
                                        creationflags=subprocess.CREATE_NO_WINDOW)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                deadline = time.monotonic() + 5
                live_requests = (root / "sdk_live_toggle_1.request", root / "sdk_live_toggle_2.request")
                while not ((root / "sdk_dump.request").is_file() and (root / "aes_hunt.request").is_file()
                           and all(path.is_file() for path in live_requests)):
                    self.assertIsNone(viewer.poll(), "log console exited before queuing the hotkeys")
                    self.assertLess(time.monotonic(), deadline, "F5/F6/F9 did not queue their request files")
                    time.sleep(0.05)
                time.sleep(0.1)
            finally:
                viewer.terminate()
                stdout, stderr = viewer.communicate(timeout=5)
            counts = json.loads(result.stdout)
            self.assertEqual(counts, {"f5": 1, "f6": 2, "f9": 1}, stdout + stderr)

    def test_dll_missing_layout_times_out_with_diagnostics(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-missing-") as temporary:
            output = self.run_capture(Path(temporary), "missing")
            state = json.loads((output / "dump_state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["status"], "failed")
            self.assertFalse(state["success"])
            self.assertTrue(any("found 0" in error for error in state["errors"]))
            self.assertFalse((output / "objects.jsonl").exists())

    def test_dll_retries_until_property_registration_finishes(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-registration-") as temporary:
            root = Path(temporary)
            output = self.run_capture(root, "delayed")
            state = json.loads((output / "dump_state.json").read_text(encoding="utf-8"))
            self.assertTrue(state["success"])
            self.assertGreater(state["properties"], 0)
            self.assertIn("metadata is not ready", (root / "fixture.log").read_text(encoding="utf-8"))


    def test_resource_watcher_serves_requests_before_initial_sdk_capture(self):
        with tempfile.TemporaryDirectory(prefix="ebon-dll-resources-") as temporary:
            output = self.run_capture(Path(temporary), "resources")
            startup = json.loads((output / "dump_state.json").read_text(encoding="utf-8"))
            self.assertEqual(startup["phase"], "sdk_hotkey")
            self.assertFalse(startup["success"])
            self.assertFalse((output / "objects.jsonl").exists())
            for serial in (1, 2):
                capture = output / "resources" / f"res_{serial}"
                state = json.loads((capture / "resource_state.json").read_text(encoding="utf-8"))
                self.assertEqual(state["status"], "no_resources")
                self.assertFalse(state["success"])
                self.assertEqual(state["resources"], 0)
                self.assertTrue((capture / "reflection" / "objects.jsonl").is_file())
                self.assertTrue((capture / "character_skins" / "resources.jsonl").is_file())
                details = json.loads((capture / "resource_capture_info.json").read_text(encoding="utf-8"))
                if serial == 1:
                    self.assertEqual((details["scenario"], details["step"], details["target"]),
                                     ("swap", "before", "/Game/Missing"))
                else:
                    self.assertEqual(details["target"], "")
            self.assertFalse((output / "resource_capture.request").exists())


if __name__ == "__main__":
    unittest.main()
