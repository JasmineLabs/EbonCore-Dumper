"""Command-line utilities for building an EbonCore C++ SDK from a runtime dump."""

from __future__ import annotations

import argparse
import fnmatch
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time
from datetime import datetime

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from tools.ebon.sdk_codegen import CodegenError, generate_sdk
from tools.ebon.cpp_sdk import generate_cpp_sdk
from tools.ebon.containers import ContainerError, PakFile, UtocFile, _write_output
from tools.ebon.network_version import checked_network_version
from tools.ebon.resource_bundle import BundleLimits, dump_resources
from tools.ebon.resource_bodies import export_resource_bodies
from tools.ebon.oodle import OodleDecoder, bundled_decoder
from tools.ebon.feature_capture import audit_feature_capture
from tools.ebon.battle_assets import export_battle_assets, _package, package_file_patterns
from tools.ebon.gameplay_audit import audit_gameplay_captures
from tools.ebon.character_capture import audit_character_captures
from tools.ebon.character_roster import export_character_roster
from tools.ebon.character_request import request_character
from tools.ebon.sdk_merge import merge_sdk_captures
from tools.ebon.config import load_profile
from tools.ebon.outputs import prune_outputs
from tools.ebon.gameplay_case import export_gameplay_case, verify_gameplay_case
from tools.ebon.build_diff import compare_client_builds
from tools.ebon.gameplay_audit import MAX_RECORD, _json


def _write_new(path: Path, value: dict) -> None:
    try:
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n")
    except FileExistsError as exc:
        raise CodegenError(f"refusing to overwrite existing output: {path}") from exc


def _write_report(output, result, captures=()):
    path = Path(output).resolve()
    if any(path.is_relative_to(Path(source).resolve()) for source in captures if source):
        raise CodegenError("report output must be outside all source captures")
    data = (json.dumps(result, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
    if len(data) > MAX_RECORD:
        raise CodegenError("report exceeds 64 MiB; narrow the selected scope")
    _write_output(path, data, overwrite=False)
    print(json.dumps({"report": str(path), "format": result["format"], "status": result.get("status", "written")}, ensure_ascii=False))


def inventory_resources(client: Path, output: Path, key_env: str) -> dict:
    client = client.resolve()
    output = output.resolve()
    if not client.is_dir():
        raise CodegenError(f"client directory does not exist: {client}")
    protected_root = next(
        (parent for parent in (client, *client.parents) if parent.name.casefold() == "neverness to everness"),
        client,
    )
    if output == protected_root or protected_root in output.parents:
        raise CodegenError("inventory output must be outside the read-only client directory")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise CodegenError(f"inventory output must be new or empty: {output}")
    pak_paths = sorted(client.rglob("*.pak"))
    toc_paths = sorted(client.rglob("*.utoc"))
    if not pak_paths and not toc_paths:
        raise CodegenError(f"no .pak or .utoc files found under {client}")
    key = os.environ.get(key_env)
    decoder_provenance = getattr(decompressor, 'provenance', None)
    output.mkdir(parents=True, exist_ok=True)
    errors: list[dict] = []
    unresolved: list[dict] = []
    containers = 0
    pak_rows = 0
    toc_rows = 0

    streams = []
    try:
        for filename in (
            "resource_containers.jsonl",
            "pak_entries.jsonl",
            "iostore_chunks.jsonl",
            "iostore_directories.jsonl",
        ):
            streams.append((output / filename).open("x", encoding="utf-8", newline="\n"))
        inventory, pak_entries, toc_chunks, toc_directories = streams
        for path in [*pak_paths, *toc_paths]:
            relative = path.relative_to(client).as_posix()
            try:
                if path.suffix.casefold() == ".pak":
                    container = PakFile(path, key=key)
                    info = dict(container.info)
                    info["relative_path"] = relative
                    _write_new_line(inventory, info)
                    containers += 1
                    if info["encrypted_index"] and key is None:
                        unresolved.append({"container": relative, "reason": "encrypted_index_requires_verified_key"})
                        continue
                    for entry in container.entries():
                        row = entry.to_dict()
                        row["container"] = relative
                        _write_new_line(pak_entries, row)
                        pak_rows += 1
                else:
                    container = UtocFile(path, key=key)
                    info = dict(container.info)
                    info["relative_path"] = relative
                    ucas = path.with_suffix(".ucas")
                    info["ucas_exists"] = ucas.is_file()
                    info["ucas_size"] = ucas.stat().st_size if ucas.is_file() else None
                    _write_new_line(inventory, info)
                    containers += 1
                    for chunk in container.chunks():
                        chunk["container"] = relative
                        _write_new_line(toc_chunks, chunk)
                        toc_rows += 1
                    if info["indexed"] and info["directory_index_size"]:
                        try:
                            directories = container.directories()
                        except ContainerError as exc:
                            unresolved.append({"container": relative, "reason": str(exc)})
                        else:
                            for item in directories:
                                item["container"] = relative
                                _write_new_line(toc_directories, item)
            except (ContainerError, OSError) as exc:
                errors.append({"container": relative, "error": str(exc)})
        for stream in streams:
            stream.flush()
    except (ContainerError, OSError) as exc:
        errors.append({"error": str(exc)})
    finally:
        for stream in streams:
            stream.close()

    result = {
        "status": _inventory_status(errors, unresolved),
        "client": str(client),
        "container_count": containers,
        "pak_entry_count": pak_rows,
        "iostore_chunk_count": toc_rows,
        "unresolved_count": len(unresolved),
        "unresolved": unresolved,
        "aes_key_environment_variable": key_env if key is not None else None,
        "errors": errors,
        "limitations": [
            "Container inventories do not deserialize Unreal assets.",
            "IoStore chunk exports are raw chunks, not reconstructed .uasset/.uexp packages.",
            "No signature validation or completeness claim is made.",
        ],
    }
    _write_new(output / "resource_inventory_state.json", result)
    return result


def extract_pak(
    container_path: Path,
    output: Path,
    key_env: str,
    patterns: list[str],
    max_files: int,
    max_file_mb: int,
    max_total_mb: int,
    decompressor=None,
) -> dict:
    container_path = container_path.resolve()
    output = output.resolve()
    if not patterns:
        raise CodegenError("at least one --include pattern is required")
    if not 1 <= max_files <= 100_000 or not 1 <= max_file_mb <= 4096 or not 1 <= max_total_mb <= 32768:
        raise CodegenError("extraction limits are outside the supported bounds")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise CodegenError(f"extraction output must be new or empty: {output}")
    install_root = next(
        (parent for parent in (container_path.parent, *container_path.parents) if parent.name.casefold() == "neverness to everness"),
        None,
    )
    if install_root and (output == install_root or install_root in output.parents):
        raise CodegenError("extraction output must be outside the read-only client installation")

    output.mkdir(parents=True, exist_ok=True)
    key = os.environ.get(key_env)
    extracted = 0
    bytes_written = 0
    attempted = 0
    unresolved: list[dict] = []
    errors: list[dict] = []
    matched = 0
    manifest_path = output / "pak_extraction.jsonl"
    with manifest_path.open("x", encoding="utf-8", newline="\n") as manifest:
        try:
            container = PakFile(container_path, key=key, decompressor=decompressor)
            decoder_provenance = getattr(container.decompressor, 'provenance', None)
            entries = container.entries()
            for entry in entries:
                if not any(fnmatch.fnmatchcase(entry.path.casefold(), p.casefold()) for p in patterns):
                    continue
                matched += 1
                if entry.deleted:
                    unresolved.append({"path": entry.path, "reason": "deleted_pak_entry"})
                    continue
                if attempted >= max_files:
                    unresolved.append({"reason": "max_files_limit_reached"})
                    break
                if entry.uncompressed_size > max_file_mb * 1024 * 1024:
                    unresolved.append({"path": entry.path, "reason": "max_file_size_limit_reached"})
                    continue
                if bytes_written + entry.uncompressed_size > max_total_mb * 1024 * 1024:
                    unresolved.append({"reason": "max_total_size_limit_reached"})
                    break
                attempted += 1
                try:
                    destination = container.extract(entry, output, overwrite=False, max_bytes=max_file_mb * 1024 * 1024)
                except ContainerError as exc:
                    errors.append({"path": entry.path, "error": str(exc)})
                    if len(errors) >= 200:
                        unresolved.append({"reason": "error_report_limit_reached"})
                        break
                else:
                    bytes_written += entry.uncompressed_size
                    extracted += 1
                    _write_new_line(
                        manifest,
                        {"path": entry.path, "bytes": entry.uncompressed_size, "output": str(destination.relative_to(output))},
                    )
        except ContainerError as exc:
            unresolved.append({"container": str(container_path), "reason": str(exc)})

    result = {
        "status": _inventory_status(errors, unresolved),
        "container": str(container_path),
        "include_patterns": patterns,
        "matched": matched,
        "attempted": attempted,
        "extracted": extracted,
        "bytes_written": bytes_written,
        "key_environment_variable": key_env if key is not None else None,
        "unresolved": unresolved,
        "errors": errors,
        "decompressor": decoder_provenance,
        "limitations": [],
    }
    _write_new(output / "pak_extraction_state.json", result)
    return result


def _inventory_status(errors: list[dict], unresolved: list[dict]) -> str:
    """Errors dominate; unresolved containers still count as a usable inventory."""
    if errors:
        return "complete_with_errors"
    if unresolved:
        return "complete_with_unresolved"
    return "complete"


def _write_new_line(stream, value: dict) -> None:
    stream.write(json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n")


def capture_sdk(executable: Path, pid: int, profile: Path, dump: Path, sdk: Path | None) -> int:
    if not executable.is_file():
        raise CodegenError(f"native dumper executable does not exist: {executable}")
    if dump.exists() and any(dump.iterdir()):
        raise CodegenError(f"dump output must be a new or empty directory: {dump}")
    command = [str(executable), "--pid", str(pid), "--profile", str(profile), "--out", str(dump)]
    reflection_root = PROJECT_ROOT / 'out/reflection'
    if dump.resolve().parent == reflection_root.resolve():
        prune_outputs(reflection_root, keep=2, protected=(dump,))
    completed = subprocess.run(command, check=False)
    if dump.resolve().parent == reflection_root.resolve():
        prune_outputs(reflection_root, protected=(dump,))
    if completed.returncode:
        return completed.returncode
    if sdk is not None:
        from tools.ebon.sdk_publish import publish_cpp_sdk
        result = publish_cpp_sdk(dump, sdk)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


def inject_and_dump(
    injector: Path,
    dumper: Path,
    game: str,
    profile: Path,
    dump: Path,
    sdk: Path | None,
    seconds: int = 900,
    min_modules: int = 24,
    log_path: Path | None = None,
    injector_args: list[str] | None = None,
    wait_aes: bool = False,
    aes_wait_seconds: float = 180.0,
    wait_network_version: bool = False,
    network_version_wait_seconds: float = 600.0,
    use_hotkey_publisher: bool = False,
    protected_captures=(),
) -> int:
    if wait_aes and (not math.isfinite(aes_wait_seconds) or aes_wait_seconds <= 0):
        raise CodegenError("AES wait timeout must be positive and finite")
    if wait_network_version and (not math.isfinite(network_version_wait_seconds) or network_version_wait_seconds <= 0):
        raise CodegenError("NetworkVersion wait timeout must be positive and finite")
    if not injector.is_file():
        raise CodegenError(f"injector executable does not exist: {injector}")
    if not dumper.is_file():
        raise CodegenError(f"dumper DLL does not exist: {dumper}")
    if dump.exists() and any(dump.iterdir()):
        raise CodegenError(f"dump output must be a new or empty directory: {dump}")
    command = [
        str(injector),
        "--dumper",
        str(dumper),
        "--game",
        game,
        "--profile",
        str(profile),
        "--out",
        str(dump),
        "--seconds",
        str(seconds),
        "--min-modules",
        str(min_modules),
    ]
    if log_path:
        command.extend(["--log", str(log_path)])
    if injector_args:
        command.extend(injector_args)
    reflection_root = PROJECT_ROOT / 'out/reflection'
    protected = (dump, *protected_captures)
    if dump.resolve().parent == reflection_root.resolve():
        prune_outputs(reflection_root, keep=2, protected=protected)
    completed = subprocess.run(command, check=False)
    if dump.resolve().parent == reflection_root.resolve():
        prune_outputs(reflection_root, protected=protected)
    if completed.returncode:
        return completed.returncode
    # AES has an independent worker; an AES-only run must not wait for F5.
    if wait_aes and sdk is None and not use_hotkey_publisher:
        aes_state = wait_for_aes(dump, timeout=aes_wait_seconds)
        if wait_network_version:
            version = wait_for_network_version(dump, network_version_wait_seconds)
            print(json.dumps(version, ensure_ascii=False, indent=2))
        return 0 if aes_state.get("success") else 1
    # LoadLibrary completion is asynchronous: the injected worker may still be
    # discovering/collecting, and its first state file is a progress checkpoint.
    delay = 0
    if injector_args and "--capture-delay" in injector_args:
        delay = int(injector_args[injector_args.index("--capture-delay") + 1])
    state = wait_for_capture(dump, timeout=300 + delay)
    aes_state = wait_for_aes(dump, timeout=aes_wait_seconds) if wait_aes else None
    if not state.get("success"):
        print(json.dumps(state, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1
    if wait_network_version:
        version=wait_for_network_version(dump,network_version_wait_seconds)
        print(json.dumps(version,ensure_ascii=False,indent=2))
    if use_hotkey_publisher:
        body = wait_for_sdk_body(dump)
        print(f"C++ SDK ready: {body['sdk_output']}", flush=True)
    elif sdk is not None:
        from tools.ebon.sdk_publish import publish_cpp_sdk
        result = publish_cpp_sdk(dump, sdk)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    if dump.resolve().parent == reflection_root.resolve():
        prune_outputs(reflection_root, protected=protected)
    return 0 if aes_state is None or aes_state.get("success") else 1


def wait_for_sdk_body(dump: Path, timeout: float = 600.0) -> dict:
    deadline = time.monotonic() + timeout
    last_status = None
    while time.monotonic() < deadline:
        try:
            state = json.loads((dump / "sdk_body_state.json").read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            time.sleep(0.5)
            continue
        if not isinstance(state, dict) or state.get("format") != "EbonSdkBody-v1":
            time.sleep(0.5)
            continue
        status = state.get("status")
        if status == "failed":
            raise CodegenError("C++ SDK publisher failed: " + str(state.get("error", "inspect sdk_body_state.json")))
        if status == "complete" and state.get("success") is True:
            if not (Path(state["sdk_output"]) / "SDK.hpp").is_file():
                raise CodegenError("C++ SDK publisher reported success but SDK.hpp is missing")
            return state
        if status != last_status:
            print(f"C++ SDK: {status}; independent F5 publisher", flush=True)
            last_status = status
        time.sleep(0.5)
    raise CodegenError(f"C++ SDK publisher did not finish within {timeout:g} seconds; inspect {dump / 'sdk_body_state.json'}")


def _uses_sdk_hotkey(profile: Path) -> bool:
    try:
        return int(load_profile(profile).get('sdk_hotkey', '1'), 0) != 0
    except OSError:
        return True
    except ValueError as error:
        raise CodegenError('invalid profile: ' + str(error)) from error


def wait_for_aes(dump: Path, timeout: float = 180.0) -> dict:
    if not math.isfinite(timeout) or timeout <= 0:
        raise CodegenError("AES wait timeout must be positive and finite")
    deadline = time.monotonic() + timeout
    state_path = dump / "aes" / "aes_state.json"
    hotkey_path = dump / "aes_hotkey_state.json"
    last_status = None
    hotkey_hint = False
    while time.monotonic() < deadline:
        try:
            hotkey = json.loads(hotkey_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, PermissionError, json.JSONDecodeError):
            hotkey = None
        if isinstance(hotkey, dict) and hotkey.get("format") == "EbonAesHotkey-v1" and hotkey.get("last_output"):
            latest = Path(hotkey["last_output"])
            if not latest.is_absolute():
                latest = dump / latest
            name = latest.name
            valid_name = name == "aes" or (name.startswith("aes_") and name[4:].isdigit() and int(name[4:]) >= 2)
            if not valid_name or latest.resolve().parent != dump.resolve():
                raise CodegenError(f"invalid AES listener output directory: {latest}")
            latest_state = latest / "aes_state.json"
            if latest_state != state_path:
                state_path = latest_state
                last_status = None
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, PermissionError, json.JSONDecodeError):
            # Hotkey mode keeps the scan disarmed until F9, so report the
            # listener state instead of waiting silently for a scan directory.
            if not hotkey_hint:
                if isinstance(hotkey, dict) and hotkey.get("status") in {"armed", "running"}:
                    where = ("press F9 in the dumper terminal" if hotkey.get("terminal_available")
                             else "no dumper terminal; write aes_hunt.request")
                    print(f"AES: {hotkey['status']}; {where}; listener: {hotkey_path}", flush=True)
                    hotkey_hint = True
            time.sleep(0.25)
            continue
        if not isinstance(state, dict) or state.get("format") != "EbonAES-v1":
            raise CodegenError(f"invalid AES state: {state_path}")
        status = state.get("status")
        if status in {"verified", "timed_out", "exhausted", "error", "disabled", "cancelled"}:
            if status == "verified":
                key_path = state_path.with_name("aes_key.txt")
                try:
                    key = key_path.read_text(encoding="ascii").strip()
                    valid = key.startswith("0x") and len(key) == 66 and len(bytes.fromhex(key[2:])) == 32
                except (OSError, UnicodeError, ValueError):
                    valid = False
                if state.get("success") is not True or not valid or state.get("key") != key:
                    raise CodegenError("AES verified state does not match its key file")
            elif state.get("success") is not False:
                raise CodegenError("inconsistent AES terminal state")
            print(f"AES: {status}; result: {state_path}", flush=True)
            return state
        if status != last_status:
            print(f"AES: {status}; result: {state_path}", flush=True)
            last_status = status
        time.sleep(0.25)
    raise CodegenError(f"AES did not finish within {timeout:g} seconds; inspect {state_path}")


def wait_for_capture(dump: Path, timeout: float = 300.0) -> dict:
    deadline = time.monotonic() + timeout
    last_status = None
    sdk_waiting = False
    sdk_budget_started = False
    while time.monotonic() < deadline:
        try:
            state = json.loads((dump / "dump_state.json").read_text(encoding="utf-8"))
        except (FileNotFoundError, PermissionError, json.JSONDecodeError):
            time.sleep(0.5)
            continue
        status = state.get("status")
        if status in {"complete", "complete_with_unresolved", "failed"}:
            return state
        phase = state.get("phase", "initializing")
        waiting = status == "waiting" and phase == "sdk_hotkey"
        capture_budget = state.get("capture_timeout_seconds")
        if (not waiting and not sdk_budget_started and state.get("sdk_validated_subset")
                and type(capture_budget) is int and 1 <= capture_budget <= 3600):
            delay = state.get("progress_total", 0) if phase == "capture_delay" else 0
            if type(delay) is not int or not 0 <= delay <= 300:
                delay = 0
            deadline = time.monotonic() + max(timeout, capture_budget + delay + 120)
            sdk_budget_started = True
        elif sdk_waiting and not waiting:
            deadline = time.monotonic() + timeout
        sdk_waiting = waiting
        progress = (status, phase)
        if progress != last_status:
            hint = ""
            if waiting:
                hint = ("; press F5 in the dumper terminal" if state.get("terminal_available")
                        else f"; create {dump / 'sdk_dump.request'} to start Dump SDK")
            print(f"capture: {status} ({phase}){hint}", flush=True)
            last_status = progress
        time.sleep(0.5)
    raise CodegenError(f"capture did not finish within {timeout:g} seconds; inspect {dump / 'dump_state.json'} and the dumper console")


def wait_for_network_version(capture: Path, timeout: float = 600.0) -> dict:
    if not math.isfinite(timeout) or timeout <= 0:
        raise CodegenError("NetworkVersion wait timeout must be positive and finite")
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        try:version=checked_network_version(capture)
        except (FileNotFoundError,PermissionError,json.JSONDecodeError):
            time.sleep(0.25);continue
        except ValueError as error:raise CodegenError("invalid NetworkVersion evidence: "+str(error)) from error
        if version['verified']:
            print(f"NetworkVersion: {version['value']} (0x{version['value']:08x})",flush=True)
            return version
        if version['status'] in {'unsupported_profile','disabled','profile_mismatch','invalid_binding','signature_not_found','ambiguous_binding'}:
            raise CodegenError("NetworkVersion cannot be observed: "+version['status'])
        time.sleep(0.25)
    raise CodegenError(f"NetworkVersion not initialized/observed within {timeout:g} seconds; no guessed value was exported")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="ebon-dumper")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("prune-outputs", help="保留最近三次反射采集，跳过活动目录")
    character_request = commands.add_parser("capture-character", help="load, export and audit a table-selected player class using an initialized opt-in dumper")
    character_request.add_argument("--capture", required=True, help="root directory of the initialized character-loader capture")
    character_request.add_argument("--source", required=True, help="finished F10 resource directory containing DT_Character")
    character_request.add_argument("--character", required=True, help="exact character ID, key or generated class path")
    character_request.add_argument("--timeout", type=float, default=1200)
    roster = commands.add_parser("export-character-roster", help="离线导出角色蓝图、能力、武器和逐角色补采目标")
    roster.add_argument("--capture", action="append", default=[], help="已结束的 F10 resources/res_N 目录，可重复传入")
    roster.add_argument("--network-capture", action="append", default=[], help="含网络证据的同构建反射目录，可重复传入")
    assets = roster.add_mutually_exclusive_group()
    assets.add_argument("--packages", help="已有 FModel / CUE4Parse JSON 导出目录")
    assets.add_argument("--content", help="含基础包与更新包的 HT/Content 安装目录")
    roster.add_argument("--reader", help="配合 --content 使用的 EbonCharacterPackages.dll")
    roster.add_argument("--usmap", help="与安装版本匹配的无版本属性映射文件")
    roster.add_argument("--package-index", help="可选的 UTF-8 包路径清单，匹配结果单独记录")
    roster.add_argument("--out", required=True, help="保存 roster.json、数据表及已解码包的新目录")
    character_audit = commands.add_parser("audit-character", help="check one character's actual configuration and exact replication layouts")
    character_audit.add_argument("--capture", required=True, action="append", help="finished F10 resources/res_N directory")
    character_audit.add_argument("--character", required=True, help="DT_Character row ID, blueprint key or exact generated class path")
    character_audit.add_argument("--out", help="new JSON report outside the source captures")
    character_audit.add_argument("--skip-network", action="store_true", help="inspect configuration only; result remains incomplete")
    gameplay = commands.add_parser("audit-gameplay", help="audit configuration bodies and byte-validated layout coverage across same-build captures")
    gameplay.add_argument("--capture", required=True, action="append", help="finished F10 resources/res_N directory; repeat to compare captures")
    gameplay.add_argument("--out", help="new JSON report outside all source captures")
    gameplay.add_argument("--skip-network", action="store_true", help="inspect resource bodies only")
    case = commands.add_parser("export-gameplay-case", help="export marked before/after gameplay values and the observed differences")
    case.add_argument("--before", required=True, help="F10 capture or recovered body directory before the operation")
    case.add_argument("--after", required=True, help="F10 capture or recovered body directory after the operation")
    case.add_argument("--scenario", required=True, help="same operation name in the reference and test runs")
    case.add_argument("--target", default="", help="Unreal object or package path prefix")
    case.add_argument("--category", default="")
    case.add_argument("--field", action="append", default=[], help="JSON pointer into the resource row values; repeat to narrow the comparison")
    case.add_argument("--stage", action="append", default=[], help="ordered MintServer trace checkpoint; defaults to the scenario")
    case.add_argument("--character", help="include existing DT_Character and configuration audit of the after capture")
    case.add_argument("--network-capture", help="include byte-verified network metadata from a separate same-build capture")
    case.add_argument("--out", required=True)
    verify_case = commands.add_parser("verify-gameplay-case", help="compare MintServer client observations and ordered server checkpoints with a reference")
    verify_case.add_argument("--reference", required=True)
    verify_case.add_argument("--test", required=True)
    verify_case.add_argument("--trace", required=True, help="EbonServerTrace-v1 test checkpoint JSON from your server")
    verify_case.add_argument("--out", required=True)
    diff = commands.add_parser("compare-client-builds", help="report observed changes to RPC signatures, runtime indices and resource table rows")
    diff.add_argument("--before", required=True, help="older validated reflection capture")
    diff.add_argument("--after", required=True, help="newer validated reflection capture")
    diff.add_argument("--before-resources", help="older F10 resource snapshot for table comparison")
    diff.add_argument("--after-resources", help="newer F10 resource snapshot for table comparison")
    diff.add_argument("--target", default="", help="table object or package path prefix")
    diff.add_argument("--category", default="")
    diff.add_argument("--after-profile", help="new build's INI, for the revalidation checklist")
    diff.add_argument("--runtime-network", action="store_true", help="revalidate and compare observed indices and handles")
    diff.add_argument("--out", required=True)
    feature_audit = commands.add_parser("verify-feature-capture", help="audit actual feature tables, instances and runtime menu RPC indices")
    feature_audit.add_argument("--capture", required=True, help="finished F10 resources/res_N directory")
    battle = commands.add_parser("export-battle-assets", help="preserve original package bytes for captured character/skill references")
    battle.add_argument("--capture", required=True)
    battle.add_argument("--client", required=True)
    battle.add_argument("--out", required=True)
    battle.add_argument("--key-env", default="EBON_AES_KEY")
    battle.add_argument("--oodle-dll")
    battle.add_argument("--oodle-sha256")
    sdk = commands.add_parser("generate-sdk", help="generate headers from a complete reflection dump")
    sdk.add_argument("--dump", required=True, help="directory containing dump_state.json and JSONL files")
    sdk.add_argument("--out", required=True, help="SDK output directory")
    sdk.add_argument("--format", choices=("cpp", "metadata"), default="cpp", help="real C++ declarations (default) or legacy reflection metadata")
    sdk.add_argument("--network-capture", help="separate same-build runtime snapshot for cross-checked network tables; full SDK layouts still use --dump")
    sdk.add_argument("--extra-network-capture", action="append", help="additional independently validated same-build network scene")
    sdk.add_argument("--symbol-baseline", help="previous type_map.json; generate migration records and compatible aliases")
    merge = commands.add_parser("merge-sdk-captures", help="merge verified same-build scenes, recording conflicts and missing scenes")
    merge.add_argument("--capture", required=True, action="append", help="capture in priority order; last is primary")
    merge.add_argument("--scene", action="append", help="one label per capture: login, updater, character_creation, gameplay")
    merge.add_argument("--out", required=True, help="new merged reflection directory")
    version=commands.add_parser("verify-network-version",help="revalidate saved getter/Hello/cache bytes")
    version.add_argument("--capture",required=True)
    version_wait=commands.add_parser("wait-network-version",help="wait for an initialized real UE checksum")
    version_wait.add_argument("--capture",required=True)
    version_wait.add_argument("--seconds",type=float,default=600)
    resources = commands.add_parser("inventory-resources", help="inventory Pak and IoStore containers")
    resources.add_argument("--client", required=True, help="read-only client installation directory")
    resources.add_argument("--out", required=True, help="new inventory output directory")
    resources.add_argument("--key-env", default="EBON_AES_KEY", help="environment variable containing a verified AES-256 key")
    bodies = commands.add_parser("export-resource-bodies", help="publish existing F10 bodies as separate files; keep JSONL indexes metadata-only")
    bodies.add_argument("--capture", required=True, help="finished F10 resources/res_N directory (partial failed captures are preserved as partial)")
    bodies.add_argument("--out", required=True, help="new output outside the original capture")
    bodies.add_argument("--recover-interrupted", action="store_true",
                        help="recover validated bodies from a stopped capture with an unfinished state")
    bodies.add_argument("--max-files", type=int, default=100000)
    bodies.add_argument("--max-file-mb", type=int, default=512)
    bodies.add_argument("--max-total-mb", type=int, default=4096)
    bodies.add_argument("--max-manifest-mb", type=int, default=64)
    bodies.add_argument("--timeout-seconds", type=int, default=1800)
    bundle = commands.add_parser("dump-res", help="preserve loose scripts/hotfix, maps, Pak files and raw IoStore chunks")
    bundle.add_argument("--client", required=True, help="read-only installation or Content directory")
    bundle.add_argument("--out", required=True, help="new output outside the client/captures")
    bundle.add_argument("--capture", action="append", default=[], help="successful F10 resources/res_N directory; repeat to preserve snapshots")
    bundle.add_argument("--include", action="append", help="optional case-insensitive path glob; repeat (filters unnamed chunks too)")
    bundle.add_argument("--case-missing-assets", help="preserve disk packages for references without bodies in an EbonGameplayCase-v1")
    bundle.add_argument("--all", action="store_true", help="also preserve loose/Pak files with unknown extensions")
    bundle.add_argument("--key-env", default="EBON_AES_KEY")
    bundle.add_argument("--max-files", type=int, default=100000)
    bundle.add_argument("--max-file-mb", type=int, default=512)
    bundle.add_argument("--max-total-mb", type=int, default=32768)
    bundle.add_argument("--max-manifest-mb", type=int, default=512)
    bundle.add_argument("--timeout-seconds", type=int, default=1800)
    bundle.add_argument("--oodle-dll", help="explicit trusted local Windows x64 Oodle decoder DLL (executes DLL code)")
    bundle.add_argument("--oodle-sha256", help="optional expected DLL hash checked BEFORE loading")
    extract = commands.add_parser("extract-pak", help="extract selected Pak entries with bounded output")
    extract.add_argument("--container", required=True, help="input .pak file")
    extract.add_argument("--out", required=True, help="new output directory outside the client installation")
    extract.add_argument("--include", action="append", required=True, help="resource path glob; may be repeated")
    extract.add_argument("--key-env", default="EBON_AES_KEY", help="environment variable containing a verified AES-256 key")
    extract.add_argument("--max-files", type=int, default=1000)
    extract.add_argument("--max-file-mb", type=int, default=512)
    extract.add_argument("--max-total-mb", type=int, default=2048)
    extract.add_argument("--oodle-dll", help="explicit trusted local Windows x64 Oodle decoder DLL")
    extract.add_argument("--oodle-sha256", help="optional expected DLL hash checked before loading")
    capture = commands.add_parser("capture-sdk", help="capture reflection and optionally generate C++ metadata")
    capture.add_argument("--exe", default="build/EbonDumper.exe", help="native read-only dumper executable")
    capture.add_argument("--pid", type=int, required=True, help="target process ID")
    capture.add_argument("--profile", required=True, help="version-independent UE profile with optional sibling overrides")
    capture.add_argument("--dump-out", required=True, help="new reflection capture directory")
    capture.add_argument("--sdk-out", help="optional separate SDK output directory")
    inject = commands.add_parser("inject-and-dump", help="watch for game launch, inject before ACE, and capture reflection")
    inject.add_argument("--mode", choices=("default", "sdk", "aes", "gameplay", "friend", "character"), default="default")
    inject.add_argument("--injector", default="build/EbonDebugInject.exe", help="early injector executable")
    inject.add_argument("--dumper", default="build/EbonDumper.dll", help="internal dumper DLL")
    inject.add_argument("--game", default="HTGame.exe", help="game process name")
    inject.add_argument("--profile", default="profiles/nte-ue5.ini", help="version-independent UE profile with optional sibling overrides")
    inject.add_argument("--dump-out", "--out", help="new reflection capture directory (default: timestamped out/reflection directory)")
    inject.add_argument("--sdk-out", help="optional separate SDK output directory")
    inject.add_argument("--no-sdk", action="store_true", help="capture reflection without generating C++ headers")
    inject.add_argument("--wait-aes", action="store_true", help="also wait for this capture's AES worker; require a verified key for exit 0")
    inject.add_argument("--wait-network-version",action="store_true",help="require a byte-revalidated initialized NetworkVersion before SDK generation/exit 0")
    inject.add_argument("--network-version-wait-seconds",type=float,default=600)
    inject.add_argument("--aes-wait-seconds", type=float, default=180, help="maximum additional AES wait time")
    inject.add_argument("--wait-ms", type=int, help="injector loader wait time")
    inject.add_argument("--capture-delay", type=int, default=0, help="delay reflection capture by 0..300 seconds for network initialization")
    inject.add_argument("--inject-after-ms", type=int, help="injector startup delay")
    inject.add_argument("--no-elevate", action="store_true", help="pass --no-elevate to the injector")
    inject.add_argument("--seconds", type=int, default=900, help="seconds to watch for game launch")
    inject.add_argument("--min-modules", type=int, default=24, help="minimum module count before injection")
    inject.add_argument("--log", help="path to injection log file")
    aes_wait = commands.add_parser("wait-aes", help="wait for a specific capture's AES result")
    aes_wait.add_argument("--capture", required=True)
    aes_wait.add_argument("--seconds", type=float, default=180)
    args = parser.parse_args(argv)

    try:
        if args.command == "export-gameplay-case":
            result = export_gameplay_case(args.before, args.after, scenario=args.scenario, target=args.target,
                                          category=args.category, fields=args.field, stages=args.stage,
                                          character=args.character, network_capture=args.network_capture)
            _write_report(args.out, result, (args.before, args.after, args.network_capture))
            return 0 if result["changes"] else 1
        if args.command == "verify-gameplay-case":
            reference, test, trace = (_json(Path(path)) for path in (args.reference, args.test, args.trace))
            result = verify_gameplay_case(reference, test, trace)
            _write_report(args.out, result, [case[step]["capture"] for case in (reference, test) for step in ("before", "after")])
            return 0 if result["success"] else 1
        if args.command == "compare-client-builds":
            result = compare_client_builds(args.before, args.after, before_resources=args.before_resources,
                                           after_resources=args.after_resources, target=args.target, category=args.category,
                                           after_profile=args.after_profile, include_runtime=args.runtime_network)
            _write_report(args.out, result, (args.before, args.after, args.before_resources, args.after_resources))
            return 0
        if args.command == "prune-outputs":
            print(json.dumps(prune_outputs(PROJECT_ROOT / 'out/reflection'), ensure_ascii=False, indent=2))
            return 0
        if args.command == "merge-sdk-captures":
            result=merge_sdk_captures(args.capture,args.out,args.scene)
            print(json.dumps(result['summary'],ensure_ascii=False,indent=2));return 0
        if args.command == "capture-character":
            result = request_character(Path(args.capture), Path(args.source), args.character, timeout=args.timeout)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["success"] else 1
        if args.command == "export-character-roster":
            try:
                result = export_character_roster(args.out, captures=args.capture, network=args.network_capture,
                    exports=args.packages, content=args.content, reader=args.reader, usmap=args.usmap, package_index=args.package_index)
            except (ValueError, TypeError, KeyError) as error:
                raise CodegenError(f"character roster: {error}") from error
            print(json.dumps(dict(report=str(Path(args.out).resolve() / "roster.json"), **result["summary"]), ensure_ascii=False))
            return 0
        if args.command == "audit-character":
            sources = [Path(c).resolve() for c in args.capture]
            output = Path(args.out).resolve() if args.out else None
            if output and any(output.is_relative_to(c) for c in sources):
                raise CodegenError("audit output must be outside source captures")
            if output and output.exists():
                raise CodegenError(f"refusing to overwrite existing output: {output}")
            try:
                result = audit_character_captures(sources, args.character, include_network=not args.skip_network)
            except (ValueError, KeyError, TypeError) as error:
                raise CodegenError("invalid character capture: " + str(error)) from error
            if output:
                output.parent.mkdir(parents=True, exist_ok=True)
                _write_new(output, result)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["success"] else 1
        if args.command == "audit-gameplay":
            sources = [Path(c).resolve() for c in args.capture]
            output = Path(args.out).resolve() if args.out else None
            if output and any(output.is_relative_to(c) for c in sources):
                raise CodegenError("audit output must be outside source captures")
            if output and output.exists():
                raise CodegenError(f"refusing to overwrite existing output: {output}")
            try:
                result = audit_gameplay_captures(sources, include_network=not args.skip_network)
            except (ValueError, KeyError, TypeError) as error:
                raise CodegenError("invalid gameplay capture: " + str(error)) from error
            if output:
                output.parent.mkdir(parents=True, exist_ok=True)
                _write_new(output, result)
                print(json.dumps(dict(output=str(output), **result["summary"]), ensure_ascii=False, indent=2))
            else:
                print(json.dumps(result, ensure_ascii=False, indent=2))
            return 1  # Observed data cannot establish exhaustive game coverage.
        if args.command == "verify-feature-capture":
            try:
                result = audit_feature_capture(Path(args.capture))
            except (ValueError, KeyError, TypeError) as error:
                raise CodegenError("Invalid feature capture: " + str(error)) from error
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["success"] else 1
        if args.command in {'verify-network-version','wait-network-version'}:
            if args.command=='wait-network-version':result=wait_for_network_version(Path(args.capture),args.seconds)
            else:
                try:result=checked_network_version(Path(args.capture))
                except ValueError as error:raise CodegenError('Invalid NetworkVersion evidence: '+str(error)) from error
            print(json.dumps(result,ensure_ascii=False,indent=2));return 0 if result['verified'] else 1
        decoder = None
        if args.command in {"dump-res", "extract-pak", "export-battle-assets"}:
            if args.oodle_sha256 and not args.oodle_dll:
                raise ContainerError("--oodle-sha256 requires --oodle-dll")
            if args.oodle_dll:
                decoder = OodleDecoder(Path(args.oodle_dll), args.oodle_sha256)
            else:
                decoder = bundled_decoder()
        if args.command == "export-battle-assets":
            result = export_battle_assets(Path(args.capture), Path(args.client), Path(args.out),
                                          key=os.environ.get(args.key_env), decompressor=decoder)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["status"] == "preserved" else 1
        if args.command == "dump-res":
            patterns = args.include
            if args.case_missing_assets:
                if args.all or patterns:
                    raise ContainerError("--case-missing-assets cannot be combined with --all or --include")
                case = _json(Path(args.case_missing_assets))
                if not isinstance(case, dict) or case.get("format") != "EbonGameplayCase-v1":
                    raise ContainerError("expected an EbonGameplayCase-v1 report")
                packages = case.get("missing_packages")
                if not isinstance(packages, list) or not 1 <= len(packages) <= 4096:
                    raise ContainerError("case must contain 1..4096 missing package paths")
                packages = [_package(path) for path in packages]
                if not all(packages):
                    raise ContainerError("invalid case package path")
                patterns = package_file_patterns(dict.fromkeys(packages))
            if args.all and patterns:
                raise ContainerError("--all and --include are mutually exclusive")
            result = dump_resources(Path(args.client), Path(args.out), key=os.environ.get(args.key_env),
                                    decompressor=decoder, patterns=patterns, all_files=args.all,
                                    captures=[Path(path) for path in args.capture],
                                    limits=BundleLimits(args.max_files, args.max_file_mb, args.max_total_mb,
                                                        args.max_manifest_mb, args.timeout_seconds))
            print(json.dumps(result, ensure_ascii=False, indent=2))
            if not result["success"]:
                return 2
            return 0 if result["status"] == "complete" else 1
        if args.command == "export-resource-bodies":
            result = export_resource_bodies(Path(args.capture), Path(args.out),
                                           BundleLimits(args.max_files, args.max_file_mb, args.max_total_mb,
                                                        args.max_manifest_mb, args.timeout_seconds),
                                           recover_interrupted=args.recover_interrupted)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            if not result["success"]:
                return 2
            return 0 if result["status"] == "complete" else 1
        if args.command == "wait-aes":
            return 0 if wait_for_aes(Path(args.capture), args.seconds).get("success") else 1
        if args.command == "generate-sdk":
            if args.format == "metadata" and (args.network_capture or args.extra_network_capture or args.symbol_baseline):
                raise CodegenError("network and symbol options require --format cpp")
            if args.format == "cpp":
                from tools.ebon.sdk_publish import publish_cpp_sdk
                result = publish_cpp_sdk(args.dump, args.out, network_capture=args.network_capture,
                                          extra_network_captures=args.extra_network_capture,symbol_baseline=args.symbol_baseline)
            else:
                result = generate_sdk(args.dump, args.out)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0
        if args.command == "inventory-resources":
            result = inventory_resources(Path(args.client), Path(args.out), args.key_env)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 1 if result["status"] == "complete_with_errors" else 0
        if args.command == "extract-pak":
            result = extract_pak(
                Path(args.container),
                Path(args.out),
                args.key_env,
                args.include,
                args.max_files,
                args.max_file_mb,
                args.max_total_mb,
                decompressor=decoder,
            )
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 1 if result["status"] == "complete_with_errors" else 0
        if args.command == "capture-sdk":
            sdk_out = Path(args.sdk_out).resolve() if args.sdk_out else None
            return capture_sdk(
                Path(args.exe).resolve(),
                args.pid,
                Path(args.profile).resolve(),
                Path(args.dump_out).resolve(),
                sdk_out,
            )
        if args.command == "inject-and-dump":
            if args.mode not in {'default', 'sdk'}:
                args.profile = str(PROJECT_ROOT / 'profiles' / ('nte-ue5-' + args.mode + '.ini'))
                args.no_sdk = True
            if args.mode == 'aes':
                args.wait_aes = True
            capture_name = "injected_" + datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + str(os.getpid())
            capture_out = Path(args.dump_out).resolve() if args.dump_out else PROJECT_ROOT / "out" / "reflection" / capture_name
            publisher_mode = not args.no_sdk and not args.sdk_out and _uses_sdk_hotkey(Path(args.profile).resolve())
            if args.no_sdk or publisher_mode:
                sdk_out = None
            elif args.sdk_out:
                sdk_out = Path(args.sdk_out).resolve()
            else:
                sdk_out = PROJECT_ROOT / "out" / "sdk" / "CppSDK"
            native_args = []
            if not 0 <= args.capture_delay <= 300:
                raise CodegenError("capture-delay must be in 0..300 seconds")
            for key in ("wait_ms", "inject_after_ms", "capture_delay"):
                value = getattr(args, key)
                if value is not None:
                    native_args.extend(["--" + key.replace("_", "-"), str(value)])
            if args.no_elevate:
                native_args.append("--no-elevate")
            return inject_and_dump(
                Path(args.injector).resolve(),
                Path(args.dumper).resolve(),
                args.game,
                Path(args.profile).resolve(),
                capture_out,
                sdk_out,
                args.seconds,
                args.min_modules,
                Path(args.log).resolve() if args.log else None,
                native_args,
                args.wait_aes,
                args.aes_wait_seconds,
                args.wait_network_version,
                args.network_version_wait_seconds,
                use_hotkey_publisher=publisher_mode,
            )
    except (CodegenError, ContainerError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
