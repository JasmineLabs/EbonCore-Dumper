"""Bind an existing layout template to a new PE without carrying code addresses."""
from pathlib import Path
import hashlib
import struct

from .sdk_codegen import CodegenError


def _profile_values(text: str) -> dict:
    values = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#;[":
            continue
        key, separator, value = line.partition("=")
        if not separator or not key.strip() or key.strip() in values:
            raise CodegenError("Invalid or duplicate profile key: " + key)
        values[key.strip()] = value.strip()
    return values


def prepare_profile_update(executable: Path, profile: Path, output: Path) -> dict:
    executable, profile, output = (Path(p).resolve() for p in (executable, profile, output))
    text = profile.read_text(encoding="utf-8-sig")
    values = _profile_values(text)
    if executable.name.lower() != values.get("module", "").lower():
        raise CodegenError("Executable name does not match the profile module")
    client = Path(values.get("client_root", "")).resolve()
    if not values.get("client_root") or not executable.is_relative_to(client):
        raise CodegenError("Executable must be inside the profile client_root")
    if output.is_relative_to(client) or output == profile:
        raise CodegenError("Updated profile must be a separate file outside the client installation")
    if output.exists():
        raise CodegenError("Updated profile output already exists")
    with executable.open("rb") as stream:
        dos = stream.read(64)
        if len(dos) != 64 or dos[:2] != b"MZ":
            raise CodegenError("Executable is not a PE image")
        stream.seek(struct.unpack_from("<I", dos, 60)[0])
        header = stream.read(26)
        if (len(header) != 26 or header[:4] != b"PE\0\0" or
                struct.unpack_from("<H", header, 4)[0] != 0x8664 or
                struct.unpack_from("<H", header, 24)[0] != 0x20b):
            raise CodegenError("Executable must be an x64 PE32+ image")
        stream.seek(0)
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    previous = values.get("exe_sha256", "").lower()
    if digest == previous:
        raise CodegenError("Profile already matches this executable; no update needed")
    changes = {"exe_sha256": digest, "name_pool_rva": "0", "object_array_rva": "0"}
    for key in values:
        if key.endswith("_rva"):
            changes[key] = "0"
        elif key.endswith("_vtable_index"):
            changes[key] = "-1"
        elif key.endswith("_prefix"):
            changes[key] = ""
    for key in ("network_version_collect", "game_rpc_sample_capture",
                "game_rpc_sync_capture", "game_rpc_native_capture", "character_load_enabled"):
        if key in values:
            changes[key] = "0"
    lines = ["# Updated executable binding; reflection layout still requires runtime validation.",
             "# All previous build RVAs and native-call features have been cleared."]
    remaining = dict(changes)
    for line in text.splitlines():
        stripped = line.strip()
        key = stripped.partition("=")[0].strip()
        if stripped and stripped[0] not in "#;[" and key in remaining:
            line = key + "=" + remaining.pop(key)
        lines.append(line)
    lines.extend(key + "=" + value for key, value in remaining.items())
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        stream.write("\n".join(lines) + "\n")
    return {"format": "EbonProfileUpdate-v1", "profile": str(output),
            "executable": str(executable), "previous_sha256": previous, "exe_sha256": digest,
            "status": "runtime_validation_required", "layout_verified": False,
            "function_bindings_verified": False, "reset_keys": sorted(set(changes) - {"exe_sha256"})}
