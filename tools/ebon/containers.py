"""Bounded readers for standard Unreal Pak v8/v10-v12 and IoStore v3-v8.

The format layout was checked against Epic's public format conventions and the
CUE4Parse format readers (https://github.com/FabianFG/CUE4Parse).  These are
independent Python readers, not an Unreal asset deserializer. IoStore extraction
returns raw chunks; cooked package reconstruction requires a separate tool.
"""
from __future__ import annotations

from collections import OrderedDict
import hashlib
import os
from pathlib import Path, PurePosixPath
import struct
from dataclasses import asdict, dataclass
import tempfile
import threading
from typing import Callable, Iterator
import weakref
import zlib

try:
    from Crypto.Cipher import AES as _PYCRYPTO_AES
except ImportError:
    _PYCRYPTO_AES = None


_AES_TLS = threading.local()


MAX_INDEX = 256 * 1024 * 1024
MAX_ENTRIES = 5_000_000
PAK_MAGIC = 0x5A6F12E1
UTOC_MAGIC = b"-==--==--==--==-"


class ContainerError(ValueError):
    """Unsupported, encrypted, malformed, or inconsistent container data."""


def _close_handle_map(handles: dict, lock: threading.Lock) -> None:
    with lock:
        streams = list(handles.values())
        handles.clear()
    for stream, _ in streams:
        try:
            stream.close()
        except OSError:
            pass


class _HandlePool:
    """Thread-safe pool of read-only container streams closed on exit or GC."""
    def __init__(self, persistent: bool = False) -> None:
        self._persistent = persistent
        self._lock = threading.Lock()
        self._handles: dict[tuple[int, str], tuple[object, int]] = {}
        self._finalizer = weakref.finalize(self, _close_handle_map, self._handles, self._lock)

    def set_persistent(self, persistent: bool) -> None:
        self._persistent = persistent
        if not persistent:
            self.close()

    def read_at(self, path: Path, offset: int, size: int, maximum: int = MAX_INDEX) -> bytes:
        if not 0 <= size <= maximum or offset < 0:
            raise ContainerError("container range out of bounds or above size limit")
        if not self._persistent:
            return _read_at(path, offset, size, maximum)
        key = (threading.get_ident(), str(path))
        with self._lock:
            entry = self._handles.get(key)
        if entry is None:
            stream = path.open("rb")
            try:
                file_size = os.fstat(stream.fileno()).st_size
            except Exception:
                stream.close()
                raise
            with self._lock:
                prev = self._handles.get(key)
                if prev is None:
                    self._handles[key] = (stream, file_size)
                else:
                    stream.close()
                    stream, file_size = prev
        else:
            stream, file_size = entry
        if offset + size > file_size:
            raise ContainerError("container range out of bounds or above size limit")
        stream.seek(offset)
        data = stream.read(size)
        if len(data) != size:
            raise ContainerError("container changed or read was truncated")
        return data

    def close(self) -> None:
        self._finalizer()
        self._handles = {}
        self._finalizer = weakref.finalize(self, _close_handle_map, self._handles, self._lock)


class _Reader:
    def __init__(self, data: bytes, position: int = 0):
        self.data, self.pos = data, position

    def read(self, size: int) -> bytes:
        if size < 0 or self.pos < 0 or self.pos + size > len(self.data):
            raise ContainerError("truncated container/index")
        value = self.data[self.pos:self.pos + size]
        self.pos += size
        return value

    def unpack(self, fmt: str):
        return struct.unpack("<" + fmt, self.read(struct.calcsize("<" + fmt)))[0]

    def count(self, maximum: int = MAX_ENTRIES) -> int:
        count = self.unpack("i")
        if not 0 <= count <= maximum:
            raise ContainerError("invalid or excessive array count")
        return count

    def boolean(self) -> bool:
        value = self.unpack("i")
        if value not in (0, 1):
            raise ContainerError("invalid serialized boolean (wrong key or format)")
        return bool(value)

    def string(self) -> str:
        length = self.unpack("i")
        if length == 0:
            return ""
        if abs(length) > 1024 * 1024:
            raise ContainerError("invalid FString length (wrong key or format)")
        wide = length < 0
        raw = self.read(abs(length) * (2 if wide else 1))
        terminator = b"\0\0" if wide else b"\0"
        if not raw.endswith(terminator):
            raise ContainerError("FString lacks terminator (wrong key or format)")
        try:
            result = raw[:-len(terminator)].decode("utf-16-le" if wide else "utf-8")
        except UnicodeError as error:
            raise ContainerError("invalid FString encoding") from error
        if "\0" in result:
            raise ContainerError("embedded NUL in FString")
        return result


def _read_at(path: Path, offset: int, size: int, maximum: int = MAX_INDEX) -> bytes:
    if not 0 <= size <= maximum or offset < 0 or offset + size > path.stat().st_size:
        raise ContainerError("container range out of bounds or above size limit")
    with path.open("rb") as stream:
        stream.seek(offset)
        data = stream.read(size)
    if len(data) != size:
        raise ContainerError("container changed or read was truncated")
    return data


def _key_bytes(key: bytes | str | None) -> bytes | None:
    if key is None:
        return None
    if isinstance(key, str):
        try:
            key = bytes.fromhex(key.removeprefix("0x").strip())
        except ValueError as error:
            raise ContainerError("AES key must contain 64 hexadecimal digits") from error
    if len(key) != 32:
        raise ContainerError("AES-256 requires a 32-byte key")
    return key


def _decrypt(data: bytes, key: bytes | None) -> bytes:
    if key is None:
        raise ContainerError("encrypted container: supply its verified AES-256 key")
    if len(data) % 16:
        raise ContainerError("encrypted region is not aligned to 16 bytes")
    if _PYCRYPTO_AES is None:
        raise ContainerError("AES requires optional pycryptodome; unencrypted inventory needs only Python")
    cached = getattr(_AES_TLS, "cipher_entry", None)
    if cached is None or cached[0] != key:
        cipher = _PYCRYPTO_AES.new(key, _PYCRYPTO_AES.MODE_ECB)
        _AES_TLS.cipher_entry = (key, cipher)
    else:
        cipher = cached[1]
    return cipher.decrypt(data)


def _hash_matches(data: bytes, digest: bytes, *, encrypted: bool = False) -> bool:
    # AES alignment padding can contain copied or arbitrary bytes; the stored
    # digest, rather than the padding value, determines the original length.
    if hashlib.sha1(data).digest() == digest:
        return True
    for pad in range(1, min(15, len(data)) + 1):
        if not encrypted and data[-pad:] != b"\0" * pad:
            break
        if hashlib.sha1(data[:-pad]).digest() == digest:
            return True
    return False


def _mount_path(mount: str) -> str:
    mount = mount.replace("\\", "/")
    # Unreal's mount point is commonly ../../../; only this trusted mount prefix
    # is stripped. Entry-relative ../ is always rejected by _relative_path.
    while mount.startswith("../"):
        mount = mount[3:]
    if mount.strip("/") == "":
        return ""
    return _relative_path(mount, allow_empty=True).rstrip("/")


def _relative_path(value: str, allow_empty: bool = False) -> str:
    value = value.replace("\\", "/")
    if not value and allow_empty:
        return ""
    parts = value.rstrip("/").split("/")
    if not value or value.startswith("/") or any(p in ("", ".", "..") for p in parts):
        raise ContainerError("unsafe or empty resource path")
    reserved = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
    for part in parts:
        if any(ord(c) < 32 or c in ':<>"|?*' for c in part) or part.endswith((".", " ")) or part.split(".")[0].upper() in reserved:
            raise ContainerError("unsafe Windows resource path")
    return "/".join(parts)


def _destination(source: Path, output_root: Path | str, relative: str) -> Path:
    root = Path(output_root).resolve()
    source = source.resolve()
    protected = source.parent
    for ancestor in source.parents:
        if ancestor.name.casefold() == "neverness to everness":
            protected = ancestor
            break
        if ancestor.name.casefold() == "windowsnoeditor":
            protected = ancestor
    if root == protected or root.is_relative_to(protected) or source.is_relative_to(root):
        raise ContainerError("output must be separate from the input/client installation")
    dest = (root / _relative_path(relative)).resolve()
    if not dest.is_relative_to(root):
        raise ContainerError("resource path escapes output root")
    return dest


def _write_output(destination: Path, data: bytes, overwrite: bool) -> None:
    if not overwrite:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(destination, flags, 0o666)
        except FileNotFoundError:
            destination.parent.mkdir(parents=True, exist_ok=True)
            try:
                fd = os.open(destination, flags, 0o666)
            except FileExistsError as error:
                raise ContainerError("output already exists; enable overwrite explicitly") from error
        except FileExistsError as error:
            raise ContainerError("output already exists; enable overwrite explicitly") from error
        try:
            mv = memoryview(data)
            written = 0
            while written < len(data):
                written += os.write(fd, mv[written:])
        except Exception:
            try:
                os.close(fd)
            finally:
                try:
                    os.unlink(destination)
                except OSError:
                    pass
            raise
        os.close(fd)
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".ebon-", suffix=".part", dir=destination.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.replace(name, destination)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _decompress(method: str, data: bytes, expected: int, callback=None) -> bytes:
    if method.casefold() in ("none", ""):
        output = data
    elif method.casefold() == "zlib":
        decoder = zlib.decompressobj()
        output = decoder.decompress(data, expected + 1)
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ContainerError("invalid, trailing, or oversized zlib block")
    elif method.casefold() == "gzip":
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        output = decoder.decompress(data, expected + 1)
        if not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            raise ContainerError("invalid, trailing, or oversized gzip block")
    elif callback is not None:
        output = callback(method, data, expected)
    elif method.casefold() == "oodle":
        from .oodle import bundled_decoder
        decoder = bundled_decoder()
        if decoder is None:
            raise ContainerError("Oodle decoder is missing; run build_native.bat or supply --oodle-dll")
        output = decoder(method, data, expected)
    else:
        raise ContainerError(f"unsupported compression {method!r}; provide a compatible decompressor")
    if len(output) != expected:
        raise ContainerError("decompressed block size differs from index")
    return output


@dataclass(frozen=True)
class PakEntry:
    path: str
    offset: int
    size: int
    uncompressed_size: int
    compression: str
    encrypted: bool
    blocks: tuple[tuple[int, int], ...]
    block_size: int
    header_size: int
    deleted: bool = False
    sha1: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class PakFile:
    def __init__(self, path: str | Path, key: bytes | str | None = None, decompressor: Callable | None = None):
        self.path = Path(path).resolve()
        self.key = _key_bytes(key)
        self.decompressor = decompressor
        self._handles = _HandlePool()
        self._entries: list[PakEntry] | None = None
        self.mount_point = ""
        self._nte_v12 = False
        self.info = self._footer()
        if self.decompressor is None and 'Oodle' in self._methods:
            from .oodle import bundled_decoder
            self.decompressor = bundled_decoder()

    def close(self) -> None:
        self._handles.close()

    def __enter__(self):
        self._handles.set_persistent(True)
        return self

    def __exit__(self, *args) -> None:
        self._handles.set_persistent(False)
        self.close()

    def _footer(self) -> dict:
        size = self.path.stat().st_size
        tail = _read_at(self.path, max(0, size - 1024), min(1024, size))
        magic = struct.pack("<I", PAK_MAGIC)
        pos = tail.rfind(magic)
        if pos < 0 or pos + 44 > len(tail):
            raise ContainerError("standard Pak footer not found")
        version, offset, index_size = struct.unpack_from("<Iqq", tail, pos + 4)
        if version not in (8, 10, 11, 12):
            raise ContainerError(f"unsupported Pak version {version}; supported: 8, 10, 11, 12")
        footer_size = 221
        if pos != len(tail) - 204 or pos < 17:
            raise ContainerError("unexpected Pak footer layout")
        encrypted = tail[pos - 1]
        if encrypted not in (0, 1):
            raise ContainerError("invalid Pak encrypted-index flag")
        standard_range = offset >= 0 and offset + index_size <= size - footer_size
        nte_range = version == 12 and offset > 0 and offset - 1 + index_size <= size - footer_size
        if index_size <= 0 or index_size > MAX_INDEX or not (standard_range or nte_range):
            raise ContainerError("Pak index range is invalid")
        self._index_hash = tail[pos + 24:pos + 44]
        methods = ["None"]
        for start in range(pos + 44, pos + 204, 32):
            try:
                methods.append(tail[start:start + 32].split(b"\0", 1)[0].decode("ascii"))
            except UnicodeError as error:
                raise ContainerError("invalid compression method table") from error
        self._methods = methods
        return {"kind": "pak", "path": str(self.path), "size": size, "version": version,
                "index_offset": offset, "serialized_index_offset": offset, "index_offset_adjustment": 0,
                "index_size": index_size, "index_sha1": self._index_hash.hex(), "format": "unverified",
                "encrypted_index": bool(encrypted), "encryption_key_guid": tail[pos - 17:pos - 1].hex(),
                "compression_methods": [m for m in methods if m], "status": "encrypted_index" if encrypted and self.key is None else "inventory_only"}

    def _index_region(self, offset: int, size: int, digest: bytes) -> bytes:
        if offset < 0 or size <= 0 or offset + size > self.info["size"] - 221:
            raise ContainerError("Pak index region extends outside the container")
        data = _read_at(self.path, offset, size)
        if self.info["encrypted_index"]:
            data = _decrypt(data, self.key)
        if not _hash_matches(data, digest, encrypted=self.info["encrypted_index"]):
            raise ContainerError("Pak index SHA-1 mismatch (wrong key, corruption, or custom encryption)")
        return data

    def _primary_index(self) -> bytes:
        offset = self.info["serialized_index_offset"]
        positions = [(offset, False)]
        if self.info["version"] == 12 and offset > 0:
            positions.append((offset - 1, True))
        errors = []
        for position, nte in positions:
            try:
                data = self._index_region(position, self.info["index_size"], self._index_hash)
            except ContainerError as error:
                errors.append(error)
                # Missing keys/dependencies do not become format errors.
                if "SHA-1 mismatch" not in str(error) and "index region extends" not in str(error):
                    raise
                continue
            self._nte_v12 = nte
            self.info.update(index_offset=position, index_offset_adjustment=-1 if nte else 0,
                             format="nte_v12" if nte else "standard", index_verified=True)
            return data
        raise errors[0]

    def _method(self, index: int) -> str:
        if index >= len(self._methods) or not self._methods[index]:
            raise ContainerError("invalid Pak compression method index")
        return self._methods[index]

    def _full_entry(self, reader: _Reader, path: str) -> PakEntry:
        start = reader.pos
        offset = reader.unpack("q")
        size = reader.unpack("q")
        raw_size = reader.unpack("q")
        method = self._method(reader.unpack("I"))
        digest = reader.read(20).hex()
        blocks = []
        if method != "None":
            for _ in range(reader.count(65535)):
                begin, end = reader.unpack("q"), reader.unpack("q")
                if self._nte_v12:
                    begin ^= 0x76D6DA
                    end ^= 0x76D6DA
                blocks.append((begin + offset, end + offset))
        flags, block_size = reader.unpack("B"), reader.unpack("I")
        if flags & ~3:
            raise ContainerError("unknown Pak entry flags")
        return PakEntry(path, offset, size, raw_size, method, bool(flags & 1), tuple(blocks), block_size, reader.pos - start, bool(flags & 2), digest)

    def _encoded_entry(self, data: bytes, location: int, path: str) -> PakEntry:
        reader = _Reader(data, location)
        flags = reader.unpack("I")
        block_size = reader.unpack("I") if flags & 63 == 63 else (flags & 63) << 11
        method = self._method((flags >> 23) & 63)
        offset = reader.unpack("I" if flags & (1 << 31) else "q")
        raw_size = reader.unpack("I" if flags & (1 << 30) else "q")
        size = raw_size if method == "None" else reader.unpack("I" if flags & (1 << 29) else "q")
        encrypted = bool(flags & (1 << 22))
        count = (flags >> 6) & 65535
        if method == "None" and count:
            raise ContainerError("uncompressed Pak entry has compression blocks")
        header_size = 53 + (4 + count * 16 if method != "None" else 0)
        begin = offset + header_size
        blocks = []
        for _ in range(count):
            length = size if count == 1 and not encrypted else reader.unpack("I")
            blocks.append((begin, begin + length))
            begin += (length + 15) & ~15 if encrypted else length
        if count == 1:
            block_size = raw_size
        return PakEntry(path, offset, size, raw_size, method, encrypted, tuple(blocks), block_size, header_size)

    def _validate_entry(self, entry: PakEntry) -> None:
        limit = self.info["index_offset"]
        if entry.deleted:
            return
        if entry.offset < 0 or entry.size < 0 or entry.uncompressed_size < 0 or entry.offset + entry.header_size > limit:
            raise ContainerError("invalid Pak entry extent")
        if entry.compression != "None":
            if entry.uncompressed_size and (not entry.blocks or entry.block_size <= 0):
                raise ContainerError("compressed entry lacks blocks")
            if any(a < entry.offset + entry.header_size or b <= a or b > limit for a, b in entry.blocks):
                raise ContainerError("compressed block outside Pak data area")
            logical = sum(b - a for a, b in entry.blocks)
            physical = sum((b - a + 15) & ~15 for a, b in entry.blocks) if entry.encrypted else logical
            if entry.size not in (logical, physical):
                raise ContainerError("compressed block sizes differ from entry size")
            if entry.encrypted and any(a + ((b - a + 15) & ~15) > limit for a, b in entry.blocks):
                raise ContainerError("encrypted compression padding exceeds Pak data area")
        elif entry.offset + entry.header_size + ((entry.size + 15) & ~15 if entry.encrypted else entry.size) > limit:
            raise ContainerError("Pak data outside data area")

    def entries(self) -> list[PakEntry]:
        if self._entries is not None:
            return list(self._entries)
        data = self._primary_index()
        reader = _Reader(data)
        self.mount_point = reader.string()
        mount = _mount_path(self.mount_point)
        count = reader.count()
        rows = []
        deleted_paths = []
        if self.info["version"] == 8:
            for _ in range(count):
                name = _relative_path(reader.string())
                path = f"{mount}/{name}" if mount else name
                rows.append(self._full_entry(reader, path))
        else:
            reader.read(8)  # path-hash seed
            if reader.boolean():
                reader.read(36)  # path-hash index; full directory provides names
            if not reader.boolean():
                raise ContainerError("Pak has no full directory index; name enumeration unavailable")
            directory_offset, directory_size = reader.unpack("q"), reader.unpack("q")
            directory_hash = reader.read(20)
            encoded = reader.read(reader.count(MAX_INDEX))
            non_encoded = [self._full_entry(reader, "") for _ in range(reader.count())]
            directory = _Reader(self._index_region(directory_offset, directory_size, directory_hash))
            for _ in range(directory.count()):
                prefix = directory.string().replace("\\", "/")
                if prefix.startswith("/"):
                    prefix = prefix[1:]
                if prefix:
                    _relative_path(prefix)
                for _ in range(directory.count()):
                    name = _relative_path(directory.string())
                    path = _relative_path("/".join(p for p in (mount, prefix.rstrip("/"), name) if p))
                    location = directory.unpack("i")
                    if location == -2147483648:  # deleted file marker
                        deleted_paths.append(path)
                        continue
                    if location >= 0:
                        row = self._encoded_entry(encoded, location, path)
                    else:
                        index = -location - 1
                        if index >= len(non_encoded):
                            raise ContainerError("invalid non-encoded Pak entry reference")
                        row = PakEntry(**{**non_encoded[index].to_dict(), "path": path})
                    rows.append(row)
                    if len(rows) + len(deleted_paths) > count:
                        raise ContainerError("directory contains more files than declared")
        seen = set()
        for row in rows:
            self._validate_entry(row)
            identity = row.path.casefold()
            if identity in seen:
                raise ContainerError("duplicate/case-colliding Pak paths")
            seen.add(identity)
        for path in deleted_paths:
            identity = path.casefold()
            if identity in seen:
                raise ContainerError("duplicate/case-colliding Pak paths")
            seen.add(identity)
        self._entries = rows
        self.info.update(status="index_read", mount_point=self.mount_point, declared_entries=count, listed_entries=len(rows),
                         deleted_entries=len(deleted_paths), deleted_paths=deleted_paths,
                         directory_complete=len(rows) + len(deleted_paths) == count)
        return list(rows)

    def inventory(self) -> list[dict]:
        return [entry.to_dict() for entry in self.entries()]

    def read_entry(self, entry: PakEntry, max_bytes: int = 512 * 1024 * 1024) -> bytes:
        if self._entries is None:
            self.entries()
        if entry not in self._entries:
            raise ContainerError("entry does not belong to this Pak")
        if entry.deleted:
            raise ContainerError("cannot extract deleted Pak entry")
        if entry.uncompressed_size > max_bytes:
            raise ContainerError("resource exceeds maximum extraction size")
        self._validate_entry(entry)
        if entry.compression == "None":
            read_size = (entry.size + 15) & ~15 if entry.encrypted else entry.size
            data = self._handles.read_at(self.path, entry.offset + entry.header_size, read_size, max(max_bytes + 16, MAX_INDEX))
            if entry.encrypted:
                data = _decrypt(data, self.key)
            data = data[:entry.uncompressed_size]
        else:
            output = bytearray()
            limit = max(max_bytes + 16, MAX_INDEX)
            for begin, end in entry.blocks:
                length = end - begin
                data = self._handles.read_at(self.path, begin, (length + 15) & ~15 if entry.encrypted else length, limit)
                if entry.encrypted:
                    data = _decrypt(data, self.key)
                expected = min(entry.block_size, entry.uncompressed_size - len(output))
                output.extend(_decompress(entry.compression, data[:length], expected, self.decompressor))
            data = bytes(output)
        if len(data) != entry.uncompressed_size:
            raise ContainerError("extracted resource length differs from index")
        if entry.sha1 and entry.sha1 != "0" * 40 and hashlib.sha1(data).hexdigest() != entry.sha1:
            # Unreal stores a hash of compressed data for compressed entries.
            if entry.compression == "None":
                raise ContainerError("Pak resource SHA-1 mismatch")
        return data

    def extract(self, entry: PakEntry, output_root: str | Path, overwrite: bool = False, max_bytes: int = 512 * 1024 * 1024) -> Path:
        destination = _destination(self.path, output_root, entry.path)
        _write_output(destination, self.read_entry(entry, max_bytes), overwrite)
        return destination


class UtocFile:
    """Inventory and raw chunk access; .ucas bytes are never called .uasset."""
    def __init__(self, path: str | Path, key: bytes | str | None = None, decompressor: Callable | None = None):
        self.path = Path(path).resolve()
        self.key, self.decompressor = _key_bytes(key), decompressor
        self._handles = _HandlePool()
        self._cache_lock = threading.Lock()
        self._block_cache: OrderedDict[int, bytes] = OrderedDict()
        self._data = _read_at(self.path, 0, self.path.stat().st_size)
        self.info = self._header()
        if self.decompressor is None and 'Oodle' in self._methods:
            from .oodle import bundled_decoder
            self.decompressor = bundled_decoder()

    def close(self) -> None:
        self._handles.close()

    def __enter__(self):
        self._handles.set_persistent(True)
        return self

    def __exit__(self, *args) -> None:
        self._handles.set_persistent(False)
        self.close()

    def _header(self) -> dict:
        reader = _Reader(self._data)
        if reader.read(16) != UTOC_MAGIC:
            raise ContainerError("invalid IoStore TOC magic")
        version = reader.unpack("B")
        reader.read(3)
        if not 3 <= version <= 8:
            raise ContainerError(f"unsupported IoStore version {version}; supported 3-8")
        fields = struct.unpack("<9I", reader.read(36))
        header_size, count, block_count, block_entry_size, method_count, method_length, compression_block_size, directory_size, partition_count = fields
        container_id, guid = reader.read(8).hex(), reader.read(16).hex()
        flags = reader.unpack("B")
        reader.read(3)
        seeds, partition_size, overflow = reader.unpack("I"), reader.unpack("Q"), reader.unpack("I")
        if header_size != 144 or block_entry_size != 12 or flags & ~31:
            raise ContainerError("unsupported IoStore header/block layout")
        if count > MAX_ENTRIES or block_count > MAX_ENTRIES or method_count > 64 or not 1 <= method_length <= 256 or partition_count > 10000:
            raise ContainerError("excessive IoStore counts")
        if (count and compression_block_size == 0) or partition_size == 0:
            raise ContainerError("zero IoStore block or partition size")
        self._count, self._block_count = count, block_count
        self._ids_offset = header_size
        self._offsets_offset = header_size + count * 12
        self._blocks_offset = header_size + count * 22 + (seeds if version >= 4 else 0) * 4 + (overflow if version >= 5 else 0) * 4
        methods_offset = self._blocks_offset + block_count * block_entry_size
        r = _Reader(self._data, methods_offset)
        methods = ["None"]
        for _ in range(method_count):
            try:
                methods.append(r.read(method_length).split(b"\0", 1)[0].decode("ascii"))
            except UnicodeError as error:
                raise ContainerError("invalid IoStore compression method") from error
        if flags & 4:
            signature_size = r.unpack("i")
            if not 1 <= signature_size <= 4096:
                raise ContainerError("invalid IoStore signature size")
            r.read(signature_size * 2 + block_count * 20)
        self._directory_offset = r.pos
        r.read(directory_size)
        self._meta_offset = r.pos
        meta_size = 24 if version >= 8 else 21
        r.read(count * meta_size)
        self._methods = methods
        return {"kind": "utoc", "path": str(self.path), "size": len(self._data), "version": version,
                "header_size": header_size, "chunk_count": count, "compression_block_count": block_count,
                "compression_block_size": compression_block_size, "compression_methods": methods,
                "directory_index_size": directory_size, "partition_count": partition_count, "partition_size": partition_size,
                "container_id": container_id, "encryption_key_guid": guid, "flags": flags,
                "encrypted": bool(flags & 2), "signed": bool(flags & 4), "indexed": bool(flags & 8),
                "status": "chunk_inventory", "signature_verified": False,
                "package_reconstruction": "not_implemented"}

    def chunks(self) -> Iterator[dict]:
        for index in range(self._count):
            start = self._ids_offset + index * 12
            chunk_id = self._data[start:start + 12]
            start = self._offsets_offset + index * 10
            offset = int.from_bytes(self._data[start:start + 5], "big")
            length = int.from_bytes(self._data[start + 5:start + 10], "big")
            if offset + length > self._block_count * self.info["compression_block_size"]:
                raise ContainerError("IoStore chunk exceeds logical compression stream")
            yield {"index": index, "chunk_id": chunk_id.hex(), "chunk_type": chunk_id[11], "offset": offset, "length": length}

    def inventory(self) -> list[dict]:
        return list(self.chunks())

    def directories(self) -> list[dict]:
        if not self.info["indexed"] or not self.info["directory_index_size"]:
            return []
        size = self.info["directory_index_size"]
        data = self._data[self._directory_offset:self._directory_offset + size]
        if self.info["encrypted"]:
            data = _decrypt(data, self.key)
        r = _Reader(data)
        mount = _mount_path(r.string())
        dirs = [struct.unpack("<4I", r.read(16)) for _ in range(r.count())]
        files = [struct.unpack("<3I", r.read(12)) for _ in range(r.count())]
        names = [r.string() for _ in range(r.count())]
        invalid = 0xFFFFFFFF
        result, visited_dirs, visited_files = [], set(), set()
        pending = [(0, mount)] if dirs else []
        while pending:
            index, parent = pending.pop()
            if index == invalid:
                continue
            if index >= len(dirs) or index in visited_dirs:
                raise ContainerError("IoStore directory cycle or invalid index")
            visited_dirs.add(index)
            name, first_child, sibling, first_file = dirs[index]
            if index == 0:
                prefix = parent
            else:
                if name >= len(names):
                    raise ContainerError("invalid IoStore directory name index")
                prefix = "/".join(p for p in (parent, _relative_path(names[name])) if p)
            pending.extend([(sibling, parent), (first_child, prefix)])
            current = first_file
            while current != invalid:
                if current >= len(files) or current in visited_files:
                    raise ContainerError("IoStore file cycle or invalid index")
                visited_files.add(current)
                name, next_file, user_data = files[current]
                if name >= len(names) or user_data >= self._count:
                    raise ContainerError("invalid IoStore file/chunk reference")
                path = _relative_path("/".join(p for p in (prefix, names[name]) if p))
                result.append({"path": path, "chunk_index": user_data})
                current = next_file
        return result

    def _read_block(self, block_index: int, max_bytes: int) -> bytes:
        block_size = self.info["compression_block_size"]
        pos = self._blocks_offset + block_index * 12
        packed_offset_size, packed_raw_method = struct.unpack_from("<QI", self._data, pos)
        physical = packed_offset_size & ((1 << 40) - 1)
        compressed_size = (packed_offset_size >> 40) & 0xFFFFFF
        raw_size = packed_raw_method & 0xFFFFFF
        method_index = packed_raw_method >> 24
        if method_index >= len(self._methods) or raw_size > block_size or compressed_size > max_bytes:
            raise ContainerError("invalid IoStore compression block")
        with self._cache_lock:
            cached = self._block_cache.get(block_index)
            if cached is not None:
                self._block_cache.move_to_end(block_index)
                return cached
        partition, physical = divmod(physical, self.info["partition_size"])
        if partition >= self.info["partition_count"]:
            raise ContainerError("invalid IoStore partition")
        suffix = "" if partition == 0 else f"_s{partition}"
        ucas = self.path.with_name(self.path.stem + suffix + ".ucas")
        read_size = (compressed_size + 15) & ~15 if self.info["encrypted"] else compressed_size
        try:
            compressed = self._handles.read_at(ucas, physical, read_size, max(max_bytes + 16, MAX_INDEX))
        except FileNotFoundError as error:
            raise ContainerError(f"missing IoStore partition {ucas.name}") from error
        if self.info["encrypted"]:
            compressed = _decrypt(compressed, self.key)
        block = _decompress(self._methods[method_index], compressed[:compressed_size], raw_size, self.decompressor)
        with self._cache_lock:
            self._block_cache[block_index] = block
            if len(self._block_cache) > 256:
                self._block_cache.popitem(last=False)
        return block

    def read_chunk(self, index: int, max_bytes: int = 512 * 1024 * 1024) -> bytes:
        if not 0 <= index < self._count:
            raise ContainerError("invalid chunk index")
        start = self._offsets_offset + index * 10
        offset = int.from_bytes(self._data[start:start + 5], "big")
        length = int.from_bytes(self._data[start + 5:start + 10], "big")
        if length > max_bytes:
            raise ContainerError("chunk exceeds maximum extraction size")
        block_size = self.info["compression_block_size"]
        first, last = offset // block_size, (offset + length + block_size - 1) // block_size
        if last > self._block_count:
            raise ContainerError("chunk exceeds compression stream")
        relative = offset - first * block_size
        if last - first == 1:
            block = self._read_block(first, max_bytes)
            data = block[relative:relative + length]
        else:
            output = bytearray()
            for block_index in range(first, last):
                output.extend(self._read_block(block_index, max_bytes))
            data = bytes(output[relative:relative + length])
        if len(data) != length:
            raise ContainerError("raw chunk size differs from TOC")
        return data

    def extract_chunk(self, index: int, output_root: str | Path, overwrite: bool = False, max_bytes: int = 512 * 1024 * 1024) -> Path:
        chunk_id = self._data[self._ids_offset + index * 12:self._ids_offset + (index + 1) * 12].hex()
        destination = _destination(self.path, output_root, f"chunks/{chunk_id}.bin")
        _write_output(destination, self.read_chunk(index, max_bytes), overwrite)
        return destination


def inspect_container(path: str | Path) -> dict:
    path = Path(path)
    if path.suffix.casefold() == ".pak":
        reader = PakFile(path)
        if reader.info["encrypted_index"]:
            return dict(reader.info)
        return {**reader.info, "entries": reader.inventory()}
    if path.suffix.casefold() == ".utoc":
        reader = UtocFile(path)
        return {**reader.info, "chunks": reader.inventory()}
    raise ContainerError("expected .pak or .utoc")
