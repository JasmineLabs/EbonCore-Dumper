"""Keep three owned reflection captures without following directory links."""
import ctypes
import json
import os
from pathlib import Path
import shutil
import stat
import warnings


def _alive(pid):
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel.GetExitCodeProcess.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
    handle = kernel.OpenProcess(0x1000, False, pid)
    if not handle:
        return ctypes.get_last_error() == 5
    try:
        code = ctypes.c_ulong()
        return not kernel.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value == 259
    finally:
        kernel.CloseHandle(handle)


def prune_outputs(root, keep=3, protected=()):
    root = Path(root).resolve()
    protected = {Path(path).resolve() for path in protected}
    result = dict(deleted=[], warnings=[], retained=[])
    if not root.is_dir():
        return result
    candidates = []
    for path in root.iterdir():
        info = path.lstat()
        if (not stat.S_ISDIR(info.st_mode) or path.is_symlink()
                or getattr(info, 'st_file_attributes', 0) & 0x400 or path.resolve().parent != root):
            continue
        state = None
        for filename in ('module_validation.json', 'dump_state.json'):
            try:
                row = json.loads((path / filename).read_text(encoding='utf-8'))
            except (OSError, ValueError):
                continue
            if isinstance(row, dict) and (row.get('format') in {
                    'EbonModuleValidation-v1', 'EbonReflection-v1', 'EbonNetworkVersionCapture-v1'}
                    or (filename == 'dump_state.json' and row.get('status') == 'writing'
                        and row.get('success') is False and (path/'objects.jsonl').is_file()
                        and (path/'types.jsonl').is_file())):
                state = row
                if _alive(row.get('process_id')):
                    protected.add(path.resolve())
        if state is not None:
            candidates.append(path)
    candidates.sort(key=lambda path: path.stat().st_mtime_ns, reverse=True)
    retained = {path for path in candidates if path.resolve() in protected}
    for path in candidates:
        if len(retained) >= keep:
            break
        retained.add(path)
    for path in candidates:
        if path in retained:
            result['retained'].append(str(path))
            continue
        try:
            # Recheck the exact absolute deletion target immediately before removal.
            info = path.lstat()
            if path.resolve().parent != root or path.is_symlink() or getattr(info, 'st_file_attributes', 0) & 0x400:
                raise OSError('capture became a link or escaped reflection root')
            shutil.rmtree(path)
            result['deleted'].append(str(path))
        except OSError as error:
            message = f'capture cleanup skipped {path}: {error}'
            result['warnings'].append(message)
            warnings.warn(message)
    return result
