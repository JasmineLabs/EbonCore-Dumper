"""Read individual cooked package exports from disk or the offline CUE4Parse reader."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import subprocess

from .gameplay_audit import MAX_RECORD
from .containers import ContainerError, _relative_path
from .sdk_codegen import CodegenError


def game_package(path):
    if not isinstance(path, str) or not path.startswith('/Game/'):
        return None
    package, _, obj = path.partition('.')
    if not all(re.fullmatch(r'[\w -]+', part) for part in package[6:].split('/')):
        return None
    try:
        _relative_path(package[6:])
    except ContainerError:
        return None
    if obj and not re.fullmatch(r'[\w:-]+', obj):
        return None
    return package


def reference(value):
    """Resolve an Unreal soft path or a named package index, never its numeric suffix."""
    if not isinstance(value, dict):
        return None
    path = value.get('AssetPathName') or value.get('asset_path') or value.get('object')
    if isinstance(path, str) and game_package(path):
        return path
    path, name = value.get('ObjectPath'), value.get('ObjectName')
    if isinstance(path, str) and isinstance(name, str) and "'" in name:
        leaf = name.split("'", 1)[1].rstrip("'")
        package = game_package(path)
        if package and re.fullmatch(r'[\w-]+', leaf):
            return package + '.' + leaf
    return None


def references(value):
    if isinstance(value, dict):
        path = reference(value)
        if path:
            yield path
        else:
            for child in value.values():
                yield from references(child)
    elif isinstance(value, list):
        for child in value:
            yield from references(child)


def file_sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def default_export(exports, target):
    name = target.rsplit('.', 1)[-1]
    return next((x for x in exports if isinstance(x.get('Name'), str) and isinstance(x.get('Class'), str)
                 and x['Name'].casefold() == ('Default__' + name).casefold()
                 and x['Class'].partition("'")[2].rstrip("'").casefold() == target.casefold()), None)


def indexed_packages(path, targets):
    wanted = {package.casefold(): package for target in targets if (package := game_package(target))}
    found = {}
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        while line := stream.readline(32769):
            if len(line) > 32768:
                raise CodegenError('package index line exceeds 32 KiB')
            digest.update(line)
            name = line.decode('utf-8-sig').strip().replace('\\', '/')
            stem, _, extension = name.casefold().rpartition('.')
            if extension not in ('uasset', 'umap'):
                continue
            if '/content/' in stem:
                stem = '/game/' + stem.split('/content/', 1)[1]
            elif stem.startswith('content/'):
                stem = '/game/' + stem[8:]
            if stem in wanted:
                found.setdefault(wanted[stem], set()).add(name)
    return dict(path=str(path), sha256=digest.hexdigest(), build_sha256=None,
                matches={k: sorted(v) for k, v in sorted(found.items())})


class PackageSource:
    def __init__(self, destination, *, exports=None, content=None, reader=None, usmap=None):
        self.destination = destination
        self.exports = exports
        self.content = content
        self.reader = reader
        self.usmap = usmap
        self.process = None
        self.records = {}
        self.package_names = {}
        self.build = None
        self.mount = None

    def __enter__(self):
        if self.content:
            image = self.content.parent / 'Binaries/Win64/HTGame.exe'
            self.build = file_sha(image)
            if not self.reader or not self.reader.is_file():
                raise CodegenError('supply the built EbonCharacterPackages.dll with --reader')
            args = ['dotnet', str(self.reader), str(self.content)]
            if self.usmap:
                args.append(str(self.usmap))
            self.process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            try:
                ready = self.reply()
                if ready.get('status') != 'ready':
                    raise CodegenError('offline package reader initialization failed: ' + str(ready.get('error')))
                self.mount = ready
            except BaseException:
                self.__exit__(None, None, None)
                raise
        return self

    def __exit__(self, *exc):
        if self.process:
            try:
                self.process.stdin.close()
            except BrokenPipeError:
                pass
            self.process.stdout.close()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

    def reply(self):
        line = self.process.stdout.readline(MAX_RECORD + 1)
        if not line or len(line) > MAX_RECORD:
            raise CodegenError('offline package reader ended or returned an oversized record')
        result = json.loads(line)
        if not isinstance(result, dict):
            raise CodegenError('invalid offline package reader response')
        return result

    def read(self, package):
        if not package or game_package(package) != package:
            raise CodegenError(f'invalid Unreal package path: {package}')
        package = self.package_names.setdefault(package.casefold(), package)
        if package in self.records:
            rec = self.records[package]
            if 'file' not in rec:
                return []
            return json.loads((self.destination / rec['file']).read_bytes())
        relative = Path(package[6:] + '.json')
        info = {}
        if self.process:
            self.process.stdin.write((package + '\n').encode('utf-8'))
            self.process.stdin.flush()
            reply = self.reply()
            if reply.get('package') != package:
                raise CodegenError('offline package reader response identity mismatch')
            if reply.get('status') != 'decoded':
                self.records[package] = dict(status=reply['status'], error=reply.get('error'))
                return []
            data = reply['exports']
            raw = json.dumps(data, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8')
            info['source'] = reply['source']
            info['container'] = reply.get('container')
        else:
            # FModel typically mirrors Content/. CUE4Parse table exports may be flat.
            options = [relative, relative.with_suffix('.package.json'), Path(relative.stem + '.package.json')]
            for candidate in dict.fromkeys(options):
                path = (self.exports / candidate).resolve()
                if not path.is_relative_to(self.exports):
                    raise CodegenError('package path escapes the exports directory')
                if path.is_file():
                    break
            else:
                self.records[package] = dict(status='not_found')
                return []
            if path.stat().st_size > MAX_RECORD:
                self.records[package] = dict(status='exceeds_size_limit')
                return []
            raw = path.read_bytes()
            data = json.loads(raw.decode('utf-8-sig'))
            info['source'] = str(path)
        if not isinstance(data, list) or not data or not all(isinstance(obj, dict) for obj in data):
            raise CodegenError(f'expected an array of decoded Unreal exports for {package}')
        declared = {obj['Package'].casefold() for obj in data if isinstance(obj.get('Package'), str)}
        if declared and declared != {package.casefold()}:
            raise CodegenError(f'decoded package identity mismatch for {package}')
        if not self.process and path.parent == self.exports and not declared:
            raise CodegenError(f'flat package export has no Package identity: {path}')
        output = self.destination / 'packages' / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        with output.open('xb') as stream:
            stream.write(raw)
        self.records[package] = dict(status='decoded', file=output.relative_to(self.destination).as_posix(),
                                     sha256=hashlib.sha256(raw).hexdigest(), **info)
        return data


def class_defaults(source, target):
    fields = {}
    chain = []
    current = target
    while current and current not in chain:
        chain.append(current)
        package, _, name = current.partition('.')
        exports = source.read(package)
        cdo = default_export(exports, current)
        if cdo is None:
            break
        for key, value in (cdo.get('Properties') or {}).items():
            fields.setdefault(key, (current, value))
        cls = next((x for x in exports if isinstance(x.get('Name'), str) and x['Name'].casefold() == name.casefold()), {})
        parent = reference(cls.get('SuperStruct') or cls.get('Super'))
        if not parent:
            template = reference(cdo.get('Template'))
            if template and '.Default__' in template:
                parent = template.replace('.Default__', '.', 1)
        current = parent if parent and parent.endswith('_C') else None
    return fields, chain
