"""Export the character catalog and its offline dependencies, retaining per-source evidence."""
from __future__ import annotations

from collections import defaultdict
import json
from pathlib import Path
import shutil
import tempfile

from .character_capture import _body, _configuration, supported_configurations
from .character_packages import PackageSource, class_defaults, default_export, file_sha, game_package, indexed_packages, reference, references
from .gameplay_audit import _json, _rows
from .network_coverage import build_coverage_report
from .sdk_codegen import CodegenError


CHARACTERS = '/Game/DataTable/Character/DT_Character'
SKILLS = '/Game/DataTable/Character/DT_CharacterAbilityConfig'
TRIALS = '/Game/DataTable/Character/Trial/DT_TrialCharacterDataTable'
APPEARANCE = '/Game/DataTable/Character/Appearance/DT_DefaultAppearanceData'
TABLES = (CHARACTERS, SKILLS, TRIALS, '/Game/DataTable/Character/DT_CharacterAbilityEffectConfig',
          '/Game/DataTable/Skill/DT_GameplayAbilityCostData', '/Game/DataTable/Character/Trial/DT_TrialSkillDataTable',
          APPEARANCE, '/Game/DataTable/Character/Appearance/DT_AppearanceData',
          '/Game/DataTable/Character/DT_CharacterUpgradeDataTable', '/Game/DataTable/Character/DT_CharacterBreakthroughDataTable',
          '/Game/DataTable/PackData/DT_PlayerPackData', '/Game/DataTable/PackData/ModifyData/DT_PlayerModifyPackData')
ABILITY_FIELDS = ('GrantedAbilities', 'PassiveAbilities')


def _add_rows(roles, tables, source):
    for key, row in tables.get(CHARACTERS, {}).items():
        element = row.get('ElementData')
        if not isinstance(element, dict):
            element = {}
        if '_type' in element:
            element = element.get('value') if element['_type'] == '/Script/HTGame.CharacterItemData' else {}
        element = element if isinstance(element, dict) else {}
        actor = reference(element.get('CharacterActorClass'))
        preview = reference(element.get('UISimpleCharacterActorClass'))
        role = roles.setdefault(key, dict(id=key, entries=[], skills=[], trials=[], appearance=[], captures=[]))
        growth = {k: element[k] for k in ('PropModifyID', 'UpgradePackId', 'UpgradeModifyPackId', 'BreakthroughPackId') if k in element}
        role['entries'].append(dict(source=source, actor=actor, preview=preview, growth=growth))


def _associate_tables(roles, tables, source):
    for key, row in tables.get(APPEARANCE, {}).items():
        if key in roles:
            roles[key]['appearance'].append(dict(source=source, row=key, values=row))
    for key, row in tables.get(SKILLS, {}).items():
        if key in roles:
            roles[key]['skills'].append(dict(source=source, row=key, values=row))
    for key, row in tables.get(TRIALS, {}).items():
        members = row.get('TrialCharacterList')
        if isinstance(members, list):
            for member in members:
                if isinstance(member, dict) and member.get('CharacterID') in roles:
                    roles[member['CharacterID']]['trials'].append(dict(source=source, row=key, member=member))


def _read_snapshot(root, stage, source):
    state = _json(root / 'resource_state.json')
    if state.get('status') in ('initializing', 'discovering', 'collecting', 'writing'):
        raise CodegenError(f'capture is still running: {root}')
    build = state.get('build_sha256')
    if not isinstance(build, str) or not build:
        raise CodegenError(f'missing capture build identity: {root}')
    reflection = root / 'reflection'
    if (reflection / 'dump_state.json').is_file() and _json(reflection / 'dump_state.json')['build']['sha256'] != build:
        raise CodegenError('character and reflection evidence build identities differ')
    entries = list(_rows(root / 'resource_manifest.jsonl'))
    tables, files = {}, {}
    for entry in entries:
        package = game_package(entry.get('object'))
        if package not in TABLES or entry.get('object') != package + '.' + package.rsplit('/', 1)[1]:
            continue
        header, records = _body(root, entry)
        if header is None:
            continue
        if header.get('kind') != 'DataTable' or package in tables:
            raise CodegenError(f'invalid or duplicate character table: {package}')
        rows = {}
        for item in records:
            key = item.get('row')
            if not isinstance(key, str) or key in rows or not isinstance(item.get('values'), dict):
                raise CodegenError(f'invalid character table row in {entry["file"]}')
            rows[key] = item['values']
        tables[package] = rows
        original = root / entry['file']
        relative = Path(source, package.rsplit('/', 1)[1] + '.jsonl')
        dest = stage / relative
        dest.parent.mkdir(exist_ok=True)
        shutil.copyfile(original, dest)
        files[package] = dict(file=relative.as_posix(), rows=len(rows), sha256=file_sha(dest))
    info = dict(path=str(root), build_sha256=build, status=state.get('status'), success=state.get('success'),
                error=state.get('error'), tables=files)
    return entries, tables, info


def _save_body(stage, source, original, digest):
    dest = stage / source / 'bodies' / (digest + '.jsonl')
    if not dest.exists():
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(original, dest)
    return dest.relative_to(stage).as_posix()


def _capture_roles(root, entries, by_class, source, stage):
    selected = defaultdict(list)
    by_name = {path.rsplit('.', 1)[-1] for path in by_class}
    by_object = {entry['object']: entry for entry in entries}
    for entry in entries:
        if entry.get('class') not in by_name and entry.get('class') not in by_class:
            continue
        header, rows = _body(root, entry)
        if header and header.get('class') in by_class:
            if next(rows, None) is not None:
                raise CodegenError('character object body contains extra records')
            config = _configuration(root, entry, header, by_object)
            config['export_file'] = _save_body(stage, source, root / entry['file'], config['sha256'])
            selected[header['class']].append(config)
    types = root / 'reflection/types.jsonl'
    loaded, input_enum = None, {}
    if types.is_file():
        loaded = set()
        for row in _rows(types):
            if row.get('kind') == 'class' and row['path'] in by_class:
                loaded.add(row['path'])
            elif row.get('path') == '/Script/HTGame.ESkillInputIDType' and row.get('kind') == 'enum':
                input_enum = {e['name'].split('::')[-1]: e['value'] for e in row['enum_values']}
    for path, role_list in by_class.items():
        for role in role_list:
            role['captures'].append(dict(source=source, actor=path, class_loaded=path in loaded if loaded is not None else None,
                                         configurations=selected[path]))
    return input_enum


def _capture_dependencies(root, entries, targets, source, stage):
    short_names = {path.rsplit('.', 1)[-1] for path in targets}
    found = {}
    for entry in entries:
        if entry.get('class') not in targets and entry.get('class') not in short_names:
            continue
        # CDOs are named by Unreal, while instances can contain per-player overrides.
        if not entry['object'].rsplit('.', 1)[-1].startswith('Default__'):
            continue
        header, rows = _body(root, entry)
        if not header or header.get('class') not in targets or header.get('is_default') is not True:
            continue
        if next(rows, None) is not None or not isinstance(header.get('values'), dict):
            raise CodegenError(f'invalid dependency CDO: {entry["file"]}')
        original = root / entry['file']
        sha = file_sha(original)
        found[header['class']] = dict(source=source, file=_save_body(stage, source, original, sha),
            sha256=sha, unresolved=entry.get('unresolved'), references=sorted(set(references(header['values']))))
    return found


def _offline_configuration(source, actor, input_enum):
    fields, chain = class_defaults(source, actor)
    abilities, missing, weapons, dependencies, origins = [], [], [], set(), {}
    for key in (*ABILITY_FIELDS, 'DefaultWeaponList'):
        owner, values = fields.get(key, (None, None))
        if not isinstance(values, list):
            missing.append(key)
            continue
        origins[key] = owner
        for index, item in enumerate(values):
            if key == 'DefaultWeaponList':
                path = reference(item)
                if path:
                    weapons.append(path)
            else:
                path = reference(item.get('AbilityClass')) if isinstance(item, dict) else None
                if path:
                    raw = item.get('InputID')
                    number = raw.get('value') if isinstance(raw, dict) else raw
                    if isinstance(raw, str) and raw.startswith('ESkillInputIDType::'):
                        symbol = raw.split('::')[-1]
                        number = int(symbol) if symbol.isascii() and symbol.isdecimal() else input_enum.get(symbol)
                    input_id = number if type(number) is int and 0 <= number <= 0xffffffff else None
                    abilities.append(dict(field=key, ability_class=path, input_id=input_id, input_value=raw))
                    if input_id is None:
                        missing.append(f'{key}[{index}].InputID')
            if path:
                dependencies.add(path)
            else:
                missing.append(f'{key}[{index}]')
    return dict(actor=actor, default_chain=chain, field_sources=origins, abilities=abilities,
                weapon_classes=weapons, missing=missing), dependencies


def _network_sources(network, builds):
    layouts = defaultdict(list)
    sources = []
    for root in dict.fromkeys(network):
        state = _json(root / 'dump_state.json')
        if state['build']['sha256'] not in builds:
            raise CodegenError(f'network evidence belongs to a different build: {root}')
        report = build_coverage_report(root)
        if report['module_sha256'] != state['build']['sha256']:
            raise CodegenError(f'network evidence build identity changed: {root}')
        sources.append(dict(path=str(root), build_sha256=report['module_sha256'], evidence_source=report['evidence_source']))
        for row in report['layouts']:
            layouts[row['owner_class']].append(dict(source=str(root), **row))
    return sources, layouts


def _catalog(stage, captures, network, packages):
    roles, inputs, snapshots, tables_by_source = {}, {}, [], {}
    builds = set()
    for index, root in enumerate(captures, 1):
        source = f'capture_{index}'
        entries, tables, info = _read_snapshot(root, stage, source)
        builds.add(info['build_sha256'])
        inputs[source] = info
        tables_by_source[source] = tables
        _add_rows(roles, tables, source)
        snapshots.append((root, entries, source))
        reflection = root / 'reflection'
        binary = reflection / 'network_memory.bin'
        if binary.is_file() and binary.stat().st_size and (reflection / 'network_metadata.json').is_file():
            network.append(reflection)
    if packages is not None:
        if packages.build:
            builds.add(packages.build)
        tables = {}
        for package in TABLES:
            name = package.rsplit('/', 1)[1]
            for obj in packages.read(package):
                if obj.get('Name') == name and obj.get('Type') == 'DataTable' and isinstance(obj.get('Rows'), dict):
                    if package in tables or not all(isinstance(row, dict) for row in obj['Rows'].values()):
                        raise CodegenError(f'invalid or duplicate decoded table: {package}')
                    tables[package] = obj['Rows']
        inputs['packages'] = dict(path=str(packages.content or packages.exports), build_sha256=packages.build,
                                  mount=packages.mount, usmap_sha256=file_sha(packages.usmap) if packages.usmap else None,
                                  tables={key: len(rows) for key, rows in tables.items()})
        tables_by_source['packages'] = tables
        _add_rows(roles, tables, 'packages')
    if len(builds) > 1:
        raise CodegenError('character sources belong to different builds')
    if not roles:
        reason = packages.records.get(CHARACTERS) if packages else None
        detail = f' ({reason.get("status")}: {reason.get("error") or CHARACTERS})' if reason else ''
        if packages and packages.mount:
            detail += f'; indexed files={packages.mount["indexed_files"]}, required keys={packages.mount["required_keys"]}'
        raise CodegenError('no readable DT_Character rows; supply an F10 snapshot or decoded character table' + detail)
    for source, tables in tables_by_source.items():
        _associate_tables(roles, tables, source)
    by_class = defaultdict(list)
    for role in roles.values():
        observed = {row['actor'] for row in role['entries'] if row['actor']}
        if len(observed) > 1:
            raise CodegenError(f'conflicting playable class paths for character {role["id"]}')
        role['actor'] = next(iter(observed), None)
        if role['actor']:
            by_class[role['actor']].append(role)
    input_enum = {}
    for root, entries, source in snapshots:
        observed_enum = _capture_roles(root, entries, by_class, source, stage)
        if observed_enum:
            if input_enum and input_enum != observed_enum:
                raise CodegenError('same-build snapshots disagree on ESkillInputIDType')
            input_enum = observed_enum
    nets, layouts = _network_sources(network, builds)
    complete_by_source = defaultdict(set)
    for path, records in layouts.items():
        for record in records:
            if record['status'] == 'complete':
                complete_by_source[record['source']].add(path)
    bound_packages = bool(packages and packages.build and not packages.mount['unmounted'])
    dependencies = set()
    for role in roles.values():
        actor = role['actor']
        offline = None
        if packages and actor:
            offline, direct = _offline_configuration(packages, actor, input_enum if bound_packages else {})
            dependencies.update(direct)
        role['package_configuration'] = offline
        configs = [config for capture in role['captures'] for config in capture['configurations']]
        weapons = {w for config in configs for w in config['weapon_classes']}
        if offline:
            weapons.update(offline['weapon_classes'])
        dependencies.update(weapons)
        dependencies.update(a['ability_class'] for config in configs for a in config['abilities'])
        role['actor_layouts'] = layouts.get(actor, [])
        role['weapon_layouts'] = {w: layouts.get(w, []) for w in sorted(weapons)}
        for capture in role['captures']:
            src = capture['source']
            verified = complete_by_source.get(str(Path(inputs[src]['path']) / 'reflection'), set())
            capture['evidence_complete'] = bool(inputs[src]['success'] is True and capture['class_loaded'] and
                any(entry['source'] == src and entry['actor'] == actor for entry in role['entries'])
                and actor in verified and supported_configurations(capture['configurations'], verified))
        targets = []
        if not actor:
            targets.append(dict(need='character_table_reference', target=CHARACTERS, row=role['id']))
        else:
            if not any(c['complete'] for c in configs) and (not offline or offline['missing'] or not bound_packages):
                targets.append(dict(need='same_build_character_defaults', target=actor))
            for path, records in [(actor, role['actor_layouts']), *role['weapon_layouts'].items()]:
                if not any(r['status'] == 'complete' for r in records):
                    targets.append(dict(need='exact_replication_layout', target=path))
        role['next_targets'] = targets
    captured_defaults = defaultdict(list)
    for root, entries, source in snapshots:
        for target, observation in _capture_dependencies(root, entries, dependencies, source, stage).items():
            captured_defaults[target].append(observation)
    decoded_defaults = set()
    if packages:
        # Retain the actual packages for assigned abilities/weapons and their immediately
        # referenced effects or animations. Mesh/material graphs can be arbitrarily large.
        secondary = set()
        for target in sorted(dependencies):
            package = game_package(target)
            if not package:
                continue
            data = packages.read(package)
            if default_export(data, target) is not None:
                decoded_defaults.add(target)
            for ref in references(data):
                dep = game_package(ref)
                if dep != package and any(part in dep.casefold() for part in ('/abilities/', '/animation', '/montage', '/effects/')):
                    secondary.add(dep)
        for package in sorted(secondary):
            packages.read(package)
    for role in roles.values():
        configs = [c for obs in role['captures'] for c in obs['configurations']]
        if role['package_configuration']:
            configs.append(role['package_configuration'])
        assigned = sorted({a['ability_class'] for c in configs for a in c['abilities']} | set(role['weapon_layouts']))
        role['dependencies'] = assigned
        for target in assigned:
            if not captured_defaults.get(target) and not (bound_packages and target in decoded_defaults):
                role['next_targets'].append(dict(need='ability_or_weapon_defaults', target=target))
        if not any((s['source'] != 'packages' or bound_packages) and isinstance(s['values'].get('CharacterAbilityList'), list)
                   for s in role['skills']):
            role['next_targets'].append(dict(need='skill_progression_table', target=SKILLS, row=role['id']))
        if role['actor_layouts'] and not any(obs['evidence_complete'] for obs in role['captures']):
            role['next_targets'].append(dict(need='same_capture_character_audit', target=role['actor']))
    package_records = packages.records if packages else {}
    summary = dict(table_rows=len(roles), roles_with_capture_defaults=sum(
        any(c['complete'] for obs in role['captures'] for c in obs['configurations']) for role in roles.values()),
        roles_with_exact_layout=sum(any(r['status'] == 'complete' for r in role['actor_layouts']) for role in roles.values()),
        packages_decoded=sum(r['status'] == 'decoded' for r in package_records.values()),
        packages_unavailable=sum(r['status'] != 'decoded' for r in package_records.values()))
    return dict(format='EbonCharacterRoster-v1', build_sha256=next(iter(builds), None), sources=inputs, summary=summary,
                network_sources=nets, characters=[roles[k] for k in sorted(roles)],
                dependency_defaults=dict(captured_defaults), package_default_classes=sorted(decoded_defaults),
                packages=package_records, client_verified=False)


def export_character_roster(output, *, captures=(), network=(), exports=None, content=None, reader=None, usmap=None,
                            package_index=None):
    output = Path(output).resolve()
    captures = list(dict.fromkeys(Path(p).resolve() for p in captures))
    network = [Path(p).resolve() for p in network]
    if exports and content or (reader or usmap) and not content:
        raise CodegenError('select either decoded exports or installed Content with its reader')
    exports, content, reader, usmap = [Path(p).resolve() if p else None for p in (exports, content, reader, usmap)]
    for path in (*captures, *network, exports, content):
        if path and not path.is_dir():
            raise CodegenError(f'input directory does not exist: {path}')
    protected = [*captures, *network]
    if exports:
        protected.append(exports)
    if content:
        protected.append(content.parent)
    if output.exists() or any(output.is_relative_to(p) or p.is_relative_to(output) for p in protected):
        raise CodegenError('roster output must be a new directory outside the inputs')
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent, prefix='.ebon-roster-') as folder:
        stage = Path(folder) / 'result'
        stage.mkdir()
        with PackageSource(stage, exports=exports, content=content, reader=reader, usmap=usmap) as source:
            result = _catalog(stage, captures, network, source if exports or content else None)
        if package_index:
            targets = set(TABLES) | set(result['packages'])
            for role in result['characters']:
                targets.add(role['actor'])
                targets.update(role['dependencies'])
            result['package_index'] = indexed_packages(Path(package_index).resolve(), targets)
        with (stage / 'roster.json').open('x', encoding='utf-8') as stream:
            json.dump(result, stream, indent=2, ensure_ascii=False, allow_nan=False)
            stream.write('\n')
        stage.rename(output)
    return result
