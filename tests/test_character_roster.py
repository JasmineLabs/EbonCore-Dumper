import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tests.test_character_capture import fixture, HERO, WEAPON
from tools.ebon.character_capture import audit_character_captures
from tools.ebon.character_packages import game_package
from tools.ebon.character_roster import CHARACTERS, SKILLS, TRIALS, export_character_roster
from tools.ebon.sdk_codegen import CodegenError
from tools.ebon_cli import main


def write_package(root, path, exports):
    package = path.split('.')[0]
    file = root / (package[6:] + '.json')
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps(exports), encoding='utf-8')
    return file


def table(root, package, rows):
    return write_package(root, package, [dict(Name=package.rsplit('/', 1)[1], Type='DataTable', Package=package, Rows=rows)])


def blueprint(root, path, properties, parent=None):
    package, name = path.split('.')
    cls = dict(Name=name, Package=package)
    if parent:
        parent_package, parent_name = parent.split('.')
        cls['SuperStruct'] = dict(ObjectPath=parent_package + '.0', ObjectName=f"BlueprintGeneratedClass'{parent_name}'")
    return write_package(root, path, [cls, dict(Name='Default__' + name, Class=f"BlueprintGeneratedClass'{path}'",
                                                Package=package, Properties=properties)])


class CharacterRosterTests(unittest.TestCase):
    def test_unloaded_class_from_offline_packages_inherits_abilities_and_preserves_raw_dependencies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, out = root / 'source', root / 'export'
            ability = '/Game/Abilities/GA_Cast.GA_Cast_C'
            effect = '/Game/Effects/GE_Cast.GE_Cast_C'
            parent = '/Game/Characters/Base.Base_C'
            preview = '/Game/UI/Preview.Preview_C'
            table(source, CHARACTERS, {'1090': {'ElementData': {'CharacterActorClass': {'AssetPathName': HERO},
                  'UISimpleCharacterActorClass': {'AssetPathName': preview}}}, '1999': {'ElementData': {}}})
            table(source, SKILLS, {'1090': {'CharacterAbilityList': []}, 'ft_character': {}})
            table(source, TRIALS, {'Trial': {'TrialCharacterList': [{'CharacterID': '1090', 'TrialSkillID': '1090_model6'}]}})
            blueprint(source, HERO, {'PassiveAbilities': []}, parent=parent)
            blueprint(source, parent, dict(GrantedAbilities=[dict(AbilityClass=dict(AssetPathName=ability), InputID='Enum::Cast')],
                                            PassiveAbilities=[{}], DefaultWeaponList=[dict(AssetPathName=WEAPON)]))
            original = blueprint(source, ability, {'Effect': {'ObjectName': "BlueprintGeneratedClass'GE_Cast_C'",
                                                              'ObjectPath': '/Game/Effects/GE_Cast.2'}})
            blueprint(source, effect, {})
            index = root / 'package-files.txt'
            index.write_text('HT/Content/' + game_package(WEAPON)[6:] + '.uasset\n')
            result = export_character_roster(out, exports=source, package_index=index)
            role, npc = result['characters']
            self.assertEqual(role['actor'], HERO)
            self.assertEqual(role['entries'][0]['preview'], preview)
            self.assertIsNone(npc['actor'])
            config = role['package_configuration']
            self.assertEqual(config['field_sources']['GrantedAbilities'], parent)
            self.assertEqual(config['field_sources']['PassiveAbilities'], HERO)
            self.assertEqual(config['weapon_classes'], [WEAPON])
            self.assertEqual(len(config['abilities']), 1)
            self.assertIsNone(config['abilities'][0]['input_id'])
            self.assertEqual(config['abilities'][0]['input_value'], 'Enum::Cast')
            self.assertEqual(role['trials'][0]['member']['TrialSkillID'], '1090_model6')
            self.assertIsNone(result['sources']['packages']['build_sha256'])
            self.assertFalse(result['client_verified'])
            packages = result['packages']
            self.assertEqual((out / packages[game_package(ability)]['file']).read_bytes(), original.read_bytes())
            self.assertIn(game_package(effect), packages)
            self.assertNotIn(game_package(preview), packages)
            self.assertEqual(packages[game_package(WEAPON)]['status'], 'not_found')
            self.assertIn(game_package(WEAPON), result['package_index']['matches'])
            self.assertIsNone(result['package_index']['build_sha256'])
            self.assertIn('exact_replication_layout', {t['need'] for t in role['next_targets']})

    def test_same_build_separate_network_keeps_failed_capture_and_class_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            capture = fixture(root)
            (capture / 'resource_state.json').write_text(json.dumps(dict(status='failed', build_sha256='synthetic',
                      success=False, error='resource value budget exceeded')))
            network = root / 'network'
            network.mkdir()
            (network / 'dump_state.json').write_text(json.dumps({'build': {'sha256': 'synthetic'}}))
            coverage = dict(module_sha256='synthetic', evidence_source='test',
                            layouts=[dict(owner_class=WEAPON, status='complete')])
            out = root / 'result'
            with patch('tools.ebon.character_roster.build_coverage_report', return_value=coverage) as mock:
                result = export_character_roster(out, captures=[capture, capture], network=[network, network])
            mock.assert_called_once()
            role, = result['characters']
            self.assertEqual(role['actor_layouts'], [])
            self.assertEqual(role['weapon_layouts'][WEAPON][0]['source'], str(network))
            self.assertEqual(result['sources']['capture_1']['status'], 'failed')
            self.assertTrue((out / role['captures'][0]['configurations'][0]['export_file']).is_file())
            self.assertFalse(result['client_verified'])
            (network / 'dump_state.json').write_text(json.dumps({'build': {'sha256': 'other'}}))
            with self.assertRaisesRegex(CodegenError, 'different build'):
                export_character_roster(root / 'wrong', captures=[capture], network=[network])
            self.assertFalse((root / 'wrong').exists())

    def test_runtime_weapon_requires_both_owners_and_empty_cdo_does_not_mask_missing_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = fixture(Path(tmp))
            player_file = capture / 'data/player.jsonl'
            player = json.loads(player_file.read_text())
            defaults = player['values']['_super']
            defaults['DefaultWeaponList'] = []
            obj = '/Game/Maps/Test.Test.PersistentLevel.Weapon_7'
            defaults['CurrentWeapon'] = {'object': obj}
            player_file.write_text(json.dumps(player))
            cdo = dict(player, object='/Game/Char.Default__Player_Test_C', is_default=True,
                       values={'_super': dict(defaults, CurrentWeapon=None)})
            rows = [json.loads(line) for line in (capture / 'resource_manifest.jsonl').read_text().splitlines()]
            rows += [{'object': obj, 'file': 'data/weapon.jsonl', 'class': WEAPON},
                     {'object': cdo['object'], 'file': 'data/cdo.jsonl', 'class': HERO}]
            (capture / 'data/cdo.jsonl').write_text(json.dumps(cdo))
            (capture / 'resource_manifest.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in rows))
            body = dict(object=obj, kind='RuntimeActor', **{'class': WEAPON},
                        values={k: {'object': player['object']} for k in ('Owner', 'OwnerCharacter')})
            (capture / 'data/weapon.jsonl').write_text(json.dumps(body))
            (capture / 'reflection/network_metadata.json').write_text('{}')
            with patch('tools.ebon.character_capture.build_coverage_report', return_value=dict(module_sha256='synthetic',
                       layouts=[dict(owner_class=HERO, status='complete')])):
                report = audit_character_captures([capture], '1090')
            self.assertFalse(report['success'])
            self.assertEqual(report['captures'][0]['configurations'][0]['weapon_classes'], [WEAPON])
            body['values']['Owner'] = {'object': '/Game/Some.Other'}
            (capture / 'data/weapon.jsonl').write_text(json.dumps(body))
            cfg = audit_character_captures([capture], '1090', include_network=False)['captures'][0]['configurations'][0]
            self.assertIn('CurrentWeapon_ownership_not_observed', cfg['missing'])

    def test_cli_protects_output_and_rejects_conflicting_or_mislabeled_inputs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            capture = fixture(root)
            out = root / 'result'
            args = ['export-character-roster', '--capture', str(capture), '--out']
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(args + [str(capture / 'result')]), 2)
                self.assertEqual(main(args + [str(out)]), 0)
                before = (out / 'roster.json').read_bytes()
                self.assertEqual(main(args + [str(out)]), 2)
                self.assertEqual(before, (out / 'roster.json').read_bytes())
            source = root / 'static'
            table(source, CHARACTERS, {'1090': {'ElementData': {'CharacterActorClass': {'AssetPathName': WEAPON}}}})
            with self.assertRaisesRegex(CodegenError, 'conflicting'):
                export_character_roster(root / 'bad', captures=[capture], exports=source)
            self.assertFalse((root / 'bad').exists())
            self.assertIsNone(game_package('/Game/../outside.X'))
            self.assertIsNone(game_package('/Game/CON.Asset'))

    def test_dependency_body_and_capture_completion_require_the_exact_class_and_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            capture = fixture(root)
            ability = '/Game/Abilities/Test.Test_C'
            obj = '/Game/Abilities/Test.Default__Test_C'
            body = dict(object=obj, is_default=True, values={'Damage': 123}, **{'class': ability})
            (capture / 'data/ability.jsonl').write_text(json.dumps(body))
            with (capture / 'resource_manifest.jsonl').open('a') as index:
                index.write(json.dumps(dict(object=obj, file='data/ability.jsonl', **{'class': 'Test_C'})) + '\n')
            reflection = capture / 'reflection'
            (reflection / 'network_metadata.json').write_text('{}')
            (reflection / 'network_memory.bin').write_bytes(b'fixture')
            (reflection / 'dump_state.json').write_text(json.dumps({'build': {'sha256': 'synthetic'}}))
            coverage = dict(module_sha256='synthetic', evidence_source='unit_fixture',
                            layouts=[dict(owner_class=k, status='complete') for k in (HERO, WEAPON)])
            with patch('tools.ebon.character_roster.build_coverage_report', return_value=coverage):
                report = export_character_roster(root / 'export', captures=[capture])
            self.assertTrue(report['characters'][0]['captures'][0]['evidence_complete'])
            record, = report['dependency_defaults'][ability]
            self.assertEqual(json.loads((root / 'export' / record['file']).read_text()), body)
            self.assertFalse(report['client_verified'])

    def test_wrong_package_identity_cannot_publish_a_partial_catalog(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = table(root / 'static', CHARACTERS, {'1090': {'ElementData': {}}})
            data = json.loads(path.read_text())
            data[0]['Package'] = '/Game/A/DifferentTable'
            path.write_text(json.dumps(data))
            with self.assertRaisesRegex(CodegenError, 'identity mismatch'):
                export_character_roster(root / 'out', exports=root / 'static')
            self.assertFalse((root / 'out').exists())
