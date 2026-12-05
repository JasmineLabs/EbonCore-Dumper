import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.ebon.config import current_build, load_profile
from tools.ebon.outputs import prune_outputs


class CurrentArchitectureTests(unittest.TestCase):
    def test_profiles_inherit_and_reject_cycles_duplicates_and_escape(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root/'base.ini').write_text('module=HTGame.exe\nsdk_hotkey=1\n')
            profile = root/'mode.ini'
            profile.write_text('extends=base.ini\nsdk_hotkey=0\n')
            self.assertEqual(load_profile(profile), {'module': 'HTGame.exe', 'sdk_hotkey': '0'})
            profile.write_text('extends=mode.ini\n')
            with self.assertRaisesRegex(ValueError, 'cycle'):
                load_profile(profile)
            profile.write_text('extends=../outside.ini\n')
            with self.assertRaises(ValueError):
                load_profile(profile)
            profile.write_text('module=a\nmodule=b\n')
            with self.assertRaises(ValueError):
                load_profile(profile)

    def test_current_cache_is_one_overwritten_build(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/'.current_build.ini'
            path.write_text('format=EbonCurrentBuild-v1\nexe_sha256=old\n')
            self.assertEqual(current_build(path, 'new'), {})
            path.write_text('format=EbonCurrentBuild-v1\nexe_sha256=new\n')
            self.assertEqual(current_build(path, 'new')['exe_sha256'], 'new')
            self.assertEqual(current_build(path, 'old'), {})
            self.assertEqual(len(list(path.parent.iterdir())), 1)
            path.write_text('invalid cache content')
            self.assertEqual(current_build(path, 'new'), {})

    def test_prune_keeps_three_and_preserves_unknown_active_and_external(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)/'reflection'
            root.mkdir()
            for i in range(6):
                path = root/str(i)
                path.mkdir()
                (path/'dump_state.json').write_text(json.dumps(dict(format='EbonReflection-v1', success=True)))
                os.utime(path, (100+i, 100+i))
            unknown = root/'unrelated'
            unknown.mkdir()
            result = prune_outputs(root, protected=(root/'0',))
            self.assertEqual({Path(p).name for p in result['retained']}, {'0', '4', '5'})
            self.assertEqual(len(result['deleted']), 3)
            self.assertTrue(unknown.exists())

    def test_locked_capture_is_warning_not_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for i in range(4):
                path = root/str(i)
                path.mkdir()
                (path/'dump_state.json').write_text(json.dumps(dict(format='EbonReflection-v1')))
                os.utime(path, (100+i, 100+i))
            with patch('tools.ebon.outputs.shutil.rmtree', side_effect=PermissionError('locked')):
                with self.assertWarns(UserWarning):
                    result = prune_outputs(root)
            self.assertEqual(len(result['warnings']), 1)

    def test_mode_profiles_have_no_addresses_or_hash_binding(self):
        root = Path(__file__).resolve().parents[1]
        for mode in ('gameplay', 'friend', 'character', 'aes'):
            profile = root/'profiles'/f'nte-ue5-{mode}.ini'
            self.assertLessEqual(len(profile.read_text().splitlines()), 25)
            values = load_profile(profile)
            self.assertNotIn('exe_sha256', values)
            self.assertFalse(any(key.endswith(('_rva', '_vtable_index', '_prefix')) for key in values))
        self.assertEqual(load_profile(root/'profiles/nte-ue5-gameplay.ini')['game_rpc_sample_capture'], '1')
        self.assertEqual(load_profile(root/'profiles/nte-ue5-character.ini')['character_load_enabled'], '1')
