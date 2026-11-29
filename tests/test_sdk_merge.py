from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from tests.test_cpp_sdk import cpp_fixture
from tools.ebon.cpp_sdk import Generator, generate_cpp_sdk
from tools.ebon.sdk_codegen import CodegenError, _validate_dump
from tools.ebon.sdk_merge import merge_sdk_captures


class SdkMergeTests(unittest.TestCase):
    def test_recovers_observed_types_and_retains_layout_conflicts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);first=cpp_fixture(root)
            second_root=root/'second';second_root.mkdir();second=cpp_fixture(second_root)
            rows=[json.loads(line) for line in (second/'types.jsonl').read_text().splitlines()]
            missing=rows.pop(5)['path']
            rows[1]['fields'][0]['name']='ChangedX'
            (second/'types.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
            state=json.loads((second/'dump_state.json').read_text());state.update(types=len(rows),excluded_types=[missing+': unloaded'])
            (second/'dump_state.json').write_text(json.dumps(state))
            output=root/'merged';report=merge_sdk_captures([first,second],output,['login','gameplay'])
            self.assertEqual(report['summary']['types_added_to_primary'],1)
            self.assertIn(missing,report['excluded_types_recovered'])
            self.assertEqual(report['summary']['layout_conflicts'],1)
            self.assertEqual(report['pending_scenes'],['updater','character_creation'])
            self.assertEqual(_validate_dump(output)[0]['types'],8)
            self.assertEqual(json.loads((output/'merge_report.json').read_text())['summary'],report['summary'])

    def test_build_mismatch_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);first=cpp_fixture(root);second_root=root/'second';second_root.mkdir();second=cpp_fixture(second_root)
            state=json.loads((second/'dump_state.json').read_text());state['build']['sha256']='other'
            (second/'dump_state.json').write_text(json.dumps(state))
            with self.assertRaisesRegex(CodegenError,'SHA-256'):merge_sdk_captures([first,second],root/'merged')
            self.assertFalse((root/'merged').exists())

    def test_parameter_symbols_survive_reordering_and_new_collisions(self):
        with tempfile.TemporaryDirectory() as temporary:
            state,owners,_=_validate_dump(cpp_fixture(Path(temporary)))
            original=Generator(state,owners).names
            fn=deepcopy(owners[4]);fn['path']='/Script/Test.Other.Adjust'
            after=Generator(state,list(reversed(owners))+[fn]).names
            for owner in owners:
                if owner['kind']=='function':self.assertEqual(original[owner['path']],after[owner['path']])

    def test_replays_packed_alignment_and_rejects_byte_disagreement(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=cpp_fixture(root)
            rows=[json.loads(line) for line in (source/'types.jsonl').read_text().splitlines()]
            rows[1]['address']='0x12340000'
            (source/'types.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
            raw=bytearray(96);raw[88:92]=(12).to_bytes(4,'little');raw[92:96]=(0x10004).to_bytes(4,'little')
            evidence={'format':'EbonReflectionEvidence-v1','module_sha256':'fixture','size_offset':88,'alignment_offset':92,'alignment_width':2,
                      'types':[{'path':rows[1]['path'],'address':rows[1]['address'],'bytes':raw.hex()}]}
            (source/'reflection_evidence.json').write_text(json.dumps(evidence))
            manifest=generate_cpp_sdk(source,root/'sdk')
            self.assertEqual(manifest['alignment_byte_verified_layouts'],1)
            self.assertEqual(manifest['alignment_abi_verified_layouts'],0)
            raw[88:92]=(16).to_bytes(4,'little');evidence['types'][0]['bytes']=raw.hex()
            (source/'reflection_evidence.json').write_text(json.dumps(evidence))
            with self.assertRaisesRegex(CodegenError,'size differs'):generate_cpp_sdk(source,root/'bad')

    def test_replays_aligned_padded_struct_target_and_alignment(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=cpp_fixture(root)
            rows=[json.loads(line) for line in (source/'types.jsonl').read_text().splitlines()]
            rows[1]['address']='0x11110000';rows[1]['size']=25;rows[1]['alignment']=None
            rows[1]['fields']=[rows[1]['fields'][0]]
            field=rows[2]['fields'][-1]
            field.update(address='0x22220000',element_size=32,size=32,target=None)
            field['detail'].update(size=32,target=None)
            rows[2]['size']=80
            rows[3]['size']=88
            rows[3]['fields'][0]['offset']=76;rows[3]['fields'][1]['offset']=80
            rows[5]['parameter_size']=32;rows[5]['size']=32
            rows[5]['fields'][0].update(element_size=32,size=32)
            rows[5]['fields'][0]['detail']['size']=32
            rows[7]['fields'][0]['detail']['inner']['size']=32
            (source/'types.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
            type_raw=bytearray(96);type_raw[88:92]=(25).to_bytes(4,'little');type_raw[92:96]=(0x10008).to_bytes(4,'little')
            prop_raw=bytearray(128)
            for offset,value in [(56,1),(60,32),(76,48)]:prop_raw[offset:offset+4]=value.to_bytes(4,'little')
            prop_raw[120:128]=int(rows[1]['address'],0).to_bytes(8,'little')
            (source/'reflection_evidence.json').write_text(json.dumps(dict(
                format='EbonReflectionEvidence-v1',module_sha256='fixture',size_offset=88,alignment_offset=92,alignment_width=2,
                types=[{'path':rows[1]['path'],'address':rows[1]['address'],'bytes':type_raw.hex()}],
                properties=[{'owner':rows[2]['path'],'name':field['name'],'address':field['address'],'bytes':prop_raw.hex()}])))
            manifest=generate_cpp_sdk(source,root/'sdk')
            self.assertEqual(manifest['unresolved_fields'],0)
            self.assertEqual(manifest['alignment_byte_verified_layouts'],1)
            recovered=json.loads((root/'sdk/semantic_recovery.json').read_text())
            self.assertEqual(recovered[0]['target'],rows[1]['path'])
            self.assertIn('TPaddedStruct<FVector, 32> Position;',(root/'sdk/Types.hpp').read_text())

    def test_symbol_baseline_emits_reviewable_compatibility_migration(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=cpp_fixture(root);baseline=root/'previous.json'
            baseline.write_text(json.dumps({'/Script/Test.Actor.Adjust':'Params_OldAdjust'}))
            generate_cpp_sdk(source,root/'sdk',symbol_baseline=baseline)
            migrations=json.loads((root/'sdk/symbol_migration.json').read_text())
            self.assertTrue(migrations[0]['compatibility_alias'])
            self.assertIn('using Params_OldAdjust = ',(root/'sdk/SymbolAliases.hpp').read_text())

    def test_recovers_property_from_own_slot_and_rejects_changed_header(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);source=cpp_fixture(root)
            rows=[json.loads(line) for line in (source/'types.jsonl').read_text().splitlines()]
            rows[1]['address']='0x11110000'
            field=rows[2]['fields'][-1];field.update(address='0x22220000',target=None);field['detail']['target']=None
            (source/'types.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
            raw=bytearray(128)
            for offset,value in [(56,1),(60,12),(76,48)]:raw[offset:offset+4]=value.to_bytes(4,'little')
            raw[120:128]=int(rows[1]['address'],0).to_bytes(8,'little')
            evidence={'format':'EbonReflectionEvidence-v1','module_sha256':'fixture','size_offset':88,'alignment_offset':92,'alignment_width':2,
                      'types':[],'properties':[{'owner':rows[2]['path'],'name':field['name'],'address':field['address'],'bytes':raw.hex()}]}
            (source/'reflection_evidence.json').write_text(json.dumps(evidence))
            result=generate_cpp_sdk(source,root/'sdk');self.assertEqual(result['unresolved_fields'],0)
            recovered=json.loads((root/'sdk/semantic_recovery.json').read_text())
            self.assertEqual(recovered[0]['target'],rows[1]['path'])
            raw[76:80]=(49).to_bytes(4,'little');evidence['properties'][0]['bytes']=raw.hex()
            (source/'reflection_evidence.json').write_text(json.dumps(evidence))
            with self.assertRaisesRegex(CodegenError,'differs from parsed'):generate_cpp_sdk(source,root/'bad')
            evidence['properties'][0]['address']='0x33330000'
            (source/'reflection_evidence.json').write_text(json.dumps(evidence))
            with self.assertRaisesRegex(CodegenError,r'identity mismatch: /Script/Test\.Actor\.Position .*0x22220000.*0x33330000'):
                generate_cpp_sdk(source,root/'bad-address')

    def test_same_named_fields_replay_by_address_and_merge_by_layout(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            first = cpp_fixture(root)
            rows = [json.loads(line) for line in (first/'types.jsonl').read_text().splitlines()]
            actor = rows[2]
            properties = []
            for i, field in enumerate(actor['fields'][1:3]):
                address = hex(0x22220000 + i * 0x100)
                field.update(name='Success?', address=address, offset=44 + i)
                raw = bytearray(80)
                for offset, value in [(56, 1), (60, 1), (76, field['offset'])]:
                    raw[offset:offset+4] = value.to_bytes(4, 'little')
                properties.append(dict(owner=actor['path'], name=field['name'], address=address, bytes=raw.hex()))
            (first/'types.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows))
            (first/'reflection_evidence.json').write_text(json.dumps(dict(
                format='EbonReflectionEvidence-v1', module_sha256='fixture', size_offset=88,
                alignment_offset=92, alignment_width=2, types=[], properties=properties)))
            manifest = generate_cpp_sdk(first, root/'sdk')
            self.assertEqual(manifest['generated_layouts'], 5)

            second_root = root/'second'
            second_root.mkdir()
            second = cpp_fixture(second_root)
            for i, field in enumerate(actor['fields'][1:3]):
                field.update(address=hex(0x33330000 + i * 0x100), bool_mask=None)
                field['detail'].pop('bool_mask')
            actor['fields'].reverse()
            (second/'types.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows))
            merged = root/'merged'
            report = merge_sdk_captures([first, second], merged)
            self.assertEqual(report['summary']['layout_conflicts'], 0)
            self.assertEqual(report['summary']['semantic_conflicts'], 0)
            _, owners, _ = _validate_dump(merged)
            fields = next(owner['fields'] for owner in owners if owner['path'] == actor['path'])
            self.assertEqual({f['offset']: f['bool_mask'] for f in fields if f['name'] == 'Success?'}, {44: 1, 45: 4})

if __name__=='__main__':unittest.main()
