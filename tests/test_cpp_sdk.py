import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from tools.ebon.cpp_sdk import generate_cpp_sdk, identifier
from tools.ebon.sdk_codegen import CodegenError


def cpp_fixture(root):
    def field(name, kind, offset, size, flags=0, target=None, **detail):
        return dict(kind='property', name=name, type=kind, offset=offset,
                    element_size=size, array_dim=1, size=size, flags=hex(flags),
                    target=target, bool_mask=detail.get('bool_mask'),
                    role='return' if flags & 0x400 else 'out_ref' if flags & 0x100 else 'in' if flags & 0x80 else 'member',
                    detail=dict(type=kind, size=size, target=target, **detail))
    obj='/Script/CoreUObject.Object';actor='/Script/Test.Actor';vector='/Script/Test.Vector'
    rows=[dict(kind='class',path=obj,name='Object',size=40,super=None,fields=[],enum_values=[]),
          dict(kind='struct',path=vector,name='Vector',size=12,super=None,alignment=4,
               fields=[field('X','FloatProperty',0,4),field('Y','FloatProperty',4,4),field('Z','FloatProperty',8,4)],enum_values=[]),
          dict(kind='class',path=actor,name='Actor',size=64,super=obj,fields=[
              field('Health','FloatProperty',40,4),
              field('bVisible','BoolProperty',44,1,bool_mask=1),field('bActive','BoolProperty',44,1,bool_mask=4),
              field('Position','StructProperty',48,12,target=vector)],enum_values=[]),
          dict(kind='class',path='/Script/Test.Child',name='Child',size=72,super=actor,
               fields=[field('TailValue','IntProperty',60,4),field('Count','IntProperty',64,4)],enum_values=[]),
          dict(kind='function',path=actor+'.Adjust',name='Adjust',size=32,parameter_size=16,super=None,flags='0x0',fields=[
              field('Amount','FloatProperty',0,4,0x80),field('OutValue','IntProperty',4,4,0x8000180),
              field('ReturnValue','IntProperty',8,4,0x480),field('bOkay','BoolProperty',12,1,0x80,bool_mask=255),
              field('OutByte','ByteProperty',13,1,0x180),
              field('Local','IntProperty',24,4)],enum_values=[]),
          dict(kind='function',path=actor+'.GetPosition',name='GetPosition',size=12,parameter_size=12,super=None,flags='0x2000',
               fields=[field('ReturnValue','StructProperty',0,12,0x480,target=vector)],enum_values=[]),
          dict(kind='enum',path='/Script/Test.State',name='State',size=None,super=None,fields=[],
               enum_values=[dict(name='State::NULL',value=0),dict(name='State::Large',value=256)]),
          dict(kind='struct',path='/Script/Test.Container',name='Container',size=16,super=None,
               fields=[field('Points','ArrayProperty',0,16,inner=dict(type='StructProperty',size=12,target=vector))],enum_values=[])]
    dump=root/'dump';dump.mkdir()
    state=dict(status='complete',success=True,layout_verified=True,objects=1,types=len(rows),errors=[],
               build={'sha256':'fixture'},name_pool_rva='0',object_array_rva='0')
    (dump/'dump_state.json').write_text(json.dumps(state))
    (dump/'types.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows))
    (dump/'objects.jsonl').write_text('{}\n')
    return dump


class CppSdkTests(unittest.TestCase):
    def test_real_members_inheritance_params_and_no_guessed_dispatcher(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);output=root/'sdk';manifest=generate_cpp_sdk(cpp_fixture(root),output)
            types=(output/'Types.hpp').read_text()
            params=(output/'Parameters.hpp').read_text()
            functions=(output/'Functions.hpp').read_text()
            self.assertIn('struct UActor : public UObject',types)
            self.assertIn('float Health;',types)
            self.assertIn('FVector Position;',types)
            self.assertIn('std::uint8_t bVisible : 1',types)
            self.assertIn('TArray<FVector> Points;',types)
            self.assertIn('Get_TailValue()',types)
            self.assertNotIn(' Local;',params)
            self.assertIn('params.Amount = arg_Amount',functions)
            self.assertIn('arg_OutValue = params.OutValue',functions)
            self.assertIn('return params.ReturnValue',functions)
            self.assertEqual(manifest['generated_function_wrappers'],2)
            self.assertIn('A verified ProcessEvent', (output/'Runtime.cpp').read_text())

    def test_validates_runtime_profile_hash_and_escapes_macros(self):
        self.assertEqual(identifier('NULL'),'SDK_NULL')
        self.assertEqual(identifier('class'),'SDK_class')
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);dump=cpp_fixture(root);profile=root/'runtime.ini'
            profile.write_text('format=EbonCurrentBuild-v1\nexe_sha256=different\nprocess_event_verified=1\nprocess_event_vtable_index=76\nprocess_event_rva=0x1234\n')
            with self.assertRaisesRegex(CodegenError,'SHA-256'):generate_cpp_sdk(dump,root/'sdk',profile)

    def test_verified_capture_binding_precedes_cache_and_fallback_requires_vtable(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            dump = cpp_fixture(root)
            state_file = dump/'dump_state.json'
            state = json.loads(state_file.read_text())
            entries = [None] * 121
            entries[76] = '0x1234'
            state.update(process_event_verified=True, process_event_vtable_index=76,
                         process_event_rva='0x1234', runtime_vtables=[dict(
                             object='/Script/CoreUObject.Default__Object', entries=entries)])
            state_file.write_text(json.dumps(state))
            cache = root/'current.ini'
            cache.write_text('format=EbonCurrentBuild-v1\nexe_sha256=other\n')
            result = generate_cpp_sdk(dump, root/'from-capture', cache)
            self.assertEqual(result['process_event_vtable_index'], 76)
            state.pop('process_event_verified')
            state.pop('process_event_vtable_index')
            state.pop('process_event_rva')
            state_file.write_text(json.dumps(state))
            cache.write_text('format=EbonCurrentBuild-v1\nexe_sha256=' + state['build']['sha256'] +
                             '\nprocess_event_verified=1\nprocess_event_vtable_index=76\nprocess_event_rva=0x1234\n')
            result = generate_cpp_sdk(dump, root/'from-cache', cache)
            self.assertEqual(result['process_event_vtable_index'], 76)
            entries[76] = '0x5678'
            state_file.write_text(json.dumps(state))
            with self.assertRaisesRegex(CodegenError, 'ProcessEvent'):
                generate_cpp_sdk(dump, root/'mismatch', cache)

    def test_injection_workflow_waits_and_emits_cpp_declarations(self):
        from tools.ebon_cli import inject_and_dump
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary);exe=root/'inject.exe';dll=root/'dumper.dll'
            exe.write_bytes(b'fixture');dll.write_bytes(b'fixture')
            def capture(*args,**kwargs):
                cpp_fixture(root)
                return subprocess.CompletedProcess(args[0],0)
            with patch('tools.ebon_cli.subprocess.run',side_effect=capture):
                self.assertEqual(inject_and_dump(exe,dll,'fixture.exe',root/'profile.ini',root/'dump',root/'sdk'),0)
            self.assertIn('FVector Position;', (root/'sdk'/'Types.hpp').read_text())
            self.assertTrue((root/'sdk'/'Runtime.cpp').is_file())

    @unittest.skipUnless(os.name=='nt','MSVC Windows verification')
    def test_generated_layouts_and_wrappers_execute_with_mock_dispatch(self):
        setup=Path(os.environ['EBON_VCVARS']) if os.environ.get('EBON_VCVARS') else None
        if setup is not None and not setup.is_file():
            self.fail('EBON_VCVARS does not point to an existing toolchain script')
        if setup is None:
            vswhere=Path(os.environ.get('ProgramFiles(x86)',r'C:\Program Files (x86)'))/'Microsoft Visual Studio/Installer/vswhere.exe'
            if vswhere.is_file():
                found=subprocess.run([str(vswhere),'-latest','-prerelease','-products','*','-requires',
                                      'Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-find',
                                      r'VC\Auxiliary\Build\vcvars64.bat'],capture_output=True,text=True,check=True,timeout=30)
                candidates=[Path(line) for line in found.stdout.splitlines() if line.strip()]
                setup=next((path for path in candidates if path.is_file()),None)
            if setup is None and not shutil.which('cl'):
                self.skipTest('MSVC build environment is unavailable')
        with tempfile.TemporaryDirectory(prefix='ebon-cpp-sdk-') as temporary:
            root=Path(temporary);output=root/'sdk';source=cpp_fixture(root)
            rows=[json.loads(line) for line in (source/'types.jsonl').read_text().splitlines()]
            rows[2]['alignment']=8;rows[3]['size']=74
            (source/'types.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows))
            generate_cpp_sdk(source,output)
            (output/'Mock.cpp').write_text(r'''#include "SDK.hpp"
#include <cassert>
using namespace SDK;
#include <vector>
#include <thread>
static UActor Actor{};
static void* Find(std::string_view path) {
    if(path=="/Script/Test.Default__Actor")return &Actor;
    if(path=="/Script/Test.Actor.Adjust")return reinterpret_cast<void*>(1);
    if(path=="/Script/Test.Actor.GetPosition")return reinterpret_cast<void*>(2);
    return nullptr;
}
static void Event(void* object,void* function,void* buffer) {
    assert(object==&Actor);
    if(function==reinterpret_cast<void*>(1)){
        auto& p=*static_cast<Params_Adjust*>(buffer);
        assert(p.Amount==3.5f && p.OutValue==9 && p.bOkay && p.OutByte==0);
        p.OutValue=42;p.ReturnValue=77;p.OutByte=5;
    }else {auto& p=*static_cast<Params_GetPosition*>(buffer);p.ReturnValue={1,2,3};}
}
static std::vector<std::byte> Memory(0x20000);
static constexpr std::uintptr_t TestBase=0x10000000;
static bool Holding=false,AllowGuard=true,ThrowEvent=false;
static int Calls=0,Acquires=0,Releases=0;
template<typename T> static void Put(std::uintptr_t offset,T value){std::memcpy(Memory.data()+offset,&value,sizeof(value));}
static bool ReadTest(std::uintptr_t address,void* output,std::size_t size) {
    if(address<TestBase||size>Memory.size()||address-TestBase>Memory.size()-size)return false;
    std::memcpy(output,Memory.data()+address-TestBase,size);return true;
}
static bool Acquire(){if(!AllowGuard)return false;assert(!Holding);Holding=true;++Acquires;return true;}
static void Release(){assert(Holding);Holding=false;++Releases;}
static void NativeEvent(void*,void*,void*){assert(Holding);++Calls;if(ThrowEvent)throw std::runtime_error("mock event failed");}
static void TestLifetime() {
    Runtime::SetCallbacks(nullptr,nullptr);Runtime::SetMemoryReader(ReadTest);Runtime::Initialize(TestBase,0);
    Put(16,TestBase+0x1000);Put(36,std::int32_t(5));Put(44,std::int32_t(1));Put(0x1000,TestBase+0x2000);
    const std::string names[]={"Class","Foo","Call","New"};std::uint32_t ids[4]{};std::size_t cursor=0;
    Put(16,TestBase+0x1000); // Object array and NamePool have zero RVAs in this fixture.
    // Both headers share Base in the zero-RVA fixture. Chunk table is also the first FName block.
    // Name entries live in the chunk table's first page, with the first 8 bytes reserved.
    cursor=8;
    for(unsigned i=0;i<4;++i){ids[i]=static_cast<std::uint32_t>(cursor/2);Put(0x1000+cursor,static_cast<std::uint16_t>(names[i].size()<<6));
        std::memcpy(Memory.data()+0x1000+cursor+2,names[i].data(),names[i].size());cursor=(cursor+2+names[i].size()+1)&~std::size_t(1);}
    Put(8,std::uint32_t(0));Put(12,static_cast<std::uint32_t>(cursor));
    const auto init=[](int index,std::uint32_t name){const auto offset=0x5000+static_cast<std::uintptr_t>(index)*0x100;
        Put(0x2000+index*24,TestBase+offset);Put(0x2000+index*24+16,std::int32_t(10+index));
        Put(offset,TestBase+0x3000);Put(offset+12,std::int32_t(index));Put(offset+16,TestBase+0x5000);Put(offset+24,FName{name,0});return TestBase+offset;};
    init(0,ids[0]);const auto object=init(1,ids[1]);const auto function=init(2,ids[2]);
    Put(0x3000,reinterpret_cast<std::uintptr_t>(&NativeEvent));
    assert(Runtime::FindObject("Foo")==reinterpret_cast<void*>(object));
    const auto handle=Runtime::FindObjectHandle("Foo");assert(Runtime::ResolveObjectHandle(handle));
    Put(0x2000+24+16,std::int32_t(99));assert(!Runtime::ResolveObjectHandle(handle)); // ABA: same address and name, new serial.
    assert(Runtime::FindObject("Foo")==reinterpret_cast<void*>(object));
    init(4,ids[3]);assert(Runtime::FindObject("New")); // Miss must rescan even with unchanged element count.
    Put(0x5100+8,std::uint32_t(0x8000));assert(Runtime::ResolveObjectHandle(Runtime::MakeObjectHandle(reinterpret_cast<void*>(function))));
    bool failed=false;try{Runtime::FindObject("Foo");}catch(const std::runtime_error&){failed=true;}assert(failed);
    Put(0x5100+8,std::uint32_t(0));Put(0x2000+24+8,std::uint32_t(0x10000000));
    failed=false;try{Runtime::ObjectName(reinterpret_cast<void*>(object));}catch(const std::runtime_error&){failed=true;}assert(failed);
    Put(0x2000+24+8,std::uint32_t(0));
    const auto notGarbage=Runtime::MakeObjectHandle(reinterpret_cast<void*>(object));
    Put(0x2000+24+8,std::uint32_t(0x00200000));assert(!Runtime::ResolveObjectHandle(notGarbage));
    Put(0x2000+24+8,std::uint32_t(0));
    failed=false;try{Runtime::DispatchEvent(reinterpret_cast<void*>(object),reinterpret_cast<void*>(function),nullptr);}catch(const std::runtime_error&){failed=true;}assert(failed&&Calls==0);
    Runtime::SetLifetimeGuard(Acquire,Release);
    Runtime::Invoke(reinterpret_cast<void*>(object),"Call",nullptr);assert(Calls==1&&Acquires==1&&Releases==1&&!Holding);
    ThrowEvent=true;failed=false;try{Runtime::Invoke(reinterpret_cast<void*>(object),"Call",nullptr);}catch(const std::runtime_error&){failed=true;}assert(failed&&Acquires==Releases&&!Holding);ThrowEvent=false;
    const auto durable=Runtime::MakeObjectHandle(reinterpret_cast<void*>(object));Put(0x2000+24+16,std::int32_t(100));
    failed=false;try{Runtime::Invoke(durable,"Call",nullptr);}catch(const std::runtime_error&){failed=true;}assert(failed&&Calls==2&&Acquires==Releases);
    bool wrongThread=false;std::thread worker([&]{Runtime::SetCallbacks(nullptr,nullptr);try{Runtime::Invoke(reinterpret_cast<void*>(object),"Call",nullptr);}catch(const std::runtime_error&){wrongThread=true;}});worker.join();assert(wrongThread);
    AllowGuard=false;failed=false;try{Runtime::Invoke(reinterpret_cast<void*>(object),"Call",nullptr);}catch(const std::runtime_error&){failed=true;}assert(failed&&!Holding);
    Runtime::Initialize(TestBase,0);assert(!Runtime::ResolveObjectHandle(durable));
    Put(0x2000+24+16,std::int32_t(0));failed=false;try{Runtime::MakeObjectHandle(reinterpret_cast<void*>(object));}catch(const std::runtime_error&){failed=true;}assert(failed);
    Put(0x2000+24,std::uintptr_t(0x1234));assert(Runtime::ObjectPath(reinterpret_cast<void*>(object)).empty());
}
int main(){
    Runtime::SetCallbacks(Find,Event);
    std::int32_t out=9;std::uint8_t byte;assert(Actor.Adjust(3.5f,out,true,byte)==77 && out==42 && byte==5);
    const auto v=UActor::GetPosition();assert(v.X==1 && v.Z==3);
    Actor.bActive=1;Actor.bVisible=1;assert(Actor.Bits_002C==5);
    UChild child{};child.Get_TailValue()=123;
    assert(*reinterpret_cast<const std::int32_t*>(reinterpret_cast<const std::byte*>(&child)+60)==123);
    TestLifetime();
    return 0;
}
''',encoding='utf-8')
            script=root/'verify.bat'
            toolchain=f'call "{setup}" >nul\nif errorlevel 1 exit /b 1\n' if setup else ''
            script.write_text(f'@echo off\n{toolchain}cl /nologo /std:c++17 /EHsc /utf-8 /W4 /WX Mock.cpp Runtime.cpp /Fe:Mock.exe\nif errorlevel 1 exit /b 1\nMock.exe\n',encoding='utf-8')
            result=subprocess.run(['cmd','/c',str(script)],cwd=output,capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=60)
            self.assertEqual(result.returncode,0,result.stdout+result.stderr)


    @unittest.skipUnless(os.name=='nt','MSVC Windows verification')
    def test_aligned_padded_structs_and_field_paths_compile_and_preserve_offsets(self):
        with tempfile.TemporaryDirectory(prefix='ebon-cpp-padded-') as temporary:
            root=Path(temporary);source=cpp_fixture(root);output=root/'sdk'
            rows=[json.loads(line) for line in (source/'types.jsonl').read_text().splitlines()]
            mutables='/Script/Test.Mutables'
            rows.append(dict(kind='struct',path=mutables,name='Mutables',size=25,super=None,alignment=8,
                fields=[dict(kind='property',name='Head',type='Int64Property',offset=0,element_size=8,array_dim=1,size=8,flags='0x0',target=None,bool_mask=None,role='member',detail=dict(type='Int64Property',size=8)),
                        dict(kind='property',name='TailByte',type='ByteProperty',offset=24,element_size=1,array_dim=1,size=1,flags='0x0',target=None,bool_mask=None,role='member',detail=dict(type='ByteProperty',size=1))],
                enum_values=[]))
            rows[2]['size']=104
            rows[2]['fields'].extend([
                dict(kind='property',name='Mutables',type='StructProperty',offset=64,element_size=32,array_dim=1,size=32,flags='0x0',target=mutables,bool_mask=None,role='member',detail=dict(type='StructProperty',size=32,target=mutables)),
                dict(kind='property',name='Stage',type='IntProperty',offset=96,element_size=4,array_dim=1,size=4,flags='0x0',target=None,bool_mask=None,role='member',detail=dict(type='IntProperty',size=4)),
            ])
            rows[3]['size']=112
            rows[3]['fields']=[
                dict(kind='property',name='TailValue',type='IntProperty',offset=100,element_size=4,array_dim=1,size=4,flags='0x0',target=None,bool_mask=None,role='member',detail=dict(type='IntProperty',size=4)),
                dict(kind='property',name='Count',type='IntProperty',offset=104,element_size=4,array_dim=1,size=4,flags='0x0',target=None,bool_mask=None,role='member',detail=dict(type='IntProperty',size=4)),
            ]
            rows[7]['fields'].extend([
                dict(kind='property',name='MutablesList',type='ArrayProperty',offset=16,element_size=16,array_dim=1,size=16,flags='0x0',target=None,bool_mask=None,role='member',detail=dict(type='ArrayProperty',size=16,inner=dict(type='StructProperty',size=32,target=mutables))),
                dict(kind='property',name='PropRef',type='FieldPathProperty',offset=32,element_size=32,array_dim=1,size=32,flags='0x0',target=None,bool_mask=None,role='member',detail=dict(type='FieldPathProperty',size=32)),
            ])
            rows[7]['size']=64
            (source/'types.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in rows))
            state=json.loads((source/'dump_state.json').read_text())
            state['types']=len(rows)
            (source/'dump_state.json').write_text(json.dumps(state))
            manifest=generate_cpp_sdk(source,output)
            self.assertEqual(manifest['unresolved_fields'],0)
            types_text=(output/'Types.hpp').read_text()
            self.assertIn('TPaddedStruct<FMutables, 32> Mutables;',types_text)
            self.assertIn('TArray<TPaddedStruct<FMutables, 32>> MutablesList;',types_text)
            self.assertIn('TFieldPath<32> PropRef;',types_text)
            (output/'PaddedCheck.cpp').write_text(r'''#include "SDK.hpp"
#include <cassert>
using namespace SDK;
int main() {
    static_assert(sizeof(FMutables) == 25);
    static_assert(sizeof(TPaddedStruct<FMutables, 32>) == 32);
    static_assert(sizeof(TFieldPath<32>) == 32);
    UActor actor{};
    actor.Mutables->Head = 99;
    actor.Mutables->TailByte = 7;
    actor.Stage = 5;
    const FMutables& view = actor.Mutables;
    assert(view.Head == 99 && view.TailByte == 7 && actor.Stage == 5);
    return 0;
}
''',encoding='utf-8')
            setup=Path(os.environ['EBON_VCVARS']) if os.environ.get('EBON_VCVARS') else None
            if setup is None:
                vswhere=Path(os.environ.get('ProgramFiles(x86)',r'C:\Program Files (x86)'))/'Microsoft Visual Studio/Installer/vswhere.exe'
                if vswhere.is_file():
                    found=subprocess.run([str(vswhere),'-latest','-prerelease','-products','*','-requires',
                                          'Microsoft.VisualStudio.Component.VC.Tools.x86.x64','-find',
                                          r'VC\Auxiliary\Build\vcvars64.bat'],capture_output=True,text=True,check=True,timeout=30)
                    setup=next((Path(l) for l in found.stdout.splitlines() if l.strip() and Path(l).is_file()),None)
            script=root/'verify_padded.bat'
            toolchain=f'call "{setup}" >nul\nif errorlevel 1 exit /b 1\n' if setup else ''
            script.write_text(f'@echo off\n{toolchain}cl /nologo /std:c++17 /EHsc /utf-8 /W4 /WX PaddedCheck.cpp Runtime.cpp /Fe:PaddedCheck.exe\nif errorlevel 1 exit /b 1\nPaddedCheck.exe\n',encoding='utf-8')
            res=subprocess.run(['cmd','/c',str(script)],cwd=output,capture_output=True,text=True,encoding="utf-8",errors="replace",timeout=60)
            self.assertEqual(res.returncode,0,res.stdout+res.stderr)


if __name__=='__main__':unittest.main()
