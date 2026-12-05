// Exercises the actual DLL startup and file output in a disposable host process.
#include "../common/ebon_common.hpp"
#include <array>

alignas(8) static std::array<std::uint8_t,4096> globals{};
static void fixtureFunction() {}

template<class T> static void put(std::uint64_t address,T value) {
    std::memcpy(reinterpret_cast<void*>(address),&value,sizeof(value));
}

static void makeFixture(std::vector<std::uint8_t>& storage,bool functions=false,bool shifted=false,bool ambiguous=false) {
    const auto base=reinterpret_cast<std::uint64_t>(storage.data());
    const auto g=reinterpret_cast<std::uint64_t>(globals.data());
    const auto pool=g+0x200,array=g+0x300,vtable=g+0x800;
    const auto block=base+0x10000,chunks=base+0x20000,items=base+0x21000;
    const auto fieldClass=base+0x30000,field=base+0x31000;
    const auto cls=base+0x40000,str=base+0x40100,fn=base+0x40200;
    const auto en=base+0x40300,example=base+0x40400,actor=base+0x40500;
    std::vector<std::string> strings={"None","ByteProperty","IntProperty","BoolProperty","ScriptStruct","Class","Function","Enum","EExample","FExample","Actor","Health","Visible","Extra"};
    if(functions){strings.push_back("Struct");strings.push_back("Value");strings.push_back("ReturnValue");
        for(unsigned i=0;i<16;++i)strings.push_back("Call"+std::to_string(i));}
    std::map<std::string,std::uint32_t> ids;
    std::uint32_t cursor=0;
    for(const auto& text:strings){
        ids[text]=cursor/2;
        put(block+cursor,(std::uint16_t)(text.size()<<6));
        std::memcpy(reinterpret_cast<void*>(block+cursor+2),text.data(),text.size());
        cursor+=(std::uint32_t)((2+text.size()+1)&~1u);
    }
    put(pool+16,block);put(pool+12,cursor);put(pool+8,std::uint32_t(0));
    put(array+16,chunks);put(chunks,items);put(array+36,std::int32_t(6));
    put(array+32,std::int32_t(65536));put(array+44,std::int32_t(1));put(array+40,std::int32_t(1));
    put(vtable,reinterpret_cast<std::uint64_t>(&fixtureFunction));
    struct Object {std::uint64_t address,klass;const char* name;};
    const Object objects[]={{cls,cls,"Class"},{str,cls,"ScriptStruct"},{fn,cls,"Function"},{en,cls,"Enum"},{example,en,"EExample"},{actor,str,"Actor"}};
    for(int i=0;i<6;++i){
        const auto p=objects[i].address;
        put(items+i*24,p);put(p,vtable);put(p+12,std::int32_t(i));
        put(p+16,objects[i].klass);put(p+24,ids[objects[i].name]);
        put(p+88,std::int32_t(16));
    }
    put(actor+80,field);
    put(fieldClass,ids["IntProperty"]);put(field+8,fieldClass);
    put(field+40,ids["Health"]);put(field+56,std::int32_t(1));
    put(field+60,std::int32_t(4));put(field+76,std::int32_t(0));
    if(functions){
        const auto structClass=base+0x40600;
        const std::int32_t first=shifted?184:176,last=first+48;
        put(items+6*24,structClass);put(structClass,vtable);put(structClass+12,std::int32_t(6));
        put(structClass+16,cls);put(structClass+24,ids["Struct"]);put(structClass+88,first);
        put(fn+64,structClass);put(fn+88,last);put(actor+16,cls);
        for(unsigned i=0;i<16;++i){
            const auto address=base+0x50000+i*0x100,property=base+0x60000+i*0x200;
            const auto kind=i%4;const auto size=kind==0?0:kind==1?4:kind==2?8:12;
            put(items+(7+i)*24,address);put(address,vtable);put(address+12,std::int32_t(7+i));
            put(address+16,fn);put(address+24,ids["Call"+std::to_string(i)]);put(address+32,actor);
            put(address+88,std::int32_t(size));
            put(address+first,std::uint32_t(0x04020401u|(kind==3?0x00400000u:0)));
            put(address+first+4,std::uint8_t(kind==0?0:kind==2?2:1));
            put(address+first+6,std::uint16_t(size));
            put(address+first+40,reinterpret_cast<std::uint64_t>(&fixtureFunction));
            if(ambiguous)put(address+first+12,std::uint16_t(size));
            if(!kind)continue;
            put(address+80,property);put(property+8,fieldClass);put(property+40,ids["Value"]);
            put(property+56,std::int32_t(kind==3?3:1));put(property+60,std::int32_t(4));
            put(property+64,std::uint64_t(kind==3?0x180:0x80));put(property+76,std::int32_t(0));
            if(kind==2){
                const auto returned=property+0x100;
                put(property+32,returned);put(returned+8,fieldClass);put(returned+40,ids["ReturnValue"]);
                put(returned+56,std::int32_t(1));put(returned+60,std::int32_t(4));
                put(returned+64,std::uint64_t(0x580));put(returned+76,std::int32_t(4));
            }
        }
        put(array+36,std::int32_t(23));
    }
}

int wmain(int argc,wchar_t** argv) {
    if(argc!=4)return 2;
    const bool missing=std::wstring(argv[1])==L"missing";
    const bool delayed=std::wstring(argv[1])==L"delayed";
    const bool hashCacheRepeat=std::wstring(argv[1])==L"hash_mismatch_repeat";
    const bool hashShifted=std::wstring(argv[1])==L"hash_mismatch_shifted";
    const bool hashAmbiguous=std::wstring(argv[1])==L"hash_mismatch_ambiguous";
    const bool hashMismatch=std::wstring(argv[1])==L"hash_mismatch"||hashCacheRepeat||hashShifted||hashAmbiguous;
    const bool hashBound=std::wstring(argv[1])==L"hash_bound";
    const bool aes=std::wstring(argv[1])==L"aes";
    const bool aesError=std::wstring(argv[1])==L"aes_error";
    const bool aesIoStore=std::wstring(argv[1])==L"aes_hotkey_iostore";
    const bool aesVerified=std::wstring(argv[1])==L"aes_hotkey_verified"||aesIoStore;
    const bool aesHotkey=std::wstring(argv[1])==L"aes_hotkey" || aesVerified;
    const bool resources=std::wstring(argv[1])==L"resources";
    const bool sdkRetry=std::wstring(argv[1])==L"sdk_hotkey_retry";
    const bool sdkLiveCancel=std::wstring(argv[1])==L"sdk_live_cancel";
    const bool sdkLiveComplete=std::wstring(argv[1])==L"sdk_live_complete";
    const bool sdkLiveRepeatCancel=std::wstring(argv[1])==L"sdk_live_repeat_cancel";
    const bool sdkHotkey=std::wstring(argv[1])==L"sdk_hotkey"||sdkRetry||sdkLiveCancel||sdkLiveComplete||sdkLiveRepeatCancel;
    const auto dll=std::filesystem::absolute(argv[2]);
    const auto output=std::filesystem::absolute(argv[3]);
    const auto profile=dll.parent_path()/"fixture.ini";
    const auto log=dll.parent_path()/"fixture.log";
    wchar_t consoleTitle[1024]{};
    GetConsoleTitleW(consoleTitle,1024);
    std::vector<std::uint8_t> storage(0x80000);
    if(!missing)makeFixture(storage,hashMismatch,hashShifted,hashAmbiguous);
    if(delayed)put(reinterpret_cast<std::uint64_t>(storage.data())+0x40500+80,std::uint64_t(0));
    if(sdkRetry)put(reinterpret_cast<std::uint64_t>(storage.data())+0x40500+80,std::uint64_t(0));
    if(sdkLiveCancel)put(reinterpret_cast<std::uint64_t>(storage.data())+0x40500+80,std::uint64_t(0));
    wchar_t self[32768]{};
    GetModuleFileNameW(nullptr,self,32768);
    const auto module=std::filesystem::path(self).filename().u8string();
    const auto pak=aesError?dll.parent_path()/"fixture.pak":dll.parent_path()/"paks"/(aesIoStore?"fixture.utoc":"fixture.pak");
    // aes_hotkey=1 leaves the scan disarmed until the hotkey request; every other
    // mode keeps the immediate start so the reflection timing assertions hold.
    ebon::save(profile,std::string("aes_hunt=")+(aes||aesError||aesHotkey?"1":"0")+
               "\nsdk_hotkey="+(sdkHotkey||resources?"1":"0")+
               "\nsdk_timeout_seconds=2"+
               "\naes_hotkey="+(aesHotkey?"1":"0")+
               "\naes_timeout_seconds=5\naes_retry_ms=25\naes_pak="+
               pak.u8string()+"\nmodule="+module+"\nclient_root="+(dll.parent_path()/"client").u8string()+"\n");
    if(hashMismatch||hashBound){
        std::ofstream binding(profile,std::ios::binary|std::ios::app);
        binding<<"exe_sha256="<<(hashMismatch?std::string(64,'0'):ebon::sha256File(self))<<"\n";
        if(hashMismatch)binding<<"name_pool_rva=0x1000\nobject_array_rva=0x2000\nprocess_event_rva=0x3000\n"
            "process_event_vtable_index=76\nprocess_event_prefix=stale\nnetwork_version_collect=1\n"
            "network_version_getter_rva=0x4000\ngame_rpc_native_capture=1\ngame_rpc_native_rpc_rva=0x5000\n"
            "character_load_enabled=1\n";
    }
    ebon::save(dll.parent_path()/"EbonDumper.ini",
               "auto_dump=1\nconsole=0\nsettle_seconds=0\nmax_wait_seconds=2\ncapture_delay_seconds="+std::string(sdkHotkey?"1":"0")+"\nprofile="+profile.u8string()+
               "\noutput="+output.u8string()+"\nlog="+log.u8string()+"\n");
     ebon::save(log,"");
    SetEnvironmentVariableW(L"EBON_AUTO_DUMP",nullptr);
    const auto start=GetTickCount64();
    if(!LoadLibraryW(dll.c_str())){std::cerr<<"LoadLibrary failed="<<GetLastError()<<"\n";return 3;}
    bool sawProgress=false;
    ULONGLONG firstProgress=0;
    bool independentAes=false;
    bool hotkeyRequested=false,hotkeyStarted=false;
    unsigned resourceRequests=0;
    unsigned sdkRequests=0;
    ULONGLONG sdkArmedAt=0;
    bool duplicateSdkRequest=false;
    bool sdkRetried=false;
    bool sdkLiveStartQueued=false,sdkLiveStopQueued=false;
    ULONGLONG sdkLiveStartedAt=0;
    std::string firstSdkTypes;
    while(GetTickCount64()-start<10000){
        // The request file is the terminal-free equivalent of the F9 press.
        if(aesHotkey&&!hotkeyRequested&&std::filesystem::exists(output/"aes_hotkey_state.json")){
            if(std::filesystem::exists(output/"aes")){std::cerr<<"AES started before its request\n";return 9;}
            if(aesVerified) {
                std::ifstream keyFile(dll.parent_path()/"fixture-key.bin",std::ios::binary);
                if(!keyFile.read(reinterpret_cast<char*>(storage.data()+0x70007),32))return 10;
            }
            ebon::save(output/"aes_hunt.request","");hotkeyRequested=true;
        }
        std::ifstream input(output/"dump_state.json",std::ios::binary);
        const std::string state((std::istreambuf_iterator<char>(input)),{});
        input.close();
        if(sdkLiveCancel||sdkLiveComplete){
            if(!sdkLiveStartQueued&&state.find("\"phase\":\"sdk_hotkey\"")!=state.npos){
                ebon::save(output/"sdk_live_toggle_1.request","");sdkLiveStartQueued=true;
            }
            std::ifstream liveStateFile(output/"sdk_live_state.json",std::ios::binary);
            const std::string liveState((std::istreambuf_iterator<char>(liveStateFile)),{});
            liveStateFile.close();
            if(sdkLiveComplete&&liveState.find("\"status\":\"complete\"")!=liveState.npos){
                std::ifstream listenerFile(output/"sdk_hotkey_state.json",std::ios::binary);
                const std::string listener((std::istreambuf_iterator<char>(listenerFile)),{});
                listenerFile.close();
                const bool ok=sdkLiveStartQueued&&liveState.find("\"runs\":1")!=liveState.npos&&
                    listener.find("\"status\":\"armed\"")!=listener.npos&&
                    listener.find("\"last_success\":true")!=listener.npos&&
                    state.find("\"success\":true")!=state.npos&&
                    state.find("\"unbounded_capture\": true")!=state.npos;
                std::cout<<"F6 unlimited SDK capture completion: "<<(ok?"passed":"failed")<<" elapsed_ms="<<GetTickCount64()-start<<"\n";
                return ok?0:21;
            }
            if(sdkLiveComplete){Sleep(10);continue;}
            if(liveState.find("\"status\":\"running\"")!=liveState.npos&&!sdkLiveStartedAt)
                sdkLiveStartedAt=GetTickCount64();
            if(sdkLiveStartedAt&&!sdkLiveStopQueued&&GetTickCount64()-sdkLiveStartedAt>=2500){
                ebon::save(output/"sdk_live_toggle_2.request","");sdkLiveStopQueued=true;
            }
            if(liveState.find("\"status\":\"stopped\"")!=liveState.npos){
                std::ifstream listenerFile(output/"sdk_hotkey_state.json",std::ios::binary);
                const std::string listener((std::istreambuf_iterator<char>(listenerFile)),{});
                const bool ok=sdkLiveStartQueued&&sdkLiveStopQueued&&
                    liveState.find("\"runs\":1")!=liveState.npos&&
                    listener.find("\"status\":\"armed\"")!=listener.npos&&
                    state.find("\"success\":true")==state.npos;
                std::cout<<"F6 unlimited SDK capture cancellation: "<<(ok?"passed":"failed")<<" elapsed_ms="<<GetTickCount64()-start<<"\n";
                return ok?0:20;
            }
            Sleep(10);continue;
        }
        if(sdkHotkey){
            std::ifstream listenerFile(output/"sdk_hotkey_state.json",std::ios::binary);
            const std::string listener((std::istreambuf_iterator<char>(listenerFile)),{});
            listenerFile.close();
            if(sdkLiveRepeatCancel){
                if(sdkRequests==1&&!sdkLiveStartQueued&&state.find("\"success\":true")!=state.npos&&
                   listener.find("\"last_success\":true")!=listener.npos){
                    put(reinterpret_cast<std::uint64_t>(storage.data())+0x40500+80,std::uint64_t(0));
                    ebon::save(output/"sdk_live_toggle_1.request","");sdkLiveStartQueued=true;
                }
                if(sdkLiveStartQueued){
                    std::ifstream liveStateFile(output/"sdk_live_state.json",std::ios::binary);
                    const std::string liveState((std::istreambuf_iterator<char>(liveStateFile)),{});
                    liveStateFile.close();
                    if(liveState.find("\"status\":\"running\"")!=liveState.npos&&!sdkLiveStartedAt)
                        sdkLiveStartedAt=GetTickCount64();
                    if(sdkLiveStartedAt&&!sdkLiveStopQueued&&GetTickCount64()-sdkLiveStartedAt>=2500){
                        ebon::save(output/"sdk_live_toggle_2.request","");sdkLiveStopQueued=true;
                    }
                    if(liveState.find("\"status\":\"stopped\"")!=liveState.npos){
                        std::ifstream snapshotStateFile(output/"sdk_snapshot_1"/"dump_state.json",std::ios::binary);
                        const std::string snapshotState((std::istreambuf_iterator<char>(snapshotStateFile)),{});
                        snapshotStateFile.close();
                        std::ifstream latestListenerFile(output/"sdk_hotkey_state.json",std::ios::binary);
                        const std::string latestListener((std::istreambuf_iterator<char>(latestListenerFile)),{});
                        latestListenerFile.close();
                        const bool ok=sdkLiveStopQueued&&liveState.find("\"runs\":1")!=liveState.npos&&
                            snapshotState.find("\"status\":\"cancelled\"")!=snapshotState.npos&&
                            latestListener.find("\"status\":\"armed\"")!=latestListener.npos&&
                            latestListener.find("\"runs\":2")!=latestListener.npos&&
                            latestListener.find("\"last_success\":false")!=latestListener.npos;
                        std::cout<<"F6 repeat SDK cancellation: "<<(ok?"passed":"failed")<<" elapsed_ms="<<GetTickCount64()-start<<"\n";
                        return ok?0:22;
                    }
                    Sleep(10);continue;
                }
            }
            if(sdkRetry&&!sdkRetried&&std::filesystem::exists(output/"dump_state.failed_1.json")&&
               listener.find("\"status\":\"armed\"")!=listener.npos&&state.find("\"phase\":\"sdk_hotkey\"")!=state.npos){
                put(reinterpret_cast<std::uint64_t>(storage.data())+0x40500+80,reinterpret_cast<std::uint64_t>(storage.data())+0x31000);
                sdkRetried=true;sdkRequests=0;sdkArmedAt=GetTickCount64()-2500;
            }
            if(!sdkRequests&&listener.find("\"status\":\"armed\"")!=listener.npos){
                if(!sdkArmedAt)sdkArmedAt=GetTickCount64();
                if((!sdkRetried&&std::filesystem::exists(output/"objects.jsonl"))||state.find("\"phase\":\"sdk_hotkey\"")==state.npos){
                    std::cerr<<"SDK started before F5\n";return 11;
                }
                // Waiting for F5 must not consume the two-second capture deadline.
                if(GetTickCount64()-sdkArmedAt>=2500){ebon::save(output/"sdk_dump.request","");sdkRequests=1;}
            }
            if(sdkRequests==1&&!duplicateSdkRequest&&listener.find("\"status\":\"running\"")!=listener.npos){
                ebon::save(output/"sdk_dump.request","");duplicateSdkRequest=true;
            }
            if(sdkRequests==1&&state.find("\"success\":true")!=state.npos&&listener.find("\"last_success\":true")!=listener.npos){
                if(std::filesystem::exists(output/"sdk_snapshot_1")){std::cerr<<"SDK duplicate request was not ignored\n";return 12;}
                std::ifstream typesFile(output/"types.jsonl",std::ios::binary);
                firstSdkTypes.assign(std::istreambuf_iterator<char>(typesFile),{});
                // The second capture must read fresh metadata and preserve the first.
                put(reinterpret_cast<std::uint64_t>(storage.data())+0x31000+76,std::int32_t(4));
                ebon::save(output/"sdk_dump.request","");sdkRequests=2;
            }
            if(sdkRequests==2){
                std::ifstream nextStateFile(output/"sdk_snapshot_1"/"dump_state.json",std::ios::binary);
                const std::string nextState((std::istreambuf_iterator<char>(nextStateFile)),{});
                nextStateFile.close();
                if(nextState.find("\"success\":true")==nextState.npos||listener.find("\"last_success\":true")==listener.npos||
                   listener.find(sdkRetry?"\"runs\":3":"\"runs\":2")==listener.npos){Sleep(10);continue;}
                std::ifstream originalFile(output/"types.jsonl",std::ios::binary),nextFile(output/"sdk_snapshot_1"/"types.jsonl",std::ios::binary);
                const std::string original((std::istreambuf_iterator<char>(originalFile)),{}),next((std::istreambuf_iterator<char>(nextFile)),{});
                if(original!=firstSdkTypes||next.find("\"offset\":4")==next.npos||std::filesystem::exists(output/"sdk_dump.request")){
                    std::cerr<<"SDK repeat did not preserve or refresh metadata\n";return 13;
                }
            }else{Sleep(10);continue;}
        }
        if(state.find("\"success\":false")!=state.npos){sawProgress=true;if(!firstProgress)firstProgress=GetTickCount64();}
        std::ifstream logs(log,std::ios::binary);
        const std::string text((std::istreambuf_iterator<char>(logs)),{});
        logs.close();
        if(hashMismatch&&state.find("\"success\":true")!=state.npos){
            // Reflection publishes its state before replacing the version cache.
            // A previous v1 file can still exist during that short interval.
            if(text.find("validated profile cache saved:")==text.npos||
               text.find("Character loader unavailable:")==text.npos){Sleep(10);continue;}
            std::ifstream validationFile(output/"module_validation.json",std::ios::binary);
            const std::string validation((std::istreambuf_iterator<char>(validationFile)),{});
            wchar_t selfPath[32768]{};GetModuleFileNameW(nullptr,selfPath,32768);
            const auto digest=ebon::sha256File(selfPath);
            const auto cachePath=profile.parent_path()/".current_build.ini";
            if(!std::filesystem::is_regular_file(cachePath)){Sleep(10);continue;}
            ebon::Config cached;cached.load(cachePath);
            const bool cacheUsed=validation.find(hashCacheRepeat?"\"profile_cache_loaded\":true":"\"profile_cache_loaded\":false")!=validation.npos;
            const bool cacheValid=cached.text("format")=="EbonCurrentBuild-v1"&&cached.text("exe_sha256")==digest&&
                cached.number("name_pool_rva",0)>0&&cached.number("object_array_rva",0)>0&&
                cached.number("function_layout_verified",0)==1&&
                cached.number("function_flags_offset",-1)==(hashShifted?184:176)&&
                cached.number("function_params_size_offset",-1)==(hashShifted?190:182)&&
                cached.number("function_native_offset",-1)==(hashShifted?224:216)&&
                validation.find("\"status\":\"matched\"")!=validation.npos&&
                validation.find("\"automatic_profile\":true")!=validation.npos&&cacheUsed;
            const bool described=text.find(hashCacheRepeat?"validated profile cache loaded":"stale code bindings cleared")!=text.npos;
            const bool ok=cacheValid&&described&&state.find("\"layout_verified\":true")!=state.npos&&
                state.find("\"property_layout_verified\":true")!=state.npos;
            std::cout<<"DLL automatic profile discovery/cache: "<<(ok?"passed":"failed")<<"\n";
            return ok?0:22;
        }
        if(hashAmbiguous&&state.find("\"status\":\"failed\"")!=state.npos&&
           text.find("UFunction layout unavailable")!=text.npos){
            const bool ok=state.find("ambiguous")!=state.npos&&GetTickCount64()-start<1800;
            std::cout<<"DLL ambiguous function layout stopped without retry: "<<(ok?"passed":"failed")<<"\n";
            return ok?0:24;
        }
        if(delayed&&text.find("metadata is not ready")!=text.npos)
            put(reinterpret_cast<std::uint64_t>(storage.data())+0x40500+80,reinterpret_cast<std::uint64_t>(storage.data())+0x31000);
        if(resources){
            if(text.find("F10 resource dump ready")==text.npos){Sleep(10);continue;}
            if(std::filesystem::exists(output/"objects.jsonl")){std::cerr<<"F10 required a startup SDK snapshot\n";return 23;}
            if(!resourceRequests){ebon::save(output/"resource_capture.request","scenario=swap\nstep=before\ntarget=/Game/Missing\n");resourceRequests=1;}
            std::ifstream resourceFile(output/"resources"/("res_"+std::to_string(resourceRequests))/"resource_state.json",std::ios::binary);
            const std::string resourceState((std::istreambuf_iterator<char>(resourceFile)),{});
            if(resourceState.find("\"status\":\"no_resources\"")==resourceState.npos){Sleep(10);continue;}
            if(resourceRequests==1){ebon::save(output/"resource_capture.request","");resourceRequests=2;Sleep(10);continue;}
            std::cout<<"F10 served both requests while the SDK was waiting\n";
            return 0;
        }
        if(missing&&state.find("\"status\":\"failed\"")!=state.npos&&text.find("capture failed;")!=text.npos){
            const bool ok=sawProgress&&state.find("found 0")!=state.npos&&
                !std::filesystem::exists(output/"objects.jsonl")&&GetTickCount64()-firstProgress<6000;
            std::cout<<"DLL missing-layout/timeout: "<<(ok?"passed":"failed")<<" elapsed_ms="<<GetTickCount64()-start<<"\n";
            return ok?0:4;
        }
        if(!missing&&state.find("\"success\":true")!=state.npos&&text.find("reflection written:")!=text.npos){
            if(aes||aesError||aesHotkey){
                std::ifstream aesFile(output/"aes"/"aes_state.json",std::ios::binary);
                const std::string aesState((std::istreambuf_iterator<char>(aesFile)),{});
                aesFile.close();
                if(aesError){
                    if(aesState.find("\"status\":\"error\"")==aesState.npos){Sleep(10);continue;}
                }else if(aesHotkey){
                    // Nothing may start the scan except the hotkey listener itself.
                    if(aesState.find(aesVerified?"\"status\":\"verified\"":"\"status\":\"timed_out\"")==aesState.npos){Sleep(10);continue;}
                    hotkeyStarted=true;
                }else{
                    if(aesState.find("\"status\":\"scanning\"")!=aesState.npos)independentAes=true;
                    if(aesState.find("\"status\":\"timed_out\"")==aesState.npos){Sleep(10);continue;}
                    if(!independentAes){std::cerr<<"AES blocked reflection capture\n";return 7;}
                }
            }
            std::ifstream types(output/"types.jsonl",std::ios::binary);
            const std::string metadata((std::istreambuf_iterator<char>(types)),{});
            wchar_t currentTitle[1024]{};
            GetConsoleTitleW(currentTitle,1024);
            const bool ok=metadata.find("Health")!=metadata.npos&&state.find("\"objects\":6")!=state.npos&&
                          std::wstring(currentTitle)==consoleTitle;
            if(aesHotkey&&!hotkeyStarted){std::cerr<<"AES hotkey request did not start the scan\n";return 8;}
            std::cout<<"DLL automatic discovery/collection: "<<(ok?"passed":"failed")<<" elapsed_ms="<<GetTickCount64()-start<<"\n";
            return ok?0:5;
        }
        Sleep(10);
    }
    std::cerr<<"DLL test did not produce the expected terminal state\n";
    return 6;
}
