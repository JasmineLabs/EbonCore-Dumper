#include "../sdk/ebon_reflection.hpp"
#include "../common/ebon_console.hpp"
#include "ebon_aes_hunter.hpp"
#include "ebon_resource_dump.hpp"
#include "ebon_rpc_sample_capture.hpp"
#include "ebon_character_loader.hpp"
#include "../sdk/ebon_network_version.hpp"
#include <memory>
#include <chrono>
#include <sstream>

struct VersionProfileSelection {
    ebon::Config config;
    std::filesystem::path cachePath;
    std::string templateSha256;
    bool automatic=false;
    bool cacheLoaded=false;
};

static std::filesystem::path versionProfileCachePath(const std::filesystem::path& profile,const std::string&){
    return profile.parent_path()/".current_build.ini";
}
static void clearVersionBindings(ebon::Config& config){
    for(auto& value:config.values){
        const auto& key=value.first;
        if(key.size()>=4&&key.compare(key.size()-4,4,"_rva")==0)value.second="0";
        else if(key.size()>=13&&key.compare(key.size()-13,13,"_vtable_index")==0)value.second="-1";
        else if(key.size()>=7&&key.compare(key.size()-7,7,"_prefix")==0)value.second.clear();
    }
    config.values["process_event_verified"]="0";
    config.values["function_layout_auto"]="1";
    config.values["function_layout_cached"]="0";
}
static void validateCacheLocation(const std::filesystem::path& path,const ebon::Config& base){
    const auto rootText=base.text("client_root");if(rootText.empty())throw std::runtime_error("client_root protection is required");
    auto root=std::filesystem::weakly_canonical(std::filesystem::path(ebon::wide(rootText))).wstring();
    const auto target=std::filesystem::weakly_canonical(path).wstring();
    while(!root.empty()&&(root.back()==L'\\'||root.back()==L'/'))root.pop_back();
    if(target.size()>=root.size()&&CompareStringOrdinal(target.data(),(int)root.size(),root.data(),(int)root.size(),TRUE)==CSTR_EQUAL&&
        (target.size()==root.size()||target[root.size()]==L'\\'||target[root.size()]==L'/'))
        throw std::runtime_error("current cache must be outside the read-only client installation");
}
static VersionProfileSelection selectVersionProfile(const std::filesystem::path& profile,
                                                     const ebon::Config& base,const std::string& digest){
    VersionProfileSelection selection;selection.config=base;selection.automatic=true;
    selection.templateSha256=base.text("exe_sha256");
    selection.cachePath=versionProfileCachePath(profile,digest);
    validateCacheLocation(selection.cachePath,base);
    clearVersionBindings(selection.config);
    selection.config.values["exe_sha256"]=digest;
    if(std::filesystem::is_regular_file(selection.cachePath))try{
        ebon::Config cached;cached.load(selection.cachePath);
        if(cached.text("format")!="EbonCurrentBuild-v1"||cached.text("exe_sha256")!=digest)return selection;
        if(cached.number("reflection_verified",0)){
            for(const auto* key:{"name_pool_rva","object_array_rva","field_next_offset","field_name_offset",
                "property_array_dim_offset","property_element_size_offset","property_flags_offset","property_offset_offset"}){
                const auto n=cached.number(key,-1);const bool rva=std::string(key).find("_rva")!=std::string::npos;
                if(n<0||(!rva&&n>4096)||(rva&&n==0))throw std::runtime_error("incomplete reflection cache");
            }
        }
        if(!cached.number("reflection_verified",0)&&
           !(cached.number("network_version_getter_rva",0)>0&&cached.number("network_version_hello_call_rva",0)>0))
            throw std::runtime_error("cache contains no complete validated capability");
        if(cached.number("function_layout_verified",0))for(const auto* key:{"function_flags_offset","function_params_size_offset","function_native_offset"})
            if(!cached.values.count(key))throw std::runtime_error("cache function layout incomplete");
        for(const auto& item:cached.values){const auto& key=item.first;
            if(key.size()>=7&&key.compare(key.size()-7,7,"_offset")==0){const auto n=cached.number(key,-2);
                if(n< -1||n>4096)throw std::runtime_error("cache layout offset outside bounds");}
        }
        for(const auto& item:cached.values){
            const auto& key=item.first;
            if(key=="name_pool_rva"||key=="object_array_rva"||key=="field_next_offset"||key=="field_name_offset"||
               key.rfind("property_",0)==0||key.rfind("function_",0)==0||key.rfind("process_event_",0)==0||
               key=="network_version_getter_rva"||key=="network_version_hello_call_rva")selection.config.values[key]=item.second;
        }
        selection.config.values["function_layout_auto"]="1";
        selection.config.values["function_layout_cached"]=cached.text("function_layout_verified","0");
        selection.cacheLoaded=true;
    }catch(const std::exception& e){selection.config=base;clearVersionBindings(selection.config);selection.config.values["exe_sha256"]=digest;
        ebon::console::logf("warn","ignoring current cache: %s",e.what());}
    return selection;
}
class CurrentCacheLock {
    HANDLE mutex_=nullptr;
public:
    CurrentCacheLock(){mutex_=CreateMutexW(nullptr,FALSE,L"Local\\EbonCoreCurrentBuildCache");
        if(!mutex_)throw std::runtime_error("cannot create current cache mutex");
        const auto result=WaitForSingleObject(mutex_,5000);
        if(result!=WAIT_OBJECT_0&&result!=WAIT_ABANDONED){CloseHandle(mutex_);mutex_=nullptr;throw std::runtime_error("current cache is busy");}}
    ~CurrentCacheLock(){if(mutex_){ReleaseMutex(mutex_);CloseHandle(mutex_);}}
};
static void publishCurrentCache(const std::filesystem::path& path,const ebon::Config& cache){
    std::filesystem::create_directories(path.parent_path());
    auto temporary=path;temporary+=".tmp."+std::to_string(GetCurrentProcessId())+"."+std::to_string(GetCurrentThreadId());
    std::string contents;for(const auto& item:cache.values)contents+=item.first+"="+item.second+"\n";
    ebon::save(temporary,contents);
    if(!MoveFileExW(temporary.c_str(),path.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)){
        const auto error=GetLastError();DeleteFileW(temporary.c_str());
        throw std::runtime_error("cannot publish current cache, Win32="+std::to_string(error));
    }
}
static ebon::Config currentCache(const std::filesystem::path& path,const std::string& digest){
    ebon::Config cache;try{cache.load(path);}catch(...){cache.values.clear();}
    if(cache.text("format")!="EbonCurrentBuild-v1"||cache.text("exe_sha256")!=digest)cache.values.clear();
    cache.values["format"]="EbonCurrentBuild-v1";cache.values["exe_sha256"]=digest;return cache;
}
static void cacheNetworkVersion(const std::filesystem::path& path,const std::string& digest,const ebon::NetworkVersionObservation& version){
    if(!version.bindingVerified)return;
    CurrentCacheLock lock;auto cache=currentCache(path,digest);
    cache.values["network_version_getter_rva"]=ebon::hex(version.getterRva);
    cache.values["network_version_hello_call_rva"]=ebon::hex(version.helloRva);
    publishCurrentCache(path,cache);
}
static void cacheValidatedProfile(const std::filesystem::path& path,const ebon::Module& module,
                                  const std::string& digest,const ebon::Reflection& reflection){
    const auto pool=reflection.poolAddress(),objects=reflection.objectArrayAddress();
    if(!pool||!objects||pool<module.base||objects<module.base)throw std::runtime_error("reflection globals are outside module");
    CurrentCacheLock lock;auto cache=currentCache(path,digest);const auto& l=reflection.layout();cache.values["reflection_verified"]="1";
    cache.values["name_pool_rva"]=ebon::hex(pool-module.base);cache.values["object_array_rva"]=ebon::hex(objects-module.base);
#define CACHE(member,key) cache.values[key]=std::to_string(l.member)
    CACHE(fieldNext,"field_next_offset");CACHE(fieldName,"field_name_offset");CACHE(propArray,"property_array_dim_offset");
    CACHE(propElement,"property_element_size_offset");CACHE(propFlags,"property_flags_offset");CACHE(propOffset,"property_offset_offset");
    CACHE(functionFlags,"function_flags_offset");CACHE(functionParmsSize,"function_params_size_offset");CACHE(functionNative,"function_native_offset");
    CACHE(functionRpcId,"function_rpc_id_offset");CACHE(functionRpcResponseId,"function_rpc_response_id_offset");
    CACHE(propertyRepIndex,"property_rep_index_offset");CACHE(propertyRepCondition,"property_rep_condition_offset");CACHE(propertyRepNotify,"property_rep_notify_offset");
#undef CACHE
    cache.values["function_layout_verified"]=reflection.functionLayoutVerified()?"1":"0";
    reflection.processEvent.apply(cache);publishCurrentCache(path,cache);
}
static void validateModuleProfile(const ebon::Config& config,const ebon::Module& module,
                                  const std::string& digest,const std::filesystem::path& profile,
                                  const std::filesystem::path& output,const std::filesystem::path& path,
                                  const std::string& templateSha256,bool automatic,bool cacheLoaded){
    std::filesystem::create_directories(output);
    ebon::save(output/"module_validation.json",
        "{\"format\":\"EbonModuleValidation-v1\",\"process_id\":"+std::to_string(GetCurrentProcessId())+",\"status\":\"matched\",\"profile\":"+ebon::quote(profile.u8string())+
        ",\"module_path\":"+ebon::quote(ebon::utf8(module.path))+",\"expected_sha256\":"+ebon::quote(digest)+
        ",\"actual_sha256\":"+ebon::quote(digest)+",\"template_sha256\":"+ebon::quote(templateSha256)+
        ",\"profile_cache_path\":"+ebon::quote(path.u8string())+",\"automatic_profile\":"+(automatic?"true":"false")+
        ",\"profile_cache_loaded\":"+(cacheLoaded?"true":"false")+
        ",\"stale_function_bindings_cleared\":true,\"layout_verified\":false,\"function_bindings_verified\":false}\n");
    (void)config;
}

static int dump(DWORD pid,const std::filesystem::path& profile,const std::filesystem::path& output) {
    try {
        ebon::Config base;
        base.load(profile);
        std::unique_ptr<ebon::MemoryReader> reader;
        if(pid==GetCurrentProcessId()){
            reader=std::make_unique<ebon::InProcessReader>();
        } else {
            reader=std::make_unique<ebon::ProcessReader>(pid);
        }
        auto module=ebon::findModule(pid,ebon::wide(base.text("module","HTGame.exe")));
        auto digest=ebon::sha256File(module.path);
        auto selected=selectVersionProfile(profile,base,digest);
        auto config=std::move(selected.config);
        validateModuleProfile(config,module,digest,profile,output,selected.cachePath,selected.templateSha256,selected.automatic,selected.cacheLoaded);
        if(selected.automatic)ebon::console::log(selected.cacheLoaded?"success":"info",selected.cacheLoaded?
            "validated profile cache loaded for this exact executable build":
            "new executable build detected; stale code bindings cleared and reflection discovery enabled");
        ebon::SnapshotReader snapshot(*reader);
        ebon::Reflection reflection(snapshot,config,module);
        reflection.moduleSha256=digest;
        bool ok=reflection.collect();
        reflection.write(output,ok);
        if(ok)try{cacheValidatedProfile(selected.cachePath,module,digest,reflection);}
            catch(const std::exception& e){ebon::console::logf("warn","validated profile cache was not saved: %s",e.what());}
        const auto version=(reflection.codeEvidence.networkVersion&&
            (reflection.codeEvidence.networkVersion->sha256.empty()||reflection.codeEvidence.networkVersion->sha256==digest))
            ?*reflection.codeEvidence.networkVersion
            :ebon::observeNetworkVersion(*reader,config,module,digest);
        ebon::saveNetworkVersion(output,version);cacheNetworkVersion(selected.cachePath,digest,version);
        std::string summary="objects="+std::to_string(reflection.objects.size())+" types="+std::to_string(reflection.types.size())+" properties="+std::to_string(reflection.propertyCount)+" success="+std::to_string(ok?1:0)+"\n";
        std::cout<<summary;
        OutputDebugStringA(("[ebon_dumper] "+summary).c_str());
        for(const auto& error:reflection.errors){
            std::cerr<<error<<"\n";
            OutputDebugStringA(("[ebon_dumper] error: "+error+"\n").c_str());
        }
        return ok?0:1;
    }
    catch(const std::exception& e){
        std::cerr<<e.what()<<"\n";
        OutputDebugStringA(("[ebon_dumper] exception: "+std::string(e.what())+"\n").c_str());
        try{
            std::filesystem::create_directories(output);
            ebon::save(output/"dump_state.json","{\"format\":\"EbonReflection-v1\",\"status\":\"failed\",\"success\":false,\"errors\":["+ebon::quote(e.what())+"]}\n");
        }catch(...){}
        return 1;
    }
}

#ifndef EBON_DLL
static int dumpNetworkVersion(DWORD pid,const std::filesystem::path& profile,const std::filesystem::path& output){
    ebon::Config config;config.load(profile);
    std::unique_ptr<ebon::MemoryReader> reader;
    if(pid==GetCurrentProcessId())reader=std::make_unique<ebon::InProcessReader>();
    else reader=std::make_unique<ebon::ProcessReader>(pid);
    const auto module=ebon::findModule(pid,ebon::wide(config.text("module","HTGame.exe")));
    const auto digest=ebon::sha256File(module.path);
    auto selected=selectVersionProfile(profile,config,digest);config=selected.config;
    const auto version=ebon::observeNetworkVersion(*reader,config,module,digest);
    ebon::saveNetworkVersion(output,version);cacheNetworkVersion(selected.cachePath,digest,version);
    ebon::save(output/"dump_state.json","{\"format\":\"EbonNetworkVersionCapture-v1\",\"build\":{\"sha256\":"+
        ebon::quote(digest)+"},\"module_base\":"+ebon::quote(ebon::hex(module.base))+",\"reflection_captured\":false}\n");
    std::cout<<version.json();return version.value?0:1;
}
#endif

static void validateOutput(const std::filesystem::path& profile,const std::filesystem::path& output) {
    ebon::Config config;config.load(profile);
    const auto rootText=config.text("client_root");
    if(rootText.empty())throw std::runtime_error("profile must define client_root to protect the installation");
    auto root=std::filesystem::weakly_canonical(std::filesystem::path(ebon::wide(rootText))).wstring();
    auto target=std::filesystem::weakly_canonical(output).wstring();
    while(!root.empty()&&(root.back()==L'\\'||root.back()==L'/'))root.pop_back();
    if(target.size()>=root.size()&&CompareStringOrdinal(target.data(),(int)root.size(),root.data(),(int)root.size(),TRUE)==CSTR_EQUAL&&
       (target.size()==root.size()||target[root.size()]==L'\\'||target[root.size()]==L'/'))
        throw std::runtime_error("output must be outside the read-only client installation");
    if(std::filesystem::exists(output)) {
        if(!std::filesystem::is_directory(output)||std::filesystem::directory_iterator(output)!=std::filesystem::directory_iterator{})
            throw std::runtime_error("output directory must be new or empty");
    }
}

#ifdef EBON_DLL
#pragma comment(lib, "user32.lib")
static HMODULE selfModule=nullptr;
static ebon::rpc_samples::Capture rpcSampleCapture;
static std::filesystem::path sdkLiveTogglePath(const std::filesystem::path& directory,std::uint64_t serial){
    return directory/("sdk_live_toggle_"+std::to_string(serial)+".request");
}
static bool hasSdkLiveToggle(const std::filesystem::path& directory,std::uint64_t serial){
    return GetFileAttributesW(sdkLiveTogglePath(directory,serial+1).c_str())!=INVALID_FILE_ATTRIBUTES;
}
static bool consumeSdkLiveToggle(const std::filesystem::path& directory,std::uint64_t& serial){
    const auto request=sdkLiveTogglePath(directory,serial+1);
    if(GetFileAttributesW(request.c_str())==INVALID_FILE_ATTRIBUTES)return false;
    if(!DeleteFileW(request.c_str()))throw std::runtime_error("cannot consume the F6 SDK toggle request");
    ++serial;
    return true;
}
static void publishSdkLive(const std::filesystem::path& output,const char* status,
                           const std::filesystem::path& latest,unsigned runs,bool success,DWORD viewerPid){
    ebon_hunter::atomicSave(output/"sdk_live_state.json",
        "{\"format\":\"EbonSdkLive-v1\",\"status\":"+ebon::quote(status)+",\"key\":\"F6\",\"terminal_pid\":"+
        std::to_string(viewerPid)+",\"runs\":"+std::to_string(runs)+",\"last_output\":"+
        ebon::quote(latest.u8string())+",\"last_success\":"+(success?"true":"false")+"}\n");
}

static void logNetworkScanProgress(const char* prefix,const ebon::NetworkScanProgress& progress){
    ebon::console::logf("info","%snetwork_runtime: roots=%zu nodes=%zu pending=%zu traversal_bytes=%zu evidence_bytes=%zu",
        prefix,progress.roots,progress.nodes,progress.pendingNodes,progress.traversalBytes,progress.evidenceBytes);
}

static bool captureSdk(const ebon::Config& config,const ebon::Module& module,
                       const std::string& digest,const std::filesystem::path& output,
                       const std::filesystem::path& profileCache,std::int64_t maxWaitSec,bool unbounded=false,
                       std::function<bool()> cancellationCheck={},bool* cancelled=nullptr) {
    std::filesystem::create_directories(output);
    ebon::InProcessReader memory;
    ebon::SnapshotReader snapshot(memory);
    auto sdkConfig=config;sdkConfig.values["sdk_live_capture"]="1";
    if(unbounded){
        sdkConfig.values["sdk_unbounded_capture"]="1";
        sdkConfig.values["max_objects"]=std::to_string(std::numeric_limits<std::int32_t>::max());
        sdkConfig.values["max_fields_per_type"]=std::to_string(std::numeric_limits<std::int64_t>::max());
        sdkConfig.values["auto_scan_max_mb"]=std::to_string(std::numeric_limits<std::int64_t>::max()/(1024*1024));
    }
    ebon::Reflection current(snapshot,sdkConfig,module);
    current.moduleSha256=digest;
    const auto deadline=unbounded?0:GetTickCount64()+(ULONGLONG)maxWaitSec*1000;
    current.setDeadline(deadline);
    current.setCancellationCheck(std::move(cancellationCheck));
    ULONGLONG lastProgress=0;
    std::string lastPhase;
    const char* prefix=unbounded?"F6 ":"F5 ";
    current.onProgress=[&](const char* phase,std::uint64_t done,std::uint64_t total){
        const auto now=GetTickCount64();
        if(lastPhase==phase&&now-lastProgress<1000)return;
        lastPhase=phase;
        lastProgress=now;
        if(lastPhase=="network_runtime"&&current.networkScanProgress)
            logNetworkScanProgress(prefix,*current.networkScanProgress);
        else ebon::console::logf("info","%sSDK %s: %llu/%llu",prefix,phase,(unsigned long long)done,(unsigned long long)total);
        current.writeState(output,false,"collecting");
    };
    try {
        for(;;){
            current.checkDeadline();
            snapshot.reset();
            if(current.discover()&&current.collect()){
                current.report("writing",current.objects.size(),current.objects.size());
                current.write(output,true);
                current.checkDeadline();
                try{cacheValidatedProfile(profileCache,module,digest,current);
                    ebon::console::logf("success","validated profile cache saved: %s",profileCache.u8string().c_str());}
                catch(const std::exception& e){ebon::console::logf("warn","validated profile cache was not saved: %s",e.what());}
                const auto version=(current.codeEvidence.networkVersion&&
                    (current.codeEvidence.networkVersion->sha256.empty()||current.codeEvidence.networkVersion->sha256==digest))
                    ?*current.codeEvidence.networkVersion
                    :ebon::observeNetworkVersion(memory,config,module,digest);
                ebon::saveNetworkVersion(output,version);
                ebon::console::logf("success","%sreflection written: objects=%zu types=%zu properties=%zu output=%s",
                    prefix,
                    current.objects.size(),current.types.size(),current.propertyCount,output.u8string().c_str());
                return true;
            }
            current.writeState(output,false,"waiting");
            const auto now=GetTickCount64();
            if(!unbounded&&now>=deadline)break;
            current.checkDeadline();
            Sleep(unbounded?50:(DWORD)std::min<ULONGLONG>(1000,deadline-now));
        }
        current.errors.push_back("timed out waiting for validated engine reflection");
    } catch(const ebon::CaptureCancelled& e){
        if(cancelled)*cancelled=true;
        current.errors.push_back(e.what());
        current.writeState(output,false,"cancelled");
        ebon::console::logf("info","F6 SDK capture stopped by the next F6 press; diagnostics=%s",
            (output/"dump_state.json").u8string().c_str());
        return false;
    } catch(const std::exception& e){current.errors.push_back(e.what());ebon::console::log("error",e.what());}
    current.writeState(output,false,"failed");
    ebon::console::logf("error","%sSDK dump failed; diagnostics=%s",prefix,(output/"dump_state.json").u8string().c_str());
    return false;
}

static bool captureResources(const ebon::Config& config,const ebon::Module& module,
                             const std::string& digest,const std::filesystem::path& profileCache,
                             const std::filesystem::path& output) {
    bool outputOwned=false;
    try {
        std::filesystem::create_directories(output.parent_path());
        if(!std::filesystem::create_directory(output))throw std::runtime_error("resource capture directory already exists");
        outputOwned=true;
        ebon::save(output/"resource_state.json",
            "{\"format\":\"EbonResources-v1\",\"status\":\"discovering\",\"success\":false,\"build_sha256\":"+ebon::quote(digest)+"}\n");
        ebon::InProcessReader memory;
        auto resourceConfig=config;
        // Capture the menu component cache in the same fresh inventory as its
        // instance and tables. This also avoids pairing different sessions.
        resourceConfig.values["collect_network"]=config.number("resource_capture_network",1)?"1":"0";
        resourceConfig.values["allow_partial_function_layout"]="1";
        const auto timeout=config.number("resource_timeout_seconds",180);
        if(timeout<1||timeout>1800)throw std::runtime_error("resource_timeout_seconds must be in 1..1800");
        ebon::console::logf("info","F10 resource capture started: %s",output.u8string().c_str());
        const auto deadline=GetTickCount64()+(ULONGLONG)timeout*1000;
        const auto started=GetTickCount64();
        const bool deferredNetwork=config.number("resource_defer_network",1)!=0;
        ULONGLONG metadataDone=0,resourcesDone=0,networkDone=0;
        const auto pipeline=[&](const char* phase,const std::string& error="",
                                const char* progress="",std::uint64_t done=0,std::uint64_t total=0){
            ebon_hunter::atomicSave(output/"capture_pipeline.json","{\"format\":\"EbonCapturePipeline-v1\",\"phase\":"+ebon::quote(phase)+
                ",\"network_deferred\":"+(deferredNetwork?"true":"false")+
                ",\"elapsed_ms\":"+std::to_string(GetTickCount64()-started)+
                ",\"metadata_ms\":"+(metadataDone?std::to_string(metadataDone-started):"null")+
                ",\"resources_ms\":"+(resourcesDone?std::to_string(resourcesDone-metadataDone):"null")+
                ",\"network_ms\":"+(networkDone&&resourcesDone?std::to_string(networkDone-resourcesDone):"null")+
                ",\"progress\":"+ebon::quote(progress)+",\"done\":"+std::to_string(done)+",\"total\":"+std::to_string(total)+
                ",\"error\":"+(error.empty()?"null":ebon::quote(error))+"}\n");
        };
        const auto captureTimeMs=std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count();
        ebon::save(output/"resource_capture_info.json",
            "{\"format\":\"EbonResourceCaptureInfo-v1\",\"build_sha256\":"+ebon::quote(digest)+
            ",\"started_unix_ms\":"+std::to_string(captureTimeMs)+
            ",\"scenario\":"+ebon::quote(config.text("resource_scenario"))+
            ",\"step\":"+ebon::quote(config.text("resource_step"))+
            ",\"label\":"+ebon::quote(config.text("resource_label"))+
            ",\"target\":"+ebon::quote(config.text("resource_target"))+
            ",\"category\":"+ebon::quote(config.text("resource_category"))+"}\n");
        pipeline("reflection");
        std::unique_ptr<ebon::SnapshotReader> metadata;
        std::unique_ptr<ebon::Reflection> current;
        bool reflectionClean=false;
        std::vector<std::string> attemptDiagnostics;
        for(unsigned attempt=1;attempt<=3;++attempt){
            if(GetTickCount64()>=deadline)break;
            metadata=std::make_unique<ebon::SnapshotReader>(memory);
            current=std::make_unique<ebon::Reflection>(*metadata,resourceConfig,module);
            current->moduleSha256=digest;
            current->setDeadline(deadline);
            ULONGLONG nextProgress=0;
            std::string lastPhase;
            current->onProgress=[&](const char* phase,std::uint64_t done,std::uint64_t total){
                const auto now=GetTickCount64();
                if(lastPhase==phase&&now<nextProgress)return;
                lastPhase=phase;
                nextProgress=now+2000;
                pipeline("reflection","",phase,done,total);
                ebon::console::logf("info","F10 reflection %s: %llu/%llu",phase,
                    static_cast<unsigned long long>(done),static_cast<unsigned long long>(total));
            };
            try{
                reflectionClean=current->collect(!deferredNetwork);
                current->onProgress={};
            }
            catch(const std::exception& e){
                const auto detail="attempt "+std::to_string(attempt)+" threw during live reflection: "+e.what();
                attemptDiagnostics.push_back(detail);ebon::console::log("warn","resource reflection retry: "+detail);
                current.reset();metadata.reset();if(attempt<3&&GetTickCount64()<deadline)Sleep(500);continue;
            }
            if(reflectionClean||current->resourceInventoryUsable()){
                if(!reflectionClean){
                    std::string detail="partial validated inventory after attempt "+std::to_string(attempt)+
                        ": objects="+std::to_string(current->objects.size())+" types="+std::to_string(current->types.size())+
                        " properties="+std::to_string(current->propertyCount)+" errors="+std::to_string(current->errors.size())+
                        " unresolved="+std::to_string(current->unresolved.size());
                    for(std::size_t i=0;i<std::min<std::size_t>(current->errors.size(),8);++i)detail+=" | "+current->errors[i];
                    for(std::size_t i=0;i<std::min<std::size_t>(current->unresolved.size(),8);++i)detail+=" | "+current->unresolved[i];
                    attemptDiagnostics.push_back(detail);
                    ebon::console::log("warn","fresh reflection is incomplete; exporting with per-object validation: "+detail);
                }
                break;
            }
            std::string detail="attempt "+std::to_string(attempt)+" unusable inventory: objects="+
                std::to_string(current->objects.size())+" types="+std::to_string(current->types.size())+
                " properties="+std::to_string(current->propertyCount)+" errors="+std::to_string(current->errors.size())+
                " unresolved="+std::to_string(current->unresolved.size());
            for(std::size_t i=0;i<std::min<std::size_t>(current->errors.size(),8);++i)detail+=" | "+current->errors[i];
            for(std::size_t i=0;i<std::min<std::size_t>(current->unresolved.size(),8);++i)detail+=" | "+current->unresolved[i];
            attemptDiagnostics.push_back(detail);
            ebon::console::log("warn","resource reflection retry: "+detail);
            current.reset();metadata.reset();
            if(attempt<3&&GetTickCount64()<deadline)Sleep(500);
        }
        // The large-inventory threshold is for degraded live snapshots only.
        // A clean collect already validated both global and property layouts.
        if(!current||(!reflectionClean&&!current->resourceInventoryUsable())){
            std::string detail="fresh reflection did not produce a validated resource inventory";
            for(const auto& item:attemptDiagnostics)detail+="; "+item;
            ebon::save(output/"reflection_attempts.json","{\"attempts\":["+
                (attemptDiagnostics.empty()?std::string():[&](){std::string s;for(std::size_t i=0;i<attemptDiagnostics.size();++i){if(i)s+=',';s+=ebon::quote(attemptDiagnostics[i]);}return s;}())+
                "]}\n");
            throw std::runtime_error(detail);
        }
        if(!attemptDiagnostics.empty()){
            std::string rows;for(std::size_t i=0;i<attemptDiagnostics.size();++i){if(i)rows+=',';rows+=ebon::quote(attemptDiagnostics[i]);}
            ebon::save(output/"reflection_attempts.json","{\"attempts\":["+rows+"]}\n");
        }
        // Save the exact schemas used to decode values, independently of the
        // original startup snapshot, which may precede scene/asset loading.
        pipeline("writing_reflection");
        current->write(output/"reflection",reflectionClean);
        if(!reflectionClean)current->writeState(output/"reflection",false,"partial_live_inventory");
        if(reflectionClean)try{cacheValidatedProfile(profileCache,module,digest,*current);
            ebon::console::logf("success","validated profile cache saved: %s",profileCache.u8string().c_str());}
            catch(const std::exception& e){ebon::console::logf("warn","validated profile cache was not saved: %s",e.what());}
        metadataDone=GetTickCount64();
        pipeline("resources");
        ebon::console::log("info","F10 reflection saved; exporting resource bodies");
        // Keep the owned discovering state: a polling Windows reader may deny
        // DeleteFileW sharing even though it allows the normal state writes.
        ebon::resources::Dumper dumper(memory,*current,resourceConfig,output,deadline);
        const bool ok=dumper.run(true,[&](){
            resourcesDone=GetTickCount64();
            if(!deferredNetwork||!resourceConfig.number("collect_network",1))return;
            pipeline("network");
            ebon::console::log("info","resource bodies saved; collecting network layouts with a separate budget");
            const auto scanMs=resourceConfig.number("network_scan_budget_ms",20000);
            if(scanMs<1000||scanMs>120000)throw std::runtime_error("network_scan_budget_ms must be in 1000..120000");
            // Reuse the validated schema inventory, but refresh all live pages.
            // Network traversal must not see pointers cached before body export.
            metadata->reset();
            current->setDeadline(GetTickCount64()+(ULONGLONG)scanMs+30000);
            try{
                current->collectClassNetworkTables();
                current->collectRuntimeNetworkCaches();
                current->collectNetworkCodeEvidence();
                current->writeNetwork(output/"reflection");
            }catch(const std::exception& e){networkDone=GetTickCount64();pipeline("failed",e.what());throw;}
            networkDone=GetTickCount64();
        });
        if(ok)pipeline("complete");
        else pipeline("failed","resource or deferred network stage failed; inspect resource_state.json");
        ebon::console::logf(ok?"success":"warn","F10 resource capture finished: success=%d state=%s",
            ok?1:0,(output/"resource_state.json").u8string().c_str());
        ebon::console::logf("info","F10 resource bodies: %s",
            std::filesystem::absolute(output/"data").lexically_normal().u8string().c_str());
        return ok;
    } catch(const std::exception& e) {
        ebon::console::logf("error","F10 resource capture failed: %s",e.what());
        if(outputOwned)try {ebon::save(output/"resource_state.json","{\"format\":\"EbonResources-v1\",\"status\":\"failed\",\"success\":false,\"build_sha256\":"+ebon::quote(digest)+",\"error\":"+ebon::quote(e.what())+"}\n");}catch(...){}
        return false;
    }
}

struct ResourceHotkeyJob {
    ebon::Config config;
    ebon::Module module;
    std::string digest;
    std::filesystem::path profileCache;
    std::filesystem::path output;
    DWORD terminalPid;
};

static ebon::Config consumeResourceRequest(const ResourceHotkeyJob& job,const std::filesystem::path& path) {
    ebon::Config request;
    // Claim by rename so an overlapping writer can publish the next request
    // without modifying the one being processed.
    const auto claimed=job.output/"resource_capture.processing";
    if(!MoveFileExW(path.c_str(),claimed.c_str(),MOVEFILE_REPLACE_EXISTING))
        throw std::runtime_error("cannot claim resource_capture.request");
    try {
        if(std::filesystem::file_size(claimed)>4096)
            throw std::runtime_error("resource request exceeds 4 KiB");
        request.load(claimed);
    } catch(...) {
        DeleteFileW(claimed.c_str());
        throw;
    }
    DeleteFileW(claimed.c_str());
    auto config=job.config;
    for(const auto& [key,value]:request.values){
        if(key!="scenario"&&key!="step"&&key!="label"&&key!="target"&&key!="category")
            throw std::runtime_error("unknown resource request key: "+key);
        ebon::wide(value); // Reject invalid UTF-8 before publishing JSON.
        config.values["resource_"+key]=value;
    }
    return config;
}

static DWORD WINAPI resourceHotkeyWorker(LPVOID param) {
    std::unique_ptr<ResourceHotkeyJob> job(static_cast<ResourceHotkeyJob*>(param));
    const auto request=job->output/"resource_capture.request";
    const auto marker=job->output/"resource_hotkey_state.json";
    unsigned serial=0;
    std::filesystem::path lastOutput;
    bool lastSuccess=false;
    const auto publish=[&](const char* status){
        try {
            ebon_hunter::atomicSave(marker,"{\"format\":\"EbonResourceHotkey-v1\",\"status\":"+ebon::quote(status)+
                ",\"process_id\":"+std::to_string(GetCurrentProcessId())+
                ",\"last_output\":"+ebon::quote(lastOutput.u8string())+
                ",\"last_success\":"+(lastSuccess?"true":"false")+"}\n");
        } catch(const std::exception& e){ebon::console::logf("warn","cannot publish F10 state: %s",e.what());}
    };
    bool wasDown=(GetAsyncKeyState(VK_F10)&0x8000)!=0;
    publish("armed");
    ebon::console::log("success","F10 resource dump ready in the game or its log window. Output: resources/res_N");
    for(;;){
        const bool pressed=ebon::keyPressedEdge(GetAsyncKeyState(VK_F10),wasDown);
        const bool requested=GetFileAttributesW(request.c_str())!=INVALID_FILE_ATTRIBUTES;
        DWORD foregroundPid=0;
        if(pressed)GetWindowThreadProcessId(GetForegroundWindow(),&foregroundPid);
        const bool validForeground=ebon::isForegroundForGame(foregroundPid,GetCurrentProcessId(),job->terminalPid);
        if(pressed&&!validForeground)
            ebon::console::logf("warn","F10 press observed outside game/log window; foreground pid=%lu game pid=%lu log pid=%lu",
                foregroundPid,GetCurrentProcessId(),job->terminalPid);
        if(requested||(pressed&&validForeground)){
            try {
                const auto config=requested?consumeResourceRequest(*job,request):job->config;
                ebon::console::log("info",requested?"resource_capture.request detected":"F10 key press detected in foreground game/log window");
                do{lastOutput=job->output/"resources"/("res_"+std::to_string(++serial));}
                while(std::filesystem::exists(lastOutput));
                lastSuccess=false;
                publish("running");
                lastSuccess=captureResources(config,job->module,job->digest,job->profileCache,lastOutput);
                publish("armed");
            }catch(const std::exception& e){ebon::console::logf("warn","F10 request failed: %s",e.what());}
            wasDown=(GetAsyncKeyState(VK_F10)&0x8000)!=0;
        }
        Sleep(10);
    }
}

static void startResourceHotkey(const ebon::Config& config,const ebon::Module& mod,const std::string& digest,
                                const std::filesystem::path& profileCache,
                                const std::filesystem::path& output,DWORD terminalPid) {
    auto job=std::make_unique<ResourceHotkeyJob>(ResourceHotkeyJob{config,mod,digest,profileCache,output,terminalPid});
    HMODULE module=nullptr;
    if(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,reinterpret_cast<LPCWSTR>(&resourceHotkeyWorker),&module))
        throw std::runtime_error("cannot retain DLL for the F10 listener");
    const auto thread=CreateThread(nullptr,0,resourceHotkeyWorker,job.get(),0,nullptr);
    if(!thread){FreeLibrary(module);throw std::runtime_error("cannot start the F10 listener");}
    job.release(); // The listener owns the job and the DLL reference for the process lifetime.
    CloseHandle(thread);
}

static void captureCharacter(const ebon::Config& config,const ebon::Module& module,const std::string& digest,
                             const std::filesystem::path& profileCache,const ebon::Reflection& reflection,
                             const std::filesystem::path& output,
                             const std::filesystem::path& request){
    std::filesystem::path job;std::string id,path;bool owned=false;
    const auto state=[&](const char* phase,const std::string& error="",std::uint64_t result=0){
        ebon::save(job/"character_load_state.json","{\"format\":\"EbonCharacterLoad-v1\",\"status\":"+ebon::quote(phase)+
            ",\"request_id\":"+ebon::quote(id)+",\"character_class\":"+ebon::quote(path)+",\"build_sha256\":"+ebon::quote(digest)+
            ",\"loaded_class_address\":"+(result?ebon::quote(ebon::hex(result)):"null")+
            ",\"resources\":\"resources/res_1\",\"client_verified\":false,\"error\":"+(error.empty()?"null":ebon::quote(error))+"}\n");
    };
    try{
        if(std::filesystem::file_size(request)>8192)throw std::runtime_error("Character request exceeds 8 KiB");
        ebon::Config selected;selected.load(request);id=selected.text("request_id");path=selected.text("class_path");
        if(id.size()!=32||id.find_first_not_of("0123456789abcdef")!=std::string::npos)throw std::runtime_error("Invalid character request identity");
        if(selected.text("build_sha256")!=digest||!ebon::character_loader::classPath(path))throw std::runtime_error("Character request build or player class path mismatch");
        std::filesystem::create_directories(output/"characters");job=output/"characters"/("char_"+id);
        if(!std::filesystem::create_directory(job))throw std::runtime_error("Character request was already used");
        owned=true;state("binding");
        ebon::InProcessReader memory;ebon::character_loader::Loader loader(config);std::string error;
        if(!loader.bind(memory,reflection,config,module,error))throw std::runtime_error(error);
        state("waiting_game_thread");
        ebon::console::log("info","Character capture: loading "+path+" on the named game thread");
        std::uint64_t loaded=0;
        if(!loader.load(path,30000,loaded,error))throw std::runtime_error(error);
        state("exporting","",loaded);
        auto focused=config;focused.values["resource_character_focus"]=path;
        focused.values.erase("resource_target");
        focused.values.erase("resource_category");
        focused.values["resource_feature_only"]="1";focused.values["resource_feature_exports"]="1";
        focused.values["resource_character_max_objects"]="8192";
        if(!captureResources(focused,module,digest,profileCache,job/"resources"/"res_1"))
            throw std::runtime_error("Character resource export failed; inspect resources/res_1/resource_state.json");
        state("export_finished","",loaded);
        ebon::console::log("success","Character export finished; inspect the automatic audit for remaining data: "+job.u8string());
    }catch(const std::exception& error){
        if(owned)try{state("failed",error.what());}catch(const std::exception& writeError){
            ebon::console::log("error",std::string("Cannot publish character failure: ")+writeError.what());}
        ebon::console::log("error",std::string("Character capture failed: ")+error.what());
    }
    if(!DeleteFileW(request.c_str()))ebon::console::log("warn","Cannot remove the consumed character request file");
}

// F9 arms the AES index-key hunt. The dumper terminal reads the key from its own
// console input queue and writes aes_hunt.request into this capture, so the
// hotkey only exists inside that terminal window; the game never polls the
// keyboard. The request file is also the scripted trigger.
static const DWORD aesHotkeyPollMs=15;
static const DWORD aesRunCheckMs=250;

// The scan publishes initializing/scanning/raw_* while it works and one of the
// terminal statuses when it stops, so that token is the completion edge.
static bool aesRunActive(const std::filesystem::path& state) {
    std::ifstream input(state,std::ios::binary);
    if(!input)return true; // Dispatched, state not yet published.
    const std::string text((std::istreambuf_iterator<char>(input)),{});
    if(text.empty())return true;
    for(const char* done:{"\"status\":\"verified\"","\"status\":\"exhausted\"","\"status\":\"timed_out\"",
                          "\"status\":\"error\"","\"status\":\"cancelled\""})
        if(text.find(done)!=std::string::npos)return false;
    return true;
}

// The first run keeps <capture>/aes so wait-aes and existing tooling still
// resolve; later presses take aes_2, aes_3, ... because a scan needs its own
// empty directory.
static std::filesystem::path nextAesDirectory(const std::filesystem::path& output,unsigned& serial) {
    std::filesystem::path candidate;
    do {candidate=serial==0?output/"aes":output/("aes_"+std::to_string(serial+1));++serial;}
    while(std::filesystem::exists(candidate));
    return candidate;
}

struct AesHotkeyJob {
    std::filesystem::path output;
    ebon::Config config;
    DWORD terminalPid=0;
    HMODULE module=nullptr;
};

// The thread owns the job and the pinned DLL reference for the process
// lifetime; it never returns while the game runs.
static DWORD WINAPI aesHotkeyWorker(LPVOID param) {
    std::unique_ptr<AesHotkeyJob> job(static_cast<AesHotkeyJob*>(param));
    const auto marker=job->output/"aes_hotkey_state.json";
    const auto request=job->output/"aes_hunt.request";
    const bool terminal=job->terminalPid!=0;
    unsigned presses=0,runs=0,serial=0;
    std::filesystem::path running,lastOutput;
    const auto publish=[&](const char* status) {
        try {
            ebon_hunter::atomicSave(marker,"{\"format\":\"EbonAesHotkey-v1\",\"status\":"+ebon::quote(status)+
                ",\"key\":\"F9\",\"terminal_pid\":"+std::to_string(job->terminalPid)+
                ",\"terminal_available\":"+(terminal?"true":"false")+
                ",\"presses\":"+std::to_string(presses)+",\"runs\":"+std::to_string(runs)+
                ",\"running\":"+(!running.empty()?"true":"false")+
                ",\"last_output\":"+ebon::quote(lastOutput.empty()?std::string():lastOutput.u8string())+"}\n");
        } catch(const std::exception& e){ebon::console::logf("warn","cannot publish AES hotkey state: %s",e.what());}
    };
    const auto start=[&](const char* source) {
        const auto target=nextAesDirectory(job->output,serial);
        try {
            ebon_hunter::startBackground(ebon_hunter::fromConfig(job->config,target));
            running=target/"aes_state.json";lastOutput=target;++runs;
            ebon::console::logf("success","AES key hunt started from %s; state=%s",source,running.u8string().c_str());
        } catch(const std::exception& e) {
            try {
                std::filesystem::create_directories(target);
                ebon_hunter::atomicSave(target/"aes_state.json",
                    "{\"format\":\"EbonAES-v1\",\"status\":\"error\",\"success\":false,\"error\":"+ebon::quote(e.what())+"}\n");
            } catch(...) {}
            lastOutput=target;
            ebon::console::logf("warn","AES key hunt failed to start: %s",e.what());
        }
    };
    publish("armed");
    ULONGLONG nextRunCheck=0;
    for(;;) {
        if(!running.empty()&&GetTickCount64()>=nextRunCheck) {
            nextRunCheck=GetTickCount64()+aesRunCheckMs;
            if(!aesRunActive(running)) {
                ebon::console::logf("info","AES key hunt stopped; state=%s",running.u8string().c_str());
                running.clear();
                publish("armed");
            }
        }
        const bool requested=GetFileAttributesW(request.c_str())!=INVALID_FILE_ATTRIBUTES;
        if(requested) {
            DeleteFileW(request.c_str());
            if(!running.empty()) {
                ebon::console::logf("warn","AES key hunt already running; ignoring F9");
            } else {
                ++presses;
                start("the dumper terminal");
                publish(running.empty()?"armed":"running");
            }
        }
        Sleep(aesHotkeyPollMs);
    }
}

static void startAesHotkey(const ebon::Config& config,const std::filesystem::path& output,DWORD terminalPid) {
    auto job=std::make_unique<AesHotkeyJob>();
    job->output=output;job->config=config;job->terminalPid=terminalPid;
    HMODULE module=nullptr;
    if(!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,reinterpret_cast<LPCWSTR>(&aesHotkeyWorker),&module))
        throw std::runtime_error("cannot retain DLL for the AES hotkey listener");
    job->module=module;
    const auto thread=CreateThread(nullptr,0,aesHotkeyWorker,job.get(),0,nullptr);
    if(!thread) {FreeLibrary(module);throw std::runtime_error("cannot start the AES hotkey listener");}
    job.release();
    CloseHandle(thread);
}

static DWORD WINAPI injectedWorker(LPVOID param) {
    std::filesystem::path outputPath;
    bool outputReserved = false;
    bool sampleRequested = false;
    try {
        wchar_t dllPath[32768]{};
        const auto length = GetModuleFileNameW(reinterpret_cast<HMODULE>(param), dllPath, 32768);
        if (!length || length >= 32768) throw std::runtime_error("cannot resolve dumper DLL path");
        const auto dllDir = std::filesystem::path(dllPath).parent_path();
        const auto iniPath = dllDir / "EbonDumper.ini";
        auto logPath = dllDir.parent_path() / "out" / "ebon_inject.log";
        std::filesystem::create_directories(logPath.parent_path());
        ebon::console::setLogFile(logPath);
        ebon::console::logf("info", "injected worker started pid=%lu dll=%s",
                            GetCurrentProcessId(), std::filesystem::path(dllPath).u8string().c_str());

        ebon::Config ini;
        if (std::filesystem::exists(iniPath)) ini.load(iniPath);
        bool autoDump = ini.number("auto_dump", 1) != 0;
        const auto maxWaitSec = ini.number("max_wait_seconds", 180);
        const auto settleSeconds = ini.number("settle_seconds", 2);
        if (maxWaitSec < 1 || maxWaitSec > 86400)
            throw std::runtime_error("max_wait_seconds must be in 1..86400");
        if (settleSeconds < 0 || settleSeconds > 60)
            throw std::runtime_error("settle_seconds must be in 0..60");
        auto profilePath = std::filesystem::path(ebon::wide(ini.text("profile")));
        outputPath = ebon::wide(ini.text("output"));
        if (!ini.text("log").empty()) logPath = ebon::wide(ini.text("log"));
        if (logPath.is_relative()) logPath = dllDir / logPath;
        std::filesystem::create_directories(logPath.parent_path());
        ebon::console::setLogFile(logPath);
        DWORD logViewerPid=0;

        wchar_t env[32768]{};
        const auto environment = [&](const wchar_t* key) -> std::wstring {
            const auto n = GetEnvironmentVariableW(key, env, 32768);
            if (n >= 32768) throw std::runtime_error("environment path is too long");
            return n ? std::wstring(env, n) : std::wstring();
        };
        if (profilePath.empty()) profilePath = environment(L"EBON_PROFILE");
        if (outputPath.empty()) outputPath = environment(L"EBON_OUT");
        const auto autoEnv = environment(L"EBON_AUTO_DUMP");
        if (!autoEnv.empty()) autoDump = _wtoi(autoEnv.c_str()) != 0;
        if (!autoDump) {
            ebon::console::log("warn", "auto_dump is disabled; call EbonDumpW explicitly to capture");
            return 0;
        }
        if (profilePath.empty()) {
            profilePath = dllDir.parent_path() / "profiles" / "nte-ue5.ini";
            if (!std::filesystem::exists(profilePath)) profilePath = dllDir / "profiles" / "nte-ue5.ini";
        } else if (profilePath.is_relative()) profilePath = dllDir / profilePath;
        if (outputPath.empty()) {
            SYSTEMTIME now{};
            GetLocalTime(&now);
            char name[96]{};
            _snprintf_s(name, sizeof(name), _TRUNCATE, "injected_%04u%02u%02u_%02u%02u%02u_%lu",
                        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond,
                        GetCurrentProcessId());
            outputPath = dllDir.parent_path() / "out" / "reflection" / name;
        } else if (outputPath.is_relative()) outputPath = dllDir / outputPath;

        ebon::Config config;
        config.load(profilePath);
        const bool sdkHotkey=config.number("sdk_hotkey",1)!=0;
        const bool sdkLiveHotkey=config.number("sdk_live_hotkey",1)!=0;
        const auto sdkBodyOutput=std::filesystem::path(ebon::wide(config.text("sdk_output",(dllDir.parent_path()/"out"/"sdk"/"CppSDK").u8string())));
        validateOutput(profilePath, outputPath);
        std::filesystem::create_directories(outputPath);
        outputReserved = true;

        // The terminal is started only after the capture directory exists: it
        // owns F5/F9 and queues their request files inside that directory.
        if(ini.number("console",1)!=0){
            if(!ebon::console::startViewer(dllDir / "EbonLogConsole.exe",GetCurrentProcessId(),outputPath,&logViewerPid,
                                         (sdkHotkey||sdkLiveHotkey)?sdkBodyOutput:std::filesystem::path()))
                ebon::console::logf("warn","cannot start standalone log console, Win32=%lu; log=%s",GetLastError(),logPath.u8string().c_str());
        }

        ebon::save(outputPath / "dump_state.json",
                   "{\"format\":\"EbonReflection-v1\",\"status\":\"initializing\",\"phase\":\"module_validation\",\"success\":false}\n");
        ebon::console::logf("info", "profile=%s", profilePath.u8string().c_str());
        ebon::console::logf("info", "output =%s", outputPath.u8string().c_str());
        ebon::console::log("info", "validating target module SHA-256");
        const auto mod = ebon::findModule(GetCurrentProcessId(), ebon::wide(config.text("module", "HTGame.exe")));
        const auto digest = ebon::sha256File(mod.path);

        auto selected=selectVersionProfile(profilePath,config,digest);
        config=std::move(selected.config);
        const auto profileCache=selected.cachePath;
        sampleRequested=config.number("game_rpc_sample_capture",0)!=0;
        validateModuleProfile(config,mod,digest,profilePath,outputPath,profileCache,selected.templateSha256,selected.automatic,selected.cacheLoaded);
        if(selected.automatic)ebon::console::log(selected.cacheLoaded?"success":"info",selected.cacheLoaded?
            "validated profile cache loaded for this exact executable build":
            "new executable build detected; stale code bindings cleared and reflection discovery enabled");
        ebon::console::logf("success", "module validated: %s sha256=%s", ebon::utf8(mod.name).c_str(), digest.c_str());
        if(sampleRequested)ebon::console::log("info","[F8] status=initializing | 正在等待反射采集和入口校验，就绪后会明确提示。反射/F10 完成不代表 F8 就绪。");
        if(config.number("resource_hotkey",1)){
            try{startResourceHotkey(config,mod,digest,profileCache,outputPath,logViewerPid);}
            catch(const std::exception& e){ebon::console::logf("warn","F10 listener failed: %s",e.what());}
        }

        // Start only after the selected profile and output have passed validation.
        // AES has its own lifetime/deadline and never holds up reflection capture.
        // aes_hotkey=1 only listens for F9 inside this capture's dumper terminal,
        // aes_hotkey=0 restores the immediate scan for scripted runs.
        if(config.number("aes_hunt",1)==0) {
            std::filesystem::create_directories(outputPath/"aes");
            ebon_hunter::atomicSave(outputPath/"aes"/"aes_state.json",
                "{\"format\":\"EbonAES-v1\",\"status\":\"disabled\",\"success\":false}\n");
            ebon::console::log("info","AES key hunt disabled by aes_hunt=0");
        } else if(config.number("aes_hotkey",1)!=0) {
            try {
                startAesHotkey(config,outputPath,logViewerPid);
                if(logViewerPid)
                    ebon::console::log("success","F9 AES key hunt armed: press F9 inside this capture's dumper terminal to search the Pak/IoStore key. Each run writes aes\\ or aes_N\\");
                else
                    ebon::console::log("warn","F9 AES key hunt armed without a dumper terminal (console=0); create aes_hunt.request in the capture directory to start it");
            } catch(const std::exception& e) {
                ebon::console::logf("warn","AES hotkey listener failed: %s",e.what());
            }
        } else {
            try {
                ebon_hunter::startBackground(ebon_hunter::fromConfig(config,outputPath/"aes"));
                ebon::console::logf("info","AES worker started immediately (aes_hotkey=0); state=%s",(outputPath/"aes"/"aes_state.json").u8string().c_str());
            } catch(const std::exception& e) {
                std::filesystem::create_directories(outputPath/"aes");
                ebon_hunter::atomicSave(outputPath/"aes"/"aes_state.json",
                    "{\"format\":\"EbonAES-v1\",\"status\":\"error\",\"success\":false,\"error\":"+ebon::quote(e.what())+"}\n");
                ebon::console::logf("warn","AES worker failed: %s",e.what());
            }
        }

        const auto sdkWaitSec=sdkHotkey?config.number("sdk_timeout_seconds",600):maxWaitSec;
        if(sdkHotkey&&(sdkWaitSec<1||sdkWaitSec>3600))throw std::runtime_error("SDK capture timeout must be in 1..3600 seconds");
        const auto sdkRequest=outputPath/"sdk_dump.request";
        unsigned sdkRuns=0,sdkSerial=0;
        unsigned sdkLiveRuns=0;
        std::uint64_t sdkLiveToggleSerial=0;
        const auto publishSdk=[&](const char* status,const std::filesystem::path& latest,bool success){
            if(!sdkHotkey&&!sdkLiveHotkey)return;
            ebon_hunter::atomicSave(outputPath/"sdk_hotkey_state.json",
                "{\"format\":\"EbonSdkHotkey-v1\",\"status\":"+ebon::quote(status)+",\"key\":\"F5\",\"terminal_pid\":"+
                std::to_string(logViewerPid)+",\"terminal_available\":"+(logViewerPid?"true":"false")+
                ",\"runs\":"+std::to_string(sdkRuns)+",\"last_output\":"+ebon::quote(latest.u8string())+
                ",\"last_success\":"+(success?"true":"false")+"}\n");
        };
        const auto finishSdk=[&](const std::filesystem::path& latest,bool success){
            if(!sdkHotkey&&!sdkLiveHotkey)return;
            // Requests made during collection are discarded, including key repeats.
            if(GetFileAttributesW(sdkRequest.c_str())!=INVALID_FILE_ATTRIBUTES){
                if(!DeleteFileW(sdkRequest.c_str()))throw std::runtime_error("cannot discard a pending SDK request");
                ebon::console::log("info","SDK dump already running; ignored the additional F5 request");
            }
            publishSdk("armed",latest,success);
        };
        for(;;){
        bool sdkLiveCapture=false;
        if(sdkHotkey){
            ebon::save(outputPath/"dump_state.json",
                "{\"format\":\"EbonReflection-v1\",\"status\":\"waiting\",\"phase\":\"sdk_hotkey\",\"success\":false,\"key\":\"F5\",\"terminal_available\":"+
                std::string(logViewerPid?"true":"false")+"}\n");
            publishSdk("armed",{},false);
            ebon::console::log(logViewerPid?"success":"warn",logViewerPid?
                "F5 starts the bounded SDK capture; F6 starts an unlimited capture and the next F6 stops it.":
                "F5 uses sdk_dump.request; F6 starts or stops unlimited capture with sdk_live_toggle_N.request.");
            while(GetFileAttributesW(sdkRequest.c_str())==INVALID_FILE_ATTRIBUTES&&
                  !(sdkLiveHotkey&&hasSdkLiveToggle(outputPath,sdkLiveToggleSerial)))Sleep(15);
            if(sdkLiveHotkey&&consumeSdkLiveToggle(outputPath,sdkLiveToggleSerial)){
                sdkLiveCapture=true;
                ++sdkRuns;++sdkLiveRuns;
                publishSdk("running",outputPath,false);
                publishSdkLive(outputPath,"running",outputPath,sdkLiveRuns,false,logViewerPid);
                ebon::console::log("info","F6 unlimited SDK capture started; the next F6 press cancels it");
            }else{
                if(!DeleteFileW(sdkRequest.c_str()))throw std::runtime_error("cannot consume the SDK request");
                ++sdkRuns;
                publishSdk("running",outputPath,false);
                ebon::console::log("info","F5 SDK dump started from sdk_dump.request");
            }
        }

        ebon::InProcessReader memory;
        ebon::SnapshotReader snapshot(memory);
        auto captureConfig=config;
        if(sdkHotkey||sdkLiveCapture)captureConfig.values["sdk_live_capture"]="1";
        if(sdkLiveCapture){
            captureConfig.values["sdk_unbounded_capture"]="1";
            captureConfig.values["max_objects"]=std::to_string(std::numeric_limits<std::int32_t>::max());
            captureConfig.values["max_fields_per_type"]=std::to_string(std::numeric_limits<std::int64_t>::max());
            captureConfig.values["auto_scan_max_mb"]=std::to_string(std::numeric_limits<std::int64_t>::max()/(1024*1024));
        }
        ebon::Reflection reflection(snapshot, captureConfig, mod);
        reflection.moduleSha256 = digest;
        if(sdkLiveCapture)reflection.setCancellationCheck([&](){return consumeSdkLiveToggle(outputPath,sdkLiveToggleSerial);});
        ebon::NetworkVersionObservation lastVersion;
        bool versionPublished=false;ULONGLONG lastVersionScan=0;
        const auto updateVersion=[&](const std::filesystem::path& where,bool force,const ebon::NetworkVersionObservation* precomputed=nullptr){
            const auto now=GetTickCount64();
            if(!force&&!precomputed&&versionPublished&&!lastVersion.bindingVerified&&now-lastVersionScan<30000)return;
            lastVersionScan=now;
            const auto version=(precomputed&&(precomputed->sha256.empty()||precomputed->sha256==digest))
                ?*precomputed
                :ebon::observeNetworkVersion(memory,config,mod,digest);
            if(version.bindingVerified){config.values["network_version_getter_rva"]=ebon::hex(version.getterRva);
                config.values["network_version_hello_call_rva"]=ebon::hex(version.helloRva);}
            try{if(!versionPublished||version.getterRva!=lastVersion.getterRva||version.helloRva!=lastVersion.helloRva)cacheNetworkVersion(profileCache,digest,version);}catch(const std::exception& e){ebon::console::logf("warn","NetworkVersion cache: %s",e.what());}
            if(force||!versionPublished||version.status!=lastVersion.status||version.value!=lastVersion.value){
                ebon::saveNetworkVersion(where,version);
                if(where==outputPath){
                    lastVersion=version;versionPublished=true;
                    if(version.value)ebon::console::logf("success","Local NetworkVersion observed: %u (0x%08x); getter=%s",
                        *version.value,*version.value,ebon::hex(version.getterRva).c_str());
                    else ebon::console::logf("info","Local NetworkVersion: %s; no guessed value",version.status.c_str());
                }
            }
        };
        const auto captureDelay=ini.number("capture_delay_seconds",0);
        if(captureDelay<0||captureDelay>300)throw std::runtime_error("capture_delay_seconds must be in 0..300");
        ULONGLONG lastProgress = 0;
        std::string lastPhase;
        const char* prefix=sdkLiveCapture?"F6 ":sdkHotkey?"F5 ":"";
        reflection.onProgress = [&](const char* phase, std::uint64_t done, std::uint64_t total) {
            const auto now = GetTickCount64();
            if (phase == lastPhase && now - lastProgress < 1000) return;
            lastPhase = phase;
            lastProgress = now;
            const bool scanning = std::string(phase).find("scan") != std::string::npos;
            if(lastPhase=="network_runtime"&&reflection.networkScanProgress)
                logNetworkScanProgress(prefix,*reflection.networkScanProgress);
            else if(scanning)
                ebon::console::logf("info", "%s%s: %llu/%llu bytes; name pools=%zu object arrays=%zu",
                                    prefix, phase, (unsigned long long)done, (unsigned long long)total,
                                    reflection.poolCandidates.size(),
                                    reflection.arrayCandidates.size());
            else
                ebon::console::logf("info", "%s%s: %llu/%llu objects",
                                    prefix, phase, (unsigned long long)done, (unsigned long long)total);
            reflection.writeState(outputPath, false, scanning ? "discovering" : "collecting");
        };
        const auto logErrors = [&]() {
            std::size_t n = 0;
            for (const auto& e : reflection.errors) if (n++ < 20) ebon::console::log("warn", e);
            for (const auto& e : reflection.unresolved) if (n++ < 20) ebon::console::log("warn", e);
            if (n > 20) ebon::console::log("warn", "remaining errors are recorded in dump_state.json");
        };
        try {
            for(auto remaining=captureDelay;remaining>0;--remaining){
                if(sdkLiveCapture)reflection.checkDeadline();
                if(remaining==captureDelay||remaining%10==0)ebon::console::logf("info","capture delayed for network initialization: %lld seconds remaining",(long long)remaining);
                reflection.progressPhase="capture_delay";reflection.progressDone=captureDelay-remaining;reflection.progressTotal=captureDelay;
                reflection.writeState(outputPath,false,"waiting");
                Sleep(1000);
            }
            const auto deadline = sdkLiveCapture?0:GetTickCount64() + (ULONGLONG)sdkWaitSec * 1000;
            reflection.setDeadline(deadline);
            const auto sleepResponsive=[&](ULONGLONG ms){
                if(!sdkLiveCapture){Sleep((DWORD)ms);return;}
                const auto until=GetTickCount64()+ms;
                for(;;){
                    reflection.checkDeadline();
                    const auto now=GetTickCount64();
                    if(now>=until)break;
                    Sleep((DWORD)std::min<ULONGLONG>(50,until-now));
                }
            };
            unsigned attempt = 0;
            std::int32_t lastObjectCount=-1;
            ULONGLONG stableSince=0,settleStarted=0,lastAttemptLog=0,lastSettleLog=0;
            while (sdkLiveCapture||GetTickCount64() < deadline) {
                if(sdkLiveCapture)reflection.checkDeadline();
                ++attempt;
                const auto attemptNow=GetTickCount64();
                if(attempt==1||attemptNow-lastAttemptLog>=1000){
                    lastAttemptLog=attemptNow;
                    if(sdkLiveCapture)ebon::console::logf("info","F6 discovery attempt %u; no time or slot budget",attempt);
                    else ebon::console::logf("info", "discovery attempt %u; deadline in %llu seconds", attempt,
                                             (unsigned long long)((deadline - attemptNow) / 1000));
                }
                snapshot.reset();
                if (reflection.discover()) {
                    const auto count=reflection.objectCount();
                    const auto sampleNow=GetTickCount64();
                    if(!settleStarted)settleStarted=sampleNow;
                    const std::int32_t driftThreshold=count>=1000?std::max<std::int32_t>(32,count/1000):0;
                    if(lastObjectCount<0||std::abs(count-lastObjectCount)>driftThreshold){
                        lastObjectCount=count;stableSince=sampleNow;
                    }
                    const bool settled=(sampleNow-stableSince>=(ULONGLONG)settleSeconds*1000)||
                                       (count>=1000&&sampleNow-settleStarted>=(ULONGLONG)settleSeconds*5000);
                    if(!settled){
                        reflection.progressPhase="engine_initializing";
                        if(sampleNow-lastSettleLog>=1000){
                            lastSettleLog=sampleNow;
                            ebon::console::logf("info","engine is still registering objects (%d); waiting for a stable sample",count);
                        }
                    }else{
                        ebon::console::logf("success", "reflection discovered: name_pool=%s object_array=%s; collecting",
                                            ebon::hex(reflection.poolAddress() - mod.base).c_str(),
                                            ebon::hex(reflection.objectArrayAddress() - mod.base).c_str());
                        snapshot.reset();
                        reflection.beforeNetworkCollect=[&](){
                            if(!config.number("game_rpc_sample_capture",0))return;
                            std::string sampleStatus;
                            try{
                                reflection.processEvent.apply(config);
                                rpcSampleCapture.install(memory,reflection,config,mod,outputPath,sampleStatus);
                            }catch(const std::exception& e){
                                try{ebon::save(outputPath/"game_rpc_sample_state.json","{\"format\":\"EbonGameRpcSampleCapture-v1\",\"status\":\"error\",\"hotkey\":\"F8\",\"window_seconds\":30,\"error\":"+ebon::quote(e.what())+",\"wire_packet_bytes_captured\":false}\n");}catch(...){}
                                ebon::console::logf("warn","[F8] status=error | 采样器初始化失败：%s",e.what());
                            }
                        };
                        const bool ok = reflection.collect();
                        if(ok){
                            ebon::console::logf("info","validated field layout: next=0x%llx name=0x%llx array=0x%llx offset=0x%llx",
                                                (unsigned long long)reflection.layout().fieldNext,(unsigned long long)reflection.layout().fieldName,
                                                (unsigned long long)reflection.layout().propArray,(unsigned long long)reflection.layout().propOffset);
                            if(reflection.functionLayoutVerified())ebon::console::logf("info",
                                "validated function layout: flags=0x%llx parameter_size=0x%llx native=%lld",
                                (unsigned long long)reflection.layout().functionFlags,
                                (unsigned long long)reflection.layout().functionParmsSize,
                                (long long)reflection.layout().functionNative);
                            reflection.report("writing",reflection.objects.size(),reflection.objects.size());
                            reflection.write(outputPath,true);
                            try{cacheValidatedProfile(profileCache,mod,digest,reflection);
                                ebon::console::logf("success","validated profile cache saved: %s",profileCache.u8string().c_str());}
                            catch(const std::exception& e){ebon::console::logf("warn","validated profile cache was not saved: %s",e.what());}
                            updateVersion(outputPath,true,reflection.codeEvidence.networkVersion?&*reflection.codeEvidence.networkVersion:nullptr);
                            ebon::console::logf("success","%sreflection written: objects=%zu types=%zu properties=%zu output=%s",
                                                prefix,reflection.objects.size(),reflection.types.size(),reflection.propertyCount,outputPath.u8string().c_str());
                            finishSdk(outputPath,true);
                            if(sdkLiveCapture)publishSdkLive(outputPath,"complete",outputPath,sdkLiveRuns,true,logViewerPid);
                            const auto watchSeconds=ini.number("network_watch_seconds",0);
                            const bool sampleEnabled=config.number("game_rpc_sample_capture",0)!=0;
                            const bool characterRequested=config.number("character_load_enabled",0)!=0;
                            bool characterEnabled=false;
                            if(characterRequested){
                                ebon::character_loader::Loader loader(config);std::string loaderError;
                                characterEnabled=loader.bind(memory,reflection,config,mod,loaderError);
                                ebon::save(outputPath/"character_loader_ready.json","{\"format\":\"EbonCharacterLoaderReady-v1\",\"process_id\":"+std::to_string(GetCurrentProcessId())+
                                    ",\"build_sha256\":"+ebon::quote(digest)+",\"enabled\":"+(characterEnabled?"true":"false")+
                                    ",\"status\":"+ebon::quote(characterEnabled?"ready":"unavailable")+",\"error\":"+ebon::quote(loaderError)+"}\n");
                                ebon::console::log(characterEnabled?"success":"warn",characterEnabled?
                                    "Character loader ready; use capture-character after entering the game scene.":"Character loader unavailable: "+loaderError);
                            }
                            const auto versionWatchSeconds=config.number("network_version_watch_seconds",900);
                            if(versionWatchSeconds<0||versionWatchSeconds>3600)throw std::runtime_error("network_version_watch_seconds must be in 0..3600");
                            const bool versionWatch=config.number("network_version_collect",1)&&versionWatchSeconds>0;
                            if(watchSeconds<0||watchSeconds>1800)throw std::runtime_error("network_watch_seconds must be in 0..1800");
                            if(sdkHotkey||sdkLiveHotkey||sampleEnabled||watchSeconds>0||versionWatch||characterEnabled){
                                if(sdkHotkey)ebon::console::log("success","F5 SDK dump ready again; later captures write sdk_snapshot_N without overwriting the first dump.");
                                if(sdkLiveHotkey)ebon::console::log("success","F6 unlimited SDK capture ready; press F6 again to stop the active capture.");
                                if(watchSeconds>0)ebon::console::log("info","network recapture watcher ready; create network_capture.request in the capture directory to take a new snapshot");
                                const auto until=GetTickCount64()+(ULONGLONG)watchSeconds*1000;
                                const auto versionUntil=GetTickCount64()+(ULONGLONG)versionWatchSeconds*1000;
                                ULONGLONG nextVersionCheck=0,nextRpcSampleFlush=0;
                                unsigned serial=0;
                                bool wasF8=(GetAsyncKeyState(VK_F8)&0x8000)!=0;
                                const bool sampleHotkey=rpcSampleCapture.installed();
                                if(sampleEnabled)rpcSampleCapture.reportStatus();
                                while(sdkHotkey||sdkLiveHotkey||sampleEnabled||characterEnabled||GetTickCount64()<until||(versionWatch&&GetTickCount64()<versionUntil)){
                                    if(sdkHotkey&&GetFileAttributesW(sdkRequest.c_str())!=INVALID_FILE_ATTRIBUTES){
                                        if(!DeleteFileW(sdkRequest.c_str()))throw std::runtime_error("cannot consume the SDK request");
                                        std::filesystem::path sdkOutput;
                                        do{sdkOutput=outputPath/("sdk_snapshot_"+std::to_string(++sdkSerial));}
                                        while(std::filesystem::exists(sdkOutput));
                                        ++sdkRuns;
                                        publishSdk("running",sdkOutput,false);
                                        bool sdkOk=false;
                                        try{sdkOk=captureSdk(config,mod,digest,sdkOutput,profileCache,sdkWaitSec);}
                                        catch(const std::exception& e){ebon::console::logf("error","F5 SDK dump failed: %s",e.what());}
                                        finishSdk(sdkOutput,sdkOk);
                                    }
                                    if(sdkLiveHotkey&&consumeSdkLiveToggle(outputPath,sdkLiveToggleSerial)){
                                        std::filesystem::path sdkOutput;
                                        do{sdkOutput=outputPath/("sdk_snapshot_"+std::to_string(++sdkSerial));}
                                        while(std::filesystem::exists(sdkOutput));
                                        ++sdkRuns;
                                        ++sdkLiveRuns;
                                        publishSdk("running",sdkOutput,false);
                                        publishSdkLive(outputPath,"running",sdkOutput,sdkLiveRuns,false,logViewerPid);
                                        ebon::console::log("info","F6 unlimited SDK capture started; the next F6 press cancels it");
                                        bool sdkOk=false,stopped=false;
                                        try{sdkOk=captureSdk(config,mod,digest,sdkOutput,profileCache,sdkWaitSec,true,
                                            [&](){return consumeSdkLiveToggle(outputPath,sdkLiveToggleSerial);},&stopped);}
                                        catch(const std::exception& e){ebon::console::logf("error","F6 SDK dump failed: %s",e.what());}
                                        finishSdk(sdkOutput,sdkOk);
                                        publishSdkLive(outputPath,stopped?"stopped":(sdkOk?"complete":"failed"),
                                                       sdkOutput,sdkLiveRuns,sdkOk,logViewerPid);
                                    }
                                    const auto characterRequest=outputPath/"character_capture.request";
                                    if(characterEnabled&&GetFileAttributesW(characterRequest.c_str())!=INVALID_FILE_ATTRIBUTES)
                                        captureCharacter(config,mod,digest,profileCache,reflection,outputPath,characterRequest);
                                    if(rpcSampleCapture.installed()&&GetTickCount64()>=nextRpcSampleFlush){
                                        nextRpcSampleFlush=GetTickCount64()+500;
                                        try{rpcSampleCapture.pollRequest();rpcSampleCapture.flush();}catch(const std::exception& e){ebon::console::logf("warn","Game RPC sample flush failed: %s",e.what());}
                                    }
                                    if(versionWatch&&GetTickCount64()<versionUntil&&GetTickCount64()>=nextVersionCheck){
                                        nextVersionCheck=GetTickCount64()+1000;
                                        try{updateVersion(outputPath,false);}
                                        catch(const std::exception& e){ebon::console::logf("warn","NetworkVersion observation failed: %s",e.what());}
                                    }
                                    DWORD foregroundPid=0;
                                    GetWindowThreadProcessId(GetForegroundWindow(),&foregroundPid);
                                    const SHORT f8State=GetAsyncKeyState(VK_F8);
                                    const bool f8Pressed=ebon::keyPressedEdge(f8State,wasF8);
                                    if(sampleHotkey&&f8Pressed&&ebon::isForegroundForGame(foregroundPid,GetCurrentProcessId(),logViewerPid)){
                                        try{rpcSampleCapture.arm();}
                                        catch(const std::exception& e){ebon::console::logf("warn","cannot arm F8 sampler: %s",e.what());}
                                    }
                                    if(sampleEnabled&&!sampleHotkey&&f8Pressed&&ebon::isForegroundForGame(foregroundPid,GetCurrentProcessId(),logViewerPid))
                                        rpcSampleCapture.reportStatus();
                                    const auto request=outputPath/"network_capture.request";
                                    if(GetTickCount64()<until&&GetFileAttributesW(request.c_str())!=INVALID_FILE_ATTRIBUTES){
                                        DeleteFileW(request.c_str());
                                        const auto followup=outputPath/("network_snapshot_"+std::to_string(++serial));
                                        try{
                                            ebon::Config nextBase;nextBase.load(profilePath);


                                            auto nextSelection=selectVersionProfile(profilePath,nextBase,digest);
                                            auto nextConfig=std::move(nextSelection.config);
                                            snapshot.reset();ebon::Reflection next(snapshot,nextConfig,mod);next.moduleSha256=digest;
                                            next.setDeadline(GetTickCount64()+180000);
                                            try{const bool ready=next.collect();next.write(followup,ready);
                                                if(ready)try{cacheValidatedProfile(profileCache,mod,digest,next);}
                                                    catch(const std::exception& e){ebon::console::logf("warn","validated profile cache was not saved: %s",e.what());}
                                                ebon::saveNetworkVersion(followup,ebon::observeNetworkVersion(memory,nextConfig,mod,digest));
                                                updateVersion(outputPath,true,reflection.codeEvidence.networkVersion?&*reflection.codeEvidence.networkVersion:nullptr);
                                                ebon::console::logf(ready?"success":"warn","network recapture finished: %s success=%d",followup.u8string().c_str(),ready?1:0);}
                                            catch(const std::exception& e){next.errors.push_back(e.what());next.writeState(followup,false,"failed");throw;}
                                        }catch(const std::exception& e){ebon::console::logf("error","network recapture failed: %s",e.what());}
                                    }
                                    Sleep(10);
                                }
                            }
                            return 0;
                        }
                        ebon::console::logf("warn","metadata is not ready or layout validation failed: objects=%zu types=%zu properties=%zu; retrying",
                                            reflection.objects.size(),reflection.types.size(),reflection.propertyCount);
                        for(std::size_t sample=0;sample<std::min<std::size_t>(5,reflection.invalidObjectSamples.size());++sample)
                            ebon::console::log("debug",reflection.invalidObjectSamples[sample]);
                        reflection.write(outputPath,false);
                    }
                }
                logErrors();
                reflection.writeState(outputPath, false, "waiting");
                const auto now = GetTickCount64();
                if (!sdkLiveCapture&&now >= deadline) break;
                if(sdkLiveCapture)reflection.checkDeadline();
                sleepResponsive(sdkLiveCapture?250:(DWORD)std::min<ULONGLONG>(1000, deadline - now));
            }
            if(!sdkLiveCapture)reflection.errors.push_back("timed out waiting for validated engine reflection; check layout and candidate diagnostics");
        } catch (const ebon::CaptureCancelled& e) {
            reflection.errors.push_back(e.what());
            if(sdkLiveCapture){
                reflection.writeState(outputPath,false,"cancelled");
                const auto statePath=outputPath/"dump_state.json";
                auto diagnostic=outputPath/("dump_state.cancelled_"+std::to_string(sdkRuns)+".json");
                if(!CopyFileW(statePath.c_str(),diagnostic.c_str(),TRUE)){
                    ebon::console::logf("warn","cannot preserve cancelled F6 capture state; Win32=%lu",GetLastError());
                    diagnostic=statePath;
                }
                finishSdk(outputPath,false);
                publishSdkLive(outputPath,"stopped",outputPath,sdkLiveRuns,false,logViewerPid);
                ebon::console::logf("info","F6 SDK capture stopped by the next F6 press; diagnostics=%s",diagnostic.u8string().c_str());
                continue;
            }
        } catch (const std::exception& e) {
            reflection.errors.push_back(e.what());
        }
        logErrors();
        if(!reflection.objects.empty())reflection.write(outputPath,false);
        else reflection.writeState(outputPath,false,"failed");
        ebon::console::log("error", "capture failed; diagnostics saved to dump_state.json");
        if(sdkLiveCapture)publishSdkLive(outputPath,"failed",outputPath,sdkLiveRuns,false,logViewerPid);
        if(sdkHotkey){
            const auto diagnostic=outputPath/("dump_state.failed_"+std::to_string(sdkRuns)+".json");
            CopyFileW((outputPath/"dump_state.json").c_str(),diagnostic.c_str(),TRUE);
            finishSdk(outputPath,false);
            ebon::console::log("warn","SDK capture failed; diagnostics retained. Press F5 again to retry in this session.");
            continue;
        }
        if(sampleRequested)ebon::console::log("error","[F8] status=reflection_capture_failed | 反射采集失败，F8 不可用；请查看 dump_state.json。");
        return 2;
        }
    } catch (const std::exception& e) {
        ebon::console::logf("error", "capture failed: %s", e.what());
        if(sampleRequested)ebon::console::logf("error","[F8] status=error | 采集线程异常退出，F8 不可用：%s",e.what());
        if (outputReserved) {
            try {
                ebon::save(outputPath / "dump_state.json",
                           "{\"format\":\"EbonReflection-v1\",\"status\":\"failed\",\"success\":false,\"errors\":[" +
                           ebon::quote(e.what()) + "]}\n");
            } catch (...) {}
        }
        return 1;
    } catch (...) {
        ebon::console::log("error", "unexpected worker exception");
        if(sampleRequested)ebon::console::log("error","[F8] status=error | 采集线程异常退出，F8 不可用。");
        return 1;
    }
}

extern "C" __declspec(dllexport) int EbonDumpW(const wchar_t* configPath,const wchar_t* outputPath){if(!configPath||!outputPath)return 2;try{validateOutput(configPath,outputPath);}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 2;}return dump(GetCurrentProcessId(),configPath,outputPath);}

BOOL WINAPI DllMain(HINSTANCE instance,DWORD reason,LPVOID){
    if(reason==DLL_PROCESS_ATTACH){
        selfModule=instance;
        DisableThreadLibraryCalls(instance);
        HANDLE th=CreateThread(nullptr,0,injectedWorker,instance,0,nullptr);
        if(th)CloseHandle(th);
        else OutputDebugStringA("[ebon_dumper] failed to start injected worker thread\n");
    }
    return TRUE;
}
#else
int wmain(int argc,wchar_t** argv) {
    bool allowNonElevated = false;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--help" || a == L"-h") {
            std::cout << "EbonDumper --pid <PID> --profile <profile.ini> --out <new-output-directory> [--no-elevate] [--network-version-only]\n"
                      << "Read-only process reflection capture; auto-elevates with UAC runas if not administrator.\n";
            return 0;
        }
        if (a == L"--no-elevate") {
            allowNonElevated = true;
        }
    }
    if (!ebon::isElevated() && !allowNonElevated) {
        std::cout << "[ebon_dumper] not elevated: auto-elevating via UAC runas...\n";
        if (ebon::relaunchSelfElevated()) return 0;
        std::cerr << "[ebon_dumper] ERROR: UAC elevation required and was refused.\n";
        return 5;
    }
    ebon::enableDebugPrivilege();

    DWORD pid=0;std::filesystem::path profile,out;bool versionOnly=false;
    try {for(int i=1;i<argc;++i){std::wstring arg=argv[i];if(arg==L"--no-elevate")continue;if(arg==L"--network-version-only"){versionOnly=true;continue;}if(i+1>=argc)throw std::runtime_error("missing argument value");std::wstring value=argv[++i];if(arg==L"--pid"){std::size_t used=0;auto p=std::stoull(value,&used,0);if(used!=value.size()||!p||p>MAXDWORD)throw std::runtime_error("invalid PID");pid=(DWORD)p;}else if(arg==L"--profile")profile=value;else if(arg==L"--out")out=value;else throw std::runtime_error("unknown argument: "+ebon::utf8(arg));}
        if(!pid||profile.empty()||out.empty())throw std::runtime_error("required: --pid <PID> --profile <profile.ini> --out <directory>");
        validateOutput(profile,out);return versionOnly?dumpNetworkVersion(pid,profile,out):dump(pid,profile,out);
    }catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 2;}
}
#endif
