#pragma once
#include "../common/ebon_common.hpp"
#include <limits>
#include <optional>
#include <unordered_set>
#include "ebon_network_runtime.hpp"
#include "ebon_code_evidence.hpp"

namespace ebon {
class CaptureCancelled final : public std::runtime_error {
public:
    CaptureCancelled():std::runtime_error("reflection capture cancelled by F6"){}
};
class FunctionLayoutError final : public std::runtime_error {
public:
    explicit FunctionLayoutError(const std::string& reason):std::runtime_error(reason){}
};

struct ProcessEventBinding {
    int index=-1;std::uint64_t rva=0,playerRva=0,actorRva=0;
    bool verified=false;std::string status="not_discovered";
    void apply(Config& config)const{
        config.values["process_event_verified"]=verified?"1":"0";
        config.values["process_event_status"]=status;
        config.values["process_event_vtable_index"]=std::to_string(verified?index:-1);
        config.values["process_event_rva"]=hex(verified?rva:0);
        config.values["process_event_playerstate_rva"]=hex(verified?playerRva:0);
    }
    std::string json()const{return "\"process_event_verified\":"+std::string(verified?"true":"false")+
        ",\"process_event_status\":"+quote(status)+",\"process_event_vtable_index\":"+std::to_string(verified?index:-1)+
        ",\"process_event_rva\":"+(verified?quote(hex(rva)):"null")+
        ",\"process_event_playerstate_rva\":"+(playerRva?quote(hex(playerRva)):"null")+
        ",\"process_event_actor_rva\":"+(actorRva?quote(hex(actorRva)):"null");}
};
// Conservative instruction lengths for the scalar/SSE instructions accepted by
// the semantic probe. Unknown encodings stop discovery instead of scanning
// immediates or displacement bytes as if they were instructions.
inline std::size_t probeInstructionLength(const unsigned char* code,std::size_t size){
    std::size_t i=0;bool word=false,rexW=false;
    while(i<size){const auto p=code[i];
        if(p==0x66){word=true;++i;}else if(p==0xf2||p==0xf3||p==0x2e||p==0x3e||p==0x64||p==0x65)++i;
        else if(p>=0x40&&p<=0x4f){rexW=(p&8)!=0;++i;}else break;
    }
    if(i>=size||i>=15)return 0;
    const auto opcode=code[i++];bool modrm=false;std::size_t immediate=0;
    if((opcode>=0x50&&opcode<=0x5f)||opcode==0x90||opcode==0xc3||opcode==0xcc){}
    else if(opcode==0xe8||opcode==0xe9)immediate=4;
    else if(opcode==0xeb||(opcode>=0x70&&opcode<=0x7f)||opcode==0x6a)immediate=1;
    else if(opcode==0x68)immediate=word?2:4;
    else if(opcode==0xc2)immediate=2;
    else if(opcode>=0xb8&&opcode<=0xbf)immediate=rexW?8:word?2:4;
    else if(opcode>=0xb0&&opcode<=0xb7)immediate=1;
    else if(opcode==0x0f){
        if(i>=size)return 0;const auto second=code[i++];
        if(second>=0x80&&second<=0x8f)immediate=4;
        else if((second>=0x40&&second<=0x4f)||(second>=0x90&&second<=0x9f)||
            second==0xb6||second==0xb7||second==0xbe||second==0xbf||second==0xaf||second==0x1f||
            second==0x10||second==0x11||second==0x28||second==0x29||second==0x57||second==0x58||second==0x59||
            second==0x6f||second==0x7f||second==0xef)modrm=true;else return 0;
    }else if((opcode<=0x3b&&(opcode&7)<=3)||opcode==0x63||opcode==0x69||opcode==0x6b||
        (opcode>=0x80&&opcode<=0x8f)||opcode==0xc0||opcode==0xc1||opcode==0xc6||opcode==0xc7||
        (opcode>=0xd0&&opcode<=0xd3)||opcode==0xf6||opcode==0xf7||opcode==0xfe||opcode==0xff){
        modrm=true;
        if(opcode==0x69||opcode==0x81||opcode==0xc7)immediate=word?2:4;
        if(opcode==0x6b||opcode==0x80||opcode==0x82||opcode==0x83||opcode==0xc0||opcode==0xc1||opcode==0xc6)immediate=1;
    }else if(opcode==0xa8||opcode==0x3c||opcode==0x04||opcode==0x0c||opcode==0x14||opcode==0x1c||opcode==0x24||opcode==0x2c||opcode==0x34)immediate=1;
    else if(opcode==0xa9||opcode==0x3d||opcode==0x05||opcode==0x0d||opcode==0x15||opcode==0x1d||opcode==0x25||opcode==0x2d||opcode==0x35)immediate=word?2:4;
    else return 0;
    if(modrm){
        if(i>=size)return 0;const auto m=code[i++];const auto mode=m>>6,reg=(m>>3)&7,rm=m&7;
        if((opcode==0xf6||opcode==0xf7)&&reg<=1)immediate=opcode==0xf6?1:word?2:4;
        if(mode!=3){
            if(rm==4){if(i>=size)return 0;const auto sib=code[i++];if(mode==0&&(sib&7)==5)i+=4;}
            if(mode==0&&rm==5)i+=4;
            if(mode==1)i+=1;if(mode==2)i+=4;
        }
    }
    i+=immediate;return i<=size&&i<=15?i:0;
}
inline bool processEventSemantics(const MemoryReader& memory,const Module& module,std::uint64_t address,
                                  std::int64_t flagsOffset,std::int64_t parmsOffset){
    if(flagsOffset<0||parmsOffset<0||!moduleSectionContains(memory,module,address,32,true)||!memory.executable(address))return false;
    const auto size=(std::size_t)std::min<std::uint64_t>(0x400,module.size-(address-module.base));
    std::vector<unsigned char> bytes(size);if(size<32||!memory.copyUncached(address,bytes.data(),size))return false;
    bool flags=false,parms=false,alias=false;
    for(std::size_t i=0;i+10<=size;){
        const auto* b=bytes.data()+i;const auto length=probeInstructionLength(b,size-i);
        if(!length)break;
        std::int32_t displacement=0;std::uint32_t mask=0;
        if(i<0xa0&&length==10&&b[0]==0xf7&&b[1]==0x82){std::memcpy(&displacement,b+2,4);std::memcpy(&mask,b+6,4);
            if(displacement==flagsOffset&&mask==0x400)flags=true;}
        if(length==7&&b[0]==0x0f&&b[1]==0xb7&&(b[2]&0xc7)==0x87){std::memcpy(&displacement,b+3,4);if(displacement==parmsOffset)parms=true;}
        if(i<0x80&&length==3&&b[0]==0x4d&&b[1]==0x8b&&b[2]==0xf0)alias=true;
        if(flags&&parms&&alias)return true;
        if(b[0]==0xc3||b[0]==0xc2||b[0]==0xcc)break;
        i+=length;
    }
    return flags&&parms&&alias;
}
inline ProcessEventBinding discoverProcessEvent(const MemoryReader& memory,const Module& module,
    const std::vector<CodeEvidenceVtable>& tables,std::int64_t flagsOffset,std::int64_t parmsOffset){
    ProcessEventBinding result;const CodeEvidenceVtable* root=nullptr;
    for(const auto& table:tables)if(table.objectPath=="/Script/CoreUObject.Default__Object")root=&table;
    if(!root){result.status="root_cdo_not_observed";return result;}
    std::vector<unsigned> matches;
    for(unsigned slot=40;slot<=120&&slot<root->entries.size();++slot)
        if(processEventSemantics(memory,module,root->entries[slot],flagsOffset,parmsOffset))matches.push_back(slot);
    if(matches.size()!=1){result.status=matches.empty()?"semantics_not_found":"ambiguous_semantics";return result;}
    result.index=(int)matches.front();result.rva=root->entries[result.index]-module.base;
    for(const auto& table:tables){
        const bool player=table.objectPath=="/Script/HTGame.Default__HTPlayerState";
        const bool actor=table.objectPath=="/Script/Engine.Default__Actor";
        if(!player&&!actor)continue;
        if((std::size_t)result.index>=table.entries.size()){result.status="derived_slot_missing";return result;}
        const auto target=table.entries[result.index];
        if(target<module.base||target-module.base>=module.size||!memory.executable(target)){
            result.status="derived_slot_not_executable";return result;
        }
        std::uint64_t live=0;if(!memory.getUncached(table.vtableAddress+result.index*8,live)||live!=target){result.status="derived_slot_changed";return result;}
        (player?result.playerRva:result.actorRva)=target-module.base;
    }
    for(const auto rva:{result.playerRva,result.actorRva})if(rva&&rva!=result.rva){
        const auto target=module.base+rva;bool delegates=false;
        if(!moduleSectionContains(memory,module,target,32,true)){result.status="derived_not_in_executable_section";return result;}
        std::array<unsigned char,1024> bytes{};
        if(memory.copyUncached(target,bytes.data(),bytes.size()))for(std::size_t i=0;i+5<=bytes.size();){
            const auto length=probeInstructionLength(bytes.data()+i,bytes.size()-i);if(!length)break;
            if((bytes[i]==0xe8||bytes[i]==0xe9)&&length==5){std::int32_t delta=0;std::memcpy(&delta,bytes.data()+i+1,4);
                if(target+i+5+delta==module.base+result.rva){delegates=true;break;}}
            if(bytes[i]==0xc3||bytes[i]==0xc2||bytes[i]==0xcc)break;i+=length;
        }
        if(!delegates&&!processEventSemantics(memory,module,target,flagsOffset,parmsOffset)){
            result.status="derived_semantics_unverified";return result;
        }
    }
    std::uint64_t live=0;if(!memory.getUncached(root->vtableAddress+result.index*8,live)||live!=root->entries[result.index]){
        result.status="root_slot_changed";return result;}
    result.verified=true;result.status="unique_semantics_and_live_vtables_verified";return result;
}

struct Layout {
    std::int64_t poolBlocks=16,poolBlock=8,poolCursor=12,nameShift=6,nameWide=1,nameHeader=2,nameStride=2,nameBits=16;
    std::int64_t chunks=16,numElements=36,maxElements=32,numChunks=44,maxChunks=40,itemStride=24,itemObject=0,elementsPerChunk=65536;
    std::int64_t itemFlags=8,itemSerial=16;
    std::int64_t objIndex=12,objClass=16,objName=24,objOuter=32,objFlags=8,nameNumber=4;
    std::int64_t structSuper=64,structSize=88,structFields=80,fieldClass=8,fieldNext=32,fieldName=40,fieldClassName=0;
    std::int64_t structAlignment=92,structAlignmentWidth=2;
    std::int64_t propArray=56,propElement=60,propFlags=64,propOffset=76,propTarget=-1,boolMask=-1;
    std::int64_t functionFlags=176,functionParmsSize=182,functionNative=216,enumNames=64,enumStride=16;
    std::int64_t functionRpcId=-1,functionRpcResponseId=-1,propertyRepIndex=-1,propertyRepCondition=-1,propertyRepNotify=-1;
    std::int64_t maxObjects=2000000,maxFields=4096,maxNameLength=1023,maxTypeSize=16777216,scanMb=512;
    bool unboundedCapture=false;
    explicit Layout(const Config& c) {
        unboundedCapture=c.number("sdk_unbounded_capture",0)!=0;
#define EBON_LAYOUT(member,key) member=c.number(key,member)
        EBON_LAYOUT(poolBlocks,"name_pool_blocks_offset");EBON_LAYOUT(poolBlock,"name_pool_current_block_offset");EBON_LAYOUT(poolCursor,"name_pool_current_byte_cursor_offset");
        EBON_LAYOUT(nameShift,"name_entry_length_shift");EBON_LAYOUT(nameWide,"name_entry_wide_mask");EBON_LAYOUT(nameHeader,"name_entry_header_size");EBON_LAYOUT(nameStride,"name_entry_stride");EBON_LAYOUT(nameBits,"name_block_bits");
        EBON_LAYOUT(chunks,"object_array_chunks_offset");EBON_LAYOUT(numElements,"object_array_num_elements_offset");EBON_LAYOUT(maxElements,"object_array_max_elements_offset");EBON_LAYOUT(numChunks,"object_array_num_chunks_offset");EBON_LAYOUT(maxChunks,"object_array_max_chunks_offset");
        EBON_LAYOUT(itemStride,"object_item_stride");EBON_LAYOUT(itemObject,"object_item_object_offset");EBON_LAYOUT(elementsPerChunk,"object_array_elements_per_chunk");
        EBON_LAYOUT(itemFlags,"object_item_flags_offset");EBON_LAYOUT(itemSerial,"object_item_serial_offset");
        EBON_LAYOUT(objIndex,"object_index_offset");EBON_LAYOUT(objClass,"object_class_offset");EBON_LAYOUT(objName,"object_name_offset");EBON_LAYOUT(objOuter,"object_outer_offset");EBON_LAYOUT(nameNumber,"fname_number_offset");
        EBON_LAYOUT(objFlags,"object_flags_offset");
        EBON_LAYOUT(structSuper,"struct_super_offset");EBON_LAYOUT(structSize,"struct_size_offset");EBON_LAYOUT(structFields,"struct_child_properties_offset");EBON_LAYOUT(fieldClass,"field_class_offset");EBON_LAYOUT(fieldNext,"field_next_offset");EBON_LAYOUT(fieldName,"field_name_offset");EBON_LAYOUT(fieldClassName,"field_class_name_offset");
        EBON_LAYOUT(structAlignment,"struct_alignment_offset");EBON_LAYOUT(structAlignmentWidth,"struct_alignment_width");
        EBON_LAYOUT(propArray,"property_array_dim_offset");EBON_LAYOUT(propElement,"property_element_size_offset");EBON_LAYOUT(propFlags,"property_flags_offset");EBON_LAYOUT(propOffset,"property_offset_offset");EBON_LAYOUT(propTarget,"property_target_offset");EBON_LAYOUT(boolMask,"bool_field_mask_offset");
        EBON_LAYOUT(functionFlags,"function_flags_offset");EBON_LAYOUT(functionParmsSize,"function_params_size_offset");EBON_LAYOUT(functionNative,"function_native_offset");EBON_LAYOUT(enumNames,"enum_names_offset");EBON_LAYOUT(enumStride,"enum_item_stride");
        EBON_LAYOUT(functionRpcId,"function_rpc_id_offset");EBON_LAYOUT(functionRpcResponseId,"function_rpc_response_id_offset");
        EBON_LAYOUT(propertyRepIndex,"property_rep_index_offset");EBON_LAYOUT(propertyRepCondition,"property_rep_condition_offset");EBON_LAYOUT(propertyRepNotify,"property_rep_notify_offset");
        EBON_LAYOUT(maxObjects,"max_objects");EBON_LAYOUT(maxFields,"max_fields_per_type");EBON_LAYOUT(maxNameLength,"max_name_length");EBON_LAYOUT(maxTypeSize,"max_type_size");EBON_LAYOUT(scanMb,"auto_scan_max_mb");
#undef EBON_LAYOUT
        const std::int64_t mandatory[]={poolBlocks,poolBlock,poolCursor,objIndex,objClass,objName,objOuter,chunks,numElements,maxElements,numChunks,maxChunks,itemObject,structSuper,structSize,structFields,fieldClass,fieldNext,fieldName,fieldClassName,propArray,propElement,propFlags,propOffset,enumNames};
        for(auto n:mandatory)if(n<0||n>4096)throw std::runtime_error("layout offset outside supported 0..4096");
        if(structAlignment<0||structAlignment>4096||(structAlignmentWidth!=2&&structAlignmentWidth!=4))throw std::runtime_error("invalid struct alignment layout");
        if(itemFlags<0||itemSerial<0||itemFlags+4>itemStride||itemSerial+4>itemStride||itemObject+8>itemStride)throw std::runtime_error("object item identity exceeds stride");
        for(auto n:{objFlags,functionRpcId,functionRpcResponseId,propertyRepIndex,propertyRepCondition,propertyRepNotify})
            if(n< -1||n>4096)throw std::runtime_error("network layout offset outside supported -1..4096");
        for(auto n:{functionFlags,functionParmsSize,functionNative})
            if(n< -1||n>4096)throw std::runtime_error("function layout offset outside supported -1..4096");
        const auto maxObjectLimit=unboundedCapture?std::numeric_limits<std::int32_t>::max():10000000;
        const auto maxFieldLimit=unboundedCapture?std::numeric_limits<std::int64_t>::max():65536;
        const auto maxScanLimit=unboundedCapture?std::numeric_limits<std::int64_t>::max()/(1024*1024):4096;
        if(nameShift<0||nameShift>15||nameHeader<2||nameHeader>16||nameStride<1||nameStride>8||nameBits<12||nameBits>20||nameNumber<4||nameNumber>12||itemStride<8||itemStride>128||elementsPerChunk<256||elementsPerChunk>1048576||maxObjects<1||maxObjects>maxObjectLimit||maxFields<1||maxFields>maxFieldLimit||maxNameLength<4||maxNameLength>4096||maxTypeSize<1||maxTypeSize>268435456||scanMb<1||scanMb>maxScanLimit||enumStride<16||enumStride>64)throw std::runtime_error("layout bounds invalid");
    }
};
struct Object {std::int32_t index=0;std::uint64_t address=0,klass=0;std::string name,className,path;};
struct Property {
    std::string name,type,target,role;
    std::string detail="{}";
    std::string headerEvidence;
    std::vector<NetworkRuntimeField> innerFields;
    std::uint64_t address=0,flags=0;
    std::int32_t offset=-1,element=-1,array=-1;
    std::optional<unsigned> boolMask;
    std::optional<std::uint16_t> repIndex;
    std::optional<std::uint8_t> repCondition;
    std::string repNotify;
};
struct Type {
    std::string kind,name,path,super;
    std::uint64_t address=0;
    std::optional<std::int32_t> size;
    std::optional<std::uint16_t> parameterSize;
    std::optional<std::uint32_t> alignment;
    std::string headerEvidence;
    std::optional<std::uint64_t> flags,nativeRva;
    std::optional<std::uint16_t> rpcId,rpcResponseId;
    std::vector<Property> fields;
    std::vector<std::pair<std::string,std::int64_t>> enumValues;
    bool complete=true;
};
class Reflection {
    const MemoryReader& mem_;
    mutable const MemoryReader* reader_=&mem_;
    const Config& config_;Module module_;Layout l_;
    std::uint64_t pool_=0,objects_=0,chunkTable_=0;std::int32_t count_=0,block_=0,cursor_=0;
    bool layoutVerified_=false,propertyLayoutVerified_=false;
    bool propertyLayoutInferred_=false;
    bool functionLayoutVerified_=false,functionLayoutInferred_=false;
    std::size_t functionObjectCount_=0,functionLayoutSamples_=0;
    std::string functionLayoutFailure_;
    std::vector<std::string> functionLayoutEvidence_;
    ULONGLONG deadline_=0;
    std::function<bool()> cancellationCheck_;
    mutable std::string lastArrayFailure_;
    mutable std::map<std::uint32_t,std::string> names_;
    mutable std::uint64_t poolBoundsAddr_=0;
    mutable std::uint32_t poolInitialBlock_=0,poolInitialCursor_=0,poolCurrent_=0,poolCursor_=0;
    mutable bool poolBoundsLoaded_=false;
    std::map<std::uint64_t,Object> objectMap_;
    struct ReaderScope {
        const MemoryReader*& slot_;
        const MemoryReader* previous_;
        ReaderScope(const MemoryReader*& slot,const MemoryReader* next):slot_(slot),previous_(slot){slot_=next;}
        ~ReaderScope(){slot_=previous_;}
        ReaderScope(const ReaderScope&)=delete;ReaderScope& operator=(const ReaderScope&)=delete;
    };
    void resetPoolBounds()const {
        poolBoundsAddr_=0;poolInitialBlock_=poolInitialCursor_=poolCurrent_=poolCursor_=0;poolBoundsLoaded_=false;
    }
    bool readAlignment(std::uint64_t address,std::uint32_t& alignment)const {
        bool ok=false;
        if(l_.structAlignmentWidth==2){std::uint16_t value=0;ok=read(address,l_.structAlignment,value);alignment=value;}
        else ok=read(address,l_.structAlignment,alignment);
        return ok&&alignment&&alignment<=64&&(alignment&(alignment-1))==0;
    }
    static std::int32_t alignedStructSize(std::int32_t reflected,std::uint32_t alignment) {
        if(reflected<=0||!alignment)return reflected;
        const auto aligned=((std::int64_t)reflected+alignment-1)&~((std::int64_t)alignment-1);
        return aligned<=std::numeric_limits<std::int32_t>::max()?(std::int32_t)aligned:reflected;
    }
public:
    // Called between bounded batches, including while a single discovery pass runs.
    std::function<void(const char*,std::uint64_t,std::uint64_t)> onProgress;
    // Optional observer setup after types/objects exist and before network scan.
    std::function<void()> beforeNetworkCollect;
    std::string progressPhase="initializing";
    std::uint64_t progressDone=0,progressTotal=0;
    void report(const char* phase,std::uint64_t done,std::uint64_t total){progressPhase=phase;progressDone=done;progressTotal=total;if(onProgress)onProgress(phase,done,total);}
    void setDeadline(ULONGLONG deadline){deadline_=deadline;}
    void setCancellationCheck(std::function<bool()> check){cancellationCheck_=std::move(check);}
    void checkCancelled()const {if(cancellationCheck_&&cancellationCheck_())throw CaptureCancelled();}
    void checkDeadline()const {checkCancelled();if(deadline_&&GetTickCount64()>=deadline_)throw std::runtime_error("reflection deadline exceeded");}
    std::vector<Object> objects;std::vector<Type> types;std::vector<std::string> errors,unresolved,optionalUnresolved;
    std::string moduleSha256;
    std::vector<std::uint64_t> poolCandidates,arrayCandidates;
    std::vector<std::string> invalidObjectSamples,fieldLayoutProbes;
    std::vector<std::string> excludedTypes;
    ProcessEventBinding processEvent;
    std::vector<std::string> runtimeVtables;
    std::vector<CodeEvidenceVtable> runtimeVtableRecords;
    CodeEvidenceReport codeEvidence;
    std::vector<std::string> classNetworkTables;
    std::vector<std::string> networkCacheCandidates;
    NetworkRuntimeResult runtimeNetwork;
    std::optional<NetworkScanProgress> networkScanProgress;
    std::size_t rpcCount=0,replicatedPropertyCount=0;
    std::size_t nullSlots=0,invalidObjects=0,propertyCount=0;
    explicit Reflection(const MemoryReader& m,const Config& c,Module module):mem_(m),config_(c),module_(std::move(module)),l_(c){}
    const Layout& layout()const{return l_;}
    bool functionLayoutVerified()const{return functionLayoutVerified_;}
    std::uint64_t poolAddress()const{return pool_;}std::uint64_t objectArrayAddress()const{return objects_;}
    std::int32_t objectCount()const{return count_;}
    bool resourceInventoryUsable(std::size_t minObjects=1000,std::size_t minTypes=1000,
                                 std::size_t minProperties=1000)const {
        return layoutVerified_&&propertyLayoutVerified_&&objects.size()>=minObjects&&
               types.size()>=minTypes&&propertyCount>=minProperties;
    }
    template<class T> bool read(std::uint64_t a,std::int64_t off,T& value)const{return off>=0&&a+(std::uint64_t)off>=a&&reader_->get(a+(std::uint64_t)off,value);}
    bool ptr(std::uint64_t p)const {std::uint64_t first=0;return p>=0x10000&&!(p&7)&&reader_->get(p,first);}
    bool plausible(const std::string& s)const {if(s.empty()||s.size()>16384)return false;for(unsigned char c:s)if(c<32||c==127)return false;return true;}
    std::string entry(std::uint64_t pool,std::uint32_t id)const {
        const auto index=id>>l_.nameBits,mask=(1u<<l_.nameBits)-1;
        if(pool!=poolBoundsAddr_){resetPoolBounds();poolBoundsAddr_=pool;}
        if(!poolBoundsLoaded_){
            if(!mem_.getUncached(pool+l_.poolBlock,poolInitialBlock_)||
               !mem_.getUncached(pool+l_.poolCursor,poolInitialCursor_)||
               poolInitialBlock_>=8192)return {};
            poolCurrent_=poolInitialBlock_;
            poolCursor_=poolInitialCursor_;
            poolBoundsLoaded_=true;
        }
        const std::uint64_t offset=(id&mask)*l_.nameStride;
        const auto minEnd=offset+l_.nameHeader;
        if(index>poolCurrent_||(index==poolCurrent_&&minEnd>poolCursor_)){
            std::uint32_t freshBlock=0,freshCursor=0;
            if(!mem_.getUncached(pool+l_.poolBlock,freshBlock)||
               !mem_.getUncached(pool+l_.poolCursor,freshCursor)||
               freshBlock>=8192)return {};
            poolCurrent_=freshBlock;
            poolCursor_=freshCursor;
        }
        if(index>poolCurrent_)return {};
        std::uint64_t block=0,first=0;
        const bool tailBlock=index>=poolInitialBlock_;
        const bool blockRead=tailBlock
            ?mem_.getUncached(pool+l_.poolBlocks+index*8,block)
            :mem_.get(pool+l_.poolBlocks+index*8,block);
        if(!blockRead||block<0x10000||(block&7)||
           !(tailBlock?mem_.getUncached(block,first):mem_.get(block,first)))return {};
        const auto readEntry=[&](std::uint64_t at,void* out,std::size_t size,bool uncached){
            return uncached?mem_.copyUncached(at,out,size):mem_.copy(at,out,size);
        };
        const bool tailHeader=index>poolInitialBlock_||(index==poolInitialBlock_&&minEnd>poolInitialCursor_);
        std::uint16_t h=0;
        if(!readEntry(block+offset,&h,sizeof(h),tailHeader))return {};
        auto len=h>>l_.nameShift;bool isWide=(h&l_.nameWide)!=0;
        if(len<1||len>l_.maxNameLength)return {};
        std::size_t bytes=(std::size_t)len*(isWide?2:1);
        auto end=offset+l_.nameHeader+bytes;
        if(end>((std::uint64_t)1<<l_.nameBits)*l_.nameStride)return {};
        if(index==poolCurrent_&&end>poolCursor_){
            std::uint32_t freshBlock=0,freshCursor=0;
            if(!mem_.getUncached(pool+l_.poolBlock,freshBlock)||
               !mem_.getUncached(pool+l_.poolCursor,freshCursor)||
               freshBlock>=8192)return {};
            poolCurrent_=freshBlock;
            poolCursor_=freshCursor;
            if(index>poolCurrent_||(index==poolCurrent_&&end>poolCursor_))return {};
        }
        const bool tailPayload=index>poolInitialBlock_||(index==poolInitialBlock_&&end>poolInitialCursor_);
        if(isWide){
            std::wstring w(len,L'\0');
            if(!readEntry(block+offset+l_.nameHeader,w.data(),bytes,tailPayload))return {};
            try {auto s=utf8(w);return plausible(s)?s:std::string();}catch(...){return {};}
        }
        std::string s(len,'\0');
        if(!readEntry(block+offset+l_.nameHeader,s.data(),bytes,tailPayload)||!plausible(s))return {};
        try{wide(s);}catch(...){return {};}return s;
    }
    bool validatePool(std::uint64_t p)const {
        if(entry(p,0)!="None")return false;std::uint64_t block=0;if(!read(p,l_.poolBlocks,block))return false;
        std::uint64_t at=0;int valid=0;std::set<std::string> distinct;
        for(int n=0;n<12;++n){std::uint16_t h=0;if(!mem_.get(block+at,h))return false;auto len=h>>l_.nameShift;if(!len||len>l_.maxNameLength)return false;auto text=entry(p,(std::uint32_t)(at/l_.nameStride));if(text.empty())return false;distinct.insert(text);++valid;at+=l_.nameHeader+len*((h&l_.nameWide)?2:1);at=(at+l_.nameStride-1)/l_.nameStride*l_.nameStride;}
        return valid==12&&distinct.size()>=10;
    }
    std::string resolveName(std::uint32_t id,std::uint32_t number)const {
        auto it=names_.find(id);std::string s;if(it!=names_.end())s=it->second;else{s=entry(pool_,id);if(!s.empty())names_[id]=s;}
        if(!s.empty()&&number)s+="_"+std::to_string(number-1);return s;
    }
    std::string name(std::uint64_t a,std::int64_t off)const {
        // FName instance numbers near INT32_MAX are used by valid engine objects.
        // An arbitrary decimal cap discarded these objects and their descendants.
        std::uint32_t id=0,number=0;if(!read(a,off,id)||!read(a,off+l_.nameNumber,number))return {};
        return resolveName(id,number);
    }
    std::string nameDiagnostic(std::uint64_t address)const {
        std::uint32_t id=0,number=0,current=0,cursor=0;
        read(address,l_.objName,id);read(address,l_.objName+l_.nameNumber,number);
        mem_.getUncached(pool_+l_.poolBlock,current);mem_.getUncached(pool_+l_.poolCursor,cursor);
        std::uint64_t block=0;
        mem_.getUncached(pool_+l_.poolBlocks+(id>>l_.nameBits)*8,block);
        const auto entryAddress=block+(id&((1u<<l_.nameBits)-1))*l_.nameStride;
        std::array<unsigned char,32> bytes{};
        const bool readable=mem_.copyUncached(entryAddress,bytes.data(),bytes.size());
        std::ostringstream result;
        result<<" id="<<hex(id)<<" number="<<number<<" pool_block="<<current<<" cursor="<<cursor
              <<" entry="<<hex(entryAddress)<<" bytes=";
        if(readable)for(auto byte:bytes)result<<std::hex<<std::setw(2)<<std::setfill('0')<<(unsigned)byte;
        else result<<"unreadable";
        return result.str();
    }
    bool objectBasic(std::uint64_t p)const {
        if(!ptr(p))return false;std::uint64_t v=0,klass=0;std::int32_t idx=-1;
        return reader_->get(p,v)&&mem_.executable(v==0?0:([&](){std::uint64_t fn=0;return mem_.get(v,fn)?fn:0;})())&&read(p,l_.objClass,klass)&&ptr(klass)&&read(p,l_.objIndex,idx)&&idx>=0&&idx<l_.maxObjects&&plausible(name(p,l_.objName));
    }
    bool arrayHeader(std::uint64_t p,std::uint64_t& table,std::int32_t& n)const {
        std::int32_t max=0,nc=0,mc=0;
        if(!read(p,l_.chunks,table)||!ptr(table)||!read(p,l_.numElements,n)||!read(p,l_.maxElements,max)||!read(p,l_.numChunks,nc)||!read(p,l_.maxChunks,mc))return false;
        if(n<3||n>l_.maxObjects||max<n||(!l_.unboundedCapture&&max>100000000)||nc<1||nc>mc||(!l_.unboundedCapture&&mc>16384)||(std::int64_t)nc*l_.elementsPerChunk<n||(std::int64_t)(nc-1)*l_.elementsPerChunk>=n)return false;
        std::uint64_t first=0,last=0;return reader_->get(table,first)&&ptr(first)&&reader_->get(table+(nc-1)*8,last)&&ptr(last);
    }
    std::uint64_t objectAt(std::uint64_t table,std::int32_t i)const {
        std::uint64_t chunk=0,obj=0;if(i<0||!reader_->get(table+(i/l_.elementsPerChunk)*8,chunk)||!ptr(chunk)||!read(chunk,(i%l_.elementsPerChunk)*l_.itemStride+l_.itemObject,obj))return 0;return obj;
    }
    bool validateArray(std::uint64_t p)const {
        lastArrayFailure_.clear();std::uint64_t table=0;std::int32_t n=0;if(!arrayHeader(p,table,n)){lastArrayFailure_="invalid chunk/count header";return false;}int seen=0,valid=0,classMeta=0;
        for(int i=0;i<std::min(n,1024);++i){auto obj=objectAt(table,i);if(!obj)continue;++seen;if(!objectBasic(obj))continue;std::int32_t index=-1;std::uint64_t cls=0,meta=0;if(!read(obj,l_.objIndex,index)||index!=i||!read(obj,l_.objClass,cls))continue;++valid;if(read(cls,l_.objClass,meta)&&name(meta,l_.objName)=="Class")++classMeta;if(seen>=64)break;}
        if(seen<3||valid<3||valid*100/seen<80||classMeta*100/valid<80){lastArrayFailure_="samples="+std::to_string(seen)+", valid="+std::to_string(valid)+", Class-meta="+std::to_string(classMeta);return false;}return true;
    }
    void scan(bool forPool) {
        checkDeadline();
        auto all=mem_.regions(module_);
        const std::uint64_t limit=(std::uint64_t)l_.scanMb*1024*1024;
        const char* phase=forPool?"name_pool_scan":"object_array_scan";
        const auto headerBytes=(std::size_t)(forPool?
            std::max({l_.poolBlocks+8,l_.poolBlock+4,l_.poolCursor+4}):
            std::max({l_.chunks+8,l_.numElements+4,l_.maxElements+4,l_.numChunks+4,l_.maxChunks+4}));
        std::uint64_t total=0,scanned=0,failedReads=0;
        std::map<std::uint64_t,bool> firstBlocks;
        for(const auto& r:all)if(!r.executable&&r.writable)total+=r.size;
        const auto progress=[&](){report(phase,scanned,total);};
        progress();
        for(const auto& region:all){
            if(region.executable||!region.writable)continue;
            const auto end=std::min(region.address+region.size,module_.base+module_.size);
            for(std::uint64_t pos=std::max(region.address,module_.base);pos<end;){
                checkDeadline();
                if(scanned>=limit){unresolved.push_back("automatic discovery scan budget exhausted");progress();return;}
                const auto step=(std::size_t)std::min({std::uint64_t(256*1024),end-pos,limit-scanned});
                // Keep the complete header for candidates straddling a batch boundary.
                const auto bytes=(std::size_t)std::min<std::uint64_t>(step+headerBytes-1,end-pos);
                std::vector<unsigned char> data(bytes);
                if(mem_.copy(pos,data.data(),bytes)){
                    for(std::size_t i=(std::size_t)((8-(pos&7))&7);i<step&&i+headerBytes<=bytes;i+=8){
                        if((i&2047)==0){checkDeadline();report(phase,scanned+i,total);}
                        const auto u32=[&](std::int64_t off){std::uint32_t v=0;std::memcpy(&v,data.data()+i+off,4);return v;};
                        const auto u64=[&](std::int64_t off){std::uint64_t v=0;std::memcpy(&v,data.data()+i+off,8);return v;};
                        // Reject noise using the buffered header before ANY pointer read.
                        // The old loop queried/dereferenced every pointer-shaped word.
                        if(forPool){
                            const auto block=u32(l_.poolBlock),cursor=u32(l_.poolCursor);
                            const auto first=u64(l_.poolBlocks);
                            if(block>=8192||cursor>((std::uint64_t)1<<l_.nameBits)*l_.nameStride||
                               (!block&&cursor<6)||first<0x10000||(first&7)||first>=0x0000800000000000ull)continue;
                            auto match=firstBlocks.find(first);
                            if(match==firstBlocks.end()){
                                std::array<unsigned char,20> entry{};
                                std::uint16_t header=0;
                                const bool readable=mem_.copy(first,entry.data(),(std::size_t)l_.nameHeader+4);
                                std::memcpy(&header,entry.data(),sizeof(header));
                                const bool isNone=readable&&(header>>l_.nameShift)==4&&!(header&l_.nameWide)&&
                                    std::memcmp(entry.data()+l_.nameHeader,"None",4)==0;
                                match=firstBlocks.emplace(first,isNone).first;
                            }
                            if(!match->second)continue;
                            if(validatePool(pos+i))poolCandidates.push_back(pos+i);
                        }else{
                            const auto n=u32(l_.numElements),max=u32(l_.maxElements);
                            const auto nc=u32(l_.numChunks),mc=u32(l_.maxChunks);
                            const auto table=u64(l_.chunks);
                            if(n<3||n>(std::uint64_t)l_.maxObjects||max<n||(!l_.unboundedCapture&&max>100000000)||
                               nc<1||nc>mc||(!l_.unboundedCapture&&mc>16384)||(std::uint64_t)nc*l_.elementsPerChunk<n||
                               (std::uint64_t)(nc-1)*l_.elementsPerChunk>=n||table<0x10000||
                               (table&7)||table>=0x0000800000000000ull)continue;
                            if(validateArray(pos+i))arrayCandidates.push_back(pos+i);
                        }
                    }
                }else ++failedReads;
                pos+=step;scanned+=step;progress();
            }
        }
        if(failedReads)unresolved.push_back(std::to_string(failedReads)+" discovery batches were unreadable");
        auto& list=forPool?poolCandidates:arrayCandidates;
        std::sort(list.begin(),list.end());list.erase(std::unique(list.begin(),list.end()),list.end());
    }
    bool discover() {
        checkDeadline();
        errors.clear();unresolved.clear();poolCandidates.clear();arrayCandidates.clear();
        pool_=objects_=chunkTable_=0;layoutVerified_=false;names_.clear();resetPoolBounds();
        const auto np=config_.number("name_pool_rva",0),oa=config_.number("object_array_rva",0);if(np<0||oa<0)throw std::runtime_error("RVA must be nonnegative");
        if(np&&(std::uint64_t)np<module_.size&&validatePool(module_.base+np))pool_=module_.base+np;
        else {scan(true);if(poolCandidates.size()!=1){errors.push_back("name pool discovery requires one validated candidate; found "+std::to_string(poolCandidates.size()));return false;}pool_=poolCandidates.front();}
        names_.clear();
        if(oa&&(std::uint64_t)oa<module_.size&&validateArray(module_.base+oa))objects_=module_.base+oa;
        else {scan(false);if(arrayCandidates.size()!=1){errors.push_back("object array discovery requires one validated candidate; found "+std::to_string(arrayCandidates.size()));return false;}objects_=arrayCandidates.front();}
        if(!arrayHeader(objects_,chunkTable_,count_)){errors.push_back("object array changed while reading");return false;}layoutVerified_=true;return true;
    }
    std::string path(std::uint64_t obj)const {
        std::vector<std::string> parts;std::set<std::uint64_t> seen;
        for(int depth=0;obj&&depth<64;++depth){if(!seen.insert(obj).second)return {};auto n=name(obj,l_.objName);if(!plausible(n))return {};parts.push_back(n);std::uint64_t next=0;if(!read(obj,l_.objOuter,next))return {};obj=next;}
        if(obj)return {};std::string result;for(auto i=parts.rbegin();i!=parts.rend();++i){if(!result.empty())result+='.';result+=*i;}return result;
    }
    std::string role(std::uint64_t flags)const {if(!(flags&0x80))return "not_parameter";if(flags&0x400)return "return";if(flags&0x100)return flags&0x08000000?"out_ref":"out";if(flags&0x08000000)return flags&2?"const_ref":"inout_ref";return flags&2?"const_in":"in";}
    bool propertySample(std::uint64_t field,const Layout& layout,std::int32_t typeSize)const {
        std::uint64_t cls=0,next=0,flags=0;
        std::int32_t array=0,element=0,offset=0;
        if(!read(field,layout.fieldClass,cls)||!ptr(cls))return false;
        const auto type=name(cls,layout.fieldClassName),fieldName=name(field,layout.fieldName);
        if(type.size()<8||type.substr(type.size()-8)!="Property"||!plausible(fieldName))return false;
        if(!read(field,layout.fieldNext,next)||(next&&!ptr(next))||
           !read(field,layout.propArray,array)||!read(field,layout.propElement,element)||
           !read(field,layout.propOffset,offset)||!read(field,layout.propFlags,flags))return false;
        return array>=1&&array<=65536&&element>=1&&element<=layout.maxTypeSize&&offset>=0&&
               (std::int64_t)offset+(std::int64_t)array*element<=typeSize;
    }
    void inferPropertyLayout() {
        struct Sample{std::uint64_t field;std::int32_t size;};
        std::vector<Sample> samples;
        for(const auto& object:objects){
            if(object.className!="Class"&&object.className!="ScriptStruct")continue;
            std::uint64_t field=0;std::int32_t size=0;
            if(read(object.address,l_.structFields,field)&&field&&ptr(field)&&
               read(object.address,l_.structSize,size)&&size>0&&size<=l_.maxTypeSize)
                samples.push_back({field,size});
            if(samples.size()>=24)break;
        }
        if(samples.size()<4)return;
        const auto score=[&](const Layout& candidate){
            unsigned valid=0;
            for(const auto& sample:samples){checkDeadline();if(propertySample(sample.field,candidate,sample.size))++valid;}
            return valid;
        };
        if(score(l_)*100>=samples.size()*80)return;
        std::vector<Layout> matches;
        fieldLayoutProbes.clear();
        for(const auto next:{24,32})for(const auto array:{48,56}){
            auto candidate=l_;
            candidate.fieldNext=next;candidate.fieldName=next+8;
            candidate.propArray=array;candidate.propElement=array+4;
            candidate.propFlags=array+8;candidate.propOffset=array+20;
            const auto valid=score(candidate);
            fieldLayoutProbes.push_back("next="+hex(next)+" name="+hex(next+8)+" array="+hex(array)+" valid="+std::to_string(valid)+"/"+std::to_string(samples.size()));
            if(valid*100>=samples.size()*80)matches.push_back(candidate);
        }
        if(matches.size()==1){l_=matches.front();propertyLayoutInferred_=true;}
    }
    static bool isFunctionObject(const Object& object) {
        return object.className=="Function"||object.className=="DelegateFunction"||
               object.className=="SparseDelegateFunction";
    }
    void validateFunctionLayout() {
        functionLayoutVerified_=functionLayoutInferred_=false;
        functionObjectCount_=functionLayoutSamples_=0;
        functionLayoutFailure_.clear();functionLayoutEvidence_.clear();
        std::vector<const Object*> functions;
        for(const auto& object:objects)if(isFunctionObject(object))functions.push_back(&object);
        functionObjectCount_=functions.size();
        if(functions.empty())return;
        const bool automatic=config_.number("function_layout_auto",0)!=0||
                             l_.functionFlags<0||l_.functionParmsSize<0;
        if(!automatic){functionLayoutVerified_=true;return;}
        const auto unavailable=[&](const std::string& reason){
            l_.functionFlags=l_.functionParmsSize=l_.functionNative=-1;
            functionLayoutFailure_="UFunction layout unavailable: "+reason+
                "; need independently validated function_flags_offset and function_params_size_offset for build "+moduleSha256;
            if(!config_.number("allow_partial_function_layout",0))throw FunctionLayoutError(functionLayoutFailure_);
            errors.push_back(functionLayoutFailure_);
        };
        // Reflection supplies the actual inherited/subclass extents. Do not scan
        // UStruct's PropertiesSize or unrelated memory for a coincidental match.
        std::int32_t first=-1,last=-1;
        for(const auto& object:objects){
            if(object.name!="Function"||object.className!="Class")continue;
            std::uint64_t super=0;std::int32_t baseSize=0,functionSize=0;
            if(!read(object.address,l_.structSuper,super))continue;
            const auto parent=objectMap_.find(super);
            if(parent==objectMap_.end()||parent->second.name!="Struct"||parent->second.className!="Class"||
               !read(super,l_.structSize,baseSize)||!read(object.address,l_.structSize,functionSize))continue;
            if(baseSize<std::max({l_.structAlignment+l_.structAlignmentWidth,l_.objIndex+4,l_.objClass+8})||baseSize>4096||
               functionSize<baseSize+8||functionSize>4096||functionSize-baseSize>512)continue;
            if(first>=0&&(first!=baseSize||last!=functionSize)){
                unavailable("conflicting reflected Struct/Function sizes");return;
            }
            first=baseSize;last=functionSize;
        }
        if(first<0){unavailable("reflected Function -> Struct class sizes were not recovered");return;}
        struct Sample {
            const Object* object=nullptr;
            std::vector<std::uint8_t> header;
            std::uint16_t parameterEnd=0;
            std::uint8_t parameters=0;
            bool outParameters=false;
        };
        std::vector<Sample> samples;
        // Spread samples across the inventory so delegates, native functions and
        // Blueprint functions can all contribute independent constraints.
        const auto step=std::max<std::size_t>(1,functions.size()/128);
        for(std::size_t i=0;i<functions.size()&&samples.size()<128;i+=step){
            checkDeadline();const auto& object=*functions[i];
            Sample sample;sample.object=&object;sample.header.resize(last);
            if(!mem_.copyUncached(object.address,sample.header.data(),sample.header.size()))continue;
            std::int32_t index=-1;std::uint64_t klass=0;
            std::memcpy(&index,sample.header.data()+l_.objIndex,sizeof(index));
            std::memcpy(&klass,sample.header.data()+l_.objClass,sizeof(klass));
            if(index!=object.index||klass!=object.klass)continue;
            std::uint32_t objectFlags=0;
            if(!read(object.address,l_.objFlags,objectFlags)||(objectFlags&0x0001c010u))continue;
            std::int32_t size=0;std::uint64_t field=0;
            if(!read(object.address,l_.structSize,size)||size<0||size>l_.maxTypeSize||
               !read(object.address,l_.structFields,field))continue;
            std::set<std::uint64_t> seen;bool valid=true;
            while(field){
                if(seen.size()>=4096||!seen.insert(field).second||!propertySample(field,l_,size)){valid=false;break;}
                std::uint64_t flags=0,next=0;std::int32_t offset=0,element=0,array=0;
                if(!read(field,l_.propFlags,flags)||!read(field,l_.propOffset,offset)||
                   !read(field,l_.propElement,element)||!read(field,l_.propArray,array)||
                   !read(field,l_.fieldNext,next)){valid=false;break;}
                if(flags&0x80){
                    const auto end=(std::int64_t)offset+(std::int64_t)element*array;
                    if(end>65535||sample.parameters==255){valid=false;break;}
                    ++sample.parameters;
                    sample.parameterEnd=std::max(sample.parameterEnd,(std::uint16_t)end);
                    if((flags&0x100)&&!(flags&0x400))sample.outParameters=true;
                }
                field=next;
            }
            std::vector<std::uint8_t> after(last);
            if(!valid||!mem_.copyUncached(object.address,after.data(),after.size())||after!=sample.header)continue;
            samples.push_back(std::move(sample));
        }
        functionLayoutSamples_=samples.size();
        unsigned nonempty=0;std::set<std::uint16_t> spans;
        for(const auto& sample:samples)if(sample.parameterEnd){++nonempty;spans.insert(sample.parameterEnd);}
        if(samples.size()<8||nonempty<4||spans.size()<2){
            unavailable("insufficient diverse stable function samples ("+std::to_string(samples.size())+
                " stable, "+std::to_string(nonempty)+" with parameters)");return;
        }
        const auto word=[&](const Sample& sample,std::int64_t offset,auto& value){
            if(offset<first||offset+(std::int64_t)sizeof(value)>last)return false;
            std::memcpy(&value,sample.header.data()+offset,sizeof(value));return true;
        };
        const auto enough=[&](unsigned count){return count*100>=samples.size()*95;};
        const auto parametersMatch=[&](std::int64_t offset){
            unsigned count=0,positive=0;
            for(const auto& sample:samples){std::uint16_t value=0;
                if(word(sample,offset,value)&&value==sample.parameterEnd){++count;if(value)++positive;}}
            return enough(count)&&positive>=4;
        };
        const auto flagsMatch=[&](std::int64_t offset){
            unsigned count=0;std::set<std::uint32_t> values;
            for(const auto& sample:samples){std::uint32_t value=0;
                if(!word(sample,offset,value)||!(value&0x0c0e8000u))continue;
                if(bool(value&0x00400000u)!=sample.outParameters)continue;
                if(sample.object->className!="Function"&&!(value&0x00100000u))continue;
                ++count;values.insert(value);
            }
            return enough(count)&&values.size()>=2;
        };
        std::vector<std::int64_t> flagsCandidates,parameterCandidates,countCandidates;
        for(std::int64_t offset=(first+1)&~1;offset+2<=last;offset+=2)
            if(parametersMatch(offset))parameterCandidates.push_back(offset);
        for(std::int64_t offset=(first+3)&~3;offset+4<=last;offset+=4)
            if(flagsMatch(offset))flagsCandidates.push_back(offset);
        for(std::int64_t offset=first;offset<last;++offset){
            unsigned count=0;
            for(const auto& sample:samples){std::uint8_t value=0;
                if(word(sample,offset,value)&&value==sample.parameters)++count;}
            if(enough(count))countCandidates.push_back(offset);
        }
        functionLayoutEvidence_.push_back("inherited_size="+std::to_string(first)+" function_size="+std::to_string(last)+
            " stable_samples="+std::to_string(samples.size())+" flags_candidates="+std::to_string(flagsCandidates.size())+
            " parameter_size_candidates="+std::to_string(parameterCandidates.size())+
            " parameter_count_candidates="+std::to_string(countCandidates.size()));
        for(std::size_t i=0;i<std::min<std::size_t>(8,samples.size());++i){
            const auto& sample=samples[i];std::ostringstream raw;
            for(auto j=first;j<last;++j)raw<<std::hex<<std::setw(2)<<std::setfill('0')<<(unsigned)sample.header[j];
            functionLayoutEvidence_.push_back(sample.object->path+" address="+hex(sample.object->address)+
                " parameter_count="+std::to_string(sample.parameters)+" parameter_end="+std::to_string(sample.parameterEnd)+
                " header_offset="+std::to_string(first)+" bytes="+raw.str());
        }
        // An exact-build cache is still checked against fresh samples. Failed
        // cached offsets fall back to unique discovery rather than being trusted.
        const bool cached=config_.number("function_layout_cached",0)!=0;
        const bool cacheAccepted=cached&&flagsMatch(l_.functionFlags)&&parametersMatch(l_.functionParmsSize)&&countCandidates.size()==1;
        if(cacheAccepted){
            flagsCandidates={l_.functionFlags};parameterCandidates={l_.functionParmsSize};
        }
        if(flagsCandidates.size()!=1||parameterCandidates.size()!=1||countCandidates.size()!=1||
           flagsCandidates.front()==parameterCandidates.front()||countCandidates.front()==parameterCandidates.front()){
            unavailable("function flags/parameter size/count candidates are absent or ambiguous; see function_layout_evidence");return;
        }
        l_.functionFlags=flagsCandidates.front();l_.functionParmsSize=parameterCandidates.front();
        std::vector<std::int64_t> nativeCandidates;
        for(std::int64_t offset=(first+7)&~7;offset+8<=last;offset+=8){
            unsigned checked=0,valid=0;
            for(const auto& sample:samples){std::uint32_t flags=0;std::uint64_t address=0;
                word(sample,l_.functionFlags,flags);if(!(flags&0x400))continue;
                ++checked;
                if(word(sample,offset,address)&&address>=module_.base&&address-module_.base<module_.size&&
                   mem_.executable(address))++valid;
            }
            if(checked>=4&&valid*100>=checked*95)nativeCandidates.push_back(offset);
        }
        l_.functionNative=nativeCandidates.size()==1?nativeCandidates.front():-1;
        if(l_.functionNative<0)optionalUnresolved.push_back("UFunction native entry offset unavailable; native RVAs omitted");
        functionLayoutVerified_=true;functionLayoutInferred_=!cacheAccepted;
    }
    void readFields(Type& type) {
        std::uint64_t field=0;if(!read(type.address,l_.structFields,field)){type.complete=false;errors.push_back("unreadable ChildProperties: "+type.path);return;}
        std::set<std::uint64_t> seen;
        for(std::int64_t step=0;field&&step<l_.maxFields;++step){if((step&255)==0)checkDeadline();if(!seen.insert(field).second){type.complete=false;errors.push_back("property chain cycle: "+type.path);break;}
            Property p;p.address=field;p.name=name(field,l_.fieldName);std::uint64_t cls=0;
            if(!read(field,l_.fieldClass,cls)||!ptr(cls)||!(p.type=name(cls,l_.fieldClassName)).size()||p.type.size()<8||p.type.substr(p.type.size()-8)!="Property"||!plausible(p.name)||!read(field,l_.propArray,p.array)||!read(field,l_.propElement,p.element)||!read(field,l_.propOffset,p.offset)||!read(field,l_.propFlags,p.flags)||p.array<1||p.array>65536||p.element<1||p.element>l_.maxTypeSize||p.offset<0||(std::int64_t)p.array*p.element>l_.maxTypeSize||(std::int64_t)p.offset+(std::int64_t)p.array*p.element>l_.maxTypeSize){type.complete=false;errors.push_back("property layout failed validation: "+type.path+" at "+hex(field));break;}
            if(type.size&&(std::int64_t)p.offset+(std::int64_t)p.array*p.element>*type.size){type.complete=false;errors.push_back("property extends beyond reflected size: "+type.path+"."+p.name);break;}
            if(type.kind=="function"&&(p.flags&0x80)&&type.parameterSize&&
               (std::int64_t)p.offset+(std::int64_t)p.array*p.element>*type.parameterSize){
                type.complete=false;errors.push_back("parameter extends beyond parameter buffer: "+type.path+"."+p.name);break;
            }
            p.role=type.kind=="function"?role(p.flags):"member";
            if(p.flags&0x20){
                ++replicatedPropertyCount;
                std::uint16_t index=0;std::uint8_t condition=0;
                if(l_.propertyRepIndex>=0&&read(field,l_.propertyRepIndex,index))p.repIndex=index;
                if(l_.propertyRepCondition>=0&&read(field,l_.propertyRepCondition,condition))p.repCondition=condition;
                if(l_.propertyRepNotify>=0){auto notify=name(field,l_.propertyRepNotify);if(notify!="None"&&plausible(notify))p.repNotify=notify;}
            }
            p.detail=propertyDetail(field,p.type,p.element,p.target,p.boolMask,0,&p.innerFields,type.path+"."+p.name,type.path);
            if(config_.number("sdk_live_capture",0)){
                const auto extra=l_.propOffset+0x2c;
                const auto extent=(std::size_t)(extra+((p.type=="ClassProperty"||p.type=="SoftClassProperty"||p.type=="EnumProperty"||p.type=="MapProperty")?16:8));
                std::uint8_t stackRaw[256]{};
                if(extent<=sizeof(stackRaw)){
                    if(reader_->copy(field,stackRaw,extent))p.headerEvidence=hexBytes(stackRaw,extent);
                }else{
                    std::vector<std::uint8_t> raw(extent);
                    if(reader_->copy(field,raw.data(),raw.size()))p.headerEvidence=hexBytes(raw);
                }
            }
            if(l_.propTarget>=0&&(p.type=="StructProperty"||p.type=="ObjectProperty"||p.type=="ClassProperty"||p.type=="EnumProperty")){std::uint64_t target=0;if(read(field,l_.propTarget,target)&&objectMap_.count(target))p.target=objectMap_.at(target).path;}
            if(p.type=="BoolProperty"){if(l_.boolMask>=0){std::uint8_t mask=0;if(read(field,l_.boolMask,mask)&&mask)p.boolMask=mask;}if(!p.boolMask)optionalUnresolved.push_back("BoolProperty mask unavailable: "+type.path+"."+p.name);}
            if((p.type=="StructProperty"||p.type=="ObjectProperty"||p.type=="ClassProperty"||p.type=="EnumProperty")&&p.target.empty())optionalUnresolved.push_back("property target layout unavailable: "+type.path+"."+p.name);
            type.fields.push_back(std::move(p));++propertyCount;
            std::uint64_t next=0;if(!read(field,l_.fieldNext,next)){type.complete=false;errors.push_back("unreadable property Next: "+type.path);break;}field=next;
        }
        if(field&&seen.size()>=(std::size_t)l_.maxFields){type.complete=false;errors.push_back("property chain exceeded configured limit: "+type.path);}
    }
    std::string propertyDetail(std::uint64_t field,const std::string& type,std::int32_t size,
                               std::string& target,std::optional<unsigned>& mask,unsigned depth,
                               std::vector<NetworkRuntimeField>* nested=nullptr,const std::string& fieldPath="",const std::string& fieldOwner="") {
        if(depth>=8)return "{}";
        const auto extra=l_.propOffset+0x2c;
        std::string result;result.reserve(256);
        result+="{\"type\":";appendQuote(result,type);result+=",\"size\":";result+=std::to_string(size);
        std::int32_t fieldOffset=0,arrayDim=0;std::uint64_t flags=0;
        if(read(field,l_.propOffset,fieldOffset)&&read(field,l_.propArray,arrayDim)&&read(field,l_.propFlags,flags)&&
           fieldOffset>=0&&fieldOffset<=l_.maxTypeSize&&arrayDim>=1&&arrayDim<=65536){
            result+=",\"address\":\"";appendHex(result,field);
            result+="\",\"offset\":";result+=std::to_string(fieldOffset);
            result+=",\"element_size\":";result+=std::to_string(size);
            result+=",\"array_dim\":";result+=std::to_string(arrayDim);
            result+=",\"flags\":\"";appendHex(result,flags);result.push_back('"');
            if(nested&&depth)nested->push_back({field,fieldPath,fieldOwner,fieldOffset,false,size,arrayDim});
        }
        const auto targetMatches=[&](const Object& o){
            if(type=="StructProperty")return o.className=="ScriptStruct"||o.className=="UserDefinedStruct";
            if(type=="EnumProperty"||type=="ByteProperty")return o.className=="Enum"||o.className=="UserDefinedEnum";
            if(type.find("DelegateProperty")!=std::string::npos)return o.className.find("Function")!=std::string::npos;
            return o.className=="Class"||o.className.find("GeneratedClass")!=std::string::npos;
        };
        if(type=="StructProperty"||type=="EnumProperty"||type=="ByteProperty"||type.find("ObjectProperty")!=std::string::npos||
           type=="ClassProperty"||type=="SoftClassProperty"||type=="InterfaceProperty"||type.find("DelegateProperty")!=std::string::npos){
            std::map<std::string,std::int64_t> matches;
            // Only read the property's own target slot. The old +0x20 scan
            // included adjacent allocation bytes and produced ambiguous targets.
            const auto offset=extra+((type=="ClassProperty"||type=="SoftClassProperty"||type=="EnumProperty")?8:0);
            {
                std::uint64_t address=0;
                const bool readable=read(field,offset,address);
                const auto found=objectMap_.find(address);
                bool accepted=readable&&found!=objectMap_.end()&&targetMatches(found->second);
                if(accepted&&type=="StructProperty"){
                    std::int32_t reflected=0;std::uint32_t targetAlign=0;
                    ReaderScope targetScope(reader_,&mem_);
                    accepted=read(address,l_.structSize,reflected)&&reflected>=0&&
                             (reflected==size||(reflected==0&&size==1)||
                              (readAlignment(address,targetAlign)&&alignedStructSize(reflected,targetAlign)==size));
                }
                if(accepted)matches[found->second.path]=offset;
            }
            if((type=="ClassProperty"||type=="SoftClassProperty")&&matches.size()>1)
                matches.erase("/Script/CoreUObject.Class");
            if(matches.size()==1){target=matches.begin()->first;result+=",\"target\":"+quote(target)+",\"target_offset\":"+std::to_string(matches.begin()->second);}
        }
        if(type=="BoolProperty"){
            std::uint8_t bytes[4]{};
            if(reader_->copy(field+extra,bytes,sizeof(bytes))&&bytes[0]>=1&&bytes[0]<=8&&bytes[1]<bytes[0]&&
               bytes[2]&&(bytes[2]&(bytes[2]-1))==0&&bytes[3]&&(bytes[3]==255||bytes[3]==bytes[2])){
                mask=bytes[3];
                result+=",\"bool_mask\":"+std::to_string(bytes[3])+",\"byte_mask\":"+std::to_string(bytes[2])+",\"byte_offset\":"+std::to_string(bytes[1]);
            }
        }
        const auto child=[&](std::int64_t offset,const char* key){
            std::uint64_t address=0,cls=0,owner=0;
            std::int32_t element=0;
            if(!read(field,offset,address)||!ptr(address)||address==field||!read(address,l_.fieldClass,cls)||
               !read(address,16,owner)||(owner&~std::uint64_t(1))!=field)return std::string("null");
            const auto childType=name(cls,l_.fieldClassName);
            if(childType.size()<8||childType.substr(childType.size()-8)!="Property"||!read(address,l_.propElement,element)||element<1||element>l_.maxTypeSize)return std::string("null");
            std::string childTarget;std::optional<unsigned> childMask;
            return propertyDetail(address,childType,element,childTarget,childMask,depth+1,nested,fieldPath+"."+key,fieldOwner);
        };
        if(type=="ArrayProperty"){
            std::string inner="null";
            for(auto offset=extra;offset<=extra+0x20;offset+=8){
                std::uint64_t address=0,owner=0;
                if(!read(field,offset,address)||!read(address,16,owner)||(owner&~std::uint64_t(1))!=field)continue;
                auto candidate=child(offset,"inner");
                if(candidate!="null"){inner=std::move(candidate);result+=",\"inner_offset\":"+std::to_string(offset);break;}
            }
            result+=",\"inner\":"+inner;
        }
        if(type=="SetProperty"||type=="OptionalProperty")result+=",\"inner\":"+child(extra,"inner");
        if(type=="MapProperty")result+=",\"key\":"+child(extra,"key")+",\"value\":"+child(extra+8,"value");
        if(type=="EnumProperty")result+=",\"underlying\":"+child(extra,"underlying");
        return result+"}";
    }
    bool collect(bool includeNetwork=true) {
        if(!layoutVerified_&&!discover())return false;
        checkDeadline();
        if(!arrayHeader(objects_,chunkTable_,count_)){errors.push_back("object array changed before collection");return false;}
        objects.clear();types.clear();objectMap_.clear();optionalUnresolved.clear();invalidObjectSamples.clear();fieldLayoutProbes.clear();
        excludedTypes.clear();
        networkScanProgress.reset();
        const bool liveSdk=config_.number("sdk_live_capture",0)!=0;
        std::size_t typeCandidates=0;
        std::unordered_map<std::string,bool> typePaths;
        names_.clear();resetPoolBounds();
        nullSlots=invalidObjects=propertyCount=rpcCount=replicatedPropertyCount=0;propertyLayoutVerified_=false;
        for(std::int32_t i=0;i<count_;++i){if((i&255)==0){checkDeadline();report("objects",i,count_);}auto address=objectAt(chunkTable_,i);if(!address){++nullSlots;continue;}Object o;o.address=address;o.index=i;std::int32_t actual=-1;
            if(!objectBasic(address)||!read(address,l_.objIndex,actual)||actual!=i||!read(address,l_.objClass,o.klass)){
                if(invalidObjectSamples.size()<20){read(address,l_.objIndex,actual);invalidObjectSamples.push_back("slot="+std::to_string(i)+" address="+hex(address)+" index="+std::to_string(actual)+" name="+name(address,l_.objName)+nameDiagnostic(address));}
                ++invalidObjects;continue;
            }
            std::uint32_t objFlags=0;
            if(liveSdk&&(!read(address,l_.objFlags,objFlags)||(objFlags&0x0001c000u))){
                ++invalidObjects;continue;
            }
            o.name=name(address,l_.objName);o.className=name(o.klass,l_.objName);o.path=path(address);if(!plausible(o.path)||!plausible(o.className)){
                if(invalidObjectSamples.size()<20)invalidObjectSamples.push_back("slot="+std::to_string(i)+" address="+hex(address)+" name="+o.name+" class="+o.className+" invalid path/class"+nameDiagnostic(address));
                ++invalidObjects;continue;
            }objects.push_back(o);objectMap_[address]=o;}
        if(objects.size()<3){errors.push_back("fewer than three valid objects collected");return false;}
        inferPropertyLayout();
        report("function_layout",0,objects.size());
        validateFunctionLayout();
        runtimeVtables.clear();
        runtimeVtableRecords.clear();
        for(const auto& object:objects){
            if(!isRuntimeVtableTarget(object.path,object.name))continue;
            std::uint64_t vtable=0;
            if(mem_.get(object.address,vtable)&&vtable>=0x10000){
                CodeEvidenceVtable vt;
                vt.objectPath=object.path;
                vt.vtableAddress=vtable;
                vt.entries.resize(256,0);
                std::string record="{\"object\":"+quote(object.path)+",\"entries\":[";
                for(unsigned i=0;i<256;++i){
                    std::uint64_t fn=0;
                    if(!mem_.get(vtable+i*8,fn))fn=0;
                    const bool inMod=fn>=module_.base&&fn<module_.base+module_.size;
                    vt.entries[i]=inMod?fn:0;
                    if(i)record+=',';
                    record+=inMod?quote(hex(fn-module_.base)):"null";
                }
                record+="],\"vtable_address\":"+quote(hex(vtable))+"}";
                runtimeVtables.push_back(std::move(record));
                runtimeVtableRecords.push_back(std::move(vt));
            }
        }
        processEvent={};
        if(functionLayoutVerified_)processEvent=discoverProcessEvent(mem_,module_,runtimeVtableRecords,l_.functionFlags,l_.functionParmsSize);
        else processEvent.status="function_layout_unverified";
        LivePageReader liveMem(mem_);
        const std::size_t baseHeaderSize=(std::size_t)std::max({l_.objName+l_.nameNumber+4,l_.objClass+8,l_.objFlags+4,
            l_.objIndex+4,l_.structSuper+8,l_.structFields+8,l_.structSize+4,l_.structAlignment+l_.structAlignmentWidth});
        const std::size_t fnHeaderSize=std::max(baseHeaderSize,(std::size_t)
            std::max({l_.functionFlags+4,l_.functionParmsSize+2,l_.functionNative+8}));
        std::vector<std::uint8_t> header,after;
        header.reserve(fnHeaderSize);after.reserve(fnHeaderSize);
        std::size_t processed=0;
        for(const auto& o:objects){if((processed&127)==0){checkDeadline();report("types",processed,objects.size());}++processed;Type t;t.address=o.address;t.name=o.name;t.path=o.path;
            if(o.className=="Class"||o.className=="BlueprintGeneratedClass"||(o.className.size()>14&&o.className.substr(o.className.size()-14)=="GeneratedClass"))t.kind="class";
            else if(o.className=="ScriptStruct"||o.className=="UserDefinedStruct")t.kind="struct";else if(o.className=="Function"||o.className=="DelegateFunction"||o.className=="SparseDelegateFunction")t.kind="function";else if(o.className=="Enum"||o.className=="UserDefinedEnum")t.kind="enum";else continue;
            ++typeCandidates;
            if(liveSdk){
                typePaths.emplace(t.path,true);
                if((processed&511u)==0)liveMem.reset();
                else liveMem.invalidateRange(o.address,t.kind=="function"?fnHeaderSize:baseHeaderSize);
            }
            ReaderScope liveScope(reader_,liveSdk?static_cast<const MemoryReader*>(&liveMem):&mem_);
            if(liveSdk){
                // Re-read each type and its fields through liveMem without clearing
                // SnapshotReader's FNamePool or executable-page caches.
                std::int32_t index=-1;std::uint64_t klass=0;std::uint32_t flags=0;
                if(objectAt(chunkTable_,o.index)!=o.address||!read(o.address,l_.objIndex,index)||index!=o.index||
                   !read(o.address,l_.objClass,klass)||klass!=o.klass||name(o.address,l_.objName)!=o.name||
                   !read(o.address,l_.objFlags,flags)||(flags&0x0001c000u)){
                    excludedTypes.push_back(o.path+": object changed, destroyed or replaced since inventory");continue;
                }
            }
            const auto errorStart=errors.size();
            const auto propertyStart=propertyCount;
            bool haveHeader=false;
            if(liveSdk){
                header.resize(t.kind=="function"?fnHeaderSize:baseHeaderSize);
                if(!reader_->copy(t.address,header.data(),header.size())){
                    excludedTypes.push_back(t.path+": unreadable live type header");continue;
                }
                haveHeader=true;
            }
            if(t.kind!="enum"){std::int32_t size=0;std::uint64_t super=0;if(read(t.address,l_.structSize,size)&&size>=0&&size<=l_.maxTypeSize)t.size=size;else {t.complete=false;errors.push_back("invalid UStruct size: "+t.path);}
                std::uint32_t alignment=0;
                if(readAlignment(t.address,alignment)&&t.size)t.alignment=alignment;
                if(read(t.address,l_.structSuper,super)){if(super&&objectMap_.count(super))t.super=objectMap_.at(super).path;else if(super){t.complete=false;errors.push_back("super is absent from object inventory: "+t.path);}}else{t.complete=false;errors.push_back("unreadable SuperStruct: "+t.path);}
                if(t.kind=="function"){std::uint32_t flags=0;std::uint16_t ps=0;std::uint64_t fn=0;
                    if(!functionLayoutVerified_)t.complete=false;
                    else {
                        if(read(t.address,l_.functionFlags,flags))t.flags=flags;
                        else{t.complete=false;errors.push_back("unreadable function flags: "+t.path);}
                        if(read(t.address,l_.functionParmsSize,ps)&&(!t.size||ps<=*t.size))t.parameterSize=ps;
                        else{t.complete=false;errors.push_back("unreadable function parameter size: "+t.path);}
                        if(read(t.address,l_.functionNative,fn)&&fn>=module_.base&&fn-module_.base<module_.size&&mem_.executable(fn))t.nativeRva=fn-module_.base;
                    }
                    if(flags&0x40){++rpcCount;std::uint16_t id=0;if(l_.functionRpcId>=0&&read(t.address,l_.functionRpcId,id))t.rpcId=id;if(l_.functionRpcResponseId>=0&&read(t.address,l_.functionRpcResponseId,id))t.rpcResponseId=id;}
                }
                readFields(t);
                if(liveSdk&&t.size)for(const auto& field:t.fields)
                    if((std::int64_t)field.offset+(std::int64_t)field.array*field.element>*t.size){
                        t.complete=false;errors.push_back("property exceeds its owner size: "+t.path+"."+field.name);break;
                    }
            }else {std::uint64_t data=0;std::int32_t n=0,capacity=0;
                if(!read(t.address,l_.enumNames,data)||!read(t.address,l_.enumNames+8,n)||!read(t.address,l_.enumNames+12,capacity)||n<0||n>65536||capacity<n||capacity>1000000||(n&&!ptr(data))){t.complete=false;errors.push_back("invalid enum array: "+t.path);}
                else for(int i=0;i<n;++i){auto at=data+(std::uint64_t)i*l_.enumStride;auto en=name(at,0);std::int64_t v=0;if(!plausible(en)||!reader_->get(at+8,v)){t.complete=false;errors.push_back("invalid enum item: "+t.path);break;}t.enumValues.push_back({en,v});}}
            if(liveSdk){
                after.resize(header.size());
                if(!reader_->copyUncached(t.address,after.data(),after.size())||after!=header){
                    liveMem.reset();
                    t.complete=false;errors.push_back("type header changed while reading its fields: "+t.path);
                }
            }
            if(liveSdk&&(!t.complete||errors.size()!=errorStart)){
                std::string reason=t.path+": incomplete live metadata";
                for(auto i=errorStart;i<errors.size();++i)reason+=" | "+errors[i];
                excludedTypes.push_back(std::move(reason));errors.resize(errorStart);propertyCount=propertyStart;
                continue;
            }
            if(t.kind=="class"||t.kind=="struct"){
                const auto bytes=(std::size_t)std::max(l_.structSize+4,l_.structAlignment+l_.structAlignmentWidth);
                if(haveHeader&&header.size()>=bytes){
                    t.headerEvidence=hexBytes(header.data(),bytes);
                }else if(bytes<=256){
                    std::uint8_t raw[256]{};
                    if(reader_->copy(t.address,raw,bytes))t.headerEvidence=hexBytes(raw,bytes);
                }else{
                    std::vector<std::uint8_t> raw(bytes);
                    if(reader_->copy(t.address,raw.data(),raw.size()))t.headerEvidence=hexBytes(raw);
                }
            }
            types.push_back(std::move(t));}
        if(liveSdk){
            // Remove descendants of excluded bases and methods of excluded owners.
            std::unordered_map<std::string,std::size_t> byPath;
            std::unordered_map<std::string,std::vector<std::size_t>> dependents;
            for(std::size_t i=0;i<types.size();++i)byPath.emplace(types[i].path,i);
            std::vector<bool> rejected(types.size(),false);
            std::vector<std::size_t> queue;
            for(std::size_t i=0;i<types.size();++i){
                const auto& type=types[i];std::vector<std::string> dependencies;
                if(!type.super.empty())dependencies.push_back(type.super);
                if(type.kind=="function"){
                    const auto dot=type.path.rfind('.');
                    if(dot!=std::string::npos){
                        const auto owner=type.path.substr(0,dot);
                        if(typePaths.count(owner))dependencies.push_back(owner);
                    }
                }
                for(const auto& dependency:dependencies){
                    dependents[dependency].push_back(i);
                    if(!byPath.count(dependency)&&!rejected[i]){rejected[i]=true;queue.push_back(i);}
                }
            }
            for(std::size_t n=0;n<queue.size();++n)for(auto child:dependents[types[queue[n]].path])
                if(!rejected[child]){rejected[child]=true;queue.push_back(child);}
            std::vector<Type> validated;validated.reserve(types.size()-queue.size());
            propertyCount=rpcCount=replicatedPropertyCount=0;
            for(std::size_t i=0;i<types.size();++i){
                if(rejected[i]){excludedTypes.push_back(types[i].path+": base type or function owner was not validated");continue;}
                auto& type=types[i];propertyCount+=type.fields.size();
                if(type.kind=="function"&&type.flags&&(*type.flags&0x40))++rpcCount;
                for(const auto& field:type.fields)if(field.flags&0x20)++replicatedPropertyCount;
                validated.push_back(std::move(type));
            }
            types=std::move(validated);
            const auto maximum=config_.number("sdk_max_invalid_type_percent",5);
            if(maximum<0||maximum>25)throw std::runtime_error("sdk_max_invalid_type_percent must be in 0..25");
            if(typeCandidates&&excludedTypes.size()*100>typeCandidates*(std::uint64_t)maximum)
                errors.push_back("too many live types failed validation; inspect excluded_types before changing the profile");
            if(!excludedTypes.empty())optionalUnresolved.push_back(std::to_string(excludedTypes.size())+" live types and dependent layouts excluded; see excluded_types");
            if(invalidObjects)optionalUnresolved.push_back(std::to_string(invalidObjects)+" changed object slots omitted from live SDK inventory");
            mem_.refresh();
        }
        if(types.empty()){errors.push_back("no reflected types found; class/layout validation is insufficient");return false;}
        if(invalidObjects&&!liveSdk)unresolved.push_back(std::to_string(invalidObjects)+" non-null object slots failed validation (mutation or unknown layout)");
        validateNetworkMetadata();
        if(beforeNetworkCollect)beforeNetworkCollect();
        if(includeNetwork&&config_.number("collect_network",1)!=0){
            collectRuntimeNetworkCaches();
            collectNetworkCodeEvidence();
            validateNetworkMetadata();
            collectClassNetworkTables();
        }
        propertyLayoutVerified_=propertyCount>0;
        if(!propertyCount)unresolved.push_back("no FProperty metadata was recovered");
        std::sort(optionalUnresolved.begin(),optionalUnresolved.end());optionalUnresolved.erase(std::unique(optionalUnresolved.begin(),optionalUnresolved.end()),optionalUnresolved.end());
        return errors.empty()&&unresolved.empty();
    }
    void appendPropertyJson(std::string& out,const Property& p)const {
        out+="{\"kind\":\"property\",\"name\":";appendQuote(out,p.name);
        out+=",\"address\":\"";appendHex(out,p.address);
        out+="\",\"type\":";appendQuote(out,p.type);
        out+=",\"offset\":";out+=std::to_string(p.offset);
        out+=",\"element_size\":";out+=std::to_string(p.element);
        out+=",\"array_dim\":";out+=std::to_string(p.array);
        out+=",\"size\":";out+=std::to_string((std::int64_t)p.array*p.element);
        out+=",\"flags\":\"";appendHex(out,p.flags);
        out+="\",\"target\":";if(p.target.empty())out+="null";else appendQuote(out,p.target);
        out+=",\"role\":";appendQuote(out,p.role);
        out+=",\"bool_mask\":";out+=(p.boolMask?std::to_string(*p.boolMask):"null");
        out+=",\"rep_index\":";out+=(p.repIndex?std::to_string(*p.repIndex):"null");
        out+=",\"rep_condition\":";out+=(p.repCondition?std::to_string(*p.repCondition):"null");
        out+=",\"rep_notify\":";if(p.repNotify.empty())out+="null";else appendQuote(out,p.repNotify);
        out+=",\"detail\":";out+=p.detail;out.push_back('}');
    }
    std::string propertyJson(const Property& p)const {
        std::string out;out.reserve(320+p.detail.size());appendPropertyJson(out,p);return out;
    }
    void validateNetworkMetadata(){
        // Infer replication indices against independent UClass ClassReps records.
        // Zero-filled padding is not evidence. Conditions/RPC service IDs require
        // stronger semantic evidence than plausible small integers and stay null.
        std::unordered_map<std::uint64_t,std::uint16_t> expected,records;
        std::unordered_map<std::uint64_t,Property*> properties;
        properties.reserve(replicatedPropertyCount+64);
        for(auto& type:types)if(type.kind=="class")for(auto& field:type.fields)if(field.flags&0x20)properties[field.address]=&field;
        for(const auto& type:types)if(type.kind=="class"){
            std::uint8_t clsBytes[512]{};
            const bool haveBulk=mem_.copy(type.address+0xb0,clsBytes+0xb0,512-0xb0);
            for(unsigned offset=0xb0;offset+16<=512;offset+=8){
                std::uint64_t data=0;std::int32_t n=0,capacity=0;
                if(haveBulk){
                    std::memcpy(&data,clsBytes+offset,8);
                    std::memcpy(&n,clsBytes+offset+8,4);
                    std::memcpy(&capacity,clsBytes+offset+12,4);
                }else if(!read(type.address,offset,data)||!read(type.address,offset+8,n)||!read(type.address,offset+12,capacity)){
                    continue;
                }
                if(n<2||n>8192||capacity<n||capacity>65536||!ptr(data))continue;
                records.clear();bool valid=true;
                for(int i=0;i<n;++i){std::uint64_t address=0;std::int32_t array=0;
                    if(!mem_.get(data+i*16,address)||!mem_.get(data+i*16+8,array)||!properties.count(address)||
                        array<0||array>=properties.at(address)->array||i<array){valid=false;break;}
                    records[address]=(std::uint16_t)(i-array);
                }
                if(valid)for(const auto& item:records){const auto it=expected.find(item.first);
                    if(it!=expected.end()&&it->second!=item.second){expected.clear();valid=false;break;}expected.insert(item);}
            }
        }
        std::vector<std::int64_t> candidates;
        if(expected.size()>=4)for(auto offset=l_.propFlags+8;offset+2<=l_.propOffset;offset+=2){
            bool valid=true;std::set<std::uint16_t> distinct;
            for(const auto& item:expected){std::uint16_t value=0;if(!read(item.first,offset,value)||value!=item.second){valid=false;break;}distinct.insert(value);}
            if(valid&&distinct.size()>=2)candidates.push_back(offset);
        }
        const bool strict=config_.number("function_layout_auto",0)!=0;
        if(!strict)return;
        l_.propertyRepIndex=candidates.size()==1?candidates.front():-1;
        // Recover RepNotify through real reflected functions in the owning class.
        std::map<std::string,const Type*> functions;
        for(const auto& type:types)if(type.kind=="function"&&type.complete)functions[type.path]=&type;
        std::vector<std::int64_t> notifyCandidates;
        for(auto offset=(l_.propOffset+7)&~std::int64_t(3);offset+8<=l_.propOffset+0x2c;offset+=4){
            unsigned positive=0,negative=0;bool valid=true;
            for(const auto& type:types)if(type.kind=="class")for(const auto& field:type.fields)if(field.flags&0x20){
                const auto notify=name(field.address,offset);
                if(field.flags&0x100000000ull){
                    const auto found=functions.find(type.path+"."+notify);
                    if(notify=="None"||found==functions.end()||!found->second->parameterSize){valid=false;break;}
                    const auto& method=*found->second;
                    if(method.fields.size()>1||(method.fields.size()==1&&(method.fields[0].type!=field.type||method.fields[0].element!=field.element))){valid=false;break;}
                    ++positive;
                }else if(notify=="None")++negative;else{valid=false;break;}
            }
            if(valid&&positive>=4&&negative>=4)notifyCandidates.push_back(offset);
        }
        l_.propertyRepNotify=notifyCandidates.size()==1?notifyCandidates.front():-1;
        // Replication conditions are accepted only against decoded FRepLayout
        // parent records, with several nonzero/distinct values to exclude padding.
        std::vector<std::int64_t> conditionCandidates;
        if(runtimeNetwork.propertyConditions.size()>=4)for(auto offset=l_.propFlags+8;offset<l_.propOffset+4;++offset){
            if(offset==l_.propertyRepIndex||offset==l_.propertyRepIndex+1)continue;
            bool valid=true;std::set<unsigned> distinct;
            for(const auto& item:runtimeNetwork.propertyConditions){std::uint8_t condition=0;
                if(item.second>32||!read(item.first,offset,condition)||condition!=item.second){valid=false;break;}distinct.insert(condition);}
            if(valid&&distinct.size()>=2)conditionCandidates.push_back(offset);
        }
        l_.propertyRepCondition=conditionCandidates.size()==1?conditionCandidates.front():-1;
        // RPC service IDs are unrelated to FieldNetIndex. Infer only when the
        // NetRequest/NetResponse flags supply independent service/nonservice samples.
        std::vector<std::int64_t> rpcCandidates,responseCandidates;
        for(auto offset=l_.functionParmsSize+2;offset+4<l_.functionNative;offset+=2){
            if(offset==l_.functionFlags||offset==l_.functionFlags+2)continue;
            bool valid=true;unsigned services=0,ordinary=0;std::set<unsigned> ids;
            for(const auto& type:types)if(type.kind=="function"&&type.flags){
                std::uint16_t id=0,response=0;if(!read(type.address,offset,id)||!read(type.address,offset+2,response)){valid=false;break;}
                const bool service=(*type.flags&0x1100u)!=0;
                if(service){if(!id){valid=false;break;}++services;ids.insert(id);}
                else{if(id||response){valid=false;break;}++ordinary;}
            }
            if(valid&&services>=4&&ordinary>=8&&ids.size()>=2){rpcCandidates.push_back(offset);responseCandidates.push_back(offset+2);}
        }
        l_.functionRpcId=rpcCandidates.size()==1?rpcCandidates.front():-1;
        l_.functionRpcResponseId=responseCandidates.size()==1?responseCandidates.front():-1;
        for(auto& type:types){
            type.rpcId.reset();type.rpcResponseId.reset();
            if(type.kind=="function"&&l_.functionRpcId>=0){std::uint16_t id=0,response=0;
                if(read(type.address,l_.functionRpcId,id)&&read(type.address,l_.functionRpcResponseId,response)){type.rpcId=id;type.rpcResponseId=response;}}
            for(auto& field:type.fields){field.repIndex.reset();field.repCondition.reset();field.repNotify.clear();
                if(!(field.flags&0x20))continue;
                std::uint16_t index=0;std::uint8_t condition=0;
                if(l_.propertyRepIndex>=0&&read(field.address,l_.propertyRepIndex,index))field.repIndex=index;
                if(l_.propertyRepCondition>=0&&read(field.address,l_.propertyRepCondition,condition))field.repCondition=condition;
                if(l_.propertyRepNotify>=0&&(field.flags&0x100000000ull))field.repNotify=name(field.address,l_.propertyRepNotify);
            }
        }
        for(const auto& evidence:std::vector<std::pair<std::string,std::size_t>>{
            {"function_rpc_id_offset/function_rpc_response_id_offset",rpcCandidates.size()},
            {"property_rep_index_offset",candidates.size()},{"property_rep_condition_offset",conditionCandidates.size()},
            {"property_rep_notify_offset",notifyCandidates.size()}})
            if(evidence.second!=1)optionalUnresolved.push_back(evidence.first+": "+std::to_string(evidence.second)+
                " independently verified candidates; insufficient evidence or ambiguity; metadata skipped");
    }
    void collectClassNetworkTables() {
        classNetworkTables.clear();
        std::unordered_map<std::uint64_t,const Type*> functions;
        std::unordered_map<std::uint64_t,std::pair<const Type*,const Property*>> properties;
        std::unordered_set<std::string> owners;
        std::unordered_map<std::string,const Type*> byPath;
        functions.reserve(rpcCount+64);
        properties.reserve(replicatedPropertyCount+64);
        byPath.reserve(types.size()/3+64);
        std::uint64_t classSize=512;
        for(const auto& t:types){
            if(t.path=="/Script/CoreUObject.Class"&&t.size)classSize=std::min<std::uint64_t>(*t.size,4096);
            if(t.kind=="function"&&t.flags&&(*t.flags&0x40)){functions[t.address]=&t;owners.insert(t.path.substr(0,t.path.rfind('.')));}
            if(t.kind=="class"){byPath[t.path]=&t;for(const auto& p:t.fields)if(p.flags&0x20){properties[p.address]={&t,&p};owners.insert(t.path);}}
        }
        std::vector<std::uint8_t> clsBuf((std::size_t)classSize);
        for(const auto& t:types){
            if(t.kind!="class"||!owners.count(t.path))continue;
            checkDeadline();
            std::unordered_set<std::string> lineage;
            const Type* current=&t;
            while(current&&lineage.size()<64&&lineage.insert(current->path).second){auto it=byPath.find(current->super);current=it==byPath.end()?nullptr:it->second;}
            const bool haveBulk=classSize>0xb0&&mem_.copy(t.address+0xb0,clsBuf.data()+0xb0,(std::size_t)(classSize-0xb0));
            for(std::uint64_t offset=0xb0;offset+16<=classSize;offset+=8){
                std::uint64_t data=0;std::int32_t n=0,capacity=0;
                if(haveBulk){
                    std::memcpy(&data,clsBuf.data()+offset,8);
                    std::memcpy(&n,clsBuf.data()+offset+8,4);
                    std::memcpy(&capacity,clsBuf.data()+offset+12,4);
                }else if(!read(t.address,offset,data)||!read(t.address,offset+8,n)||!read(t.address,offset+12,capacity)){
                    continue;
                }
                if(n<1||n>8192||capacity<n||capacity>65536||!ptr(data))continue;
                std::string rpcRows,repRows;bool validRpc=true,validRep=true;
                for(int i=0;i<n&&(validRpc||validRep);++i){
                    if((i&127)==0)checkDeadline();
                    if(validRpc){
                        std::uint64_t address=0;mem_.get(data+(std::uint64_t)i*8,address);
                        auto f=functions.find(address);
                        if(f==functions.end()||!lineage.count(f->second->path.substr(0,f->second->path.rfind('.'))))validRpc=false;
                        else{if(i)rpcRows.push_back(',');rpcRows+="{\"position\":";rpcRows+=std::to_string(i);rpcRows+=",\"path\":";appendQuote(rpcRows,f->second->path);rpcRows.push_back('}');}
                    }
                    if(validRep){
                        std::uint64_t address=0;std::int32_t arrayIndex=-1;
                        mem_.get(data+(std::uint64_t)i*16,address);mem_.get(data+(std::uint64_t)i*16+8,arrayIndex);
                        auto p=properties.find(address);
                        if(p==properties.end()||!lineage.count(p->second.first->path)||arrayIndex<0||arrayIndex>=p->second.second->array||
                           !p->second.second->repIndex||*p->second.second->repIndex+arrayIndex!=i)validRep=false;
                        else{if(i)repRows.push_back(',');repRows+="{\"rep_index\":";repRows+=std::to_string(i);repRows+=",\"owner\":";appendQuote(repRows,p->second.first->path);repRows+=",\"property\":";appendQuote(repRows,p->second.second->name);repRows+=",\"array_index\":";repRows+=std::to_string(arrayIndex);repRows.push_back('}');}
                    }
                }
                if(validRpc||validRep)classNetworkTables.push_back("{\"class\":"+quote(t.path)+",\"kind\":"+quote(validRpc?"class_net_fields":"class_reps")+",\"header_offset\":"+std::to_string(offset)+",\"entries\":["+(validRpc?rpcRows:repRows)+"]}");
            }
        }
    }
    std::string systematicNetworkJson()const {
        const std::string target="/Script/HTGame.SystematicGameFeaturesComponent";
        std::map<std::string,const Type*> classes;
        for(const auto& type:types)if(type.kind=="class")classes[type.path]=&type;
        std::set<std::string> hierarchy;auto path=target;
        while(!path.empty()&&hierarchy.size()<64&&hierarchy.insert(path).second){
            const auto it=classes.find(path);if(it==classes.end())break;path=it->second->super;
        }
        bool first=true,targetObserved=false;
        std::string result="{\"target_class\":"+quote(target)+",\"cache_chain\":[";
        for(const auto& cache:runtimeNetwork.cacheRecords)if(hierarchy.count(cache.classPath)){
            if(!first)result+=',';first=false;result+=cache.json;
            if(cache.classPath==target)targetObserved=true;
        }
        result+="],\"target_functions\":{";
        const std::array<const char*,3> requested={"ClientGameFeaturesToReadyForActivate","ClientOnSystematicGameFeatureActivated","ServerSetupSystematicGameFeatures"};
        bool complete=targetObserved;
        for(const auto& ancestor:hierarchy){
            bool observed=false;for(const auto& cache:runtimeNetwork.cacheRecords)if(cache.classPath==ancestor)observed=true;
            complete=complete&&observed;
        }
        for(std::size_t i=0;i<requested.size();++i){
            if(i)result+=',';result+=quote(requested[i])+":{\"observations\":[";
            bool observed=false;
            for(const auto& cache:runtimeNetwork.cacheRecords)if(cache.classPath==target)
                for(const auto& entry:cache.entries)if(entry.path==target+"."+requested[i]){
                    if(observed)result+=',';observed=true;
                    result+="{\"field_net_index\":"+std::to_string(entry.fieldNetIndex)+
                        ",\"cache_address\":"+quote(hex(cache.address))+",\"incompatible\":"+(entry.incompatible?"true":"false")+"}";
                    if(entry.incompatible)complete=false;
                }
            complete=complete&&observed;
            result+="],\"status\":"+quote(observed?"runtime_observed":"not_observed")+"}";
        }
        return result+"},\"status\":"+quote(complete?"runtime_observed":targetObserved?"partial":"not_observed")+
            ",\"packet_verified\":false}";
    }
    std::string networkJson()const {
        std::string out="{\"format\":\"EbonNetwork-v1\",\"rpc_count\":"+std::to_string(rpcCount)+",\"replicated_property_count\":"+std::to_string(replicatedPropertyCount)+",\"rpcs\":[";
        bool first=true;
        for(const auto& t:types)if(t.kind=="function"&&t.flags&&(*t.flags&0x40)){
            if(!first)out+=',';first=false;
            const auto f=*t.flags;
            const auto direction=(f&0x200000)?"server":((f&0x1000000)?"client":((f&0x4000)?"multicast":"unspecified"));
            out+="{\"path\":"+quote(t.path)+",\"flags\":"+quote(hex(f))+",\"direction\":"+quote(direction)+",\"reliable\":"+((f&0x80)?"true":"false")+",\"rpc_id\":"+(t.rpcId?std::to_string(*t.rpcId):"null")+",\"rpc_response_id\":"+(t.rpcResponseId?std::to_string(*t.rpcResponseId):"null")+",\"field_net_index\":null}";
        }
        out+="],\"properties\":[";first=true;
        for(const auto& t:types)if(t.kind=="class")for(const auto& p:t.fields)if(p.flags&0x20){
            if(!first)out+=',';first=false;
            out+="{\"owner\":"+quote(t.path)+",\"property\":"+quote(p.name)+",\"flags\":"+quote(hex(p.flags))+",\"rep_index\":"+(p.repIndex?std::to_string(*p.repIndex):"null")+",\"rep_condition\":"+(p.repCondition?std::to_string(*p.repCondition):"null")+",\"rep_notify\":"+(p.repNotify.empty()?"null":quote(p.repNotify))+",\"rep_layout_handle\":null}";
        }
        out+="],\"class_tables\":[";for(std::size_t i=0;i<classNetworkTables.size();++i){if(i)out+=',';out+=classNetworkTables[i];}
        out+="],\"active_network_objects\":[";first=true;
        std::size_t writtenObjects=0;
        for(const auto& o:objects){
            if((writtenObjects++&255)==0)checkCancelled();
            if(o.name.compare(0,9,"Default__")==0)continue;
            if(o.className.find("NetDriver")==std::string::npos&&o.className.find("NetConnection")==std::string::npos&&o.className.find("ReplicationBridge")==std::string::npos)continue;
            if(!first)out+=',';first=false;out+="{\"path\":"+quote(o.path)+",\"class\":"+quote(o.className)+",\"address\":"+quote(hex(o.address))+"}";
        }
        out+="],\"layout_offsets\":{\"function_rpc_id\":"+std::to_string(l_.functionRpcId)+",\"function_rpc_response_id\":"+std::to_string(l_.functionRpcResponseId)+",\"property_rep_index\":"+std::to_string(l_.propertyRepIndex)+",\"property_rep_condition\":"+std::to_string(l_.propertyRepCondition)+",\"property_rep_notify\":"+std::to_string(l_.propertyRepNotify)+"}";
        out+=",\"runtime_cache_candidates\":[";for(std::size_t i=0;i<networkCacheCandidates.size();++i){if(i)out+=',';out+=networkCacheCandidates[i];}out+="]";
        out+=",\"runtime_cache_records\":[";for(std::size_t i=0;i<runtimeNetwork.cacheRecords.size();++i){if(i)out+=',';out+=runtimeNetwork.cacheRecords[i].json;}out+="]";
        out+=",\"systematic_game_features_component\":"+systematicNetworkJson();
        out+=",\"rep_layouts\":[";for(std::size_t i=0;i<runtimeNetwork.layouts.size();++i){if(i)out+=',';out+=runtimeNetwork.layouts[i];}out+="]";
        std::string reasons;for(const auto& reason:runtimeNetwork.budgetReasons){if(!reasons.empty())reasons+=',';reasons+=quote(reason);}
        out+=",\"runtime_scan\":{\"roots\":"+std::to_string(runtimeNetwork.roots)+",\"nodes\":"+std::to_string(runtimeNetwork.nodes)+",\"bytes\":"+std::to_string(runtimeNetwork.bytes)+",\"traversal_bytes\":"+std::to_string(runtimeNetwork.traversalBytes)+",\"layout_probes\":"+std::to_string(runtimeNetwork.layoutProbes)+",\"graph_retained\":"+(runtimeNetwork.graphRetained?"true":"false")+",\"read_failures\":"+std::to_string(runtimeNetwork.readFailures)+",\"incomplete_records\":"+std::to_string(runtimeNetwork.incompleteRecords)+",\"budget_reasons\":["+reasons+"],\"budget_exhausted\":"+(runtimeNetwork.budgetExhausted?"true":"false")+"}";
        return out+",\"runtime_mapping_status\":"+quote(runtimeNetwork.cacheRecords.empty()?"not_observed":"runtime_cache_observed")+",\"limitations\":[\"RPCId is UFunction service metadata, not an assumed wire FieldNetIndex\",\"RepIndex and class table positions are not FRepLayout handles\",\"FClassNetCache, FRepLayout and Iris handle mappings require an observed active network context\"]}\n";
    }
    void collectRuntimeNetworkCaches() {
        std::map<std::uint64_t,NetworkRuntimeClass> classes;
        std::map<std::uint64_t,NetworkRuntimeField> fields;
        std::set<std::uint64_t> allObjects;
        std::vector<std::uint64_t> roots;
        std::map<std::uint64_t,unsigned> rootSizes;
        std::set<std::uint64_t> rootSet;
        for(const auto& o:objects){
            allObjects.insert(o.address);
        }
        std::map<std::string,const Type*> classesByPath;
        for(const auto& t:types){
            if(!t.complete)continue;
            if(t.kind=="class"){
                const auto it=objectMap_.find(t.address);
                if(it!=objectMap_.end()){
                    classes[t.address]={t.address,it->second.index,t.path,t.super};
                    classesByPath[t.path]=&t;
                }
            }
            if(t.kind=="function"&&t.flags&&(*t.flags&0x40))fields[t.address]={t.address,t.path,t.path.substr(0,t.path.rfind('.')),0,true,1};
            for(const auto& p:t.fields){
                fields[p.address]={p.address,t.path+"."+p.name,t.path,p.offset,false,p.element,p.array};
                for(const auto& inner:p.innerFields)fields[inner.address]=inner;
            }
        }
        const auto addRoot=[&](const Object& object,const NetworkRuntimeClass* cls){
            if(!rootSet.insert(object.address).second)return;
            roots.push_back(object.address);
            unsigned size=4096;
            if(cls){const auto type=classesByPath.find(cls->path);if(type!=classesByPath.end()&&type->second->size)
                size=(unsigned)std::min<std::int32_t>(std::max<std::int32_t>(*type->second->size,1),65536);}
            rootSizes[object.address]=size;
        };
        // Queue the active network driver first. UObject pointers are excluded
        // from generic graph expansion below, so important replication owners
        // must also be explicit roots rather than merely reachable UObjects.
        for(const auto& o:objects){
            if(o.name.compare(0,9,"Default__")==0||o.className.find("NetDriver")==std::string::npos)continue;
            const auto cls=classes.find(o.klass);addRoot(o,cls==classes.end()?nullptr:&cls->second);
        }
        for(const auto& o:objects){
            if(o.name.rfind("Default__",0)==0)continue;
            auto cls=classes.find(o.klass);std::set<std::string> lineage;bool target=false;
            for(auto ancestor=cls;ancestor!=classes.end()&&lineage.insert(ancestor->second.path).second;){
                if(ancestor->second.path=="/Script/HTGame.SystematicGameFeaturesComponent"){target=true;break;}
                auto parent=classesByPath.find(ancestor->second.super);
                if(parent==classesByPath.end())break;ancestor=classes.find(parent->second->address);
            }
            if(!target)continue;
            std::uint32_t flags=0;
            if(read(o.address,l_.objFlags,flags)&&(flags&0x30u))continue;
            addRoot(o,cls==classes.end()?nullptr:&cls->second);
            const Object* owner=&o;std::set<std::uint64_t> seen;
            for(unsigned n=0;n<16;++n){
                std::uint64_t outer=0;if(!read(owner->address,l_.objOuter,outer)||!seen.insert(outer).second)break;
                const auto next=objectMap_.find(outer);if(next==objectMap_.end())break;owner=&next->second;
                auto ownerClass=classes.find(owner->klass);
                addRoot(*owner,ownerClass==classes.end()?nullptr:&ownerClass->second);
            }
        }
        const std::set<std::string> focusPaths={
            "/Script/Engine.ActorChannel",
            "/Script/Engine.NetConnection",
            "/Script/Engine.ReplicationBridge",
            "/Script/Engine.PlayerState",
            "/Script/Engine.GameStateBase",
            "/Script/Engine.WorldDataLayers",
            "/Script/HTGame.HTPlayerCharacter",
            "/Script/HTGame.SystematicGameFeaturesComponent",
            "/Script/HTGame.HTSystematicComponent",
            "/Script/HTGame.HTPlayerController",
            "/Script/Engine.CharacterMovementComponent",
            "/Script/HTGame.HTPlayerCharacterMovementComponent",
            "/Script/HTGame.HTAbilitySystemComponent",
            "/Script/HTGame.HTAttributeComponent",
            "/Script/HTGame.HTAbilityComponent",
            "/Script/HTGame.HTSkillEffectComponent",
            "/Script/HTGame.HTCharacterStateManagerComponent",
            "/Script/GameplayAbilities.AbilitySystemComponent",
            "/Script/HTGame.GameplayAttributeSet",
            "/Script/HTGame.HTPlayerAttributeSet",
            "/Script/HTGame.HTCharacterAttributeSet"
        };
        const auto focusedClass=[&](std::uint64_t address){
            std::set<std::string> seen;auto current=classes.find(address);
            while(current!=classes.end()&&seen.size()<64&&seen.insert(current->second.path).second){
                if(focusPaths.count(current->second.path))return true;
                const auto parent=classesByPath.find(current->second.super);
                if(parent==classesByPath.end())break;
                current=classes.find(parent->second->address);
            }
            return false;
        };
        const auto activeCandidate=[](const Object& o){
            return o.path.rfind("/Engine/Transient.",0)==0||o.path.find(".PersistentLevel.")!=std::string::npos||
                   o.path.rfind("/Temp/",0)==0;
        };
        std::set<std::uint64_t> focusedClassRoots;
        for(const auto& o:objects){
            if(o.name.compare(0,9,"Default__")==0||rootSet.count(o.address)||!activeCandidate(o))continue;
            const auto cls=classes.find(o.klass);
            if(cls==classes.end()||!focusedClass(o.klass))continue;
            // One live instance is enough to reach a class's shared layout;
            // retain every ActorChannel because each owns a different actor
            // replicator and can expose a distinct target layout.
            if(cls->second.path!="/Script/Engine.ActorChannel"&&!focusedClassRoots.insert(o.klass).second)continue;
            addRoot(o,&cls->second);
        }
        std::vector<std::string> replicatedActorPaths;
        const auto actorChannelType=classesByPath.find("/Script/Engine.ActorChannel");
        const Property* channelActorProperty=nullptr;
        if(actorChannelType!=classesByPath.end())for(const auto& property:actorChannelType->second->fields)
            if(property.name=="Actor"&&property.type=="ObjectProperty"){channelActorProperty=&property;break;}
        if(channelActorProperty)for(const auto& o:objects){
            if(!rootSet.count(o.address)||o.name.compare(0,9,"Default__")==0)continue;
            const auto cls=classes.find(o.klass);
            if(cls==classes.end()||cls->second.path!="/Script/Engine.ActorChannel")continue;
            std::uint64_t actorAddress=0;
            if(!read(o.address,channelActorProperty->offset,actorAddress)||!objectMap_.count(actorAddress))continue;
            const auto& actor=objectMap_.at(actorAddress);
            const auto actorClass=classes.find(actor.klass);
            if(actorClass==classes.end())continue;
            addRoot(actor,&actorClass->second);
            replicatedActorPaths.push_back(actor.path);
        }
        for(const auto& o:objects){
            if(o.name.compare(0,9,"Default__")==0||rootSet.count(o.address)||!activeCandidate(o))continue;
            bool belongsToReplicatedActor=false;
            for(const auto& actorPath:replicatedActorPaths){
                if(o.path.size()>actorPath.size()&&o.path.compare(0,actorPath.size(),actorPath)==0&&o.path[actorPath.size()]=='.'){
                    belongsToReplicatedActor=true;break;
                }
            }
            if(!belongsToReplicatedActor)continue;
            const auto cls=classes.find(o.klass);
            if(cls!=classes.end()&&focusedClass(o.klass))addRoot(o,&cls->second);
        }
        const std::function<void()> check=[&](){checkDeadline();};
        NetworkRuntimeDecoder decoder(mem_,classes,fields,check);
        const bool unboundedCapture=config_.number("sdk_unbounded_capture",0)!=0;
        const auto scanMs=unboundedCapture?0:config_.number("network_scan_budget_ms",20000);
        if(!unboundedCapture&&(scanMs<1000||scanMs>120000))throw std::runtime_error("network_scan_budget_ms must be in 1000..120000");
        const auto bounded=[&](const char* key,std::int64_t fallback,std::int64_t low,std::int64_t high){
            const auto n=config_.number(key,fallback);
            if(n<low||n>high)throw std::runtime_error(std::string(key)+" outside supported bounds");return n;
        };
        NetworkScanLimits limits;
        if(unboundedCapture){
            limits.maxNodes=std::numeric_limits<std::size_t>::max();
            limits.maxQueuedNodes=std::numeric_limits<std::size_t>::max();
            limits.maxBytes=std::numeric_limits<std::size_t>::max();
            limits.maxTraversalBytes=std::numeric_limits<std::size_t>::max();
            limits.maxDepth=std::numeric_limits<unsigned>::max();
            limits.retainGraph=true;
        }else{
            limits.maxNodes=(std::size_t)bounded("network_max_nodes",32768,1,262144);
            limits.maxQueuedNodes=(std::size_t)bounded("network_max_queue",65536,1,524288);
            limits.maxBytes=(std::size_t)bounded("network_evidence_mb",16,1,64)*1024*1024;
            limits.maxTraversalBytes=(std::size_t)bounded("network_traversal_mb",64,1,512)*1024*1024;
            limits.maxDepth=(unsigned)bounded("network_max_depth",4,1,8);
            limits.retainGraph=bounded("network_capture_graph",1,0,1)!=0;
        }
        ULONGLONG lastProgress=0;
        const auto reportNetworkProgress=[&](const NetworkScanProgress& progress){
            networkScanProgress=progress;
            progressDone=progress.nodes;
            progressTotal=progress.nodes+progress.pendingNodes;
            const auto now=GetTickCount64();
            if(progressPhase!="network_runtime"||now-lastProgress>=1000){
                lastProgress=now;
                report("network_runtime",progressDone,progressTotal);
            }
        };
        runtimeNetwork=decoder.scan(roots,module_,(unsigned)scanMs,allObjects,rootSizes,limits,reportNetworkProgress);
        networkCacheCandidates=runtimeNetwork.caches;
    }
    void collectNetworkCodeEvidence() {
        std::vector<CodeEvidenceTypeSummary> summary;
        summary.reserve(types.size());
        for(const auto& t:types){
            summary.push_back({t.kind,t.name,t.path,t.super,t.address,t.size,t.flags,t.nativeRva});
        }
        const std::function<void()> check=[&](){checkDeadline();};
        const std::function<void(std::uint64_t,std::uint64_t)> progress=[&](std::uint64_t done,std::uint64_t total){
            report("network_code_evidence",done,total);
        };
        codeEvidence=ebon::collectNetworkCodeEvidence(mem_,config_,module_,moduleSha256,summary,runtimeVtableRecords,check,nullptr,progress);
        std::map<std::uint64_t,std::uint64_t> existing;
        for(const auto& blk:runtimeNetwork.blocks){
            if(!blk.second.empty())existing[blk.first]=blk.first+blk.second.size();
        }
        for(const auto& blk:codeEvidence.blocks){
            if(blk.bytes.empty())continue;
            const auto start=blk.address,end=start+blk.bytes.size();
            auto it=existing.upper_bound(start);
            if(it!=existing.begin()&&std::prev(it)->second>start)continue;
            if(it!=existing.end()&&it->first<end)continue;
            runtimeNetwork.blocks.push_back({start,blk.bytes});
            existing[start]=end;
        }
    }
    std::string networkEvidenceJson()const {
        const auto appendBytes=[&](std::string& dst,std::uint64_t address,std::size_t count){
            std::uint8_t stackBuf[512]{};
            if(count<=sizeof(stackBuf)){
                if(!mem_.copy(address,stackBuf,count)){dst+="null";return;}
                dst.push_back('"');appendHexBytes(dst,stackBuf,count);dst.push_back('"');
                return;
            }
            std::vector<unsigned char> data(count);
            if(!mem_.copy(address,data.data(),count)){dst+="null";return;}
            dst.push_back('"');appendHexBytes(dst,data.data(),count);dst.push_back('"');
        };
        std::string out;out.reserve(1024*1024);
        out+="{\"format\":\"EbonNetworkEvidence-v1\",\"properties\":[";bool first=true;
        std::unordered_set<std::string> owners;
        for(const auto& t:types)if(t.kind=="class")for(const auto& p:t.fields)if(p.flags&0x20){
            if(!first)out.push_back(',');first=false;owners.insert(t.path);
            out+="{\"owner\":";appendQuote(out,t.path);out+=",\"name\":";appendQuote(out,p.name);
            out+=",\"address\":\"";appendHex(out,p.address);out+="\",\"bytes\":";appendBytes(out,p.address,112);out.push_back('}');
        }
        out+="],\"functions\":[";first=true;
        for(const auto& t:types)if(t.kind=="function"&&t.flags&&(*t.flags&0x40)){
            if(!first)out.push_back(',');first=false;owners.insert(t.path.substr(0,t.path.rfind('.')));
            out+="{\"path\":";appendQuote(out,t.path);out+=",\"bytes\":";appendBytes(out,t.address+176,48);out+=",\"start_offset\":176}";
        }
        out+="],\"classes\":[";first=true;
        for(const auto& t:types)if(t.kind=="class"&&owners.count(t.path)){
            if(!first)out.push_back(',');first=false;
            out+="{\"path\":";appendQuote(out,t.path);out+=",\"address\":\"";appendHex(out,t.address);out+="\",\"bytes\":";appendBytes(out,t.address,512);out.push_back('}');
        }
        out+="],\"code_evidence_file\":\"network_code_evidence.json\",\"module_code_blocks\":"+std::to_string(codeEvidence.blocks.size())+
            ",\"module_code_bytes\":"+std::to_string(codeEvidence.totalBytes)+
            ",\"struct_ops_count\":"+std::to_string(codeEvidence.structOps.size())+"}\n";
        return out;
    }
    void write(const std::filesystem::path& out,bool ok)const {
        std::filesystem::create_directories(out);save(out/"dump_state.json","{\"status\":\"writing\",\"success\":false}\n");
        std::vector<char> ioBuf(1024*1024);
        std::string line;
        line.reserve(65536);
        {
            const auto objFile=out/"objects.jsonl";
            std::ofstream os(objFile,std::ios::binary|std::ios::trunc);
            os.rdbuf()->pubsetbuf(ioBuf.data(),ioBuf.size());
            if(!os)throw std::runtime_error("cannot write "+objFile.u8string());
            std::size_t writtenObjects=0;
            for(const auto& o:objects){
                if((writtenObjects++&255)==0)checkCancelled();
                std::uint64_t outer=0;std::uint32_t flags=0;
                read(o.address,l_.objOuter,outer);const bool flagsRead=read(o.address,l_.objFlags,flags);
                const auto parent=objectMap_.find(outer),klass=objectMap_.find(o.klass);
                line.clear();
                line+="{\"index\":";line+=std::to_string(o.index);
                line+=",\"address\":\"";appendHex(line,o.address);
                line+="\",\"path\":";appendQuote(line,o.path);
                line+=",\"name\":";appendQuote(line,o.name);
                line+=",\"class\":";appendQuote(line,o.className);
                line+=",\"class_path\":";if(klass==objectMap_.end())line+="null";else appendQuote(line,klass->second.path);
                line+=",\"outer\":";if(parent==objectMap_.end())line+="null";else appendQuote(line,parent->second.path);
                line+=",\"object_flags\":";if(flagsRead){line.push_back('"');appendHex(line,flags);line.push_back('"');}else line+="null";
                line+=",\"is_default_subobject\":";line+=(flagsRead?((flags&0x00040000u)?"true":"false"):"null");
                line+="}\n";
                os.write(line.data(),(std::streamsize)line.size());
            }
            if(!os.flush())throw std::runtime_error("cannot write "+objFile.u8string());
        }
        {
            const auto typeFile=out/"types.jsonl";
            std::ofstream ts(typeFile,std::ios::binary|std::ios::trunc);
            ts.rdbuf()->pubsetbuf(ioBuf.data(),ioBuf.size());
            if(!ts)throw std::runtime_error("cannot write "+typeFile.u8string());
            std::size_t writtenTypes=0;
            for(const auto& t:types){
                if((writtenTypes++&255)==0)checkCancelled();
                line.clear();
                line+="{\"kind\":";appendQuote(line,t.kind);
                line+=",\"name\":";appendQuote(line,t.name);
                line+=",\"path\":";appendQuote(line,t.path);
                line+=",\"address\":\"";appendHex(line,t.address);
                line+="\",\"size\":";line+=(t.size?std::to_string(*t.size):"null");
                line+=",\"alignment\":";line+=(t.alignment?std::to_string(*t.alignment):"null");
                line+=",\"parameter_size\":";line+=(t.parameterSize?std::to_string(*t.parameterSize):"null");
                line+=",\"super\":";if(t.super.empty())line+="null";else appendQuote(line,t.super);
                line+=",\"flags\":";if(t.flags){line.push_back('"');appendHex(line,*t.flags);line.push_back('"');}else line+="null";
                line+=",\"rpc_id\":";line+=(t.rpcId?std::to_string(*t.rpcId):"null");
                line+=",\"rpc_response_id\":";line+=(t.rpcResponseId?std::to_string(*t.rpcResponseId):"null");
                line+=",\"native_rva\":";if(t.nativeRva){line.push_back('"');appendHex(line,*t.nativeRva);line.push_back('"');}else line+="null";
                line+=",\"complete\":";line+=(t.complete?"true":"false");
                line+=",\"fields\":[";
                for(std::size_t i=0;i<t.fields.size();++i){if((i&255)==0)checkCancelled();if(i)line.push_back(',');appendPropertyJson(line,t.fields[i]);}
                line+="],\"enum_values\":[";
                for(std::size_t i=0;i<t.enumValues.size();++i){if(i)line.push_back(',');line+="{\"name\":";appendQuote(line,t.enumValues[i].first);line+=",\"value\":";line+=std::to_string(t.enumValues[i].second);line.push_back('}');}
                line+="]}\n";
                ts.write(line.data(),(std::streamsize)line.size());
            }
            if(!ts.flush())throw std::runtime_error("cannot write "+typeFile.u8string());
        }
        {
            const auto evFile=out/"reflection_evidence.json";
            std::ofstream es(evFile,std::ios::binary|std::ios::trunc);
            es.rdbuf()->pubsetbuf(ioBuf.data(),ioBuf.size());
            if(!es)throw std::runtime_error("cannot write "+evFile.u8string());
            line.clear();
            line+="{\"format\":\"EbonReflectionEvidence-v1\",\"module_sha256\":";appendQuote(line,moduleSha256);
            line+=",\"size_offset\":";line+=std::to_string(l_.structSize);
            line+=",\"alignment_offset\":";line+=std::to_string(l_.structAlignment);
            line+=",\"alignment_width\":";line+=std::to_string(l_.structAlignmentWidth);
            line+=",\"types\":[";
            es.write(line.data(),(std::streamsize)line.size());
            bool firstEvidence=true;
            std::size_t evidenceTypes=0;
            for(const auto& type:types){
                if((evidenceTypes++&255)==0)checkCancelled();
                if(type.headerEvidence.empty())continue;
                line.clear();
                if(!firstEvidence)line.push_back(',');firstEvidence=false;
                line+="{\"path\":";appendQuote(line,type.path);
                line+=",\"address\":\"";appendHex(line,type.address);
                line+="\",\"bytes\":";appendQuote(line,type.headerEvidence);
                line.push_back('}');
                es.write(line.data(),(std::streamsize)line.size());
            }
            es.write("],\"properties\":[",16);
            bool firstProperty=true;
            for(std::size_t typeIndex=0;typeIndex<types.size();++typeIndex){
                const auto& type=types[typeIndex];
                if((typeIndex&255)==0)checkCancelled();
                for(const auto& field:type.fields){
                    if(field.headerEvidence.empty())continue;
                    line.clear();
                    if(!firstProperty)line.push_back(',');firstProperty=false;
                    line+="{\"owner\":";appendQuote(line,type.path);
                    line+=",\"name\":";appendQuote(line,field.name);
                    line+=",\"address\":\"";appendHex(line,field.address);
                    line+="\",\"bytes\":";appendQuote(line,field.headerEvidence);
                    line.push_back('}');
                    es.write(line.data(),(std::streamsize)line.size());
                }
            }
            es.write("]}\n",3);
            if(!es.flush())throw std::runtime_error("cannot write "+evFile.u8string());
        }
        writeNetwork(out);
        writeState(out,ok);
    }
    void writeNetwork(const std::filesystem::path& out)const {
        checkCancelled();
        save(out/"network_metadata.json",networkJson());
        checkCancelled();
        save(out/"network_evidence.json",networkEvidenceJson());
        checkCancelled();
        save(out/"network_code_evidence.json",networkCodeEvidenceJson(codeEvidence,module_,moduleSha256));
        std::string blockIndex="{\"format\":\"EbonNetworkMemory-v1\",\"blocks\":[",memoryBytes;
        for(std::size_t i=0;i<runtimeNetwork.blocks.size();++i){
            if((i&255)==0)checkCancelled();
            const auto& block=runtimeNetwork.blocks[i];if(i)blockIndex+=',';
            blockIndex+="{\"address\":"+quote(hex(block.first))+",\"offset\":"+std::to_string(memoryBytes.size())+",\"size\":"+std::to_string(block.second.size())+"}";
            memoryBytes.append(reinterpret_cast<const char*>(block.second.data()),block.second.size());
        }
        save(out/"network_memory.bin",memoryBytes);save(out/"network_memory.json",blockIndex+"]}\n");

    }
    // Progress/failure states do not create empty metadata files or claim a successful dump.
    void writeState(const std::filesystem::path& out,bool ok,const std::string& status="")const {
        std::filesystem::create_directories(out);
        auto array=[](const auto& list){std::string s="[";for(std::size_t i=0;i<list.size();++i){if(i)s+=',';s+=quote(list[i]);}return s+"]";};
        std::vector<std::string> pools,arrays;for(auto p:poolCandidates)pools.push_back(hex(p-module_.base));for(auto p:arrayCandidates)arrays.push_back(hex(p-module_.base));
        std::ostringstream state;state<<"{\n  \"format\":\"EbonReflection-v1\",\n  \"status\":"<<quote(!status.empty()?status:(!ok?"failed":(optionalUnresolved.empty()?"complete":"complete_with_unresolved")))<<",\n  \"success\":"<<(ok?"true":"false")<<",\n  \"layout_verified\":"<<(layoutVerified_?"true":"false")<<",\n  \"property_layout_verified\":"<<(propertyLayoutVerified_?"true":"false")<<",\n  \"build\":{\"module\":"<<quote(utf8(module_.name))<<",\"sha256\":"<<(moduleSha256.empty()?"null":quote(moduleSha256))<<"},\n  \"module_base\":"<<quote(hex(module_.base))<<",\n  \"name_pool_rva\":"<<(pool_?quote(hex(pool_-module_.base)):"null")<<",\n  \"object_array_rva\":"<<(objects_?quote(hex(objects_-module_.base)):"null")<<",\n  \"objects\":"<<objects.size()<<",\n  \"types\":"<<types.size()<<",\n  \"properties\":"<<propertyCount<<",\n  \"null_slots\":"<<nullSlots<<",\n  \"invalid_objects\":"<<invalidObjects<<",\n  \"errors\":"<<array(errors)<<",\n  \"unresolved\":"<<array(unresolved)<<",\n  \"optional_unresolved\":"<<array(optionalUnresolved)<<",\n  \"name_pool_candidates\":"<<array(pools)<<",\n  \"object_array_candidates\":"<<array(arrays)<<",\n  \"coverage\":\"loaded reflected objects only; asset and protocol coverage not established\"\n}\n";
        auto stateText=state.str();
        stateText.insert(stateText.find('\n')+1,"  \"sdk_validated_subset\": "+std::string(config_.number("sdk_live_capture",0)?"true":"false")+
            ",\n  \"excluded_types\": "+array(excludedTypes)+",\n");
        if(config_.number("sdk_unbounded_capture",0))stateText.insert(stateText.find('\n')+1,
            "  \"capture_timeout_seconds\": null,\n  \"unbounded_capture\": true,\n");
        else if(config_.number("sdk_live_capture",0))stateText.insert(stateText.find('\n')+1,
            "  \"capture_timeout_seconds\": "+std::to_string(config_.number("sdk_timeout_seconds",600))+",\n");
        std::ostringstream offsets;
        offsets<<"  "<<processEvent.json()<<",\n";
        if(networkScanProgress){
            const auto& progress=*networkScanProgress;
            offsets<<"  \"network_scan_progress\": {\"roots\":"<<progress.roots<<",\"nodes\":"<<progress.nodes
                   <<",\"pending_nodes\":"<<progress.pendingNodes<<",\"traversal_bytes\":"<<progress.traversalBytes
                   <<",\"evidence_bytes\":"<<progress.evidenceBytes<<"},\n";
        }
        offsets<<"  \"runtime_layout\": {\"ARRAY_COUNT\":"<<l_.numElements<<",\"ARRAY_CHUNKS\":"<<l_.chunks
               <<",\"ARRAY_NUM_CHUNKS\":"<<l_.numChunks<<",\"ELEMENTS_PER_CHUNK\":"<<l_.elementsPerChunk
               <<",\"ITEM_STRIDE\":"<<l_.itemStride<<",\"ITEM_OBJECT\":"<<l_.itemObject<<",\"ITEM_FLAGS\":"<<l_.itemFlags
               <<",\"ITEM_SERIAL\":"<<l_.itemSerial<<",\"INVALID_INTERNAL_FLAGS\":270532608"
               <<",\"OBJECT_INDEX\":"<<l_.objIndex<<",\"OBJECT_FLAGS\":"<<l_.objFlags<<",\"OBJECT_CLASS\":"<<l_.objClass
               <<",\"OBJECT_NAME\":"<<l_.objName<<",\"OBJECT_OUTER\":"<<l_.objOuter
               <<",\"NAME_BITS\":"<<l_.nameBits<<",\"NAME_STRIDE\":"<<l_.nameStride<<",\"NAME_SHIFT\":"<<l_.nameShift
               <<",\"NAME_WIDE\":"<<l_.nameWide<<",\"NAME_HEADER\":"<<l_.nameHeader<<",\"POOL_BLOCK\":"<<l_.poolBlock
               <<",\"POOL_CURSOR\":"<<l_.poolCursor<<",\"POOL_BLOCKS\":"<<l_.poolBlocks<<"},\n";
        offsets<<"  \"runtime_vtables\": [";
        for(std::size_t i=0;i<runtimeVtables.size();++i){if(i)offsets<<',';offsets<<runtimeVtables[i];}
        offsets<<"],\n";
        offsets<<"  \"invalid_object_samples\": "<<array(invalidObjectSamples)<<",\n"
               <<"  \"field_layout_probes\": "<<array(fieldLayoutProbes)<<",\n";
        offsets<<"  \"property_layout_inferred\": "<<(propertyLayoutInferred_?"true":"false")<<",\n"
               <<"  \"field_layout\": {\"class\":"<<l_.fieldClass<<",\"next\":"<<l_.fieldNext<<",\"name\":"<<l_.fieldName
               <<",\"array_dim\":"<<l_.propArray<<",\"element_size\":"<<l_.propElement<<",\"flags\":"<<l_.propFlags<<",\"offset\":"<<l_.propOffset<<"},\n";
        offsets<<"  \"function_layout_required\": "<<(functionObjectCount_?"true":"false")<<",\n"
               <<"  \"function_layout_verified\": "<<(functionLayoutVerified_?"true":"false")<<",\n"
               <<"  \"function_layout_inferred\": "<<(functionLayoutInferred_?"true":"false")<<",\n"
               <<"  \"function_layout\": {\"flags\":"<<l_.functionFlags<<",\"parameter_size\":"<<l_.functionParmsSize
               <<",\"native\":"<<l_.functionNative<<",\"samples\":"<<functionLayoutSamples_<<"},\n"
               <<"  \"function_layout_error\": "<<(functionLayoutFailure_.empty()?"null":quote(functionLayoutFailure_))<<",\n"
               <<"  \"function_layout_evidence\": "<<array(functionLayoutEvidence_)<<",\n";
        stateText.insert(stateText.find('\n')+1,offsets.str());
        stateText.insert(stateText.find('\n')+1,"  \"phase\": "+quote(progressPhase)+",\n  \"progress_done\": "+std::to_string(progressDone)+",\n  \"progress_total\": "+std::to_string(progressTotal)+",\n");
        if(ok)save(out/"offsets.json",stateText);
        save(out/"dump_state.json.tmp",stateText);
        // Windows readers may omit FILE_SHARE_DELETE. Their short-lived read
        // handle must not abort a capture which is publishing a checkpoint.
        for(unsigned attempt=0;;++attempt){
            if(MoveFileExW((out/"dump_state.json.tmp").c_str(),(out/"dump_state.json").c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))break;
            const auto error=GetLastError();
            if(attempt>=49||(error!=ERROR_SHARING_VIOLATION&&error!=ERROR_ACCESS_DENIED))
                throw std::runtime_error("cannot commit dump state, Win32="+std::to_string(error));
            Sleep(10);
        }
    }
};
} // namespace ebon
