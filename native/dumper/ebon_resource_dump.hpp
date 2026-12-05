#pragma once
#include <string_view>
#include "../sdk/ebon_reflection.hpp"
#include "ebon_resource_categories.hpp"
#include <cmath>
#include <limits>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>

namespace ebon::resources {

// No ProcessEvent, asset loading, game-thread calls or writes to target memory.
// Native containers are accepted only after their allocation bitmap and every
// live entry validate. A failed read remains an explicit unresolved value.
struct ArrayHeader {
    std::uint64_t data=0;
    std::int32_t num=0,capacity=0;
    bool operator==(const ArrayHeader& b)const{return data==b.data&&num==b.num&&capacity==b.capacity;}
};
static_assert(sizeof(ArrayHeader)==16);
struct SparseView {
    ArrayHeader header;
    std::vector<std::int32_t> live;
};
struct Descriptor {
    std::uint64_t field=0,inner=0,key=0,value=0;
    std::string type;
    std::int32_t size=0;
    const Type* target=nullptr;
    unsigned alignment=0,mask=0,byteOffset=0;
    bool enumSigned=false;
};

class Dumper {
    const MemoryReader& rawMemory_;
    PagedLiveReader memory_;
    Reflection& reflection_;
    const Config& config_;
    std::filesystem::path output_;
    std::unordered_map<std::uint64_t,const Type*> types_;
    std::unordered_map<std::string,const Type*> paths_;
    std::unordered_map<const Type*,std::uint32_t> typeMasks_;
    std::unordered_map<std::uint64_t,const Object*> objects_;
    std::unordered_map<std::uint64_t,Descriptor> descriptors_;
    std::map<std::string,std::ofstream> indexes_;
    std::ofstream manifest_,issues_,textValues_,references_;
    std::string location_;
    std::uint64_t values_=0,bytes_=0,maxValues_=0,maxBytes_=0;
    ULONGLONG deadline_=0;
    ULONGLONG nextProgress_=0;
    std::int32_t maxEntries_=0,maxString_=0;
    unsigned maxDepth_=0;
    std::size_t unresolved_=0,resources_=0,rows_=0,texts_=0;
    std::size_t maxExtraObjects_=0,extraExported_=0;

    std::map<std::string,std::size_t> counts_;
    struct CapturedBody {std::string file,kind;std::size_t rows=0,issues=0;};
    struct AssetReference {std::string root,source,target,kind;};
    std::unordered_map<std::string,CapturedBody> capturedBodies_;
    std::vector<AssetReference> assetReferences_;
    std::unordered_map<std::string,std::vector<AssetReference>> preCapturedRefs_;
    std::unordered_set<std::string> battleObjects_;
    mutable std::unordered_set<std::string> createdDirs_;
    mutable std::uint64_t liveResourceTick_=0;
    std::string captureRoot_;
    bool captureReferences_=false;
    bool recordPreCapturedRefs_=false;

    struct PendingBodyGuard {
        std::filesystem::path path;
        std::ofstream* stream=nullptr;
        bool committed=false;
        ~PendingBodyGuard(){
            if(!committed&&!path.empty()){
                if(stream&&stream->is_open())stream->close();
                std::error_code ec;
                std::filesystem::remove(path,ec);
            }
        }
    };
    static bool isUserPtr(std::uint64_t p,std::uint64_t alignMask=7){
        return p>=0x10000&&p<0x0000800000000000ull&&!(p&alignMask);
    }
    static bool plausibleCandidateText(const std::string& s){
        for(unsigned char c:s){
            if(c<0x20&&c!='\t'&&c!='\n'&&c!='\r')return false;
            if(c==0x7f)return false;
        }
        return true;
    }
    template<class T> bool readLive(std::uint64_t a,std::int64_t off,T& value,bool uncached=false)const{
        if(off<0||a+std::uint64_t(off)<a)return false;
        return uncached?rawMemory_.getUncached(a+std::uint64_t(off),value):memory_.get(a+std::uint64_t(off),value);
    }
    std::string liveName(std::uint64_t a,std::int64_t off,bool uncached=false)const{
        std::uint32_t id=0,number=0;
        if(!readLive(a,off,id,uncached)||!readLive(a,off+reflection_.layout().nameNumber,number,uncached))return {};
        return reflection_.resolveName(id,number);
    }

    std::int64_t option(const char* key,std::int64_t fallback,std::int64_t low,std::int64_t high)const{
        const auto n=config_.number(key,fallback);
        if(n<low||n>high)throw std::runtime_error(std::string(key)+" outside supported bounds");
        return n;
    }
    void checkpoint()const{
        if(GetTickCount64()>=deadline_)throw std::runtime_error("resource capture deadline exceeded");
        if(values_>=maxValues_)throw std::runtime_error("resource value budget exceeded");
    }
    void bufferBudget(const std::string& value)const{
        if(value.size()+1>maxBytes_-bytes_)throw std::runtime_error("resource output byte budget exceeded");
    }
    void line(std::ofstream& out,const std::string& value){
        if(value.size()+1>maxBytes_-bytes_)throw std::runtime_error("resource output byte budget exceeded");
        out<<value<<'\n';
        if(!out)throw std::runtime_error("resource output write failed");
        bytes_+=value.size()+1;
    }
    void prepareLiveObject(std::uint64_t address)const{
        if((++liveResourceTick_&63u)==0)memory_.reset();
        else memory_.invalidatePage(address);
    }
    void ensureDir(const std::filesystem::path& dir)const{
        if(dir.empty())return;
        const auto key=dir.u8string();
        if(createdDirs_.count(key))return;
        std::filesystem::create_directories(dir);
        createdDirs_.insert(key);
    }
    static const std::unordered_map<std::string,std::uint32_t>& knownBaseBits(){
        static const std::unordered_map<std::string,std::uint32_t> bits={
            {"/Script/Engine.DataTable",1u<<0},
            {"/Script/Engine.StringTable",1u<<1},
            {"/Script/Engine.DataAsset",1u<<2},
            {"/Script/Engine.World",1u<<3},
            {"/Script/Engine.Level",1u<<4},
            {"/Script/Engine.LevelStreaming",1u<<5},
            {"/Script/Engine.Actor",1u<<6},
            {"/Script/Engine.ActorComponent",1u<<7},
            {"/Script/Engine.CurveTable",1u<<8},
            {"/Script/Engine.CurveBase",1u<<9},
            {"/Script/Engine.Blueprint",1u<<10},
            {"/Script/AIModule.BehaviorTree",1u<<11},
            {"/Script/AIModule.BlackboardData",1u<<12},
            {"/Script/DeveloperSettings.DeveloperSettings",1u<<13},
            {"/Script/HTGame.SystematicGameFeaturesDataAsset",1u<<14},
            {"/Script/HTGame.SystematicGameFeaturesComponent",1u<<15},
            {"/Script/HTGame.HTPlayerCharacter",1u<<16},
            {"/Script/GameplayAbilities.AbilitySystemComponent",1u<<17},
            {"/Script/HTGame.MiniMapDataAsset",1u<<18},
        };
        return bits;
    }
    void initTypeMasks(){
        const auto& bits=knownBaseBits();
        typeMasks_.reserve(types_.size()+64);
        for(const auto& item:paths_){
            const Type* root=item.second;
            std::uint32_t mask=0;
            const Type* seen[64]{};
            std::size_t depth=0;
            for(const Type* cur=root;cur&&depth<64;){
                bool dup=false;
                for(std::size_t i=0;i<depth;++i)if(seen[i]==cur){dup=true;break;}
                if(dup)break;
                seen[depth++]=cur;
                if(!cur->fields.empty())mask|=(1u<<31);
                const auto b=bits.find(cur->path);
                if(b!=bits.end())mask|=b->second;
                auto p=paths_.find(cur->super);
                cur=(p==paths_.end())?nullptr:p->second;
            }
            typeMasks_[root]=mask;
        }
    }
    std::string raw(std::uint64_t address,std::size_t size)const{
        size=std::min<std::size_t>(size,64);
        std::uint8_t buffer[64]{};
        if(size&&!memory_.copy(address,buffer,size))return "null";
        std::string out;out.reserve(size*2+2);out.push_back('"');appendHexBytes(out,buffer,size);out.push_back('"');
        return out;
    }
    std::string unavailable(const std::string& reason,std::uint64_t address=0,std::size_t size=0){
        ++unresolved_;
        if(issues_.is_open()&&unresolved_<=1000)
            line(issues_,"{\"reason\":"+quote(reason)+",\"address\":"+quote(hex(address))+"}");
        return "{\"_unresolved\":"+quote(reason)+",\"address\":"+quote(hex(address))+",\"raw_hex\":"+raw(address,size)+"}";
    }
    bool header(std::uint64_t address,ArrayHeader& h,bool uncached=false)const{
        return (uncached?rawMemory_.getUncached(address,h):memory_.get(address,h))&&
            h.num>=0&&h.capacity>=h.num&&h.capacity<=maxEntries_*16&&
            h.num<=maxEntries_&&(!h.num||isUserPtr(h.data,3));
    }
    bool string(std::uint64_t address,std::string& result,bool uncached=false)const{
        ArrayHeader h;
        if(!(uncached?rawMemory_.getUncached(address,h):memory_.get(address,h))||
           h.num<0||h.num>maxString_||h.capacity<h.num||h.capacity>maxString_*16)return false;
        if(!h.num){result.clear();return true;}
        if(!isUserPtr(h.data,1))return false;
        std::wstring text(h.num,L'\0');
        if(!(uncached?rawMemory_.copyUncached(h.data,text.data(),text.size()*2):memory_.copy(h.data,text.data(),text.size()*2))||
           text.back()!=0)return false;
        text.pop_back();
        if(text.find(L'\0')!=text.npos)return false;
        try{result=utf8(text);}catch(...){return false;}
        ArrayHeader after;
        if(!rawMemory_.getUncached(address,after)||!(h==after)){memory_.reset();return false;}
        return true;
    }
    bool isA(const Type* type,const std::string& base)const{
        if(!type)return false;
        const auto& bits=knownBaseBits();
        const auto b=bits.find(base);
        if(b!=bits.end()){
            const auto tm=typeMasks_.find(type);
            if(tm!=typeMasks_.end())return (tm->second&b->second)!=0;
        }
        const Type* seen[64]{};std::size_t depth=0;
        for(;type&&depth<64;){
            for(std::size_t i=0;i<depth;++i)if(seen[i]==type)return false;
            seen[depth++]=type;
            if(type->path==base)return true;
            auto i=paths_.find(type->super);type=i==paths_.end()?nullptr:i->second;
        }
        return false;
    }
    bool hasFields(const Type* type)const{
        if(!type)return false;
        const auto tm=typeMasks_.find(type);
        if(tm!=typeMasks_.end())return (tm->second&(1u<<31))!=0;
        const Type* seen[64]{};std::size_t depth=0;
        for(;type&&depth<64;){
            for(std::size_t i=0;i<depth;++i)if(seen[i]==type)return false;
            seen[depth++]=type;
            if(!type->fields.empty())return true;
            auto i=paths_.find(type->super);type=i==paths_.end()?nullptr:i->second;
        }
        return false;
    }
    bool current(const Object& o)const{
        std::int32_t index=-1;std::uint64_t cls=0;
        return readLive(o.address,reflection_.layout().objIndex,index,true)&&index==o.index&&
            readLive(o.address,reflection_.layout().objClass,cls,true)&&cls==o.klass&&
            liveName(o.address,reflection_.layout().objName,true)==o.name;
    }
    unsigned alignment(const Descriptor& d)const{
        if(d.alignment)return d.alignment;
        if(d.target&&d.type=="StructProperty"&&d.target->alignment)return *d.target->alignment;
        if(d.type=="NameProperty")return 4;
        if(d.type=="StructProperty")return 0; // Never guess a struct's native map alignment.
        if(d.type=="BoolProperty"||d.type=="ByteProperty"||d.type=="Int8Property")return 1;
        if(d.type=="Int16Property"||d.type=="UInt16Property")return 2;
        if(d.type=="EnumProperty"&&(d.size==1||d.size==2||d.size==4||d.size==8))return (unsigned)d.size;
        if(d.type=="IntProperty"||d.type=="UInt32Property"||d.type=="FloatProperty")return 4;
        return 8;
    }
    static std::uint64_t align(std::uint64_t n,unsigned a){return (n+a-1)/a*a;}
    std::filesystem::path bodyPath(const std::string& identity)const{
        if(identity.empty()||identity.front()!='/'||identity.find('\\')!=std::string::npos)
            throw std::runtime_error("invalid resource object path: "+identity);
        const auto firstDot=identity.find('.');
        const auto package=identity.substr(1,firstDot==std::string::npos?std::string::npos:firstDot-1);
        if(package.empty()||package.front()=='/'||package.back()=='/'||package.find('/')==std::string::npos)
            throw std::runtime_error("invalid resource package path: "+identity);
        std::filesystem::path result="data";
        const auto lastSlash=package.rfind('/');
        const auto directory=package.substr(0,lastSlash);
        const auto firstSlash=package.find('/');
        std::size_t start=firstSlash!=std::string::npos&&package.substr(0,firstSlash)=="Game"?firstSlash+1:0;
        const auto validateComponent=[&](const std::string& part){
            if(part.empty()||part=="."||part==".."||part.back()=='.'||part.back()==' '||
               part.find_first_of("\\/:*?\"<>|")!=std::string::npos)
                throw std::runtime_error("unsafe resource path component: "+identity);
            std::string stem=part.substr(0,part.find('.'));
            for(auto& c:stem)if(c>='a'&&c<='z')c=static_cast<char>(c-'a'+'A');
            bool reserved=stem=="CON"||stem=="PRN"||stem=="AUX"||stem=="NUL";
            if(stem.size()==4&&(stem.rfind("COM",0)==0||stem.rfind("LPT",0)==0)&&stem[3]>='1'&&stem[3]<='9')
                reserved=true;
            if(reserved)throw std::runtime_error("reserved device name in resource path: "+identity);
        };
        while(start<directory.size()){
            const auto slash=directory.find('/',start);
            const auto part=directory.substr(start,slash==std::string::npos?std::string::npos:slash-start);
            validateComponent(part);
            result/=part;
            if(slash==std::string::npos)break;
            start=slash+1;
        }
        auto objectSuffix=firstDot==std::string::npos?std::string():identity.substr(firstDot+1);
        const auto packageName=package.substr(package.rfind('/')+1);
        if(objectSuffix==packageName)objectSuffix.clear();
        else if(objectSuffix.rfind(packageName+".",0)==0)objectSuffix.erase(0,packageName.size()+1);
        if(!objectSuffix.empty()){
            std::size_t objectStart=0;
            while(objectStart<objectSuffix.size()){
                const auto dot=objectSuffix.find('.',objectStart);
                auto part=objectSuffix.substr(objectStart,dot==std::string::npos?std::string::npos:dot-objectStart);
                for(std::size_t colon=part.find(':');colon!=std::string::npos;colon=part.find(':',colon+3))
                    part.replace(colon,1,"%3A");
                validateComponent(part);
                objectSuffix.replace(objectStart, dot==std::string::npos?objectSuffix.size()-objectStart:dot-objectStart,part);
                if(dot==std::string::npos)break;
                objectStart+=part.size()+1;
            }
        }
        result/=packageName+(objectSuffix.empty()?std::string():"."+objectSuffix)+".jsonl";
        // A widget's Outer chain can exceed the filesystem's per-component
        // limit even when the capture directory is short. Keep its identity
        // in the JSON/manifest and use a stable short filename in that case.
        if(result.native().size()>180){
            std::uint64_t hash=14695981039346656037ull;
            for(const unsigned char byte:identity){hash^=byte;hash*=1099511628211ull;}
            std::ostringstream name;name<<"object_"<<std::hex<<std::setfill('0')<<std::setw(16)<<hash<<".jsonl";
            return std::filesystem::path("data")/"_long"/name.str();
        }
        return result;
    }
    std::string prepareBodyPath(const std::string& identity)const{
        const auto relative=bodyPath(identity);
        const auto destination=output_/relative;
        ensureDir(destination.parent_path());
        if(std::filesystem::exists(destination))
            throw std::runtime_error("resource output path collision: "+relative.generic_string());
        return relative.generic_string();
    }
    static bool structMatchesElementSize(const Type& target,std::int32_t elementSize){
        if(target.kind!="struct"||!target.size||*target.size<0)return false;
        if(*target.size==elementSize||(*target.size==0&&elementSize==1))return true;
        if(*target.size>0&&target.alignment){
            const auto align=*target.alignment;
            if(align==1||align==2||align==4||align==8||align==16||align==32||align==64)
                return ((*target.size+align-1)/align)*align==static_cast<std::uint64_t>(elementSize);
        }
        return false;
    }
    Descriptor describe(std::uint64_t field){
        auto cached=descriptors_.find(field);if(cached!=descriptors_.end())return cached->second;
        Descriptor d;d.field=field;
        const auto& l=reflection_.layout();std::uint64_t cls=0;
        if(!reflection_.read(field,l.fieldClass,cls))return d;
        d.type=reflection_.name(cls,l.fieldClassName);
        if(!reflection_.read(field,l.propElement,d.size)||d.size<1||d.size>l.maxTypeSize){d.type.clear();return d;}
        const auto extra=l.propOffset+0x2c;
        if(d.type=="StructProperty"||d.type=="EnumProperty"||d.type=="ByteProperty"){
            std::set<const Type*> candidates;
            for(auto off=extra;off<=extra+32;off+=8){
                std::uint64_t p=0;if(!reflection_.read(field,off,p))continue;
                auto i=types_.find(p);if(i==types_.end())continue;
                if((d.type=="StructProperty"&&structMatchesElementSize(*i->second,d.size))||
                   (d.type!="StructProperty"&&i->second->kind=="enum"))candidates.insert(i->second);
            }
            if(candidates.size()==1)d.target=*candidates.begin();
        }
        if(d.type=="BoolProperty"){
            unsigned char b[4]{};
            if(memory_.copy(field+extra,b,4)&&b[0]>=1&&b[0]<=8&&b[1]<b[0]&&b[2]&&!(b[2]&(b[2]-1))&&
               b[3]&&(b[3]==255||b[3]==b[2])){d.mask=b[3];d.byteOffset=b[1];}
        }
        if(d.type=="ArrayProperty"){
            for(auto off=extra;off<=extra+32;off+=8){
                std::uint64_t p=0,owner=0,childClass=0;
                if(!reflection_.read(field,off,p)||!reflection_.read(p,16,owner)||(owner&~std::uint64_t(1))!=field||
                   !reflection_.read(p,l.fieldClass,childClass))continue;
                const auto type=reflection_.name(childClass,l.fieldClassName);
                if(type.size()>8&&type.substr(type.size()-8)=="Property"){d.inner=p;break;}
            }
        }
        if(d.type=="MapProperty"){reflection_.read(field,extra,d.key);reflection_.read(field,extra+8,d.value);}
        if(d.type=="SetProperty"||d.type=="EnumProperty")reflection_.read(field,extra,d.inner);
        if(d.type=="EnumProperty"){
            if(d.inner){
                std::uint64_t innerCls=0;
                if(reflection_.read(d.inner,l.fieldClass,innerCls)){
                    const auto innerType=reflection_.name(innerCls,l.fieldClassName);
                    d.enumSigned=(innerType=="Int8Property"||innerType=="Int16Property"||
                                  innerType=="IntProperty"||innerType=="Int64Property");
                }
            }else if(d.target&&d.size>0&&d.size<8){
                const auto signBit=std::int64_t(1ull<<(unsigned(d.size)*8-1));
                bool hasNeg=false,hasHighPos=false;
                for(const auto& e:d.target->enumValues){
                    if(e.second<0)hasNeg=true;
                    if(e.second>=signBit)hasHighPos=true;
                }
                d.enumSigned=hasNeg&&!hasHighPos;
            }
        }
        descriptors_[field]=d;return d;
    }
    template<class T> std::string number(std::uint64_t address){
        T v{};if(!memory_.get(address,v))return unavailable("unreadable numeric value",address,sizeof(T));
        if constexpr(std::is_floating_point_v<T>){if(!std::isfinite(v))return unavailable("non-finite numeric value",address,sizeof(T));}
        std::ostringstream s;s<<std::setprecision(std::numeric_limits<T>::max_digits10?std::numeric_limits<T>::max_digits10:20);
        if constexpr(std::is_same_v<T,std::int8_t>||std::is_same_v<T,std::uint8_t>)s<<(int)v;else s<<v;
        return s.str();
    }
    std::string structure(std::uint64_t address,const Type& type,unsigned depth,std::set<std::string> lineage={}){
        if(depth>maxDepth_)return unavailable("struct depth limit",address,type.size.value_or(0));
        if(!lineage.insert(type.path).second)return unavailable("struct inheritance cycle",address);
        // FInstancedStruct stores the dynamic UScriptStruct and owned memory.
        if(type.path=="/Script/CoreUObject.InstancedStruct"&&type.size==16){
            std::uint64_t schema=0,data=0;
            if(!memory_.get(address,schema)||!memory_.get(address+8,data))return unavailable("unreadable instanced struct",address,16);
            if(!schema&&!data)return "null";
            auto i=types_.find(schema);
            if(!data||i==types_.end()||i->second->kind!="struct")return unavailable("unknown instanced struct schema",address,16);
            return "{\"_type\":"+quote(i->second->path)+",\"value\":"+structure(data,*i->second,depth+1)+"}";
        }
        std::string result="{";bool comma=false;
        auto parent=paths_.find(type.super);
        if(type.kind=="struct"&&type.size&&*type.size>0&&type.fields.empty()&&
           (parent==paths_.end()||!hasFields(parent->second)))
            return unavailable("native struct has no reflected values: "+type.path,address,*type.size);
        if(parent!=paths_.end()&&hasFields(parent->second)){
            result+="\"_super\":"+structure(address,*parent->second,depth+1,lineage);comma=true;
        }
        for(const auto& p:type.fields){
            checkpoint();
            const auto parentLocation=location_;location_+='.'+p.name;
            if(comma)result+=',';comma=true;result+=quote(p.name)+':';
            if(p.offset<0||p.element<1||p.array<1||!type.size||
               std::int64_t(p.offset)+std::int64_t(p.element)*p.array>*type.size){result+=unavailable("property outside struct",address);location_=parentLocation;continue;}
            auto d=describe(p.address);
            if(!d.target&&!p.target.empty()){
                auto pt=paths_.find(p.target);
                if(pt!=paths_.end()&&((d.type=="StructProperty"&&structMatchesElementSize(*pt->second,d.size))||
                   ((d.type=="EnumProperty"||d.type=="ByteProperty")&&pt->second->kind=="enum"))){
                    d.target=pt->second;
                    if(d.type=="EnumProperty"&&!d.inner&&d.size>0&&d.size<8){
                        const auto signBit=std::int64_t(1ull<<(unsigned(d.size)*8-1));
                        bool hasNeg=false,hasHighPos=false;
                        for(const auto& e:d.target->enumValues){
                            if(e.second<0)hasNeg=true;
                            if(e.second>=signBit)hasHighPos=true;
                        }
                        d.enumSigned=hasNeg&&!hasHighPos;
                    }
                }
            }
            if(p.array>maxEntries_){result+=unavailable("fixed array entry budget exceeded",address+p.offset);location_=parentLocation;continue;}
            if(p.array>1)result+='[';
            for(int n=0;n<p.array;++n){
                if(n)result+=',';result+=value(address+p.offset+std::uint64_t(n)*p.element,d,depth+1);bufferBudget(result);
            }
            if(p.array>1)result+=']';
            bufferBudget(result);
            location_=parentLocation;
        }
        if(!type.complete){if(comma)result+=',';result+="\"_schema\":"+unavailable("incomplete reflected schema",type.address);}
        return result+"}";
    }
    std::string text(std::uint64_t address,const Descriptor& d){
        // FText is 16 bytes in this build. No virtual calls from this worker.
        std::string result=unavailable("FText native layout unverified; candidates are not confirmed translations",address,d.size);
        result.pop_back();result+=",\"candidates\":[";
        std::uint64_t data=0;memory_.get(address,data);
        bool comma=false;std::unordered_set<std::string> seen;
        const auto addCandidate=[&](const char* label,unsigned off,const std::string& candidate){
            if(candidate.empty()||!plausibleCandidateText(candidate)||!seen.insert(candidate).second)return;
            if(comma)result+=',';comma=true;
            result+="{\""+std::string(label)+"\":"+std::to_string(off)+",\"text\":"+quote(candidate)+"}";
            bufferBudget(result);
        };
        const auto plausibleHeader=[&](const std::uint8_t* ptr){
            ArrayHeader h;std::memcpy(&h,ptr,sizeof(h));
            return h.num>0&&h.num<=maxString_&&h.capacity>=h.num&&h.capacity<=maxString_*16&&
                   h.data>=0x10000&&h.data<0x0000800000000000ull;
        };
        if(isUserPtr(data)){
            std::uint8_t dataBuf[136]{};
            const bool haveDataBuf=memory_.copy(data+8,dataBuf+8,128);
            for(unsigned off=8;off<128;off+=8){
                std::string candidate;
                if(!haveDataBuf||plausibleHeader(dataBuf+off)){
                    if(string(data+off,candidate)&&!candidate.empty())addCandidate("offset",off,candidate);
                    else if(utf8String(data+off,candidate)&&!candidate.empty())addCandidate("utf8_offset",off,candidate);
                }
                // Some text data (e.g. StringTable-backed or shared FString) stores
                // a pointer to the FString or to an FStringTableEntry containing it.
                std::uint64_t shared=0;
                if(haveDataBuf)std::memcpy(&shared,dataBuf+off,8);
                else if(!memory_.get(data+off,shared))shared=0;
                if(isUserPtr(shared)){
                    std::uint8_t sharedBuf[80]{};
                    const bool haveSharedBuf=memory_.copy(shared,sharedBuf,sizeof(sharedBuf));
                    for(unsigned inner=0;inner<=64;inner+=8){
                        if(haveSharedBuf&&!plausibleHeader(sharedBuf+inner))continue;
                        if(string(shared+inner,candidate)&&!candidate.empty()&&plausibleCandidateText(candidate)){
                            addCandidate("pointer_offset",off,candidate);
                            break;
                        }
                        if(utf8String(shared+inner,candidate)&&!candidate.empty()&&plausibleCandidateText(candidate)){
                            addCandidate("utf8_pointer_offset",off,candidate);
                            break;
                        }
                    }
                }
            }
        }
        result+="]}";
        if(textValues_.is_open()&&!seen.empty()){line(textValues_,"{\"source\":"+quote(location_)+",\"kind\":\"FText\",\"value\":"+result+"}");++texts_;}
        return result;
    }
    std::string container(std::uint64_t address,const Descriptor& d,unsigned depth){
        if(d.type=="ArrayProperty"){
            const auto inner=describe(d.inner);ArrayHeader h;
            if(inner.type.empty()||!header(address,h))return unavailable("invalid array metadata/header",address,d.size);
            std::string result="[";
            const auto parentLocation=location_;
            for(int n=0;n<h.num;++n){
                location_=parentLocation+"["+std::to_string(n)+"]";
                if(n)result+=',';result+=value(h.data+std::uint64_t(n)*inner.size,inner,depth+1);bufferBudget(result);
            }
            location_=parentLocation;
            ArrayHeader after;
            if(!rawMemory_.getUncached(address,after)||!(h==after)){memory_.reset();return unavailable("array changed during capture",address,d.size);}
            return result+"]";
        }
        const auto key=describe(d.type=="SetProperty"?d.inner:d.key);
        const auto val=d.type=="MapProperty"?describe(d.value):Descriptor{};
        const auto ka=alignment(key),va=d.type=="MapProperty"?alignment(val):1;
        if(key.type.empty()||!ka||!va||(d.type=="MapProperty"&&val.type.empty()))
            return unavailable("unknown set/map property layout or alignment",address,d.size);
        const auto pairAlignment=std::max(ka,va);
        const auto valueOffset=align(key.size,va);
        const auto pairSize=align(d.type=="MapProperty"?valueOffset+val.size:key.size,pairAlignment);
        const auto stride=align(pairSize+8,std::max(4u,pairAlignment));
        SparseView view;
        if(!sparse(address,view))return unavailable("invalid sparse set/map allocation bitmap",address,d.size);
        std::string result="[";bool comma=false;
        const auto parentLocation=location_;
        for(auto n:view.live){
            if(comma)result+=',';comma=true;const auto at=view.header.data+std::uint64_t(n)*stride;
            location_=parentLocation+"["+std::to_string(n)+"]";
            if(d.type=="MapProperty"){
                location_+=".key";const auto keyValue=value(at,key,depth+1);
                location_=parentLocation+"["+std::to_string(n)+"].value";
                result+="{\"key\":"+keyValue+",\"value\":"+value(at+valueOffset,val,depth+1)+"}";
            }else result+=value(at,key,depth+1);
            bufferBudget(result);
        }
        location_=parentLocation;
        SparseView after;
        if(!sparse(address,after,true)||!(view.header==after.header)||view.live!=after.live){
            memory_.reset();
            return unavailable("set/map changed during capture",address,d.size);
        }
        return result+"]";
    }
    std::string value(std::uint64_t address,const Descriptor& d,unsigned depth){
        ++values_;checkpoint();
        if(depth>maxDepth_)return unavailable("value depth limit",address,d.size);
        if(d.type=="IntProperty")return number<std::int32_t>(address);
        if(d.type=="Int64Property")return number<std::int64_t>(address);
        if(d.type=="UInt64Property")return number<std::uint64_t>(address);
        if(d.type=="UInt32Property")return number<std::uint32_t>(address);
        if(d.type=="UInt16Property")return number<std::uint16_t>(address);
        if(d.type=="Int16Property")return number<std::int16_t>(address);
        if(d.type=="Int8Property")return number<std::int8_t>(address);
        if(d.type=="FloatProperty")return number<float>(address);
        if(d.type=="DoubleProperty")return number<double>(address);
        if(d.type=="ByteProperty"&&!d.target)return number<std::uint8_t>(address);
        if(d.type=="EnumProperty"||(d.type=="ByteProperty"&&d.target)){
            std::uint64_t rawVal=0;
            if(d.size>8||!memory_.copy(address,&rawVal,d.size))return unavailable("invalid enum value",address,d.size);
            std::int64_t v=static_cast<std::int64_t>(rawVal);
            if(d.type=="EnumProperty"&&d.enumSigned&&d.size<8){
                const unsigned bits=unsigned(d.size)*8;
                const std::uint64_t mask=(1ull<<bits)-1;
                v=static_cast<std::int64_t>(((rawVal&mask)^(1ull<<(bits-1)))-(1ull<<(bits-1)));
            }
            std::string name;
            if(d.target)for(const auto& e:d.target->enumValues)if(e.second==v){name=e.first;break;}
            return "{\"value\":"+std::to_string(v)+",\"name\":"+(name.empty()?"null":quote(name))+"}";
        }
        if(d.type=="BoolProperty"){
            std::uint8_t v=0;
            if(!d.mask||d.byteOffset>=unsigned(d.size)||!memory_.get(address+d.byteOffset,v))return unavailable("unverified bool mask",address,d.size);
            return (v&d.mask)?"true":"false";
        }
        if(d.type=="NameProperty"){
            const auto n=liveName(address,0);return n.empty()?unavailable("invalid FName",address,d.size):quote(n);
        }
        if(d.type=="StrProperty"){
            std::string s;
            if(!string(address,s))return unavailable("invalid FString",address,d.size);
            if(!s.empty()&&textValues_.is_open()){
                line(textValues_,"{\"source\":"+quote(location_)+",\"kind\":\"FString\",\"text\":"+quote(s)+"}");++texts_;
            }
            return quote(s);
        }
        if(d.type=="Utf8StrProperty"){
            std::string s;if(!utf8String(address,s))return unavailable("invalid FUtf8String",address,d.size);
            return quote(s);
        }
        if(d.type=="TextProperty")return text(address,d);
        if(d.type=="StructProperty"&&d.target)return structure(address,*d.target,depth+1);
        if(d.type=="ObjectProperty"||d.type=="ClassProperty"||d.type=="ObjectPtrProperty"){
            std::uint64_t p=0;if(!memory_.get(address,p))return unavailable("unreadable object reference",address,d.size);
            if(!p)return "null";
            auto i=objects_.find(p);
            if(i==objects_.end()||!current(*i->second))return unavailable("object reference absent/stale/encoded",address,d.size);
            line(references_,"{\"source\":"+quote(location_)+",\"kind\":\"object\",\"target\":"+quote(i->second->path)+",\"index\":"+std::to_string(i->second->index)+"}");
            assetReference(i->second->path,"object");
            return "{\"object\":"+quote(i->second->path)+",\"index\":"+std::to_string(i->second->index)+"}";
        }
        if(d.type=="SoftObjectProperty"||d.type=="SoftClassProperty"){
            auto i=paths_.find("/Script/CoreUObject.SoftObjectPath");
            if(i!=paths_.end()&&i->second->size&&*i->second->size<=d.size&&!i->second->fields.empty()){
                const auto pathAddress=address+d.size-*i->second->size;
                std::string path,canonical;
                if(!softAssetPath(pathAddress,*i->second,canonical,path)){
                    path=structure(pathAddress,*i->second,depth+1);
                    canonical=assetPath(pathAddress,*i->second);
                }
                if(canonical.empty())return unavailable("soft asset path could not be decoded",pathAddress,*i->second->size);
                if(canonical!="None"){
                    line(references_,"{\"source\":"+quote(location_)+",\"kind\":\"soft_path\",\"target\":"+quote(canonical)+",\"value\":"+path+"}");
                    assetReference(canonical,"soft_path");
                }
                return "{\"asset_path\":"+quote(canonical)+",\"value\":"+path+"}";
            }
        }
        if(d.type=="ArrayProperty"||d.type=="MapProperty"||d.type=="SetProperty")return container(address,d,depth);
        return unavailable("unsupported/unverified property: "+d.type,address,d.size);
    }
    void index(const Object& object,const std::string& identity,const std::string& file,const std::string& kind,std::size_t count,std::size_t issues){
        checkpoint();
        const auto groups=categories(identity);
        std::string cats="[";for(const auto& c:groups){if(cats.size()>1)cats+=',';cats+=quote(c);}cats+=']';
        const auto recordFor=[&](const std::string& payload,const std::string& source){
            return "{\"object\":"+quote(object.path)+",\"class\":"+quote(object.className)+",\"kind\":"+quote(kind)+
                ",\"file\":"+quote(payload)+(source.empty()?"":",\"source_file\":"+quote(source))+
                ",\"records\":"+std::to_string(count)+",\"unresolved\":"+std::to_string(issues)+",\"categories\":"+cats+"}";
        };
        const auto record=recordFor(file,"");
        const auto payloadBytes=std::filesystem::file_size(output_/file);
        std::uint64_t required=record.size()+1;
        for(const auto& c:groups)required+=payloadBytes+recordFor(c+"/"+file,file).size()+1;
        if(required>maxBytes_-bytes_)throw std::runtime_error("resource category payload byte budget exceeded");
        line(manifest_,record);
        // Category indexes remain metadata-only. Publish independent body files
        // from the completed disk payload, never reread the moving game object.
        for(const auto& c:groups){
            const auto categoryFile=c+"/"+file;
            ensureDir((output_/categoryFile).parent_path());
            std::filesystem::copy_file(output_/file,output_/categoryFile);
            bytes_+=payloadBytes;
            line(indexes_.at(c),recordFor(categoryFile,file));++counts_[c];
        }
        ++resources_;
        capturedBodies_[object.path]={file,kind,count,issues};
        const auto now=GetTickCount64();
        if(now>=nextProgress_){
            state("collecting");
            nextProgress_=now+2000;
        }
    }
    void table(const Object& o,const Type& type){
        prepareLiveObject(o.address);
        captureRoot_=o.path;
        const Property* rowProperty=nullptr;
        const Type* base=&type;
        for(unsigned n=0;base&&n<64;++n){
            for(const auto& p:base->fields)if(p.name=="RowStruct")rowProperty=&p;
            auto i=paths_.find(base->super);base=i==paths_.end()?nullptr:i->second;
        }
        std::uint64_t rowTypeAddress=0;
        if(!rowProperty||!readLive(o.address,rowProperty->offset,rowTypeAddress)||!types_.count(rowTypeAddress)){
            unavailable("DataTable RowStruct is absent: "+o.path,o.address);return;
        }
        const auto& rowType=*types_.at(rowTypeAddress);
        if(rowType.kind!="struct"||!rowType.size||*rowType.size<=0){unavailable("invalid table row schema: "+o.path,o.address);return;}
        // The 80-byte native RowMap fits the gap immediately after RowStruct.
        // A profile override remains version-bound to the validated executable.
        const auto offset=config_.number("resource_datatable_rowmap_offset",rowProperty->offset+8);
        if(offset<0||!type.size||offset+80>*type.size){unavailable("DataTable RowMap outside class",o.address);return;}
        SparseView view;
        if(!sparse(o.address+offset,view)){unavailable("DataTable RowMap layout not verified: "+o.path,o.address+offset,80);return;}
        std::vector<std::pair<std::string,std::uint64_t>> rows;
        std::set<std::string> names;
        for(auto slot:view.live){
            checkpoint();const auto at=view.header.data+std::uint64_t(slot)*24;
            auto name=liveName(at,0);std::uint64_t data=0;unsigned char probe=0;
            if(name.empty()||!names.insert(name).second||!memory_.get(at+8,data)||!isUserPtr(data,0)||!memory_.get(data,probe)){
                unavailable("DataTable row map entry failed validation: "+o.path,at,16);return;
            }
            rows.emplace_back(name,data);
        }
        const auto file=prepareBodyPath(o.path);
        std::ofstream out(output_/file,std::ios::binary);if(!out)throw std::runtime_error("cannot open table output");
        PendingBodyGuard guard{output_/file,&out,false};
        const auto before=unresolved_;
        line(out,"{\"kind\":\"DataTable\",\"object\":"+quote(o.path)+",\"row_type\":"+quote(rowType.path)+",\"row_map_offset\":"+std::to_string(offset)+",\"layout\":\"validated_native_candidate\"}");
        const bool miniMapFogBlock=rowType.path=="/Script/HTGame.MiniMapFogBlockData";
        for(const auto& row:rows){
            location_=o.path+"["+row.first+"]";
            line(out,"{\"row\":"+quote(row.first)+(miniMapFogBlock?",\"map_block_id\":"+quote(row.first):std::string())+
                ",\"values\":"+structure(row.second,rowType,0)+"}");
            ++rows_;
        }
        SparseView after;
        if(!current(o)||!sparse(o.address+offset,after,true)||!(view.header==after.header)||view.live!=after.live)
            unavailable("DataTable changed during capture: "+o.path,o.address);
        out.close();if(!out)throw std::runtime_error("cannot finalize table output");
        index(o,o.path+" "+rowType.path,file,"DataTable",rows.size(),unresolved_-before);
        guard.committed=true;
    }
    bool readTextKey16(std::uint64_t address,std::string& key)const{
        struct Key {std::uint64_t ptr;std::int32_t len;std::uint32_t hash;} k{};
        if(!memory_.get(address,k)||!isUserPtr(k.ptr,1)||k.len<1||k.len>maxString_)return false;
        std::wstring text(std::size_t(k.len)+1,L'\0');
        if(!memory_.copy(k.ptr,text.data(),text.size()*2))return false;
        if(text.back()==0)text.pop_back();
        else if(k.len>=2&&text[std::size_t(k.len)-1]==0)text.resize(std::size_t(k.len)-1);
        else return false;
        if(text.empty()||text.find(L'\0')!=text.npos)return false;
        try{key=utf8(text);}catch(...){return false;}
        return plausibleCandidateText(key);
    }
    bool readTextKey8(std::uint64_t address,std::string& key)const{
        struct Key {std::uint64_t ptr;std::int32_t len;std::uint32_t hash;} k{};
        if(!memory_.get(address,k)||!isUserPtr(k.ptr,0)||k.len<1||k.len>maxString_)return false;
        key.assign(std::size_t(k.len)+1,'\0');
        if(!memory_.copy(k.ptr,key.data(),key.size()))return false;
        if(key.back()==0)key.pop_back();
        else if(k.len>=2&&key[std::size_t(k.len)-1]==0)key.resize(std::size_t(k.len)-1);
        else return false;
        if(key.empty()||key.find('\0')!=key.npos)return false;
        try{wide(key);}catch(...){return false;}
        return plausibleCandidateText(key);
    }
    void stringTable(const Object& o){
        prepareLiveObject(o.address);
        captureRoot_=o.path;
        const auto before=unresolved_;
        std::uint64_t native=0;
        // UObject's native FStringTable shared reference follows its 40-byte base.
        if(!readLive(o.address,40,native)||!isUserPtr(native)){
            unavailable("StringTable native reference unavailable: "+o.path,o.address,64);return;
        }
        enum class StKeyKind {FString16,FUtf8String,FTextKey16,FTextKey8,FString24,FNameKey};
        struct StLayout {StKeyKind keyKind;unsigned entryOffset;unsigned stride;};
        static constexpr StLayout layouts[]={
            {StKeyKind::FString16,16,40},{StKeyKind::FTextKey16,16,40},
            {StKeyKind::FUtf8String,16,40},{StKeyKind::FTextKey8,16,40},
            {StKeyKind::FString24,24,48},{StKeyKind::FString16,16,32},
            {StKeyKind::FTextKey16,16,32},{StKeyKind::FNameKey,8,32},
        };
        enum class StValueKind {Direct16,Ptr16,Direct8,Ptr8};
        struct StValueSlot {StValueKind kind;unsigned off;};
        struct Candidate {
            unsigned offset;
            SparseView view;
            std::vector<std::pair<std::string,std::uint64_t>> entries;
            std::vector<StValueSlot> valueSlots;
        };
        const auto readSlotString=[&](std::uint64_t entry,const StValueSlot& slot,std::string& out)->bool{
            if(slot.kind==StValueKind::Direct16)return string(entry+slot.off,out)&&plausibleCandidateText(out);
            if(slot.kind==StValueKind::Direct8)return utf8String(entry+slot.off,out)&&plausibleCandidateText(out);
            std::uint64_t p=0;
            if(!memory_.get(entry+slot.off,p)||!isUserPtr(p))return false;
            return slot.kind==StValueKind::Ptr16
                ?(string(p,out)&&plausibleCandidateText(out))
                :(utf8String(p,out)&&plausibleCandidateText(out));
        };
        const auto findValueSlots=[&](const std::vector<std::pair<std::string,std::uint64_t>>& entries){
            std::vector<StValueSlot> utf16Slots,utf8Slots;
            for(unsigned off=0;off+8<=128;off+=8){
                if(off+16<=128){
                    bool valid16=true;std::size_t nonempty16=0;
                    for(const auto& entry:entries){checkpoint();std::string s;if(!string(entry.second+off,s)||!plausibleCandidateText(s)){valid16=false;break;}if(!s.empty())++nonempty16;}
                    if(valid16&&nonempty16)utf16Slots.push_back({StValueKind::Direct16,off});
                }
                bool validPtr16=true;std::size_t nonemptyPtr16=0;
                for(const auto& entry:entries){
                    checkpoint();std::uint64_t p=0;std::string s;
                    if(!memory_.get(entry.second+off,p)||!isUserPtr(p)||!string(p,s)||!plausibleCandidateText(s)){validPtr16=false;break;}
                    if(!s.empty())++nonemptyPtr16;
                }
                if(validPtr16&&nonemptyPtr16)utf16Slots.push_back({StValueKind::Ptr16,off});
            }
            if(!utf16Slots.empty())return utf16Slots;
            for(unsigned off=0;off+8<=128;off+=8){
                if(off+16<=128){
                    bool valid8=true;std::size_t nonempty8=0;
                    for(const auto& entry:entries){checkpoint();std::string s;if(!utf8String(entry.second+off,s)||!plausibleCandidateText(s)){valid8=false;break;}if(!s.empty())++nonempty8;}
                    if(valid8&&nonempty8)utf8Slots.push_back({StValueKind::Direct8,off});
                }
                bool validPtr8=true;std::size_t nonemptyPtr8=0;
                for(const auto& entry:entries){
                    checkpoint();std::uint64_t p=0;std::string s;
                    if(!memory_.get(entry.second+off,p)||!isUserPtr(p)||!utf8String(p,s)||!plausibleCandidateText(s)){validPtr8=false;break;}
                    if(!s.empty())++nonemptyPtr8;
                }
                if(validPtr8&&nonemptyPtr8)utf8Slots.push_back({StValueKind::Ptr8,off});
            }
            return utf8Slots;
        };
        std::vector<Candidate> candidates;
        bool hasEmptySparse=false;
        for(unsigned offset=0;offset+80<=512;offset+=8){
            checkpoint();SparseView view;
            if(!sparse(native+offset,view,false))continue;
            if(view.live.empty()){hasEmptySparse=true;continue;}
            for(const auto& layout:layouts){
                Candidate c{offset,view,{},{}};
                bool valid=true;std::set<std::string> keys;std::uint64_t keyBytes=0;
                for(auto n:view.live){
                    checkpoint();
                    const auto at=view.header.data+std::uint64_t(n)*layout.stride;
                    std::string key;std::uint64_t entry=0;
                    bool ok=false;
                    if(layout.keyKind==StKeyKind::FString16||layout.keyKind==StKeyKind::FString24)
                        ok=string(at,key)&&plausibleCandidateText(key);
                    else if(layout.keyKind==StKeyKind::FUtf8String)
                        ok=utf8String(at,key)&&plausibleCandidateText(key);
                    else if(layout.keyKind==StKeyKind::FTextKey16)
                        ok=readTextKey16(at,key);
                    else if(layout.keyKind==StKeyKind::FTextKey8)
                        ok=readTextKey8(at,key);
                    else if(layout.keyKind==StKeyKind::FNameKey){
                        key=liveName(at,0);
                        ok=!key.empty()&&key!="None";
                    }
                    if(!ok||key.empty()||!keys.insert(key).second||
                       !memory_.get(at+layout.entryOffset,entry)||!isUserPtr(entry)){valid=false;break;}
                    keyBytes+=key.size()*2;
                    if(keyBytes>maxBytes_-bytes_)throw std::runtime_error("StringTable candidate key byte budget exceeded");
                    c.entries.emplace_back(std::move(key),entry);
                }
                if(!valid)continue;
                c.valueSlots=findValueSlots(c.entries);
                if(c.valueSlots.empty())continue;
                candidates.push_back(std::move(c));
                break;
            }
        }
        if(candidates.size()!=1){
            unavailable(candidates.empty()&&hasEmptySparse
                ?("StringTable has no live entries or unverified key map: "+o.path)
                :("StringTable requires unique validated key map: "+o.path),native);
            return;
        }
        const auto& c=candidates.front();
        const auto file=prepareBodyPath(o.path);
        std::ofstream out(output_/file,std::ios::binary);if(!out)throw std::runtime_error("cannot open text output");
        PendingBodyGuard guard{output_/file,&out,false};
        line(out,"{\"kind\":\"StringTable\",\"object\":"+quote(o.path)+",\"layout\":\"inferred_candidates\",\"map_offset\":"+std::to_string(c.offset)+",\"translations_verified\":false}");
        for(const auto& entry:c.entries){
            std::string values="[";
            for(const auto& slot:c.valueSlots){
                std::string s;if(!readSlotString(entry.second,slot,s))continue;
                if(values.size()>1)values+=',';
                const char* label=(slot.kind==StValueKind::Direct16||slot.kind==StValueKind::Direct8)?"offset":"pointer_offset";
                values+="{\""+std::string(label)+"\":"+std::to_string(slot.off)+",\"text\":"+quote(s)+"}";
                bufferBudget(values);
            }
            line(out,"{\"key\":"+quote(entry.first)+",\"source_candidates\":"+values+"]}");++texts_;
        }
        unavailable("StringTable native source/display semantics require runtime confirmation: "+o.path,native);
        SparseView after;
        if(!current(o)||!sparse(native+c.offset,after,true)||!(c.view.header==after.header)||c.view.live!=after.live)
            unavailable("StringTable changed during capture: "+o.path,o.address);
        out.close();if(!out)throw std::runtime_error("cannot finalize text output");
        index(o,"localization "+o.path,file,"StringTable",c.entries.size(),unresolved_-before);
        guard.committed=true;
    }
    std::string extraKind(const Object& o,const Type& type)const{
        // Type definitions themselves are metadata, not instances to serialize.
        if(types_.count(o.address)||type.kind!="class")return {};
        if(isA(&type,"/Script/Engine.World"))return "RuntimeWorld";
        if(isA(&type,"/Script/Engine.Level"))return "RuntimeLevel";
        if(isA(&type,"/Script/Engine.LevelStreaming"))return "LevelStreaming";
        if(isA(&type,"/Script/Engine.Actor"))return "RuntimeActor";
        if(isA(&type,"/Script/Engine.ActorComponent"))return "RuntimeComponent";
        if(scriptIdentity(type.path))return "ScriptAsset";
        if(isA(&type,"/Script/Engine.CurveTable"))return "CurveTableMetadata";
        for(const auto* base:{"/Script/Engine.CurveBase","/Script/Engine.Blueprint",
                              "/Script/AIModule.BehaviorTree","/Script/AIModule.BlackboardData",
                              "/Script/DeveloperSettings.DeveloperSettings"})
            if(isA(&type,base))return "GameplayAsset";
        // Preserve loaded game CDOs, including configuration UObjects that do
        // not inherit DataAsset. Never follow references or execute Lua here.
        if(o.name.rfind("Default__",0)==0&&
           (type.path.rfind("/Game/",0)==0||type.path.rfind("/Script/HTGame.",0)==0))return "ClassDefaults";
        if(config_.number("resource_game_objects",1)&&
           (type.path.rfind("/Game/",0)==0||type.path.rfind("/Script/HTGame.",0)==0))return "GameplayObject";
        return {};
    }
    void objectValues(const Object& o,const Type& type,const std::string& kind){
        prepareLiveObject(o.address);
        if(!current(o)){memory_.reset();unavailable("stale resource object: "+o.path,o.address);return;}
        const auto before=unresolved_;const auto file=prepareBodyPath(o.path);
        captureRoot_=o.path;
        location_=o.path;
        std::uint64_t outer=0;readLive(o.address,reflection_.layout().objOuter,outer);
        auto parent=objects_.find(outer);
        const auto outerPath=parent!=objects_.end()&&current(*parent->second)?quote(parent->second->path):"null";
        std::ofstream out(output_/file,std::ios::binary);if(!out)throw std::runtime_error("cannot open object output: "+(output_/file).u8string());
        PendingBodyGuard guard{output_/file,&out,false};
        if(kind=="CurveTableMetadata")unavailable("CurveTable native curve rows are not decoded: "+o.path,o.address);
        line(out,"{\"kind\":"+quote(kind)+",\"object\":"+quote(o.path)+",\"class\":"+quote(type.path)+
            ",\"outer\":"+outerPath+",\"is_default\":"+(o.name.rfind("Default__",0)==0?"true":"false")+
            ",\"coverage\":\"loaded_reflected_values_only\",\"values\":"+structure(o.address,type,0)+"}");
        if(!current(o))unavailable("resource object changed during capture: "+o.path,o.address);
        const std::string identity=o.path+" "+type.path;
        out.close();if(!out)throw std::runtime_error("cannot finalize object output");
        index(o,identity,file,kind,1,unresolved_-before);
        guard.committed=true;
    }
    // Targeted capture helpers are defined here, using the same validated
    // value decoder and budgets as ordinary resource bodies.
    #include "ebon_feature_capture.inl"
    void captureTargets(const std::string& target,const std::string& category){
        if(!target.empty()&&(target.front()!='/'||target.find('\\')!=target.npos))
            throw std::runtime_error("resource target must be an Unreal object, class, or package path");
        const auto& categoryList=categoryNames();
        if(!category.empty()&&std::find(categoryList.begin(),categoryList.end(),category)==categoryList.end())
            throw std::runtime_error("unknown resource category: "+category);
        const auto matches=[&](const std::string& path){
            return target.empty()||(path.compare(0,target.size(),target)==0&&
                (path.size()==target.size()||target.back()=='/'||std::string_view("/.:").find(path[target.size()])!=std::string_view::npos));
        };
        for(const auto& object:reflection_.objects){
            checkpoint();
            auto it=types_.find(object.klass);
            if(it==types_.end()||(!matches(object.path)&&!matches(it->second->path)))continue;
            if(!category.empty()){
                const auto groups=categories(object.path+" "+it->second->path);
                if(std::find(groups.begin(),groups.end(),category)==groups.end())continue;
            }
            exportObject(object);
        }
    }
    void state(const std::string& status,const std::string& error=""){
        // Flush at publication boundaries; per-row flushing made large tables
        // and reference reports issue a disk write for every JSON record.
        for(auto* stream:{&manifest_,&issues_,&textValues_,&references_}){
            if(stream->is_open()){stream->flush();if(!*stream)throw std::runtime_error("cannot flush resource output");}
        }
        for(auto& index:indexes_){index.second.flush();if(!index.second)throw std::runtime_error("cannot flush category index");}
        std::string categoriesJson="{";
        for(const auto& c:categoryNames()){
            if(categoriesJson.size()>1)categoriesJson+=',';
            const bool seen=counts_[c]||(c=="localization"&&texts_);
            categoriesJson+=quote(c)+":{\"resources\":"+std::to_string(counts_[c])+",\"coverage\":"+quote(seen?"observed_partial":"not_observed")+"}";
        }
        const bool ok=error.empty()&&resources_>0&&(status=="complete"||status=="complete_with_unresolved");
        save(output_/"resource_state.json","{\"format\":\"EbonResources-v1\",\"status\":"+quote(status)+",\"success\":"+(ok?"true":"false")+
            ",\"build_sha256\":"+quote(reflection_.moduleSha256)+",\"resources\":"+std::to_string(resources_)+",\"rows\":"+std::to_string(rows_)+
            ",\"text_entries\":"+std::to_string(texts_)+",\"unresolved\":"+std::to_string(unresolved_)+",\"values\":"+std::to_string(values_)+
            ",\"bytes\":"+std::to_string(bytes_)+",\"categories\":"+categoriesJson+"},\"error\":"+(error.empty()?"null":quote(error))+
            ",\"category_payloads\":\"separate_files\",\"file_paths\":\"relative_to_capture_root\",\"body_naming\":\"object_path\",\"coverage\":\"loaded tables, assets, world/level/actor/component reflected values, game class defaults and text candidates; unloaded cells, cooked map reconstruction, script VM contents and complete translations are not established\"}\n");
    }
    ULONGLONG timeoutMs_=0;
public:
    Dumper(const MemoryReader& memory,Reflection& reflection,const Config& config,std::filesystem::path output,ULONGLONG deadlineOverride=0)
        :rawMemory_(memory),memory_(memory),reflection_(reflection),config_(config),output_(std::move(output)){
        maxEntries_=(std::int32_t)option("resource_max_entries",100000,1,1000000);
        maxString_=(std::int32_t)option("resource_max_string",65536,1,1048576);
        maxDepth_=(unsigned)option("resource_max_depth",16,1,64);
        maxValues_=(std::uint64_t)option("resource_max_values",50000000,1,1000000000);
        maxBytes_=(std::uint64_t)option("resource_max_output_mb",4096,1,16384)*1024*1024;
        maxExtraObjects_=(std::size_t)option("resource_extra_max_objects",2048,0,1000000);
        timeoutMs_=(ULONGLONG)option("resource_timeout_seconds",180,1,1800)*1000;
        deadline_=deadlineOverride?deadlineOverride:(GetTickCount64()+timeoutMs_);
        for(const auto& t:reflection.types){types_[t.address]=&t;paths_[t.path]=&t;}
        for(const auto& o:reflection.objects)objects_[o.address]=&o;
        initTypeMasks();
    }
    // UE5 default TSparseArray: array(16), inline-4 bit allocator(24),
    // NumBits/MaxBits(8), FirstFreeIndex/NumFreeIndices(8).
    bool sparse(std::uint64_t address,SparseView& view,bool uncached=true)const{
        view={};if(!header(address,view.header,uncached))return false;
        std::int32_t bits=0,maxBits=0,free=0,first=0;
        const auto get32=[&](std::uint64_t at,std::int32_t& out){
            return uncached?rawMemory_.getUncached(at,out):memory_.get(at,out);
        };
        if(!get32(address+40,bits)||!get32(address+44,maxBits)||!get32(address+48,first)||!get32(address+52,free)||
           bits!=view.header.num||maxBits<bits||maxBits>maxEntries_*16||free<0||free>bits||
           (free?(first<0||first>=bits):first!=-1))return false;
        if(!bits)return true;
        std::uint64_t storage=address+16;
        if(maxBits>128&&(!(uncached?rawMemory_.getUncached(address+32,storage):memory_.get(address+32,storage))||!isUserPtr(storage,3)))return false;
        std::vector<std::uint32_t> flags((bits+31)/32);
        if(!(uncached?rawMemory_.copyUncached(storage,flags.data(),flags.size()*4):memory_.copy(storage,flags.data(),flags.size()*4)))return false;
        if(free&&(flags[first/32]&(1u<<(first%32))))return false;
        for(int i=0;i<bits;++i)if(flags[i/32]&(1u<<(i%32)))view.live.push_back(i);
        return view.live.size()==std::size_t(bits-free);
    }
    bool run(bool initializingStateOwned=false,const std::function<void()>& afterResources={}){
        std::filesystem::create_directories(output_/"data");
        if((std::filesystem::exists(output_/"resource_state.json")&&!initializingStateOwned)||
           std::filesystem::exists(output_/"resource_manifest.jsonl")||
           std::filesystem::exists(output_/"unresolved.jsonl")||
           std::filesystem::exists(output_/"references.jsonl")||!std::filesystem::is_empty(output_/"data"))
            throw std::runtime_error("resource output already used");
        manifest_.open(output_/"resource_manifest.jsonl",std::ios::binary);
        issues_.open(output_/"unresolved.jsonl",std::ios::binary);
        references_.open(output_/"references.jsonl",std::ios::binary);
        if(!manifest_||!issues_||!references_)throw std::runtime_error("cannot open resource manifest");
        for(const auto& c:categoryNames()){
            std::filesystem::create_directories(output_/c);
            indexes_[c].open(output_/c/"resources.jsonl",std::ios::binary);
            if(!indexes_[c])throw std::runtime_error("cannot open category index");
        }
        textValues_.open(output_/"localization"/"text_values.jsonl",std::ios::binary);
        if(!textValues_)throw std::runtime_error("cannot open localization text output");
        state("collecting");
        const auto finish=[&](){
            // Publish the completed body index before the separate network pass.
            if(afterResources){state("collecting");afterResources();}
            state(resources_?(unresolved_?"complete_with_unresolved":"complete"):"no_resources");
            return resources_>0;
        };
        try{
            location_="reflection_inventory";
            const auto diagnosticCount=reflection_.errors.size()+reflection_.unresolved.size()+reflection_.optionalUnresolved.size();
            unresolved_+=diagnosticCount;
            std::size_t diagnosticRows=0;
            const auto addDiagnostics=[&](const std::vector<std::string>& diagnostics,const char* kind){
                for(const auto& diagnostic:diagnostics){
                    if(diagnosticRows>=1000)break;
                    line(issues_,"{\"kind\":"+quote(kind)+",\"reason\":"+quote(diagnostic)+"}");
                    ++diagnosticRows;
                }
            };
            addDiagnostics(reflection_.errors,"reflection_error");
            if(diagnosticRows<1000)addDiagnostics(reflection_.unresolved,"reflection_unresolved");
            if(diagnosticRows<1000)addDiagnostics(reflection_.optionalUnresolved,"reflection_optional_unresolved");
            const auto target=config_.text("resource_target"),category=config_.text("resource_category");
            if(!target.empty()||!category.empty()){
                captureTargets(target,category);
                return finish();
            }
            const bool featureOnly=config_.number("resource_feature_only",0)!=0;
            const auto exportTablesAndAssets=[&](bool priorityPass){
                for(const auto& o:reflection_.objects){
                    if(capturedBodies_.count(o.path)||types_.count(o.address))continue;
                    checkpoint();auto i=types_.find(o.klass);if(i==types_.end())continue;
                    const auto& type=*i->second;
                    const bool isTableOrAsset=
                        (isA(&type,"/Script/Engine.DataTable")&&o.name.rfind("Default__",0)!=0)||
                        (isA(&type,"/Script/Engine.StringTable")&&o.name.rfind("Default__",0)!=0)||
                        isA(&type,"/Script/Engine.DataAsset");
                    if(!isTableOrAsset)continue;
                    if(priorityPass!=priorityTableOrAsset(o,type))continue;
                    if(isA(&type,"/Script/Engine.DataTable")&&o.name.rfind("Default__",0)!=0){
                        if(current(o))table(o,type);else unavailable("stale DataTable: "+o.path,o.address);
                    }else if(isA(&type,"/Script/Engine.StringTable")&&o.name.rfind("Default__",0)!=0){
                        if(current(o))stringTable(o);else unavailable("stale StringTable: "+o.path,o.address);
                    }else if(isA(&type,"/Script/Engine.DataAsset")){
                        prepareLiveObject(o.address);
                        if(!current(o)){memory_.reset();unavailable("stale DataAsset: "+o.path,o.address);continue;}
                        const auto before=unresolved_;const auto file=prepareBodyPath(o.path);
                        captureRoot_=o.path;
                        location_=o.path;
                        std::ofstream out(output_/file,std::ios::binary);if(!out)throw std::runtime_error("cannot open asset output");
                        PendingBodyGuard guard{output_/file,&out,false};
                        line(out,"{\"kind\":\"DataAsset\",\"object\":"+quote(o.path)+",\"class\":"+quote(type.path)+
                            ",\"is_default\":"+(o.name.rfind("Default__",0)==0?"true":"false")+",\"values\":"+structure(o.address,type,0)+"}");
                        if(!current(o))unavailable("DataAsset changed during capture: "+o.path,o.address);
                        const std::string identity=o.path+" "+type.path;
                        out.close();if(!out)throw std::runtime_error("cannot finalize asset output");
                        index(o,identity,file,"DataAsset",1,unresolved_-before);
                        guard.committed=true;
                    }
                }
            };
            if(featureOnly){
                capturePriorities();
                return finish();
            }
            // Export priority tables/StringTables/DataAssets first, then remaining
            // DataTables/DataAssets, then priority closures and scene objects.
            recordPreCapturedRefs_=config_.number("resource_feature_exports",1)!=0;
            exportTablesAndAssets(true);
            exportTablesAndAssets(false);
            recordPreCapturedRefs_=false;
            capturePriorities();
            preCapturedRefs_.clear();
            extraExported_=0;
            for(const auto& o:reflection_.objects){
                if(capturedBodies_.count(o.path)||types_.count(o.address))continue;
                checkpoint();auto i=types_.find(o.klass);if(i==types_.end())continue;
                const auto& type=*i->second;
                if(isA(&type,"/Script/Engine.DataTable")||isA(&type,"/Script/Engine.StringTable")||
                   isA(&type,"/Script/Engine.DataAsset"))continue;
                const auto kind=extraKind(o,type);
                if(kind.empty())continue;
                const auto now=GetTickCount64();
                const auto timeReserve=std::min<ULONGLONG>(10000,timeoutMs_/5);
                const bool reserveReached=
                    extraExported_>=maxExtraObjects_||
                    (maxBytes_>0&&bytes_*100>=maxBytes_*85)||
                    (maxValues_>0&&values_*100>=maxValues_*85)||
                    (deadline_>now&&deadline_-now<timeReserve);
                if(reserveReached){
                    unavailable("extra scene object capture stopped at safety limit/budget reserve",o.address);
                    break;
                }
                objectValues(o,type,kind);
                ++extraExported_;
            }
            return finish();
        }catch(const std::exception& e){state("failed",e.what());return false;}
    }
};
} // namespace ebon::resources
