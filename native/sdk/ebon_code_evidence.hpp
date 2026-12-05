#pragma once
#include "../common/ebon_common.hpp"
#include "ebon_network_version.hpp"
#include <array>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ebon {

struct CodeEvidenceTypeSummary {
    std::string kind, name, path, super;
    std::uint64_t address = 0;
    std::optional<std::int32_t> size;
    std::optional<std::uint64_t> flags, nativeRva;
};

struct CodeEvidenceVtable {
    std::string objectPath;
    std::uint64_t vtableAddress = 0;
    std::vector<std::uint64_t> entries;
};

struct CodeEvidenceStructOps {
    std::string path;
    std::uint64_t structAddress = 0;
    std::uint64_t opsAddress = 0;
    std::uint64_t vtableAddress = 0;
    std::int32_t opsSize = 0;
    std::int32_t opsAlign = 0;
    std::uint32_t structFlags = 0;
    std::uint64_t structOpsOffset = 0;
    std::vector<std::uint64_t> vtableSlots;
};

struct CodeEvidenceFunction {
    std::string path;
    std::string category;
    std::uint64_t rva = 0;
};

struct CodeEvidenceBlock {
    std::uint64_t address = 0;
    bool executable = false;
    std::vector<std::uint8_t> bytes;
};

struct CodeEvidenceReport {
    std::vector<CodeEvidenceVtable> vtables;
    std::vector<CodeEvidenceStructOps> structOps;
    std::vector<CodeEvidenceFunction> functions;
    std::optional<NetworkVersionObservation> networkVersion;
    std::vector<CodeEvidenceBlock> blocks;
    std::size_t totalBytes = 0;
    bool budgetExhausted = false;
};

inline bool isRuntimeVtableTarget(const std::string& path, const std::string& name) {
    return path == "/Script/CoreUObject.Default__Object" ||
           path == "/Script/Engine.Default__Actor" ||
           path == "/Script/Engine.Default__ActorChannel" ||
           path == "/Script/Engine.Default__NetConnection" ||
           path == "/Script/Engine.Default__NetDriver" ||
           path == "/Script/OnlineSubsystemUtils.Default__IpNetDriver" ||
           path == "/Script/Engine.Default__PlayerState" ||
           path == "/Script/HottaFramework.Default__HottaPlayerState" ||
           path == "/Script/HTGame.Default__HTPlayerState" ||
           path == "/Script/HTGame.Default__HTPlayerState_SingleClone" ||
           path == "/Game/Blueprints/Share/Character/Player/BP_PlayerStateBase.Default__BP_PlayerStateBase_C" ||
           path == "/Script/Engine.Default__GameStateBase" ||
           path == "/Script/HTGame.Default__HTGameStateBase" ||
           path == "/Script/HTGame.Default__HTPlayerCharacter" ||
           path == "/Script/GameplayAbilities.Default__AbilitySystemComponent" ||
           path == "/Script/HTGame.Default__HTAbilitySystemComponent" ||
           path == "/Script/HTGame.Default__HTInventoryComponent" ||
           path == "/Script/HTGame.Default__HTQuestSubsystem" ||
           path == "/Script/ChatSDK.Default__WMChatSDKSubsystem" ||
           path == "/Script/ChatSDK.Default__ChatCommunitySDK" ||
           path == "/Script/PatcherSDK.Default__PatcherSDKSubsystem" ||
           name == "Default__BP_PlayerStateBase_C" ||
           name == "Default__BP_GameStateBase_C";
}

namespace code_evidence_detail {

class Sha256Context {
    BCRYPT_ALG_HANDLE alg_ = nullptr;
    DWORD objBytes_ = 0;
    PUCHAR obj_ = nullptr;
public:
    Sha256Context() {
        if (BCryptOpenAlgorithmProvider(&alg_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
            alg_ = nullptr;
            return;
        }
        DWORD got = 0;
        if (BCryptGetProperty(alg_, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objBytes_, sizeof(objBytes_), &got, 0) < 0 || !objBytes_) {
            BCryptCloseAlgorithmProvider(alg_, 0);
            alg_ = nullptr;
            return;
        }
        obj_ = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, objBytes_);
        if (!obj_) {
            BCryptCloseAlgorithmProvider(alg_, 0);
            alg_ = nullptr;
        }
    }
    ~Sha256Context() {
        if (alg_) BCryptCloseAlgorithmProvider(alg_, 0);
        if (obj_) HeapFree(GetProcessHeap(), 0, obj_);
    }
    Sha256Context(const Sha256Context&) = delete;
    Sha256Context& operator=(const Sha256Context&) = delete;
    std::string digestHex(const std::uint8_t* data, std::size_t size) const {
        if (!alg_ || !obj_) return {};
        BCRYPT_HASH_HANDLE hash = nullptr;
        if (BCryptCreateHash(alg_, &hash, obj_, objBytes_, nullptr, 0, 0) < 0) return {};
        UCHAR digest[32]{};
        const bool ok = (!size || BCryptHashData(hash, (PUCHAR)data, (ULONG)size, 0) >= 0) &&
                        BCryptFinishHash(hash, digest, sizeof(digest), 0) >= 0;
        BCryptDestroyHash(hash);
        return ok ? hexBytes(digest, sizeof(digest)) : std::string{};
    }
};

inline std::string sha256Bytes(const std::uint8_t* data, std::size_t size) {
    Sha256Context ctx;
    return ctx.digestHex(data, size);
}

inline bool containsAny(const std::string& text, std::initializer_list<const char*> needles) {
    for (const char* needle : needles) {
        if (text.find(needle) != std::string::npos) return true;
    }
    return false;
}

inline std::string classifyFunction(const CodeEvidenceTypeSummary& fn) {
    if (containsAny(fn.path, {"ActorChannel", "NetDriver", "NetConnection", "IpNetDriver"}))
        return "actor_channel";
    if (containsAny(fn.path, {"ChatSDK", "PatcherSDK", "GameSDK", "HottaSDK"}))
        return "gamesdk";
    if (containsAny(fn.path, {"Inventory"}))
        return "inventory";
    if (containsAny(fn.path, {"Quest"}))
        return "quest";
    if (containsAny(fn.path, {"AbilitySystemComponent", "GameplayAbility"}))
        return "ability_system";
    if (containsAny(fn.path, {"PlayerState"}))
        return "player_state";
    if (fn.flags && (*fn.flags & 0x40))
        return "rpc";
    return {};
}

inline bool isPriorityStruct(const std::string& path) {
    return containsAny(path, {
        "FastArray", "GameplayAbilitySpec", "Inventory", "Quest",
        "PlayerState", "HottaRpc", "ParameterWrapper", "Ability",
        "Attribute", "GameplayEffect", "ChatSDK", "Net", "Rep"
    });
}

inline bool looksLikeCodeEntry(const MemoryReader& memory, const Module& module, std::uint64_t target) {
    if (target < module.base || target >= module.base + module.size) return false;
    if (!memory.executable(target)) return false;
    if ((target & 0xF) == 0) return true;
    std::uint8_t head[2]{};
    if (!memory.copy(target, head, sizeof(head))) return false;
    if (head[0] == 0xE9 || head[0] == 0xFF || head[0] == 0xC3) return true;
    if ((head[0] == 0x48 || head[0] == 0x40 || head[0] == 0x4C || head[0] == 0x41) &&
        (head[1] == 0x89 || head[1] == 0x83 || head[1] == 0x8B || head[1] == 0x8D ||
         (head[1] >= 0x53 && head[1] <= 0x57))) {
        return true;
    }
    return false;
}

} // namespace code_evidence_detail

inline CodeEvidenceReport collectNetworkCodeEvidence(
    const MemoryReader& memory,
    const Config& config,
    const Module& module,
    const std::string& moduleSha256,
    const std::vector<CodeEvidenceTypeSummary>& types,
    const std::vector<CodeEvidenceVtable>& vtables,
    const std::function<void()>& checkDeadline,
    const NetworkVersionObservation* precomputedNetworkVersion = nullptr,
    const std::function<void(std::uint64_t, std::uint64_t)>& onProgress = {}) {
    CodeEvidenceReport report;
    report.vtables = vtables;
    if (!module.base || !module.size) return report;

    const auto maxMb = config.number("network_code_mb", 6);
    if (maxMb < 1 || maxMb > 32) throw std::runtime_error("network_code_mb must be in 1..32");
    const std::size_t maxCodeBytes = static_cast<std::size_t>(maxMb) * 1024 * 1024;
    const std::uint64_t moduleEnd = module.base + module.size;

    struct Span { std::uint64_t end = 0; bool executable = false; };
    std::map<std::uint64_t, Span> covered;
    std::size_t bytesUsed = 0;

    const auto isFullyCovered = [&](std::uint64_t address, std::size_t size, bool requireExecutable) -> bool {
        auto it = covered.upper_bound(address);
        if (it == covered.begin()) return false;
        --it;
        return it->first <= address && it->second.end >= address + size &&
               it->second.executable == requireExecutable;
    };

    const auto addSlice = [&](std::uint64_t address, std::size_t maxBytes, bool requireExecutable,
                              std::vector<std::uint8_t>* out = nullptr) -> bool {
        if (address < module.base || address >= moduleEnd || !maxBytes) return false;
        const std::size_t clamped = static_cast<std::size_t>(std::min<std::uint64_t>(maxBytes, moduleEnd - address));
        if (!out && isFullyCovered(address, clamped, requireExecutable)) return true;

        std::vector<std::uint8_t> local;
        local.reserve(clamped);
        for (std::size_t off = 0; off < clamped;) {
            checkDeadline();
            const std::uint64_t cur = address + off;
            if (requireExecutable && !memory.executable(cur)) break;
            const std::size_t pageRem = static_cast<std::size_t>(4096 - (cur & 4095ull));
            const std::size_t step = std::min(clamped - off, pageRem);
            const std::size_t prev = local.size();
            local.resize(prev + step);
            if (memory.copy(cur, local.data() + prev, step)) {
                off += step;
                continue;
            }
            local.resize(prev);
            bool stopped = false;
            for (std::size_t sub = 0; sub < step;) {
                const std::size_t chunk = std::min<std::size_t>(64, step - sub);
                if (requireExecutable && !memory.executable(cur + sub)) {
                    stopped = true;
                    break;
                }
                std::uint8_t buf[64]{};
                if (!memory.copy(cur + sub, buf, chunk)) {
                    stopped = true;
                    break;
                }
                local.insert(local.end(), buf, buf + chunk);
                sub += chunk;
            }
            if (stopped) break;
            off += step;
        }
        if (local.empty()) return false;
        const std::uint64_t end = address + local.size();

        // Compute uncovered delta against existing intervals of same executability.
        std::uint64_t at = address;
        std::size_t extra = 0;
        auto it = covered.upper_bound(at);
        if (it != covered.begin()) --it;
        for (; it != covered.end() && it->first < end; ++it) {
            if (it->second.end <= at) continue;
            if (it->first > at) extra += static_cast<std::size_t>(std::min(end, it->first) - at);
            at = std::max(at, it->second.end);
            if (at >= end) break;
        }
        if (at < end) extra += static_cast<std::size_t>(end - at);
        if (extra > maxCodeBytes - bytesUsed) {
            report.budgetExhausted = true;
            return false;
        }
        bytesUsed += extra;
        std::uint64_t first = address, last = end;
        it = covered.lower_bound(first);
        if (it != covered.begin()) {
            auto prev = std::prev(it);
            if (prev->second.end >= first) {
                if (prev->second.executable == requireExecutable) it = prev;
                else first = std::max(first, prev->second.end);
            }
        }
        while (it != covered.end() && it->first <= last && it->second.executable == requireExecutable) {
            first = std::min(first, it->first);
            last = std::max(last, it->second.end);
            it = covered.erase(it);
        }
        // Only merge same-executability intervals; clip if crossing non-matching span.
        if (it != covered.end() && it->first < last) last = it->first;
        if (first < last) covered[first] = {last, requireExecutable};
        if (out) *out = std::move(local);
        return true;
    };

    std::unordered_set<std::uint64_t> tracedFunctions;
    tracedFunctions.reserve(4096);
    const auto addCodeWithCallees = [&](std::uint64_t address, std::size_t fnBytes, std::size_t calleeBytes) {
        if (report.budgetExhausted || !tracedFunctions.insert(address).second) return;
        std::vector<std::uint8_t> code;
        if (!addSlice(address, fnBytes, true, &code) || !calleeBytes) return;
        for (std::size_t i = 0; i + 5 <= code.size(); ++i) {
            if (report.budgetExhausted) break;
            if (code[i] != 0xE8 && code[i] != 0xE9) continue;
            std::int32_t disp = 0;
            std::memcpy(&disp, code.data() + i + 1, 4);
            const auto nextIp = static_cast<std::int64_t>(address + i + 5);
            const auto targetSigned = nextIp + disp;
            if (targetSigned <= 0) continue;
            const auto target = static_cast<std::uint64_t>(targetSigned);
            if (tracedFunctions.count(target)) continue;
            if (code_evidence_detail::looksLikeCodeEntry(memory, module, target)) {
                tracedFunctions.insert(target);
                addSlice(target, calleeBytes, true);
            }
        }
    };

    const std::uint64_t totalWork = vtables.size() + types.size() * 2 + 1;
    std::uint64_t doneWork = 0;
    const auto bumpProgress = [&](std::uint64_t delta) {
        doneWork += delta;
        if (onProgress && (doneWork == delta || doneWork >= totalWork || (doneWork & 511u) == 0)) {
            onProgress(doneWork, totalWork);
        }
    };

    // 1. Vtables & ActorChannel / PlayerState (+0x490) / NetDriver / GameSDK virtual functions.
    for (const auto& vt : vtables) {
        checkDeadline();
        bumpProgress(1);
        if (vt.vtableAddress >= module.base && vt.vtableAddress < moduleEnd && !vt.entries.empty()) {
            addSlice(vt.vtableAddress, vt.entries.size() * 8, false);
        }
        if (vt.objectPath == "/Script/CoreUObject.Default__Object") {
            if (vt.entries.size() > 76 && vt.entries[76]) {
                addCodeWithCallees(vt.entries[76], 1024, 256);
            }
            continue;
        }
        const bool isPlayerState = vt.objectPath.find("PlayerState") != std::string::npos;
        const bool isHighPriority = isPlayerState ||
            code_evidence_detail::containsAny(vt.objectPath, {"ActorChannel", "NetConnection", "IpNetDriver", "NetDriver", "ChatSDK", "PatcherSDK"});
        for (std::size_t slot = 0; slot < vt.entries.size(); ++slot) {
            if (report.budgetExhausted) break;
            const std::uint64_t fn = vt.entries[slot];
            if (!fn) continue;
            std::size_t len = 512;
            std::size_t calleeLen = 0;
            if (isPlayerState && slot >= 110 && slot <= 200) {
                // Covers +0x490 (slot 146: OnActorChannelOpen) and OnSerializeNewActor.
                len = 2048;
                calleeLen = 512;
            } else if (isHighPriority) {
                len = 1024;
                calleeLen = 256;
            }
            addCodeWithCallees(fn, len, calleeLen);
        }
    }

    // 2. UScriptStruct::ICppStructOps serializers (FastArray / GameplayAbilitySpec / RPC wrappers).
    struct OpsHeader { std::uint64_t vtable = 0; std::int32_t size = -1; std::int32_t align = 0; };
    struct CachedOpsVtable { bool valid = false; std::vector<std::uint64_t> slots; };
    std::unordered_map<std::uint64_t, CachedOpsVtable> opsVtables;
    opsVtables.reserve(4096);
    static constexpr std::array<std::uint64_t, 10> kOpsOffsets = {184ull, 176ull, 168ull, 192ull, 160ull, 200ull, 208ull, 216ull, 224ull, 232ull};
    for (const auto& t : types) {
        if (report.budgetExhausted) break;
        checkDeadline();
        bumpProgress(1);
        if (t.kind != "struct" || !t.size || *t.size < 0) continue;
        std::uint64_t ptrWindow[10]{};
        const bool bulkWindow = memory.copy(t.address + 160ull, ptrWindow, sizeof(ptrWindow));
        for (std::uint64_t off : kOpsOffsets) {
            std::uint64_t ops = 0;
            if (bulkWindow) {
                ops = ptrWindow[(off - 160ull) / 8ull];
            } else if (!memory.get(t.address + off, ops)) {
                continue;
            }
            if (ops < 0x10000 || (ops & 7) || memory.executable(ops)) continue;
            OpsHeader hdr{};
            if (!memory.get(ops, hdr)) {
                if (!memory.get(ops, hdr.vtable) || !memory.get(ops + 8, hdr.size) || !memory.get(ops + 12, hdr.align)) continue;
            }
            const std::uint64_t vtable = hdr.vtable;
            if (vtable < module.base || vtable + 24 * 8 > moduleEnd || memory.executable(vtable)) continue;
            const bool sizeMatches = (hdr.size == *t.size) || (*t.size == 0 && hdr.size == 1);
            if (!sizeMatches || hdr.align < 1 || hdr.align > 128 || (hdr.align & (hdr.align - 1)) != 0) continue;

            auto [itVt, insertedVt] = opsVtables.emplace(vtable, CachedOpsVtable{});
            if (insertedVt) {
                std::vector<std::uint64_t> slots(24, 0);
                const bool bulkSlots = memory.copy(vtable, slots.data(), slots.size() * sizeof(std::uint64_t));
                unsigned execCount = 0;
                for (std::size_t i = 0; i < slots.size(); ++i) {
                    if (!bulkSlots && !memory.get(vtable + i * 8, slots[i])) {
                        slots[i] = 0;
                        continue;
                    }
                    if (slots[i] >= module.base && slots[i] < moduleEnd && memory.executable(slots[i])) {
                        ++execCount;
                    } else if (slots[i] < module.base || slots[i] >= moduleEnd) {
                        slots[i] = 0;
                    }
                }
                if (execCount >= 2) {
                    itVt->second.valid = true;
                    itVt->second.slots = std::move(slots);
                    addSlice(vtable, 24 * 8, false);
                }
            }
            if (!itVt->second.valid) continue;
            const auto& slots = itVt->second.slots;
            std::uint32_t structFlags = 0;
            if (off >= 8) memory.get(t.address + off - 8, structFlags);
            CodeEvidenceStructOps record;
            record.path = t.path;
            record.structAddress = t.address;
            record.opsAddress = ops;
            record.vtableAddress = vtable;
            record.opsSize = hdr.size;
            record.opsAlign = hdr.align;
            record.structFlags = structFlags;
            record.structOpsOffset = off;
            record.vtableSlots = slots;
            report.structOps.push_back(std::move(record));

            const bool priority = code_evidence_detail::isPriorityStruct(t.path);
            const std::size_t fnBytes = priority ? 2048 : 512;
            const std::size_t calleeBytes = priority ? 512 : 0;
            // Key ICppStructOps virtual slots: +0x08 GetCapabilities, +0x30 Serialize,
            // +0x50 NetSerialize, +0x58 NetDeltaSerialize, +0x60 PostSerialize.
            for (std::size_t idx : {1u, 6u, 10u, 11u, 12u}) {
                if (idx < slots.size() && slots[idx]) {
                    addCodeWithCallees(slots[idx], fnBytes, calleeBytes);
                }
            }
            break;
        }
    }

    // 3. Key native UFunctions (ActorChannel / PlayerState / Inventory / Quest / Ability / GameSDK / RPC).
    for (const auto& t : types) {
        if (report.budgetExhausted) break;
        checkDeadline();
        bumpProgress(1);
        if (t.kind != "function" || !t.nativeRva || *t.nativeRva >= module.size) continue;
        const auto cat = code_evidence_detail::classifyFunction(t);
        if (cat.empty()) continue;
        report.functions.push_back({t.path, cat, *t.nativeRva});
        const bool priority = cat != "rpc";
        addCodeWithCallees(module.base + *t.nativeRva, priority ? 1024 : 512, priority ? 512 : 0);
    }

    // 4. GetLocalNetworkVersion & Hello version announcement code context.
    auto nv = (precomputedNetworkVersion &&
               (precomputedNetworkVersion->sha256.empty() || precomputedNetworkVersion->sha256 == moduleSha256))
                  ? *precomputedNetworkVersion
                  : observeNetworkVersion(memory, config, module, moduleSha256);
    if (nv.getterRva > 0 && nv.getterRva < module.size && memory.executable(module.base + nv.getterRva)) {
        addCodeWithCallees(module.base + nv.getterRva, 1024, 512);
    }
    if (nv.helloRva > 0 && nv.helloRva < module.size && memory.executable(module.base + nv.helloRva)) {
        const std::uint64_t back = std::min<std::uint64_t>(nv.helloRva, 0x200);
        addCodeWithCallees(module.base + nv.helloRva - back, 0x600, 512);
    }
    if (nv.flagRva > 0 && nv.flagRva < module.size && !memory.executable(module.base + nv.flagRva)) {
        addSlice(module.base + nv.flagRva, 64, false);
    }
    report.networkVersion = std::move(nv);

    report.blocks.reserve(covered.size());
    for (const auto& [start, span] : covered) {
        checkDeadline();
        const std::size_t size = static_cast<std::size_t>(span.end - start);
        if (!size) continue;
        std::vector<std::uint8_t> bytes(size);
        if (!memory.copy(start, bytes.data(), size)) continue;
        report.totalBytes += bytes.size();
        report.blocks.push_back({start, span.executable, std::move(bytes)});
    }
    if (onProgress) onProgress(totalWork, totalWork);
    return report;
}

inline std::string networkCodeEvidenceJson(
    const CodeEvidenceReport& report,
    const Module& module,
    const std::string& moduleSha256) {
    const std::uint64_t moduleEnd = module.base + module.size;
    std::string out;
    out.reserve(report.totalBytes * 2 + report.structOps.size() * 512 + report.vtables.size() * 1024 + 4096);
    out += "{\"format\":\"EbonNetworkCodeEvidence-v1\",\"module_sha256\":";
    appendQuote(out, moduleSha256);
    out += ",\"module_base\":\"";
    appendHex(out, module.base);
    out += "\",\"module_size\":";
    out += std::to_string(module.size);
    out += ",\"code_bytes\":";
    out += std::to_string(report.totalBytes);
    out += ",\"budget_exhausted\":";
    out += (report.budgetExhausted ? "true" : "false");
    out += ",\"vtables\":[";
    for (std::size_t i = 0; i < report.vtables.size(); ++i) {
        const auto& vt = report.vtables[i];
        if (i) out.push_back(',');
        out += "{\"object\":";
        appendQuote(out, vt.objectPath);
        out += ",\"vtable_address\":\"";
        appendHex(out, vt.vtableAddress);
        out += "\",\"entries\":[";
        for (std::size_t j = 0; j < vt.entries.size(); ++j) {
            if (j) out.push_back(',');
            const auto entry = vt.entries[j];
            if (entry && entry >= module.base && entry < moduleEnd) {
                out.push_back('"');
                appendHex(out, entry - module.base);
                out.push_back('"');
            } else {
                out += "null";
            }
        }
        out += "]}";
    }
    out += "],\"struct_ops\":[";
    const auto appendSlotRva = [&](const std::vector<std::uint64_t>& slots, std::size_t idx) {
        if (idx >= slots.size() || !slots[idx] || slots[idx] < module.base || slots[idx] >= moduleEnd) {
            out += "null";
            return;
        }
        out.push_back('"');
        appendHex(out, slots[idx] - module.base);
        out.push_back('"');
    };
    for (std::size_t i = 0; i < report.structOps.size(); ++i) {
        const auto& ops = report.structOps[i];
        if (i) out.push_back(',');
        out += "{\"path\":";
        appendQuote(out, ops.path);
        out += ",\"struct_address\":\"";
        appendHex(out, ops.structAddress);
        out += "\",\"ops_address\":\"";
        appendHex(out, ops.opsAddress);
        out += "\",\"vtable_address\":\"";
        appendHex(out, ops.vtableAddress);
        out += "\",\"ops_offset\":";
        out += std::to_string(ops.structOpsOffset);
        out += ",\"ops_size\":";
        out += std::to_string(ops.opsSize);
        out += ",\"ops_align\":";
        out += std::to_string(ops.opsAlign);
        out += ",\"struct_flags\":\"";
        appendHex(out, ops.structFlags);
        out += "\",\"capabilities_rva\":";
        appendSlotRva(ops.vtableSlots, 1);
        out += ",\"serialize_rva\":";
        appendSlotRva(ops.vtableSlots, 6);
        out += ",\"net_serialize_rva\":";
        appendSlotRva(ops.vtableSlots, 10);
        out += ",\"net_delta_serialize_rva\":";
        appendSlotRva(ops.vtableSlots, 11);
        out += ",\"slots\":[";
        for (std::size_t j = 0; j < ops.vtableSlots.size(); ++j) {
            if (j) out.push_back(',');
            appendSlotRva(ops.vtableSlots, j);
        }
        out += "]}";
    }
    out += "],\"functions\":[";
    for (std::size_t i = 0; i < report.functions.size(); ++i) {
        const auto& fn = report.functions[i];
        if (i) out.push_back(',');
        out += "{\"path\":";
        appendQuote(out, fn.path);
        out += ",\"category\":";
        appendQuote(out, fn.category);
        out += ",\"rva\":\"";
        appendHex(out, fn.rva);
        out += "\"}";
    }
    out += "],\"network_version\":";
    if (report.networkVersion) {
        std::string nv = report.networkVersion->json();
        while (!nv.empty() && (nv.back() == '\n' || nv.back() == '\r')) nv.pop_back();
        out += nv;
    } else {
        out += "null";
    }
    out += ",\"code_blocks\":[";
    code_evidence_detail::Sha256Context hasher;
    for (std::size_t i = 0; i < report.blocks.size(); ++i) {
        const auto& blk = report.blocks[i];
        if (i) out.push_back(',');
        out += "{\"address\":\"";
        appendHex(out, blk.address);
        out += "\",\"rva\":\"";
        appendHex(out, blk.address - module.base);
        out += "\",\"size\":";
        out += std::to_string(blk.bytes.size());
        out += ",\"executable\":";
        out += (blk.executable ? "true" : "false");
        out += ",\"sha256\":";
        appendQuote(out, hasher.digestHex(blk.bytes.data(), blk.bytes.size()));
        out += ",\"bytes\":\"";
        appendHexBytes(out, blk.bytes.data(), blk.bytes.size());
        out += "\"}";
    }
    out += "]}\n";
    return out;
}

} // namespace ebon
