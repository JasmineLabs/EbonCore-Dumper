#pragma once
#include "../common/ebon_common.hpp"
#include "ebon_network_version.hpp"
#include <array>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <string>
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

inline std::string hexBytes(const std::uint8_t* data, std::size_t size) {
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) {
        out += digits[data[i] >> 4];
        out += digits[data[i] & 15];
    }
    return out;
}

inline std::string sha256Bytes(const std::uint8_t* data, std::size_t size) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    PUCHAR obj = nullptr;
    auto cleanup = [&]() {
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
        if (obj) HeapFree(GetProcessHeap(), 0, obj);
    };
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) {
        cleanup();
        return {};
    }
    DWORD objBytes = 0, got = 0;
    if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objBytes, sizeof(objBytes), &got, 0) < 0) {
        cleanup();
        return {};
    }
    obj = (PUCHAR)HeapAlloc(GetProcessHeap(), 0, objBytes);
    if (!obj || BCryptCreateHash(alg, &hash, obj, objBytes, nullptr, 0, 0) < 0 ||
        (size && BCryptHashData(hash, (PUCHAR)data, (ULONG)size, 0) < 0)) {
        cleanup();
        return {};
    }
    UCHAR digest[32]{};
    if (BCryptFinishHash(hash, digest, sizeof(digest), 0) < 0) {
        cleanup();
        return {};
    }
    cleanup();
    return hexBytes(digest, sizeof(digest));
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
    const std::function<void()>& checkDeadline) {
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

    const auto addSlice = [&](std::uint64_t address, std::size_t maxBytes, bool requireExecutable,
                              std::vector<std::uint8_t>* out = nullptr) -> bool {
        if (address < module.base || address >= moduleEnd || !maxBytes) return false;
        const std::size_t clamped = static_cast<std::size_t>(std::min<std::uint64_t>(maxBytes, moduleEnd - address));
        std::vector<std::uint8_t> local;
        local.reserve(clamped);
        for (std::size_t off = 0; off < clamped;) {
            checkDeadline();
            const std::size_t chunk = std::min<std::size_t>(64, clamped - off);
            if (requireExecutable && !memory.executable(address + off)) break;
            std::uint8_t buf[64]{};
            if (!memory.copy(address + off, buf, chunk)) break;
            local.insert(local.end(), buf, buf + chunk);
            off += chunk;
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

    std::set<std::uint64_t> tracedFunctions;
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

    // 1. Vtables & ActorChannel / PlayerState (+0x490) / NetDriver / GameSDK virtual functions.
    for (const auto& vt : vtables) {
        checkDeadline();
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
    for (const auto& t : types) {
        if (report.budgetExhausted) break;
        checkDeadline();
        if (t.kind != "struct" || !t.size || *t.size < 0) continue;
        for (std::uint64_t off : {184ull, 176ull, 168ull, 192ull, 160ull, 200ull, 208ull, 216ull, 224ull, 232ull}) {
            std::uint64_t ops = 0;
            if (!memory.get(t.address + off, ops) || ops < 0x10000 || (ops & 7) || memory.executable(ops)) continue;
            std::uint64_t vtable = 0;
            std::int32_t opsSize = -1, opsAlign = 0;
            if (!memory.get(ops, vtable) || vtable < module.base || vtable + 24 * 8 > moduleEnd || memory.executable(vtable)) continue;
            if (!memory.get(ops + 8, opsSize) || !memory.get(ops + 12, opsAlign)) continue;
            const bool sizeMatches = (opsSize == *t.size) || (*t.size == 0 && opsSize == 1);
            if (!sizeMatches || opsAlign < 1 || opsAlign > 128 || (opsAlign & (opsAlign - 1)) != 0) continue;
            std::vector<std::uint64_t> slots(24, 0);
            unsigned execCount = 0;
            for (std::size_t i = 0; i < slots.size(); ++i) {
                if (!memory.get(vtable + i * 8, slots[i])) {
                    slots[i] = 0;
                    continue;
                }
                if (slots[i] >= module.base && slots[i] < moduleEnd && memory.executable(slots[i])) {
                    ++execCount;
                } else if (slots[i] < module.base || slots[i] >= moduleEnd) {
                    slots[i] = 0;
                }
            }
            if (execCount < 2) continue;
            std::uint32_t structFlags = 0;
            if (off >= 8) memory.get(t.address + off - 8, structFlags);
            CodeEvidenceStructOps record;
            record.path = t.path;
            record.structAddress = t.address;
            record.opsAddress = ops;
            record.vtableAddress = vtable;
            record.opsSize = opsSize;
            record.opsAlign = opsAlign;
            record.structFlags = structFlags;
            record.structOpsOffset = off;
            record.vtableSlots = slots;
            report.structOps.push_back(std::move(record));

            addSlice(vtable, 24 * 8, false);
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
        if (t.kind != "function" || !t.nativeRva || *t.nativeRva >= module.size) continue;
        const auto cat = code_evidence_detail::classifyFunction(t);
        if (cat.empty()) continue;
        report.functions.push_back({t.path, cat, *t.nativeRva});
        const bool priority = cat != "rpc";
        addCodeWithCallees(module.base + *t.nativeRva, priority ? 1024 : 512, priority ? 512 : 0);
    }

    // 4. GetLocalNetworkVersion & Hello version announcement code context.
    auto nv = observeNetworkVersion(memory, config, module, moduleSha256);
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

    for (const auto& [start, span] : covered) {
        checkDeadline();
        const std::size_t size = static_cast<std::size_t>(span.end - start);
        if (!size) continue;
        std::vector<std::uint8_t> bytes(size);
        if (!memory.copy(start, bytes.data(), size)) continue;
        report.totalBytes += bytes.size();
        report.blocks.push_back({start, span.executable, std::move(bytes)});
    }
    return report;
}

inline std::string networkCodeEvidenceJson(
    const CodeEvidenceReport& report,
    const Module& module,
    const std::string& moduleSha256) {
    std::ostringstream out;
    out << "{\"format\":\"EbonNetworkCodeEvidence-v1\",\"module_sha256\":" << quote(moduleSha256)
        << ",\"module_base\":" << quote(hex(module.base))
        << ",\"module_size\":" << module.size
        << ",\"code_bytes\":" << report.totalBytes
        << ",\"budget_exhausted\":" << (report.budgetExhausted ? "true" : "false")
        << ",\"vtables\":[";
    for (std::size_t i = 0; i < report.vtables.size(); ++i) {
        const auto& vt = report.vtables[i];
        if (i) out << ',';
        out << "{\"object\":" << quote(vt.objectPath)
            << ",\"vtable_address\":" << quote(hex(vt.vtableAddress))
            << ",\"entries\":[";
        for (std::size_t j = 0; j < vt.entries.size(); ++j) {
            if (j) out << ',';
            out << (vt.entries[j] && vt.entries[j] >= module.base && vt.entries[j] < module.base + module.size
                        ? quote(hex(vt.entries[j] - module.base))
                        : "null");
        }
        out << "]}";
    }
    out << "],\"struct_ops\":[";
    for (std::size_t i = 0; i < report.structOps.size(); ++i) {
        const auto& ops = report.structOps[i];
        if (i) out << ',';
        auto slotRva = [&](std::size_t idx) -> std::string {
            if (idx >= ops.vtableSlots.size() || !ops.vtableSlots[idx] ||
                ops.vtableSlots[idx] < module.base || ops.vtableSlots[idx] >= module.base + module.size) {
                return "null";
            }
            return quote(hex(ops.vtableSlots[idx] - module.base));
        };
        out << "{\"path\":" << quote(ops.path)
            << ",\"struct_address\":" << quote(hex(ops.structAddress))
            << ",\"ops_address\":" << quote(hex(ops.opsAddress))
            << ",\"vtable_address\":" << quote(hex(ops.vtableAddress))
            << ",\"ops_offset\":" << ops.structOpsOffset
            << ",\"ops_size\":" << ops.opsSize
            << ",\"ops_align\":" << ops.opsAlign
            << ",\"struct_flags\":" << quote(hex(ops.structFlags))
            << ",\"capabilities_rva\":" << slotRva(1)
            << ",\"serialize_rva\":" << slotRva(6)
            << ",\"net_serialize_rva\":" << slotRva(10)
            << ",\"net_delta_serialize_rva\":" << slotRva(11)
            << ",\"slots\":[";
        for (std::size_t j = 0; j < ops.vtableSlots.size(); ++j) {
            if (j) out << ',';
            out << slotRva(j);
        }
        out << "]}";
    }
    out << "],\"functions\":[";
    for (std::size_t i = 0; i < report.functions.size(); ++i) {
        const auto& fn = report.functions[i];
        if (i) out << ',';
        out << "{\"path\":" << quote(fn.path)
            << ",\"category\":" << quote(fn.category)
            << ",\"rva\":" << quote(hex(fn.rva)) << "}";
    }
    out << "],\"network_version\":";
    if (report.networkVersion) {
        std::string nv = report.networkVersion->json();
        while (!nv.empty() && (nv.back() == '\n' || nv.back() == '\r')) nv.pop_back();
        out << nv;
    } else {
        out << "null";
    }
    out << ",\"code_blocks\":[";
    for (std::size_t i = 0; i < report.blocks.size(); ++i) {
        const auto& blk = report.blocks[i];
        if (i) out << ',';
        out << "{\"address\":" << quote(hex(blk.address))
            << ",\"rva\":" << quote(hex(blk.address - module.base))
            << ",\"size\":" << blk.bytes.size()
            << ",\"executable\":" << (blk.executable ? "true" : "false")
            << ",\"sha256\":" << quote(code_evidence_detail::sha256Bytes(blk.bytes.data(), blk.bytes.size()))
            << ",\"bytes\":" << quote(code_evidence_detail::hexBytes(blk.bytes.data(), blk.bytes.size()))
            << "}";
    }
    out << "]}\n";
    return out.str();
}

} // namespace ebon
