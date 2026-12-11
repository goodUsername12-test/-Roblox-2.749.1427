#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

namespace ephs::config {

inline constexpr std::string_view kExecutorName = "EPHS";
inline constexpr std::string_view kExecutorVersion = "1.0.0";
inline constexpr std::string_view kTargetPackage = "com.roblox.client";
inline constexpr std::string_view kTargetVersion = "2.749.1427";
inline constexpr std::string_view kTargetAbi = "arm64-v8a";

// ELF bounds observed in dumps/elf_headers.txt for libroblox.so (2.749.1427)
inline constexpr std::uintptr_t kElfTextStartRva = 0x01b7a000;
inline constexpr std::uintptr_t kElfTextEndRva   = 0x01b7a000 + 0x04727f14;

struct ResolvedRva {
    std::optional<std::uintptr_t> rva;
    std::string_view provenance;
    bool verified = false;

    constexpr bool is_ready() const noexcept {
        return verified && rva.has_value() && *rva >= kElfTextStartRva && *rva < kElfTextEndRva;
    }
};

// Build-verified RVAs from dumps/ and CI Runs #13..#27 llvm-objdump / llvm-readelf of libroblox.so 2.749.1427
inline constexpr ResolvedRva kFnCppFree{
    0x01b83df8, "CI Run #19 llvm-objdump (0x40e5058 operator delete for long std::string)", true
};
inline constexpr ResolvedRva kFnStdStringCtor{
    0x01d023f4, "dumps/disasm_pcall.txt (0x40e500c std::string(const char*, size_t) ctor)", true
};
inline constexpr ResolvedRva kFnLuauCompile{
    0x022672e0, "dumps/disasm_pcall.txt (0x40e5018) + CI Run #67 (x8=ProtectedString*, x0=std::string*)", true
};
inline constexpr ResolvedRva kFnProtectedStringDtor{
    0x02159aa0, "dumps/disasm_pcall.txt (0x40e5040/48) + CI Run #67 SharedString release", true
};
inline constexpr ResolvedRva kFnProtectedStringGetStr{
    0x02159b18, "CI Run #19/#67 llvm-objdump (0x2305f58 ProtectedString+8 -> std::string*)", true
};
inline constexpr ResolvedRva kFnLuauLoadProtected{
    0x02305ef8, "dumps/disasm_pcall.txt (0x40e5034) + CI Run #67 (L, ProtectedString*, chunk, env, 0)", true
};
inline constexpr ResolvedRva kFnLuauLoadRaw{
    0x023064a4, "CI Run #19 llvm-objdump (0x230601c raw luau_load(L, chunk, data, size, env))", true
};
inline constexpr ResolvedRva kFnLuaPCall{
    0x0236ff84, "CI Run #17/#30 llvm-objdump (luaB_pcall helper; requires non-null L->ci->func)", true
};
inline constexpr ResolvedRva kFnLuaDPcall{
    0x023077ac, "CI Run #30 llvm-objdump + tablet tombstone_24..27 (luaD_pcall called at 0x2370018)", true
};
inline constexpr ResolvedRva kFnLuaFCall{
    0x030d812c, "CI Run #30 llvm-objdump (f_call Pfunc passed to luaD_pcall at 0x2370004)", true
};
inline constexpr ResolvedRva kFnLuaDCall{
    0x023248d4, "CI Run #101/#108/#109 llvm-objdump (luaD_call(L, func, nresults, yieldable))", true
};
inline constexpr ResolvedRva kFnLuaGetTop{
    0x0230dca4, "CI Run #17 llvm-objdump (0x40a1760 ldp base,top; sub; lsr #4)", true
};
inline constexpr ResolvedRva kFnLuaSetTop{
    0x02226330, "CI Run #17 llvm-objdump (0x2225f94 lua_settop)", true
};
inline constexpr ResolvedRva kFnLuaType{
    0x022262c8, "CI Run #17 llvm-objdump (0x2225f80 returns TValue::tt or -1)", true
};
inline constexpr ResolvedRva kFnLuaIndex2Addr{
    0x02226e80, "CI Run #17 llvm-objdump (0x222566c resolves stack/pseudo idx to TValue*)", true
};
inline constexpr ResolvedRva kFnLuaToLString{
    0x0230c898, "CI Run #19 llvm-objdump (0x230c874 called by luaL_checklstring)", true
};
inline constexpr ResolvedRva kFnLuaPushLString{
    0x02226154, "CI Run #17 llvm-objdump (0x22275a4 lua_pushlstring)", true
};
inline constexpr ResolvedRva kFnLuaPushString{
    0x02227570, "CI Run #17 llvm-objdump (strlen + tail-call lua_pushlstring)", true
};
inline constexpr ResolvedRva kFnLuaPushNumber{
    0x022277a8, "CI Run #19 llvm-objdump (stores double + tag 3 at top)", true
};
inline constexpr ResolvedRva kFnLuaPushBoolean{
    0x0230ef3c, "CI Run #25 llvm-objdump (stores b!=0 + tag 1 at top)", true
};
inline constexpr ResolvedRva kFnLuaPushNil{
    0x02227cc4, "CI Run #21 llvm-objdump (stores tag 0 at top)", true
};
inline constexpr ResolvedRva kFnLuaPushValue{
    0x022256ec, "CI Run #16 llvm-objdump (pushes stack slot copy)", true
};
inline constexpr ResolvedRva kFnLuaRemove{
    0x02226528, "CI Run #24 llvm-objdump (shifts stack down over idx)", true
};
inline constexpr ResolvedRva kFnLuaInsert{
    0x023a8fc0, "dumps/disasm_pcall.txt (0x40e5070 error path)", true
};
inline constexpr ResolvedRva kFnLuaPushCClosureK{
    0x02226908, "CI Run #16 llvm-objdump (0x2225660 lua_pushcclosurek(L,fn,name,nup,cont))", true
};
inline constexpr ResolvedRva kFnLuaCreateTable{
    0x022263d4, "CI Run #16 llvm-objdump (0x222645c calls luaH_new)", true
};
inline constexpr ResolvedRva kFnLuaSetField{
    0x022257c8, "CI Run #16 llvm-objdump (0x2225688 lua_setfield(L,idx,k))", true
};
inline constexpr ResolvedRva kFnLuaGetField{
    0x022265b8, "CI Run #16 llvm-objdump (0x222332c lua_getfield(L,idx,k))", true
};
inline constexpr ResolvedRva kFnLuaSetTable{
    0x022264a0, "CI Run #21 llvm-objdump (calls luaV_settable 0x22258b0)", true
};
inline constexpr ResolvedRva kFnLuaNewThread{
    0x02303cd4, "CI Run #26 llvm-objdump (luaE_newthread + pushes tag 9)", true
};
inline constexpr ResolvedRva kFnGetExtraSpace{
    0x01f678e4, "CI Run #13 llvm-objdump (ldr x0, [x0, #0x10]; ret)", true
};
inline constexpr ResolvedRva kFnGetSecCtx{
    0x02313b30, "CI Run #17 & #22 llvm-objdump (returns SecurityContext* with +0x00 identity, +0x28 caps)", true
};
inline constexpr ResolvedRva kFnScriptContextFromState{
    0x02305970, "CI Run #19 llvm-objdump (ExtraSpace+0x18 -> +0x28)", true
};
inline constexpr ResolvedRva kFnScriptContextOpenState{
    0x023035c4, "CI Run #30/#31 llvm-objdump (sc, const RbxIdentityArg*, const shared_ptr<Script>* -> L)", true
};
inline constexpr ResolvedRva kFnTaskSpawnWrapper{
    0x023aabf8, "CI Run #13 llvm-objdump (task.spawn entry)", true
};
inline constexpr ResolvedRva kFnLoadstring{
    0x040e4e64, "CI Run #13 llvm-objdump (loadstring entry)", true
};
inline constexpr ResolvedRva kFnScriptContextSpawn{
    0x04089348, "dumps/disasm_luau.txt & CI Run #27", true
};
inline constexpr ResolvedRva kFnLuaToThread{
    0x023aaf1c, "dumps/disasm_luau.txt (checks TValue::tt == 9 at +0xc)", true
};
inline constexpr ResolvedRva kFnNativePassInput{
    0x02a0d138, "CI Run #62 llvm-objdump & classes2.dex Lpk/f; (JNI sig (IFFIII)V)", true
};
inline constexpr ResolvedRva kFnNativePassInputBatch{
    0x02a0d228, "CI Run #13 llvm-objdump & Run #15 dexdump (JNI sig ([I[FIIII)V)", true
};

// Verified unsigned-loader primitives from CI Runs #80..#83 (v58e..v59c llvm-objdump of libroblox.so 2.749.1427)
inline constexpr ResolvedRva kFnLuaDRawRunProtected{
    0x022247bc, "CI Run #80/#81 llvm-objdump (luaD_rawrunprotected(L, Pfunc, ud))", true
};
inline constexpr ResolvedRva kFnLuaMNew{
    0x0222487c, "CI Run #82/#83 llvm-objdump (luaM_new_(L, size, memcat))", true
};
inline constexpr ResolvedRva kFnLuaMFree{
    0x02224d84, "CI Run #81 llvm-objdump (luaM_free_(L, ptr, size, memcat) via 0x2307be4)", true
};
inline constexpr ResolvedRva kFnLuaMVisitGco{
    0x030d9c80, "CI Run #121 llvm-objdump (luaM_visitgco(L, ctx, visitor))", true
};
inline constexpr std::uintptr_t kDataFlagManagerPtrRva = 0x06f415a0; // Verified Run #119 0x2017574 (.bss global FastVar manager pointer)
inline constexpr ResolvedRva kFnFlagLookup{
    0x01f46914, "CI Run #122 llvm-objdump (FlagManager::lookup(mgr+0x140, std::string*))", true
};
inline constexpr ResolvedRva kFnClassDescFindProp{
    0x021af3d0, "CI Run #130/132 llvm-objdump (ClassDescriptor::findPropertyDescriptor(cd, name))", true
};
inline constexpr ResolvedRva kFnLuaSNewLStr{
    0x02224f0c, "CI Run #79/#80 llvm-objdump (luaS_newlstr(L, str, len))", true
};
inline constexpr ResolvedRva kFnLuaFNewProto{
    0x02307574, "CI Run #83 llvm-objdump (luaF_newproto(L) -> 240-byte zeroed Proto)", true
};
inline constexpr ResolvedRva kFnLuaFNewLClosure{
    0x02307a90, "CI Run #80 llvm-objdump (luaF_newLclosure(L, nups, env, proto))", true
};
inline constexpr ResolvedRva kFnLuaCBarrierF{
    0x0236a1f8, "CI Run #78/#80 llvm-objdump (luaC_barrierf called by threadbarrier at 0x30dc328)", true
};
inline constexpr ResolvedRva kFnLuaDGrowStack{
    0x0237c0b8, "CI Run #80/#83 llvm-objdump (luaD_growstack(L, n) at 0x30dc36c)", true
};
inline constexpr ResolvedRva kFnReadUserdataRemapping{
    0x030dcdc4, "CI Run #80/#82 llvm-objdump (readUserdataRemapping)", true
};
inline constexpr ResolvedRva kFnLoadProto{
    0x030dced0, "CI Run #82/#83 llvm-objdump (loadProto with OP_MAP_811A70 + useratom)", true
};
inline constexpr ResolvedRva kFnLuaError{
    0x030d79f8, "CI Run #86 llvm-objdump (luaG_errormsg / lua_error(L))", true
};
inline constexpr ResolvedRva kFnInternCaps{
    0x0230598c, "dumps/disasm_pcall.txt 0x040e5088 & CI Run #97 (interns uint64_t caps in ScriptContext+0xb0 -> const uint64_t*)", true
};
inline constexpr ResolvedRva kFnSetProtoCaps{
    0x040aa9b0, "CI Run #97 llvm-objdump (recursively sets Proto+0x18 const uint64_t* ptr across Proto->p)", true
};
inline constexpr ResolvedRva kFnBindClosureCaps{
    0x02308c40, "dumps/disasm_pcall.txt 0x040e5098 (sets LClosure Proto+0x18 caps)", true
};

// .data.rel.ro vtable slot for WaitingHybridScriptsJob::step (vtable @ 0x64c59c0, slot 9 @ +0x48 = 0x64c5a08 -> 0x02426768)
inline constexpr std::uintptr_t kVtableWaitingHybridStepSlotRva = 0x064c5a08;
inline constexpr std::uintptr_t kFnWaitingHybridStepRva = 0x02426768; // Run #31 verified: returns int StepResult (w0=1), sc=*(job+0x1b0), ctrl=*(job+0x1b8)
inline constexpr std::uintptr_t kWaitingHybridJobScriptContextOffset = 0x1b0;
inline constexpr std::uintptr_t kScriptContextShutdownFlagOffset = 0x14e0;

// Verified struct field offsets from disassembly
inline constexpr std::uintptr_t kLuaStateExtraSpaceOffset = 0x10;
inline constexpr std::uintptr_t kLuaStateNamecallOffset = 0x30; // Verified Run #69 0x30edc18
inline constexpr std::uintptr_t kLuaStateStackLastOffset = 0x40; // Verified Run #80 0x30dc34c
inline constexpr std::uintptr_t kLuaStateGlobalOffset = 0x48;    // Verified Run #83 0x2224ae8
inline constexpr std::uintptr_t kLuaStateTopOffset = 0x60;
inline constexpr std::uintptr_t kLuaStateGtOffset = 0x78;        // Verified Run #78 0x30dc0cc
inline constexpr std::uintptr_t kLuaStateActiveMemcatOffset = 0x04; // Verified Run #83 0x2307580
inline constexpr std::uintptr_t kGlobalStateGcThresholdOffset = 0x00; // Verified Run #85 0x23064ec
inline constexpr std::uintptr_t kGlobalStateGcDisabledOffset = 0x45;  // Verified Run #85 0x2306514
inline constexpr std::uintptr_t kGlobalStateLastProtoIdOffset = 0x5588; // Verified Run #82 0x30dc210
inline constexpr std::uintptr_t kProtoSourceOffset = 0x08;
inline constexpr std::uintptr_t kProtoExecDataOffset = 0x18; // Verified 0x040aa9b4 (closure_sec)       // Verified Run #80 0x30dc26c
inline constexpr std::uintptr_t kProtoPOffset = 0x48;            // Verified Run #83 0x30ddca4
inline constexpr std::uintptr_t kProtoKOffset = 0x70;            // Verified Run #79 0x30dd330
inline constexpr std::uintptr_t kProtoBytecodeIdOffset = 0x9c;   // Verified Run #82 0x30dc264
inline constexpr std::uintptr_t kProtoSizePOffset = 0xa4;        // Verified Run #83 0x30ddca0
inline constexpr std::uintptr_t kProtoSizeKOffset = 0xa8;        // Verified Run #79 0x30dd32c
inline constexpr std::uintptr_t kProtoFunIdOffset = 0xcc;        // Verified Run #82 0x30dc280
inline constexpr std::uintptr_t kClosureIsCOffset = 0x03;        // Verified Run #80 0x2307ae8
inline constexpr std::uintptr_t kClosureNupvaluesOffset = 0x06;  // Verified Run #80 0x2307af8
inline constexpr std::uintptr_t kLClosureEnvOffset = 0x10;       // Verified Run #80 0x2307b04
inline constexpr std::uintptr_t kLClosureProtoOffset = 0x18;     // Verified Run #80 0x2307b04
inline constexpr std::uintptr_t kLClosureUprefsOffset = 0x20;    // Verified Run #80 0x2307b38
inline constexpr std::uintptr_t kCClosureFuncOffset = 0x18;      // Verified Run #83 0x22269c4
inline constexpr std::uintptr_t kCClosureContOffset = 0x20;      // Verified Run #83 0x22269c4
inline constexpr std::uintptr_t kCClosureDebugNameOffset = 0x28; // Verified Run #83 0x22269ec
inline constexpr std::uintptr_t kCClosureUpvalsOffset = 0x30;    // Verified Run #83 0x2226a0c
inline constexpr std::uintptr_t kTableReadOnlyOffset = 0x04; // Verified Run #31 luaV_settable
inline constexpr std::uintptr_t kTableMetatableOffset = 0x10; // Verified Run #110 lua_setmetatable 0x2227380
inline constexpr std::uintptr_t kUdataMetatableOffset = 0x08; // Verified Run #110 lua_setmetatable 0x2227390
inline constexpr std::uintptr_t kGlobalStateMtArrayOffset = 0x330; // Verified Run #111 lua_getmetatable 0x22274e0
inline constexpr std::uintptr_t kCallInfoSize = 0x30; // Verified Run #115 luaD_precall 0x230c494 (add x21, x8, #0x30)
inline constexpr std::uintptr_t kCallInfoFuncOffset = 0x08; // Verified Run #115 0x230c4b0
inline constexpr std::uintptr_t kCallInfoTopOffset = 0x10;  // Verified Run #115 0x230c4e0
inline constexpr std::uintptr_t kCallInfoBaseOffset = 0x18; // Verified Run #115 0x230c4e0
inline constexpr std::uintptr_t kGlobalStateAllGcoPagesOffset = 0x328; // Verified Run #114 0x2224b28 & Run #116 0x30d92bc
inline constexpr std::uintptr_t kLuaPageNextOffset = 0x08; // Verified Run #116 0x30d9328
inline constexpr std::uintptr_t kLuaPageSizeOffset = 0x20; // Verified Run #116 0x30d9308
inline constexpr std::uintptr_t kLuaPageBlockSizeOffset = 0x24; // Verified Run #116 0x30d9308
inline constexpr std::uintptr_t kLuaPageFreeListOffset = 0x28; // Verified Run #114 0x2224b50
inline constexpr std::uintptr_t kLuaPageFreeNextOffset = 0x30; // Verified Run #114 0x2224b40
inline constexpr std::uintptr_t kLuaPageBusyBlocksOffset = 0x34; // Verified Run #114 0x2224b4c
inline constexpr std::uintptr_t kLuaPageDataOffset = 0x40; // Verified Run #114 0x2224b60
inline constexpr std::uintptr_t kTStringLenOffset = 0x14;    // Verified Run #49 luaS_newlstr
inline constexpr std::uintptr_t kTStringDataOffset = 0x18;   // Verified Run #49 luaS_newlstr
inline constexpr std::uintptr_t kSecCtxIdentityOffset = 0x00;
inline constexpr std::uintptr_t kSecCtxCapsOffset = 0x28;
inline constexpr std::uintptr_t kInstanceClassDescOffset = 0x18;       // Verified Run #129 0x2377200
inline constexpr std::uintptr_t kClassDescPropMapOffset = 0x208;       // Verified Run #130 0x21af3e4
inline constexpr std::uintptr_t kPropDescNameOffset = 0x08;            // Verified Run #129 0x236dc70
inline constexpr std::uintptr_t kPropDescFlagsOffset = 0xb1;           // Verified Run #129 0x2377214 (bit 4 = 0x10 Scriptable)
inline constexpr std::uint16_t kPropDescScriptableBit = 0x10u;

struct ExtraSpaceOffsets {
    std::optional<std::uintptr_t> identity = 0x40; // Verified Run #112 0x0230a418 (ldr q0, [es, #0x40] -> sec + 0x00) & 0x0207f8d0
    std::optional<std::uintptr_t> capabilities = 0x38;  // Verified in CI Run #19 cap_compute_0x040aaa0c (ldr x20, [x8, #0x38])
    std::optional<std::uintptr_t> script_ptr = 0x38;    // Observed ldr x1, [x0, #0x38] at 0x40e5080
};

inline constexpr ExtraSpaceOffsets kExtraSpaceOffsets{};

inline bool all_live_exec_hooks_verified() noexcept {
    return kFnLuaDRawRunProtected.is_ready() &&
           kFnLuaSNewLStr.is_ready() &&
           kFnLuaFNewProto.is_ready() &&
           kFnLuaFNewLClosure.is_ready() &&
           kFnLuaCBarrierF.is_ready() &&
           kFnLuaDGrowStack.is_ready() &&
           kFnReadUserdataRemapping.is_ready() &&
           kFnLoadProto.is_ready() &&
           kFnLuaError.is_ready() &&
           kFnInternCaps.is_ready() &&
           kFnSetProtoCaps.is_ready() &&
           kFnStdStringCtor.is_ready() &&
           kFnLuauCompile.is_ready() &&
           kFnProtectedStringDtor.is_ready() &&
           kFnLuauLoadProtected.is_ready() &&
           kFnLuauLoadRaw.is_ready() &&
           kFnLuaPCall.is_ready() &&
           kFnLuaDPcall.is_ready() &&
           kFnLuaFCall.is_ready() &&
           kFnLuaDCall.is_ready() &&
           kFnLuaPushCClosureK.is_ready() &&
           kFnLuaSetField.is_ready() &&
           kFnLuaGetField.is_ready() &&
           kFnLuaSetTop.is_ready() &&
           kFnLuaGetTop.is_ready() &&
           kFnLuaToLString.is_ready() &&
           kFnLuaPushLString.is_ready() &&
           kFnLuaPushNumber.is_ready() &&
           kFnLuaPushBoolean.is_ready() &&
           kFnLuaPushNil.is_ready() &&
           kFnLuaCreateTable.is_ready() &&
           kFnScriptContextOpenState.is_ready() &&
           kExtraSpaceOffsets.capabilities.has_value();
}

}  // namespace ephs::config