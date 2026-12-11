#include "ephs/luau_vm.hpp"
#include "ephs/android_storage.hpp"
#include "ephs/device_compat.hpp"
#include "ephs/arm64_hook.hpp"
#include "ephs/delta_ui.hpp"
#include "ephs/stealth_guard.hpp"
#include "ephs/luau_bytecode_codec.hpp"
#ifdef __ANDROID__
#include "ephs/vk_overlay_shaders.hpp"
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <type_traits>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#ifdef __ANDROID__
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <vulkan/vulkan.h>
#include <dlfcn.h>
#include <jni.h>
#ifdef EPHS_DEBUG_LOG
#include <android/log.h>
#define EPHS_LOGI(...) __android_log_print(ANDROID_LOG_INFO, "EPHS", __VA_ARGS__)
#define EPHS_LOGE(...) __android_log_print(ANDROID_LOG_ERROR, "EPHS", __VA_ARGS__)
#else
#define EPHS_LOGI(...) ((void)0)
#define EPHS_LOGE(...) ((void)0)
#endif
#else
#define EPHS_LOGI(...) ((void)0)
#define EPHS_LOGE(...) ((void)0)
#endif

namespace ephs::vm {

namespace {

ExecutorEngine* g_active_engine = nullptr;
std::mutex g_engine_mu;

#ifdef __ANDROID__
hook::HookManager* g_hooks = nullptr;
ui::DeltaOverlayController* g_ui = nullptr;
unc::RuntimeBroker* g_broker = nullptr;

using FnEglSwapBuffers = EGLBoolean (*)(EGLDisplay, EGLSurface);
FnEglSwapBuffers g_orig_egl_swap = nullptr;

using FnNativePassInput = void (JNICALL *)(JNIEnv*, jclass, jint, jfloat, jfloat, jint, jint, jint);
using FnNativePassInputBatch = void (JNICALL *)(JNIEnv*, jclass, jintArray, jfloatArray, jint, jint, jint, jint);
std::uintptr_t g_orig_pass_input_addr = 0;
std::uintptr_t g_orig_input_addr = 0;
std::atomic<jint> g_ui_touch_ptr_id{-1};
std::atomic<bool> g_input_hook_done{false};
std::atomic<bool> g_egl_swap_seen{false};
std::atomic<int> g_input_hook_attempts{0};
std::atomic<std::int64_t> g_last_input_retry_ms{0};
std::atomic<int> g_active_gfx_backend{0}; // 0=Auto, 1=Vulkan, 2=OpenGLES
std::atomic<bool> g_input_touch_logged{false};
std::mutex g_input_hook_mu;

using FnWaitingHybridStep = int (*)(void*, void*);
FnWaitingHybridStep g_orig_waiting_step = nullptr;

// Verified Luau / Roblox C-API function pointers (resolved from mod.base + verified RVA)
constexpr int kLuaRegistryIndex = -10000;
constexpr int kLuaGlobalsIndex = -10002;

constexpr int kLuaTNil = 0;
constexpr int kLuaTBoolean = 1;
constexpr int kLuaTNumber = 3;
constexpr int kLuaTString = 5;
constexpr int kLuaTTable = 6;
constexpr int kLuaTFunction = 7;

constexpr std::uint64_t kExecutorCapabilities = 0xFFFFFFFFFFFFFFFFULL;
constexpr std::uint32_t kExecutorIdentity = 8u;

using LuaCFunction = int (*)(void*);

struct LuauApi {
    void (*cpp_free)(void*) = nullptr;
    void (*std_string_ctor)(void* out_std_str, const char* src, std::size_t len) = nullptr;
    std::uintptr_t luau_compile_addr = 0;
    void (*ps_dtor)(void* shared_str_slot) = nullptr;
    const void* (*ps_get_str)(void* shared_str_slot) = nullptr;
    int (*luau_load_protected)(void* L, const void* protected_str, const char* chunk, int env, int zero) = nullptr;
    int (*luau_load_raw)(void* L, const char* chunk, const char* data, std::size_t size, int env) = nullptr;
    using FnLuaPFunc = void (*)(void* L, void* ud);
    int (*lua_pcall)(void* L, int nargs, int nresults, int errfunc) = nullptr;
    int (*luaD_pcall)(void* L, FnLuaPFunc func, void* ud, std::ptrdiff_t old_top, std::ptrdiff_t ef) = nullptr;
    FnLuaPFunc f_call = nullptr;
    void (*luaD_call)(void* L, void* func, int nresults, int yieldable) = nullptr;
    int (*lua_gettop)(void* L) = nullptr;
    void (*lua_settop)(void* L, int idx) = nullptr;
    int (*lua_type)(void* L, int idx) = nullptr;
    void* (*lua_index2addr)(void* L, int idx) = nullptr;
    const char* (*lua_tolstring)(void* L, int idx, std::size_t* len) = nullptr;
    void (*lua_pushlstring)(void* L, const char* s, std::size_t len) = nullptr;
    void (*lua_pushstring)(void* L, const char* s) = nullptr;
    void (*lua_pushnumber)(void* L, double n) = nullptr;
    void (*lua_pushboolean)(void* L, int b) = nullptr;
    void (*lua_pushnil)(void* L) = nullptr;
    void (*lua_pushvalue)(void* L, int idx) = nullptr;
    void (*lua_remove)(void* L, int idx) = nullptr;
    void (*lua_insert)(void* L, int idx) = nullptr;
    void (*lua_pushcclosurek)(void* L, LuaCFunction fn, const char* debugname, int nup, void* cont) = nullptr;
    void (*lua_createtable)(void* L, int narray, int nrec) = nullptr;
    void (*lua_setfield)(void* L, int idx, const char* k) = nullptr;
    int (*lua_getfield)(void* L, int idx, const char* k) = nullptr;
    void (*lua_settable)(void* L, int idx) = nullptr;
    void* (*lua_newthread)(void* L) = nullptr;
    void* (*get_extraspace)(void* L) = nullptr;
    void* (*get_sec_ctx)(void* L) = nullptr;
    void* (*script_ctx_open_state)(void* sc, const void* identity_arg, const void* script_sp) = nullptr;
    int (*luaD_rawrunprotected)(void* L, FnLuaPFunc func, void* ud) = nullptr;
    void* (*luaM_new_)(void* L, std::size_t nbytes, std::uint8_t memcat) = nullptr;
    void (*luaM_free_)(void* L, void* ptr, std::size_t osize, std::uint8_t memcat) = nullptr;
    using FnVisitGcoCb = bool (*)(void* ctx, void* page, void* gco);
    void (*luaM_visitgco)(void* L, void* ctx, FnVisitGcoCb cb) = nullptr;
    void* (*luaS_newlstr)(void* L, const char* str, std::size_t len) = nullptr;
    void* (*find_prop_desc)(void* cd, const char* name) = nullptr;
    void* (*luaF_newproto)(void* L) = nullptr;
    void* (*luaF_newLclosure)(void* L, int nelems, void* env, void* proto) = nullptr;
    void (*luaC_barrierf)(void* L, void* o, void* v) = nullptr;
    void (*lua_error)(void* L) = nullptr;
    void* (*script_ctx_from_state)(void* L) = nullptr;
    const void* (*intern_caps)(void* sc, std::uint64_t caps) = nullptr;
    void (*set_proto_caps)(void* proto, const void* caps_ptr) = nullptr;
    void (*luaD_growstack)(void* L, int n) = nullptr;
    void (*read_userdata_remapping)(void* L, int typesver, void* load_strings, std::uint8_t* remap, const char* data, std::size_t* off) = nullptr;
    void (*load_proto)(void* L, void* proto, std::uint8_t ver, std::uint8_t typesver, const std::uint8_t* remap,
                       void* load_strings, void* load_protos, void* envt, void* importenv,
                       const char* data, std::size_t* off) = nullptr;

    bool valid = false;

    void resolve(std::uintptr_t base) noexcept {
        auto at = [base](const config::ResolvedRva& r) -> std::uintptr_t {
            return r.is_ready() ? (base + *r.rva) : 0;
        };
        cpp_free = reinterpret_cast<decltype(cpp_free)>(at(config::kFnCppFree));
        std_string_ctor = reinterpret_cast<decltype(std_string_ctor)>(at(config::kFnStdStringCtor));
        luau_compile_addr = at(config::kFnLuauCompile);
        ps_dtor = reinterpret_cast<decltype(ps_dtor)>(at(config::kFnProtectedStringDtor));
        ps_get_str = reinterpret_cast<decltype(ps_get_str)>(at(config::kFnProtectedStringGetStr));
        luau_load_protected = reinterpret_cast<decltype(luau_load_protected)>(at(config::kFnLuauLoadProtected));
        luau_load_raw = reinterpret_cast<decltype(luau_load_raw)>(at(config::kFnLuauLoadRaw));
        lua_pcall = reinterpret_cast<decltype(lua_pcall)>(at(config::kFnLuaPCall));
        luaD_pcall = reinterpret_cast<decltype(luaD_pcall)>(at(config::kFnLuaDPcall));
        f_call = reinterpret_cast<decltype(f_call)>(at(config::kFnLuaFCall));
        luaD_call = reinterpret_cast<decltype(luaD_call)>(at(config::kFnLuaDCall));
        lua_gettop = reinterpret_cast<decltype(lua_gettop)>(at(config::kFnLuaGetTop));
        lua_settop = reinterpret_cast<decltype(lua_settop)>(at(config::kFnLuaSetTop));
        lua_type = reinterpret_cast<decltype(lua_type)>(at(config::kFnLuaType));
        lua_index2addr = reinterpret_cast<decltype(lua_index2addr)>(at(config::kFnLuaIndex2Addr));
        lua_tolstring = reinterpret_cast<decltype(lua_tolstring)>(at(config::kFnLuaToLString));
        lua_pushlstring = reinterpret_cast<decltype(lua_pushlstring)>(at(config::kFnLuaPushLString));
        lua_pushstring = reinterpret_cast<decltype(lua_pushstring)>(at(config::kFnLuaPushString));
        lua_pushnumber = reinterpret_cast<decltype(lua_pushnumber)>(at(config::kFnLuaPushNumber));
        lua_pushboolean = reinterpret_cast<decltype(lua_pushboolean)>(at(config::kFnLuaPushBoolean));
        lua_pushnil = reinterpret_cast<decltype(lua_pushnil)>(at(config::kFnLuaPushNil));
        lua_pushvalue = reinterpret_cast<decltype(lua_pushvalue)>(at(config::kFnLuaPushValue));
        lua_remove = reinterpret_cast<decltype(lua_remove)>(at(config::kFnLuaRemove));
        lua_insert = reinterpret_cast<decltype(lua_insert)>(at(config::kFnLuaInsert));
        lua_pushcclosurek = reinterpret_cast<decltype(lua_pushcclosurek)>(at(config::kFnLuaPushCClosureK));
        lua_createtable = reinterpret_cast<decltype(lua_createtable)>(at(config::kFnLuaCreateTable));
        lua_setfield = reinterpret_cast<decltype(lua_setfield)>(at(config::kFnLuaSetField));
        lua_getfield = reinterpret_cast<decltype(lua_getfield)>(at(config::kFnLuaGetField));
        lua_settable = reinterpret_cast<decltype(lua_settable)>(at(config::kFnLuaSetTable));
        lua_newthread = reinterpret_cast<decltype(lua_newthread)>(at(config::kFnLuaNewThread));
        get_extraspace = reinterpret_cast<decltype(get_extraspace)>(at(config::kFnGetExtraSpace));
        get_sec_ctx = reinterpret_cast<decltype(get_sec_ctx)>(at(config::kFnGetSecCtx));
        script_ctx_open_state = reinterpret_cast<decltype(script_ctx_open_state)>(at(config::kFnScriptContextOpenState));
        luaD_rawrunprotected = reinterpret_cast<decltype(luaD_rawrunprotected)>(at(config::kFnLuaDRawRunProtected));
        luaM_new_ = reinterpret_cast<decltype(luaM_new_)>(at(config::kFnLuaMNew));
        luaM_free_ = reinterpret_cast<decltype(luaM_free_)>(at(config::kFnLuaMFree));
        luaM_visitgco = reinterpret_cast<decltype(luaM_visitgco)>(at(config::kFnLuaMVisitGco));
        find_prop_desc = reinterpret_cast<decltype(find_prop_desc)>(at(config::kFnClassDescFindProp));
        luaS_newlstr = reinterpret_cast<decltype(luaS_newlstr)>(at(config::kFnLuaSNewLStr));
        luaF_newproto = reinterpret_cast<decltype(luaF_newproto)>(at(config::kFnLuaFNewProto));
        luaF_newLclosure = reinterpret_cast<decltype(luaF_newLclosure)>(at(config::kFnLuaFNewLClosure));
        luaC_barrierf = reinterpret_cast<decltype(luaC_barrierf)>(at(config::kFnLuaCBarrierF));
        lua_error = reinterpret_cast<decltype(lua_error)>(at(config::kFnLuaError));
        script_ctx_from_state = reinterpret_cast<decltype(script_ctx_from_state)>(at(config::kFnScriptContextFromState));
        intern_caps = reinterpret_cast<decltype(intern_caps)>(at(config::kFnInternCaps));
        set_proto_caps = reinterpret_cast<decltype(set_proto_caps)>(at(config::kFnSetProtoCaps));
        luaD_growstack = reinterpret_cast<decltype(luaD_growstack)>(at(config::kFnLuaDGrowStack));
        read_userdata_remapping = reinterpret_cast<decltype(read_userdata_remapping)>(at(config::kFnReadUserdataRemapping));
        load_proto = reinterpret_cast<decltype(load_proto)>(at(config::kFnLoadProto));

        valid = cpp_free && std_string_ctor && luau_compile_addr && ps_dtor && luau_load_protected &&
                luau_load_raw && luaD_pcall && f_call && luaD_call &&
                lua_gettop && lua_settop && lua_type && lua_index2addr &&
                lua_tolstring && lua_pushlstring && lua_pushstring &&
                lua_pushnumber && lua_pushboolean && lua_pushnil &&
                lua_pushvalue && lua_remove && lua_pushcclosurek &&
                lua_createtable && lua_setfield && lua_getfield &&
                lua_settable && lua_newthread && get_extraspace && get_sec_ctx && script_ctx_open_state &&
                luaD_rawrunprotected && luaS_newlstr && luaF_newproto && luaF_newLclosure &&
                luaC_barrierf && lua_error && script_ctx_from_state && intern_caps && set_proto_caps && luaD_growstack && read_userdata_remapping && load_proto;
    }
};

LuauApi g_lua;

struct LuaCallS {
    void* func;
    int nresults;
    void* saved_namecall;
};

void ephs_f_call_noyield(void* L, void* ud) {
    auto* c = static_cast<LuaCallS*>(ud);
    if (c->saved_namecall && stealth::is_readable_memory(L, 0x80)) {
        *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(L) + config::kLuaStateNamecallOffset) = c->saved_namecall;
    }
    g_lua.luaD_call(L, c->func, c->nresults, 0);
}

int safe_lua_pcall(void* L, int nargs, int nresults) {
    if (!L || !g_lua.valid || !g_lua.luaD_pcall || !g_lua.luaD_call || nargs < 0) return -1;
    if (!stealth::is_readable_memory(L, 0x80)) return -1;
    const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
    auto* stack = *reinterpret_cast<std::uint8_t**>(L_addr + 0x50);
    auto* top   = *reinterpret_cast<std::uint8_t**>(L_addr + 0x60);
    if (!stealth::is_readable_memory(stack, 16) || !stealth::is_readable_memory(top, 16) || top <= stack) {
        return -1;
    }
    const std::ptrdiff_t offset_bytes = static_cast<std::ptrdiff_t>(nargs + 1) * 16;
    if (top - stack < offset_bytes) return -1;

    std::uint8_t* fn_slot = top - offset_bytes;
    void* cur_nc = *reinterpret_cast<void* const*>(L_addr + config::kLuaStateNamecallOffset);
    LuaCallS c{fn_slot, nresults, cur_nc};
    const std::ptrdiff_t old_top = fn_slot - stack;
    const int status = g_lua.luaD_pcall(L, &ephs_f_call_noyield, &c, old_top, 0);

    // Match 0x237001c..0x2370034: keep L->ci->top >= L->top without touching L->ci->func
    void* ci = *reinterpret_cast<void**>(L_addr + 0x38);
    const std::uintptr_t new_top = *reinterpret_cast<const std::uintptr_t*>(L_addr + 0x60);
    if (stealth::is_readable_memory(ci, 0x20)) {
        auto* ci_top = reinterpret_cast<std::uintptr_t*>(reinterpret_cast<std::uintptr_t>(ci) + 0x10);
        if (*ci_top < new_top) {
            *ci_top = new_top;
        }
    }
    return status;
}

struct TrackedScState {
    void* sc = nullptr;
    void* L = nullptr;
    bool unc_registered = false;
    bool bootstrapped = false;
    bool autoexec_ran = false;
    bool is_game = false;
    std::int64_t first_seen_ms = 0;
};

std::mutex g_vm_mu;
std::vector<TrackedScState> g_tracked_scs;
thread_local bool g_in_executor_call = false;
thread_local std::vector<std::pair<void*, void*>> g_nc_stack;
std::mutex g_diag2_mu;
std::string g_last_flag_diag = "none";
std::string g_last_nc_diag = "none";

// Replaced by Luau 0.749 compiler + unsigned ephs_luau_load

void elevate_lua_state(void* L, std::uint32_t identity, std::uint64_t caps) noexcept {
    if (!L || !g_lua.valid || !stealth::is_readable_memory(L, 0x80)) return;
    if (void* es = g_lua.get_extraspace(L)) {
        if (config::kExtraSpaceOffsets.identity.has_value() &&
            stealth::is_readable_memory(es, *config::kExtraSpaceOffsets.identity + sizeof(std::uint32_t))) {
            *reinterpret_cast<std::uint32_t*>(
                reinterpret_cast<std::uintptr_t>(es) + *config::kExtraSpaceOffsets.identity) = identity;
        }
        if (config::kExtraSpaceOffsets.capabilities.has_value() &&
            stealth::is_readable_memory(es, *config::kExtraSpaceOffsets.capabilities + sizeof(std::uint64_t))) {
            *reinterpret_cast<std::uint64_t*>(
                reinterpret_cast<std::uintptr_t>(es) + *config::kExtraSpaceOffsets.capabilities) = caps;
        }
    }
    if (void* sec = g_lua.get_sec_ctx(L)) {
        if (stealth::is_readable_memory(sec, 0x38u)) {
            *reinterpret_cast<std::uint32_t*>(
                reinterpret_cast<std::uintptr_t>(sec) + config::kSecCtxIdentityOffset) = identity;
            *reinterpret_cast<std::uint64_t*>(
                reinterpret_cast<std::uintptr_t>(sec) + config::kSecCtxCapsOffset) = caps;
            *reinterpret_cast<std::uintptr_t*>(
                reinterpret_cast<std::uintptr_t>(sec) + 0x30u) = 0u;
        }
    }
}


struct SecCtxSnapshot {
    void* L = nullptr;
    void* es = nullptr;
    std::uint32_t es_identity = 0;
    bool es_id_valid = false;
    std::uint64_t es_caps = 0;
    bool es_valid = false;
    void* sec = nullptr;
    std::uint32_t identity = 0;
    std::uint64_t caps = 0;
    std::uintptr_t slot30 = 0;
    bool valid = false;
};

SecCtxSnapshot save_sec_ctx(void* L) noexcept {
    SecCtxSnapshot snap{};
    snap.L = L;
    if (!L || !g_lua.valid || !g_lua.get_sec_ctx) return snap;
    if (g_lua.get_extraspace) {
        if (void* es = g_lua.get_extraspace(L)) {
            snap.es = es;
            if (config::kExtraSpaceOffsets.identity.has_value() &&
                stealth::is_readable_memory(es, *config::kExtraSpaceOffsets.identity + sizeof(std::uint32_t))) {
                snap.es_identity = *reinterpret_cast<const std::uint32_t*>(
                    reinterpret_cast<std::uintptr_t>(es) + *config::kExtraSpaceOffsets.identity);
                snap.es_id_valid = true;
            }
            if (config::kExtraSpaceOffsets.capabilities.has_value() &&
                stealth::is_readable_memory(es, *config::kExtraSpaceOffsets.capabilities + sizeof(std::uint64_t))) {
                snap.es_caps = *reinterpret_cast<const std::uint64_t*>(
                    reinterpret_cast<std::uintptr_t>(es) + *config::kExtraSpaceOffsets.capabilities);
                snap.es_valid = true;
            }
        }
    }
    if (void* sec = g_lua.get_sec_ctx(L)) {
        if (stealth::is_readable_memory(sec, 0x38u)) {
            snap.sec = sec;
            snap.identity = *reinterpret_cast<const std::uint32_t*>(
                reinterpret_cast<std::uintptr_t>(sec) + config::kSecCtxIdentityOffset);
            snap.caps = *reinterpret_cast<const std::uint64_t*>(
                reinterpret_cast<std::uintptr_t>(sec) + config::kSecCtxCapsOffset);
            snap.slot30 = *reinterpret_cast<const std::uintptr_t*>(
                reinterpret_cast<std::uintptr_t>(sec) + 0x30u);
            snap.valid = true;
        }
    }
    return snap;
}

void restore_sec_ctx(const SecCtxSnapshot& snap) noexcept {
    if (snap.es_id_valid && snap.es && config::kExtraSpaceOffsets.identity.has_value() &&
        stealth::is_readable_memory(snap.es, *config::kExtraSpaceOffsets.identity + sizeof(std::uint32_t))) {
        *reinterpret_cast<std::uint32_t*>(
            reinterpret_cast<std::uintptr_t>(snap.es) + *config::kExtraSpaceOffsets.identity) = snap.es_identity;
    }
    if (snap.es_valid && snap.es && config::kExtraSpaceOffsets.capabilities.has_value() &&
        stealth::is_readable_memory(snap.es, *config::kExtraSpaceOffsets.capabilities + sizeof(std::uint64_t))) {
        *reinterpret_cast<std::uint64_t*>(
            reinterpret_cast<std::uintptr_t>(snap.es) + *config::kExtraSpaceOffsets.capabilities) = snap.es_caps;
    }
    if (!snap.valid || !snap.sec || !stealth::is_readable_memory(snap.sec, 0x38u)) return;
    *reinterpret_cast<std::uint32_t*>(
        reinterpret_cast<std::uintptr_t>(snap.sec) + config::kSecCtxIdentityOffset) = snap.identity;
    *reinterpret_cast<std::uint64_t*>(
        reinterpret_cast<std::uintptr_t>(snap.sec) + config::kSecCtxCapsOffset) = snap.caps;
    if (snap.slot30 != 0u) {
        *reinterpret_cast<std::uintptr_t*>(
            reinterpret_cast<std::uintptr_t>(snap.sec) + 0x30u) = snap.slot30;
    }
}

void push_or_create_ephs_genv(void* L) {
    g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_GENV");
    if (g_lua.lua_type(L, -1) == kLuaTTable) return;
    g_lua.lua_settop(L, -2);
    g_lua.lua_createtable(L, 0, 48);
    g_lua.lua_getfield(L, kLuaGlobalsIndex, "setmetatable");
    if (g_lua.lua_type(L, -1) == kLuaTFunction) {
        g_lua.lua_pushvalue(L, -2);
        g_lua.lua_createtable(L, 0, 1);
        g_lua.lua_pushvalue(L, kLuaGlobalsIndex);
        g_lua.lua_setfield(L, -2, "__index");
        if (safe_lua_pcall(L, 2, 1) == 0) {
            g_lua.lua_remove(L, -2);
        } else {
            g_lua.lua_settop(L, -2);
        }
    } else {
        g_lua.lua_settop(L, -2);
    }
    g_lua.lua_pushvalue(L, -1);
    g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_GENV");
}

struct EphsTempBuf {
    void* L = nullptr;
    void** data = nullptr;
    std::size_t count = 0;
};

struct EphsLoadStrings {
    void* L = nullptr;
    EphsTempBuf* strings = nullptr;
    void* chunk = nullptr;
};

struct EphsLoadProtos {
    EphsTempBuf* protos = nullptr;
    void* chunk = nullptr;
    void* parent = nullptr;
    void* hash_data = nullptr;
    std::size_t hash_size = 0;
    std::size_t reserved = 0;
};

bool bc_read_u8(const char* data, std::size_t size, std::size_t& off, std::uint8_t& out) noexcept {
    if (off >= size) return false;
    out = static_cast<std::uint8_t>(data[off++]);
    return true;
}

bool bc_read_varint(const char* data, std::size_t size, std::size_t& off, std::uint32_t& out) noexcept {
    std::uint32_t res = 0;
    std::uint32_t shift = 0;
    for (int i = 0; i < 5; ++i) {
        std::uint8_t b = 0;
        if (!bc_read_u8(data, size, off, b)) return false;
        res |= static_cast<std::uint32_t>(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0u) {
            out = res;
            return true;
        }
        shift += 7;
    }
    return false;
}

struct EphsLoadCtx {
    const char* chunkname = nullptr;
    const char* data = nullptr;
    std::size_t size = 0;
    int env = 0;
    std::uint8_t version = 0;
    std::uint8_t types_ver = 0;
    std::size_t str_table_off = 0;
    std::uint32_t string_count = 0;
    std::uint32_t proto_count = 0;
    void** strings_arr = nullptr;
    void** protos_arr = nullptr;
    int result = 1;

    static void run(void* L, void* ud) {
        auto* ctx = static_cast<EphsLoadCtx*>(ud);
        const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
        void* L_gt = *reinterpret_cast<void**>(L_addr + config::kLuaStateGtOffset);
        void* envt = L_gt;
        if (ctx->env != 0) {
            void* tv = g_lua.lua_index2addr(L, ctx->env);
            if (stealth::is_readable_memory(tv, 16) &&
                *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c) == kLuaTTable) {
                envt = *reinterpret_cast<void**>(tv);
            }
        }
        if (!envt) {
            ctx->result = 2;
            return;
        }

        const char* cname = ctx->chunkname ? ctx->chunkname : "@EPHS";
        void* source = g_lua.luaS_newlstr(L, cname, std::strlen(cname));
        std::size_t off = ctx->str_table_off;

        EphsTempBuf str_buf{L, ctx->strings_arr, ctx->string_count};
        for (std::uint32_t i = 0; i < ctx->string_count; ++i) {
            std::uint32_t slen = 0;
            if (!bc_read_varint(ctx->data, ctx->size, off, slen) || slen > (ctx->size - off)) {
                ctx->result = 3;
                return;
            }
            ctx->strings_arr[i] = g_lua.luaS_newlstr(L, ctx->data + off, slen);
            off += slen;
        }

        EphsLoadStrings load_strings{L, &str_buf, nullptr};
        std::uint8_t ud_remap[32]{};
        g_lua.read_userdata_remapping(L, ctx->types_ver, &load_strings, ud_remap, ctx->data, &off);

        std::uint32_t pcount = 0;
        if (!bc_read_varint(ctx->data, ctx->size, off, pcount) || pcount != ctx->proto_count) {
            ctx->result = 4;
            return;
        }

        EphsTempBuf proto_buf{L, ctx->protos_arr, ctx->proto_count};
        EphsLoadProtos load_protos{&proto_buf, nullptr, nullptr, nullptr, 0, 0};

        void* global = *reinterpret_cast<void**>(L_addr + config::kLuaStateGlobalOffset);
        auto* last_proto_id = reinterpret_cast<std::uint32_t*>(
            reinterpret_cast<std::uintptr_t>(global) + config::kGlobalStateLastProtoIdOffset);

        for (std::uint32_t i = 0; i < ctx->proto_count; ++i) {
            std::uint32_t proto_sz = 0;
            if (ctx->version >= 12u) {
                if (!bc_read_varint(ctx->data, ctx->size, off, proto_sz) || proto_sz > (ctx->size - off)) {
                    ctx->result = 5;
                    return;
                }
            }
            const std::size_t proto_start = off;
            void* proto = g_lua.luaF_newproto(L);
            const auto p_addr = reinterpret_cast<std::uintptr_t>(proto);
            *reinterpret_cast<void**>(p_addr + config::kProtoSourceOffset) = source;
            *reinterpret_cast<std::int32_t*>(p_addr + config::kProtoBytecodeIdOffset) = static_cast<std::int32_t>(i);
            std::uint32_t fid = *last_proto_id;
            if (fid != 0u) *last_proto_id = fid + 1u;
            *reinterpret_cast<std::uint32_t*>(p_addr + config::kProtoFunIdOffset) = fid;

            g_lua.load_proto(L, proto, ctx->version, ctx->types_ver, ud_remap,
                             &load_strings, &load_protos, envt, L_gt, ctx->data, &off);
            if (ctx->version >= 12u) {
                off = proto_start + proto_sz;
            }
            ctx->protos_arr[i] = proto;
        }

        std::uint32_t main_id = 0;
        if (!bc_read_varint(ctx->data, ctx->size, off, main_id) || main_id >= ctx->proto_count) {
            ctx->result = 6;
            return;
        }
        void* main_proto = ctx->protos_arr[main_id];
        if (g_lua.script_ctx_from_state && g_lua.intern_caps && g_lua.set_proto_caps) {
            if (void* sc = g_lua.script_ctx_from_state(L)) {
                if (const void* caps_ptr = g_lua.intern_caps(sc, kExecutorCapabilities)) {
                    g_lua.set_proto_caps(main_proto, caps_ptr);
                }
            }
        }

        if ((*reinterpret_cast<const std::uint8_t*>(L) & 4u) != 0u) {
            g_lua.luaC_barrierf(L, L, reinterpret_cast<void*>(L_addr + 8u));
        }

        void* cl = g_lua.luaF_newLclosure(L, 0, envt, main_proto);
        const auto stack_last = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateStackLastOffset);
        auto top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
        if (stack_last - top_ptr <= 16u) {
            g_lua.luaD_growstack(L, 1);
            top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
        }
        *reinterpret_cast<void**>(top_ptr) = cl;
        *reinterpret_cast<std::uint32_t*>(top_ptr + 8u) = 0u;
        *reinterpret_cast<std::int32_t*>(top_ptr + 12u) = kLuaTFunction;
        *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset) = top_ptr + 16u;
        ctx->result = 0;
    }
};

int ephs_luau_load(void* L, const char* chunkname, const char* data, std::size_t size, int env) {
    if (!L || !g_lua.valid || !data || size < 4u) {
        if (L && g_lua.lua_pushstring) g_lua.lua_pushstring(L, "invalid bytecode buffer");
        return 1;
    }
    const std::uint8_t version = static_cast<std::uint8_t>(data[0]);
    if (version == 0u) {
        g_lua.lua_pushlstring(L, data + 1, size - 1u);
        return 1;
    }
    if (version < 3u || version > 14u) {
        g_lua.lua_pushstring(L, "unsupported bytecode version");
        return 1;
    }
    std::size_t off = 1u;
    std::uint8_t types_ver = 0u;
    if (version >= 4u) {
        if (!bc_read_u8(data, size, off, types_ver) || types_ver < 1u || types_ver > 3u) {
            g_lua.lua_pushstring(L, "invalid bytecode type version");
            return 1;
        }
    }

    std::uint32_t string_count = 0;
    if (!bc_read_varint(data, size, off, string_count) || string_count > 1000000u) {
        g_lua.lua_pushstring(L, "corrupt string table");
        return 1;
    }
    const std::size_t str_table_off = off;
    for (std::uint32_t i = 0; i < string_count; ++i) {
        std::uint32_t slen = 0;
        if (!bc_read_varint(data, size, off, slen) || slen > (size - off)) {
            g_lua.lua_pushstring(L, "truncated string table");
            return 1;
        }
        off += slen;
    }
    if (types_ver == 3u) {
        for (;;) {
            std::uint8_t idx = 0;
            if (!bc_read_u8(data, size, off, idx)) {
                g_lua.lua_pushstring(L, "truncated userdata remap");
                return 1;
            }
            if (idx == 0u) break;
            std::uint32_t ref = 0;
            if (!bc_read_varint(data, size, off, ref)) {
                g_lua.lua_pushstring(L, "truncated userdata ref");
                return 1;
            }
        }
    }
    std::uint32_t proto_count = 0;
    if (!bc_read_varint(data, size, off, proto_count) || proto_count == 0u || proto_count > 500000u) {
        g_lua.lua_pushstring(L, "corrupt proto count");
        return 1;
    }

    std::vector<void*> strings_vec(string_count, nullptr);
    std::vector<void*> protos_vec(proto_count, nullptr);

    EphsLoadCtx ctx{};
    ctx.chunkname = chunkname;
    ctx.data = data;
    ctx.size = size;
    ctx.env = env;
    ctx.version = version;
    ctx.types_ver = types_ver;
    ctx.str_table_off = str_table_off;
    ctx.string_count = string_count;
    ctx.proto_count = proto_count;
    ctx.strings_arr = strings_vec.empty() ? nullptr : strings_vec.data();
    ctx.protos_arr = protos_vec.data();
    ctx.result = 1;

    // Match ScopedDisableGC from libroblox.so luau_load (0x02306514..0x02306534)
    void* global = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(L) + config::kLuaStateGlobalOffset);
    std::uint8_t* gc_dis_ptr = nullptr;
    std::uint64_t* gc_thr_ptr = nullptr;
    std::uint8_t orig_gc_dis = 0;
    std::uint64_t orig_gc_thr = 0;
    if (stealth::is_readable_memory(global, 0x50)) {
        const auto g_addr = reinterpret_cast<std::uintptr_t>(global);
        gc_dis_ptr = reinterpret_cast<std::uint8_t*>(g_addr + config::kGlobalStateGcDisabledOffset);
        gc_thr_ptr = reinterpret_cast<std::uint64_t*>(g_addr + config::kGlobalStateGcThresholdOffset);
        orig_gc_dis = *gc_dis_ptr;
        orig_gc_thr = *gc_thr_ptr;
        *gc_dis_ptr = 1u;
        *gc_thr_ptr = ~0ULL;
    }

    const int status = g_lua.luaD_rawrunprotected(L, &EphsLoadCtx::run, &ctx);

    if (gc_dis_ptr && gc_thr_ptr) {
        *gc_dis_ptr = orig_gc_dis;
        *gc_thr_ptr = orig_gc_thr;
    }
    if (status != 0) {
        g_lua.lua_pushstring(L, "not enough memory");
        return 1;
    }
    if (ctx.result != 0) {
        const std::string msg = "failed to deserialize bytecode (stage=" + std::to_string(ctx.result) + ")";
        g_lua.lua_pushlstring(L, msg.data(), msg.size());
        return 1;
    }
    return 0;
}

int compile_and_load_into_genv(void* target_L, const char* chunk, std::string_view src) {
    if (!target_L || !g_lua.valid || src.empty()) return -1;
    std::string rb_bytecode;
    std::string compile_err;
    if (!ephs::luau_bc::compile_for_roblox_2_749_1427(src, rb_bytecode, &compile_err)) {
        if (compile_err.empty()) compile_err = "compile failed";
        g_lua.lua_pushlstring(target_L, compile_err.data(), compile_err.size());
        return 1;
    }
    g_lua.lua_getfield(target_L, kLuaRegistryIndex, "_EPHS_GENV");
    const bool has_genv = (g_lua.lua_type(target_L, -1) == kLuaTTable);
    if (!has_genv) g_lua.lua_settop(target_L, -2);
    const int rc = ephs_luau_load(target_L, chunk, rb_bytecode.data(), rb_bytecode.size(), has_genv ? -1 : 0);
    if (has_genv) g_lua.lua_remove(target_L, -2);
    return rc;
}

std::string read_lua_str(void* L, int idx) {
    if (!L || !g_lua.valid || !g_lua.lua_index2addr) return {};
    void* tv = g_lua.lua_index2addr(L, idx);
    if (!stealth::is_readable_memory(tv, 16)) return {};
    const int tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c);
    if (tt != kLuaTString) return {};
    const void* ts = *reinterpret_cast<const void* const*>(tv);
    if (!stealth::is_readable_memory(ts, config::kTStringDataOffset + 1)) return {};
    const auto ts_addr = reinterpret_cast<std::uintptr_t>(ts);
    const std::uint32_t len = *reinterpret_cast<const std::uint32_t*>(ts_addr + config::kTStringLenOffset);
    if (len == 0 || len > (16u * 1024u * 1024u)) return {};
    const char* data = reinterpret_cast<const char*>(ts_addr + config::kTStringDataOffset);
    if (!stealth::is_readable_range(data, len)) return {};
    return std::string(data, len);
}

bool read_lua_bool(void* L, int idx) noexcept {
    if (!L || !g_lua.valid || !g_lua.lua_index2addr) return false;
    void* tv = g_lua.lua_index2addr(L, idx);
    if (!stealth::is_readable_memory(tv, 16)) return false;
    const int tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c);
    if (tt == kLuaTNil) return false;
    if (tt == kLuaTBoolean) return *reinterpret_cast<const int*>(tv) != 0;
    return true;
}

double read_lua_number(void* L, int idx, bool* ok = nullptr) noexcept {
    if (!L || !g_lua.valid || !g_lua.lua_index2addr) {
        if (ok) *ok = false;
        return 0.0;
    }
    void* tv = g_lua.lua_index2addr(L, idx);
    if (!stealth::is_readable_memory(tv, 16)) {
        if (ok) *ok = false;
        return 0.0;
    }
    const int tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c);
    if (tt != kLuaTNumber) {
        if (ok) *ok = false;
        return 0.0;
    }
    if (ok) *ok = true;
    return *reinterpret_cast<const double*>(tv);
}

bool read_vec2_field(void* L, int tbl_idx, drawing::Vec2& out) noexcept {
    const int t = g_lua.lua_type(L, tbl_idx);
    if (t != kLuaTTable && t != 8 && t != 12) return false;
    g_lua.lua_getfield(L, tbl_idx, "X");
    bool ok_x = false;
    double x = read_lua_number(L, -1, &ok_x);
    g_lua.lua_settop(L, -2);
    g_lua.lua_getfield(L, tbl_idx, "Y");
    bool ok_y = false;
    double y = read_lua_number(L, -1, &ok_y);
    g_lua.lua_settop(L, -2);
    if (!ok_x || !ok_y) return false;
    out.x = static_cast<float>(x);
    out.y = static_cast<float>(y);
    return drawing::validate_finite_vec2(out);
}

bool read_color3_field(void* L, int val_idx, drawing::Color4& out) noexcept {
    const int t = g_lua.lua_type(L, val_idx);
    if (t != kLuaTTable && t != 8 && t != 12) return false;
    g_lua.lua_getfield(L, val_idx, "R");
    bool ok_r = false;
    double r = read_lua_number(L, -1, &ok_r);
    g_lua.lua_settop(L, -2);
    g_lua.lua_getfield(L, val_idx, "G");
    bool ok_g = false;
    double g = read_lua_number(L, -1, &ok_g);
    g_lua.lua_settop(L, -2);
    g_lua.lua_getfield(L, val_idx, "B");
    bool ok_b = false;
    double b = read_lua_number(L, -1, &ok_b);
    g_lua.lua_settop(L, -2);
    if (!ok_r || !ok_g || !ok_b) return false;
    out.r = static_cast<float>(r);
    out.g = static_cast<float>(g);
    out.b = static_cast<float>(b);
    return true;
}

// --- UNC C-Functions ---

int unc_identifyexecutor(void* L) {
    g_lua.lua_pushlstring(L, config::kExecutorName.data(), config::kExecutorName.size());
    g_lua.lua_pushlstring(L, config::kExecutorVersion.data(), config::kExecutorVersion.size());
    return 2;
}

int unc_getexecutorname(void* L) {
    g_lua.lua_pushlstring(L, config::kExecutorName.data(), config::kExecutorName.size());
    return 1;
}

bool is_executor_thread(void* L) noexcept {
    if (g_in_executor_call) return true;
    if (!L || !stealth::is_readable_memory(L, 0x80)) return false;
    if (g_lua.get_extraspace && config::kExtraSpaceOffsets.capabilities.has_value()) {
        if (void* es = g_lua.get_extraspace(L)) {
            if (stealth::is_readable_memory(es, *config::kExtraSpaceOffsets.capabilities + sizeof(std::uint64_t))) {
                const auto caps = *reinterpret_cast<const std::uint64_t*>(
                    reinterpret_cast<std::uintptr_t>(es) + *config::kExtraSpaceOffsets.capabilities);
                return caps == kExecutorCapabilities;
            }
        }
    }
    return false;
}

int unc_checkcaller(void* L) {
    g_lua.lua_pushboolean(L, is_executor_thread(L) ? 1 : 0);
    return 1;
}

int unc_getgenv(void* L) {
    push_or_create_ephs_genv(L);
    return 1;
}

int unc_getrenv(void* L) {
    g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_RENV");
    if (g_lua.lua_type(L, -1) == kLuaTTable) return 1;
    g_lua.lua_settop(L, -2);
    g_lua.lua_pushvalue(L, kLuaGlobalsIndex);
    return 1;
}

int unc_getthreadidentity(void* L) {
    std::uint32_t id = 0;
    if (void* sec = g_lua.get_sec_ctx(L)) {
        if (stealth::is_readable_memory(sec, config::kSecCtxIdentityOffset + sizeof(std::uint32_t))) {
            id = *reinterpret_cast<const std::uint32_t*>(
                reinterpret_cast<std::uintptr_t>(sec) + config::kSecCtxIdentityOffset);
        }
    }
    if (id == 0 && g_lua.get_extraspace && config::kExtraSpaceOffsets.identity.has_value()) {
        if (void* es = g_lua.get_extraspace(L)) {
            if (stealth::is_readable_memory(es, *config::kExtraSpaceOffsets.identity + sizeof(std::uint32_t))) {
                id = *reinterpret_cast<const std::uint32_t*>(
                    reinterpret_cast<std::uintptr_t>(es) + *config::kExtraSpaceOffsets.identity);
            }
        }
    }
    g_lua.lua_pushnumber(L, static_cast<double>(id));
    return 1;
}

int unc_setthreadidentity(void* L) {
    bool ok = false;
    double n = read_lua_number(L, 1, &ok);
    if (ok && n >= 0.0 && n <= 16.0) {
        elevate_lua_state(L, static_cast<std::uint32_t>(n), kExecutorCapabilities);
    }
    return 0;
}

int unc_loadstring(void* L) {
    std::string src = read_lua_str(L, 1);
    std::string chunk = "@EPHS";
    if (g_lua.lua_gettop(L) >= 2 && g_lua.lua_type(L, 2) == kLuaTString) {
        std::string c = read_lua_str(L, 2);
        if (!c.empty()) chunk = std::move(c);
    }
    if (src.empty()) {
        g_lua.lua_pushnil(L);
        g_lua.lua_pushstring(L, "empty source");
        return 2;
    }
    if (compile_and_load_into_genv(L, chunk.c_str(), src) != 0) {
        g_lua.lua_pushnil(L);
        g_lua.lua_insert(L, -2);
        return 2;
    }
    return 1;
}

int unc_setreadonly(void* L) {
    void* tv = g_lua.lua_index2addr(L, 1);
    if (stealth::is_readable_memory(tv, 16) &&
        *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c) == kLuaTTable) {
        const std::uintptr_t tbl = *reinterpret_cast<const std::uintptr_t*>(tv);
        if (stealth::is_readable_memory(reinterpret_cast<const void*>(tbl), config::kTableReadOnlyOffset + 1)) {
            auto* flags = reinterpret_cast<std::uint8_t*>(tbl + config::kTableReadOnlyOffset);
            const bool make_ro = read_lua_bool(L, 2);
            // Clear bit 1 (0x02 Roblox fast-TM-array bypass) when unlocking so hash metamethod edits take effect
            if (make_ro) {
                *flags = static_cast<std::uint8_t>((*flags & ~0x02u) | 0x01u);
            } else {
                *flags = static_cast<std::uint8_t>(*flags & ~0x03u);
            }
        }
    }
    return 0;
}

int unc_isreadonly(void* L) {
    bool ro = false;
    void* tv = g_lua.lua_index2addr(L, 1);
    if (stealth::is_readable_memory(tv, 16) &&
        *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c) == kLuaTTable) {
        const std::uintptr_t tbl = *reinterpret_cast<const std::uintptr_t*>(tv);
        if (stealth::is_readable_memory(reinterpret_cast<const void*>(tbl), config::kTableReadOnlyOffset + 1)) {
            ro = ((*reinterpret_cast<const std::uint8_t*>(tbl + config::kTableReadOnlyOffset) & 0x01u) != 0u);
        }
    }
    g_lua.lua_pushboolean(L, ro ? 1 : 0);
    return 1;
}

int unc_getrawmetatable(void* L) {
    if (g_lua.lua_gettop(L) < 1) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    void* tv = g_lua.lua_index2addr(L, 1);
    if (stealth::is_readable_memory(tv, 16)) {
        const int tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c);
        void* mt = nullptr;
        bool handled = false;
        if (tt == kLuaTTable) {
            void* tbl = *reinterpret_cast<void**>(tv);
            if (stealth::is_readable_memory(tbl, 0x30)) {
                mt = *reinterpret_cast<void* const*>(
                    reinterpret_cast<std::uintptr_t>(tbl) + config::kTableMetatableOffset);
                handled = true;
            }
        } else if (tt == 8) {
            void* ud = *reinterpret_cast<void**>(tv);
            if (stealth::is_readable_memory(ud, 0x18)) {
                mt = *reinterpret_cast<void* const*>(
                    reinterpret_cast<std::uintptr_t>(ud) + config::kUdataMetatableOffset);
                handled = true;
            }
        } else if (tt >= 0 && tt < 12) {
            void* global = *reinterpret_cast<void* const*>(
                reinterpret_cast<std::uintptr_t>(L) + config::kLuaStateGlobalOffset);
            if (stealth::is_readable_memory(global, config::kGlobalStateMtArrayOffset + 12u * sizeof(void*))) {
                mt = *reinterpret_cast<void* const*>(
                    reinterpret_cast<std::uintptr_t>(global) + config::kGlobalStateMtArrayOffset +
                    static_cast<std::uintptr_t>(tt) * sizeof(void*));
                handled = true;
            }
        }
        if (handled) {
            if (!mt || !stealth::is_readable_memory(mt, 0x30)) {
                g_lua.lua_pushnil(L);
                return 1;
            }
            const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
            const auto stack_last = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateStackLastOffset);
            auto top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
            if (stack_last - top_ptr <= 16u) {
                g_lua.luaD_growstack(L, 1);
                top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
            }
            *reinterpret_cast<void**>(top_ptr) = mt;
            *reinterpret_cast<std::uint32_t*>(top_ptr + 8u) = 0u;
            *reinterpret_cast<std::int32_t*>(top_ptr + 12u) = kLuaTTable;
            const std::uintptr_t new_top = top_ptr + 16u;
            *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset) = new_top;
            void* ci = *reinterpret_cast<void**>(L_addr + 0x38);
            if (stealth::is_readable_memory(ci, 0x20)) {
                auto* ci_top = reinterpret_cast<std::uintptr_t*>(reinterpret_cast<std::uintptr_t>(ci) + 0x10);
                if (*ci_top < new_top) *ci_top = new_top;
            }
            return 1;
        }
    }
    g_lua.lua_getfield(L, kLuaGlobalsIndex, "debug");
    if (g_lua.lua_type(L, -1) == kLuaTTable) {
        g_lua.lua_getfield(L, -1, "getmetatable");
        g_lua.lua_remove(L, -2);
    } else {
        g_lua.lua_settop(L, -2);
        g_lua.lua_getfield(L, kLuaGlobalsIndex, "getmetatable");
    }
    if (g_lua.lua_type(L, -1) != kLuaTFunction) {
        g_lua.lua_settop(L, -2);
        g_lua.lua_pushnil(L);
        return 1;
    }
    g_lua.lua_pushvalue(L, 1);
    if (safe_lua_pcall(L, 1, 1) != 0) {
        g_lua.lua_settop(L, -2);
        g_lua.lua_pushnil(L);
    }
    return 1;
}

int unc_setrawmetatable(void* L) {
    if (g_lua.lua_gettop(L) < 2) return 0;
    void* tv = g_lua.lua_index2addr(L, 1);
    void* mtv = g_lua.lua_index2addr(L, 2);
    if (stealth::is_readable_memory(tv, 16) && stealth::is_readable_memory(mtv, 16)) {
        const int tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c);
        const int mtt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(mtv) + 0x0c);
        if ((tt == kLuaTTable || tt == 8) && (mtt == kLuaTTable || mtt == kLuaTNil)) {
            void* obj = *reinterpret_cast<void**>(tv);
            void* mt = (mtt == kLuaTTable) ? *reinterpret_cast<void**>(mtv) : nullptr;
            if (tt == kLuaTTable && stealth::is_readable_memory(obj, 0x30)) {
                *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(obj) + config::kTableMetatableOffset) = mt;
                *reinterpret_cast<std::uint8_t*>(reinterpret_cast<std::uintptr_t>(obj) + 0x03) = 0u;
                if (mt && (*reinterpret_cast<const std::uint8_t*>(obj) & 4u) != 0u && g_lua.luaC_barrierf) {
                    g_lua.luaC_barrierf(L, obj, mt);
                }
                g_lua.lua_pushvalue(L, 1);
                return 1;
            }
            if (tt == 8 && stealth::is_readable_memory(obj, 0x18)) {
                *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(obj) + config::kUdataMetatableOffset) = mt;
                if (mt && (*reinterpret_cast<const std::uint8_t*>(obj) & 4u) != 0u && g_lua.luaC_barrierf) {
                    g_lua.luaC_barrierf(L, obj, mt);
                }
                g_lua.lua_pushvalue(L, 1);
                return 1;
            }
        }
    }
    g_lua.lua_getfield(L, kLuaGlobalsIndex, "debug");
    if (g_lua.lua_type(L, -1) == kLuaTTable) {
        g_lua.lua_getfield(L, -1, "setmetatable");
        g_lua.lua_remove(L, -2);
    } else {
        g_lua.lua_settop(L, -2);
        g_lua.lua_getfield(L, kLuaGlobalsIndex, "setmetatable");
    }
    if (g_lua.lua_type(L, -1) != kLuaTFunction) {
        g_lua.lua_settop(L, -2);
        return 0;
    }
    g_lua.lua_pushvalue(L, 1);
    g_lua.lua_pushvalue(L, 2);
    if (safe_lua_pcall(L, 2, 1) != 0) {
        g_lua.lua_settop(L, -2);
        return 0;
    }
    return 1;
}

int unc_getnamecallmethod(void* L) {
    if (!L || !g_lua.valid || !stealth::is_readable_memory(L, 0x80)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    const void* ts = *reinterpret_cast<const void* const*>(
        reinterpret_cast<std::uintptr_t>(L) + config::kLuaStateNamecallOffset);
    if (!ts) {
        for (auto it = g_nc_stack.rbegin(); it != g_nc_stack.rend(); ++it) {
            if (it->first == L && it->second) {
                ts = it->second;
                break;
            }
        }
    }
    if (!ts || !stealth::is_readable_memory(ts, config::kTStringDataOffset + 1)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    const auto ts_addr = reinterpret_cast<std::uintptr_t>(ts);
    const std::uint32_t len = *reinterpret_cast<const std::uint32_t*>(ts_addr + config::kTStringLenOffset);
    if (len == 0 || len > 4096u) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    const char* data = reinterpret_cast<const char*>(ts_addr + config::kTStringDataOffset);
    if (!stealth::is_readable_range(data, len)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    g_lua.lua_pushlstring(L, data, len);
    return 1;
}

int unc_setnamecallmethod(void* L) {
    if (!L || !g_lua.valid || !stealth::is_readable_memory(L, 0x80)) return 0;
    std::string m = read_lua_str(L, 1);
    if (m.empty()) return 0;
    void* ts = g_lua.luaS_newlstr(L, m.data(), m.size());
    if (ts) {
        *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(L) + config::kLuaStateNamecallOffset) = ts;
        for (auto it = g_nc_stack.rbegin(); it != g_nc_stack.rend(); ++it) {
            if (it->first == L) {
                it->second = ts;
                break;
            }
        }
    }
    return 0;
}

int unc_cloneref(void* L) {
    if (g_lua.lua_gettop(L) < 1) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    g_lua.lua_pushvalue(L, 1);
    return 1;
}

int unc_gethui(void* L) {
    const int top = g_lua.lua_gettop(L);
    g_lua.lua_getfield(L, kLuaGlobalsIndex, "game");
    if (g_lua.lua_type(L, -1) != kLuaTNil) {
        g_lua.lua_getfield(L, -1, "GetService");
        if (g_lua.lua_type(L, -1) == kLuaTFunction) {
            g_lua.lua_pushvalue(L, -2);
            g_lua.lua_pushstring(L, "CoreGui");
            if (safe_lua_pcall(L, 2, 1) == 0 && g_lua.lua_type(L, -1) != kLuaTNil) {
                g_lua.lua_remove(L, -2);
                return 1;
            }
        }
    }
    g_lua.lua_settop(L, top);
    g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_HUI");
    if (g_lua.lua_type(L, -1) == kLuaTTable) return 1;
    g_lua.lua_settop(L, -2);
    g_lua.lua_createtable(L, 0, 0);
    g_lua.lua_pushvalue(L, -1);
    g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_HUI");
    return 1;
}

int unc_readfile(void* L) {
    if (!g_broker) {
        g_lua.lua_pushstring(L, "filesystem broker unavailable");
        if (g_lua.lua_error) g_lua.lua_error(L);
        return 0;
    }
    std::string content, err;
    if (!g_broker->fs().read_file(read_lua_str(L, 1), content, &err)) {
        if (err.empty()) err = "file does not exist";
        g_lua.lua_pushlstring(L, err.data(), err.size());
        if (g_lua.lua_error) g_lua.lua_error(L);
        return 0;
    }
    g_lua.lua_pushlstring(L, content.data(), content.size());
    return 1;
}

int unc_writefile(void* L) {
    if (g_broker) {
        g_broker->fs().write_file(read_lua_str(L, 1), read_lua_str(L, 2));
    }
    return 0;
}

int unc_appendfile(void* L) {
    if (g_broker) {
        g_broker->fs().append_file(read_lua_str(L, 1), read_lua_str(L, 2));
    }
    return 0;
}

int unc_isfile(void* L) {
    bool ok = g_broker && g_broker->fs().is_file(read_lua_str(L, 1));
    g_lua.lua_pushboolean(L, ok ? 1 : 0);
    return 1;
}

int unc_isfolder(void* L) {
    bool ok = g_broker && g_broker->fs().is_folder(read_lua_str(L, 1));
    g_lua.lua_pushboolean(L, ok ? 1 : 0);
    return 1;
}

int unc_makefolder(void* L) {
    if (g_broker) g_broker->fs().make_folder(read_lua_str(L, 1));
    return 0;
}

int unc_delfile(void* L) {
    if (g_broker) g_broker->fs().delete_file(read_lua_str(L, 1));
    return 0;
}

int unc_delfolder(void* L) {
    if (g_broker) g_broker->fs().delete_folder(read_lua_str(L, 1));
    return 0;
}

int unc_listfiles(void* L) {
    g_lua.lua_createtable(L, 0, 0);
    if (!g_broker) return 1;
    std::string dir = (g_lua.lua_gettop(L) >= 2 && g_lua.lua_type(L, 1) == kLuaTString) ? read_lua_str(L, 1) : "";
    auto items = g_broker->fs().list_files(dir);
    for (std::size_t i = 0; i < items.size(); ++i) {
        g_lua.lua_pushnumber(L, static_cast<double>(i + 1));
        g_lua.lua_pushlstring(L, items[i].data(), items[i].size());
        g_lua.lua_settable(L, -3);
    }
    return 1;
}

int unc_loadfile(void* L) {
    if (!g_broker) { g_lua.lua_pushnil(L); return 1; }
    std::string path = read_lua_str(L, 1);
    std::string content, err;
    if (!g_broker->fs().read_file(path, content, &err)) {
        g_lua.lua_pushnil(L);
        g_lua.lua_pushlstring(L, err.data(), err.size());
        return 2;
    }
    std::string chunk = "@" + path;
    if (compile_and_load_into_genv(L, chunk.c_str(), content) != 0) {
        g_lua.lua_pushnil(L);
        g_lua.lua_insert(L, -2);
        return 2;
    }
    return 1;
}

int unc_b64_encode(void* L) {
    std::string out = unc::base64_encode(read_lua_str(L, 1));
    g_lua.lua_pushlstring(L, out.data(), out.size());
    return 1;
}

int unc_b64_decode(void* L) {
    auto out = unc::base64_decode(read_lua_str(L, 1));
    if (!out.has_value()) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    g_lua.lua_pushlstring(L, out->data(), out->size());
    return 1;
}

int unc_sha256_hash(void* L) {
    std::string data = read_lua_str(L, 1);
    std::string alg = (g_lua.lua_gettop(L) >= 2 && g_lua.lua_type(L, 2) == kLuaTString)
                          ? read_lua_str(L, 2)
                          : "sha256";
    std::string hex = unc::hash_hex(data, alg);
    g_lua.lua_pushlstring(L, hex.data(), hex.size());
    return 1;
}



int unc_aes_encrypt(void* L) {
    std::string plain = read_lua_str(L, 1);
    std::string key = read_lua_str(L, 2);
    std::string iv = (g_lua.lua_gettop(L) >= 3 && g_lua.lua_type(L, 3) == kLuaTString) ? read_lua_str(L, 3) : "";
    std::string mode = (g_lua.lua_gettop(L) >= 4 && g_lua.lua_type(L, 4) == kLuaTString) ? read_lua_str(L, 4) : "CBC";
    auto res = unc::aes_encrypt(plain, key, iv, mode);
    if (!res.ok) {
        g_lua.lua_pushlstring(L, res.error.data(), res.error.size());
        if (g_lua.lua_error) g_lua.lua_error(L);
        return 0;
    }
    g_lua.lua_pushlstring(L, res.data.data(), res.data.size());
    g_lua.lua_pushlstring(L, res.iv_b64.data(), res.iv_b64.size());
    return 2;
}

int unc_aes_decrypt(void* L) {
    std::string cipher = read_lua_str(L, 1);
    std::string key = read_lua_str(L, 2);
    std::string iv = (g_lua.lua_gettop(L) >= 3 && g_lua.lua_type(L, 3) == kLuaTString) ? read_lua_str(L, 3) : "";
    std::string mode = (g_lua.lua_gettop(L) >= 4 && g_lua.lua_type(L, 4) == kLuaTString) ? read_lua_str(L, 4) : "CBC";
    auto res = unc::aes_decrypt(cipher, key, iv, mode);
    if (!res.ok) {
        g_lua.lua_pushlstring(L, res.error.data(), res.error.size());
        if (g_lua.lua_error) g_lua.lua_error(L);
        return 0;
    }
    g_lua.lua_pushlstring(L, res.data.data(), res.data.size());
    return 1;
}

int unc_crypt_hmac(void* L) {
    std::string key = read_lua_str(L, 1);
    std::string data = read_lua_str(L, 2);
    std::string alg = (g_lua.lua_gettop(L) >= 3 && g_lua.lua_type(L, 3) == kLuaTString) ? read_lua_str(L, 3) : "sha256";
    std::string out = unc::hmac_b64(key, data, alg);
    g_lua.lua_pushlstring(L, out.data(), out.size());
    return 1;
}


std::atomic<double> g_fps_cap{60.0};

int unc_lz4compress(void* L) {
    std::string out = unc::lz4_block_compress(read_lua_str(L, 1));
    g_lua.lua_pushlstring(L, out.data(), out.size());
    return 1;
}

int unc_lz4decompress(void* L) {
    std::string comp = read_lua_str(L, 1);
    bool ok = false;
    double raw_sz = read_lua_number(L, 2, &ok);
    if (!ok || raw_sz < 0.0 || raw_sz > 33554432.0) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    auto dec = unc::lz4_block_decompress(comp, static_cast<std::size_t>(raw_sz));
    if (!dec.has_value()) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    g_lua.lua_pushlstring(L, dec->data(), dec->size());
    return 1;
}

int unc_crypt_genbytes(void* L) {
    bool ok = false;
    double n = read_lua_number(L, 1, &ok);
    std::size_t cnt = (ok && n > 0.0 && n <= 4096.0) ? static_cast<std::size_t>(n) : 16u;
    std::string b64 = unc::base64_encode(unc::random_bytes(cnt));
    g_lua.lua_pushlstring(L, b64.data(), b64.size());
    return 1;
}

int unc_crypt_random(void* L) {
    bool ok = false;
    double n = read_lua_number(L, 1, &ok);
    std::size_t cnt = (ok && n > 0.0 && n <= 4096.0) ? static_cast<std::size_t>(n) : 16u;
    std::string raw = unc::random_bytes(cnt);
    g_lua.lua_pushlstring(L, raw.data(), raw.size());
    return 1;
}

int unc_gethwid(void* L) {
    const std::string seed = g_broker ? g_broker->fs().root().string() : std::string("ephs-default");
    const std::string h = unc::sha256_hex("ephs-hwid:" + seed);
    g_lua.lua_pushlstring(L, h.data(), h.size());
    return 1;
}

int unc_clearteleportqueue(void*) {
    if (g_broker) g_broker->clear_teleport_queue();
    return 0;
}

int unc_regex_escape(void* L) {
    std::string esc = unc::regex_escape(read_lua_str(L, 1));
    g_lua.lua_pushlstring(L, esc.data(), esc.size());
    return 1;
}

int unc_regex_match_first(void* L) {
    std::string err;
    auto m = unc::regex_match_first(read_lua_str(L, 1), read_lua_str(L, 2), &err);
    if (!err.empty()) {
        g_lua.lua_pushlstring(L, err.data(), err.size());
        if (g_lua.lua_error) g_lua.lua_error(L);
        return 0;
    }
    if (!m.has_value()) { g_lua.lua_pushnil(L); return 1; }
    g_lua.lua_pushlstring(L, m->data(), m->size());
    return 1;
}

int unc_regex_match_many(void* L) {
    std::string err;
    auto items = unc::regex_match_many(read_lua_str(L, 1), read_lua_str(L, 2), &err);
    if (!err.empty()) {
        g_lua.lua_pushlstring(L, err.data(), err.size());
        if (g_lua.lua_error) g_lua.lua_error(L);
        return 0;
    }
    g_lua.lua_createtable(L, static_cast<int>(items.size()), 0);
    for (std::size_t i = 0; i < items.size(); ++i) {
        g_lua.lua_pushnumber(L, static_cast<double>(i + 1));
        g_lua.lua_pushlstring(L, items[i].data(), items[i].size());
        g_lua.lua_settable(L, -3);
    }
    return 1;
}

int unc_regex_replace(void* L) {
    std::string err;
    auto out = unc::regex_replace(read_lua_str(L, 1), read_lua_str(L, 2), read_lua_str(L, 3), &err);
    if (!out.has_value()) {
        if (err.empty()) err = "regex replace failed";
        g_lua.lua_pushlstring(L, err.data(), err.size());
        if (g_lua.lua_error) g_lua.lua_error(L);
        return 0;
    }
    g_lua.lua_pushlstring(L, out->data(), out->size());
    return 1;
}

int unc_crypt_genkey(void* L) {
    std::string raw = unc::random_bytes(32u);
    std::string b64 = unc::base64_encode(raw);
    g_lua.lua_pushlstring(L, b64.data(), b64.size());
    return 1;
}

int unc_setfpscap(void* L) {
    bool ok = false;
    double fps = read_lua_number(L, 1, &ok);
    if (ok && fps >= 0.0 && fps <= 1000.0) {
        g_fps_cap.store(fps == 0.0 ? 240.0 : fps, std::memory_order_release);
    }
    return 0;
}

int unc_getfpscap(void* L) {
    g_lua.lua_pushnumber(L, g_fps_cap.load(std::memory_order_acquire));
    return 1;
}

int unc_set_is_game(void* L) {
    const bool is_g = read_lua_bool(L, 1);
    g_lua.lua_pushboolean(L, is_g ? 1 : 0);
    g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_IS_GAME");
    return 0;
}

int unc_http_request(void* L) {
    if (!L || !g_lua.valid || g_lua.lua_type(L, 1) != kLuaTTable) {
        g_lua.lua_createtable(L, 0, 4);
        g_lua.lua_pushboolean(L, 0); g_lua.lua_setfield(L, -2, "Success");
        g_lua.lua_pushnumber(L, 0.0); g_lua.lua_setfield(L, -2, "StatusCode");
        g_lua.lua_pushstring(L, ""); g_lua.lua_setfield(L, -2, "Body");
        g_lua.lua_createtable(L, 0, 0); g_lua.lua_setfield(L, -2, "Headers");
        return 1;
    }
    g_lua.lua_getfield(L, 1, "Url");
    std::string url = read_lua_str(L, -1);
    g_lua.lua_settop(L, -2);
    if (url.empty()) { g_lua.lua_getfield(L, 1, "url"); url = read_lua_str(L, -1); g_lua.lua_settop(L, -2); }
    g_lua.lua_getfield(L, 1, "Method");
    std::string method = read_lua_str(L, -1);
    g_lua.lua_settop(L, -2);
    if (method.empty()) { g_lua.lua_getfield(L, 1, "method"); method = read_lua_str(L, -1); g_lua.lua_settop(L, -2); }
    if (method.empty()) method = "GET";
    g_lua.lua_getfield(L, 1, "Body");
    std::string body = read_lua_str(L, -1);
    g_lua.lua_settop(L, -2);
    if (body.empty()) { g_lua.lua_getfield(L, 1, "body"); body = read_lua_str(L, -1); g_lua.lua_settop(L, -2); }
    std::vector<std::pair<std::string, std::string>> headers;
    g_lua.lua_getfield(L, 1, "__hdr_blob");
    if (g_lua.lua_type(L, -1) == kLuaTString) {
        std::string blob = read_lua_str(L, -1);
        std::size_t pos = 0;
        while (pos < blob.size()) {
            const std::size_t sep1 = blob.find('\n', pos);
            if (sep1 == std::string::npos) break;
            const std::size_t sep2 = blob.find('\n', sep1 + 1);
            if (sep2 == std::string::npos) break;
            headers.emplace_back(blob.substr(pos, sep1 - pos), blob.substr(sep1 + 1, sep2 - sep1 - 1));
            pos = sep2 + 1;
        }
    }
    g_lua.lua_settop(L, -2);
    if (headers.empty()) {
        g_lua.lua_getfield(L, 1, "Headers");
        if (g_lua.lua_type(L, -1) != kLuaTTable) { g_lua.lua_settop(L, -2); g_lua.lua_getfield(L, 1, "headers"); }
        if (g_lua.lua_type(L, -1) == kLuaTTable) {
            static constexpr const char* kCommonHdrs[] = {"User-Agent", "user-agent", "Content-Type", "content-type", "Accept", "accept", "Authorization", "authorization", "Cookie", "cookie", "Referer", "referer", "Origin", "origin", "X-Requested-With", "X-CSRF-Token", "x-csrf-token", "Roblox-Id", "X-Roblox-Id", "Cache-Control", "Pragma", "If-None-Match"};
            for (const char* hk : kCommonHdrs) {
                g_lua.lua_getfield(L, -1, hk);
                if (g_lua.lua_type(L, -1) == kLuaTString) headers.emplace_back(hk, read_lua_str(L, -1));
                g_lua.lua_settop(L, -2);
            }
        }
        g_lua.lua_settop(L, -2);
    }
    const auto resp = android::http_request_sync(method, url, headers, body);
    g_lua.lua_createtable(L, 0, 5);
    g_lua.lua_pushboolean(L, resp.success ? 1 : 0); g_lua.lua_setfield(L, -2, "Success");
    g_lua.lua_pushnumber(L, static_cast<double>(resp.status_code)); g_lua.lua_setfield(L, -2, "StatusCode");
    g_lua.lua_pushlstring(L, resp.status_message.data(), resp.status_message.size()); g_lua.lua_setfield(L, -2, "StatusMessage");
    g_lua.lua_pushlstring(L, resp.body.data(), resp.body.size()); g_lua.lua_setfield(L, -2, "Body");
    g_lua.lua_createtable(L, 0, static_cast<int>(resp.headers.size()));
    for (const auto& kv : resp.headers) {
        g_lua.lua_pushlstring(L, kv.second.data(), kv.second.size());
        g_lua.lua_setfield(L, -2, kv.first.c_str());
    }
    g_lua.lua_setfield(L, -2, "Headers");
    return 1;
}

int unc_console_push(void* L) {
    if (!g_broker) return 0;
    std::string lvl = read_lua_str(L, 1);
    std::string msg = read_lua_str(L, 2);
    if (lvl.empty()) lvl = "RBX";
    if (!msg.empty()) g_broker->log(std::move(lvl), std::move(msg));
    return 0;
}

int unc_newcclosure_cont(void* L, int status) {
    if (status > 1 && g_lua.lua_error) {
        g_lua.lua_error(L);
        return 0;
    }
    return g_lua.lua_gettop(L);
}

int unc_newcclosure_trampoline(void* L) {
    if (!L || !g_lua.valid) return 0;
    const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
    void* ci = *reinterpret_cast<void**>(L_addr + 0x38);
    if (!stealth::is_readable_memory(ci, 0x20)) return 0;
    void* func_tv = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(ci) + 0x08);
    if (!stealth::is_readable_memory(func_tv, 16)) return 0;
    void* self_cl = *reinterpret_cast<void**>(func_tv);
    if (!stealth::is_readable_memory(self_cl, config::kCClosureUpvalsOffset + 16u)) return 0;
    const std::uint8_t nup = *reinterpret_cast<const std::uint8_t*>(
        reinterpret_cast<std::uintptr_t>(self_cl) + config::kClosureNupvaluesOffset);
    if (nup < 1u) return 0;
    const void* up0 = reinterpret_cast<const void*>(
        reinterpret_cast<std::uintptr_t>(self_cl) + config::kCClosureUpvalsOffset);
    const int up_tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(up0) + 0x0c);
    if (up_tt != kLuaTFunction) return 0;

    const int argc = g_lua.lua_gettop(L);
    const auto slast = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateStackLastOffset);
    const auto cur_top = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
    if (slast <= cur_top || (slast - cur_top) <= 32u) {
        g_lua.luaD_growstack(L, 2);
    }
    ci = *reinterpret_cast<void**>(L_addr + 0x38);
    auto* base = *reinterpret_cast<std::uint8_t**>(L_addr + 0x58);
    if (!stealth::is_readable_memory(base, 16)) return 0;
    if (argc > 0) {
        std::memmove(base + 16, base, static_cast<std::size_t>(argc) * 16u);
    }
    std::memcpy(base, up0, 16u);
    const std::uintptr_t new_top =
        reinterpret_cast<std::uintptr_t>(base) + static_cast<std::uintptr_t>(argc + 1) * 16u;
    *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset) = new_top;
    if (stealth::is_readable_memory(ci, 0x20)) {
        auto* ci_top = reinterpret_cast<std::uintptr_t*>(reinterpret_cast<std::uintptr_t>(ci) + 0x10);
        if (*ci_top < new_top) *ci_top = new_top;
    }

    void* entry_nc = *reinterpret_cast<void* const*>(L_addr + config::kLuaStateNamecallOffset);
    struct NcGuard {
        bool pushed = false;
        ~NcGuard() { if (pushed && !g_nc_stack.empty()) g_nc_stack.pop_back(); }
    } nc_guard;
    {
        std::lock_guard<std::mutex> lk(g_diag2_mu);
        g_last_nc_diag = "tramp_nc=" + std::to_string(reinterpret_cast<std::uintptr_t>(entry_nc)) +
                         " argc=" + std::to_string(argc);
    }
    if (entry_nc) {
        g_nc_stack.emplace_back(L, entry_nc);
        nc_guard.pushed = true;
    }
    const int rc = safe_lua_pcall(L, argc, -1);
    const int top_after = g_lua.lua_gettop(L);
    if (rc != 0) {
        if (g_lua.lua_error) {
            g_lua.lua_error(L);
            return 0;
        }
        g_lua.lua_settop(L, 0);
        return 0;
    }
    return top_after;
}

int unc_newcclosure(void* L) {
    if (g_lua.lua_gettop(L) < 1 || g_lua.lua_type(L, 1) != kLuaTFunction) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    g_lua.lua_pushvalue(L, 1);
    g_lua.lua_pushcclosurek(L, &unc_newcclosure_trampoline, "ephs.cclosure", 1,
                            reinterpret_cast<void*>(&unc_newcclosure_cont));
    return 1;
}

int unc_dofile(void* L) {
    if (!g_broker) return 0;
    std::string path = read_lua_str(L, 1);
    std::string content, err;
    if (!g_broker->fs().read_file(path, content, &err)) {
        g_lua.lua_pushnil(L);
        g_lua.lua_pushlstring(L, err.data(), err.size());
        return 2;
    }
    const int base_top = g_lua.lua_gettop(L);
    std::string chunk = "@" + path;
    if (compile_and_load_into_genv(L, chunk.c_str(), content) != 0) {
        if (g_lua.lua_error) g_lua.lua_error(L);
        return 0;
    }
    if (safe_lua_pcall(L, 0, -1) != 0) {
        if (g_lua.lua_error) g_lua.lua_error(L);
        g_lua.lua_settop(L, base_top);
        return 0;
    }
    return std::max(0, g_lua.lua_gettop(L) - base_top);
}

int unc_rconsoleprint(void* L) {
    if (g_broker) g_broker->log("INFO", read_lua_str(L, 1));
    return 0;
}
int unc_rconsolewarn(void* L) {
    if (g_broker) g_broker->log("WARN", read_lua_str(L, 1));
    return 0;
}
int unc_rconsoleerr(void* L) {
    if (g_broker) g_broker->log("ERR", read_lua_str(L, 1));
    return 0;
}
int unc_rconsoleclear(void*) {
    if (g_broker) g_broker->clear_logs();
    return 0;
}

namespace {
struct alignas(8) RbxStdStringBuf {
    std::uint8_t raw[24]{};
};

std::string read_and_free_rbx_std_str(RbxStdStringBuf& b) {
    std::string out;
    if ((b.raw[0] & 1u) == 0u) {
        const std::size_t len = static_cast<std::size_t>(b.raw[0] >> 1u);
        if (len <= 22u) out.assign(reinterpret_cast<const char*>(&b.raw[1]), len);
    } else {
        const auto len = *reinterpret_cast<const std::size_t*>(&b.raw[8]);
        const char* ptr = *reinterpret_cast<const char* const*>(&b.raw[16]);
        if (ptr && len <= (1024u * 1024u) && stealth::is_readable_range(ptr, len)) {
            out.assign(ptr, len);
        }
        if (ptr && g_lua.cpp_free) {
            g_lua.cpp_free(const_cast<char*>(ptr));
        }
    }
    return out;
}

void* lookup_flag_fvar(const std::string& name, std::uintptr_t libroblox_base) {
    auto set_d = [](const std::string& s) {
        std::lock_guard<std::mutex> lk(g_diag2_mu);
        g_last_flag_diag = s;
    };
    if (name.empty() || libroblox_base == 0 || !g_lua.valid || !g_lua.std_string_ctor) {
        set_d("pre_fail base=" + std::to_string(libroblox_base));
        return nullptr;
    }
    if (config::kDataFlagManagerPtrRva == 0 || !config::kFnFlagLookup.is_ready()) {
        set_d("cfg_not_ready");
        return nullptr;
    }
    auto* mgr_slot = reinterpret_cast<void* const*>(libroblox_base + config::kDataFlagManagerPtrRva);
    if (!stealth::is_readable_memory(mgr_slot, sizeof(void*))) {
        set_d("mgr_slot_unread");
        return nullptr;
    }
    void* mgr = *mgr_slot;
    if (!stealth::is_readable_memory(mgr, 0x160)) {
        set_d("mgr_unread ptr=" + std::to_string(reinterpret_cast<std::uintptr_t>(mgr)));
        return nullptr;
    }

    RbxStdStringBuf name_str{};
    g_lua.std_string_ctor(&name_str, name.data(), name.size());
    using FnLookup = void* (*)(void* map_ptr, void* std_str);
    auto lookup_fn = reinterpret_cast<FnLookup>(libroblox_base + *config::kFnFlagLookup.rva);
    void* desc140 = lookup_fn(reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(mgr) + 0x140u), &name_str);
    void* desc0 = desc140 ? desc140 : lookup_fn(mgr, &name_str);
    if ((name_str.raw[0] & 1u) != 0u) {
        void* p = *reinterpret_cast<void**>(&name_str.raw[16]);
        if (p && g_lua.cpp_free) g_lua.cpp_free(p);
    }
    if (!stealth::is_readable_memory(desc0, 0x30)) {
        set_d("desc_null mgr=" + std::to_string(reinterpret_cast<std::uintptr_t>(mgr)) +
              " d140=" + std::to_string(reinterpret_cast<std::uintptr_t>(desc140)) +
              " d0=" + std::to_string(reinterpret_cast<std::uintptr_t>(desc0)));
        return nullptr;
    }
    void* fvar = *reinterpret_cast<void* const*>(reinterpret_cast<std::uintptr_t>(desc0) + 0x28u);
    if (!stealth::is_readable_memory(fvar, sizeof(void*))) {
        set_d("fvar_unread ptr=" + std::to_string(reinterpret_cast<std::uintptr_t>(fvar)));
        return nullptr;
    }
    set_d("ok fvar=" + std::to_string(reinterpret_cast<std::uintptr_t>(fvar)));
    return fvar;
}

int unc_flag_diag(void* L) {
    std::string s;
    {
        std::lock_guard<std::mutex> lk(g_diag2_mu);
        s = g_last_flag_diag;
    }
    g_lua.lua_pushlstring(L, s.data(), s.size());
    return 1;
}

int unc_nc_diag(void* L) {
    std::string s;
    {
        std::lock_guard<std::mutex> lk(g_diag2_mu);
        s = g_last_nc_diag;
    }
    g_lua.lua_pushlstring(L, s.data(), s.size());
    return 1;
}

int unc_mt_flags(void* L) {
    void* tv = g_lua.lua_index2addr(L, 1);
    std::string out = "not_table";
    if (stealth::is_readable_memory(tv, 16) &&
        *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c) == kLuaTTable) {
        const auto tbl = *reinterpret_cast<const std::uintptr_t*>(tv);
        if (stealth::is_readable_memory(reinterpret_cast<const void*>(tbl), 0x10)) {
            const auto b4 = *reinterpret_cast<const std::uint8_t*>(tbl + 0x04);
            const auto b5 = *reinterpret_cast<const std::uint8_t*>(tbl + 0x05);
            const auto b6 = *reinterpret_cast<const std::uint8_t*>(tbl + 0x06);
            const auto b7 = *reinterpret_cast<const std::uint8_t*>(tbl + 0x07);
            out = "f=" + std::to_string(b4) + " lsz=" + std::to_string(b5) +
                  " tmc=" + std::to_string(b6) + " nm=" + std::to_string(b7);
        }
    }
    g_lua.lua_pushlstring(L, out.data(), out.size());
    return 1;
}
}  // namespace

int unc_getfflag(void* L) {
    std::string name = read_lua_str(L, 1);
    const std::uintptr_t base = g_active_engine ? g_active_engine->status().libroblox_base : 0u;
    void* fvar = lookup_flag_fvar(name, base);
    if (!fvar) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    void* const* vt = *reinterpret_cast<void* const* const*>(fvar);
    if (!stealth::is_readable_memory(vt, 0x78)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    using FnIsReadable = bool (*)(void*);
    using FnGetStr = RbxStdStringBuf (*)(void*);
    auto is_readable = reinterpret_cast<FnIsReadable>(vt[0x60 / 8]);
    auto get_str = reinterpret_cast<FnGetStr>(vt[0x68 / 8]);
    if (!is_readable || !get_str || !is_readable(fvar)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    RbxStdStringBuf val_buf = get_str(fvar);
    std::string val = read_and_free_rbx_std_str(val_buf);
    g_lua.lua_pushlstring(L, val.data(), val.size());
    return 1;
}

int unc_getfflagtype(void* L) {
    std::string name = read_lua_str(L, 1);
    const std::uintptr_t base = g_active_engine ? g_active_engine->status().libroblox_base : 0u;
    void* fvar = lookup_flag_fvar(name, base);
    if (!fvar) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    void* const* vt = *reinterpret_cast<void* const* const*>(fvar);
    if (!stealth::is_readable_memory(vt, 0x78)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    using FnGetType = int (*)(void*);
    auto get_type = reinterpret_cast<FnGetType>(vt[0x10 / 8]);
    if (!get_type) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    const int t = get_type(fvar);
    // Verified at 0x202447c (cmp w0, #2 -> int); verify bool/string values with probe
    const char* label = "unknown";
    if (t == 0 || t == 1) label = "flag";
    else if (t == 2) label = "int";
    else if (t == 3 || t == 4) label = "string";
    g_lua.lua_pushstring(L, label);
    return 1;
}

int unc_setclipboard(void* L) {
    std::string txt = read_lua_str(L, 1);
    android::set_clipboard_text(txt);
    return 0;
}

int unc_drawing_remove(void* L) {
    if (!g_broker) return 0;
    g_lua.lua_getfield(L, 1, "__id");
    bool ok = false;
    double id_d = read_lua_number(L, -1, &ok);
    g_lua.lua_settop(L, -2);
    if (ok && id_d > 0.0) {
        g_broker->drawings().remove(static_cast<std::uint64_t>(id_d));
    }
    return 0;
}

int unc_drawing_index(void* L) {
    std::string key = read_lua_str(L, 2);
    if (key == "Remove" || key == "Destroy") {
        g_lua.lua_pushcclosurek(L, &unc_drawing_remove, "Drawing.Remove", 0, nullptr);
        return 1;
    }
    g_lua.lua_getfield(L, 1, "__store");
    if (g_lua.lua_type(L, -1) == kLuaTTable) {
        g_lua.lua_getfield(L, -1, key.c_str());
        g_lua.lua_remove(L, -2);
        return 1;
    }
    g_lua.lua_settop(L, -2);
    g_lua.lua_pushnil(L);
    return 1;
}

int unc_drawing_newindex(void* L) {
    if (!g_broker) return 0;
    g_lua.lua_getfield(L, 1, "__id");
    bool ok_id = false;
    double id_d = read_lua_number(L, -1, &ok_id);
    g_lua.lua_settop(L, -2);
    if (!ok_id || id_d <= 0.0) return 0;

    const std::uint64_t id = static_cast<std::uint64_t>(id_d);
    drawing::DrawingObject obj{};
    if (!g_broker->drawings().get(id, obj)) return 0;

    std::string key = read_lua_str(L, 2);
    bool num_ok = false;
    if (key == "Visible") obj.visible = read_lua_bool(L, 3);
    else if (key == "Filled") obj.filled = read_lua_bool(L, 3);
    else if (key == "Center") obj.center_text = read_lua_bool(L, 3);
    else if (key == "Outline") obj.outline = read_lua_bool(L, 3);
    else if (key == "ZIndex") {
        const double v = read_lua_number(L, 3, &num_ok);
        if (num_ok) obj.z_index = static_cast<int>(v);
    }
    else if (key == "Thickness") {
        const double v = read_lua_number(L, 3, &num_ok);
        if (num_ok) obj.thickness = static_cast<float>(v);
    }
    else if (key == "NumSides") {
        const double v = read_lua_number(L, 3, &num_ok);
        if (num_ok) obj.num_sides = static_cast<int>(v);
    }
    else if (key == "Radius") {
        const double v = read_lua_number(L, 3, &num_ok);
        if (num_ok) obj.radius = static_cast<float>(v);
    }
    else if (key == "Size") {
        if (g_lua.lua_type(L, 3) == kLuaTNumber) {
            const double v = read_lua_number(L, 3, &num_ok);
            if (num_ok) obj.text_size = static_cast<float>(v);
        } else {
            read_vec2_field(L, 3, obj.size);
        }
    }
    else if (key == "Transparency") {
        const double v = read_lua_number(L, 3, &num_ok);
        if (num_ok) obj.color.a = static_cast<float>(v);
    }
    else if (key == "Text") obj.text = read_lua_str(L, 3);
    else if (key == "Color") read_color3_field(L, 3, obj.color);
    else if (key == "OutlineColor") read_color3_field(L, 3, obj.outline_color);
    else if (key == "Position") read_vec2_field(L, 3, obj.position);
    else if (key == "From") read_vec2_field(L, 3, obj.from);
    else if (key == "To") read_vec2_field(L, 3, obj.to);
    else if (key == "PointA") read_vec2_field(L, 3, obj.point_a);
    else if (key == "PointB") read_vec2_field(L, 3, obj.point_b);
    else if (key == "PointC") read_vec2_field(L, 3, obj.point_c);
    else if (key == "PointD") read_vec2_field(L, 3, obj.point_d);

    g_broker->drawings().update(id, obj);

    g_lua.lua_getfield(L, 1, "__store");
    if (g_lua.lua_type(L, -1) == kLuaTTable) {
        g_lua.lua_pushvalue(L, 3);
        g_lua.lua_setfield(L, -2, key.c_str());
    }
    g_lua.lua_settop(L, -2);
    return 0;
}

int unc_drawing_new(void* L) {
    if (!g_broker) { g_lua.lua_pushnil(L); return 1; }
    std::string kind = read_lua_str(L, 1);
    drawing::PrimitiveType pt = drawing::PrimitiveType::Square;
    if (kind == "Line") pt = drawing::PrimitiveType::Line;
    else if (kind == "Text") pt = drawing::PrimitiveType::Text;
    else if (kind == "Circle") pt = drawing::PrimitiveType::Circle;
    else if (kind == "Square") pt = drawing::PrimitiveType::Square;
    else if (kind == "Quad") pt = drawing::PrimitiveType::Quad;
    else if (kind == "Triangle") pt = drawing::PrimitiveType::Triangle;
    else if (kind == "Image") pt = drawing::PrimitiveType::Image;
    else {
        g_lua.lua_pushnil(L);
        return 1;
    }

    const std::uint64_t id = g_broker->drawings().create(pt);
    g_lua.lua_createtable(L, 0, 2);
    g_lua.lua_pushnumber(L, static_cast<double>(id));
    g_lua.lua_setfield(L, -2, "__id");
    g_lua.lua_createtable(L, 0, 8);
    g_lua.lua_pushboolean(L, 1);
    g_lua.lua_setfield(L, -2, "Visible");
    g_lua.lua_setfield(L, -2, "__store");

    // Attach metatable using global setmetatable(obj, mt)
    g_lua.lua_getfield(L, kLuaGlobalsIndex, "setmetatable");
    if (g_lua.lua_type(L, -1) == kLuaTFunction) {
        g_lua.lua_pushvalue(L, -2);
        g_lua.lua_createtable(L, 0, 2);
        g_lua.lua_pushcclosurek(L, &unc_drawing_index, "Drawing.__index", 0, nullptr);
        g_lua.lua_setfield(L, -2, "__index");
        g_lua.lua_pushcclosurek(L, &unc_drawing_newindex, "Drawing.__newindex", 0, nullptr);
        g_lua.lua_setfield(L, -2, "__newindex");
        if (safe_lua_pcall(L, 2, 1) != 0) {
            g_lua.lua_settop(L, -2);
        } else {
            g_lua.lua_remove(L, -2);
        }
    } else {
        g_lua.lua_settop(L, -2);
    }
    return 1;
}

int unc_cleardrawcache(void*) {
    if (g_broker) g_broker->drawings().clear_all();
    return 0;
}

bool push_tvalue_copy(void* L, const void* src_tv) noexcept {
    if (!L || !src_tv || !stealth::is_readable_memory(src_tv, 16)) return false;
    const int tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(src_tv) + 0x0c);
    if (tt < 0 || tt > 11 || tt == 10) return false;
    const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
    const auto stack_last = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateStackLastOffset);
    auto top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
    if (stack_last - top_ptr <= 16u) {
        g_lua.luaD_growstack(L, 1);
        top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
    }
    std::memcpy(reinterpret_cast<void*>(top_ptr), src_tv, 16u);
    *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset) = top_ptr + 16u;
    return true;
}

int unc_getreg(void* L) {
    void* tv = g_lua.lua_index2addr(L, kLuaRegistryIndex);
    if (!push_tvalue_copy(L, tv)) {
        g_lua.lua_pushnil(L);
    }
    return 1;
}

void* get_closure_ptr(void* L, int idx) noexcept {
    void* tv = g_lua.lua_index2addr(L, idx);
    if (!stealth::is_readable_memory(tv, 16)) return nullptr;
    if (*reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c) != kLuaTFunction) return nullptr;
    void* cl = *reinterpret_cast<void**>(tv);
    if (!stealth::is_readable_memory(cl, 0x30)) return nullptr;
    return cl;
}

int unc_iscclosure(void* L) {
    void* cl = get_closure_ptr(L, 1);
    const bool is_c = cl && (*reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(cl) + config::kClosureIsCOffset) != 0u);
    g_lua.lua_pushboolean(L, is_c ? 1 : 0);
    return 1;
}

int unc_isexecutorclosure(void* L) {
    void* cl = get_closure_ptr(L, 1);
    if (!cl) {
        g_lua.lua_pushboolean(L, 0);
        return 1;
    }
    const auto cl_addr = reinterpret_cast<std::uintptr_t>(cl);
    const bool is_c = (*reinterpret_cast<const std::uint8_t*>(cl_addr + config::kClosureIsCOffset) != 0u);
    bool is_exec = false;
    if (is_c) {
        const void* fn_ptr = *reinterpret_cast<const void* const*>(cl_addr + config::kCClosureFuncOffset);
        static const void* self_fbase = []() -> const void* {
            Dl_info self_info{};
            return (dladdr(reinterpret_cast<const void*>(&unc_isexecutorclosure), &self_info) != 0)
                       ? self_info.dli_fbase
                       : nullptr;
        }();
        Dl_info fn_info{};
        if (self_fbase && fn_ptr && dladdr(fn_ptr, &fn_info) != 0 && fn_info.dli_fbase == self_fbase) {
            is_exec = true;
        }
    } else {
        void* envt = *reinterpret_cast<void* const*>(cl_addr + config::kLClosureEnvOffset);
        g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_GENV");
        void* tv = g_lua.lua_index2addr(L, -1);
        void* genv_ptr = (stealth::is_readable_memory(tv, 16) &&
                          *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c) == kLuaTTable)
                             ? *reinterpret_cast<void**>(tv)
                             : nullptr;
        g_lua.lua_settop(L, -2);
        if (envt && envt == genv_ptr) is_exec = true;
    }
    g_lua.lua_pushboolean(L, is_exec ? 1 : 0);
    return 1;
}

int unc_islclosure(void* L) {
    void* cl = get_closure_ptr(L, 1);
    const bool is_l = cl && (*reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(cl) + config::kClosureIsCOffset) == 0u);
    g_lua.lua_pushboolean(L, is_l ? 1 : 0);
    return 1;
}

int unc_isnewcclosure(void* L) {
    void* cl = get_closure_ptr(L, 1);
    bool res = false;
    if (cl && *reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(cl) + config::kClosureIsCOffset) != 0u) {
        const auto fn_addr = *reinterpret_cast<const std::uintptr_t*>(
            reinterpret_cast<std::uintptr_t>(cl) + config::kCClosureFuncOffset);
        res = (fn_addr == reinterpret_cast<std::uintptr_t>(&unc_newcclosure_trampoline));
    }
    g_lua.lua_pushboolean(L, res ? 1 : 0);
    return 1;
}

int unc_getfunctionhash(void* L) {
    void* cl = get_closure_ptr(L, 1);
    if (!cl || *reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(cl) + config::kClosureIsCOffset) != 0u) {
        g_lua.lua_pushstring(L, "getfunctionhash requires a Luau closure");
        if (g_lua.lua_error) g_lua.lua_error(L);
        return 0;
    }
    void* proto = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(cl) + config::kLClosureProtoOffset);
    if (!stealth::is_readable_memory(proto, 0xd0)) {
        g_lua.lua_pushstring(L, "unreadable closure proto");
        if (g_lua.lua_error) g_lua.lua_error(L);
        return 0;
    }
    const auto p_addr = reinterpret_cast<std::uintptr_t>(proto);
    std::string buf;
    const auto nup = *reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(cl) + config::kClosureNupvaluesOffset);
    const std::int32_t sizek = *reinterpret_cast<const std::int32_t*>(p_addr + config::kProtoSizeKOffset);
    const std::int32_t sizep = *reinterpret_cast<const std::int32_t*>(p_addr + config::kProtoSizePOffset);
    const std::int32_t bc_id = *reinterpret_cast<const std::int32_t*>(p_addr + config::kProtoBytecodeIdOffset);
    buf.append(reinterpret_cast<const char*>(&nup), 1);
    buf.append(reinterpret_cast<const char*>(&sizek), 4);
    buf.append(reinterpret_cast<const char*>(&sizep), 4);
    buf.append(reinterpret_cast<const char*>(&bc_id), 4);
    const auto karr = *reinterpret_cast<const std::uintptr_t*>(p_addr + config::kProtoKOffset);
    if (sizek > 0 && sizek <= 65536 && karr) {
        for (std::int32_t i = 0; i < sizek; ++i) {
            const void* tv = reinterpret_cast<const void*>(karr + static_cast<std::uintptr_t>(i) * 16u);
            if (!stealth::is_readable_memory(tv, 16)) break;
            const int tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c);
            buf.append(reinterpret_cast<const char*>(&tt), 4);
            if (tt == kLuaTString) {
                const void* ts = *reinterpret_cast<const void* const*>(tv);
                if (stealth::is_readable_memory(ts, config::kTStringDataOffset + 1)) {
                    const auto tsa = reinterpret_cast<std::uintptr_t>(ts);
                    const auto slen = *reinterpret_cast<const std::uint32_t*>(tsa + config::kTStringLenOffset);
                    if (slen <= 65536u && stealth::is_readable_range(reinterpret_cast<const void*>(tsa + config::kTStringDataOffset), slen)) {
                        buf.append(reinterpret_cast<const char*>(&slen), 4);
                        buf.append(reinterpret_cast<const char*>(tsa + config::kTStringDataOffset), slen);
                    }
                }
            } else if (tt == kLuaTNumber || tt == kLuaTBoolean) {
                buf.append(reinterpret_cast<const char*>(tv), 8);
            }
        }
    }
    const std::string hash = unc::sha384_hex(buf);
    g_lua.lua_pushlstring(L, hash.data(), hash.size());
    return 1;
}

int unc_sha384_hash(void* L) {
    std::string data = read_lua_str(L, 1);
    std::string h = unc::sha384_hex(data);
    g_lua.lua_pushlstring(L, h.data(), h.size());
    return 1;
}

int unc_getclipboard(void* L) {
    std::string txt = android::get_clipboard_text();
    g_lua.lua_pushlstring(L, txt.data(), txt.size());
    return 1;
}

int unc_queue_on_teleport(void* L) {
    if (g_broker) {
        std::string src = read_lua_str(L, 1);
        if (!src.empty()) g_broker->queue_on_teleport(std::move(src));
    }
    return 0;
}

int unc_compile_bytecode_str(void* L) {
    std::string src = read_lua_str(L, 1);
    std::string out_bc, err;
    if (!ephs::luau_bc::compile_for_roblox_2_749_1427(src, out_bc, &err)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    g_lua.lua_pushlstring(L, out_bc.data(), out_bc.size());
    return 1;
}

int unc_debug_getconstants(void* L) {
    void* cl = get_closure_ptr(L, 1);
    if (!cl || *reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(cl) + config::kClosureIsCOffset) != 0u) {
        g_lua.lua_createtable(L, 0, 0);
        return 1;
    }
    void* proto = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(cl) + config::kLClosureProtoOffset);
    if (!stealth::is_readable_memory(proto, 0xd0)) {
        g_lua.lua_createtable(L, 0, 0);
        return 1;
    }
    const auto p_addr = reinterpret_cast<std::uintptr_t>(proto);
    const std::int32_t sizek = *reinterpret_cast<const std::int32_t*>(p_addr + config::kProtoSizeKOffset);
    const auto k_addr = *reinterpret_cast<const std::uintptr_t*>(p_addr + config::kProtoKOffset);
    if (sizek <= 0 || sizek > 65536 || !stealth::is_readable_memory(reinterpret_cast<const void*>(k_addr), 16)) {
        g_lua.lua_createtable(L, 0, 0);
        return 1;
    }
    g_lua.lua_createtable(L, sizek, 0);
    for (std::int32_t i = 0; i < sizek; ++i) {
        const void* tv = reinterpret_cast<const void*>(k_addr + static_cast<std::uintptr_t>(i) * 16u);
        if (!stealth::is_readable_memory(tv, 16)) break;
        const int tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c);
        if (tt == kLuaTNil) continue;
        g_lua.lua_pushnumber(L, static_cast<double>(i + 1));
        if (push_tvalue_copy(L, tv)) {
            g_lua.lua_settable(L, -3);
        } else {
            g_lua.lua_settop(L, -2);
        }
    }
    return 1;
}

int unc_debug_getconstant(void* L) {
    void* cl = get_closure_ptr(L, 1);
    bool ok = false;
    double idx_d = read_lua_number(L, 2, &ok);
    if (!cl || !ok || idx_d < 1.0 ||
        *reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(cl) + config::kClosureIsCOffset) != 0u) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    void* proto = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(cl) + config::kLClosureProtoOffset);
    if (!stealth::is_readable_memory(proto, 0xd0)) { g_lua.lua_pushnil(L); return 1; }
    const auto p_addr = reinterpret_cast<std::uintptr_t>(proto);
    const std::int32_t sizek = *reinterpret_cast<const std::int32_t*>(p_addr + config::kProtoSizeKOffset);
    const auto k_addr = *reinterpret_cast<const std::uintptr_t*>(p_addr + config::kProtoKOffset);
    const auto idx = static_cast<std::int32_t>(idx_d) - 1;
    if (idx < 0 || idx >= sizek || !k_addr) { g_lua.lua_pushnil(L); return 1; }
    const void* tv = reinterpret_cast<const void*>(k_addr + static_cast<std::uintptr_t>(idx) * 16u);
    if (!push_tvalue_copy(L, tv)) g_lua.lua_pushnil(L);
    return 1;
}

int unc_debug_setconstant(void* L) {
    void* cl = get_closure_ptr(L, 1);
    bool ok = false;
    double idx_d = read_lua_number(L, 2, &ok);
    void* val_tv = g_lua.lua_index2addr(L, 3);
    if (!cl || !ok || idx_d < 1.0 || !stealth::is_readable_memory(val_tv, 16) ||
        *reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(cl) + config::kClosureIsCOffset) != 0u) {
        return 0;
    }
    void* proto = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(cl) + config::kLClosureProtoOffset);
    if (!stealth::is_readable_memory(proto, 0xd0)) return 0;
    const auto p_addr = reinterpret_cast<std::uintptr_t>(proto);
    const std::int32_t sizek = *reinterpret_cast<const std::int32_t*>(p_addr + config::kProtoSizeKOffset);
    const auto k_addr = *reinterpret_cast<const std::uintptr_t*>(p_addr + config::kProtoKOffset);
    const auto idx = static_cast<std::int32_t>(idx_d) - 1;
    if (idx < 0 || idx >= sizek || !k_addr) return 0;
    void* dst_tv = reinterpret_cast<void*>(k_addr + static_cast<std::uintptr_t>(idx) * 16u);
    if (stealth::is_readable_memory(dst_tv, 16)) {
        std::memcpy(dst_tv, val_tv, 16u);
        const int vtt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(val_tv) + 0x0c);
        if (vtt >= 5 && vtt <= 9 && g_lua.luaC_barrierf &&
            (*reinterpret_cast<const std::uint8_t*>(proto) & 4u) != 0u) {
            void* gc_val = *reinterpret_cast<void* const*>(val_tv);
            if (stealth::is_readable_memory(gc_val, 8)) {
                g_lua.luaC_barrierf(L, proto, gc_val);
            }
        }
    }
    return 0;
}

int unc_debug_getprotos(void* L) {
    void* cl = get_closure_ptr(L, 1);
    g_lua.lua_createtable(L, 0, 0);
    if (!cl || *reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(cl) + config::kClosureIsCOffset) != 0u) {
        return 1;
    }
    void* proto = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(cl) + config::kLClosureProtoOffset);
    void* envt = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(cl) + config::kLClosureEnvOffset);
    if (!stealth::is_readable_memory(proto, 0xd0)) return 1;
    const auto p_addr = reinterpret_cast<std::uintptr_t>(proto);
    const std::int32_t sizep = *reinterpret_cast<const std::int32_t*>(p_addr + config::kProtoSizePOffset);
    const auto parr = *reinterpret_cast<const std::uintptr_t*>(p_addr + config::kProtoPOffset);
    if (sizep <= 0 || sizep > 16384 || !parr) return 1;
    for (std::int32_t i = 0; i < sizep; ++i) {
        void* cp = *reinterpret_cast<void* const*>(parr + static_cast<std::uintptr_t>(i) * sizeof(void*));
        if (!stealth::is_readable_memory(cp, 0xd0)) continue;
        if ((*reinterpret_cast<const std::uint8_t*>(L) & 4u) != 0u) {
            g_lua.luaC_barrierf(L, L, reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(L) + 8u));
        }
        void* wrap = g_lua.luaF_newLclosure(L, 0, envt, cp);
        g_lua.lua_pushnumber(L, static_cast<double>(i + 1));
        const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
        const auto stack_last = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateStackLastOffset);
        auto top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
        if (stack_last - top_ptr <= 16u) {
            g_lua.luaD_growstack(L, 1);
            top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
        }
        *reinterpret_cast<void**>(top_ptr) = wrap;
        *reinterpret_cast<std::uint32_t*>(top_ptr + 8u) = 0u;
        *reinterpret_cast<std::int32_t*>(top_ptr + 12u) = kLuaTFunction;
        *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset) = top_ptr + 16u;
        g_lua.lua_settable(L, -3);
    }
    return 1;
}


namespace {
struct GcVisitCtx {
    std::uint8_t want_mask = 0;
    std::vector<std::pair<std::uint8_t, void*>>* out = nullptr;
};

bool visit_gco_cb(void* raw_ctx, void*, void* gco) {
    auto* ctx = static_cast<GcVisitCtx*>(raw_ctx);
    if (!ctx || !ctx->out || !gco || ctx->out->size() >= 65536u) return false;
    const auto addr = reinterpret_cast<std::uintptr_t>(gco);
    const std::uint8_t tt = *reinterpret_cast<const std::uint8_t*>(addr + 1u);
    if (tt == 6u && (ctx->want_mask & 1u)) {
        ctx->out->emplace_back(tt, gco);
    } else if (tt == 7u && (ctx->want_mask & 2u)) {
        const std::uint8_t is_c = *reinterpret_cast<const std::uint8_t*>(addr + config::kClosureIsCOffset);
        if (is_c <= 1u) ctx->out->emplace_back(tt, gco);
    } else if (tt == 9u && (ctx->want_mask & 4u)) {
        ctx->out->emplace_back(tt, gco);
    }
    return false;
}

void collect_gc_objects(void* L, std::uint8_t want_tt_mask, std::vector<std::pair<std::uint8_t, void*>>& out) {
    out.clear();
    if (!L || !g_lua.valid || !g_lua.luaM_visitgco) return;
    GcVisitCtx ctx{want_tt_mask, &out};
    g_lua.luaM_visitgco(L, &ctx, &visit_gco_cb);
}

void push_raw_gcobj(void* L, std::uint8_t tt, void* obj) {
    const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
    const auto stack_last = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateStackLastOffset);
    auto top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
    if (stack_last <= top_ptr || (stack_last - top_ptr) <= 32u) {
        g_lua.luaD_growstack(L, 4);
        top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
    }
    *reinterpret_cast<void**>(top_ptr) = obj;
    *reinterpret_cast<std::uint32_t*>(top_ptr + 8u) = 0u;
    *reinterpret_cast<std::int32_t*>(top_ptr + 12u) = static_cast<std::int32_t>(tt);
    *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset) = top_ptr + 16u;
}
}  // namespace

int unc_getgc(void* L) {
    const bool include_tables = read_lua_bool(L, 1);
    std::vector<std::pair<std::uint8_t, void*>> objs;
    collect_gc_objects(L, include_tables ? 3u : 2u, objs);
    g_lua.lua_createtable(L, static_cast<int>(objs.size()), 0);
    int out_idx = 1;
    for (const auto& [tt, obj] : objs) {
        g_lua.lua_pushnumber(L, static_cast<double>(out_idx++));
        push_raw_gcobj(L, tt, obj);
        g_lua.lua_settable(L, -3);
    }
    return 1;
}

int unc_get_live_threads(void* L) {
    std::vector<std::pair<std::uint8_t, void*>> objs;
    collect_gc_objects(L, 4u, objs);
    g_lua.lua_createtable(L, static_cast<int>(objs.size()), 0);
    int out_idx = 1;
    for (const auto& [tt, obj] : objs) {
        g_lua.lua_pushnumber(L, static_cast<double>(out_idx++));
        push_raw_gcobj(L, tt, obj);
        g_lua.lua_settable(L, -3);
    }
    return 1;
}

int unc_closure_env(void* L) {
    void* cl = get_closure_ptr(L, 1);
    if (cl && *reinterpret_cast<const std::uint8_t*>(
                  reinterpret_cast<std::uintptr_t>(cl) + config::kClosureIsCOffset) == 0u) {
        void* env = *reinterpret_cast<void* const*>(
            reinterpret_cast<std::uintptr_t>(cl) + config::kLClosureEnvOffset);
        if (stealth::is_readable_memory(env, 0x30)) {
            push_raw_gcobj(L, kLuaTTable, env);
            return 1;
        }
    }
    g_lua.lua_pushnil(L);
    return 1;
}

int unc_isourthread(void* L) {
    void* tv = g_lua.lua_index2addr(L, 1);
    void* target_L = nullptr;
    if (stealth::is_readable_memory(tv, 16) &&
        *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c) == 9) {
        target_L = *reinterpret_cast<void**>(tv);
    }
    g_lua.lua_pushboolean(L, (target_L && is_executor_thread(target_L)) ? 1 : 0);
    return 1;
}

int unc_getscriptfromthread(void* L) {
    void* tv = g_lua.lua_index2addr(L, 1);
    if (!stealth::is_readable_memory(tv, 16) ||
        *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c) != 9) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    void* target_L = *reinterpret_cast<void**>(tv);
    if (!stealth::is_readable_memory(target_L, 0x80)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    void* gt = *reinterpret_cast<void* const*>(reinterpret_cast<std::uintptr_t>(target_L) + config::kLuaStateGtOffset);
    if (!stealth::is_readable_memory(gt, 0x30)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    push_raw_gcobj(L, kLuaTTable, gt);
    g_lua.lua_getfield(L, -1, "script");
    g_lua.lua_remove(L, -2);
    return 1;
}

int unc_debug_getproto_active(void* L) {
    void* cl = get_closure_ptr(L, 1);
    bool ok = false;
    double idx_d = read_lua_number(L, 2, &ok);
    g_lua.lua_createtable(L, 0, 0);
    if (!cl || !ok || idx_d < 1.0 ||
        *reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(cl) + config::kClosureIsCOffset) != 0u) {
        return 1;
    }
    void* proto = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(cl) + config::kLClosureProtoOffset);
    if (!stealth::is_readable_memory(proto, 0xd0)) return 1;
    const auto p_addr = reinterpret_cast<std::uintptr_t>(proto);
    const std::int32_t sizep = *reinterpret_cast<const std::int32_t*>(p_addr + config::kProtoSizePOffset);
    const auto parr = *reinterpret_cast<const std::uintptr_t*>(p_addr + config::kProtoPOffset);
    const std::int32_t idx = static_cast<std::int32_t>(idx_d) - 1;
    if (idx < 0 || idx >= sizep || !parr) return 1;
    void* target_proto = *reinterpret_cast<void* const*>(parr + static_cast<std::uintptr_t>(idx) * sizeof(void*));
    if (!stealth::is_readable_memory(target_proto, 0xd0)) return 1;

    std::vector<std::pair<std::uint8_t, void*>> objs;
    collect_gc_objects(L, 2u, objs);
    int out_idx = 1;
    for (const auto& [tt, obj] : objs) {
        if (tt != kLuaTFunction) continue;
        if (*reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(obj) + config::kClosureIsCOffset) != 0u) continue;
        void* p = *reinterpret_cast<void* const*>(reinterpret_cast<std::uintptr_t>(obj) + config::kLClosureProtoOffset);
        if (p == target_proto) {
            g_lua.lua_pushnumber(L, static_cast<double>(out_idx++));
            push_raw_gcobj(L, kLuaTFunction, obj);
            g_lua.lua_settable(L, -3);
        }
    }
    return 1;
}

namespace {
std::string read_rbx_std_str_norelease(const void* buf_ptr) {
    if (!stealth::is_readable_memory(buf_ptr, 24)) return {};
    const auto* raw = reinterpret_cast<const std::uint8_t*>(buf_ptr);
    if ((raw[0] & 1u) == 0u) {
        const std::size_t len = static_cast<std::size_t>(raw[0] >> 1u);
        if (len > 0u && len <= 22u) {
            return std::string(reinterpret_cast<const char*>(&raw[1]), len);
        }
        return {};
    }
    const auto len = *reinterpret_cast<const std::size_t*>(&raw[8]);
    const char* ptr = *reinterpret_cast<const char* const*>(&raw[16]);
    if (ptr && len > 0u && len <= 4096u && stealth::is_readable_range(ptr, len)) {
        return std::string(ptr, len);
    }
    return {};
}

bool resolve_inst_class_desc(void* L, int idx, void*& out_inst, void*& out_cd) {
    out_inst = nullptr;
    out_cd = nullptr;
    if (!L || !g_lua.valid || !g_lua.find_prop_desc) return false;
    void* tv = g_lua.lua_index2addr(L, idx);
    if (!stealth::is_readable_memory(tv, 16)) return false;
    const int tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c);
    if (tt != 8) return false;
    void* ud = *reinterpret_cast<void**>(tv);
    if (!stealth::is_readable_memory(ud, 0x20)) return false;
    for (std::uintptr_t off : {std::uintptr_t{0x10}, std::uintptr_t{0x18}}) {
        void* cand = *reinterpret_cast<void* const*>(reinterpret_cast<std::uintptr_t>(ud) + off);
        if (!stealth::is_readable_memory(cand, 0x28)) continue;
        void* cd = *reinterpret_cast<void* const*>(
            reinterpret_cast<std::uintptr_t>(cand) + config::kInstanceClassDescOffset);
        if (!stealth::is_readable_memory(cd, config::kClassDescPropMapOffset + 0x20)) continue;
        void* pd_name = g_lua.find_prop_desc(cd, "Name");
        if (stealth::is_readable_memory(pd_name, config::kPropDescFlagsOffset + 2u)) {
            const auto fl = *reinterpret_cast<const std::uint16_t*>(
                reinterpret_cast<std::uintptr_t>(pd_name) + config::kPropDescFlagsOffset);
            if ((fl & config::kPropDescScriptableBit) != 0u) {
                out_inst = cand;
                out_cd = cd;
                return true;
            }
        }
    }
    return false;
}

std::string read_prop_desc_name(void* cd, void* pd) {
    if (!stealth::is_readable_memory(pd, config::kPropDescFlagsOffset + 2u)) return {};
    enum class NameEnc { Unknown, StdStrPtr, InlineStdStr, CStrPtr };
    static std::atomic<int> s_enc{0};
    auto try_enc = [&](NameEnc e, void* target_pd) -> std::string {
        const auto p = reinterpret_cast<std::uintptr_t>(target_pd) + config::kPropDescNameOffset;
        if (e == NameEnc::StdStrPtr) {
            void* sp = *reinterpret_cast<void* const*>(p);
            return read_rbx_std_str_norelease(sp);
        } else if (e == NameEnc::InlineStdStr) {
            return read_rbx_std_str_norelease(reinterpret_cast<const void*>(p));
        } else if (e == NameEnc::CStrPtr) {
            const char* cs = *reinterpret_cast<const char* const*>(p);
            if (cs && stealth::is_readable_memory(cs, 2)) {
                std::size_t n = 0;
                while (n < 128 && stealth::is_readable_memory(cs + n, 1) && cs[n] != '\0') ++n;
                if (n > 0 && n < 128) return std::string(cs, n);
            }
        }
        return {};
    };
    int cur = s_enc.load(std::memory_order_acquire);
    if (cur == 0 && cd && g_lua.find_prop_desc) {
        if (void* pd_name = g_lua.find_prop_desc(cd, "Name")) {
            for (int cand = 1; cand <= 3; ++cand) {
                if (try_enc(static_cast<NameEnc>(cand), pd_name) == "Name") {
                    s_enc.store(cand, std::memory_order_release);
                    cur = cand;
                    break;
                }
            }
        }
    }
    if (cur >= 1 && cur <= 3) return try_enc(static_cast<NameEnc>(cur), pd);
    return {};
}
}  // namespace

int unc_prop_get_scriptable(void* L) {
    void* inst = nullptr;
    void* cd = nullptr;
    std::string prop = read_lua_str(L, 2);
    if (prop.empty() || !resolve_inst_class_desc(L, 1, inst, cd)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    void* pd = g_lua.find_prop_desc(cd, prop.c_str());
    if (!stealth::is_readable_memory(pd, config::kPropDescFlagsOffset + 2u)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    const auto fl = *reinterpret_cast<const std::uint16_t*>(
        reinterpret_cast<std::uintptr_t>(pd) + config::kPropDescFlagsOffset);
    g_lua.lua_pushboolean(L, (fl & config::kPropDescScriptableBit) != 0u ? 1 : 0);
    return 1;
}

int unc_prop_set_scriptable(void* L) {
    void* inst = nullptr;
    void* cd = nullptr;
    std::string prop = read_lua_str(L, 2);
    if (prop.empty() || !resolve_inst_class_desc(L, 1, inst, cd)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    void* pd = g_lua.find_prop_desc(cd, prop.c_str());
    if (!stealth::is_readable_memory(pd, config::kPropDescFlagsOffset + 2u)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    auto* fl = reinterpret_cast<std::uint16_t*>(
        reinterpret_cast<std::uintptr_t>(pd) + config::kPropDescFlagsOffset);
    const bool prev = (*fl & config::kPropDescScriptableBit) != 0u;
    const bool enable = read_lua_bool(L, 3);
    if (enable) *fl = static_cast<std::uint16_t>(*fl | config::kPropDescScriptableBit);
    else *fl = static_cast<std::uint16_t>(*fl & ~config::kPropDescScriptableBit);
    g_lua.lua_pushboolean(L, prev ? 1 : 0);
    return 1;
}

int unc_prop_list_names(void* L) {
    void* inst = nullptr;
    void* cd = nullptr;
    const bool want_scriptable = (g_lua.lua_gettop(L) < 2) || read_lua_bool(L, 2);
    g_lua.lua_createtable(L, 0, 32);
    if (!resolve_inst_class_desc(L, 1, inst, cd)) return 1;
    const auto map_addr = reinterpret_cast<std::uintptr_t>(cd) + config::kClassDescPropMapOffset;
    if (!stealth::is_readable_memory(reinterpret_cast<const void*>(map_addr), 0x20)) return 1;
    const auto count = *reinterpret_cast<const std::uint32_t*>(map_addr + 0x00);
    const auto buckets = *reinterpret_cast<const std::uintptr_t*>(map_addr + 0x10);
    const auto mask = *reinterpret_cast<const std::uint32_t*>(map_addr + 0x18);
    if (count == 0u || !buckets || mask == 0u || mask > 8192u) return 1;
    if (!stealth::is_readable_memory(reinterpret_cast<const void*>(buckets), 16)) return 1;

    int out_idx = 1;
    for (std::uint32_t i = 0; i <= mask; ++i) {
        const std::uintptr_t b = buckets + static_cast<std::uintptr_t>(i) * 16u;
        if (!stealth::is_readable_memory(reinterpret_cast<const void*>(b), 16)) break;
        const auto state = *reinterpret_cast<const std::uint32_t*>(b + 0x08);
        if (state != 0u) continue;
        void* pd = *reinterpret_cast<void* const*>(b + 0x00);
        if (!stealth::is_readable_memory(pd, config::kPropDescFlagsOffset + 2u)) continue;
        const auto fl = *reinterpret_cast<const std::uint16_t*>(
            reinterpret_cast<std::uintptr_t>(pd) + config::kPropDescFlagsOffset);
        const bool is_s = (fl & config::kPropDescScriptableBit) != 0u;
        if (is_s != want_scriptable) continue;
        std::string name = read_prop_desc_name(cd, pd);
        if (name.empty()) continue;
        g_lua.lua_pushnumber(L, static_cast<double>(out_idx++));
        g_lua.lua_pushlstring(L, name.data(), name.size());
        g_lua.lua_settable(L, -3);
    }
    return 1;
}

int unc_set_raw_mm(void* L) {
    if (g_lua.lua_gettop(L) < 3) return 0;
    void* tv = g_lua.lua_index2addr(L, 1);
    std::string mm = read_lua_str(L, 2);
    if (mm.empty() || !stealth::is_readable_memory(tv, 16)) return 0;
    const int tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c);
    void* mt = nullptr;
    if (tt == kLuaTTable) {
        void* t = *reinterpret_cast<void**>(tv);
        if (stealth::is_readable_memory(t, 0x30))
            mt = *reinterpret_cast<void* const*>(reinterpret_cast<std::uintptr_t>(t) + config::kTableMetatableOffset);
    } else if (tt == 8) {
        void* ud = *reinterpret_cast<void**>(tv);
        if (stealth::is_readable_memory(ud, 0x18))
            mt = *reinterpret_cast<void* const*>(reinterpret_cast<std::uintptr_t>(ud) + config::kUdataMetatableOffset);
    }
    if (!stealth::is_readable_memory(mt, 0x30)) return 0;
    const auto mt_addr = reinterpret_cast<std::uintptr_t>(mt);
    auto* fl = reinterpret_cast<std::uint8_t*>(mt_addr + config::kTableReadOnlyOffset);
    const std::uint8_t prev = *fl;
    *fl = static_cast<std::uint8_t>(prev & ~0x03u);
    *reinterpret_cast<std::uint8_t*>(mt_addr + 0x06u) = 0u;
    push_raw_gcobj(L, kLuaTTable, mt);
    g_lua.lua_pushvalue(L, 3);
    g_lua.lua_setfield(L, -2, mm.c_str());
    g_lua.lua_settop(L, -2);
    *fl = static_cast<std::uint8_t>(prev & ~0x02u);
    return 0;
}

int unc_debug_getproto(void* L) {
    void* cl = get_closure_ptr(L, 1);
    bool ok = false;
    double idx_d = read_lua_number(L, 2, &ok);
    const bool activated = (g_lua.lua_gettop(L) >= 3) && read_lua_bool(L, 3);
    if (!cl || !ok || idx_d < 1.0 ||
        *reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(cl) + config::kClosureIsCOffset) != 0u) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    void* proto = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(cl) + config::kLClosureProtoOffset);
    void* envt = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(cl) + config::kLClosureEnvOffset);
    if (!stealth::is_readable_memory(proto, 0xd0)) { g_lua.lua_pushnil(L); return 1; }
    const auto p_addr = reinterpret_cast<std::uintptr_t>(proto);
    const std::int32_t sizep = *reinterpret_cast<const std::int32_t*>(p_addr + config::kProtoSizePOffset);
    const auto parr = *reinterpret_cast<const std::uintptr_t*>(p_addr + config::kProtoPOffset);
    const auto idx = static_cast<std::int32_t>(idx_d) - 1;
    if (idx < 0 || idx >= sizep || !parr) { g_lua.lua_pushnil(L); return 1; }
    void* cp = *reinterpret_cast<void* const*>(parr + static_cast<std::uintptr_t>(idx) * sizeof(void*));
    if (!stealth::is_readable_memory(cp, 0xd0)) { g_lua.lua_pushnil(L); return 1; }
    if ((*reinterpret_cast<const std::uint8_t*>(L) & 4u) != 0u) {
        g_lua.luaC_barrierf(L, L, reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(L) + 8u));
    }
    void* wrap = g_lua.luaF_newLclosure(L, 0, envt, cp);
    if (activated) {
        g_lua.lua_createtable(L, 1, 0);
        g_lua.lua_pushnumber(L, 1.0);
        const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
        auto top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
        *reinterpret_cast<void**>(top_ptr) = wrap;
        *reinterpret_cast<std::uint32_t*>(top_ptr + 8u) = 0u;
        *reinterpret_cast<std::int32_t*>(top_ptr + 12u) = kLuaTFunction;
        *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset) = top_ptr + 16u;
        g_lua.lua_settable(L, -3);
        return 1;
    }
    const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
    const auto stack_last = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateStackLastOffset);
    auto top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
    if (stack_last - top_ptr <= 16u) {
        g_lua.luaD_growstack(L, 1);
        top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
    }
    *reinterpret_cast<void**>(top_ptr) = wrap;
    *reinterpret_cast<std::uint32_t*>(top_ptr + 8u) = 0u;
    *reinterpret_cast<std::int32_t*>(top_ptr + 12u) = kLuaTFunction;
    *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset) = top_ptr + 16u;
    return 1;
}

int unc_debug_getupvalues(void* L) {
    void* cl = get_closure_ptr(L, 1);
    g_lua.lua_createtable(L, 0, 0);
    if (!cl) return 1;
    const auto cl_addr = reinterpret_cast<std::uintptr_t>(cl);
    const bool is_c = (*reinterpret_cast<const std::uint8_t*>(cl_addr + config::kClosureIsCOffset) != 0u);
    const int nup = static_cast<int>(*reinterpret_cast<const std::uint8_t*>(cl_addr + config::kClosureNupvaluesOffset));
    const std::uintptr_t base_arr = cl_addr + (is_c ? config::kCClosureUpvalsOffset : config::kLClosureUprefsOffset);
    for (int i = 0; i < nup; ++i) {
        const void* tv = reinterpret_cast<const void*>(base_arr + static_cast<std::uintptr_t>(i) * 16u);
        if (!stealth::is_readable_memory(tv, 16)) break;
        const int tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c);
        if (tt == kLuaTNil || tt == 10) continue;
        g_lua.lua_pushnumber(L, static_cast<double>(i + 1));
        if (push_tvalue_copy(L, tv)) g_lua.lua_settable(L, -3);
        else g_lua.lua_settop(L, -2);
    }
    return 1;
}

int unc_debug_getupvalue(void* L) {
    void* cl = get_closure_ptr(L, 1);
    bool ok = false;
    double idx_d = read_lua_number(L, 2, &ok);
    if (!cl || !ok || idx_d < 1.0) { g_lua.lua_pushnil(L); return 1; }
    const auto cl_addr = reinterpret_cast<std::uintptr_t>(cl);
    const bool is_c = (*reinterpret_cast<const std::uint8_t*>(cl_addr + config::kClosureIsCOffset) != 0u);
    const int nup = static_cast<int>(*reinterpret_cast<const std::uint8_t*>(cl_addr + config::kClosureNupvaluesOffset));
    const int idx = static_cast<int>(idx_d) - 1;
    if (idx < 0 || idx >= nup) { g_lua.lua_pushnil(L); return 1; }
    const void* tv = reinterpret_cast<const void*>(
        cl_addr + (is_c ? config::kCClosureUpvalsOffset : config::kLClosureUprefsOffset) + static_cast<std::uintptr_t>(idx) * 16u);
    if (!push_tvalue_copy(L, tv)) g_lua.lua_pushnil(L);
    return 1;
}

int unc_debug_getstack(void* L) {
    bool ok_lvl = false;
    const double lvl_d = read_lua_number(L, 1, &ok_lvl);
    const int lvl = ok_lvl ? static_cast<int>(lvl_d) : 1;
    if (lvl < 0 || !L || !g_lua.valid || !stealth::is_readable_memory(L, 0x80)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
    const auto ci_cur = *reinterpret_cast<std::uintptr_t*>(L_addr + 0x38);
    const auto base_ci = *reinterpret_cast<std::uintptr_t*>(L_addr + 0x70);
    const std::uintptr_t target_ci = ci_cur - static_cast<std::uintptr_t>(lvl) * config::kCallInfoSize;
    if (target_ci <= base_ci || target_ci > ci_cur || !stealth::is_readable_memory(reinterpret_cast<const void*>(target_ci), config::kCallInfoSize)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    const auto f_base = *reinterpret_cast<std::uintptr_t*>(target_ci + config::kCallInfoBaseOffset);
    const auto f_top = (target_ci == ci_cur)
                           ? *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset)
                           : *reinterpret_cast<std::uintptr_t*>(target_ci + config::kCallInfoTopOffset);
    if (!f_base || f_top < f_base || !stealth::is_readable_memory(reinterpret_cast<const void*>(f_base), 16)) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    const int nslots = static_cast<int>(std::min<std::uintptr_t>(256u, (f_top - f_base) / 16u));
    if (g_lua.lua_gettop(L) >= 2 && g_lua.lua_type(L, 2) == kLuaTNumber) {
        bool ok_idx = false;
        const int idx = static_cast<int>(read_lua_number(L, 2, &ok_idx));
        if (!ok_idx || idx < 1 || idx > nslots) {
            g_lua.lua_pushnil(L);
            return 1;
        }
        const void* tv = reinterpret_cast<const void*>(f_base + static_cast<std::uintptr_t>(idx - 1) * 16u);
        if (!push_tvalue_copy(L, tv)) g_lua.lua_pushnil(L);
        return 1;
    }
    g_lua.lua_createtable(L, nslots, 0);
    for (int i = 0; i < nslots; ++i) {
        const void* tv = reinterpret_cast<const void*>(f_base + static_cast<std::uintptr_t>(i) * 16u);
        const int tt = stealth::is_readable_memory(tv, 16)
                           ? *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c)
                           : kLuaTNil;
        if (tt == kLuaTNil) continue;
        g_lua.lua_pushnumber(L, static_cast<double>(i + 1));
        if (push_tvalue_copy(L, tv)) g_lua.lua_settable(L, -3);
        else g_lua.lua_settop(L, -2);
    }
    return 1;
}

int unc_debug_setstack(void* L) {
    bool ok_lvl = false, ok_idx = false;
    const int lvl = static_cast<int>(read_lua_number(L, 1, &ok_lvl));
    const int idx = static_cast<int>(read_lua_number(L, 2, &ok_idx));
    void* val_tv = g_lua.lua_index2addr(L, 3);
    if (!ok_lvl || !ok_idx || lvl < 0 || idx < 1 || !L || !g_lua.valid ||
        !stealth::is_readable_memory(L, 0x80) || !stealth::is_readable_memory(val_tv, 16)) {
        return 0;
    }
    const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
    const auto ci_cur = *reinterpret_cast<std::uintptr_t*>(L_addr + 0x38);
    const auto base_ci = *reinterpret_cast<std::uintptr_t*>(L_addr + 0x70);
    const std::uintptr_t target_ci = ci_cur - static_cast<std::uintptr_t>(lvl) * config::kCallInfoSize;
    if (target_ci <= base_ci || target_ci > ci_cur || !stealth::is_readable_memory(reinterpret_cast<const void*>(target_ci), config::kCallInfoSize)) {
        return 0;
    }
    const auto f_base = *reinterpret_cast<std::uintptr_t*>(target_ci + config::kCallInfoBaseOffset);
    const auto f_top = *reinterpret_cast<std::uintptr_t*>(target_ci + config::kCallInfoTopOffset);
    if (!f_base || f_top < f_base) return 0;
    const int nslots = static_cast<int>(std::min<std::uintptr_t>(256u, (f_top - f_base) / 16u));
    if (idx > nslots) return 0;
    void* dst_tv = reinterpret_cast<void*>(f_base + static_cast<std::uintptr_t>(idx - 1) * 16u);
    if (stealth::is_readable_memory(dst_tv, 16)) {
        std::memcpy(dst_tv, val_tv, 16u);
    }
    return 0;
}

int unc_debug_setupvalue(void* L) {
    void* cl = get_closure_ptr(L, 1);
    bool ok = false;
    double idx_d = read_lua_number(L, 2, &ok);
    void* val_tv = g_lua.lua_index2addr(L, 3);
    if (!cl || !ok || idx_d < 1.0 || !stealth::is_readable_memory(val_tv, 16)) return 0;
    const auto cl_addr = reinterpret_cast<std::uintptr_t>(cl);
    const bool is_c = (*reinterpret_cast<const std::uint8_t*>(cl_addr + config::kClosureIsCOffset) != 0u);
    const int nup = static_cast<int>(*reinterpret_cast<const std::uint8_t*>(cl_addr + config::kClosureNupvaluesOffset));
    const int idx = static_cast<int>(idx_d) - 1;
    if (idx < 0 || idx >= nup) return 0;
    void* dst_tv = reinterpret_cast<void*>(
        cl_addr + (is_c ? config::kCClosureUpvalsOffset : config::kLClosureUprefsOffset) + static_cast<std::uintptr_t>(idx) * 16u);
    if (stealth::is_readable_memory(dst_tv, 16)) {
        const int cur_tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(dst_tv) + 0x0c);
        if (cur_tt != 10) std::memcpy(dst_tv, val_tv, 16u);
    }
    return 0;
}

struct HookedClosureSnapshot {
    std::uintptr_t target_addr = 0;
    bool is_c = false;
    std::uint8_t nup = 0;
    std::uint8_t stacksize = 0;
    std::uint8_t preload = 0;
    std::uintptr_t fn_or_env = 0;
    std::uintptr_t cont_or_proto = 0;
    std::array<std::array<std::uint8_t, 16>, 16> inline_vals{};
};
std::mutex g_hookfn_mu;
std::vector<HookedClosureSnapshot> g_hookfn_snapshots;
std::atomic<std::uint64_t> g_hookfn_seq{1};

int unc_hookfunction_c_trampoline(void* L) {
    const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
    void* ci = *reinterpret_cast<void**>(L_addr + 0x38);
    if (!stealth::is_readable_memory(ci, 0x20)) return 0;
    void* func_tv = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(ci) + 0x08);
    if (!stealth::is_readable_memory(func_tv, 16)) return 0;
    void* target_cl = *reinterpret_cast<void**>(func_tv);
    const std::string key = std::to_string(reinterpret_cast<std::uintptr_t>(target_cl));

    const int argc = g_lua.lua_gettop(L);
    g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_HOOK_DISPATCH");
    if (g_lua.lua_type(L, -1) != kLuaTTable) {
        g_lua.lua_settop(L, -2);
        return 0;
    }
    g_lua.lua_getfield(L, -1, key.c_str());
    g_lua.lua_remove(L, -2);
    if (g_lua.lua_type(L, -1) != kLuaTFunction) {
        g_lua.lua_settop(L, -2);
        return 0;
    }
    if (argc > 0) g_lua.lua_insert(L, 1);
    void* entry_nc = *reinterpret_cast<void* const*>(L_addr + config::kLuaStateNamecallOffset);
    struct HookNcGuard {
        bool pushed = false;
        ~HookNcGuard() { if (pushed && !g_nc_stack.empty()) g_nc_stack.pop_back(); }
    } nc_guard;
    if (entry_nc) {
        g_nc_stack.emplace_back(L, entry_nc);
        nc_guard.pushed = true;
    }
    if (safe_lua_pcall(L, argc, -1) != 0) {
        if (g_lua.lua_error) {
            g_lua.lua_error(L);
            return 0;
        }
        std::string err = read_lua_str(L, -1);
        if (g_broker) g_broker->log("ERR", "hookfunction: " + err);
        g_lua.lua_settop(L, 0);
        return 0;
    }
    return g_lua.lua_gettop(L);
}

bool snapshot_and_push_clone(void* L, void* target_cl, HookedClosureSnapshot& snap) {
    const auto addr = reinterpret_cast<std::uintptr_t>(target_cl);
    snap.target_addr = addr;
    snap.is_c = (*reinterpret_cast<const std::uint8_t*>(addr + config::kClosureIsCOffset) != 0u);
    snap.nup = *reinterpret_cast<const std::uint8_t*>(addr + config::kClosureNupvaluesOffset);
    if (snap.is_c) {
        snap.fn_or_env = *reinterpret_cast<const std::uintptr_t*>(addr + config::kCClosureFuncOffset);
        snap.cont_or_proto = *reinterpret_cast<const std::uintptr_t*>(addr + config::kCClosureContOffset);
        const std::uint8_t copy_n = std::min<std::uint8_t>(snap.nup, 16u);
        for (std::uint8_t i = 0; i < copy_n; ++i) {
            std::memcpy(snap.inline_vals[i].data(),
                        reinterpret_cast<const void*>(addr + config::kCClosureUpvalsOffset + static_cast<std::uintptr_t>(i) * 16u),
                        16u);
        }
        for (std::uint8_t i = 0; i < copy_n; ++i) {
            if (!push_tvalue_copy(L, snap.inline_vals[i].data())) g_lua.lua_pushnil(L);
        }
        g_lua.lua_pushcclosurek(L, reinterpret_cast<LuaCFunction>(snap.fn_or_env), "ephs.orig",
                                copy_n, reinterpret_cast<void*>(snap.cont_or_proto));
        return true;
    }
    snap.preload = *reinterpret_cast<const std::uint8_t*>(addr + 0x04);
    snap.stacksize = *reinterpret_cast<const std::uint8_t*>(addr + 0x05);
    snap.fn_or_env = *reinterpret_cast<const std::uintptr_t*>(addr + config::kLClosureEnvOffset);
    snap.cont_or_proto = *reinterpret_cast<const std::uintptr_t*>(addr + config::kLClosureProtoOffset);
    const std::uint8_t copy_n = std::min<std::uint8_t>(snap.nup, 16u);
    for (std::uint8_t i = 0; i < copy_n; ++i) {
        std::memcpy(snap.inline_vals[i].data(),
                    reinterpret_cast<const void*>(addr + config::kLClosureUprefsOffset + static_cast<std::uintptr_t>(i) * 16u),
                    16u);
    }
    if ((*reinterpret_cast<const std::uint8_t*>(L) & 4u) != 0u) {
        g_lua.luaC_barrierf(L, L, reinterpret_cast<void*>(reinterpret_cast<std::uintptr_t>(L) + 8u));
    }
    void* clone_cl = g_lua.luaF_newLclosure(L, snap.nup, reinterpret_cast<void*>(snap.fn_or_env),
                                            reinterpret_cast<void*>(snap.cont_or_proto));
    const auto c_addr = reinterpret_cast<std::uintptr_t>(clone_cl);
    *reinterpret_cast<std::uint8_t*>(c_addr + 0x04) = snap.preload;
    *reinterpret_cast<std::uint8_t*>(c_addr + 0x05) = snap.stacksize;
    for (std::uint8_t i = 0; i < copy_n; ++i) {
        std::memcpy(reinterpret_cast<void*>(c_addr + config::kLClosureUprefsOffset + static_cast<std::uintptr_t>(i) * 16u),
                    snap.inline_vals[i].data(), 16u);
    }
    const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
    const auto stack_last = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateStackLastOffset);
    auto top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
    if (stack_last - top_ptr <= 16u) {
        g_lua.luaD_growstack(L, 1);
        top_ptr = *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset);
    }
    *reinterpret_cast<void**>(top_ptr) = clone_cl;
    *reinterpret_cast<std::uint32_t*>(top_ptr + 8u) = 0u;
    *reinterpret_cast<std::int32_t*>(top_ptr + 12u) = kLuaTFunction;
    *reinterpret_cast<std::uintptr_t*>(L_addr + config::kLuaStateTopOffset) = top_ptr + 16u;
    return true;
}

int unc_clonefunction(void* L) {
    void* cl = get_closure_ptr(L, 1);
    if (!cl) {
        g_lua.lua_pushnil(L);
        return 1;
    }
    HookedClosureSnapshot snap{};
    snapshot_and_push_clone(L, cl, snap);
    return 1;
}

int unc_hookfunction(void* L) {
    void* target_cl = get_closure_ptr(L, 1);
    void* hook_cl = get_closure_ptr(L, 2);
    if (!target_cl || !hook_cl) {
        g_lua.lua_pushnil(L);
        return 1;
    }

    HookedClosureSnapshot snap{};
    snapshot_and_push_clone(L, target_cl, snap); // pushes original clone at top (-1)
    {
        std::lock_guard<std::mutex> lk(g_hookfn_mu);
        bool exists = false;
        for (const auto& s : g_hookfn_snapshots) {
            if (s.target_addr == snap.target_addr) { exists = true; break; }
        }
        if (!exists) g_hookfn_snapshots.push_back(snap);
    }

    const auto t_addr = reinterpret_cast<std::uintptr_t>(target_cl);
    const auto h_addr = reinterpret_cast<std::uintptr_t>(hook_cl);
    const bool t_c = (*reinterpret_cast<const std::uint8_t*>(t_addr + config::kClosureIsCOffset) != 0u);
    const bool h_c = (*reinterpret_cast<const std::uint8_t*>(h_addr + config::kClosureIsCOffset) != 0u);
    const std::uint8_t t_nup = *reinterpret_cast<const std::uint8_t*>(t_addr + config::kClosureNupvaluesOffset);
    const std::uint8_t h_nup = *reinterpret_cast<const std::uint8_t*>(h_addr + config::kClosureNupvaluesOffset);

    if (t_c && h_c && h_nup <= t_nup) {
        *reinterpret_cast<std::uintptr_t*>(t_addr + config::kCClosureFuncOffset) =
            *reinterpret_cast<const std::uintptr_t*>(h_addr + config::kCClosureFuncOffset);
        *reinterpret_cast<std::uintptr_t*>(t_addr + config::kCClosureContOffset) =
            *reinterpret_cast<const std::uintptr_t*>(h_addr + config::kCClosureContOffset);
        *reinterpret_cast<std::uint8_t*>(t_addr + config::kClosureNupvaluesOffset) = h_nup;
        for (std::uint8_t i = 0; i < h_nup; ++i) {
            std::memcpy(reinterpret_cast<void*>(t_addr + config::kCClosureUpvalsOffset + static_cast<std::uintptr_t>(i) * 16u),
                        reinterpret_cast<const void*>(h_addr + config::kCClosureUpvalsOffset + static_cast<std::uintptr_t>(i) * 16u),
                        16u);
        }
    } else if (!t_c && !h_c && h_nup <= t_nup) {
        *reinterpret_cast<std::uint8_t*>(t_addr + 0x04) = *reinterpret_cast<const std::uint8_t*>(h_addr + 0x04);
        *reinterpret_cast<std::uint8_t*>(t_addr + 0x05) = *reinterpret_cast<const std::uint8_t*>(h_addr + 0x05);
        *reinterpret_cast<std::uintptr_t*>(t_addr + config::kLClosureEnvOffset) =
            *reinterpret_cast<const std::uintptr_t*>(h_addr + config::kLClosureEnvOffset);
        *reinterpret_cast<std::uintptr_t*>(t_addr + config::kLClosureProtoOffset) =
            *reinterpret_cast<const std::uintptr_t*>(h_addr + config::kLClosureProtoOffset);
        *reinterpret_cast<std::uint8_t*>(t_addr + config::kClosureNupvaluesOffset) = h_nup;
        for (std::uint8_t i = 0; i < h_nup; ++i) {
            std::memcpy(reinterpret_cast<void*>(t_addr + config::kLClosureUprefsOffset + static_cast<std::uintptr_t>(i) * 16u),
                        reinterpret_cast<const void*>(h_addr + config::kLClosureUprefsOffset + static_cast<std::uintptr_t>(i) * 16u),
                        16u);
        }
    } else if (t_c) {
        g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_HOOK_DISPATCH");
        if (g_lua.lua_type(L, -1) != kLuaTTable) {
            g_lua.lua_settop(L, -2);
            g_lua.lua_createtable(L, 0, 8);
            g_lua.lua_pushvalue(L, -1);
            g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_HOOK_DISPATCH");
        }
        const std::string key = std::to_string(t_addr);
        g_lua.lua_pushvalue(L, 2);
        g_lua.lua_setfield(L, -2, key.c_str());
        g_lua.lua_settop(L, -2);

        *reinterpret_cast<std::uintptr_t*>(t_addr + config::kCClosureFuncOffset) =
            reinterpret_cast<std::uintptr_t>(&unc_hookfunction_c_trampoline);
        *reinterpret_cast<std::uintptr_t*>(t_addr + config::kCClosureContOffset) =
            reinterpret_cast<std::uintptr_t>(&unc_newcclosure_cont);
        *reinterpret_cast<std::uint8_t*>(t_addr + config::kClosureNupvaluesOffset) = 0u;
    } else {
        const std::uint64_t seq = g_hookfn_seq.fetch_add(1, std::memory_order_relaxed);
        const std::string slot_key = "__ephs_hf_" + std::to_string(seq);
        g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_GENV");
        if (g_lua.lua_type(L, -1) == kLuaTTable) {
            g_lua.lua_pushvalue(L, 2);
            g_lua.lua_setfield(L, -2, slot_key.c_str());
        }
        g_lua.lua_settop(L, -2);

        const std::string stub_src = "return " + slot_key + "(...)";
        if (compile_and_load_into_genv(L, "@ephs.hookstub", stub_src) == 0) {
            void* stub_cl = get_closure_ptr(L, -1);
            if (stub_cl) {
                const auto s_addr = reinterpret_cast<std::uintptr_t>(stub_cl);
                *reinterpret_cast<std::uint8_t*>(t_addr + 0x05) = *reinterpret_cast<const std::uint8_t*>(s_addr + 0x05);
                *reinterpret_cast<std::uintptr_t*>(t_addr + config::kLClosureEnvOffset) =
                    *reinterpret_cast<const std::uintptr_t*>(s_addr + config::kLClosureEnvOffset);
                *reinterpret_cast<std::uintptr_t*>(t_addr + config::kLClosureProtoOffset) =
                    *reinterpret_cast<const std::uintptr_t*>(s_addr + config::kLClosureProtoOffset);
                *reinterpret_cast<std::uint8_t*>(t_addr + config::kClosureNupvaluesOffset) = 0u;
            }
            g_lua.lua_settop(L, -2);
        }
    }
    return 1; // original clone remains on top
}

int unc_restorefunction(void* L) {
    void* target_cl = get_closure_ptr(L, 1);
    if (!target_cl) return 0;
    const auto t_addr = reinterpret_cast<std::uintptr_t>(target_cl);
    HookedClosureSnapshot snap{};
    bool found = false;
    {
        std::lock_guard<std::mutex> lk(g_hookfn_mu);
        for (auto it = g_hookfn_snapshots.begin(); it != g_hookfn_snapshots.end(); ++it) {
            if (it->target_addr == t_addr) {
                snap = *it;
                g_hookfn_snapshots.erase(it);
                found = true;
                break;
            }
        }
    }
    if (!found) return 0;
    *reinterpret_cast<std::uint8_t*>(t_addr + config::kClosureNupvaluesOffset) = snap.nup;
    if (snap.is_c) {
        *reinterpret_cast<std::uintptr_t*>(t_addr + config::kCClosureFuncOffset) = snap.fn_or_env;
        *reinterpret_cast<std::uintptr_t*>(t_addr + config::kCClosureContOffset) = snap.cont_or_proto;
        const std::uint8_t copy_n = std::min<std::uint8_t>(snap.nup, 16u);
        for (std::uint8_t i = 0; i < copy_n; ++i) {
            std::memcpy(reinterpret_cast<void*>(t_addr + config::kCClosureUpvalsOffset + static_cast<std::uintptr_t>(i) * 16u),
                        snap.inline_vals[i].data(), 16u);
        }
    } else {
        *reinterpret_cast<std::uint8_t*>(t_addr + 0x04) = snap.preload;
        *reinterpret_cast<std::uint8_t*>(t_addr + 0x05) = snap.stacksize;
        *reinterpret_cast<std::uintptr_t*>(t_addr + config::kLClosureEnvOffset) = snap.fn_or_env;
        *reinterpret_cast<std::uintptr_t*>(t_addr + config::kLClosureProtoOffset) = snap.cont_or_proto;
        const std::uint8_t copy_n = std::min<std::uint8_t>(snap.nup, 16u);
        for (std::uint8_t i = 0; i < copy_n; ++i) {
            std::memcpy(reinterpret_cast<void*>(t_addr + config::kLClosureUprefsOffset + static_cast<std::uintptr_t>(i) * 16u),
                        snap.inline_vals[i].data(), 16u);
        }
    }
    return 0;
}

int unc_isfunctionhooked(void* L) {
    void* target_cl = get_closure_ptr(L, 1);
    bool hooked = false;
    if (target_cl) {
        const auto t_addr = reinterpret_cast<std::uintptr_t>(target_cl);
        std::lock_guard<std::mutex> lk(g_hookfn_mu);
        for (const auto& s : g_hookfn_snapshots) {
            if (s.target_addr == t_addr) { hooked = true; break; }
        }
    }
    g_lua.lua_pushboolean(L, hooked ? 1 : 0);
    return 1;
}

int unc_ws_connect_native(void* L) {
    std::string url = read_lua_str(L, 1);
    std::string err;
    const std::uint64_t id = android::ws_connect(url, &err);
    if (id == 0) {
        g_lua.lua_pushnil(L);
        g_lua.lua_pushlstring(L, err.data(), err.size());
        return 2;
    }
    g_lua.lua_pushnumber(L, static_cast<double>(id));
    return 1;
}

int unc_ws_send_native(void* L) {
    bool ok = false;
    double id_d = read_lua_number(L, 1, &ok);
    std::string msg = read_lua_str(L, 2);
    bool sent = ok && id_d > 0.0 && android::ws_send(static_cast<std::uint64_t>(id_d), msg, false);
    g_lua.lua_pushboolean(L, sent ? 1 : 0);
    return 1;
}

int unc_ws_poll_native(void* L) {
    bool ok = false;
    double id_d = read_lua_number(L, 1, &ok);
    if (!ok || id_d <= 0.0) {
        g_lua.lua_createtable(L, 0, 0);
        g_lua.lua_pushboolean(L, 1);
        return 2;
    }
    std::vector<std::string> msgs;
    bool closed = false;
    android::ws_poll(static_cast<std::uint64_t>(id_d), msgs, closed);
    g_lua.lua_createtable(L, static_cast<int>(msgs.size()), 0);
    for (std::size_t i = 0; i < msgs.size(); ++i) {
        g_lua.lua_pushnumber(L, static_cast<double>(i + 1));
        g_lua.lua_pushlstring(L, msgs[i].data(), msgs[i].size());
        g_lua.lua_settable(L, -3);
    }
    g_lua.lua_pushboolean(L, closed ? 1 : 0);
    return 2;
}

int unc_ws_close_native(void* L) {
    bool ok = false;
    double id_d = read_lua_number(L, 1, &ok);
    if (ok && id_d > 0.0) android::ws_close(static_cast<std::uint64_t>(id_d));
    return 0;
}

int unc_isrenderobj(void* L) {
    bool is_ro = false;
    if (g_broker && g_lua.lua_type(L, 1) == kLuaTTable) {
        g_lua.lua_getfield(L, 1, "__id");
        bool ok = false;
        double id_d = read_lua_number(L, -1, &ok);
        g_lua.lua_settop(L, -2);
        if (ok && id_d > 0.0) {
            is_ro = g_broker->drawings().exists(static_cast<std::uint64_t>(id_d));
        }
    }
    g_lua.lua_pushboolean(L, is_ro ? 1 : 0);
    return 1;
}

void set_genv_field(void* L, const char* name) {
    g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_GENV");
    if (g_lua.lua_type(L, -1) == kLuaTTable) {
        g_lua.lua_pushvalue(L, -2);
        g_lua.lua_setfield(L, -2, name);
    }
    g_lua.lua_settop(L, -3);
}

void register_genv_fn(void* L, const char* name, LuaCFunction fn) {
    g_lua.lua_pushcclosurek(L, fn, name, 0, nullptr);
    set_genv_field(L, name);
}


namespace {
struct FastVmHooks {
    void* global = nullptr;
    void* game_ud = nullptr;
    std::uintptr_t game_p10 = 0;
    std::uintptr_t game_p18 = 0;
    void* nc_cl = nullptr;
    LuaCFunction nc_fn = nullptr;
    void* idx_cl = nullptr;
    LuaCFunction idx_fn = nullptr;
    void* newidx_cl = nullptr;
    LuaCFunction newidx_fn = nullptr;
    void* sig_idx_cl = nullptr;
    LuaCFunction sig_idx_fn = nullptr;
};
LuaCFunction g_orig_sig_idx_fn = nullptr;
constexpr std::size_t kMaxFastVmSlots = 8u;
FastVmHooks g_vm_hooks[kMaxFastVmSlots]{};
LuaCFunction g_orig_game_nc_fn = nullptr;
LuaCFunction g_orig_game_idx_fn = nullptr;
LuaCFunction g_orig_game_newidx_fn = nullptr;
std::mutex g_http_diag_mu;
std::string g_last_http_diag = "none";

inline FastVmHooks* find_vm_hooks(void* L) noexcept {
    if (!L) return nullptr;
    void* global = *reinterpret_cast<void* const*>(reinterpret_cast<std::uintptr_t>(L) + config::kLuaStateGlobalOffset);
    for (auto& slot : g_vm_hooks) {
        if (slot.global == global) return &slot;
    }
    return nullptr;
}

inline FastVmHooks* get_or_alloc_vm_hooks(void* L) noexcept {
    if (!L) return nullptr;
    void* global = *reinterpret_cast<void* const*>(reinterpret_cast<std::uintptr_t>(L) + config::kLuaStateGlobalOffset);
    for (auto& slot : g_vm_hooks) {
        if (slot.global == global) return &slot;
    }
    for (auto& slot : g_vm_hooks) {
        if (slot.global == nullptr) {
            slot.global = global;
            return &slot;
        }
    }
    g_vm_hooks[0] = FastVmHooks{};
    g_vm_hooks[0].global = global;
    return &g_vm_hooks[0];
}

inline int call_orig_cclosure_fast(void* L, LuaCFunction fn, void* orig_cl) {
    if (!fn) return 0;
    if (orig_cl) {
        void* ci = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(L) + 0x38);
        if (ci) {
            void** func_tv = *reinterpret_cast<void***>(
                reinterpret_cast<std::uintptr_t>(ci) + config::kCallInfoFuncOffset);
            if (func_tv) {
                void* saved_cl = *func_tv;
                *func_tv = orig_cl;
                const int rc = fn(L);
                ci = *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(L) + 0x38);
                if (ci) {
                    func_tv = *reinterpret_cast<void***>(
                        reinterpret_cast<std::uintptr_t>(ci) + config::kCallInfoFuncOffset);
                    if (func_tv && *func_tv == orig_cl) {
                        *func_tv = saved_cl;
                    }
                }
                return rc;
            }
        }
    }
    return fn(L);
}

inline bool is_same_game_ud(void* L, const char* caller_tag) {
    FastVmHooks* vm = find_vm_hooks(L);
    void* tv_self = g_lua.lua_index2addr(L, 1);
    if (!stealth::is_readable_memory(tv_self, 16)) {
        std::lock_guard<std::mutex> lk(g_http_diag_mu);
        g_last_http_diag = std::string(caller_tag) + ":unreadable_tv_self";
        return false;
    }
    const int self_tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv_self) + 0x0c);
    void* self_ud = *reinterpret_cast<void* const*>(tv_self);
    if (self_tt == 8 && self_ud && vm && vm->game_ud) {
        if (self_ud == vm->game_ud) return true;
        if (stealth::is_readable_memory(self_ud, 0x20)) {
            const auto s10 = *reinterpret_cast<const std::uintptr_t*>(reinterpret_cast<std::uintptr_t>(self_ud) + 0x10);
            const auto s18 = *reinterpret_cast<const std::uintptr_t*>(reinterpret_cast<std::uintptr_t>(self_ud) + 0x18);
            if ((vm->game_p10 != 0 && s10 == vm->game_p10) || (vm->game_p18 != 0 && s18 == vm->game_p18)) {
                return true;
            }
            std::lock_guard<std::mutex> lk(g_http_diag_mu);
            g_last_http_diag = std::string(caller_tag) + ":ud_mismatch self=" +
                               std::to_string(reinterpret_cast<std::uintptr_t>(self_ud)) +
                               " game=" + std::to_string(reinterpret_cast<std::uintptr_t>(vm->game_ud)) +
                               " s10=" + std::to_string(s10) + " g10=" + std::to_string(vm->game_p10) +
                               " s18=" + std::to_string(s18) + " g18=" + std::to_string(vm->game_p18);
            return false;
        }
    }
    std::lock_guard<std::mutex> lk(g_http_diag_mu);
    g_last_http_diag = std::string(caller_tag) + ":miss self_tt=" + std::to_string(self_tt) +
                       " vm=" + std::to_string(vm != nullptr ? 1 : 0) +
                       " game_ud=" + std::to_string(vm ? reinterpret_cast<std::uintptr_t>(vm->game_ud) : 0u);
    return false;
}

int call_lua_helper(void* L, const char* key, int nargs, int nresults) {
    g_lua.lua_getfield(L, kLuaRegistryIndex, key);
    if (g_lua.lua_type(L, -1) != kLuaTFunction) {
        {
            std::lock_guard<std::mutex> lk(g_http_diag_mu);
            g_last_http_diag = std::string("missing_helper:") + key + " tt=" + std::to_string(g_lua.lua_type(L, -1));
        }
        g_lua.lua_settop(L, -2);
        return -1;
    }
    if (nargs > 0) g_lua.lua_insert(L, -(nargs + 1));
    if (safe_lua_pcall(L, nargs, nresults) != 0) {
        g_lua.lua_error(L);
        return 0;
    }
    return nresults;
}

int unc_httpget_dispatch(void* L) {
    const int argc = g_lua.lua_gettop(L);
    return call_lua_helper(L, "_EPHS_HTTPGET_FN", argc, 1);
}

int unc_http_diag(void* L) {
    std::string s;
    {
        std::lock_guard<std::mutex> lk(g_http_diag_mu);
        s = g_last_http_diag;
    }
    g_lua.lua_pushlstring(L, s.data(), s.size());
    return 1;
}
}  // namespace

int unc_fast_game_namecall(void* L) {
    FastVmHooks* vm = find_vm_hooks(L);
    if (!is_executor_thread(L)) {
        return call_orig_cclosure_fast(L, vm && vm->nc_fn ? vm->nc_fn : g_orig_game_nc_fn, vm ? vm->nc_cl : nullptr);
    }
    const auto L_addr = reinterpret_cast<std::uintptr_t>(L);
    const void* ts = *reinterpret_cast<const void* const*>(L_addr + config::kLuaStateNamecallOffset);
    if (ts && stealth::is_readable_memory(ts, config::kTStringDataOffset + 1)) {
        const auto ts_addr = reinterpret_cast<std::uintptr_t>(ts);
        const std::uint32_t len = *reinterpret_cast<const std::uint32_t*>(ts_addr + config::kTStringLenOffset);
        const char* data = reinterpret_cast<const char*>(ts_addr + config::kTStringDataOffset);
        if (len > 0 && len < 64 && stealth::is_readable_range(data, len)) {
            std::string_view m(data, len);
            if (m == "HttpGet" || m == "HttpGetAsync") {
                if (is_same_game_ud(L, "nc")) {
                    const int argc = g_lua.lua_gettop(L);
                    return call_lua_helper(L, "_EPHS_HTTPGET_FN", argc, 1);
                }
            } else if (m == "BindToRenderStep" || m == "UnbindFromRenderStep") {
                const int argc = g_lua.lua_gettop(L);
                if (argc >= 2) {
                    g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_RENDERSTEP_CB");
                    if (g_lua.lua_type(L, -1) == kLuaTFunction) {
                        g_lua.lua_pushlstring(L, data, len);
                        g_lua.lua_pushvalue(L, 2);
                        if (argc >= 4) g_lua.lua_pushvalue(L, 4); else g_lua.lua_pushnil(L);
                        safe_lua_pcall(L, 3, 0);
                    } else {
                        g_lua.lua_settop(L, -2);
                    }
                }
            }
        }
    } else {
        std::lock_guard<std::mutex> lk(g_http_diag_mu);
        if (g_last_http_diag == "none") {
            g_last_http_diag = "nc:bad_ts ptr=" + std::to_string(reinterpret_cast<std::uintptr_t>(ts));
        }
    }
    return call_orig_cclosure_fast(L, vm && vm->nc_fn ? vm->nc_fn : g_orig_game_nc_fn, vm ? vm->nc_cl : nullptr);
}

int unc_fast_game_index(void* L) {
    FastVmHooks* vm = find_vm_hooks(L);
    if (!is_executor_thread(L)) {
        return call_orig_cclosure_fast(L, vm && vm->idx_fn ? vm->idx_fn : g_orig_game_idx_fn, vm ? vm->idx_cl : nullptr);
    }
    if (g_lua.lua_gettop(L) >= 2 && g_lua.lua_type(L, 2) == kLuaTString) {
        std::string k = read_lua_str(L, 2);
        if (k == "HttpGet" || k == "HttpGetAsync") {
            if (is_same_game_ud(L, "idx")) {
                g_lua.lua_pushcclosurek(L, &unc_httpget_dispatch, "HttpGet", 0, nullptr);
                return 1;
            }
        }
    }
    return call_orig_cclosure_fast(L, vm && vm->idx_fn ? vm->idx_fn : g_orig_game_idx_fn, vm ? vm->idx_cl : nullptr);
}

int unc_fast_game_newindex(void* L) {
    FastVmHooks* vm = find_vm_hooks(L);
    if (is_executor_thread(L) && g_lua.lua_gettop(L) >= 3 && g_lua.lua_type(L, 3) == kLuaTFunction) {
        g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_CB_TRACK");
        if (g_lua.lua_type(L, -1) == kLuaTFunction) {
            g_lua.lua_pushvalue(L, 1);
            g_lua.lua_pushvalue(L, 2);
            g_lua.lua_pushvalue(L, 3);
            safe_lua_pcall(L, 3, 0);
        } else {
            g_lua.lua_settop(L, -2);
        }
    }
    return call_orig_cclosure_fast(L, vm && vm->newidx_fn ? vm->newidx_fn : g_orig_game_newidx_fn, vm ? vm->newidx_cl : nullptr);
}

int unc_fast_sig_index(void* L) {
    FastVmHooks* vm = find_vm_hooks(L);
    if (is_executor_thread(L) && g_lua.lua_gettop(L) >= 2 && g_lua.lua_type(L, 2) == kLuaTString) {
        std::string k = read_lua_str(L, 2);
        if (k == "Connect" || k == "connect" || k == "Once") {
            g_lua.lua_getfield(L, kLuaRegistryIndex, k == "Once" ? "_EPHS_SIG_ONCE_FN" : "_EPHS_SIG_CONN_FN");
            if (g_lua.lua_type(L, -1) == kLuaTFunction) return 1;
            g_lua.lua_settop(L, -2);
        }
    }
    return call_orig_cclosure_fast(L, vm && vm->sig_idx_fn ? vm->sig_idx_fn : g_orig_sig_idx_fn, vm ? vm->sig_idx_cl : nullptr);
}

int unc_install_fast_hooks(void* L) {
    if (g_lua.lua_gettop(L) < 7) return 0;
    FastVmHooks* vm = get_or_alloc_vm_hooks(L);
    std::uintptr_t reg_tbl = 0;
    std::uint8_t reg_ro = 0;
    if (void* rtv = g_lua.lua_index2addr(L, kLuaRegistryIndex)) {
        if (stealth::is_readable_memory(rtv, 16) &&
            *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(rtv) + 0x0c) == kLuaTTable) {
            const auto tbl = *reinterpret_cast<const std::uintptr_t*>(rtv);
            if (stealth::is_readable_memory(reinterpret_cast<const void*>(tbl), config::kTableReadOnlyOffset + 1)) {
                auto* rp = reinterpret_cast<std::uint8_t*>(tbl + config::kTableReadOnlyOffset);
                reg_tbl = tbl;
                reg_ro = *rp;
                *rp = 0;
            }
        }
    }

    if (vm) {
        void* tv_g = g_lua.lua_index2addr(L, 1);
        if (stealth::is_readable_memory(tv_g, 16) &&
            *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv_g) + 0x0c) == 8) {
            void* ud = *reinterpret_cast<void**>(tv_g);
            vm->game_ud = ud;
            if (stealth::is_readable_memory(ud, 0x20)) {
                vm->game_p10 = *reinterpret_cast<const std::uintptr_t*>(reinterpret_cast<std::uintptr_t>(ud) + 0x10);
                vm->game_p18 = *reinterpret_cast<const std::uintptr_t*>(reinterpret_cast<std::uintptr_t>(ud) + 0x18);
            }
        }
    }

    g_lua.lua_pushvalue(L, 1); g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_GAME_PTR");
    g_lua.lua_pushvalue(L, 3); g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_HTTPGET_FN");
    g_lua.lua_pushvalue(L, 4); g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_RENDERSTEP_CB");
    g_lua.lua_pushvalue(L, 5); g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_CB_TRACK");
    g_lua.lua_pushvalue(L, 6); g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_SIG_CONN_FN");
    g_lua.lua_pushvalue(L, 7); g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_SIG_ONCE_FN");

    auto install_slot = [&](int obj_idx, const char* mm, const char* reg_orig,
                            LuaCFunction fast_fn, LuaCFunction& orig_global,
                            LuaCFunction& vm_fn_out, void*& vm_cl_out) {
        void* tv = g_lua.lua_index2addr(L, obj_idx);
        if (!stealth::is_readable_memory(tv, 16)) return;
        const int tt = *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c);
        if (tt != 8) return;
        void* ud = *reinterpret_cast<void**>(tv);
        if (!stealth::is_readable_memory(ud, 0x18)) return;
        void* mt = *reinterpret_cast<void* const*>(reinterpret_cast<std::uintptr_t>(ud) + config::kUdataMetatableOffset);
        if (!stealth::is_readable_memory(mt, 0x30)) return;
        const auto mt_addr = reinterpret_cast<std::uintptr_t>(mt);
        auto* ro = reinterpret_cast<std::uint8_t*>(mt_addr + config::kTableReadOnlyOffset);
        const std::uint8_t prev_ro = *ro;
        *ro = 0;

        push_raw_gcobj(L, kLuaTTable, mt);
        g_lua.lua_getfield(L, -1, mm);
        void* cur_cl = get_closure_ptr(L, -1);
        if (cur_cl && *reinterpret_cast<const std::uint8_t*>(reinterpret_cast<std::uintptr_t>(cur_cl) + config::kClosureIsCOffset) != 0u) {
            const auto fn_addr = *reinterpret_cast<const std::uintptr_t*>(
                reinterpret_cast<std::uintptr_t>(cur_cl) + config::kCClosureFuncOffset);
            if (fn_addr != reinterpret_cast<std::uintptr_t>(fast_fn)) {
                g_lua.lua_pushvalue(L, -1);
                g_lua.lua_setfield(L, kLuaRegistryIndex, reg_orig);
                orig_global = reinterpret_cast<LuaCFunction>(fn_addr);
                vm_fn_out = reinterpret_cast<LuaCFunction>(fn_addr);
                vm_cl_out = cur_cl;
                g_lua.lua_pushcclosurek(L, fast_fn, mm, 0, nullptr);
                g_lua.lua_setfield(L, -3, mm);
            }
        }
        g_lua.lua_settop(L, -3);
        *ro = static_cast<std::uint8_t>(prev_ro & ~0x02u);
    };

    if (vm) {
        install_slot(1, "__namecall", "_EPHS_ORIG_GAME_NC", &unc_fast_game_namecall, g_orig_game_nc_fn, vm->nc_fn, vm->nc_cl);
        install_slot(1, "__index", "_EPHS_ORIG_GAME_IDX", &unc_fast_game_index, g_orig_game_idx_fn, vm->idx_fn, vm->idx_cl);
        install_slot(1, "__newindex", "_EPHS_ORIG_GAME_NEWIDX", &unc_fast_game_newindex, g_orig_game_newidx_fn, vm->newidx_fn, vm->newidx_cl);
        install_slot(2, "__index", "_EPHS_ORIG_SIG_IDX", &unc_fast_sig_index, g_orig_sig_idx_fn, vm->sig_idx_fn, vm->sig_idx_cl);
    }
    if (reg_tbl) *reinterpret_cast<std::uint8_t*>(reg_tbl + config::kTableReadOnlyOffset) = reg_ro;
    return 0;
}

void register_unc_environment(void* L) {
    if (!L || !g_lua.valid) return;
    const int top = g_lua.lua_gettop(L);

    push_or_create_ephs_genv(L);
    g_lua.lua_settop(L, -2);

    register_genv_fn(L, "identifyexecutor", &unc_identifyexecutor);
    register_genv_fn(L, "getexecutorname", &unc_getexecutorname);
    register_genv_fn(L, "checkcaller", &unc_checkcaller);
    register_genv_fn(L, "getgenv", &unc_getgenv);
    register_genv_fn(L, "getrenv", &unc_getrenv);
    register_genv_fn(L, "getreg", &unc_getreg);
    register_genv_fn(L, "getthreadidentity", &unc_getthreadidentity);
    register_genv_fn(L, "setthreadidentity", &unc_setthreadidentity);
    register_genv_fn(L, "getidentity", &unc_getthreadidentity);
    register_genv_fn(L, "setidentity", &unc_setthreadidentity);
    register_genv_fn(L, "loadstring", &unc_loadstring);
    register_genv_fn(L, "setreadonly", &unc_setreadonly);
    register_genv_fn(L, "isreadonly", &unc_isreadonly);
    register_genv_fn(L, "getrawmetatable", &unc_getrawmetatable);
    register_genv_fn(L, "setrawmetatable", &unc_setrawmetatable);
    register_genv_fn(L, "getnamecallmethod", &unc_getnamecallmethod);
    register_genv_fn(L, "setnamecallmethod", &unc_setnamecallmethod);
    register_genv_fn(L, "cloneref", &unc_cloneref);
    register_genv_fn(L, "gethui", &unc_gethui);

    register_genv_fn(L, "readfile", &unc_readfile);
    register_genv_fn(L, "writefile", &unc_writefile);
    register_genv_fn(L, "appendfile", &unc_appendfile);
    register_genv_fn(L, "isfile", &unc_isfile);
    register_genv_fn(L, "isfolder", &unc_isfolder);
    register_genv_fn(L, "makefolder", &unc_makefolder);
    register_genv_fn(L, "delfile", &unc_delfile);
    register_genv_fn(L, "delfolder", &unc_delfolder);
    register_genv_fn(L, "listfiles", &unc_listfiles);
    register_genv_fn(L, "loadfile", &unc_loadfile);

    register_genv_fn(L, "base64_encode", &unc_b64_encode);
    register_genv_fn(L, "base64_decode", &unc_b64_decode);
    register_genv_fn(L, "base64encode", &unc_b64_encode);
    register_genv_fn(L, "base64decode", &unc_b64_decode);
    register_genv_fn(L, "request", &unc_http_request);
    register_genv_fn(L, "http_request", &unc_http_request);
    register_genv_fn(L, "__ephs_set_is_game", &unc_set_is_game);
    register_genv_fn(L, "rconsoleprint", &unc_rconsoleprint);
    register_genv_fn(L, "rconsoleinfo", &unc_rconsoleprint);
    register_genv_fn(L, "rconsolewarn", &unc_rconsolewarn);
    register_genv_fn(L, "rconsoleerr", &unc_rconsoleerr);
    register_genv_fn(L, "rconsoleerror", &unc_rconsoleerr);
    register_genv_fn(L, "rconsoleclear", &unc_rconsoleclear);
    register_genv_fn(L, "rconsolesettitle", &unc_rconsoleclear);
    register_genv_fn(L, "rconsoledestroy", &unc_rconsoleclear);
    register_genv_fn(L, "getfflag", &unc_getfflag);
    register_genv_fn(L, "getfflagtype", &unc_getfflagtype);
    register_genv_fn(L, "setclipboard", &unc_setclipboard);
    register_genv_fn(L, "cleardrawcache", &unc_cleardrawcache);
    register_genv_fn(L, "isrenderobj", &unc_isrenderobj);
    register_genv_fn(L, "lz4compress", &unc_lz4compress);
    register_genv_fn(L, "lz4decompress", &unc_lz4decompress);
    register_genv_fn(L, "setfpscap", &unc_setfpscap);
    register_genv_fn(L, "getfpscap", &unc_getfpscap);
    register_genv_fn(L, "newcclosure", &unc_newcclosure);
    register_genv_fn(L, "dofile", &unc_dofile);
    register_genv_fn(L, "toclipboard", &unc_setclipboard);
    register_genv_fn(L, "rconsolename", &unc_rconsoleclear);
    register_genv_fn(L, "rconsolecreate", &unc_rconsoleclear);
    register_genv_fn(L, "__ephs_console_push", &unc_console_push);
    register_genv_fn(L, "iscclosure", &unc_iscclosure);
    register_genv_fn(L, "islclosure", &unc_islclosure);
    register_genv_fn(L, "isnewcclosure", &unc_isnewcclosure);
    register_genv_fn(L, "getfunctionhash", &unc_getfunctionhash);
    register_genv_fn(L, "__ephs_sha384", &unc_sha384_hash);
    register_genv_fn(L, "__ephs_isexecutorclosure", &unc_isexecutorclosure);
    register_genv_fn(L, "gethwid", &unc_gethwid);
    register_genv_fn(L, "clearteleportqueue", &unc_clearteleportqueue);
    register_genv_fn(L, "__ephs_re_escape", &unc_regex_escape);
    register_genv_fn(L, "__ephs_re_match", &unc_regex_match_first);
    register_genv_fn(L, "__ephs_re_match_many", &unc_regex_match_many);
    register_genv_fn(L, "__ephs_re_replace", &unc_regex_replace);
    register_genv_fn(L, "__ephs_install_fast_hooks", &unc_install_fast_hooks);
    register_genv_fn(L, "__ephs_http_diag", &unc_http_diag);
    register_genv_fn(L, "__ephs_flag_diag", &unc_flag_diag);
    register_genv_fn(L, "__ephs_nc_diag", &unc_nc_diag);
    register_genv_fn(L, "__ephs_mt_flags", &unc_mt_flags);
    register_genv_fn(L, "__ephs_set_raw_mm", &unc_set_raw_mm);
    register_genv_fn(L, "__ephs_prop_get_scriptable", &unc_prop_get_scriptable);
    register_genv_fn(L, "__ephs_prop_set_scriptable", &unc_prop_set_scriptable);
    register_genv_fn(L, "__ephs_prop_list_names", &unc_prop_list_names);
    register_genv_fn(L, "getclipboard", &unc_getclipboard);
    register_genv_fn(L, "queue_on_teleport", &unc_queue_on_teleport);
    register_genv_fn(L, "queueonteleport", &unc_queue_on_teleport);
    register_genv_fn(L, "__ephs_clonefunction", &unc_clonefunction);
    register_genv_fn(L, "hookfunction", &unc_hookfunction);
    register_genv_fn(L, "replaceclosure", &unc_hookfunction);
    register_genv_fn(L, "restorefunction", &unc_restorefunction);
    register_genv_fn(L, "isfunctionhooked", &unc_isfunctionhooked);
    register_genv_fn(L, "__ephs_compile_bytecode", &unc_compile_bytecode_str);
    register_genv_fn(L, "__ephs_dbg_getconstants", &unc_debug_getconstants);
    register_genv_fn(L, "__ephs_dbg_getconstant", &unc_debug_getconstant);
    register_genv_fn(L, "__ephs_dbg_setconstant", &unc_debug_setconstant);
    register_genv_fn(L, "__ephs_dbg_getprotos", &unc_debug_getprotos);
    register_genv_fn(L, "__ephs_dbg_getproto", &unc_debug_getproto);
    register_genv_fn(L, "__ephs_dbg_getupvalues", &unc_debug_getupvalues);
    register_genv_fn(L, "__ephs_dbg_getupvalue", &unc_debug_getupvalue);
    register_genv_fn(L, "__ephs_dbg_setupvalue", &unc_debug_setupvalue);
    register_genv_fn(L, "__ephs_dbg_getstack", &unc_debug_getstack);
    register_genv_fn(L, "__ephs_dbg_setstack", &unc_debug_setstack);
    register_genv_fn(L, "__ephs_dbg_getproto_active", &unc_debug_getproto_active);
    register_genv_fn(L, "getgc", &unc_getgc);
    register_genv_fn(L, "__ephs_get_live_threads", &unc_get_live_threads);
    register_genv_fn(L, "isourthread", &unc_isourthread);
    register_genv_fn(L, "getscriptfromthread", &unc_getscriptfromthread);
    register_genv_fn(L, "__ephs_closure_env", &unc_closure_env);
    register_genv_fn(L, "__ephs_ws_connect", &unc_ws_connect_native);
    register_genv_fn(L, "__ephs_ws_send", &unc_ws_send_native);
    register_genv_fn(L, "__ephs_ws_poll", &unc_ws_poll_native);
    register_genv_fn(L, "__ephs_ws_close", &unc_ws_close_native);
    g_lua.lua_createtable(L, 0, 2);
    g_lua.lua_pushcclosurek(L, &unc_b64_encode, "base64.encode", 0, nullptr);
    g_lua.lua_setfield(L, -2, "encode");
    g_lua.lua_pushcclosurek(L, &unc_b64_decode, "base64.decode", 0, nullptr);
    g_lua.lua_setfield(L, -2, "decode");
    set_genv_field(L, "base64");
    g_lua.lua_createtable(L, 0, 1);
    g_lua.lua_pushcclosurek(L, &unc_http_request, "http.request", 0, nullptr);
    g_lua.lua_setfield(L, -2, "request");
    set_genv_field(L, "http");

    // crypt table (isolated in _EPHS_GENV)
    g_lua.lua_createtable(L, 0, 6);
    g_lua.lua_pushcclosurek(L, &unc_b64_encode, "crypt.base64encode", 0, nullptr);
    g_lua.lua_setfield(L, -2, "base64encode");
    g_lua.lua_pushcclosurek(L, &unc_b64_decode, "crypt.base64decode", 0, nullptr);
    g_lua.lua_setfield(L, -2, "base64decode");
    g_lua.lua_pushcclosurek(L, &unc_sha256_hash, "crypt.hash", 0, nullptr);
    g_lua.lua_setfield(L, -2, "hash");
    g_lua.lua_pushcclosurek(L, &unc_aes_encrypt, "crypt.encrypt", 0, nullptr);
    g_lua.lua_setfield(L, -2, "encrypt");
    g_lua.lua_pushcclosurek(L, &unc_aes_decrypt, "crypt.decrypt", 0, nullptr);
    g_lua.lua_setfield(L, -2, "decrypt");
    g_lua.lua_pushcclosurek(L, &unc_crypt_hmac, "crypt.hmac", 0, nullptr);
    g_lua.lua_setfield(L, -2, "hmac");
    g_lua.lua_pushcclosurek(L, &unc_crypt_genbytes, "crypt.generatebytes", 0, nullptr);
    g_lua.lua_setfield(L, -2, "generatebytes");
    g_lua.lua_pushcclosurek(L, &unc_crypt_random, "crypt.random", 0, nullptr);
    g_lua.lua_setfield(L, -2, "random");
    g_lua.lua_pushcclosurek(L, &unc_crypt_genkey, "crypt.generatekey", 0, nullptr);
    g_lua.lua_setfield(L, -2, "generatekey");
    g_lua.lua_createtable(L, 0, 2);
    g_lua.lua_pushcclosurek(L, &unc_b64_encode, "crypt.base64.encode", 0, nullptr);
    g_lua.lua_setfield(L, -2, "encode");
    g_lua.lua_pushcclosurek(L, &unc_b64_decode, "crypt.base64.decode", 0, nullptr);
    g_lua.lua_setfield(L, -2, "decode");
    g_lua.lua_setfield(L, -2, "base64");
    set_genv_field(L, "crypt");

    // Drawing table (isolated in _EPHS_GENV)
    g_lua.lua_createtable(L, 0, 2);
    g_lua.lua_pushcclosurek(L, &unc_drawing_new, "Drawing.new", 0, nullptr);
    g_lua.lua_setfield(L, -2, "new");
    g_lua.lua_createtable(L, 0, 4);
    g_lua.lua_pushnumber(L, 0.0); g_lua.lua_setfield(L, -2, "UI");
    g_lua.lua_pushnumber(L, 1.0); g_lua.lua_setfield(L, -2, "System");
    g_lua.lua_pushnumber(L, 2.0); g_lua.lua_setfield(L, -2, "Plex");
    g_lua.lua_pushnumber(L, 3.0); g_lua.lua_setfield(L, -2, "Monospace");
    g_lua.lua_setfield(L, -2, "Fonts");
    set_genv_field(L, "Drawing");

    g_lua.lua_settop(L, top);
}

int unc_register_entry(void* L) {
    if (!L || !g_lua.valid) return 0;
    std::uintptr_t reg_tbl = 0;
    std::uint8_t reg_ro = 0;
    if (void* tv = g_lua.lua_index2addr(L, kLuaRegistryIndex)) {
        if (stealth::is_readable_memory(tv, 16) &&
            *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c) == kLuaTTable) {
            const auto tbl = *reinterpret_cast<const std::uintptr_t*>(tv);
            if (stealth::is_readable_memory(reinterpret_cast<const void*>(tbl), config::kTableReadOnlyOffset + 1)) {
                auto* ro_ptr = reinterpret_cast<std::uint8_t*>(tbl + config::kTableReadOnlyOffset);
                reg_tbl = tbl;
                reg_ro = *ro_ptr;
                *ro_ptr = 0;
            }
        }
    }
    g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_RENV");
    const bool has_renv = (g_lua.lua_type(L, -1) == kLuaTTable);
    g_lua.lua_settop(L, -2);
    if (!has_renv) {
        g_lua.lua_pushvalue(L, kLuaGlobalsIndex);
        g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_RENV");
    }
    register_unc_environment(L);
    if (reg_tbl) *reinterpret_cast<std::uint8_t*>(reg_tbl + config::kTableReadOnlyOffset) = reg_ro;
    return 0;
}

static constexpr const char* kUncBootstrapLuau = R"EPHS_BOOT(
local genv = getgenv()
local renv = getrenv()
local push_con = genv.__ephs_console_push
genv.__ephs_console_push = nil
if genv.setthreadidentity then pcall(genv.setthreadidentity, 8) end
local set_is_game = genv.__ephs_set_is_game
genv.__ephs_set_is_game = nil
if set_is_game then
    local ok_g, is_g = pcall(function() return game and game.PlaceId ~= 0 end)
    pcall(set_is_game, ok_g and is_g == true)
end

local function fmt_args(...)
    local n = select("#", ...)
    local parts = {}
    for i = 1, n do
        parts[i] = tostring(select(i, ...))
    end
    return table.concat(parts, " ")
end

local ls_hooked = false
pcall(function()
    local LogService = game:GetService("LogService")
    if push_con and LogService then
        local hist = LogService:GetLogHistory()
        local start = math.max(1, #hist - 8)
        for i = start, #hist do
            local e = hist[i]
            local lv = (e.messageType == Enum.MessageType.MessageError) and "RBX-E"
                or ((e.messageType == Enum.MessageType.MessageWarning) and "RBX-W" or "RBX")
            push_con(lv, tostring(e.message))
        end
        ls_hooked = true
        LogService.MessageOut:Connect(function(msg, mtype)
            local lv = (mtype == Enum.MessageType.MessageError) and "RBX-E"
                or ((mtype == Enum.MessageType.MessageWarning) and "RBX-W" or "RBX")
            push_con(lv, tostring(msg))
        end)
    end
end)

local exec_closures = setmetatable({}, { __mode = "k" })
local function mark_exec(fn)
    if type(fn) == "function" then exec_closures[fn] = true end
    return fn
end
for _, v in pairs(genv) do
    if type(v) == "function" then exec_closures[v] = true end
end

-- Preserve native Closure::isC-backed iscclosure/islclosure with debug.info fallback
local nat_isc, nat_isl = genv.iscclosure, genv.islclosure
genv.iscclosure = function(fn)
    if type(fn) ~= "function" then return false end
    if nat_isc then return nat_isc(fn) end
    local ok, s = pcall(debug.info, fn, "s")
    return ok and s == "[C]"
end
genv.islclosure = function(fn)
    if type(fn) ~= "function" then return false end
    if nat_isl then return nat_isl(fn) end
    local ok, s = pcall(debug.info, fn, "s")
    return ok and s ~= "[C]"
end
local nat_isexec = genv.__ephs_isexecutorclosure
genv.__ephs_isexecutorclosure = nil
genv.isexecutorclosure = function(fn)
    if type(fn) ~= "function" then return false end
    if exec_closures[fn] then return true end
    if nat_isexec and nat_isexec(fn) then return true end
    return false
end
genv.checkclosure = genv.isexecutorclosure
genv.isourclosure = genv.isexecutorclosure
local nat_clonefn = genv.__ephs_clonefunction
genv.__ephs_clonefunction = nil
genv.clonefunction = function(fn)
    if type(fn) == "function" and nat_clonefn then
        local c = nat_clonefn(fn)
        if c then return mark_exec(c) end
    end
    local wrapped = function(...) return fn(...) end
    return mark_exec(wrapped)
end
local orig_newc = genv.newcclosure
genv.newcclosure = function(fn)
    local c = orig_newc(fn)
    return mark_exec(c)
end
local orig_ls = genv.loadstring
genv.loadstring = function(src, ch)
    local f, e = orig_ls(src, ch)
    if f then mark_exec(f) end
    return f, e
end

genv.make_writeable = function(t) genv.setreadonly(t, false); return t end
genv.make_readonly = function(t) genv.setreadonly(t, true); return t end
genv.makewritable = genv.make_writeable
genv.makereadonly = genv.make_readonly
genv.newlclosure = function(fn)
    assert(type(fn) == "function", "newlclosure expects a function")
    return mark_exec(function(...) return fn(...) end)
end
local set_raw_mm_n = genv.__ephs_set_raw_mm
genv.__ephs_set_raw_mm = nil
genv.hookmetamethod = function(obj, mm, hook)
    local mt = genv.getrawmetatable(obj)
    if type(mt) ~= "table" then return nil end
    local old = mt[mm]
    local wrapped = genv.newcclosure(hook)
    if set_raw_mm_n then
        set_raw_mm_n(obj, mm, wrapped)
    else
        local was_ro = genv.isreadonly(mt)
        genv.setreadonly(mt, false)
        mt[mm] = wrapped
        genv.setreadonly(mt, was_ro)
    end
    return old
end

local clone_map = setmetatable({}, { __mode = "k" })
local function unwrap_ref(x)
    while clone_map[x] ~= nil do x = clone_map[x] end
    return x
end
genv.cloneref = function(inst)
    if typeof(inst) ~= "Instance" then return inst end
    local real = unwrap_ref(inst)
    local proxy = newproxy(true)
    local mt = getmetatable(proxy)
    clone_map[proxy] = real
    mt.__index = function(_, k)
        local v = real[k]
        if type(v) == "function" then
            return function(self, ...)
                if rawequal(self, proxy) then return v(real, ...) end
                return v(self, ...)
            end
        end
        return v
    end
    mt.__newindex = function(_, k, v) real[k] = v end
    mt.__tostring = function() return tostring(real) end
    mt.__eq = function(a, b) return rawequal(unwrap_ref(a), unwrap_ref(b)) end
    mt.__metatable = getmetatable(real)
    return proxy
end
genv.compareinstances = function(a, b) return rawequal(unwrap_ref(a), unwrap_ref(b)) end
local orig_typeof = renv.typeof
genv.typeof = function(x)
    if clone_map[x] ~= nil then return "Instance" end
    return orig_typeof(x)
end
local function do_http_get(url)
    assert(type(url) == "string", "HttpGet expects a url string")
    local r = genv.request({ Url = url, Method = "GET" })
    if type(r) == "table" and type(r.Body) == "string" and (r.Success or (r.StatusCode or 0) >= 200 and (r.StatusCode or 0) < 400) then
        return r.Body
    end
    error("HttpGet failed (" .. tostring(type(r) == "table" and r.StatusCode or 0) .. ") for " .. url)
end
genv.HttpGet = function(_, url) return do_http_get(url) end
genv.httpget = function(url) return do_http_get(url) end
genv.getsynasset = genv.getcustomasset
local install_fast = genv.__ephs_install_fast_hooks
genv.__ephs_install_fast_hooks = nil
genv.getrenderproperty = function(obj, prop) return obj[prop] end
genv.setrenderproperty = function(obj, prop, val) obj[prop] = val end

local invalidated = setmetatable({}, { __mode = "k" })
genv.cache = {
    invalidate = function(inst) invalidated[inst] = true end,
    iscached = function(inst) return not invalidated[inst] end,
    replace = function(a, b) invalidated[a] = b end,
}

local tracked_instances = setmetatable({}, { __mode = "k" })
if renv.Instance and type(renv.Instance.new) == "function" then
    local real_inst_new = renv.Instance.new
    genv.Instance = setmetatable({
        new = genv.newcclosure(function(cls, parent)
            local obj = real_inst_new(cls, parent)
            if obj ~= nil then tracked_instances[obj] = true end
            return obj
        end)
    }, { __index = renv.Instance })
end
genv.getinstances = function()
    local out, seen = {}, {}
    local ok, list = pcall(function() return game:GetDescendants() end)
    if ok and type(list) == "table" then
        for _, inst in ipairs(list) do
            seen[inst] = true
            table.insert(out, inst)
        end
    end
    for inst in pairs(tracked_instances) do
        if not seen[inst] then
            seen[inst] = true
            table.insert(out, inst)
        end
    end
    return out
end
genv.getnilinstances = function() return {} end
genv.getscripts = function()
    local out = {}
    for _, inst in ipairs(genv.getinstances()) do
        if inst:IsA("BaseScript") or inst:IsA("ModuleScript") then
            table.insert(out, inst)
        end
    end
    return out
end
local loaded_mods = setmetatable({}, { __mode = "k" })
if type(renv.require) == "function" then
    local real_req = renv.require
    genv.require = genv.newcclosure(function(mod)
        local res = real_req(mod)
        if typeof(mod) == "Instance" and mod:IsA("ModuleScript") then
            loaded_mods[mod] = true
        end
        return res
    end)
end
local get_cl_env_n = genv.__ephs_closure_env
genv.__ephs_closure_env = nil
local function get_fn_env_safe(fn)
    if get_cl_env_n then
        local e = get_cl_env_n(fn)
        if type(e) == "table" then return e end
    end
    local ok, e = pcall(getfenv, fn)
    return ok and e or nil
end
local function find_script_env_and_closure(scr)
    if typeof(scr) ~= "Instance" then return nil, nil end
    for _, fn in ipairs(genv.getgc(false)) do
        if type(fn) == "function" and genv.islclosure(fn) and not genv.isexecutorclosure(fn) then
            local env = get_fn_env_safe(fn)
            if type(env) == "table" and rawget(env, "script") == scr then
                return env, fn
            end
        end
    end
    return nil, nil
end
genv.getscriptthread = function(scr)
    if typeof(scr) ~= "Instance" or not get_live_threads_n then return nil end
    for _, th in ipairs(get_live_threads_n()) do
        local ok_s, ts = pcall(genv.getscriptfromthread, th)
        if ok_s and ts == scr then return th end
    end
    return nil
end
genv.getrunningscripts = function()
    local out, seen = {}, {}
    if get_live_threads_n then
        for _, th in ipairs(get_live_threads_n()) do
            local ok_s, scr = pcall(genv.getscriptfromthread, th)
            if ok_s and typeof(scr) == "Instance" and not seen[scr] then
                seen[scr] = true
                table.insert(out, scr)
            end
        end
    end
    for _, fn in ipairs(genv.getgc(false)) do
        if type(fn) == "function" and genv.islclosure(fn) and not genv.isexecutorclosure(fn) then
            local env = get_fn_env_safe(fn)
            if type(env) == "table" then
                local scr = rawget(env, "script")
                if typeof(scr) == "Instance" and not seen[scr] then
                    seen[scr] = true
                    table.insert(out, scr)
                end
            end
        end
    end
    return out
end
genv.getloadedmodules = function()
    local out, seen = {}, {}
    for m in pairs(loaded_mods) do
        seen[m] = true
        table.insert(out, m)
    end
    for _, fn in ipairs(genv.getgc(false)) do
        if type(fn) == "function" and genv.islclosure(fn) and not genv.isexecutorclosure(fn) then
            local env = get_fn_env_safe(fn)
            if type(env) == "table" then
                local scr = rawget(env, "script")
                if typeof(scr) == "Instance" and not seen[scr] then
                    local ok_m, is_m = pcall(function() return scr:IsA("ModuleScript") end)
                    if ok_m and is_m then
                        seen[scr] = true
                        table.insert(out, scr)
                    end
                end
            end
        end
    end
    return out
end
genv.getsenv = function(scr)
    local env = find_script_env_and_closure(scr)
    return env
end
genv.getmenv = function(m)
    local env = find_script_env_and_closure(m)
    return env or renv
end

genv.fireclickdetector = function(cd, dist)
    pcall(function()
        if not cd then return end
        local lp = game:GetService("Players").LocalPlayer
        if cd.MouseHoverEnter then genv.firesignal(cd.MouseHoverEnter, lp) end
        if cd.MouseClick then genv.firesignal(cd.MouseClick, lp, dist or 0) end
    end)
end
genv.fireproximityprompt = function(pp)
    pcall(function()
        if not pp then return end
        local lp = game:GetService("Players").LocalPlayer
        if pp.PromptButtonHoldBegan then genv.firesignal(pp.PromptButtonHoldBegan, lp) end
        pcall(function() pp:InputHoldBegin() end)
        if pp.Triggered then genv.firesignal(pp.Triggered, lp) end
        pcall(function() pp:InputHoldEnd() end)
        if pp.PromptButtonHoldEnded then genv.firesignal(pp.PromptButtonHoldEnded, lp) end
    end)
end
genv.firetouchinterest = function(part, toucher, toggle)
    pcall(function()
        if not part or not toucher or not genv.firesignal then return end
        local is_begin = (toggle == 0 or toggle == true)
        local is_end = (toggle == 1 or toggle == false)
        if is_begin then
            if part.Touched then genv.firesignal(part.Touched, toucher) end
            if toucher.Touched then genv.firesignal(toucher.Touched, part) end
        elseif is_end then
            if part.TouchEnded then genv.firesignal(part.TouchEnded, toucher) end
            if toucher.TouchEnded then genv.firesignal(toucher.TouchEnded, part) end
        end
    end)
end
genv.getproximitypromptduration = function(pp)
    return pp.HoldDuration
end
genv.setproximitypromptduration = function(pp, dur)
    pp.HoldDuration = tonumber(dur) or 0
end
genv.getsimulationradius = function()
    local lp = game:GetService("Players").LocalPlayer
    if not lp then return 0 end
    local v = select(1, genv.gethiddenproperty(lp, "SimulationRadius"))
    return type(v) == "number" and v or 0
end
genv.setsimulationradius = function(rad, max_rad)
    pcall(function()
        local lp = game:GetService("Players").LocalPlayer
        if lp then
            genv.sethiddenproperty(lp, "SimulationRadius", tonumber(rad) or 0)
            if max_rad ~= nil then genv.sethiddenproperty(lp, "MaximumSimulationRadius", tonumber(max_rad) or 0) end
        end
    end)
end
genv.getcustomasset = function(path)
    assert(type(path) == "string" and #path > 0, "getcustomasset expects a file path")
    assert(genv.isfile(path), "getcustomasset file does not exist: " .. path)
    return "rbxasset://EPHS/" .. path
end

local native_req = genv.request
genv.request = function(opts)
    if type(opts) ~= "table" then return { Success = false, StatusCode = 0, Body = "", Headers = {} } end
    local forwarded = {
        Url = opts.Url or opts.url,
        Method = opts.Method or opts.method or "GET",
        Body = opts.Body or opts.body or "",
        Headers = opts.Headers or opts.headers or {},
    }
    local parts = {}
    local seen_fp = false
    if type(forwarded.Headers) == "table" then
        for k, v in pairs(forwarded.Headers) do
            local ks = tostring(k):gsub("[\r\n]", "")
            local vs = tostring(v):gsub("[\r\n]", "")
            if ks:lower():find("fingerprint", 1, true) then seen_fp = true end
            table.insert(parts, ks .. "\n" .. vs .. "\n")
        end
    end
    if not seen_fp and genv.gethwid then
        table.insert(parts, "EPHS-Fingerprint\n" .. tostring(genv.gethwid()) .. "\n")
    end
    forwarded.__hdr_blob = table.concat(parts)
    if native_req then
        local ok, r = pcall(native_req, forwarded)
        if ok and type(r) == "table" and (r.StatusCode or 0) > 0 then return r end
    end
    local HttpService = game:GetService("HttpService")
    local done, res = false, { Success = false, StatusCode = 0, Body = "", Headers = {} }
    local ok, req = pcall(function() return HttpService:RequestInternal(opts) end)
    if not ok or not req then return res end
    req:Start(function(success, data) if success and type(data) == "table" then res = data end done = true end)
    local t0 = os.clock()
    while not done and (os.clock() - t0) < 10 do task.wait(0.05) end
    return res
end
genv.http_request = genv.request
genv.http = { request = genv.request }

local compile_bc = genv.__ephs_compile_bytecode
genv.__ephs_compile_bytecode = nil
local sha384_fn = genv.__ephs_sha384; genv.__ephs_sha384 = nil
local re_escape_n = genv.__ephs_re_escape; genv.__ephs_re_escape = nil
local re_match_n = genv.__ephs_re_match; genv.__ephs_re_match = nil
local re_match_many_n = genv.__ephs_re_match_many; genv.__ephs_re_match_many = nil
local re_replace_n = genv.__ephs_re_replace; genv.__ephs_re_replace = nil
local dbg_getconstants = genv.__ephs_dbg_getconstants; genv.__ephs_dbg_getconstants = nil
local dbg_getconstant = genv.__ephs_dbg_getconstant; genv.__ephs_dbg_getconstant = nil
local dbg_setconstant = genv.__ephs_dbg_setconstant; genv.__ephs_dbg_setconstant = nil
local dbg_getprotos = genv.__ephs_dbg_getprotos; genv.__ephs_dbg_getprotos = nil
local dbg_getproto = genv.__ephs_dbg_getproto; genv.__ephs_dbg_getproto = nil
local dbg_getupvalues = genv.__ephs_dbg_getupvalues; genv.__ephs_dbg_getupvalues = nil
local dbg_getupvalue = genv.__ephs_dbg_getupvalue; genv.__ephs_dbg_getupvalue = nil
local dbg_setupvalue = genv.__ephs_dbg_setupvalue; genv.__ephs_dbg_setupvalue = nil
local dbg_getstack_n = genv.__ephs_dbg_getstack; genv.__ephs_dbg_getstack = nil
local dbg_setstack_n = genv.__ephs_dbg_setstack; genv.__ephs_dbg_setstack = nil
local dbg_getproto_act_n = genv.__ephs_dbg_getproto_active; genv.__ephs_dbg_getproto_active = nil
local get_live_threads_n = genv.__ephs_get_live_threads; genv.__ephs_get_live_threads = nil
local ws_conn_n = genv.__ephs_ws_connect; genv.__ephs_ws_connect = nil
local ws_send_n = genv.__ephs_ws_send; genv.__ephs_ws_send = nil
local ws_poll_n = genv.__ephs_ws_poll; genv.__ephs_ws_poll = nil
local ws_close_n = genv.__ephs_ws_close; genv.__ephs_ws_close = nil

local function resolve_fn_arg(fn)
    if type(fn) == "number" then
        local ok, f = pcall(debug.info, fn + 1, "f")
        if ok then return f end
    end
    return fn
end

local dbg = setmetatable({
    getinfo = function(fn, what)
        local target = resolve_fn_arg(fn)
        if type(target) ~= "function" then return nil end
        local n, s, l, a, v = debug.info(target, "nsla")
        local is_c = genv.iscclosure(target)
        local ups = dbg_getupvalues and #dbg_getupvalues(target) or 0
        return {
            name = n or "",
            source = s or (is_c and "=[C]" or ""),
            short_src = s or (is_c and "[C]" or ""),
            currentline = l or -1,
            numparams = a or 0,
            is_vararg = v and 1 or 0,
            nups = ups,
            what = is_c and "C" or "Lua",
            func = target,
        }
    end,
    getconstants = function(fn) return dbg_getconstants(resolve_fn_arg(fn)) end,
    getconstant = function(fn, idx) return dbg_getconstant(resolve_fn_arg(fn), idx) end,
    setconstant = function(fn, idx, val) return dbg_setconstant(resolve_fn_arg(fn), idx, val) end,
    getprotos = function(fn) return dbg_getprotos(resolve_fn_arg(fn)) end,
    getproto = function(fn, idx, act)
        local f = resolve_fn_arg(fn)
        if act then return dbg_getproto_act_n(f, idx) end
        return dbg_getproto(f, idx)
    end,
    getupvalues = function(fn) return dbg_getupvalues(resolve_fn_arg(fn)) end,
    getupvalue = function(fn, idx) return dbg_getupvalue(resolve_fn_arg(fn), idx) end,
    setupvalue = function(fn, idx, val) return dbg_setupvalue(resolve_fn_arg(fn), idx, val) end,
    getstack = dbg_getstack_n,
    setstack = dbg_setstack_n,
    getmetatable = genv.getrawmetatable,
    setmetatable = genv.setrawmetatable,
    getregistry = genv.getreg,
    validlevel = function(lvl)
        if type(lvl) ~= "number" or lvl < 0 then return false end
        local ok, fn = pcall(debug.info, lvl + 1, "f")
        return ok and type(fn) == "function"
    end,
    isvalidlevel = function(lvl)
        if type(lvl) ~= "number" or lvl < 0 then return false end
        local ok, fn = pcall(debug.info, lvl + 1, "f")
        return ok and type(fn) == "function"
    end,
    getcallstack = function()
        local out = {}
        for lvl = 2, 64 do
            local ok, fn, name, src, line, nparams, varg = pcall(debug.info, lvl, "fnsla")
            if not ok or type(fn) ~= "function" then break end
            table.insert(out, {
                func = fn,
                name = name or "",
                source = src or "",
                short_src = src or "",
                line = line,
                currentline = line,
                numparams = nparams or 0,
                is_vararg = varg and 1 or 0,
            })
        end
        return out
    end,
}, { __index = renv.debug })
genv.isluau = function() return true end
genv.write_clipboard = genv.setclipboard
genv.debug = dbg

local nil_cache = setmetatable({}, { __mode = "k" })
pcall(function()
    game.DescendantRemoving:Connect(function(inst)
        nil_cache[inst] = true
    end)
end)
genv.getnilinstances = function()
    local out, seen = {}, {}
    for inst in pairs(nil_cache) do
        if inst.Parent == nil then
            seen[inst] = true
            table.insert(out, inst)
        else
            nil_cache[inst] = nil
        end
    end
    for inst in pairs(tracked_instances) do
        if not seen[inst] then
            local ok_p, par = pcall(function() return inst.Parent end)
            if ok_p and par == nil then
                seen[inst] = true
                table.insert(out, inst)
            end
        end
    end
    return out
end

local prop_get_scr_n = genv.__ephs_prop_get_scriptable; genv.__ephs_prop_get_scriptable = nil
local prop_set_scr_n = genv.__ephs_prop_set_scriptable; genv.__ephs_prop_set_scriptable = nil
local prop_list_n = genv.__ephs_prop_list_names; genv.__ephs_prop_list_names = nil
genv.isscriptable = function(inst, prop)
    local real = unwrap_ref(inst)
    if prop_get_scr_n and typeof(real) == "Instance" and type(prop) == "string" then
        local r = prop_get_scr_n(real, prop)
        if r ~= nil then return r == true end
    end
    local ok = pcall(function() local _ = real[prop] end)
    return ok
end
genv.setscriptable = function(inst, prop, enable)
    local real = unwrap_ref(inst)
    if prop_set_scr_n and typeof(real) == "Instance" and type(prop) == "string" then
        return prop_set_scr_n(real, prop, enable == true)
    end
    return nil
end
genv.gethiddenproperty = function(inst, prop)
    local real = unwrap_ref(inst)
    local s = genv.isscriptable(real, prop)
    if s then
        local ok, val = pcall(function() return real[prop] end)
        if ok then return val, false end
    else
        local prev = genv.setscriptable(real, prop, true)
        local ok, val = pcall(function() return real[prop] end)
        if prev ~= nil then genv.setscriptable(real, prop, prev) end
        if ok then return val, true end
    end
    local ok_a, attr = pcall(function() return real:GetAttribute(prop) end)
    if ok_a and attr ~= nil then return attr, true end
    return nil, true
end
genv.sethiddenproperty = function(inst, prop, val)
    local real = unwrap_ref(inst)
    local s = genv.isscriptable(real, prop)
    if s then
        local ok = pcall(function() real[prop] = val end)
        if ok then return false end
    else
        local prev = genv.setscriptable(real, prop, true)
        local ok = pcall(function() real[prop] = val end)
        if prev ~= nil then genv.setscriptable(real, prop, prev) end
        if ok then return true end
    end
    pcall(function() real:SetAttribute(prop, val) end)
    return true
end
genv.getproperties = function(inst)
    local real = unwrap_ref(inst)
    local out = {}
    if prop_list_n and typeof(real) == "Instance" then
        for _, name in ipairs(prop_list_n(real, true)) do
            local ok, v = pcall(function() return real[name] end)
            if ok then out[name] = v end
        end
    end
    return out
end
genv.gethiddenproperties = function(inst)
    local real = unwrap_ref(inst)
    local out = {}
    if prop_list_n and typeof(real) == "Instance" then
        for _, name in ipairs(prop_list_n(real, false)) do
            local prev = genv.setscriptable(real, name, true)
            local ok, v = pcall(function() return real[name] end)
            if prev ~= nil then genv.setscriptable(real, name, prev) end
            if ok then out[name] = v end
        end
    end
    return out
end

local sig_buckets = {}
local function find_sig_bucket(sig, create)
    if sig == nil then return nil end
    for i = #sig_buckets, 1, -1 do
        local b = sig_buckets[i]
        if rawequal(b.sig, sig) then return b.list end
        local ok, eq = pcall(function() return b.sig == sig end)
        if ok and eq then return b.list end
    end
    if not create then return nil end
    local list = {}
    table.insert(sig_buckets, { sig = sig, list = list })
    return list
end
local function is_conn_alive(c)
    if not c then return false end
    if c._raw ~= nil then
        local ok, conn = pcall(function() return c._raw.Connected end)
        if ok and not conn then return false end
    end
    return true
end
local function track_conn(sig, fn, raw_conn)
    local list = find_sig_bucket(sig, true)
    local entry = {
        _raw = raw_conn,
        Enabled = true,
        State = true,
        LuaConnection = true,
        Function = fn,
        Thread = coroutine.running(),
        Disable = function(self) self.Enabled = false; self.State = false end,
        Enable = function(self) self.Enabled = true; self.State = true end,
        Disconnect = function(self)
            self.Enabled = false; self.State = false
            for idx = #list, 1, -1 do
                if list[idx] == self then table.remove(list, idx); break end
            end
            pcall(function() raw_conn:Disconnect() end)
        end,
        Fire = function(self, ...)
            if self.Enabled and is_conn_alive(self) and self.Function then return self.Function(...) end
        end,
        Defer = function(self, ...)
            if self.Enabled and is_conn_alive(self) and self.Function then task.defer(self.Function, ...) end
        end,
    }
    table.insert(list, entry)
    return entry
end
local sig_conn_wrap, sig_once_wrap
pcall(function()
    local probe = game.Changed
    if probe then
        local real_connect = probe.Connect
        local real_once = probe.Once
        if type(real_connect) == "function" then
            sig_conn_wrap = mark_exec(function(sig, fn)
                local entry_ref
                local wrapper = function(...)
                    if entry_ref and not entry_ref.Enabled then return end
                    return fn(...)
                end
                local rc = real_connect(sig, wrapper)
                entry_ref = track_conn(sig, fn, rc)
                return rc
            end)
        end
        if type(real_once) == "function" then
            sig_once_wrap = mark_exec(function(sig, fn)
                local entry_ref
                local wrapper = function(...)
                    if entry_ref and not entry_ref.Enabled then return end
                    if entry_ref then entry_ref.Enabled = false; entry_ref.State = false end
                    return fn(...)
                end
                local rc = real_once(sig, wrapper)
                entry_ref = track_conn(sig, fn, rc)
                return rc
            end)
        end
    end
end)
genv.getconnections = function(sig)
    local list = find_sig_bucket(sig, false)
    if not list then return {} end
    local active = {}
    for i = #list, 1, -1 do
        if not is_conn_alive(list[i]) then table.remove(list, i) end
    end
    for i, c in ipairs(list) do active[i] = c end
    return active
end
genv.getconnection = function(sig, idx)
    if type(idx) ~= "number" or idx < 1 then return nil end
    local conns = genv.getconnections(sig)
    return conns[idx]
end
genv.firesignal = function(sig, ...)
    local list = find_sig_bucket(sig, false)
    if list then
        for i = #list, 1, -1 do
            if not is_conn_alive(list[i]) then table.remove(list, i) end
        end
        local snapshot = {}
        for i, c in ipairs(list) do snapshot[i] = c end
        for _, c in ipairs(snapshot) do
            if c.Enabled and is_conn_alive(c) and c.Function then task.spawn(c.Function, ...) end
        end
    end
end

genv.getscriptbytecode = function(scr)
    if not compile_bc then return nil end
    local ok, src = pcall(function() return scr.Source end)
    if ok and type(src) == "string" and #src > 0 then
        return compile_bc(src)
    end
    return nil
end
genv.getscripthash = function(scr)
    local bc = genv.getscriptbytecode(scr)
    if not bc or #bc == 0 then return nil end
    if sha384_fn then return sha384_fn(bc) end
    return genv.crypt.hash(bc, "sha384")
end
genv.getscriptclosure = function(scr)
    local _, fn = find_script_env_and_closure(scr)
    if fn then return fn end
    local ok, src = pcall(function() return scr.Source end)
    if ok and type(src) == "string" and #src > 0 then
        return genv.loadstring(src, "@" .. tostring(scr))
    end
    return nil
end
genv.getcallingscript = function()
    for lvl = 2, 10 do
        local ok_f, fn = pcall(debug.info, lvl, "f")
        if not ok_f or type(fn) ~= "function" then break end
        local ok_e, env = pcall(getfenv, fn)
        if ok_e and type(env) == "table" then
            local ok_s, scr = pcall(function() return env.script end)
            if ok_s and typeof(scr) == "Instance" then return scr end
        end
    end
    return nil
end
genv.getthread = function() return coroutine.running() end
genv.filtergc = function(kind, opts, return_one)
    opts = opts or {}
    local include_tables = (kind == "table")
    local list = genv.getgc(include_tables)
    local out = {}
    for _, obj in ipairs(list) do
        local match = false
        if kind == "table" and type(obj) == "table" then
            if obj == opts or obj == opts.KeyValuePairs or obj == opts.Keys or obj == opts.Values then
                match = false
            else
                match = true
            end
            if match and type(opts.Keys) == "table" then
                for _, k in ipairs(opts.Keys) do
                    if rawget(obj, k) == nil then match = false; break end
                end
            end
            if match and type(opts.Values) == "table" then
                for _, v in ipairs(opts.Values) do
                    local found = false
                    for _, ov in pairs(obj) do if ov == v then found = true; break end end
                    if not found then match = false; break end
                end
            end
            if match and type(opts.KeyValuePairs) == "table" then
                for k, v in pairs(opts.KeyValuePairs) do
                    if rawget(obj, k) ~= v then match = false; break end
                end
            end
            if match and opts.Metatable ~= nil then
                if genv.getrawmetatable(obj) ~= opts.Metatable then match = false end
            end
        elseif kind == "function" and type(obj) == "function" then
            match = true
            if opts.IgnoreExecutor and genv.isexecutorclosure(obj) then match = false end
            if match and type(opts.Name) == "string" then
                local ok_i, n = pcall(debug.info, obj, "n")
                if not ok_i or n ~= opts.Name then match = false end
            end
            if match and type(opts.Hash) == "string" and genv.islclosure(obj) then
                local ok_h, h = pcall(genv.getfunctionhash, obj)
                if not ok_h or h ~= opts.Hash then match = false end
            end
            if match and type(opts.Constants) == "table" and genv.islclosure(obj) then
                local cs = genv.debug.getconstants(obj)
                for _, want in ipairs(opts.Constants) do
                    local found = false
                    for _, cv in pairs(cs) do if cv == want then found = true; break end end
                    if not found then match = false; break end
                end
            end
            if match and type(opts.Upvalues) == "table" then
                local us = genv.debug.getupvalues(obj)
                for _, want in ipairs(opts.Upvalues) do
                    local found = false
                    for _, uv in pairs(us) do if uv == want then found = true; break end end
                    if not found then match = false; break end
                end
            end
        end
        if match then
            if return_one then return obj end
            table.insert(out, obj)
        end
    end
    return return_one and nil or out
end

local cb_store = setmetatable({}, { __mode = "k" })
local function cb_track_fn(inst, k, v)
    local t = cb_store[inst]
    if not t then t = {}; cb_store[inst] = t end
    t[k] = v
end
genv.getcallbackvalue = function(inst, prop)
    local t = cb_store[inst]
    return t and t[prop] or nil
end

local render_steps = {}
local function render_step_track_fn(m, name, fn)
    if m == "BindToRenderStep" and type(name) == "string" and type(fn) == "function" then
        render_steps[name] = { Name = name, Function = fn }
    elseif m == "UnbindFromRenderStep" and type(name) == "string" then
        render_steps[name] = nil
    end
end
if install_fast then
    pcall(function()
        install_fast(game, game.Changed, genv.HttpGet, render_step_track_fn, cb_track_fn, sig_conn_wrap, sig_once_wrap)
    end)
end
genv.getrendersteppedlist = function()
    local out = {}
    for k, v in pairs(render_steps) do out[k] = v.Function end
    return out
end

genv.Regex = {
    Escape = function(s) return re_escape_n(tostring(s)) end,
    new = function(pat)
        assert(type(pat) == "string", "Regex.new expects pattern string")
        return {
            Match = function(_, s) return re_match_n(pat, tostring(s)) end,
            MatchMany = function(_, s) return re_match_many_n(pat, tostring(s)) end,
            Replace = function(_, s, rep) return re_replace_n(pat, tostring(s), tostring(rep)) end,
        }
    end,
}

local function make_event()
    local cbs = {}
    local ev = {}
    function ev:Connect(fn)
        local rec = { fn = fn, Connected = true }
        function rec:Disconnect() self.Connected = false end
        table.insert(cbs, rec)
        return rec
    end
    function ev:Wait()
        local co = coroutine.running()
        local rec
        rec = ev:Connect(function(...)
            rec:Disconnect()
            task.spawn(co, ...)
        end)
        return coroutine.yield()
    end
    function ev:_fire(...)
        for _, rec in ipairs(cbs) do
            if rec.Connected and rec.fn then task.spawn(rec.fn, ...) end
        end
    end
    return ev
end

genv.WebSocket = {
    connect = function(url)
        assert(type(url) == "string", "WebSocket.connect expects url string")
        local id, err = ws_conn_n(url)
        if not id then error(tostring(err or "WebSocket connect failed")) end
        local on_msg = make_event()
        local on_close = make_event()
        local obj = {
            OnMessage = on_msg,
            OnClose = on_close,
            Send = function(_, data)
                return ws_send_n(id, tostring(data))
            end,
            Close = function(_)
                ws_close_n(id)
                on_close:_fire()
            end,
        }
        task.spawn(function()
            while true do
                local msgs, closed = ws_poll_n(id)
                if type(msgs) == "table" then
                    for _, m in ipairs(msgs) do on_msg:_fire(m) end
                end
                if closed then
                    on_close:_fire()
                    break
                end
                task.wait(0.03)
            end
        end)
        return obj
    end,
}

local oth_threads = setmetatable({}, { __mode = "k" })
local oth_originals = setmetatable({}, { __mode = "k" })
genv.oth = {
    hook = function(target, hook_fn)
        assert(type(target) == "function" and type(hook_fn) == "function", "oth.hook expects two functions")
        local root = genv.clonefunction(target)
        oth_originals[target] = root
        local old
        old = genv.hookfunction(target, function(...)
            local caller = coroutine.running()
            local co = coroutine.create(hook_fn)
            oth_threads[co] = { orig_thread = caller, root = root }
            local res = table.pack(coroutine.resume(co, ...))
            while coroutine.status(co) == "suspended" do
                local y = table.pack(coroutine.yield(table.unpack(res, 2, res.n)))
                res = table.pack(coroutine.resume(co, table.unpack(y, 1, y.n)))
            end
            oth_threads[co] = nil
            if not res[1] then error(res[2], 0) end
            return table.unpack(res, 2, res.n)
        end)
        return old
    end,
    unhook = function(target)
        if oth_originals[target] then oth_originals[target] = nil end
        return genv.restorefunction(target)
    end,
    get_original_thread = function()
        local rec = oth_threads[coroutine.running()]
        return rec and rec.orig_thread or nil
    end,
    get_root_callback = function()
        local rec = oth_threads[coroutine.running()]
        return rec and rec.root or nil
    end,
    is_hook_thread = function()
        return oth_threads[coroutine.running()] ~= nil
    end,
}

local paint_signals = {}
local ok_rs, run_svc = pcall(function() return game:GetService("RunService") end)
genv.DrawingImmediate = {
    GetPaint = function(z)
        local key = tostring(z or 0)
        if not paint_signals[key] then
            local ev = make_event()
            if ok_rs and run_svc and run_svc.RenderStepped then
                run_svc.RenderStepped:Connect(function(...)
                    ev:_fire(...)
                end)
            end
            paint_signals[key] = ev
        end
        return paint_signals[key]
    end,
}

genv.websocket = genv.WebSocket
genv.syn = {
    request = genv.request,
    websocket = genv.WebSocket,
    queue_on_teleport = genv.queue_on_teleport,
}
)EPHS_BOOT";

void execute_luau_source(void* L, const std::string& name, const std::string& source);

bool register_unc_protected(void* L) {
    if (!L || !g_lua.valid) return false;
    const int top = g_lua.lua_gettop(L);
    g_lua.lua_pushcclosurek(L, &unc_register_entry, "ephs.init", 0, nullptr);
    if (safe_lua_pcall(L, 0, 0) != 0) {
        std::string err = read_lua_str(L, -1);
        if (g_broker) g_broker->log("WARN", "UNC init skipped: " + err);
        g_lua.lua_settop(L, top);
        return false;
    }
    g_lua.lua_settop(L, top);
    execute_luau_source(L, "ephs.bootstrap", kUncBootstrapLuau);
    return true;
}

void execute_luau_source(void* L, const std::string& name, const std::string& source) {
    if (!L || !g_lua.valid || source.empty()) return;

    const int saved_top = g_lua.lua_gettop(L);
    const SecCtxSnapshot saved_sec = save_sec_ctx(L);
    g_in_executor_call = true;

    std::string chunk = "@" + name;
    bool spawned = false;
    g_lua.lua_getfield(L, kLuaGlobalsIndex, "task");
    if (g_lua.lua_type(L, -1) == kLuaTTable) {
        g_lua.lua_getfield(L, -1, "spawn");
        g_lua.lua_remove(L, -2);
        if (g_lua.lua_type(L, -1) == kLuaTFunction) {
            elevate_lua_state(L, kExecutorIdentity, kExecutorCapabilities);
            void* child_L = g_lua.lua_newthread(L);
            if (child_L) {
                g_lua.lua_getfield(child_L, kLuaRegistryIndex, "_EPHS_GENV");
                void* gtv = g_lua.lua_index2addr(child_L, -1);
                if (stealth::is_readable_memory(gtv, 16) &&
                    *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(gtv) + 0x0c) == kLuaTTable) {
                    void* genv_tbl = *reinterpret_cast<void**>(gtv);
                    *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(child_L) + config::kLuaStateGtOffset) = genv_tbl;
                    if ((*reinterpret_cast<const std::uint8_t*>(child_L) & 4u) != 0u && g_lua.luaC_barrierf) {
                        g_lua.luaC_barrierf(child_L, child_L, genv_tbl);
                    }
                }
                g_lua.lua_settop(child_L, -2);
                elevate_lua_state(child_L, kExecutorIdentity, kExecutorCapabilities);
                if (compile_and_load_into_genv(child_L, chunk.c_str(), source) != 0) {
                    std::string err = read_lua_str(child_L, -1);
                    if (g_broker) g_broker->log("ERR", "[" + name + "] load: " + err);
                    g_lua.lua_settop(L, saved_top);
                    restore_sec_ctx(saved_sec);
                    g_in_executor_call = false;
                    return;
                }
                spawned = true;
            }
        }
    }

    if (spawned) {
        if (safe_lua_pcall(L, 1, 0) != 0) {
            std::string err = read_lua_str(L, -1);
            if (g_broker) g_broker->log("ERR", "[" + name + "] runtime: " + err);
        } else if (g_broker) {
            if (name != "ephs.bootstrap") g_broker->log("INFO", "Executed '" + name + "' cleanly.");
        }
    } else {
        g_lua.lua_settop(L, saved_top);
        void* child_L = g_lua.lua_newthread(L);
        if (!child_L) {
            g_lua.lua_settop(L, saved_top);
            restore_sec_ctx(saved_sec);
            g_in_executor_call = false;
            return;
        }
        g_lua.lua_getfield(child_L, kLuaRegistryIndex, "_EPHS_GENV");
        void* gtv = g_lua.lua_index2addr(child_L, -1);
        if (stealth::is_readable_memory(gtv, 16) &&
            *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(gtv) + 0x0c) == kLuaTTable) {
            void* genv_tbl = *reinterpret_cast<void**>(gtv);
            *reinterpret_cast<void**>(reinterpret_cast<std::uintptr_t>(child_L) + config::kLuaStateGtOffset) = genv_tbl;
            if ((*reinterpret_cast<const std::uint8_t*>(child_L) & 4u) != 0u && g_lua.luaC_barrierf) {
                g_lua.luaC_barrierf(child_L, child_L, genv_tbl);
            }
        }
        g_lua.lua_settop(child_L, -2);
        elevate_lua_state(child_L, kExecutorIdentity, kExecutorCapabilities);
        if (compile_and_load_into_genv(child_L, chunk.c_str(), source) != 0) {
            std::string err = read_lua_str(child_L, -1);
            if (g_broker) g_broker->log("ERR", "[" + name + "] load: " + err);
            g_lua.lua_settop(L, saved_top);
            restore_sec_ctx(saved_sec);
            g_in_executor_call = false;
            return;
        }
        if (safe_lua_pcall(child_L, 0, 0) != 0) {
            std::string err = read_lua_str(child_L, -1);
            if (g_broker) g_broker->log("ERR", "[" + name + "] runtime: " + err);
        } else if (g_broker) {
            g_broker->log("INFO", "Executed '" + name + "' cleanly.");
        }
    }

    g_lua.lua_settop(L, saved_top);
    restore_sec_ctx(saved_sec);
    g_in_executor_call = false;
}

struct GlOverlayProgram {
    using FnGenVertexArrays = void (*)(GLsizei, GLuint*);
    using FnBindVertexArray = void (*)(GLuint);
    using FnBlendFuncSeparate = void (*)(GLenum, GLenum, GLenum, GLenum);
    using FnBlendEquationSeparate = void (*)(GLenum, GLenum);
    using FnBindFramebuffer = void (*)(GLenum, GLuint);
    GLuint program = 0;
    GLuint vbo = 0;
    GLuint overlay_vao = 0;
    GLint loc_viewport = -1;
    GLint loc_pos = -1;
    GLint loc_col = -1;
    EGLContext ctx = EGL_NO_CONTEXT;
    FnGenVertexArrays gen_vaos = nullptr;
    FnBindVertexArray bind_vao = nullptr;
    FnBlendFuncSeparate blend_func_sep = nullptr;
    FnBlendEquationSeparate blend_eq_sep = nullptr;
    FnBindFramebuffer bind_fb = nullptr;
    bool procs_probed = false;
    bool failed = false;
    std::mutex mu;

    void ensure_ready() {
        EGLContext cur_ctx = eglGetCurrentContext();
        if (cur_ctx == EGL_NO_CONTEXT) return;
        if (cur_ctx != ctx || (program != 0 && !glIsProgram(program))) {
            program = 0;
            vbo = 0;
            overlay_vao = 0;
            loc_viewport = -1;
            loc_pos = -1;
            loc_col = -1;
            failed = false;
            ctx = cur_ctx;
        }
        if (!procs_probed) {
            procs_probed = true;
            gen_vaos = reinterpret_cast<FnGenVertexArrays>(eglGetProcAddress("glGenVertexArrays"));
            bind_vao = reinterpret_cast<FnBindVertexArray>(eglGetProcAddress("glBindVertexArray"));
            blend_func_sep = reinterpret_cast<FnBlendFuncSeparate>(eglGetProcAddress("glBlendFuncSeparate"));
            blend_eq_sep = reinterpret_cast<FnBlendEquationSeparate>(eglGetProcAddress("glBlendEquationSeparate"));
            bind_fb = reinterpret_cast<FnBindFramebuffer>(eglGetProcAddress("glBindFramebuffer"));
        }
        if (program != 0 || failed) return;
        static constexpr const char* kVs =
            "attribute vec2 aPos;\n"
            "attribute vec4 aCol;\n"
            "uniform vec2 uViewport;\n"
            "varying vec4 vCol;\n"
            "void main() {\n"
            "  vec2 ndc = vec2((aPos.x / uViewport.x) * 2.0 - 1.0,\n"
            "                  1.0 - (aPos.y / uViewport.y) * 2.0);\n"
            "  gl_Position = vec4(ndc, 0.0, 1.0);\n"
            "  vCol = aCol;\n"
            "}\n";
        static constexpr const char* kFs =
            "precision mediump float;\n"
            "varying vec4 vCol;\n"
            "void main() { gl_FragColor = vCol; }\n";

        auto compile = [](GLenum type, const char* src) -> GLuint {
            GLuint sh = glCreateShader(type);
            glShaderSource(sh, 1, &src, nullptr);
            glCompileShader(sh);
            GLint ok = 0;
            glGetShaderiv(sh, GL_COMPILE_STATUS, &ok);
            if (!ok) {
                glDeleteShader(sh);
                return 0;
            }
            return sh;
        };

        GLuint vs = compile(GL_VERTEX_SHADER, kVs);
        GLuint fs = compile(GL_FRAGMENT_SHADER, kFs);
        if (!vs || !fs) {
            if (vs) glDeleteShader(vs);
            if (fs) glDeleteShader(fs);
            failed = true;
            return;
        }
        program = glCreateProgram();
        glAttachShader(program, vs);
        glAttachShader(program, fs);
        glLinkProgram(program);
        glDeleteShader(vs);
        glDeleteShader(fs);
        GLint linked = 0;
        glGetProgramiv(program, GL_LINK_STATUS, &linked);
        if (!linked) {
            glDeleteProgram(program);
            program = 0;
            failed = true;
            return;
        }
        loc_viewport = glGetUniformLocation(program, "uViewport");
        loc_pos = glGetAttribLocation(program, "aPos");
        loc_col = glGetAttribLocation(program, "aCol");
        glGenBuffers(1, &vbo);
        if (gen_vaos && bind_vao) {
            GLint saved_vao = 0;
            glGetIntegerv(0x85B5, &saved_vao);
            if (glGetError() != GL_NO_ERROR) saved_vao = 0;
            gen_vaos(1, &overlay_vao);
            if (glGetError() != GL_NO_ERROR) overlay_vao = 0;
            bind_vao(static_cast<GLuint>(saved_vao));
        }
    }

    void draw_vertices(const std::vector<drawing::Vertex2D>& verts, float vw, float vh) {
        if (verts.empty() || vw <= 0.0f || vh <= 0.0f) return;
        std::lock_guard<std::mutex> gl_lk(mu);
        for (int i = 0; i < 8 && glGetError() != GL_NO_ERROR; ++i) {}
        ensure_ready();
        if (failed || program == 0 || vbo == 0 || loc_pos < 0 || loc_col < 0) return;

        GLint prev_fbo = 0;
        glGetIntegerv(0x8CA6 /* GL_DRAW_FRAMEBUFFER_BINDING */, &prev_fbo);
        if (glGetError() != GL_NO_ERROR) prev_fbo = 0;

        GLint prev_prog = 0;
        GLint prev_vbo = 0;
        GLint prev_vao = 0;
        GLint prev_vp[4]{};
        GLboolean prev_blend = glIsEnabled(GL_BLEND);
        GLboolean prev_depth = glIsEnabled(GL_DEPTH_TEST);
        GLboolean prev_cull = glIsEnabled(GL_CULL_FACE);
        GLboolean prev_scissor = glIsEnabled(GL_SCISSOR_TEST);
        GLboolean prev_stencil = glIsEnabled(0x0B90 /* GL_STENCIL_TEST */);
        GLboolean prev_sample_a2c = glIsEnabled(0x809E /* GL_SAMPLE_ALPHA_TO_COVERAGE */);
        GLboolean prev_rast_discard = glIsEnabled(0x8C89 /* GL_RASTERIZER_DISCARD */);
        for (int i = 0; i < 4 && glGetError() != GL_NO_ERROR; ++i) {}
        GLint prev_src_rgb = 0, prev_dst_rgb = 0;
        GLint prev_src_a = 0, prev_dst_a = 0;
        GLint prev_eq_rgb = 0, prev_eq_a = 0;
        GLboolean prev_mask[4]{1, 1, 1, 1};
        glGetIntegerv(GL_CURRENT_PROGRAM, &prev_prog);
        glGetIntegerv(GL_ARRAY_BUFFER_BINDING, &prev_vbo);
        constexpr GLenum kGlVertexArrayBinding = 0x85B5;
        if (bind_vao) {
            glGetIntegerv(kGlVertexArrayBinding, &prev_vao);
            if (glGetError() != GL_NO_ERROR) prev_vao = 0;
            bind_vao(overlay_vao);
        }
        glGetIntegerv(GL_VIEWPORT, prev_vp);
        glGetIntegerv(GL_BLEND_SRC_RGB, &prev_src_rgb);
        glGetIntegerv(GL_BLEND_DST_RGB, &prev_dst_rgb);
        glGetIntegerv(0x80CB /* GL_BLEND_SRC_ALPHA */, &prev_src_a);
        glGetIntegerv(0x80CA /* GL_BLEND_DST_ALPHA */, &prev_dst_a);
        glGetIntegerv(0x8009 /* GL_BLEND_EQUATION_RGB */, &prev_eq_rgb);
        glGetIntegerv(0x883D /* GL_BLEND_EQUATION_ALPHA */, &prev_eq_a);
        glGetBooleanv(0x0C23 /* GL_COLOR_WRITEMASK */, prev_mask);

        if (bind_fb && prev_fbo != 0) bind_fb(0x8D40 /* GL_FRAMEBUFFER */, 0);
        glColorMask(GL_TRUE, GL_TRUE, GL_TRUE, GL_TRUE);
        glViewport(0, 0, static_cast<GLsizei>(vw), static_cast<GLsizei>(vh));
        glDisable(GL_DEPTH_TEST);
        glDisable(GL_CULL_FACE);
        glDisable(GL_SCISSOR_TEST);
        glDisable(0x0B90 /* GL_STENCIL_TEST */);
        glDisable(0x809E /* GL_SAMPLE_ALPHA_TO_COVERAGE */);
        glDisable(0x8C89 /* GL_RASTERIZER_DISCARD */);
        glEnable(GL_BLEND);
        if (blend_eq_sep) blend_eq_sep(0x8006 /* GL_FUNC_ADD */, 0x8006);
        if (blend_func_sep) {
            blend_func_sep(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA, GL_ONE, GL_ONE_MINUS_SRC_ALPHA);
        } else {
            glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);
        }

        glUseProgram(program);
        glUniform2f(loc_viewport, vw, vh);
        glBindBuffer(GL_ARRAY_BUFFER, vbo);
        glBufferData(GL_ARRAY_BUFFER,
                     static_cast<GLsizeiptr>(verts.size() * sizeof(drawing::Vertex2D)),
                     verts.data(), GL_DYNAMIC_DRAW);

        glEnableVertexAttribArray(static_cast<GLuint>(loc_pos));
        glEnableVertexAttribArray(static_cast<GLuint>(loc_col));
        glVertexAttribPointer(static_cast<GLuint>(loc_pos), 2, GL_FLOAT, GL_FALSE,
                              sizeof(drawing::Vertex2D), reinterpret_cast<const void*>(0));
        glVertexAttribPointer(static_cast<GLuint>(loc_col), 4, GL_FLOAT, GL_FALSE,
                              sizeof(drawing::Vertex2D), reinterpret_cast<const void*>(2 * sizeof(float)));
        glDrawArrays(GL_TRIANGLES, 0, static_cast<GLsizei>(verts.size()));
        if (overlay_vao == 0) {
            glDisableVertexAttribArray(static_cast<GLuint>(loc_pos));
            glDisableVertexAttribArray(static_cast<GLuint>(loc_col));
        }

        glBindBuffer(GL_ARRAY_BUFFER, static_cast<GLuint>(prev_vbo));
        if (bind_vao) bind_vao(static_cast<GLuint>(prev_vao));
        if (bind_fb && prev_fbo != 0) bind_fb(0x8D40 /* GL_FRAMEBUFFER */, static_cast<GLuint>(prev_fbo));
        glUseProgram(static_cast<GLuint>(prev_prog));
        glViewport(prev_vp[0], prev_vp[1], prev_vp[2], prev_vp[3]);
        glColorMask(prev_mask[0], prev_mask[1], prev_mask[2], prev_mask[3]);
        if (blend_eq_sep && prev_eq_rgb != 0 && prev_eq_a != 0) {
            blend_eq_sep(static_cast<GLenum>(prev_eq_rgb), static_cast<GLenum>(prev_eq_a));
        }
        if (blend_func_sep) {
            blend_func_sep(static_cast<GLenum>(prev_src_rgb), static_cast<GLenum>(prev_dst_rgb),
                           static_cast<GLenum>(prev_src_a), static_cast<GLenum>(prev_dst_a));
        } else {
            glBlendFunc(static_cast<GLenum>(prev_src_rgb), static_cast<GLenum>(prev_dst_rgb));
        }
        if (!prev_blend) glDisable(GL_BLEND);
        if (prev_depth) glEnable(GL_DEPTH_TEST);
        if (prev_cull) glEnable(GL_CULL_FACE);
        if (prev_scissor) glEnable(GL_SCISSOR_TEST);
        if (prev_stencil) glEnable(0x0B90);
        if (prev_sample_a2c) glEnable(0x809E);
        if (prev_rast_discard) glEnable(0x8C89);
        for (int i = 0; i < 8 && glGetError() != GL_NO_ERROR; ++i) {}
    }
};

GlOverlayProgram g_gl_overlay;

bool dispatch_roblox_touch_to_ui(jint ptr_id, jfloat x, jfloat y, jint rbx_event, jint view_w, jint view_h) {
    if (!g_ui) return false;
    const int action = drawing::map_roblox_input_state_to_android_action(static_cast<int>(rbx_event));
    if (action < 0) return false;

    float px = static_cast<float>(x);
    float py = static_cast<float>(y);
    drawing::scale_roblox_input_coords(
        static_cast<float>(x), static_cast<float>(y),
        static_cast<int>(view_w), static_cast<int>(view_h),
        g_ui->viewport_width(), g_ui->viewport_height(),
        px, py);

    if (!g_input_touch_logged.exchange(true, std::memory_order_acq_rel) && g_broker) {
        g_broker->log("INFO", "Touch hook active (view=" + std::to_string(view_w) + "x" + std::to_string(view_h) +
                               " -> vp=" + std::to_string(static_cast<int>(g_ui->viewport_width())) + "x" +
                               std::to_string(static_cast<int>(g_ui->viewport_height())) + ").");
    }

    const jint active_ptr = g_ui_touch_ptr_id.load(std::memory_order_acquire);
    if (rbx_event == 0) {
        if (active_ptr == -1 || active_ptr == ptr_id) {
            if (g_ui->on_touch(action, px, py)) {
                g_ui_touch_ptr_id.store(ptr_id, std::memory_order_release);
                return true;
            }
        }
        return false;
    }

    if (active_ptr == ptr_id) {
        g_ui->on_touch(action, px, py);
        if (rbx_event == 2 || rbx_event == 3) {
            g_ui_touch_ptr_id.store(-1, std::memory_order_release);
        }
        return true;
    }
    return false;
}

void sync_host_editor_from_ui_thread(JNIEnv* env) {
    if (!env || !g_ui) return;
    const bool show = g_ui->is_expanded() && (g_ui->active_tab() == ui::DeltaTab::Editor);
    const ui::Rect ed = g_ui->editor_rect();
    const bool req_focus = g_ui->consume_focus_request();
    android::sync_android_editor_overlay(
        env, show, ed.x, ed.y, ed.w, ed.h,
        g_ui->viewport_width(), g_ui->viewport_height(),
        g_ui->ui_scale(), g_ui->editor_revision(),
        show ? g_ui->editor_text() : std::string(),
        req_focus);
}

void pull_host_editor_before_touch(JNIEnv* env) {
    if (!env || !g_ui) return;
    if (g_ui->is_expanded() && g_ui->active_tab() == ui::DeltaTab::Editor) {
        std::string edited;
        if (android::read_android_editor_text(env, edited)) {
            g_ui->sync_editor_text_from_host(std::move(edited));
        }
    }
}

void JNICALL hooked_native_pass_input(JNIEnv* env, jclass cls,
                                      jint ptr_id, jfloat x, jfloat y,
                                      jint event_type, jint view_w, jint view_h) {
    pull_host_editor_before_touch(env);
    const bool consumed = dispatch_roblox_touch_to_ui(ptr_id, x, y, event_type, view_w, view_h);
    sync_host_editor_from_ui_thread(env);
    if (consumed) {
        return;
    }
    if (g_orig_pass_input_addr != 0) {
        reinterpret_cast<FnNativePassInput>(g_orig_pass_input_addr)(
            env, cls, ptr_id, x, y, event_type, view_w, view_h);
    }
}

void JNICALL hooked_native_pass_input_batch(JNIEnv* env, jclass cls,
                                            jintArray ptr_ids, jfloatArray coords,
                                            jint count, jint event_type,
                                            jint view_w, jint view_h) {
    pull_host_editor_before_touch(env);
    bool consumed = false;
    if (g_ui && env && coords && count >= 1) {
        const jsize arr_len = env->GetArrayLength(coords);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        } else if (arr_len >= 2) {
            jint ptr0 = 0;
            if (ptr_ids) {
                const jsize id_len = env->GetArrayLength(ptr_ids);
                if (env->ExceptionCheck()) {
                    env->ExceptionClear();
                } else if (id_len >= 1) {
                    env->GetIntArrayRegion(ptr_ids, 0, 1, &ptr0);
                    if (env->ExceptionCheck()) {
                        env->ExceptionClear();
                        ptr0 = 0;
                    }
                }
            }
            jfloat xy[2]{0.0f, 0.0f};
            env->GetFloatArrayRegion(coords, 0, 2, xy);
            if (!env->ExceptionCheck()) {
                consumed = dispatch_roblox_touch_to_ui(ptr0, xy[0], xy[1], event_type, view_w, view_h);
            } else {
                env->ExceptionClear();
            }
        }
    }
    sync_host_editor_from_ui_thread(env);
    if (consumed) {
        return;
    }
    if (g_orig_input_addr != 0) {
        reinterpret_cast<FnNativePassInputBatch>(g_orig_input_addr)(
            env, cls, ptr_ids, coords, count, event_type, view_w, view_h);
    }
}

bool try_install_jni_input_hook() {
    std::unique_lock<std::mutex> lk(g_input_hook_mu, std::try_to_lock);
    if (!lk.owns_lock()) return false;
    if (g_input_hook_done.load(std::memory_order_acquire)) return true;
    if (g_orig_pass_input_addr == 0 && g_orig_input_addr == 0) return false;
    JavaVM* jvm = android::get_java_vm();
    if (!jvm) return false;

    JNIEnv* env = nullptr;
    bool attached = false;
    if (jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
        if (jvm->AttachCurrentThread(&env, nullptr) != JNI_OK || !env) return false;
        attached = true;
    }

    bool installed = false;
    jclass cls = android::find_app_class(env, "com.roblox.engine.jni.NativeInputInterface");
    if (cls) {
        JNINativeMethod methods[2]{};
        int count = 0;

        static constexpr const char* kSingleName = "nativePassInput";
        static constexpr const char* kSingleSig = "(IFFIII)V";
        if (g_orig_pass_input_addr != 0) {
            jmethodID mid1 = env->GetStaticMethodID(cls, kSingleName, kSingleSig);
            if (!mid1) {
                env->ExceptionClear();
            } else {
                methods[count++] = JNINativeMethod{
                    const_cast<char*>(kSingleName),
                    const_cast<char*>(kSingleSig),
                    reinterpret_cast<void*>(&hooked_native_pass_input)};
            }
        }

        static constexpr const char* kBatchName = "nativePassInputBatch";
        static constexpr const char* kBatchSig = "([I[FIIII)V";
        if (g_orig_input_addr != 0) {
            jmethodID mid2 = env->GetStaticMethodID(cls, kBatchName, kBatchSig);
            if (!mid2) {
                env->ExceptionClear();
            } else {
                methods[count++] = JNINativeMethod{
                    const_cast<char*>(kBatchName),
                    const_cast<char*>(kBatchSig),
                    reinterpret_cast<void*>(&hooked_native_pass_input_batch)};
            }
        }

        if (count > 0) {
            if (env->RegisterNatives(cls, methods, count) == JNI_OK) {
                installed = true;
                g_input_hook_done.store(true, std::memory_order_release);
            } else {
                env->ExceptionClear();
            }
        }
        env->DeleteLocalRef(cls);
    }

    if (attached) jvm->DetachCurrentThread();
    return installed;
}

void build_overlay_vertices(std::vector<drawing::Vertex2D>& verts, float vw, float vh) {
    if (!g_ui || !g_broker || vw < 64.0f || vh < 64.0f) return;
    g_ui->set_viewport(vw, vh);
    verts.clear();
    verts.reserve(1024);

    if (g_ui->drawing_esp_enabled()) {
        auto objs = g_broker->drawings().snapshot_sorted();
        for (const auto& o : objs) {
            using namespace drawing;
            if (o.type == PrimitiveType::Square) {
                if (o.filled) append_filled_rect_tris(verts, o.position.x, o.position.y, o.size.x, o.size.y, o.color);
                else append_stroked_rect_tris(verts, o.position.x, o.position.y, o.size.x, o.size.y, o.thickness, o.color);
            } else if (o.type == PrimitiveType::Line) {
                append_line_tris(verts, o.from.x, o.from.y, o.to.x, o.to.y, o.thickness, o.color);
            } else if (o.type == PrimitiveType::Circle) {
                append_circle_tris(verts, o.position.x, o.position.y, o.radius, o.num_sides, o.filled, o.thickness, o.color);
            } else if (o.type == PrimitiveType::Triangle) {
                append_triangle_tris(verts, o.point_a, o.point_b, o.point_c, o.filled, o.thickness, o.color);
            } else if (o.type == PrimitiveType::Quad) {
                append_quad_tris(verts, o.point_a, o.point_b, o.point_c, o.point_d, o.filled, o.thickness, o.color);
            } else if (o.type == PrimitiveType::Text && !o.text.empty()) {
                const float sc = std::max(1.0f, o.text_size / 8.0f);
                float tx = o.position.x;
                if (o.center_text) {
                    tx -= (static_cast<float>(o.text.size()) * 6.0f * sc) * 0.5f;
                }
                if (o.outline) {
                    ui::append_bitmap_text_tris(verts, tx + 1.0f, o.position.y + 1.0f, sc, o.outline_color, o.text);
                }
                ui::append_bitmap_text_tris(verts, tx, o.position.y, sc, o.color, o.text);
            }
        }
    }

    std::vector<drawing::DrawTextCmd> dummy_texts;
    g_ui->build_draw_list(verts, dummy_texts, config::all_live_exec_hooks_verified());
}

void maybe_retry_input_hook() {
    if (g_input_hook_done.load(std::memory_order_acquire)) return;
    if (g_input_hook_attempts.load(std::memory_order_relaxed) >= 120) return;
    const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    const auto prev_ms = g_last_input_retry_ms.load(std::memory_order_relaxed);
    if (prev_ms != 0 && (now_ms - prev_ms) < 500) return;
    std::int64_t expected_ms = prev_ms;
    if (!g_last_input_retry_ms.compare_exchange_strong(expected_ms, now_ms, std::memory_order_acq_rel)) return;
    g_input_hook_attempts.fetch_add(1, std::memory_order_relaxed);
    if (try_install_jni_input_hook() && g_broker) {
        g_broker->log("INFO", "Installed JNI NativeInputInterface touch hook (single + batch).");
    }
}

EGLBoolean hooked_egl_swap_buffers(EGLDisplay dpy, EGLSurface surf) {
    // The original EGL call is authoritative. Never convert a successful game frame
    // into EGL_FALSE because the overlay is unavailable or its context is unexpected.
    if (!g_orig_egl_swap) return EGL_FALSE;
    maybe_retry_input_hook();

    if (g_active_gfx_backend.load(std::memory_order_acquire) != 1 &&
        g_ui && g_broker &&
        dpy != EGL_NO_DISPLAY && surf != EGL_NO_SURFACE &&
        eglGetCurrentDisplay() == dpy &&
        eglGetCurrentContext() != EGL_NO_CONTEXT &&
        eglGetCurrentSurface(EGL_DRAW) == surf) {
        EGLint w = 0, h = 0;
        if (eglQuerySurface(dpy, surf, EGL_WIDTH, &w) == EGL_TRUE &&
            eglQuerySurface(dpy, surf, EGL_HEIGHT, &h) == EGL_TRUE &&
            w >= 64 && h >= 64) {
            g_egl_swap_seen.store(true, std::memory_order_release);
            static thread_local std::vector<drawing::Vertex2D> verts;
            build_overlay_vertices(verts, static_cast<float>(w), static_cast<float>(h));
            g_gl_overlay.draw_vertices(verts, static_cast<float>(w), static_cast<float>(h));
        }
    }
    return g_orig_egl_swap ? g_orig_egl_swap(dpy, surf) : EGL_FALSE;
}

// =========================================================================
// Vulkan 2D Overlay (for Android devices where Roblox renders with Vulkan)
// =========================================================================

using FnDlsym = void* (*)(void*, const char*);
FnDlsym g_orig_dlsym = nullptr;

PFN_vkGetInstanceProcAddr g_orig_vk_gipa = nullptr;
PFN_vkGetDeviceProcAddr g_orig_vk_gdpa = nullptr;
PFN_vkCreateInstance g_orig_vk_create_instance = nullptr;
PFN_vkCreateDevice g_orig_vk_create_device = nullptr;
PFN_vkDestroyDevice g_orig_vk_destroy_device = nullptr;
PFN_vkCreateSwapchainKHR g_orig_vk_create_swapchain = nullptr;
PFN_vkDestroySwapchainKHR g_orig_vk_destroy_swapchain = nullptr;
PFN_vkQueuePresentKHR g_orig_vk_queue_present = nullptr;

std::atomic<VkInstance> g_vk_instance{VK_NULL_HANDLE};

struct VkDeviceFuncs {
    VkDevice device = VK_NULL_HANDLE;
    VkPhysicalDevice phys = VK_NULL_HANDLE;
    VkQueue gfx_queue = VK_NULL_HANDLE;
    std::uint32_t gfx_family = 0;
    bool has_gfx_queue = false;
    VkPhysicalDeviceMemoryProperties mem_props{};

    PFN_vkGetDeviceProcAddr gdpa = nullptr;
    PFN_vkGetDeviceQueue get_device_queue = nullptr;
    PFN_vkDeviceWaitIdle device_wait_idle = nullptr;
    PFN_vkGetSwapchainImagesKHR get_swapchain_images = nullptr;
    PFN_vkCreateRenderPass create_render_pass = nullptr;
    PFN_vkDestroyRenderPass destroy_render_pass = nullptr;
    PFN_vkCreateImageView create_image_view = nullptr;
    PFN_vkDestroyImageView destroy_image_view = nullptr;
    PFN_vkCreateFramebuffer create_framebuffer = nullptr;
    PFN_vkDestroyFramebuffer destroy_framebuffer = nullptr;
    PFN_vkCreateShaderModule create_shader_module = nullptr;
    PFN_vkDestroyShaderModule destroy_shader_module = nullptr;
    PFN_vkCreatePipelineLayout create_pipeline_layout = nullptr;
    PFN_vkDestroyPipelineLayout destroy_pipeline_layout = nullptr;
    PFN_vkCreateGraphicsPipelines create_graphics_pipelines = nullptr;
    PFN_vkDestroyPipeline destroy_pipeline = nullptr;
    PFN_vkCreateCommandPool create_command_pool = nullptr;
    PFN_vkDestroyCommandPool destroy_command_pool = nullptr;
    PFN_vkAllocateCommandBuffers alloc_cmd_bufs = nullptr;
    PFN_vkFreeCommandBuffers free_cmd_bufs = nullptr;
    PFN_vkBeginCommandBuffer begin_cmd_buf = nullptr;
    PFN_vkEndCommandBuffer end_cmd_buf = nullptr;
    PFN_vkResetCommandBuffer reset_cmd_buf = nullptr;
    PFN_vkCmdBeginRenderPass cmd_begin_render_pass = nullptr;
    PFN_vkCmdEndRenderPass cmd_end_render_pass = nullptr;
    PFN_vkCmdBindPipeline cmd_bind_pipeline = nullptr;
    PFN_vkCmdSetViewport cmd_set_viewport = nullptr;
    PFN_vkCmdSetScissor cmd_set_scissor = nullptr;
    PFN_vkCmdPushConstants cmd_push_constants = nullptr;
    PFN_vkCmdBindVertexBuffers cmd_bind_vertex_buffers = nullptr;
    PFN_vkCmdDraw cmd_draw = nullptr;
    PFN_vkCreateBuffer create_buffer = nullptr;
    PFN_vkDestroyBuffer destroy_buffer = nullptr;
    PFN_vkGetBufferMemoryRequirements get_buf_mem_reqs = nullptr;
    PFN_vkAllocateMemory alloc_mem = nullptr;
    PFN_vkFreeMemory free_mem = nullptr;
    PFN_vkBindBufferMemory bind_buf_mem = nullptr;
    PFN_vkMapMemory map_mem = nullptr;
    PFN_vkUnmapMemory unmap_mem = nullptr;
    PFN_vkCreateSemaphore create_sem = nullptr;
    PFN_vkDestroySemaphore destroy_sem = nullptr;
    PFN_vkCreateFence create_fence = nullptr;
    PFN_vkDestroyFence destroy_fence = nullptr;
    PFN_vkWaitForFences wait_fences = nullptr;
    PFN_vkResetFences reset_fences = nullptr;
    PFN_vkQueueSubmit queue_submit = nullptr;
    bool resolved = false;
};

struct VkFrameRes {
    VkImageView view = VK_NULL_HANDLE;
    VkFramebuffer fb = VK_NULL_HANDLE;
    VkCommandBuffer cmd = VK_NULL_HANDLE;
    VkFence fence = VK_NULL_HANDLE;
    VkSemaphore overlay_sem = VK_NULL_HANDLE;
    VkBuffer vbo = VK_NULL_HANDLE;
    VkDeviceMemory vbo_mem = VK_NULL_HANDLE;
    std::size_t vbo_cap_bytes = 0;
};

struct VkSwapchainState {
    VkSwapchainKHR swapchain = VK_NULL_HANDLE;
    VkDevice device = VK_NULL_HANDLE;
    VkFormat format = VK_FORMAT_R8G8B8A8_UNORM;
    VkExtent2D extent{};
    int pretransform_deg = 0;
    bool color_attach_ok = true;
    bool initialized = false;
    bool disabled = false;

    VkRenderPass render_pass = VK_NULL_HANDLE;
    VkPipelineLayout pipe_layout = VK_NULL_HANDLE;
    VkPipeline pipeline = VK_NULL_HANDLE;
    VkShaderModule vert_mod = VK_NULL_HANDLE;
    VkShaderModule frag_mod = VK_NULL_HANDLE;
    VkCommandPool cmd_pool = VK_NULL_HANDLE;
    std::vector<VkFrameRes> frames;
};

std::mutex g_vk_mu;
std::vector<VkDeviceFuncs> g_vk_devices;
std::vector<VkSwapchainState> g_vk_swapchains;

int pretransform_to_deg(VkSurfaceTransformFlagBitsKHR tf) noexcept {
    if (tf == VK_SURFACE_TRANSFORM_ROTATE_90_BIT_KHR) return 90;
    if (tf == VK_SURFACE_TRANSFORM_ROTATE_180_BIT_KHR) return 180;
    if (tf == VK_SURFACE_TRANSFORM_ROTATE_270_BIT_KHR) return 270;
    return 0;
}

VkDeviceFuncs* find_vk_device_locked(VkDevice dev) noexcept {
    for (auto& d : g_vk_devices) {
        if (d.device == dev) return &d;
    }
    return nullptr;
}

VkSwapchainState* find_vk_swapchain_locked(VkSwapchainKHR sc) noexcept {
    for (auto& s : g_vk_swapchains) {
        if (s.swapchain == sc) return &s;
    }
    return nullptr;
}

std::uint32_t find_vk_mem_type(const VkPhysicalDeviceMemoryProperties& mp,
                               std::uint32_t type_bits,
                               VkMemoryPropertyFlags req) noexcept {
    for (std::uint32_t i = 0; i < mp.memoryTypeCount; ++i) {
        if ((type_bits & (1u << i)) != 0u && (mp.memoryTypes[i].propertyFlags & req) == req) {
            return i;
        }
    }
    return UINT32_MAX;
}

bool ensure_vk_frame_vbo(const VkDeviceFuncs& df, VkFrameRes& fr, std::size_t need_bytes) {
    if (fr.vbo != VK_NULL_HANDLE && fr.vbo_cap_bytes >= need_bytes) return true;
    if (fr.vbo != VK_NULL_HANDLE) {
        df.destroy_buffer(df.device, fr.vbo, nullptr);
        fr.vbo = VK_NULL_HANDLE;
    }
    if (fr.vbo_mem != VK_NULL_HANDLE) {
        df.free_mem(df.device, fr.vbo_mem, nullptr);
        fr.vbo_mem = VK_NULL_HANDLE;
    }
    fr.vbo_cap_bytes = 0;

    std::size_t alloc_sz = std::max<std::size_t>(need_bytes, 256u * 1024u);
    VkBufferCreateInfo bci{};
    bci.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    bci.size = static_cast<VkDeviceSize>(alloc_sz);
    bci.usage = VK_BUFFER_USAGE_VERTEX_BUFFER_BIT;
    bci.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    if (df.create_buffer(df.device, &bci, nullptr, &fr.vbo) != VK_SUCCESS) return false;

    VkMemoryRequirements mr{};
    df.get_buf_mem_reqs(df.device, fr.vbo, &mr);
    std::uint32_t mt = find_vk_mem_type(
        df.mem_props, mr.memoryTypeBits,
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    if (mt == UINT32_MAX) {
        df.destroy_buffer(df.device, fr.vbo, nullptr);
        fr.vbo = VK_NULL_HANDLE;
        return false;
    }
    VkMemoryAllocateInfo mai{};
    mai.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    mai.allocationSize = mr.size;
    mai.memoryTypeIndex = mt;
    if (df.alloc_mem(df.device, &mai, nullptr, &fr.vbo_mem) != VK_SUCCESS) {
        df.destroy_buffer(df.device, fr.vbo, nullptr);
        fr.vbo = VK_NULL_HANDLE;
        return false;
    }
    if (df.bind_buf_mem(df.device, fr.vbo, fr.vbo_mem, 0) != VK_SUCCESS) {
        df.destroy_buffer(df.device, fr.vbo, nullptr);
        df.free_mem(df.device, fr.vbo_mem, nullptr);
        fr.vbo = VK_NULL_HANDLE;
        fr.vbo_mem = VK_NULL_HANDLE;
        return false;
    }
    fr.vbo_cap_bytes = alloc_sz;
    return true;
}

void destroy_vk_swapchain_resources(const VkDeviceFuncs* df, VkSwapchainState& st) {
    if (!df || df->device == VK_NULL_HANDLE) {
        st.frames.clear();
        st.initialized = false;
        return;
    }
    if (df->device_wait_idle) df->device_wait_idle(df->device);
    for (auto& fr : st.frames) {
        if (fr.vbo != VK_NULL_HANDLE && df->destroy_buffer) df->destroy_buffer(df->device, fr.vbo, nullptr);
        if (fr.vbo_mem != VK_NULL_HANDLE && df->free_mem) df->free_mem(df->device, fr.vbo_mem, nullptr);
        if (fr.overlay_sem != VK_NULL_HANDLE && df->destroy_sem) df->destroy_sem(df->device, fr.overlay_sem, nullptr);
        if (fr.fence != VK_NULL_HANDLE && df->destroy_fence) df->destroy_fence(df->device, fr.fence, nullptr);
        if (fr.fb != VK_NULL_HANDLE && df->destroy_framebuffer) df->destroy_framebuffer(df->device, fr.fb, nullptr);
        if (fr.view != VK_NULL_HANDLE && df->destroy_image_view) df->destroy_image_view(df->device, fr.view, nullptr);
    }
    st.frames.clear();
    if (st.cmd_pool != VK_NULL_HANDLE && df->destroy_command_pool) {
        df->destroy_command_pool(df->device, st.cmd_pool, nullptr);
        st.cmd_pool = VK_NULL_HANDLE;
    }
    if (st.pipeline != VK_NULL_HANDLE && df->destroy_pipeline) {
        df->destroy_pipeline(df->device, st.pipeline, nullptr);
        st.pipeline = VK_NULL_HANDLE;
    }
    if (st.pipe_layout != VK_NULL_HANDLE && df->destroy_pipeline_layout) {
        df->destroy_pipeline_layout(df->device, st.pipe_layout, nullptr);
        st.pipe_layout = VK_NULL_HANDLE;
    }
    if (st.vert_mod != VK_NULL_HANDLE && df->destroy_shader_module) {
        df->destroy_shader_module(df->device, st.vert_mod, nullptr);
        st.vert_mod = VK_NULL_HANDLE;
    }
    if (st.frag_mod != VK_NULL_HANDLE && df->destroy_shader_module) {
        df->destroy_shader_module(df->device, st.frag_mod, nullptr);
        st.frag_mod = VK_NULL_HANDLE;
    }
    if (st.render_pass != VK_NULL_HANDLE && df->destroy_render_pass) {
        df->destroy_render_pass(df->device, st.render_pass, nullptr);
        st.render_pass = VK_NULL_HANDLE;
    }
    st.initialized = false;
}

bool init_vk_swapchain_resources(const VkDeviceFuncs& df, VkSwapchainState& st) {
    if (st.initialized) return !st.disabled;
    if (st.disabled || !df.resolved || !df.has_gfx_queue || !st.color_attach_ok ||
        st.extent.width < 64 || st.extent.height < 64) {
        st.disabled = true;
        return false;
    }

    std::uint32_t img_count = 0;
    if (df.get_swapchain_images(df.device, st.swapchain, &img_count, nullptr) != VK_SUCCESS || img_count == 0 || img_count > 16) {
        st.disabled = true;
        return false;
    }
    std::vector<VkImage> images(img_count);
    if (df.get_swapchain_images(df.device, st.swapchain, &img_count, images.data()) != VK_SUCCESS) {
        st.disabled = true;
        return false;
    }

    VkAttachmentDescription att{};
    att.format = st.format;
    att.samples = VK_SAMPLE_COUNT_1_BIT;
    att.loadOp = VK_ATTACHMENT_LOAD_OP_LOAD;
    att.storeOp = VK_ATTACHMENT_STORE_OP_STORE;
    att.stencilLoadOp = VK_ATTACHMENT_LOAD_OP_DONT_CARE;
    att.stencilStoreOp = VK_ATTACHMENT_STORE_OP_DONT_CARE;
    att.initialLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
    att.finalLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;

    VkAttachmentReference color_ref{0, VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL};
    VkSubpassDescription sub{};
    sub.pipelineBindPoint = VK_PIPELINE_BIND_POINT_GRAPHICS;
    sub.colorAttachmentCount = 1;
    sub.pColorAttachments = &color_ref;

    VkSubpassDependency deps[2]{};
    deps[0].srcSubpass = VK_SUBPASS_EXTERNAL;
    deps[0].dstSubpass = 0;
    deps[0].srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[0].dstStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[0].srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    deps[0].dstAccessMask = VK_ACCESS_COLOR_ATTACHMENT_READ_BIT | VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;

    deps[1].srcSubpass = 0;
    deps[1].dstSubpass = VK_SUBPASS_EXTERNAL;
    deps[1].srcStageMask = VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT;
    deps[1].dstStageMask = VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT;
    deps[1].srcAccessMask = VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT;
    deps[1].dstAccessMask = 0;

    VkRenderPassCreateInfo rp_ci{};
    rp_ci.sType = VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO;
    rp_ci.attachmentCount = 1;
    rp_ci.pAttachments = &att;
    rp_ci.subpassCount = 1;
    rp_ci.pSubpasses = &sub;
    rp_ci.dependencyCount = 2;
    rp_ci.pDependencies = deps;
    if (df.create_render_pass(df.device, &rp_ci, nullptr, &st.render_pass) != VK_SUCCESS) {
        destroy_vk_swapchain_resources(&df, st);
        st.disabled = true;
        return false;
    }

    VkShaderModuleCreateInfo vs_ci{};
    vs_ci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    vs_ci.codeSize = vk_shaders::kOverlayVertSpv.size() * sizeof(std::uint32_t);
    vs_ci.pCode = vk_shaders::kOverlayVertSpv.data();
    VkShaderModuleCreateInfo fs_ci{};
    fs_ci.sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO;
    fs_ci.codeSize = vk_shaders::kOverlayFragSpv.size() * sizeof(std::uint32_t);
    fs_ci.pCode = vk_shaders::kOverlayFragSpv.data();
    if (df.create_shader_module(df.device, &vs_ci, nullptr, &st.vert_mod) != VK_SUCCESS ||
        df.create_shader_module(df.device, &fs_ci, nullptr, &st.frag_mod) != VK_SUCCESS) {
        destroy_vk_swapchain_resources(&df, st);
        st.disabled = true;
        return false;
    }

    VkPushConstantRange pcr{};
    pcr.stageFlags = VK_SHADER_STAGE_VERTEX_BIT;
    pcr.offset = 0;
    pcr.size = sizeof(float) * 2;
    VkPipelineLayoutCreateInfo pl_ci{};
    pl_ci.sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO;
    pl_ci.pushConstantRangeCount = 1;
    pl_ci.pPushConstantRanges = &pcr;
    if (df.create_pipeline_layout(df.device, &pl_ci, nullptr, &st.pipe_layout) != VK_SUCCESS) {
        destroy_vk_swapchain_resources(&df, st);
        st.disabled = true;
        return false;
    }

    VkPipelineShaderStageCreateInfo stages[2]{};
    stages[0].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[0].stage = VK_SHADER_STAGE_VERTEX_BIT;
    stages[0].module = st.vert_mod;
    stages[0].pName = "main";
    stages[1].sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO;
    stages[1].stage = VK_SHADER_STAGE_FRAGMENT_BIT;
    stages[1].module = st.frag_mod;
    stages[1].pName = "main";

    VkVertexInputBindingDescription bind{};
    bind.binding = 0;
    bind.stride = sizeof(drawing::Vertex2D);
    bind.inputRate = VK_VERTEX_INPUT_RATE_VERTEX;
    VkVertexInputAttributeDescription attrs[2]{};
    attrs[0].location = 0;
    attrs[0].binding = 0;
    attrs[0].format = VK_FORMAT_R32G32_SFLOAT;
    attrs[0].offset = 0;
    attrs[1].location = 1;
    attrs[1].binding = 0;
    attrs[1].format = VK_FORMAT_R32G32B32A32_SFLOAT;
    attrs[1].offset = sizeof(float) * 2;

    VkPipelineVertexInputStateCreateInfo vi{};
    vi.sType = VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO;
    vi.vertexBindingDescriptionCount = 1;
    vi.pVertexBindingDescriptions = &bind;
    vi.vertexAttributeDescriptionCount = 2;
    vi.pVertexAttributeDescriptions = attrs;

    VkPipelineInputAssemblyStateCreateInfo ia{};
    ia.sType = VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO;
    ia.topology = VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;

    VkPipelineViewportStateCreateInfo vp_st{};
    vp_st.sType = VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO;
    vp_st.viewportCount = 1;
    vp_st.scissorCount = 1;

    VkPipelineRasterizationStateCreateInfo rs{};
    rs.sType = VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO;
    rs.polygonMode = VK_POLYGON_MODE_FILL;
    rs.cullMode = VK_CULL_MODE_NONE;
    rs.frontFace = VK_FRONT_FACE_COUNTER_CLOCKWISE;
    rs.lineWidth = 1.0f;

    VkPipelineMultisampleStateCreateInfo ms{};
    ms.sType = VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO;
    ms.rasterizationSamples = VK_SAMPLE_COUNT_1_BIT;

    VkPipelineColorBlendAttachmentState cba{};
    cba.blendEnable = VK_TRUE;
    cba.srcColorBlendFactor = VK_BLEND_FACTOR_SRC_ALPHA;
    cba.dstColorBlendFactor = VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
    cba.colorBlendOp = VK_BLEND_OP_ADD;
    cba.srcAlphaBlendFactor = VK_BLEND_FACTOR_ONE;
    cba.dstAlphaBlendFactor = VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
    cba.alphaBlendOp = VK_BLEND_OP_ADD;
    cba.colorWriteMask = VK_COLOR_COMPONENT_R_BIT | VK_COLOR_COMPONENT_G_BIT |
                         VK_COLOR_COMPONENT_B_BIT | VK_COLOR_COMPONENT_A_BIT;

    VkPipelineColorBlendStateCreateInfo cb{};
    cb.sType = VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO;
    cb.attachmentCount = 1;
    cb.pAttachments = &cba;

    VkDynamicState dyn_states[2] = {VK_DYNAMIC_STATE_VIEWPORT, VK_DYNAMIC_STATE_SCISSOR};
    VkPipelineDynamicStateCreateInfo dyn{};
    dyn.sType = VK_STRUCTURE_TYPE_PIPELINE_DYNAMIC_STATE_CREATE_INFO;
    dyn.dynamicStateCount = 2;
    dyn.pDynamicStates = dyn_states;

    VkGraphicsPipelineCreateInfo gp_ci{};
    gp_ci.sType = VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO;
    gp_ci.stageCount = 2;
    gp_ci.pStages = stages;
    gp_ci.pVertexInputState = &vi;
    gp_ci.pInputAssemblyState = &ia;
    gp_ci.pViewportState = &vp_st;
    gp_ci.pRasterizationState = &rs;
    gp_ci.pMultisampleState = &ms;
    gp_ci.pColorBlendState = &cb;
    gp_ci.pDynamicState = &dyn;
    gp_ci.layout = st.pipe_layout;
    gp_ci.renderPass = st.render_pass;
    gp_ci.subpass = 0;

    if (df.create_graphics_pipelines(df.device, VK_NULL_HANDLE, 1, &gp_ci, nullptr, &st.pipeline) != VK_SUCCESS) {
        destroy_vk_swapchain_resources(&df, st);
        st.disabled = true;
        return false;
    }

    VkCommandPoolCreateInfo cp_ci{};
    cp_ci.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    cp_ci.flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT;
    cp_ci.queueFamilyIndex = df.gfx_family;
    if (df.create_command_pool(df.device, &cp_ci, nullptr, &st.cmd_pool) != VK_SUCCESS) {
        destroy_vk_swapchain_resources(&df, st);
        st.disabled = true;
        return false;
    }

    st.frames.resize(img_count);
    std::vector<VkCommandBuffer> cmds(img_count, VK_NULL_HANDLE);
    VkCommandBufferAllocateInfo cb_ai{};
    cb_ai.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    cb_ai.commandPool = st.cmd_pool;
    cb_ai.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    cb_ai.commandBufferCount = img_count;
    if (df.alloc_cmd_bufs(df.device, &cb_ai, cmds.data()) != VK_SUCCESS) {
        destroy_vk_swapchain_resources(&df, st);
        st.disabled = true;
        return false;
    }

    for (std::uint32_t i = 0; i < img_count; ++i) {
        auto& fr = st.frames[i];
        fr.cmd = cmds[i];

        VkImageViewCreateInfo iv_ci{};
        iv_ci.sType = VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO;
        iv_ci.image = images[i];
        iv_ci.viewType = VK_IMAGE_VIEW_TYPE_2D;
        iv_ci.format = st.format;
        iv_ci.subresourceRange.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT;
        iv_ci.subresourceRange.baseMipLevel = 0;
        iv_ci.subresourceRange.levelCount = 1;
        iv_ci.subresourceRange.baseArrayLayer = 0;
        iv_ci.subresourceRange.layerCount = 1;
        if (df.create_image_view(df.device, &iv_ci, nullptr, &fr.view) != VK_SUCCESS) {
            destroy_vk_swapchain_resources(&df, st);
            st.disabled = true;
            return false;
        }

        VkFramebufferCreateInfo fb_ci{};
        fb_ci.sType = VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO;
        fb_ci.renderPass = st.render_pass;
        fb_ci.attachmentCount = 1;
        fb_ci.pAttachments = &fr.view;
        fb_ci.width = st.extent.width;
        fb_ci.height = st.extent.height;
        fb_ci.layers = 1;
        if (df.create_framebuffer(df.device, &fb_ci, nullptr, &fr.fb) != VK_SUCCESS) {
            destroy_vk_swapchain_resources(&df, st);
            st.disabled = true;
            return false;
        }

        VkFenceCreateInfo f_ci{};
        f_ci.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
        f_ci.flags = VK_FENCE_CREATE_SIGNALED_BIT;
        VkSemaphoreCreateInfo s_ci{};
        s_ci.sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO;
        if (df.create_fence(df.device, &f_ci, nullptr, &fr.fence) != VK_SUCCESS ||
            df.create_sem(df.device, &s_ci, nullptr, &fr.overlay_sem) != VK_SUCCESS) {
            destroy_vk_swapchain_resources(&df, st);
            st.disabled = true;
            return false;
        }
    }

    st.initialized = true;
    return true;
}

VKAPI_ATTR VkResult VKAPI_CALL hooked_vk_create_instance(
    const VkInstanceCreateInfo* pCreateInfo,
    const VkAllocationCallbacks* pAllocator,
    VkInstance* pInstance) {
    if (!g_orig_vk_gipa && g_orig_dlsym) {
        if (void* vk = dlopen("libvulkan.so", RTLD_NOW | RTLD_NOLOAD)) {
            g_orig_vk_gipa = reinterpret_cast<PFN_vkGetInstanceProcAddr>(g_orig_dlsym(vk, "vkGetInstanceProcAddr"));
            dlclose(vk);
        }
        if (!g_orig_vk_gipa) {
            g_orig_vk_gipa = reinterpret_cast<PFN_vkGetInstanceProcAddr>(g_orig_dlsym(RTLD_DEFAULT, "vkGetInstanceProcAddr"));
        }
    }
    if (!g_orig_vk_create_instance && g_orig_vk_gipa) {
        g_orig_vk_create_instance = reinterpret_cast<PFN_vkCreateInstance>(
            g_orig_vk_gipa(VK_NULL_HANDLE, "vkCreateInstance"));
    }
    if (!g_orig_vk_create_instance) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult res = g_orig_vk_create_instance(pCreateInfo, pAllocator, pInstance);
    if (res == VK_SUCCESS && pInstance && *pInstance != VK_NULL_HANDLE) {
        g_vk_instance.store(*pInstance, std::memory_order_release);
    }
    return res;
}

VKAPI_ATTR VkResult VKAPI_CALL hooked_vk_create_device(
    VkPhysicalDevice physicalDevice,
    const VkDeviceCreateInfo* pCreateInfo,
    const VkAllocationCallbacks* pAllocator,
    VkDevice* pDevice) {
    if (!g_orig_vk_gipa && g_orig_dlsym) {
        if (void* vk = dlopen("libvulkan.so", RTLD_NOW | RTLD_NOLOAD)) {
            g_orig_vk_gipa = reinterpret_cast<PFN_vkGetInstanceProcAddr>(g_orig_dlsym(vk, "vkGetInstanceProcAddr"));
            dlclose(vk);
        }
        if (!g_orig_vk_gipa) {
            g_orig_vk_gipa = reinterpret_cast<PFN_vkGetInstanceProcAddr>(g_orig_dlsym(RTLD_DEFAULT, "vkGetInstanceProcAddr"));
        }
    }
    if (!g_orig_vk_create_device && g_orig_vk_gipa) {
        g_orig_vk_create_device = reinterpret_cast<PFN_vkCreateDevice>(
            g_orig_vk_gipa(g_vk_instance.load(std::memory_order_acquire), "vkCreateDevice"));
    }
    if (!g_orig_vk_create_device) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult res = g_orig_vk_create_device(physicalDevice, pCreateInfo, pAllocator, pDevice);
    if (res != VK_SUCCESS || !pDevice || *pDevice == VK_NULL_HANDLE) return res;

    VkDeviceFuncs df{};
    df.device = *pDevice;
    df.phys = physicalDevice;

    VkInstance inst = g_vk_instance.load(std::memory_order_acquire);
    if (!g_orig_vk_gdpa && g_orig_vk_gipa && inst != VK_NULL_HANDLE) {
        g_orig_vk_gdpa = reinterpret_cast<PFN_vkGetDeviceProcAddr>(
            g_orig_vk_gipa(inst, "vkGetDeviceProcAddr"));
    }
    df.gdpa = g_orig_vk_gdpa;

    if (g_orig_vk_gipa && inst != VK_NULL_HANDLE) {
        auto get_mem_props = reinterpret_cast<PFN_vkGetPhysicalDeviceMemoryProperties>(
            g_orig_vk_gipa(inst, "vkGetPhysicalDeviceMemoryProperties"));
        if (get_mem_props) get_mem_props(physicalDevice, &df.mem_props);

        auto get_q_props = reinterpret_cast<PFN_vkGetPhysicalDeviceQueueFamilyProperties>(
            g_orig_vk_gipa(inst, "vkGetPhysicalDeviceQueueFamilyProperties"));
        if (get_q_props && pCreateInfo && pCreateInfo->queueCreateInfoCount > 0 && pCreateInfo->pQueueCreateInfos) {
            std::uint32_t qf_count = 0;
            get_q_props(physicalDevice, &qf_count, nullptr);
            if (qf_count > 0 && qf_count <= 64) {
                std::vector<VkQueueFamilyProperties> qf(qf_count);
                get_q_props(physicalDevice, &qf_count, qf.data());
                for (std::uint32_t i = 0; i < pCreateInfo->queueCreateInfoCount; ++i) {
                    const std::uint32_t fam = pCreateInfo->pQueueCreateInfos[i].queueFamilyIndex;
                    if (fam < qf_count && (qf[fam].queueFlags & VK_QUEUE_GRAPHICS_BIT) != 0) {
                        df.gfx_family = fam;
                        df.has_gfx_queue = true;
                        break;
                    }
                }
            }
        }
    }

    if (df.gdpa) {
        auto load_dev = [&](auto& fn, const char* nm) {
            fn = reinterpret_cast<std::decay_t<decltype(fn)>>(df.gdpa(df.device, nm));
        };
        load_dev(df.get_device_queue, "vkGetDeviceQueue");
        load_dev(df.device_wait_idle, "vkDeviceWaitIdle");
        load_dev(df.get_swapchain_images, "vkGetSwapchainImagesKHR");
        load_dev(df.create_render_pass, "vkCreateRenderPass");
        load_dev(df.destroy_render_pass, "vkDestroyRenderPass");
        load_dev(df.create_image_view, "vkCreateImageView");
        load_dev(df.destroy_image_view, "vkDestroyImageView");
        load_dev(df.create_framebuffer, "vkCreateFramebuffer");
        load_dev(df.destroy_framebuffer, "vkDestroyFramebuffer");
        load_dev(df.create_shader_module, "vkCreateShaderModule");
        load_dev(df.destroy_shader_module, "vkDestroyShaderModule");
        load_dev(df.create_pipeline_layout, "vkCreatePipelineLayout");
        load_dev(df.destroy_pipeline_layout, "vkDestroyPipelineLayout");
        load_dev(df.create_graphics_pipelines, "vkCreateGraphicsPipelines");
        load_dev(df.destroy_pipeline, "vkDestroyPipeline");
        load_dev(df.create_command_pool, "vkCreateCommandPool");
        load_dev(df.destroy_command_pool, "vkDestroyCommandPool");
        load_dev(df.alloc_cmd_bufs, "vkAllocateCommandBuffers");
        load_dev(df.free_cmd_bufs, "vkFreeCommandBuffers");
        load_dev(df.begin_cmd_buf, "vkBeginCommandBuffer");
        load_dev(df.end_cmd_buf, "vkEndCommandBuffer");
        load_dev(df.reset_cmd_buf, "vkResetCommandBuffer");
        load_dev(df.cmd_begin_render_pass, "vkCmdBeginRenderPass");
        load_dev(df.cmd_end_render_pass, "vkCmdEndRenderPass");
        load_dev(df.cmd_bind_pipeline, "vkCmdBindPipeline");
        load_dev(df.cmd_set_viewport, "vkCmdSetViewport");
        load_dev(df.cmd_set_scissor, "vkCmdSetScissor");
        load_dev(df.cmd_push_constants, "vkCmdPushConstants");
        load_dev(df.cmd_bind_vertex_buffers, "vkCmdBindVertexBuffers");
        load_dev(df.cmd_draw, "vkCmdDraw");
        load_dev(df.create_buffer, "vkCreateBuffer");
        load_dev(df.destroy_buffer, "vkDestroyBuffer");
        load_dev(df.get_buf_mem_reqs, "vkGetBufferMemoryRequirements");
        load_dev(df.alloc_mem, "vkAllocateMemory");
        load_dev(df.free_mem, "vkFreeMemory");
        load_dev(df.bind_buf_mem, "vkBindBufferMemory");
        load_dev(df.map_mem, "vkMapMemory");
        load_dev(df.unmap_mem, "vkUnmapMemory");
        load_dev(df.create_sem, "vkCreateSemaphore");
        load_dev(df.destroy_sem, "vkDestroySemaphore");
        load_dev(df.create_fence, "vkCreateFence");
        load_dev(df.destroy_fence, "vkDestroyFence");
        load_dev(df.wait_fences, "vkWaitForFences");
        load_dev(df.reset_fences, "vkResetFences");
        load_dev(df.queue_submit, "vkQueueSubmit");

        if (df.has_gfx_queue && df.get_device_queue) {
            df.get_device_queue(df.device, df.gfx_family, 0, &df.gfx_queue);
            if (df.gfx_queue == VK_NULL_HANDLE) df.has_gfx_queue = false;
        }
        df.resolved = df.get_swapchain_images && df.create_render_pass && df.create_image_view &&
                      df.create_framebuffer && df.create_shader_module && df.create_pipeline_layout &&
                      df.create_graphics_pipelines && df.create_command_pool && df.alloc_cmd_bufs &&
                      df.begin_cmd_buf && df.end_cmd_buf && df.reset_cmd_buf &&
                      df.cmd_begin_render_pass && df.cmd_end_render_pass && df.cmd_bind_pipeline &&
                      df.cmd_set_viewport && df.cmd_set_scissor && df.cmd_push_constants &&
                      df.cmd_bind_vertex_buffers && df.cmd_draw && df.create_buffer &&
                      df.get_buf_mem_reqs && df.alloc_mem && df.bind_buf_mem &&
                      df.map_mem && df.unmap_mem && df.create_sem && df.create_fence &&
                      df.wait_fences && df.reset_fences && df.queue_submit;
    }

    std::lock_guard<std::mutex> vk_lk(g_vk_mu);
    g_vk_devices.push_back(std::move(df));
    return res;
}

VKAPI_ATTR void VKAPI_CALL hooked_vk_destroy_device(VkDevice device, const VkAllocationCallbacks* pAllocator) {
    {
        std::lock_guard<std::mutex> vk_lk(g_vk_mu);
        VkDeviceFuncs* df = find_vk_device_locked(device);
        for (auto it = g_vk_swapchains.begin(); it != g_vk_swapchains.end();) {
            if (it->device == device) {
                destroy_vk_swapchain_resources(df, *it);
                it = g_vk_swapchains.erase(it);
            } else {
                ++it;
            }
        }
        g_vk_devices.erase(
            std::remove_if(g_vk_devices.begin(), g_vk_devices.end(),
                           [device](const VkDeviceFuncs& d) { return d.device == device; }),
            g_vk_devices.end());
    }
    PFN_vkDestroyDevice orig = g_orig_vk_destroy_device;
    if (!orig && g_orig_vk_gdpa && device != VK_NULL_HANDLE) {
        orig = reinterpret_cast<PFN_vkDestroyDevice>(g_orig_vk_gdpa(device, "vkDestroyDevice"));
    }
    if (orig) orig(device, pAllocator);
}

VKAPI_ATTR VkResult VKAPI_CALL hooked_vk_create_swapchain(
    VkDevice device,
    const VkSwapchainCreateInfoKHR* pCreateInfo,
    const VkAllocationCallbacks* pAllocator,
    VkSwapchainKHR* pSwapchain) {
    PFN_vkCreateSwapchainKHR orig = g_orig_vk_create_swapchain;
    if (!orig && g_orig_vk_gdpa && device != VK_NULL_HANDLE) {
        orig = reinterpret_cast<PFN_vkCreateSwapchainKHR>(g_orig_vk_gdpa(device, "vkCreateSwapchainKHR"));
    }
    if (!orig) return VK_ERROR_INITIALIZATION_FAILED;
    VkResult res = orig(device, pCreateInfo, pAllocator, pSwapchain);
    if (res == VK_SUCCESS && pSwapchain && *pSwapchain != VK_NULL_HANDLE && pCreateInfo) {
        VkSwapchainState st{};
        st.swapchain = *pSwapchain;
        st.device = device;
        st.format = pCreateInfo->imageFormat;
        st.extent = pCreateInfo->imageExtent;
        st.pretransform_deg = pretransform_to_deg(pCreateInfo->preTransform);
        st.color_attach_ok = (pCreateInfo->imageUsage & VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT) != 0;

        std::lock_guard<std::mutex> vk_lk(g_vk_mu);
        g_vk_swapchains.push_back(std::move(st));
    }
    return res;
}

VKAPI_ATTR void VKAPI_CALL hooked_vk_destroy_swapchain(
    VkDevice device,
    VkSwapchainKHR swapchain,
    const VkAllocationCallbacks* pAllocator) {
    {
        std::lock_guard<std::mutex> vk_lk(g_vk_mu);
        VkDeviceFuncs* df = find_vk_device_locked(device);
        for (auto it = g_vk_swapchains.begin(); it != g_vk_swapchains.end(); ++it) {
            if (it->swapchain == swapchain) {
                destroy_vk_swapchain_resources(df, *it);
                g_vk_swapchains.erase(it);
                break;
            }
        }
    }
    PFN_vkDestroySwapchainKHR orig = g_orig_vk_destroy_swapchain;
    if (!orig && g_orig_vk_gdpa && device != VK_NULL_HANDLE) {
        orig = reinterpret_cast<PFN_vkDestroySwapchainKHR>(g_orig_vk_gdpa(device, "vkDestroySwapchainKHR"));
    }
    if (orig) orig(device, swapchain, pAllocator);
}

VKAPI_ATTR VkResult VKAPI_CALL hooked_vk_queue_present(
    VkQueue queue,
    const VkPresentInfoKHR* pPresentInfo) {
    maybe_retry_input_hook();
    if (!g_orig_vk_queue_present) return VK_ERROR_DEVICE_LOST;
    if (!pPresentInfo || pPresentInfo->swapchainCount != 1 || !pPresentInfo->pSwapchains || !pPresentInfo->pImageIndices) {
        return g_orig_vk_queue_present(queue, pPresentInfo);
    }

    VkSemaphore overlay_wait_sem = VK_NULL_HANDLE;
    bool submitted_overlay = false;
    {
        std::lock_guard<std::mutex> vk_lk(g_vk_mu);
        VkSwapchainState* st = find_vk_swapchain_locked(pPresentInfo->pSwapchains[0]);
        VkDeviceFuncs* df = st ? find_vk_device_locked(st->device) : nullptr;
        if (st && df && init_vk_swapchain_resources(*df, *st)) {
            const std::uint32_t img_idx = pPresentInfo->pImageIndices[0];
            if (img_idx < st->frames.size()) {
                const bool swapped_wh = (st->pretransform_deg == 90 || st->pretransform_deg == 270);
                const float logical_w = static_cast<float>(swapped_wh ? st->extent.height : st->extent.width);
                const float logical_h = static_cast<float>(swapped_wh ? st->extent.width : st->extent.height);
                static thread_local std::vector<drawing::Vertex2D> verts;
                build_overlay_vertices(verts, logical_w, logical_h);
                if (!verts.empty()) {
                    drawing::apply_vk_pretransform_pixels(
                        verts, static_cast<float>(st->extent.width), static_cast<float>(st->extent.height),
                        st->pretransform_deg);
                    auto& fr = st->frames[img_idx];
                    const std::size_t vbytes = verts.size() * sizeof(drawing::Vertex2D);
                    if (df->wait_fences(df->device, 1, &fr.fence, VK_TRUE, UINT64_MAX) == VK_SUCCESS &&
                        ensure_vk_frame_vbo(*df, fr, vbytes)) {
                        void* mapped = nullptr;
                        if (df->map_mem(df->device, fr.vbo_mem, 0, static_cast<VkDeviceSize>(vbytes), 0, &mapped) == VK_SUCCESS && mapped) {
                            std::memcpy(mapped, verts.data(), vbytes);
                            df->unmap_mem(df->device, fr.vbo_mem);

                            df->reset_cmd_buf(fr.cmd, 0);

                            VkCommandBufferBeginInfo bi{};
                            bi.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
                            bi.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
                            if (df->begin_cmd_buf(fr.cmd, &bi) == VK_SUCCESS) {
                                VkRenderPassBeginInfo rbi{};
                                rbi.sType = VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO;
                                rbi.renderPass = st->render_pass;
                                rbi.framebuffer = fr.fb;
                                rbi.renderArea.offset = {0, 0};
                                rbi.renderArea.extent = st->extent;
                                df->cmd_begin_render_pass(fr.cmd, &rbi, VK_SUBPASS_CONTENTS_INLINE);

                                df->cmd_bind_pipeline(fr.cmd, VK_PIPELINE_BIND_POINT_GRAPHICS, st->pipeline);
                                VkViewport vp{};
                                vp.x = 0.0f;
                                vp.y = 0.0f;
                                vp.width = static_cast<float>(st->extent.width);
                                vp.height = static_cast<float>(st->extent.height);
                                vp.minDepth = 0.0f;
                                vp.maxDepth = 1.0f;
                                df->cmd_set_viewport(fr.cmd, 0, 1, &vp);

                                VkRect2D sc{};
                                sc.offset = {0, 0};
                                sc.extent = st->extent;
                                df->cmd_set_scissor(fr.cmd, 0, 1, &sc);

                                const float pc_vp[2] = {vp.width, vp.height};
                                df->cmd_push_constants(fr.cmd, st->pipe_layout, VK_SHADER_STAGE_VERTEX_BIT, 0, sizeof(pc_vp), pc_vp);

                                VkDeviceSize voff = 0;
                                df->cmd_bind_vertex_buffers(fr.cmd, 0, 1, &fr.vbo, &voff);
                                df->cmd_draw(fr.cmd, static_cast<std::uint32_t>(verts.size()), 1, 0, 0);
                                df->cmd_end_render_pass(fr.cmd);

                                if (df->end_cmd_buf(fr.cmd) == VK_SUCCESS &&
                                    df->reset_fences(df->device, 1, &fr.fence) == VK_SUCCESS) {
                                    static thread_local std::vector<VkPipelineStageFlags> wait_stages;
                                    wait_stages.assign(
                                        pPresentInfo->waitSemaphoreCount,
                                        VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT);
                                    VkSubmitInfo si{};
                                    si.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
                                    si.waitSemaphoreCount = pPresentInfo->waitSemaphoreCount;
                                    si.pWaitSemaphores = pPresentInfo->pWaitSemaphores;
                                    si.pWaitDstStageMask = wait_stages.empty() ? nullptr : wait_stages.data();
                                    si.commandBufferCount = 1;
                                    si.pCommandBuffers = &fr.cmd;
                                    si.signalSemaphoreCount = 1;
                                    si.pSignalSemaphores = &fr.overlay_sem;
                                    VkQueue sub_q = df->gfx_queue ? df->gfx_queue : queue;
                                    if (df->queue_submit(sub_q, 1, &si, fr.fence) == VK_SUCCESS) {
                                        overlay_wait_sem = fr.overlay_sem;
                                        submitted_overlay = true;
                                        if (g_active_gfx_backend.exchange(1, std::memory_order_acq_rel) != 1 && g_ui) {
                                            g_ui->set_device_summary(
                                                "ABI: arm64-v8a | GFX: Vulkan (rot " +
                                                std::to_string(st->pretransform_deg) + ")");
                                        }
                                    } else {
                                        st->disabled = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (submitted_overlay && overlay_wait_sem != VK_NULL_HANDLE) {
        VkPresentInfoKHR mod_pi = *pPresentInfo;
        mod_pi.waitSemaphoreCount = 1;
        mod_pi.pWaitSemaphores = &overlay_wait_sem;
        return g_orig_vk_queue_present(queue, &mod_pi);
    }
    return g_orig_vk_queue_present(queue, pPresentInfo);
}

VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL hooked_vk_get_device_proc_addr(VkDevice device, const char* pName);

VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL hooked_vk_get_instance_proc_addr(VkInstance instance, const char* pName) {
    if (instance != VK_NULL_HANDLE) {
        VkInstance expected = VK_NULL_HANDLE;
        g_vk_instance.compare_exchange_strong(expected, instance, std::memory_order_acq_rel);
    }
    if (!g_orig_vk_gipa || !pName) return nullptr;
    PFN_vkVoidFunction fn = g_orig_vk_gipa(instance, pName);
    if (!fn) return nullptr;
    if (std::strcmp(pName, "vkCreateInstance") == 0) {
        g_orig_vk_create_instance = reinterpret_cast<PFN_vkCreateInstance>(fn);
        return reinterpret_cast<PFN_vkVoidFunction>(&hooked_vk_create_instance);
    }
    if (std::strcmp(pName, "vkCreateDevice") == 0) {
        g_orig_vk_create_device = reinterpret_cast<PFN_vkCreateDevice>(fn);
        return reinterpret_cast<PFN_vkVoidFunction>(&hooked_vk_create_device);
    }
    if (std::strcmp(pName, "vkDestroyDevice") == 0) {
        g_orig_vk_destroy_device = reinterpret_cast<PFN_vkDestroyDevice>(fn);
        return reinterpret_cast<PFN_vkVoidFunction>(&hooked_vk_destroy_device);
    }
    if (std::strcmp(pName, "vkGetDeviceProcAddr") == 0) {
        g_orig_vk_gdpa = reinterpret_cast<PFN_vkGetDeviceProcAddr>(fn);
        return reinterpret_cast<PFN_vkVoidFunction>(&hooked_vk_get_device_proc_addr);
    }
    if (std::strcmp(pName, "vkCreateSwapchainKHR") == 0) {
        g_orig_vk_create_swapchain = reinterpret_cast<PFN_vkCreateSwapchainKHR>(fn);
        return reinterpret_cast<PFN_vkVoidFunction>(&hooked_vk_create_swapchain);
    }
    if (std::strcmp(pName, "vkDestroySwapchainKHR") == 0) {
        g_orig_vk_destroy_swapchain = reinterpret_cast<PFN_vkDestroySwapchainKHR>(fn);
        return reinterpret_cast<PFN_vkVoidFunction>(&hooked_vk_destroy_swapchain);
    }
    if (std::strcmp(pName, "vkQueuePresentKHR") == 0) {
        g_orig_vk_queue_present = reinterpret_cast<PFN_vkQueuePresentKHR>(fn);
        return reinterpret_cast<PFN_vkVoidFunction>(&hooked_vk_queue_present);
    }
    return fn;
}

VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL hooked_vk_get_device_proc_addr(VkDevice device, const char* pName) {
    if (!g_orig_vk_gdpa || !pName) return nullptr;
    PFN_vkVoidFunction fn = g_orig_vk_gdpa(device, pName);
    if (!fn) return nullptr;
    if (std::strcmp(pName, "vkDestroyDevice") == 0) {
        g_orig_vk_destroy_device = reinterpret_cast<PFN_vkDestroyDevice>(fn);
        return reinterpret_cast<PFN_vkVoidFunction>(&hooked_vk_destroy_device);
    }
    if (std::strcmp(pName, "vkCreateSwapchainKHR") == 0) {
        g_orig_vk_create_swapchain = reinterpret_cast<PFN_vkCreateSwapchainKHR>(fn);
        return reinterpret_cast<PFN_vkVoidFunction>(&hooked_vk_create_swapchain);
    }
    if (std::strcmp(pName, "vkDestroySwapchainKHR") == 0) {
        g_orig_vk_destroy_swapchain = reinterpret_cast<PFN_vkDestroySwapchainKHR>(fn);
        return reinterpret_cast<PFN_vkVoidFunction>(&hooked_vk_destroy_swapchain);
    }
    if (std::strcmp(pName, "vkQueuePresentKHR") == 0) {
        g_orig_vk_queue_present = reinterpret_cast<PFN_vkQueuePresentKHR>(fn);
        return reinterpret_cast<PFN_vkVoidFunction>(&hooked_vk_queue_present);
    }
    return fn;
}

void* hooked_dlsym(void* handle, const char* symbol) {
    if (!g_orig_dlsym) return nullptr;
    void* res = g_orig_dlsym(handle, symbol);
    if (!res || !symbol) return res;
    if (std::strcmp(symbol, "vkGetInstanceProcAddr") == 0) {
        g_orig_vk_gipa = reinterpret_cast<PFN_vkGetInstanceProcAddr>(res);
        return reinterpret_cast<void*>(&hooked_vk_get_instance_proc_addr);
    }
    if (std::strcmp(symbol, "vkGetDeviceProcAddr") == 0) {
        g_orig_vk_gdpa = reinterpret_cast<PFN_vkGetDeviceProcAddr>(res);
        return reinterpret_cast<void*>(&hooked_vk_get_device_proc_addr);
    }
    if (std::strcmp(symbol, "vkCreateInstance") == 0) {
        g_orig_vk_create_instance = reinterpret_cast<PFN_vkCreateInstance>(res);
        return reinterpret_cast<void*>(&hooked_vk_create_instance);
    }
    if (std::strcmp(symbol, "vkCreateDevice") == 0) {
        g_orig_vk_create_device = reinterpret_cast<PFN_vkCreateDevice>(res);
        return reinterpret_cast<void*>(&hooked_vk_create_device);
    }
    if (std::strcmp(symbol, "vkDestroyDevice") == 0) {
        g_orig_vk_destroy_device = reinterpret_cast<PFN_vkDestroyDevice>(res);
        return reinterpret_cast<void*>(&hooked_vk_destroy_device);
    }
    if (std::strcmp(symbol, "vkCreateSwapchainKHR") == 0) {
        g_orig_vk_create_swapchain = reinterpret_cast<PFN_vkCreateSwapchainKHR>(res);
        return reinterpret_cast<void*>(&hooked_vk_create_swapchain);
    }
    if (std::strcmp(symbol, "vkDestroySwapchainKHR") == 0) {
        g_orig_vk_destroy_swapchain = reinterpret_cast<PFN_vkDestroySwapchainKHR>(res);
        return reinterpret_cast<void*>(&hooked_vk_destroy_swapchain);
    }
    if (std::strcmp(symbol, "vkQueuePresentKHR") == 0) {
        g_orig_vk_queue_present = reinterpret_cast<PFN_vkQueuePresentKHR>(res);
        return reinterpret_cast<void*>(&hooked_vk_queue_present);
    }
    if (std::strcmp(symbol, "eglSwapBuffers") == 0) {
        if (!g_orig_egl_swap) g_orig_egl_swap = reinterpret_cast<FnEglSwapBuffers>(res);
        return reinterpret_cast<void*>(&hooked_egl_swap_buffers);
    }
    return res;
}

struct alignas(8) RbxIdentityArg {
    std::uint32_t identity = 2u;
    std::uint32_t reserved = 0u;
    std::uint64_t ptr0 = 0u;
    std::uint64_t ptr1 = 0u;
};

int hooked_waiting_hybrid_step(void* job, void* stats) {
    const int step_ret = g_orig_waiting_step ? g_orig_waiting_step(job, stats) : 1;
    if (!job || !g_lua.valid || !g_active_engine) return step_ret;
    static std::atomic<std::uint64_t> s_step_count{0};
    if (!g_input_hook_done.load(std::memory_order_acquire)) {
        if ((s_step_count.fetch_add(1, std::memory_order_relaxed) % 60ULL) == 0ULL) maybe_retry_input_hook();
    }
    const auto job_addr = reinterpret_cast<std::uintptr_t>(job);
    if (!stealth::is_plausible_arm64_user_ptr(job_addr)) return step_ret;
    if (!stealth::is_readable_memory(reinterpret_cast<const void*>(job_addr + config::kWaitingHybridJobScriptContextOffset), sizeof(void*) * 2)) return step_ret;
    void* sc = *reinterpret_cast<void**>(job_addr + config::kWaitingHybridJobScriptContextOffset);
    void* sc_ctrl = *reinterpret_cast<void**>(job_addr + config::kWaitingHybridJobScriptContextOffset + sizeof(void*));
    if (!stealth::is_readable_memory(sc, sizeof(void*)) || !stealth::is_readable_memory(sc_ctrl, sizeof(void*))) return step_ret;
    const auto sc_addr = reinterpret_cast<std::uintptr_t>(sc);
    if (!stealth::is_readable_memory(reinterpret_cast<const void*>(sc_addr + config::kScriptContextShutdownFlagOffset), sizeof(std::int32_t))) return step_ret;
    const auto shutdown_flag = *reinterpret_cast<const std::int32_t*>(sc_addr + config::kScriptContextShutdownFlagOffset);
    if (shutdown_flag < 0 || shutdown_flag >= 3) {
        std::lock_guard<std::mutex> vm_lk(g_vm_mu);
        g_tracked_scs.erase(std::remove_if(g_tracked_scs.begin(), g_tracked_scs.end(), [sc](const TrackedScState& e) { return e.sc == sc; }), g_tracked_scs.end());
        return step_ret;
    }
    void* L = nullptr;
    {
        std::lock_guard<std::mutex> vm_lk(g_vm_mu);
        for (const auto& e : g_tracked_scs) if (e.sc == sc && e.L != nullptr) { L = e.L; break; }
    }
    if (!L) {
        static constexpr RbxIdentityArg kGameIdentity{2u, 0u, 0u, 0u};
        static constexpr std::array<void*, 2> kNullScriptSp{nullptr, nullptr};
        L = g_lua.script_ctx_open_state(sc, &kGameIdentity, kNullScriptSp.data());
        if (!L || !stealth::is_readable_memory(L, 0x80)) return step_ret;
        void* es = g_lua.get_extraspace(L);
        if (!stealth::is_readable_memory(es, 0x40)) return step_ret;
    }
    g_active_engine->on_luau_thread_tick(L);
    return step_ret;
}

void perm_prompt_cb(void*) {
    bool opened = android::request_all_files_access_popup();
    if (g_broker) {
        g_broker->log(opened ? "INFO" : "WARN",
                      opened ? "Opened Android All-Files Access settings dialog."
                             : "Settings popup unavailable; continuing with scoped app storage.");
    }
}

std::string clip_paste_cb(void*) {
    return android::get_clipboard_text();
}
#endif

}  // namespace

ExecutorEngine::ExecutorEngine(unc::RuntimeBroker& broker) : broker_(broker) {
    status_.live_exec_ready = config::all_live_exec_hooks_verified();
    if (!status_.live_exec_ready) {
        status_.gate_reason = "GATED: missing verified Luau C-API RVAs.";
    }
}

void ExecutorEngine::on_script_context_changed() noexcept {
#ifdef __ANDROID__
    std::lock_guard<std::mutex> vm_lk(g_vm_mu);
    g_tracked_scs.clear();
#endif
    autoexec_ran_.store(false, std::memory_order_release);
}

void ExecutorEngine::on_luau_thread_tick(void* lua_state) {
    if (!lua_state) return;
    const std::uintptr_t ptr_val = reinterpret_cast<std::uintptr_t>(lua_state);
    std::uintptr_t prev = captured_state_.exchange(ptr_val, std::memory_order_acq_rel);
    if (prev == 0) broker_.log("INFO", "Captured live Roblox Luau VM state.");
#ifdef __ANDROID__
    const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    bool need_unc = false, need_bootstrap = false, need_autoexec = false, is_this_game = false, any_live_game = false;
    std::int64_t this_age_ms = 0;
    {
        std::lock_guard<std::mutex> vm_lk(g_vm_mu);
        g_tracked_scs.erase(std::remove_if(g_tracked_scs.begin(), g_tracked_scs.end(), [](const TrackedScState& e) {
            if (!e.sc) return false;
            const auto sc_addr = reinterpret_cast<std::uintptr_t>(e.sc);
            if (!stealth::is_readable_memory(reinterpret_cast<const void*>(sc_addr + config::kScriptContextShutdownFlagOffset), sizeof(std::int32_t))) return true;
            const auto fl = *reinterpret_cast<const std::int32_t*>(sc_addr + config::kScriptContextShutdownFlagOffset);
            return (fl < 0 || fl >= 3);
        }), g_tracked_scs.end());
        auto it = std::find_if(g_tracked_scs.begin(), g_tracked_scs.end(), [lua_state](const TrackedScState& e) { return e.L == lua_state; });
        if (it == g_tracked_scs.end()) {
            if (g_tracked_scs.size() >= 32) g_tracked_scs.erase(g_tracked_scs.begin());
            void* sc_ptr = nullptr;
            if (g_lua.valid && config::kFnScriptContextFromState.is_ready() && status_.libroblox_base != 0) {
                using FnScFromL = void* (*)(void*);
                sc_ptr = reinterpret_cast<FnScFromL>(status_.libroblox_base + *config::kFnScriptContextFromState.rva)(lua_state);
            }
            TrackedScState entry{};
            entry.sc = sc_ptr; entry.L = lua_state; entry.first_seen_ms = now_ms;
            g_tracked_scs.push_back(entry);
            it = g_tracked_scs.end() - 1;
        }
        need_unc = !it->unc_registered; need_bootstrap = !it->bootstrapped; need_autoexec = !it->autoexec_ran;
        is_this_game = it->is_game; this_age_ms = now_ms - it->first_seen_ms;
        for (const auto& e : g_tracked_scs) if (e.is_game) { any_live_game = true; break; }
    }
    if (g_lua.valid && need_unc) {
        const bool ok = register_unc_protected(lua_state);
        bool probed_game = false;
        if (ok) {
            const int top = g_lua.lua_gettop(lua_state);
            g_lua.lua_getfield(lua_state, kLuaRegistryIndex, "_EPHS_IS_GAME");
            probed_game = read_lua_bool(lua_state, -1);
            g_lua.lua_settop(lua_state, top);
        }
        {
            std::lock_guard<std::mutex> vm_lk(g_vm_mu);
            for (auto& e : g_tracked_scs) if (e.L == lua_state) { e.unc_registered = true; e.is_game = probed_game; break; }
        }
        is_this_game = probed_game;
        if (probed_game) any_live_game = true;
        if (ok) broker_.log("INFO", probed_game ? "Registered UNC environment on in-game Luau VM." : "Registered UNC environment on app Luau VM.");
    }
    if (g_lua.valid && need_bootstrap) {
        { std::lock_guard<std::mutex> vm_lk(g_vm_mu); for (auto& e : g_tracked_scs) if (e.L == lua_state) { e.bootstrapped = true; break; } }
        if (is_this_game && g_ui && g_ui->tablet_optimizer_enabled()) {
            execute_luau_source(lua_state, "ephs.bootstrap",
                "if game.PlaceId ~= 0 then if not game:IsLoaded() then pcall(function() game.Loaded:Wait() end) end task.wait(1) "
                "pcall(function() settings().Rendering.QualityLevel = Enum.QualityLevel.Level01 end) "
                "pcall(function() local L=game:GetService('Lighting'); L.GlobalShadows=false; L.ShadowSoftness=0; L.FogEnd=9e9; "
                "for _,v in ipairs(L:GetChildren()) do if v:IsA('PostEffect') then v.Enabled=false end end end) "
                "pcall(function() local T=workspace:FindFirstChildOfClass('Terrain'); if T then "
                "T.WaterWaveSize=0; T.WaterWaveSpeed=0; T.WaterReflectance=0; T.WaterTransparency=0 end end) end");
        }
    }
    if (need_autoexec) {
        std::lock_guard<std::mutex> vm_lk(g_vm_mu);
        for (auto& e : g_tracked_scs) if (e.L == lua_state) { e.autoexec_ran = true; break; }
        if (is_this_game) {
            for (auto& tp_src : broker_.drain_teleport_scripts()) {
                if (!tp_src.empty()) broker_.enqueue_script("teleport_queue", std::move(tp_src), true);
            }
            if (!g_ui_autoexec_disabled()) {
                for (const auto& path : broker_.fs().list_autoexec_scripts()) {
                    std::ifstream ifs(path, std::ios::binary);
                    if (!ifs) continue;
                    std::string src((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
                    if (!src.empty()) broker_.enqueue_script(path, std::move(src), true);
                }
            }
        }
    }
    if (!is_this_game && (any_live_game || this_age_ms < 1500)) return;
    auto pending = broker_.drain_scripts();
    if (pending.empty()) return;
    if (!config::all_live_exec_hooks_verified()) {
        for (const auto& scr : pending) broker_.log("WARN", "Script '" + scr.name + "' gated.");
        return;
    }
    for (const auto& scr : pending) execute_luau_source(lua_state, scr.name, scr.source);
#else
    auto pending = broker_.drain_scripts();
    (void)pending;
#endif
}

bool ExecutorEngine::g_ui_autoexec_disabled() const noexcept {
#ifdef __ANDROID__
    return g_ui && !g_ui->auto_exec_enabled();
#else
    return false;
#endif
}

bool ExecutorEngine::start() {
    if (running_.exchange(true)) return true;
    {
        std::lock_guard<std::mutex> lk(g_engine_mu);
        g_active_engine = this;
    }

#ifdef __ANDROID__
    auto st = android::initialize_storage_paths(false);
    if (!st.resolved_root_dir.empty() && st.resolved_root_dir != broker_.fs().root().string()) {
        broker_.set_storage_root(st.resolved_root_dir);
    }
    broker_.set_storage_permission_granted(st.has_all_files_permission);
    broker_.log("INFO", st.status_detail);

    stealth::ModuleLayout mod{};
    for (int attempt = 0; attempt < 240 && !mod.valid_elf_header; ++attempt) {
        if (stealth::find_and_validate_libroblox(mod)) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    if (!mod.valid_elf_header || mod.base == 0) {
        status_.libroblox_found = false;
        broker_.log("ERR", "libroblox.so ELF64 AArch64 validation failed.");
        return false;
    }

    bool vtable_ok = false;
    if (mod.size > config::kVtableWaitingHybridStepSlotRva + sizeof(std::uintptr_t)) {
        const auto* vt_slot = reinterpret_cast<const std::uintptr_t*>(mod.base + config::kVtableWaitingHybridStepSlotRva);
        if (stealth::is_readable_memory(vt_slot, sizeof(std::uintptr_t)) &&
            *vt_slot == mod.base + config::kFnWaitingHybridStepRva) {
            vtable_ok = true;
        }
    }

    const auto dev_prof = compat::probe_current_device();
    const auto compat_dec = compat::select_compatible_library(dev_prof, mod.valid_elf_header, vtable_ok);
    broker_.log(compat_dec.compatible ? "INFO" : "WARN", compat_dec.reason);
    if (!compat_dec.compatible) {
        status_.libroblox_found = mod.valid_elf_header;
        status_.libroblox_base = mod.base;
        status_.gate_reason = compat_dec.reason;
        return false;
    }

    status_.libroblox_found = true;
    status_.libroblox_base = mod.base;
    g_lua.resolve(mod.base);
    EPHS_LOGI("Validated libroblox.so base=0x%llx", static_cast<unsigned long long>(mod.base));

    static hook::HookManager s_hooks;
    static ui::DeltaOverlayController s_ui(broker_);
    s_ui.set_device_summary(compat::format_device_summary(dev_prof, compat_dec));
    s_ui.set_permission_callback(&perm_prompt_cb, nullptr);
    s_ui.set_clipboard_callback(&clip_paste_cb, nullptr);
    g_hooks = &s_hooks;
    g_ui = &s_ui;
    g_broker = &broker_;

    if (auto* dlsym_slot = stealth::find_got_slot_in_module(mod.base, mod.size, "dlsym")) {
        const std::uintptr_t cur_dlsym = *dlsym_slot;
        if (cur_dlsym != 0 && cur_dlsym != reinterpret_cast<std::uintptr_t>(&hooked_dlsym)) {
            std::uintptr_t orig_dl = 0;
            if (s_hooks.install_got_slot(dlsym_slot, reinterpret_cast<std::uintptr_t>(&hooked_dlsym),
                                         &orig_dl, "dlsym") && orig_dl != 0) {
                g_orig_dlsym = reinterpret_cast<FnDlsym>(orig_dl);
                status_.vulkan_hook_installed = true;
                broker_.log("INFO", "Installed GOT dlsym hook for Vulkan/EGL render overlay.");
            }
        }
    }

    if (auto* swap_slot = stealth::find_got_slot_in_module(mod.base, mod.size, "eglSwapBuffers")) {
        const std::uintptr_t current_swap = *swap_slot;
        if (current_swap != 0 && current_swap != reinterpret_cast<std::uintptr_t>(&hooked_egl_swap_buffers)) {
            std::uintptr_t orig = 0;
            if (s_hooks.install_got_slot(swap_slot, reinterpret_cast<std::uintptr_t>(&hooked_egl_swap_buffers),
                                         &orig, "eglSwapBuffers") && orig != 0) {
                g_orig_egl_swap = reinterpret_cast<FnEglSwapBuffers>(orig);
                status_.egl_hook_installed = true;
                broker_.log("INFO", "Installed GOT eglSwapBuffers Delta-UI/Drawing hook.");
            } else {
                broker_.log("WARN", "eglSwapBuffers GOT slot was unresolved; render hook left disabled.");
            }
        } else {
            broker_.log("WARN", "eglSwapBuffers GOT slot invalid or already hooked; render hook left disabled.");
        }
    }

    if (config::kFnNativePassInput.is_ready() &&
        stealth::is_rva_in_text(*config::kFnNativePassInput.rva, mod.text_start, mod.text_end)) {
        g_orig_pass_input_addr = mod.base + *config::kFnNativePassInput.rva;
    }
    if (config::kFnNativePassInputBatch.is_ready() &&
        stealth::is_rva_in_text(*config::kFnNativePassInputBatch.rva, mod.text_start, mod.text_end)) {
        g_orig_input_addr = mod.base + *config::kFnNativePassInputBatch.rva;
    }
    if (g_orig_pass_input_addr != 0 || g_orig_input_addr != 0) {
        if (try_install_jni_input_hook()) {
            status_.input_hook_installed = true;
            broker_.log("INFO", "Installed JNI NativeInputInterface touch hook (single + batch).");
        }
    }

    // Verified in Runs #30/#31: StepResult int return (w0=1), RbxIdentityArg + 16-byte shared_ptr args, and readonly-safe lua_pcall init
    if (g_lua.valid && mod.size > config::kVtableWaitingHybridStepSlotRva + sizeof(std::uintptr_t)) {
        auto* vt_slot = reinterpret_cast<std::uintptr_t*>(mod.base + config::kVtableWaitingHybridStepSlotRva);
        const std::uintptr_t expected = mod.base + config::kFnWaitingHybridStepRva;
        if (*vt_slot == expected) {
            std::uintptr_t orig = 0;
            if (s_hooks.install_vtable_slot(vt_slot,
                                            reinterpret_cast<std::uintptr_t>(&hooked_waiting_hybrid_step),
                                            &orig, "WaitingHybridScriptsJob::step")) {
                g_orig_waiting_step = reinterpret_cast<FnWaitingHybridStep>(orig);
                status_.task_spawn_hook_installed = true;
                broker_.log("INFO", "Installed vtable WaitingHybridScriptsJob::step hook (zero .text patch).");
            }
        } else {
            broker_.log("WARN", "WaitingHybridScriptsJob vtable slot mismatch; VM tick hook skipped safely.");
        }
    }
    return status_.egl_hook_installed || status_.vulkan_hook_installed || status_.input_hook_installed || status_.task_spawn_hook_installed;
#else
    return true;
#endif
}

void ExecutorEngine::stop() {
    running_.store(false);
#ifdef __ANDROID__
    if (g_hooks) g_hooks->restore_all();
#endif
    std::lock_guard<std::mutex> lk(g_engine_mu);
    if (g_active_engine == this) g_active_engine = nullptr;
}

VmHookStatus ExecutorEngine::status() const {
    VmHookStatus copy = status_;
    std::uintptr_t st = captured_state_.load(std::memory_order_acquire);
    copy.lua_state_captured = (st != 0);
    copy.captured_lua_state = st;
    copy.input_hook_installed = copy.input_hook_installed
#ifdef __ANDROID__
        || g_input_hook_done.load(std::memory_order_acquire)
#endif
        ;
    return copy;
}

}  // namespace ephs::vm
