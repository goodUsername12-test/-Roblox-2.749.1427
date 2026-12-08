#include "ephs/luau_vm.hpp"
#include "ephs/android_storage.hpp"
#include "ephs/arm64_hook.hpp"
#include "ephs/delta_ui.hpp"
#include "ephs/stealth_guard.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef __ANDROID__
#include <EGL/egl.h>
#include <GLES2/gl2.h>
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

using FnNativePassInputBatch = void (*)(JNIEnv*, jclass, jintArray, jfloatArray, jint, jint, jint, jint);
std::uintptr_t g_orig_input_addr = 0;
std::atomic<bool> g_input_hook_done{false};
std::atomic<bool> g_egl_swap_seen{false};
std::atomic<int> g_input_hook_attempts{0};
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
    void (*luau_compile)(void* out_std_str, const char* src, std::size_t len) = nullptr;
    int (*luau_load_raw)(void* L, const char* chunk, const char* data, std::size_t size, int env) = nullptr;
    using FnLuaPFunc = void (*)(void* L, void* ud);
    int (*lua_pcall)(void* L, int nargs, int nresults, int errfunc) = nullptr;
    int (*luaD_pcall)(void* L, FnLuaPFunc func, void* ud, std::ptrdiff_t old_top, std::ptrdiff_t ef) = nullptr;
    FnLuaPFunc f_call = nullptr;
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

    bool valid = false;

    void resolve(std::uintptr_t base) noexcept {
        auto at = [base](const config::ResolvedRva& r) -> std::uintptr_t {
            return r.is_ready() ? (base + *r.rva) : 0;
        };
        cpp_free = reinterpret_cast<decltype(cpp_free)>(at(config::kFnCppFree));
        luau_compile = reinterpret_cast<decltype(luau_compile)>(at(config::kFnLuauCompile));
        luau_load_raw = reinterpret_cast<decltype(luau_load_raw)>(at(config::kFnLuauLoadRaw));
        lua_pcall = reinterpret_cast<decltype(lua_pcall)>(at(config::kFnLuaPCall));
        luaD_pcall = reinterpret_cast<decltype(luaD_pcall)>(at(config::kFnLuaDPcall));
        f_call = reinterpret_cast<decltype(f_call)>(at(config::kFnLuaFCall));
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

        valid = cpp_free && luau_compile && luau_load_raw && luaD_pcall && f_call &&
                lua_gettop && lua_settop && lua_type && lua_index2addr &&
                lua_tolstring && lua_pushlstring && lua_pushstring &&
                lua_pushnumber && lua_pushboolean && lua_pushnil &&
                lua_pushvalue && lua_remove && lua_pushcclosurek &&
                lua_createtable && lua_setfield && lua_getfield &&
                lua_settable && lua_newthread && get_extraspace && get_sec_ctx && script_ctx_open_state;
    }
};

LuauApi g_lua;

struct LuaCallS {
    void* func;
    int nresults;
};

int safe_lua_pcall(void* L, int nargs, int nresults) {
    if (!L || !g_lua.valid || !g_lua.luaD_pcall || !g_lua.f_call || nargs < 0) return -1;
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
    LuaCallS c{fn_slot, nresults};
    const std::ptrdiff_t old_top = fn_slot - stack;
    const int status = g_lua.luaD_pcall(L, g_lua.f_call, &c, old_top, 0);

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

std::mutex g_vm_mu;
std::vector<void*> g_registered_vm_states;
thread_local bool g_in_executor_call = false;

std::string compile_luau_bytecode(std::string_view src) {
    if (!g_lua.valid || src.empty()) return {};
    alignas(16) std::array<std::uint8_t, 24> raw{};
    g_lua.luau_compile(raw.data(), src.data(), src.size());

    std::size_t len = 0;
    const char* ptr = nullptr;
    const bool is_long = (raw[0] & 1u) != 0;
    if (!is_long) {
        len = static_cast<std::size_t>(raw[0] >> 1);
        ptr = reinterpret_cast<const char*>(raw.data() + 1);
    } else {
        std::memcpy(&len, raw.data() + 8, sizeof(len));
        std::memcpy(&ptr, raw.data() + 16, sizeof(ptr));
    }
    std::string out;
    if (ptr && len > 0 && len < (32u * 1024u * 1024u)) {
        out.assign(ptr, len);
    }
    if (is_long && ptr) {
        g_lua.cpp_free(const_cast<char*>(ptr));
    }
    return out;
}

void elevate_lua_state(void* L, std::uint32_t identity, std::uint64_t caps) noexcept {
    if (!L || !g_lua.valid || !stealth::is_readable_memory(L, 0x80)) return;
    if (void* es = g_lua.get_extraspace(L)) {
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

int unc_checkcaller(void* L) {
    bool is_exec = g_in_executor_call;
    if (!is_exec && L && stealth::is_readable_memory(L, 0x80)) {
        if (void* es = g_lua.get_extraspace(L)) {
            if (config::kExtraSpaceOffsets.capabilities.has_value() &&
                stealth::is_readable_memory(es, *config::kExtraSpaceOffsets.capabilities + sizeof(std::uint64_t))) {
                auto caps = *reinterpret_cast<const std::uint64_t*>(
                    reinterpret_cast<std::uintptr_t>(es) + *config::kExtraSpaceOffsets.capabilities);
                is_exec = (caps == kExecutorCapabilities);
            }
        }
    }
    g_lua.lua_pushboolean(L, is_exec ? 1 : 0);
    return 1;
}

int unc_getgenv(void* L) {
    g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_GENV");
    if (g_lua.lua_type(L, -1) != kLuaTTable) {
        g_lua.lua_settop(L, -2);
        g_lua.lua_createtable(L, 0, 16);
        g_lua.lua_pushvalue(L, -1);
        g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_GENV");
    }
    return 1;
}

int unc_getrenv(void* L) {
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
    std::string bc = compile_luau_bytecode(src);
    if (!unc::is_plausible_luau_bytecode(bc)) {
        g_lua.lua_pushnil(L);
        std::string err = bc.size() > 1 ? bc.substr(1) : "compile error";
        g_lua.lua_pushlstring(L, err.data(), err.size());
        return 2;
    }
    elevate_lua_state(L, kExecutorIdentity, kExecutorCapabilities);
    if (g_lua.luau_load_raw(L, chunk.c_str(), bc.data(), bc.size(), 0) != 0) {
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
            *reinterpret_cast<std::uint8_t*>(tbl + config::kTableReadOnlyOffset) = read_lua_bool(L, 2) ? 1 : 0;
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
            ro = (*reinterpret_cast<const std::uint8_t*>(tbl + config::kTableReadOnlyOffset) != 0);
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
    g_lua.lua_getfield(L, kLuaGlobalsIndex, "debug");
    if (g_lua.lua_type(L, -1) != kLuaTTable) {
        g_lua.lua_settop(L, -2);
        g_lua.lua_pushnil(L);
        return 1;
    }
    g_lua.lua_getfield(L, -1, "getmetatable");
    g_lua.lua_remove(L, -2);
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
    g_lua.lua_getfield(L, kLuaGlobalsIndex, "debug");
    if (g_lua.lua_type(L, -1) != kLuaTTable) {
        g_lua.lua_settop(L, -2);
        return 0;
    }
    g_lua.lua_getfield(L, -1, "setmetatable");
    g_lua.lua_remove(L, -2);
    if (g_lua.lua_type(L, -1) != kLuaTFunction) {
        g_lua.lua_settop(L, -2);
        return 0;
    }
    g_lua.lua_pushvalue(L, 1);
    g_lua.lua_pushvalue(L, 2);
    if (safe_lua_pcall(L, 2, 1) != 0) {
        g_lua.lua_settop(L, -2);
        g_lua.lua_pushvalue(L, 1);
    }
    return 1;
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
            if (safe_lua_pcall(L, 2, 1) == 0) {
                g_lua.lua_remove(L, -2);
                return 1;
            }
        }
    }
    g_lua.lua_settop(L, top);
    g_lua.lua_createtable(L, 0, 0);
    return 1;
}

int unc_readfile(void* L) {
    if (!g_broker) { g_lua.lua_pushnil(L); return 1; }
    std::string content, err;
    if (!g_broker->fs().read_file(read_lua_str(L, 1), content, &err)) {
        g_lua.lua_pushnil(L);
        return 1;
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
    std::string bc = compile_luau_bytecode(content);
    if (!unc::is_plausible_luau_bytecode(bc)) {
        g_lua.lua_pushnil(L);
        g_lua.lua_pushstring(L, "compile error");
        return 2;
    }
    std::string chunk = "@" + path;
    if (g_lua.luau_load_raw(L, chunk.c_str(), bc.data(), bc.size(), 0) != 0) {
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
    std::string hex = unc::sha256_hex(read_lua_str(L, 1));
    g_lua.lua_pushlstring(L, hex.data(), hex.size());
    return 1;
}

int unc_xor_cipher(void* L) {
    std::string out = unc::xor_stream_cipher(read_lua_str(L, 1), read_lua_str(L, 2));
    g_lua.lua_pushlstring(L, out.data(), out.size());
    return 1;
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

void set_global_and_genv(void* L, const char* name) {
    g_lua.lua_pushvalue(L, -1);
    g_lua.lua_setfield(L, kLuaGlobalsIndex, name);
    g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_GENV");
    if (g_lua.lua_type(L, -1) == kLuaTTable) {
        g_lua.lua_pushvalue(L, -2);
        g_lua.lua_setfield(L, -2, name);
    }
    g_lua.lua_settop(L, -3);
}

void register_unc_fn(void* L, const char* name, LuaCFunction fn) {
    g_lua.lua_pushcclosurek(L, fn, name, 0, nullptr);
    set_global_and_genv(L, name);
}

void register_unc_environment(void* L) {
    if (!L || !g_lua.valid) return;
    const int top = g_lua.lua_gettop(L);

    g_lua.lua_getfield(L, kLuaRegistryIndex, "_EPHS_GENV");
    if (g_lua.lua_type(L, -1) != kLuaTTable) {
        g_lua.lua_settop(L, -2);
        g_lua.lua_createtable(L, 0, 32);
        g_lua.lua_setfield(L, kLuaRegistryIndex, "_EPHS_GENV");
    } else {
        g_lua.lua_settop(L, -2);
    }

    register_unc_fn(L, "identifyexecutor", &unc_identifyexecutor);
    register_unc_fn(L, "getexecutorname", &unc_getexecutorname);
    register_unc_fn(L, "checkcaller", &unc_checkcaller);
    register_unc_fn(L, "getgenv", &unc_getgenv);
    register_unc_fn(L, "getrenv", &unc_getrenv);
    register_unc_fn(L, "getthreadidentity", &unc_getthreadidentity);
    register_unc_fn(L, "setthreadidentity", &unc_setthreadidentity);
    register_unc_fn(L, "getidentity", &unc_getthreadidentity);
    register_unc_fn(L, "setidentity", &unc_setthreadidentity);
    register_unc_fn(L, "loadstring", &unc_loadstring);
    register_unc_fn(L, "setreadonly", &unc_setreadonly);
    register_unc_fn(L, "isreadonly", &unc_isreadonly);
    register_unc_fn(L, "getrawmetatable", &unc_getrawmetatable);
    register_unc_fn(L, "setrawmetatable", &unc_setrawmetatable);
    register_unc_fn(L, "cloneref", &unc_cloneref);
    register_unc_fn(L, "gethui", &unc_gethui);

    register_unc_fn(L, "readfile", &unc_readfile);
    register_unc_fn(L, "writefile", &unc_writefile);
    register_unc_fn(L, "appendfile", &unc_appendfile);
    register_unc_fn(L, "isfile", &unc_isfile);
    register_unc_fn(L, "isfolder", &unc_isfolder);
    register_unc_fn(L, "makefolder", &unc_makefolder);
    register_unc_fn(L, "delfile", &unc_delfile);
    register_unc_fn(L, "delfolder", &unc_delfolder);
    register_unc_fn(L, "listfiles", &unc_listfiles);
    register_unc_fn(L, "loadfile", &unc_loadfile);

    register_unc_fn(L, "base64_encode", &unc_b64_encode);
    register_unc_fn(L, "base64_decode", &unc_b64_decode);
    register_unc_fn(L, "rconsoleprint", &unc_rconsoleprint);
    register_unc_fn(L, "rconsoleinfo", &unc_rconsoleprint);
    register_unc_fn(L, "rconsolewarn", &unc_rconsolewarn);
    register_unc_fn(L, "rconsoleerr", &unc_rconsoleerr);
    register_unc_fn(L, "rconsoleclear", &unc_rconsoleclear);
    register_unc_fn(L, "setclipboard", &unc_setclipboard);
    register_unc_fn(L, "cleardrawcache", &unc_cleardrawcache);
    register_unc_fn(L, "isrenderobj", &unc_isrenderobj);

    // crypt table
    g_lua.lua_createtable(L, 0, 6);
    g_lua.lua_pushcclosurek(L, &unc_b64_encode, "crypt.base64encode", 0, nullptr);
    g_lua.lua_setfield(L, -2, "base64encode");
    g_lua.lua_pushcclosurek(L, &unc_b64_decode, "crypt.base64decode", 0, nullptr);
    g_lua.lua_setfield(L, -2, "base64decode");
    g_lua.lua_pushcclosurek(L, &unc_sha256_hash, "crypt.hash", 0, nullptr);
    g_lua.lua_setfield(L, -2, "hash");
    g_lua.lua_pushcclosurek(L, &unc_xor_cipher, "crypt.encrypt", 0, nullptr);
    g_lua.lua_setfield(L, -2, "encrypt");
    g_lua.lua_pushcclosurek(L, &unc_xor_cipher, "crypt.decrypt", 0, nullptr);
    g_lua.lua_setfield(L, -2, "decrypt");
    set_global_and_genv(L, "crypt");

    // Drawing table
    g_lua.lua_createtable(L, 0, 2);
    g_lua.lua_pushcclosurek(L, &unc_drawing_new, "Drawing.new", 0, nullptr);
    g_lua.lua_setfield(L, -2, "new");
    g_lua.lua_createtable(L, 0, 4);
    g_lua.lua_pushnumber(L, 0.0); g_lua.lua_setfield(L, -2, "UI");
    g_lua.lua_pushnumber(L, 1.0); g_lua.lua_setfield(L, -2, "System");
    g_lua.lua_pushnumber(L, 2.0); g_lua.lua_setfield(L, -2, "Plex");
    g_lua.lua_pushnumber(L, 3.0); g_lua.lua_setfield(L, -2, "Monospace");
    g_lua.lua_setfield(L, -2, "Fonts");
    set_global_and_genv(L, "Drawing");

    g_lua.lua_settop(L, top);
}

int unc_register_entry(void* L) {
    if (!L || !g_lua.valid) return 0;
    auto unlock_table = [&](int pseudo_idx, std::uintptr_t& out_tbl, std::uint8_t& out_ro) {
        out_tbl = 0;
        out_ro = 0;
        if (void* tv = g_lua.lua_index2addr(L, pseudo_idx)) {
            if (stealth::is_readable_memory(tv, 16) &&
                *reinterpret_cast<const int*>(reinterpret_cast<std::uintptr_t>(tv) + 0x0c) == kLuaTTable) {
                const auto tbl = *reinterpret_cast<const std::uintptr_t*>(tv);
                if (stealth::is_readable_memory(reinterpret_cast<const void*>(tbl), config::kTableReadOnlyOffset + 1)) {
                    auto* ro_ptr = reinterpret_cast<std::uint8_t*>(tbl + config::kTableReadOnlyOffset);
                    out_tbl = tbl;
                    out_ro = *ro_ptr;
                    *ro_ptr = 0;
                }
            }
        }
    };
    std::uintptr_t gt_tbl = 0, reg_tbl = 0;
    std::uint8_t gt_ro = 0, reg_ro = 0;
    unlock_table(kLuaGlobalsIndex, gt_tbl, gt_ro);
    unlock_table(kLuaRegistryIndex, reg_tbl, reg_ro);
    register_unc_environment(L);
    if (gt_tbl) *reinterpret_cast<std::uint8_t*>(gt_tbl + config::kTableReadOnlyOffset) = gt_ro;
    if (reg_tbl) *reinterpret_cast<std::uint8_t*>(reg_tbl + config::kTableReadOnlyOffset) = reg_ro;
    return 0;
}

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
    return true;
}

void execute_luau_source(void* L, const std::string& name, const std::string& source) {
    if (!L || !g_lua.valid || source.empty()) return;

    const std::string bytecode = compile_luau_bytecode(source);
    if (!unc::is_plausible_luau_bytecode(bytecode)) {
        std::string err = bytecode.size() > 1 ? bytecode.substr(1) : "Luau compile failed";
        if (g_broker) g_broker->log("ERR", "[" + name + "] " + err);
        return;
    }

    const int saved_top = g_lua.lua_gettop(L);
    g_in_executor_call = true;

    std::string chunk = "@" + name;
    // Prefer Roblox task.spawn(child_thread) with elevated ExtraSpace so async scripts & task.wait() work
    bool spawned = false;
    g_lua.lua_getfield(L, kLuaGlobalsIndex, "task");
    if (g_lua.lua_type(L, -1) == kLuaTTable) {
        g_lua.lua_getfield(L, -1, "spawn");
        g_lua.lua_remove(L, -2);
        if (g_lua.lua_type(L, -1) == kLuaTFunction) {
            void* child_L = g_lua.lua_newthread(L);
            if (child_L) {
                elevate_lua_state(child_L, kExecutorIdentity, kExecutorCapabilities);
                if (g_lua.luau_load_raw(child_L, chunk.c_str(), bytecode.data(), bytecode.size(), 0) != 0) {
                    std::string err = read_lua_str(child_L, -1);
                    if (g_broker) g_broker->log("ERR", "[" + name + "] load: " + err);
                    g_lua.lua_settop(L, saved_top);
                    g_in_executor_call = false;
                    return;
                }
                spawned = true;
            }
        }
    }
    if (!spawned) {
        g_lua.lua_settop(L, saved_top);
        elevate_lua_state(L, kExecutorIdentity, kExecutorCapabilities);
        if (g_lua.luau_load_raw(L, chunk.c_str(), bytecode.data(), bytecode.size(), 0) != 0) {
            std::string err = read_lua_str(L, -1);
            if (g_broker) g_broker->log("ERR", "[" + name + "] load: " + err);
            g_lua.lua_settop(L, saved_top);
            g_in_executor_call = false;
            return;
        }
    }

    const int nargs = spawned ? 1 : 0;
    if (safe_lua_pcall(L, nargs, 0) != 0) {
        std::string err = read_lua_str(L, -1);
        if (g_broker) g_broker->log("ERR", "[" + name + "] runtime: " + err);
    } else if (g_broker) {
        g_broker->log("INFO", "Executed '" + name + "' cleanly.");
    }
    g_lua.lua_settop(L, saved_top);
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

void JNICALL hooked_native_pass_input_batch(JNIEnv* env, jclass cls,
                                            jintArray ptr_ids, jfloatArray coords,
                                            jint count, jint event_type,
                                            jint arg4, jint arg5) {
    if (g_ui && env && coords && count >= 1) {
        const jsize arr_len = env->GetArrayLength(coords);
        if (env->ExceptionCheck()) {
            env->ExceptionClear();
        } else if (arr_len >= 2) {
            jfloat xy[2]{0.0f, 0.0f};
            env->GetFloatArrayRegion(coords, 0, 2, xy);
            if (!env->ExceptionCheck()) {
                if (g_ui->on_touch(static_cast<int>(event_type), xy[0], xy[1])) {
                    return;
                }
            } else {
                env->ExceptionClear();
            }
        }
    }
    if (g_orig_input_addr != 0) {
        reinterpret_cast<FnNativePassInputBatch>(g_orig_input_addr)(
            env, cls, ptr_ids, coords, count, event_type, arg4, arg5);
    }
}

bool try_install_jni_input_hook() {
    std::unique_lock<std::mutex> lk(g_input_hook_mu, std::try_to_lock);
    if (!lk.owns_lock()) return false;
    if (g_input_hook_done.load(std::memory_order_acquire)) return true;
    if (g_orig_input_addr == 0) return false;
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
        static constexpr const char* kMethodName = "nativePassInputBatch";
        static constexpr const char* kSig = "([I[FIIII)V";
        jmethodID mid = env->GetStaticMethodID(cls, kMethodName, kSig);
        if (!mid) {
            env->ExceptionClear();
        } else {
            JNINativeMethod nm{
                const_cast<char*>(kMethodName),
                const_cast<char*>(kSig),
                reinterpret_cast<void*>(&hooked_native_pass_input_batch)};
            if (env->RegisterNatives(cls, &nm, 1) == JNI_OK) {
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

EGLBoolean hooked_egl_swap_buffers(EGLDisplay dpy, EGLSurface surf) {
    // The original EGL call is authoritative. Never convert a successful game frame
    // into EGL_FALSE because the overlay is unavailable or its context is unexpected.
    if (!g_orig_egl_swap) return EGL_FALSE;
    if (!g_input_hook_done.load(std::memory_order_acquire)) {
        int tries = g_input_hook_attempts.fetch_add(1, std::memory_order_relaxed);
        if (tries < 30 && (tries == 0 || (tries % 5 == 0))) {
            if (try_install_jni_input_hook() && g_broker) {
                g_broker->log("INFO", "Installed JNI NativeInputInterface touch hook.");
            }
        }
    }

    if (g_ui && g_broker &&
        dpy != EGL_NO_DISPLAY && surf != EGL_NO_SURFACE &&
        eglGetCurrentDisplay() == dpy &&
        eglGetCurrentContext() != EGL_NO_CONTEXT &&
        eglGetCurrentSurface(EGL_DRAW) == surf) {
        EGLint w = 0, h = 0;
        if (eglQuerySurface(dpy, surf, EGL_WIDTH, &w) == EGL_TRUE &&
            eglQuerySurface(dpy, surf, EGL_HEIGHT, &h) == EGL_TRUE &&
            w >= 64 && h >= 64) {
            g_egl_swap_seen.store(true, std::memory_order_release);
            g_ui->set_viewport(static_cast<float>(w), static_cast<float>(h));
            std::vector<drawing::Vertex2D> verts;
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
            g_gl_overlay.draw_vertices(verts, static_cast<float>(w), static_cast<float>(h));
        }
    }
    return g_orig_egl_swap ? g_orig_egl_swap(dpy, surf) : EGL_FALSE;
}

struct alignas(8) RbxIdentityArg {
    std::uint32_t identity = 2u; // 2 = standard game LocalScript GlobalState slot (0)
    std::uint32_t reserved = 0u;
    std::uint64_t ptr0 = 0u;
    std::uint64_t ptr1 = 0u;
};

int hooked_waiting_hybrid_step(void* job, void* stats) {
    const int step_ret = g_orig_waiting_step ? g_orig_waiting_step(job, stats) : 1;
    if (!job || !g_lua.valid || !g_active_engine) return step_ret;
    if (!g_egl_swap_seen.load(std::memory_order_acquire)) return step_ret;

    static std::mutex s_cache_mu;
    static void* s_last_job = nullptr;
    static void* s_last_sc = nullptr;
    static void* s_last_L = nullptr;

    const auto job_addr = reinterpret_cast<std::uintptr_t>(job);
    if (!stealth::is_plausible_arm64_user_ptr(job_addr)) {
        return step_ret;
    }
    void* sc = nullptr;
    {
        std::lock_guard<std::mutex> clk(s_cache_mu);
        if (job == s_last_job && s_last_sc != nullptr) {
            void* sc_cand = *reinterpret_cast<void**>(job_addr + config::kWaitingHybridJobScriptContextOffset);
            if (sc_cand == s_last_sc) {
                sc = sc_cand;
            }
        }
    }
    if (!sc) {
        if (!stealth::is_readable_memory(
                reinterpret_cast<const void*>(job_addr + config::kWaitingHybridJobScriptContextOffset),
                sizeof(void*) * 2)) {
            return step_ret;
        }
        void* sc_cand = *reinterpret_cast<void**>(job_addr + config::kWaitingHybridJobScriptContextOffset);
        void* sc_ctrl = *reinterpret_cast<void**>(job_addr + config::kWaitingHybridJobScriptContextOffset + sizeof(void*));
        if (!stealth::is_readable_memory(sc_cand, sizeof(void*)) ||
            !stealth::is_readable_memory(sc_ctrl, sizeof(void*))) {
            return step_ret;
        }
        const auto sc_addr = reinterpret_cast<std::uintptr_t>(sc_cand);
        if (!stealth::is_readable_memory(
                reinterpret_cast<const void*>(sc_addr + config::kScriptContextShutdownFlagOffset),
                sizeof(std::int32_t))) {
            return step_ret;
        }
        sc = sc_cand;
        std::lock_guard<std::mutex> clk(s_cache_mu);
        s_last_job = job;
        s_last_sc = sc;
        s_last_L = nullptr;
    }

    const auto shutdown_flag = *reinterpret_cast<const std::int32_t*>(
        reinterpret_cast<std::uintptr_t>(sc) + config::kScriptContextShutdownFlagOffset);
    if (shutdown_flag < 0 || shutdown_flag >= 3) {
        std::lock_guard<std::mutex> clk(s_cache_mu);
        if (s_last_sc == sc) { s_last_sc = nullptr; s_last_L = nullptr; }
        return step_ret;
    }

    static constexpr RbxIdentityArg kGameIdentity{2u, 0u, 0u, 0u};
    static constexpr std::array<void*, 2> kNullScriptSp{nullptr, nullptr};
    void* L = g_lua.script_ctx_open_state(sc, &kGameIdentity, kNullScriptSp.data());
    if (!L) return step_ret;

    bool need_probe = true;
    {
        std::lock_guard<std::mutex> clk(s_cache_mu);
        if (L == s_last_L) need_probe = false;
    }
    if (need_probe) {
        if (!stealth::is_readable_memory(L, 0x80)) return step_ret;
        void* es = g_lua.get_extraspace(L);
        if (!stealth::is_readable_memory(es, 0x40)) return step_ret;
        std::lock_guard<std::mutex> clk(s_cache_mu);
        s_last_L = L;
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

void ExecutorEngine::on_luau_thread_tick(void* lua_state) {
    if (!lua_state) return;
    const std::uintptr_t ptr_val = reinterpret_cast<std::uintptr_t>(lua_state);
    std::uintptr_t prev = captured_state_.exchange(ptr_val, std::memory_order_acq_rel);
    if (prev == 0) {
        broker_.log("INFO", "Captured live Roblox Luau VM state.");
    }

#ifdef __ANDROID__
    std::lock_guard<std::mutex> vm_lk(g_vm_mu);
    if (g_lua.valid) {
        if (std::find(g_registered_vm_states.begin(), g_registered_vm_states.end(), lua_state) ==
            g_registered_vm_states.end()) {
            const bool ok = register_unc_protected(lua_state);
            if (g_registered_vm_states.size() >= 16) {
                g_registered_vm_states.erase(g_registered_vm_states.begin());
            }
            g_registered_vm_states.push_back(lua_state);
            if (ok) {
                broker_.log("INFO", "Registered UNC environment on active Luau VM.");
            }
        }
    }
#endif

    const bool run_autoexec = !autoexec_ran_.exchange(true, std::memory_order_acq_rel);
    if (run_autoexec && (!g_ui_autoexec_disabled())) {
        for (const auto& path : broker_.fs().list_autoexec_scripts()) {
            std::ifstream ifs(path, std::ios::binary);
            if (!ifs) continue;
            std::string src((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            if (!src.empty()) {
                broker_.enqueue_script(path, std::move(src), true);
            }
        }
    }

    auto pending = broker_.drain_scripts();
    if (pending.empty()) return;

    if (!config::all_live_exec_hooks_verified()) {
        for (const auto& scr : pending) {
            broker_.log("WARN", "Script '" + scr.name + "' gated.");
        }
        return;
    }

#ifdef __ANDROID__
    for (const auto& scr : pending) {
        execute_luau_source(lua_state, scr.name, scr.source);
    }
#else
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
    broker_.set_storage_permission_granted(st.has_all_files_permission);
    broker_.log("INFO", st.status_detail);

    stealth::ModuleLayout mod{};
    for (int attempt = 0; attempt < 60 && !mod.valid_elf_header; ++attempt) {
        if (stealth::find_and_validate_libroblox(mod)) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    if (!mod.valid_elf_header || mod.base == 0) {
        status_.libroblox_found = false;
        broker_.log("ERR", "libroblox.so ELF64 AArch64 validation failed.");
        return false;
    }

    status_.libroblox_found = true;
    status_.libroblox_base = mod.base;
    g_lua.resolve(mod.base);
    EPHS_LOGI("Validated libroblox.so base=0x%llx", static_cast<unsigned long long>(mod.base));

    static hook::HookManager s_hooks;
    static ui::DeltaOverlayController s_ui(broker_);
    s_ui.set_permission_callback(&perm_prompt_cb, nullptr);
    s_ui.set_clipboard_callback(&clip_paste_cb, nullptr);
    g_hooks = &s_hooks;
    g_ui = &s_ui;
    g_broker = &broker_;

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

    if (config::kFnNativePassInputBatch.is_ready() &&
        stealth::is_rva_in_text(*config::kFnNativePassInputBatch.rva, mod.text_start, mod.text_end)) {
        g_orig_input_addr = mod.base + *config::kFnNativePassInputBatch.rva;
        if (try_install_jni_input_hook()) {
            status_.input_hook_installed = true;
            broker_.log("INFO", "Installed JNI NativeInputInterface touch hook.");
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
    return status_.egl_hook_installed || status_.input_hook_installed || status_.task_spawn_hook_installed;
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
