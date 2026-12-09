#!/usr/bin/env python3
"""
Generate, compile, and verify an AArch64 libzstd-jni-1.5.7-6.so forwarding proxy
that delegates 100% of original zstd-jni functions to libzstd_orig.so and
bootstraps libephs.so in JNI_OnLoad without modifying libroblox.so on disk.
"""
import os
import re
import subprocess
import sys
import tempfile

def extract_exported_funcs(readelf_bin: str, so_path: str):
    out = subprocess.check_output(
        [readelf_bin, "--dyn-syms", "--wide", so_path],
        stderr=subprocess.STDOUT, text=True
    )
    funcs = []
    objs = []
    seen = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 8 or not parts[0].endswith(":"):
            continue
        sym_type = parts[3]
        bind = parts[4]
        ndx = parts[6]
        name = parts[7].split("@")[0]
        if ndx == "UND" or bind not in ("GLOBAL", "WEAK") or not name:
            continue
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            continue
        if name in seen:
            continue
        seen.add(name)
        if sym_type == "FUNC":
            funcs.append(name)
        elif sym_type == "OBJECT":
            objs.append(name)
    return funcs, objs

def generate_sources(funcs, out_dir: str):
    # Exclude JNI_OnLoad from asm trampolines (handled explicitly in C)
    fwd_funcs = [f for f in funcs if f != "JNI_OnLoad"]
    if len(fwd_funcs) >= 65535:
        raise RuntimeError(f"Too many symbols ({len(fwd_funcs)}) for 16-bit movz index")

    asm_lines = [
        ".text",
        ".extern g_zstd_ptrs",
        ".hidden g_zstd_ptrs",
    ]
    for idx, sym in enumerate(fwd_funcs):
        asm_lines.extend([
            ".p2align 2",
            f".globl {sym}",
            f".type {sym}, %function",
            f"{sym}:",
            "    adrp x16, g_zstd_ptrs",
            "    add  x16, x16, :lo12:g_zstd_ptrs",
            f"    movz x17, #{idx}",
            "    ldr  x16, [x16, x17, lsl #3]",
            "    cbz  x16, 1f",
            "    br   x16",
            "1:",
            "    mov  x0, #0",
            "    ret",
            f".size {sym}, .-{sym}",
        ])
    asm_path = os.path.join(out_dir, "zstd_proxy.S")
    with open(asm_path, "w") as f:
        f.write("\n".join(asm_lines) + "\n")

    sym_array_entries = ",\n".join(f'    "{sym}"' for sym in fwd_funcs)
    c_src = f"""#define _GNU_SOURCE
#include <dlfcn.h>
#include <jni.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define EPHS_ZSTD_SYM_COUNT {len(fwd_funcs)}u

__attribute__((visibility("hidden")))
void* g_zstd_ptrs[EPHS_ZSTD_SYM_COUNT ? EPHS_ZSTD_SYM_COUNT : 1];

static const char* const kSymNames[EPHS_ZSTD_SYM_COUNT ? EPHS_ZSTD_SYM_COUNT : 1] = {{
{sym_array_entries if fwd_funcs else '    ""'}
}};

static pthread_once_t g_resolve_once = PTHREAD_ONCE_INIT;
static void* g_orig_handle = NULL;
static void* g_ephs_handle = NULL;
static char g_self_dir[512] = {{0}};

static void init_self_dir(void) {{
    Dl_info info;
    if (dladdr((const void*)&init_self_dir, &info) != 0 && info.dli_fname) {{
        const char* slash = strrchr(info.dli_fname, '/');
        if (slash) {{
            size_t len = (size_t)(slash - info.dli_fname);
            if (len > 0 && len < sizeof(g_self_dir)) {{
                memcpy(g_self_dir, info.dli_fname, len);
                g_self_dir[len] = '\\0';
            }}
        }}
    }}
}}

static void* open_sibling_lib(const char* name, int flags) {{
    void* h = NULL;
    if (g_self_dir[0] != '\\0') {{
        char path[768];
        int n = snprintf(path, sizeof(path), "%s/%s", g_self_dir, name);
        if (n > 0 && (size_t)n < sizeof(path)) {{
            h = dlopen(path, flags);
        }}
    }}
    if (!h) {{
        h = dlopen(name, flags);
    }}
    return h;
}}

static int is_binary_translation_present(void) {{
    FILE* f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    char line[512];
    int translated = 0;
    while (fgets(line, sizeof(line), f)) {{
        if (strstr(line, "libndk_translation") != NULL || strstr(line, "libhoudini") != NULL) {{
            translated = 1;
            break;
        }}
    }}
    fclose(f);
    return translated;
}}

static void* open_compatible_ephs_lib(void) {{
    static const char* const kCandidates[] = {{
        "libephs_arm64_2_749_1427.so",
        "libephs_arm64.so",
        "libephs.so",
    }};
    if (is_binary_translation_present()) {{
        void* log_h = dlopen("liblog.so", RTLD_NOW | RTLD_NOLOAD);
        if (log_h) {{
            typedef int (*FnLogPrint)(int, const char*, const char*, ...);
            FnLogPrint logp = (FnLogPrint)dlsym(log_h, "__android_log_print");
            if (logp) logp(5, "zstd-jni", "Binary translation detected; bypassing EPHS and forwarding zstd only.");
        }}
        return NULL;
    }}
    for (size_t i = 0; i < sizeof(kCandidates) / sizeof(kCandidates[0]); ++i) {{
        void* h = open_sibling_lib(kCandidates[i], RTLD_NOW | RTLD_LOCAL);
        if (!h) continue;
        typedef int (*FnCompat)(void);
        FnCompat chk = (FnCompat)dlsym(h, "ephs_check_device_compat");
        if (chk && chk() == 0) {{
            dlclose(h);
            continue;
        }}
        return h;
    }}
    return NULL;
}}

static void resolve_zstd_symbols(void) {{
    init_self_dir();
    g_orig_handle = open_sibling_lib("libzstd_orig.so", RTLD_NOW | RTLD_NOLOAD);
    if (!g_orig_handle) {{
        g_orig_handle = open_sibling_lib("libzstd_orig.so", RTLD_NOW | RTLD_LOCAL);
    }}
    if (!g_orig_handle) {{
        void* log_h = dlopen("liblog.so", RTLD_NOW | RTLD_NOLOAD);
        if (log_h) {{
            typedef int (*FnLogPrint)(int, const char*, const char*, ...);
            FnLogPrint logp = (FnLogPrint)dlsym(log_h, "__android_log_print");
            if (logp) logp(6, "zstd-jni", "Failed to load libzstd_orig.so: %s", dlerror());
        }}
        return;
    }}
    for (size_t i = 0; i < EPHS_ZSTD_SYM_COUNT; ++i) {{
        g_zstd_ptrs[i] = dlsym(g_orig_handle, kSymNames[i]);
    }}
}}

__attribute__((constructor))
static void zstd_proxy_ctor(void) {{
    pthread_once(&g_resolve_once, resolve_zstd_symbols);
}}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* reserved) {{
    pthread_once(&g_resolve_once, resolve_zstd_symbols);

    if (!g_ephs_handle) {{
        g_ephs_handle = open_compatible_ephs_lib();
    }}
    if (g_ephs_handle) {{
        typedef void (*FnBootstrap)(JavaVM*);
        FnBootstrap boot = (FnBootstrap)dlsym(g_ephs_handle, "ephs_bootstrap_with_jvm");
        if (boot) {{
            boot(vm);
        }}
    }}

    if (g_orig_handle) {{
        typedef jint (*FnOnLoad)(JavaVM*, void*);
        FnOnLoad orig = (FnOnLoad)dlsym(g_orig_handle, "JNI_OnLoad");
        if (orig && (void*)orig != (void*)&JNI_OnLoad) {{
            return orig(vm, reserved);
        }}
    }}
    return JNI_VERSION_1_6;
}}
"""
    c_path = os.path.join(out_dir, "zstd_proxy_init.c")
    with open(c_path, "w") as f:
        f.write(c_src)
    return asm_path, c_path, fwd_funcs

def main():
    if len(sys.argv) != 5:
        print("Usage: build_zstd_proxy.py <libzstd_orig.so> <out_libzstd.so> <clang_bin> <readelf_bin>", file=sys.stderr)
        sys.exit(2)
    orig_so, out_so, clang_bin, readelf_bin = sys.argv[1:5]
    orig_dir = os.path.dirname(os.path.abspath(orig_so))

    funcs, objs = extract_exported_funcs(readelf_bin, orig_so)
    print(f"libzstd_orig.so exported: {len(funcs)} FUNC, {len(objs)} OBJECT")
    known_internal_objs = {"g_debuglevel", "g_ZSTD_threading_useless_symbol"}
    unexpected_objs = [o for o in objs if o not in known_internal_objs]
    if unexpected_objs:
        raise RuntimeError(f"Unsupported OBJECT exports in libzstd_orig.so: {unexpected_objs[:20]}")
    if objs:
        print("Allowed internal zstd OBJECT symbols:", objs)
    if len(funcs) == 0:
        raise RuntimeError("No exported FUNC symbols found in libzstd_orig.so")

    with tempfile.TemporaryDirectory() as tmp:
        asm_path, c_path, fwd_funcs = generate_sources(funcs, tmp)
        cmd = [
            clang_bin,
            "-shared",
            "-fPIC",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wl,-soname,libzstd-jni-1.5.7-6.so",
            "-Wl,-z,max-page-size=16384",
            "-Wl,--strip-all",
            f"-L{orig_dir}",
            "-Wl,--no-as-needed",
            "-lzstd_orig",
            "-ldl",
            c_path,
            asm_path,
            "-o",
            out_so,
        ]
        print("Compiling proxy:", " ".join(cmd))
        subprocess.check_call(cmd)

    # Verify 100% export parity + JNI_OnLoad
    out_funcs, _ = extract_exported_funcs(readelf_bin, out_so)
    out_set = set(out_funcs)
    missing = [f for f in fwd_funcs if f not in out_set]
    if missing:
        raise RuntimeError(f"Proxy missing {len(missing)} symbols: {missing[:10]}")
    if "JNI_OnLoad" not in out_set:
        raise RuntimeError("Proxy missing JNI_OnLoad export")
    print(f"Verified libzstd-jni-1.5.7-6.so proxy: {len(fwd_funcs)} forwarded functions + JNI_OnLoad OK")

if __name__ == "__main__":
    main()
