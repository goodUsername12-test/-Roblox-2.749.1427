#include "ephs/device_compat.hpp"
#include "ephs/config_2_749_1427.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>

#ifdef __ANDROID__
#include <cstdio>
#include <sys/system_properties.h>
#endif

namespace ephs::compat {

namespace {

bool icontains(std::string_view hay, std::string_view needle) noexcept {
    if (needle.empty() || hay.size() < needle.size()) return false;
    for (std::size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        bool match = true;
        for (std::size_t j = 0; j < needle.size(); ++j) {
            const char a = static_cast<char>(std::tolower(static_cast<unsigned char>(hay[i + j])));
            const char b = static_cast<char>(std::tolower(static_cast<unsigned char>(needle[j])));
            if (a != b) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

#ifdef __ANDROID__
std::string read_sys_prop(const char* name) {
    char buf[PROP_VALUE_MAX + 1]{};
    const int len = __system_property_get(name, buf);
    if (len <= 0) return {};
    return std::string(buf, static_cast<std::size_t>(len));
}

std::string read_proc_self_maps() {
    std::FILE* f = std::fopen("/proc/self/maps", "r");
    if (!f) return {};
    std::string out;
    char buf[4096];
    std::size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) {
        out.append(buf, n);
        if (out.size() >= (2u * 1024u * 1024u)) break;
    }
    std::fclose(f);
    return out;
}
#endif

}  // namespace

const char* to_string(CpuAbi abi) noexcept {
    switch (abi) {
        case CpuAbi::Arm64V8a: return "arm64-v8a";
        case CpuAbi::ArmeabiV7a: return "armeabi-v7a";
        case CpuAbi::X86_64: return "x86_64";
        case CpuAbi::X86: return "x86";
        case CpuAbi::Unknown: default: return "unknown";
    }
}

const char* to_string(BinaryTranslation tr) noexcept {
    switch (tr) {
        case BinaryTranslation::None: return "native";
        case BinaryTranslation::NdkTranslation: return "ndk_translation";
        case BinaryTranslation::Houdini: return "houdini";
        default: return "unknown";
    }
}

const char* to_string(GraphicsBackend gfx) noexcept {
    switch (gfx) {
        case GraphicsBackend::Auto: return "Auto (Vulkan/GLES)";
        case GraphicsBackend::Vulkan: return "Vulkan";
        case GraphicsBackend::OpenGLES: return "OpenGL ES";
        case GraphicsBackend::Unknown: default: return "Unknown";
    }
}

const char* to_string(GpuFamily gpu) noexcept {
    switch (gpu) {
        case GpuFamily::PowerVR: return "PowerVR";
        case GpuFamily::Adreno: return "Adreno";
        case GpuFamily::Mali: return "Mali";
        case GpuFamily::SwiftShader: return "SwiftShader";
        case GpuFamily::Other: return "Other";
        case GpuFamily::Unknown: default: return "Unknown";
    }
}

CpuAbi parse_abi_string(std::string_view abi) noexcept {
    if (icontains(abi, "arm64") || icontains(abi, "aarch64")) return CpuAbi::Arm64V8a;
    if (icontains(abi, "armeabi") || icontains(abi, "armv7")) return CpuAbi::ArmeabiV7a;
    if (icontains(abi, "x86_64") || icontains(abi, "amd64")) return CpuAbi::X86_64;
    if (icontains(abi, "x86")) return CpuAbi::X86;
    return CpuAbi::Unknown;
}

ProcMapsProbe parse_proc_maps(std::string_view maps_text) noexcept {
    ProcMapsProbe res{};
    std::size_t pos = 0;
    while (pos < maps_text.size()) {
        std::size_t nl = maps_text.find('\n', pos);
        if (nl == std::string_view::npos) nl = maps_text.size();
        const std::string_view line = maps_text.substr(pos, nl - pos);
        if (icontains(line, "libndk_translation")) {
            res.translation = BinaryTranslation::NdkTranslation;
        } else if (icontains(line, "libhoudini") && res.translation == BinaryTranslation::None) {
            res.translation = BinaryTranslation::Houdini;
        }
        if (icontains(line, "libroblox.so")) res.libroblox_loaded = true;
        if (icontains(line, "libvulkan.so") || icontains(line, "vulkan.")) res.vulkan_loaded = true;
        if (icontains(line, "libEGL")) res.egl_loaded = true;
        if (icontains(line, "libGLES")) res.gles_loaded = true;
        pos = nl + 1;
    }
    return res;
}

GpuFamily classify_gpu_family(std::string_view renderer) noexcept {
    if (renderer.empty()) return GpuFamily::Unknown;
    if (icontains(renderer, "PowerVR") || icontains(renderer, "Rogue") || icontains(renderer, "Imagination")) {
        return GpuFamily::PowerVR;
    }
    if (icontains(renderer, "Adreno") || icontains(renderer, "Qualcomm")) {
        return GpuFamily::Adreno;
    }
    if (icontains(renderer, "Mali") || icontains(renderer, "Immortalis")) {
        return GpuFamily::Mali;
    }
    if (icontains(renderer, "SwiftShader") || icontains(renderer, "LLVMpipe")) {
        return GpuFamily::SwiftShader;
    }
    return GpuFamily::Other;
}

CompatDecision select_compatible_library(const DeviceProfile& profile,
                                         bool libroblox_elf_ok,
                                         bool vtable_ok) noexcept {
    CompatDecision dec{};

    if (profile.compile_abi != CpuAbi::Arm64V8a) {
        dec.reason = std::string("Unsupported compile ABI: ") + to_string(profile.compile_abi) +
                     " (target requires arm64-v8a)";
        return dec;
    }
    if (profile.translation != BinaryTranslation::None) {
        dec.reason = std::string("Unsupported binary translation environment (") +
                     to_string(profile.translation) + " on " + to_string(profile.runtime_abi) +
                     "); native arm64-v8a device required";
        return dec;
    }
    if (profile.runtime_abi != CpuAbi::Unknown && profile.runtime_abi != CpuAbi::Arm64V8a) {
        dec.reason = std::string("Unsupported host ABI: ") + to_string(profile.runtime_abi) +
                     " (target requires arm64-v8a)";
        return dec;
    }
    if (profile.android_sdk > 0 && profile.android_sdk < 26) {
        dec.reason = "Unsupported Android SDK " + std::to_string(profile.android_sdk) + " (minSdk 26)";
        return dec;
    }
    if (!libroblox_elf_ok) {
        dec.reason = "Target libroblox.so missing or failed ELF64 AArch64 validation";
        return dec;
    }
    if (!vtable_ok) {
        dec.reason = "Target libroblox.so version mismatch (2.749.1427 vtable signature check failed)";
        return dec;
    }

    dec.compatible = true;
    dec.selected_library_name = "libephs.so";
    if (profile.preferred_gfx == GraphicsBackend::Vulkan ||
        (profile.preferred_gfx == GraphicsBackend::Auto && profile.vulkan_loaded)) {
        dec.selected_target = LibraryTarget::Arm64_2_749_1427_Vulkan;
        dec.reason = "Compatible: native arm64-v8a Roblox 2.749.1427 (Vulkan route)";
    } else {
        dec.selected_target = LibraryTarget::Arm64_2_749_1427_OpenGLES;
        dec.reason = "Compatible: native arm64-v8a Roblox 2.749.1427 (OpenGL ES / Auto route)";
    }
    return dec;
}

std::string format_device_summary(const DeviceProfile& profile,
                                  const CompatDecision& decision) {
    std::string s = "ABI: ";
    s += to_string(profile.runtime_abi != CpuAbi::Unknown ? profile.runtime_abi : profile.compile_abi);
    s += " (";
    s += to_string(profile.translation);
    s += ") | GFX: ";
    s += to_string(profile.preferred_gfx);
    if (profile.android_sdk > 0) {
        s += " | SDK ";
        s += std::to_string(profile.android_sdk);
    }
    if (!decision.compatible) {
        s += " | INCOMPATIBLE";
    }
    return s;
}

DeviceProfile probe_current_device() noexcept {
    DeviceProfile p{};
#if defined(__aarch64__)
    p.compile_abi = CpuAbi::Arm64V8a;
#elif defined(__arm__)
    p.compile_abi = CpuAbi::ArmeabiV7a;
#elif defined(__x86_64__)
    p.compile_abi = CpuAbi::X86_64;
#elif defined(__i386__)
    p.compile_abi = CpuAbi::X86;
#endif

#ifdef __ANDROID__
    p.abi_prop = read_sys_prop("ro.product.cpu.abi");
    p.runtime_abi = parse_abi_string(p.abi_prop);
    if (p.runtime_abi == CpuAbi::Unknown) p.runtime_abi = p.compile_abi;
    p.device_model = read_sys_prop("ro.product.model");
    const std::string sdk_str = read_sys_prop("ro.build.version.sdk");
    if (!sdk_str.empty()) p.android_sdk = std::atoi(sdk_str.c_str());

    const std::string maps = read_proc_self_maps();
    const ProcMapsProbe mp = parse_proc_maps(maps);
    p.translation = mp.translation;
    p.vulkan_loaded = mp.vulkan_loaded;
    p.egl_loaded = mp.egl_loaded;
    if (mp.vulkan_loaded && !mp.egl_loaded) {
        p.preferred_gfx = GraphicsBackend::Vulkan;
    } else if (mp.egl_loaded && !mp.vulkan_loaded) {
        p.preferred_gfx = GraphicsBackend::OpenGLES;
    } else {
        p.preferred_gfx = GraphicsBackend::Auto;
    }
#else
    p.runtime_abi = p.compile_abi;
    p.preferred_gfx = GraphicsBackend::Auto;
#endif
    return p;
}

}  // namespace ephs::compat
