#pragma once

#include <string>
#include <string_view>

namespace ephs::compat {

enum class CpuAbi {
    Unknown = 0,
    Arm64V8a,
    ArmeabiV7a,
    X86_64,
    X86,
};

enum class BinaryTranslation {
    None = 0,
    NdkTranslation,
    Houdini,
};

enum class GraphicsBackend {
    Unknown = 0,
    Auto,
    Vulkan,
    OpenGLES,
};

enum class GpuFamily {
    Unknown = 0,
    PowerVR,
    Adreno,
    Mali,
    SwiftShader,
    Other,
};

enum class LibraryTarget {
    None = 0,
    Arm64_2_749_1427_Vulkan,
    Arm64_2_749_1427_OpenGLES,
};

struct ProcMapsProbe {
    BinaryTranslation translation = BinaryTranslation::None;
    bool libroblox_loaded = false;
    bool vulkan_loaded = false;
    bool egl_loaded = false;
    bool gles_loaded = false;
};

struct DeviceProfile {
    CpuAbi compile_abi = CpuAbi::Unknown;
    CpuAbi runtime_abi = CpuAbi::Unknown;
    BinaryTranslation translation = BinaryTranslation::None;
    int android_sdk = 0;
    std::string abi_prop;
    std::string device_model;
    std::string gpu_renderer;
    bool vulkan_loaded = false;
    bool egl_loaded = false;
    GraphicsBackend preferred_gfx = GraphicsBackend::Auto;
    GpuFamily gpu_family = GpuFamily::Unknown;
};

struct CompatDecision {
    bool compatible = false;
    LibraryTarget selected_target = LibraryTarget::None;
    std::string selected_library_name;
    std::string reason;
};

const char* to_string(CpuAbi abi) noexcept;
const char* to_string(BinaryTranslation tr) noexcept;
const char* to_string(GraphicsBackend gfx) noexcept;
const char* to_string(GpuFamily gpu) noexcept;

CpuAbi parse_abi_string(std::string_view abi) noexcept;
ProcMapsProbe parse_proc_maps(std::string_view maps_text) noexcept;
GpuFamily classify_gpu_family(std::string_view renderer) noexcept;

CompatDecision select_compatible_library(const DeviceProfile& profile,
                                         bool libroblox_elf_ok,
                                         bool vtable_ok) noexcept;

std::string format_device_summary(const DeviceProfile& profile,
                                  const CompatDecision& decision);

DeviceProfile probe_current_device() noexcept;

}  // namespace ephs::compat
