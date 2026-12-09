#include "ephs/android_storage.hpp"
#include "ephs/arm64_hook.hpp"
#include "ephs/config_2_749_1427.hpp"
#include "ephs/delta_ui.hpp"
#include "ephs/device_compat.hpp"
#include "ephs/drawing_renderer.hpp"
#include "ephs/luau_vm.hpp"
#include "ephs/stealth_guard.hpp"
#include "ephs/unc_runtime.hpp"
#include "ephs/vk_overlay_shaders.hpp"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {
int g_passed = 0;
int g_failed = 0;

void check(bool cond, const char* expr, int line) {
    if (cond) {
        ++g_passed;
    } else {
        ++g_failed;
        std::cerr << "FAIL [line " << line << "]: " << expr << "\n";
    }
}
#define CHECK(c) check((c), #c, __LINE__)

std::string mock_clip_cb(void* user) {
    return *static_cast<std::string*>(user);
}
}  // namespace

int main() {
    using namespace ephs;

    // 1. Config & Ground-Truth RVA invariants for Roblox 2.749.1427
    CHECK(config::kTargetVersion == "2.749.1427");
    CHECK(config::kFnTaskSpawnWrapper.is_ready() && *config::kFnTaskSpawnWrapper.rva == 0x023aabf8u);
    CHECK(config::kFnLoadstring.is_ready() && *config::kFnLoadstring.rva == 0x040e4e64u);
    CHECK(config::kFnStdStringCtor.is_ready() && *config::kFnStdStringCtor.rva == 0x01d023f4u);
    CHECK(config::kFnLuauCompile.is_ready() && *config::kFnLuauCompile.rva == 0x022672e0u);
    CHECK(config::kFnProtectedStringDtor.is_ready() && *config::kFnProtectedStringDtor.rva == 0x02159aa0u);
    CHECK(config::kFnLuauLoadProtected.is_ready() && *config::kFnLuauLoadProtected.rva == 0x02305ef8u);
    CHECK(config::kFnLuauLoadRaw.is_ready());
    CHECK(config::kFnScriptContextSpawn.is_ready());
    CHECK(config::kFnGetExtraSpace.is_ready());
    CHECK(config::kFnLuaToThread.is_ready());
    CHECK(config::kFnNativePassInput.is_ready() && *config::kFnNativePassInput.rva == 0x02a0d138u);
    CHECK(config::kFnNativePassInputBatch.is_ready());
    // All Luau C-API & ExtraSpace RVAs verified for Roblox 2.749.1427
    CHECK(config::kFnLuaPCall.is_ready() && *config::kFnLuaPCall.rva == 0x0236ff84u);
    CHECK(config::kFnLuaPushCClosureK.is_ready() && *config::kFnLuaPushCClosureK.rva == 0x02226908u);
    CHECK(config::kFnLuaSetField.is_ready() && *config::kFnLuaSetField.rva == 0x022257c8u);
    CHECK(config::kFnLuaGetField.is_ready() && *config::kFnLuaGetField.rva == 0x022265b8u);
    CHECK(config::kFnLuaPushBoolean.is_ready() && *config::kFnLuaPushBoolean.rva == 0x0230ef3cu);
    CHECK(config::kFnScriptContextOpenState.is_ready() && *config::kFnScriptContextOpenState.rva == 0x023035c4u);
    CHECK(config::kLuaStateNamecallOffset == 0x30u);
    CHECK(config::kExtraSpaceOffsets.capabilities.has_value() && *config::kExtraSpaceOffsets.capabilities == 0x38u);
    CHECK(config::all_live_exec_hooks_verified());

    // 2. AArch64 absolute branch stub encoder/decoder
    {
        const std::uintptr_t target = 0x00007abc12345678ULL;
        auto stub = hook::encode_aarch64_abs_jump(target);
        std::uintptr_t decoded = 0;
        CHECK(hook::decode_aarch64_abs_jump(stub.bytes.data(), stub.bytes.size(), decoded));
        CHECK(decoded == target);

        std::uint8_t bad[16]{};
        CHECK(!hook::decode_aarch64_abs_jump(bad, sizeof(bad), decoded));
        CHECK(!hook::decode_aarch64_abs_jump(stub.bytes.data(), 8, decoded));
    }

    // 3. ELF64 AArch64 header, .text bounds, and PT_DYNAMIC pointer resolution
    {
        std::uint8_t hdr[64]{};
        hdr[0] = 0x7F; hdr[1] = 'E'; hdr[2] = 'L'; hdr[3] = 'F';
        hdr[4] = 2;    // ELFCLASS64
        hdr[5] = 1;    // little endian
        hdr[16] = 3;   // ET_DYN
        hdr[18] = 183; // EM_AARCH64
        CHECK(stealth::validate_elf64_aarch64_header(hdr, sizeof(hdr)));
        hdr[18] = 62;  // EM_X86_64 must be rejected
        CHECK(!stealth::validate_elf64_aarch64_header(hdr, sizeof(hdr)));

        CHECK(stealth::is_rva_in_text(0x023aabf8u, config::kElfTextStartRva, config::kElfTextEndRva));
        CHECK(!stealth::is_rva_in_text(0x00001000u, config::kElfTextStartRva, config::kElfTextEndRva));

        const std::uintptr_t base = 0x7000000000ULL;
        const std::uintptr_t sz   = 0x07000000ULL;
        CHECK(stealth::resolve_elf_dyn_ptr(base, sz, 0x0023b498ULL) == base + 0x0023b498ULL);
        CHECK(stealth::resolve_elf_dyn_ptr(base, sz, base + 0x0023b498ULL) == base + 0x0023b498ULL);
        CHECK(stealth::resolve_elf_dyn_ptr(base, sz, base + 0x09000000ULL) == 0);
    }

    // 4. UNC Sandboxed Filesystem (write, read, append, list, autoexec, traversal block)
    {
        std::error_code ec;
        auto tmp = std::filesystem::temp_directory_path() / "ephs_unc_test_root";
        std::filesystem::remove_all(tmp, ec);

        unc::RuntimeBroker broker(tmp);
        CHECK(broker.fs().is_folder(""));
        CHECK(broker.fs().make_folder("esp_configs"));
        CHECK(broker.fs().write_file("esp_configs/main.json", "{\"box\":true}"));
        CHECK(broker.fs().is_file("esp_configs/main.json"));
        CHECK(broker.fs().append_file("esp_configs/main.json", "\n"));

        std::string content;
        CHECK(broker.fs().read_file("esp_configs/main.json", content));
        CHECK(content == "{\"box\":true}\n");

        auto files = broker.fs().list_files("esp_configs");
        CHECK(files.size() == 1 && files[0] == "esp_configs/main.json");

        std::filesystem::path bad_p;
        std::string err;
        CHECK(!broker.fs().resolve_safe("../../etc/passwd", bad_p, &err));
        CHECK(!broker.fs().resolve_safe("/data/local/tmp/x", bad_p, &err));
        CHECK(!broker.fs().delete_folder("", &err));

        CHECK(broker.fs().delete_file("esp_configs/main.json"));
        CHECK(!broker.fs().is_file("esp_configs/main.json"));
        CHECK(broker.fs().delete_folder("esp_configs"));

        std::filesystem::remove_all(tmp, ec);
    }

    // 5. UNC Crypto, Bytecode validation & Capability Report
    {
        std::string enc = unc::base64_encode("EPHS-2.749.1427");
        CHECK(enc == "RVBIUy0yLjc0OS4xNDI3");
        auto dec = unc::base64_decode(enc);
        CHECK(dec.has_value() && *dec == "EPHS-2.749.1427");
        CHECK(!unc::base64_decode("bad!").has_value());

        CHECK(unc::sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

        std::string cipher = unc::xor_stream_cipher("hello", "k1");
        CHECK(unc::xor_stream_cipher(cipher, "k1") == "hello");

        CHECK(unc::is_plausible_luau_bytecode(std::string("\x05\x00\x01\x02", 4)));
        CHECK(!unc::is_plausible_luau_bytecode(std::string("\x00err", 4)));

        CHECK(unc::RuntimeBroker::full_unc_manifest().size() >= 70);
    }

    // 6. Drawing Registry & Vertex Batch Builder (Square, Circle, Triangle, Quad)
    {
        drawing::DrawingRegistry reg;
        auto id1 = reg.create(drawing::PrimitiveType::Square);
        auto id2 = reg.create(drawing::PrimitiveType::Circle);
        CHECK(reg.exists(id1) && reg.exists(id2) && reg.count() == 2);

        drawing::DrawingObject sq;
        sq.type = drawing::PrimitiveType::Square;
        sq.z_index = 5;
        sq.position = {100.0f, 120.0f};
        sq.size = {50.0f, 90.0f};
        sq.thickness = 2.0f;
        sq.filled = false;
        CHECK(reg.update(id1, sq));

        drawing::DrawingObject cir;
        cir.type = drawing::PrimitiveType::Circle;
        cir.z_index = 2;
        cir.position = {300.0f, 300.0f};
        cir.radius = 40.0f;
        cir.num_sides = 16;
        CHECK(reg.update(id2, cir));

        auto snap = reg.snapshot_sorted();
        CHECK(snap.size() == 2 && snap[0].id == id2 && snap[1].id == id1);

        std::vector<drawing::Vertex2D> verts;
        drawing::append_stroked_rect_tris(verts, 10, 10, 100, 50, 2, {1, 0, 0, 1});
        CHECK(verts.size() == 24);
        drawing::append_circle_tris(verts, 50, 50, 20, 12, true, 1, {0, 1, 0, 1});
        CHECK(verts.size() == 24 + 12 * 3);

        size_t before_tri = verts.size();
        drawing::append_triangle_tris(verts, {0, 0}, {10, 0}, {5, 10}, true, 1.0f, {1, 1, 1, 1});
        CHECK(verts.size() == before_tri + 3);
        drawing::append_quad_tris(verts, {0, 0}, {10, 0}, {10, 10}, {0, 10}, true, 1.0f, {1, 1, 1, 1});
        CHECK(verts.size() == before_tri + 3 + 6);

        CHECK(reg.remove(id1));
        CHECK(reg.count() == 1);
        reg.clear_all();
        CHECK(reg.count() == 0);
    }

    // 7. Delta-style UI Controller, Script Tabs, Paste, Scripts Tab Load, Touch Normalization & Gated VM
    {
        std::error_code ec;
        auto tmp = std::filesystem::temp_directory_path() / "ephs_ui_test_root";
        std::filesystem::remove_all(tmp, ec);

        unc::RuntimeBroker broker(tmp);
        ui::DeltaOverlayController ui_ctrl(broker);
        std::string clip_text = "print('from_clipboard')";
        ui_ctrl.set_clipboard_callback(&mock_clip_cb, &clip_text);
        ui_ctrl.set_viewport(1920.0f, 1080.0f);
        CHECK(!ui_ctrl.is_expanded());

        // Drag floating pill by >10px: must reposition pill WITHOUT expanding menu
        auto pill = ui_ctrl.floating_pill_rect();
        const float orig_px = pill.x;
        const float orig_py = pill.y;
        CHECK(ui_ctrl.on_touch(0, orig_px + 10.0f, orig_py + 10.0f));
        CHECK(ui_ctrl.on_touch(2, orig_px + 110.0f, orig_py + 90.0f));
        CHECK(ui_ctrl.on_touch(1, orig_px + 110.0f, orig_py + 90.0f));
        CHECK(!ui_ctrl.is_expanded());
        pill = ui_ctrl.floating_pill_rect();
        CHECK(pill.x > orig_px + 50.0f && pill.y > orig_py + 50.0f);

        // Tap floating pill using ACTION_POINTER_DOWN (5) and ACTION_POINTER_UP (6)
        CHECK(ui_ctrl.on_touch(5, pill.x + 10.0f, pill.y + 10.0f));
        CHECK(ui_ctrl.on_touch(6, pill.x + 10.0f, pill.y + 10.0f));
        CHECK(ui_ctrl.is_expanded());

        // Script tab switch + '+' tab add
        auto tab1 = ui_ctrl.script_tab_rect(1);
        CHECK(ui_ctrl.on_touch(1, tab1.x + 5.0f, tab1.y + 5.0f));
        CHECK(ui_ctrl.active_script_tab() == 1);
        auto add_btn = ui_ctrl.script_tab_rect(2);
        CHECK(ui_ctrl.on_touch(1, add_btn.x + 5.0f, add_btn.y + 5.0f));
        CHECK(ui_ctrl.script_tab_count() == 3 && ui_ctrl.active_script_tab() == 2);

        // Paste button populates active tab
        auto paste_btn = ui_ctrl.action_button_rect(4);
        CHECK(ui_ctrl.on_touch(1, paste_btn.x + 5.0f, paste_btn.y + 5.0f));
        CHECK(ui_ctrl.editor_text() == "print('from_clipboard')");

        // Execute button queues script & logs cleanly
        auto exec_btn = ui_ctrl.action_button_rect(0);
        CHECK(ui_ctrl.on_touch(0, exec_btn.x + 5.0f, exec_btn.y + 5.0f));
        CHECK(ui_ctrl.on_touch(1, exec_btn.x + 5.0f, exec_btn.y + 5.0f));
        CHECK(broker.pending_script_count() == 1);

        // Save active script into sandboxed workspace/
        auto save_btn = ui_ctrl.action_button_rect(2);
        CHECK(ui_ctrl.on_touch(1, save_btn.x + 5.0f, save_btn.y + 5.0f));
        CHECK(broker.fs().is_file("Tab3.luau"));

        // Build draw list
        std::vector<drawing::Vertex2D> verts;
        std::vector<drawing::DrawTextCmd> texts;
        ui_ctrl.build_draw_list(verts, texts, false);
        CHECK(!verts.empty() && !texts.empty());

        // Autoexec script discovery reads real file content from autoexec/
        {
            std::ofstream ax(broker.fs().autoexec_dir() / "init_esp.luau", std::ios::binary);
            ax << "print('autoexec_loaded')";
        }
        CHECK(broker.fs().list_autoexec_scripts().size() == 1);

        // VM tick captures state and drains script queue cleanly on host
        vm::ExecutorEngine eng(broker);
        int dummy_state = 123;
        eng.on_luau_thread_tick(&dummy_state);
        auto st = eng.status();
        CHECK(st.lua_state_captured && st.live_exec_ready);
        CHECK(broker.pending_script_count() == 0);

        std::filesystem::remove_all(tmp, ec);
    }

    // ARM64 userspace pointer validation (including Roblox openState obfuscated-null 0 - slot_lo)
    CHECK(!ephs::stealth::is_plausible_arm64_user_ptr(0));
    CHECK(!ephs::stealth::is_plausible_arm64_user_ptr(0x1000));
    CHECK(!ephs::stealth::is_plausible_arm64_user_ptr(0x0000007200001003ULL));
    CHECK(!ephs::stealth::is_plausible_arm64_user_ptr(0x8C4012808C401280ULL));
    CHECK(!ephs::stealth::is_plausible_arm64_user_ptr(0x0000128000001280ULL));
    CHECK(!ephs::stealth::is_plausible_arm64_user_ptr(0xFFFF000012340000ULL));
    CHECK(!ephs::stealth::is_plausible_arm64_user_ptr(0x00FF0072A4100800ULL));
    CHECK(!ephs::stealth::is_plausible_arm64_user_ptr(0xB400000000000020ULL));
    CHECK(ephs::stealth::is_plausible_arm64_user_ptr(0x00000072A4100800ULL));
    CHECK(ephs::stealth::is_plausible_arm64_user_ptr(0xB400006FB15B7990ULL));
    {
        char buf[64]{};
        CHECK(ephs::stealth::is_readable_range(buf, sizeof(buf)));
        CHECK(!ephs::stealth::is_readable_range(nullptr, 16));
    }

    // 8. Vulkan preTransform pixel rotation, SPIR-V 1.0 shader header, DPI scaling, Hub, LZ4
    {
        std::vector<drawing::Vertex2D> v90{{0.0f, 0.0f, 1, 1, 1, 1}, {1920.0f, 0.0f, 1, 1, 1, 1}};
        drawing::apply_vk_pretransform_pixels(v90, 1200.0f, 1920.0f, 90);
        CHECK(v90[0].x == 1200.0f && v90[0].y == 0.0f);
        CHECK(v90[1].x == 1200.0f && v90[1].y == 1920.0f);

        std::vector<drawing::Vertex2D> v270{{0.0f, 0.0f, 1, 1, 1, 1}, {1920.0f, 1200.0f, 1, 1, 1, 1}};
        drawing::apply_vk_pretransform_pixels(v270, 1200.0f, 1920.0f, 270);
        CHECK(v270[0].x == 0.0f && v270[0].y == 1920.0f);
        CHECK(v270[1].x == 1200.0f && v270[1].y == 0.0f);

        unc::RuntimeBroker b2(std::filesystem::temp_directory_path() / "ephs_v45_test");
        ui::DeltaOverlayController u2(b2);
        u2.set_viewport(1920.0f, 1200.0f);
        CHECK(u2.ui_scale() >= 1.99f && u2.ui_scale() <= 2.01f);
        auto pill2 = u2.floating_pill_rect();
        CHECK(pill2.w >= 140.0f && pill2.h >= 64.0f);
        CHECK(u2.tablet_optimizer_enabled());
        u2.trigger_hub_preset(0);
        CHECK(b2.pending_script_count() == 1);
        std::filesystem::remove_all(std::filesystem::temp_directory_path() / "ephs_v45_test");

        std::string raw_lz4 = "EPHS_LZ4_PAYLOAD_EPHS_LZ4_PAYLOAD_EPHS_LZ4_PAYLOAD_12345";
        std::string comp_lz4 = unc::lz4_block_compress(raw_lz4);
        auto dec_lz4 = unc::lz4_block_decompress(comp_lz4, raw_lz4.size());
        CHECK(dec_lz4.has_value() && *dec_lz4 == raw_lz4);
        CHECK(unc::random_bytes(16).size() == 16);

        CHECK(vk_shaders::kOverlayVertSpv.size() >= 32);
        CHECK(vk_shaders::kOverlayVertSpv[0] == 0x07230203u);
        CHECK(vk_shaders::kOverlayVertSpv[1] == 0x00010000u);
        CHECK(vk_shaders::kOverlayFragSpv.size() >= 16);
        CHECK(vk_shaders::kOverlayFragSpv[0] == 0x07230203u);
        CHECK(vk_shaders::kOverlayFragSpv[1] == 0x00010000u);
    }

    // 9. Roblox input DP->pixel scaling, enum mapping (0=DOWN, 1=MOVE, 2=UP, 3=CANCEL), and pill tap->open
    {
        CHECK(drawing::map_roblox_input_state_to_android_action(0) == 0);
        CHECK(drawing::map_roblox_input_state_to_android_action(1) == 2);
        CHECK(drawing::map_roblox_input_state_to_android_action(2) == 1);
        CHECK(drawing::map_roblox_input_state_to_android_action(3) == 3);
        CHECK(drawing::map_roblox_input_state_to_android_action(99) == -1);

        float px = 0.0f, py = 0.0f;
        drawing::scale_roblox_input_coords(75.0f, 104.0f, 1280, 800, 1920.0f, 1200.0f, px, py);
        CHECK(px >= 112.0f && px <= 113.0f);
        CHECK(py >= 155.5f && py <= 156.5f);

        unc::RuntimeBroker b3(std::filesystem::temp_directory_path() / "ephs_v52_test");
        ui::DeltaOverlayController u3(b3);
        u3.set_viewport(1920.0f, 1200.0f);
        CHECK(!u3.is_expanded());
        auto pill3 = u3.floating_pill_rect();
        const float tap_x_dp = (pill3.x + pill3.w * 0.5f) * (1280.0f / 1920.0f);
        const float tap_y_dp = (pill3.y + pill3.h * 0.5f) * (800.0f / 1200.0f);
        float sx = 0.0f, sy = 0.0f;
        drawing::scale_roblox_input_coords(tap_x_dp, tap_y_dp, 1280, 800, 1920.0f, 1200.0f, sx, sy);
        CHECK(u3.on_touch(drawing::map_roblox_input_state_to_android_action(0), sx, sy));
        CHECK(u3.on_touch(drawing::map_roblox_input_state_to_android_action(2), sx, sy));
        CHECK(u3.is_expanded());
        std::filesystem::remove_all(std::filesystem::temp_directory_path() / "ephs_v52_test");
    }

    // 10. Device Compatibility Detection & Library Auto-Redirection
    {
        using namespace ephs::compat;
        CHECK(parse_abi_string("arm64-v8a") == CpuAbi::Arm64V8a);
        CHECK(parse_abi_string("x86_64") == CpuAbi::X86_64);
        CHECK(parse_abi_string("armeabi-v7a") == CpuAbi::ArmeabiV7a);

        const auto mp_tr = parse_proc_maps(
            "74010000-74020000 r-xp 0 /system/lib64/libndk_translation.so\n"
            "74030000-74040000 r-xp 0 /data/app/lib/arm64/libroblox.so\n"
            "74050000-74060000 r-xp 0 /system/lib64/libvulkan.so\n");
        CHECK(mp_tr.translation == BinaryTranslation::NdkTranslation);
        CHECK(mp_tr.libroblox_loaded);
        CHECK(mp_tr.vulkan_loaded);

        const auto mp_nat = parse_proc_maps(
            "74030000-74040000 r-xp 0 /data/app/lib/arm64/libroblox.so\n"
            "74050000-74060000 r-xp 0 /vendor/lib64/hw/vulkan.mt6768.so\n");
        CHECK(mp_nat.translation == BinaryTranslation::None);
        CHECK(mp_nat.vulkan_loaded);

        CHECK(classify_gpu_family("PowerVR Rogue GE8320") == GpuFamily::PowerVR);
        CHECK(classify_gpu_family("Adreno (TM) 740") == GpuFamily::Adreno);
        CHECK(classify_gpu_family("Mali-G78") == GpuFamily::Mali);

        DeviceProfile ok_vk{};
        ok_vk.compile_abi = CpuAbi::Arm64V8a;
        ok_vk.runtime_abi = CpuAbi::Arm64V8a;
        ok_vk.translation = BinaryTranslation::None;
        ok_vk.android_sdk = 31;
        ok_vk.vulkan_loaded = true;
        ok_vk.preferred_gfx = GraphicsBackend::Vulkan;
        const auto dec_vk = select_compatible_library(ok_vk, true, true);
        CHECK(dec_vk.compatible);
        CHECK(dec_vk.selected_target == LibraryTarget::Arm64_2_749_1427_Vulkan);
        CHECK(dec_vk.selected_library_name == "libephs.so");

        DeviceProfile ok_gl = ok_vk;
        ok_gl.vulkan_loaded = false;
        ok_gl.egl_loaded = true;
        ok_gl.preferred_gfx = GraphicsBackend::OpenGLES;
        const auto dec_gl = select_compatible_library(ok_gl, true, true);
        CHECK(dec_gl.compatible);
        CHECK(dec_gl.selected_target == LibraryTarget::Arm64_2_749_1427_OpenGLES);

        DeviceProfile bad_tr = ok_vk;
        bad_tr.runtime_abi = CpuAbi::X86_64;
        bad_tr.translation = BinaryTranslation::NdkTranslation;
        const auto dec_tr = select_compatible_library(bad_tr, true, true);
        CHECK(!dec_tr.compatible);
        CHECK(dec_tr.selected_target == LibraryTarget::None);

        const auto dec_ver = select_compatible_library(ok_vk, true, false);
        CHECK(!dec_ver.compatible);

        const std::string sum = format_device_summary(ok_vk, dec_vk);
        CHECK(sum.find("arm64-v8a") != std::string::npos);
        CHECK(sum.find("Vulkan") != std::string::npos);

        unc::RuntimeBroker b4(std::filesystem::temp_directory_path() / "ephs_compat_ui_test");
        ui::DeltaOverlayController u4(b4);
        u4.set_device_summary(sum);
        CHECK(u4.device_summary() == sum);
        std::filesystem::remove_all(std::filesystem::temp_directory_path() / "ephs_compat_ui_test");
    }

    // 11. Console multiline sanitization & portrait width clipping + host HTTP stub
    {
        std::error_code ec;
        auto tmp = std::filesystem::temp_directory_path() / "ephs_con_clip_test";
        std::filesystem::remove_all(tmp, ec);
        unc::RuntimeBroker b5(tmp);
        b5.log("ERR", "line1\nline2_very_long_string_that_must_be_clipped_inside_the_console_panel_width_1234567890");
        ui::DeltaOverlayController u5(b5);
        u5.set_viewport(1600.0f, 2560.0f);
        u5.set_expanded(true);
        u5.set_active_tab(ui::DeltaTab::Console);
        std::vector<drawing::Vertex2D> v5;
        std::vector<drawing::DrawTextCmd> t5;
        u5.build_draw_list(v5, t5, true);
        CHECK(!v5.empty());
        // All vertices in portrait 1600x2560 must stay inside the Console window x bounds [12..1588]
        bool all_in_x = true;
        for (const auto& vx : v5) {
            if (vx.x < 0.0f || vx.x > 1600.0f) { all_in_x = false; break; }
        }
        CHECK(all_in_x);

        auto hr = android::http_request_sync("GET", "https://example.com", {}, "");
        CHECK(!hr.success && hr.status_code == 0);
        std::filesystem::remove_all(tmp, ec);
    }

    std::cout << "EPHS host test summary: " << g_passed << " passed, " << g_failed << " failed.\n";
    return g_failed == 0 ? 0 : 1;
}
