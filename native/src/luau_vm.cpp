#include "ephs/luau_vm.hpp"
#include "ephs/android_storage.hpp"
#include "ephs/arm64_hook.hpp"
#include "ephs/delta_ui.hpp"
#include "ephs/stealth_guard.hpp"

#include <chrono>
#include <cstring>
#include <fstream>
#include <mutex>
#include <thread>

#ifdef __ANDROID__
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <dlfcn.h>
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

using FnTaskSpawn = std::int64_t (*)(void*);
std::uintptr_t g_task_spawn_addr = 0;

struct GlOverlayProgram {
    GLuint program = 0;
    GLuint vbo = 0;
    GLint loc_viewport = -1;
    GLint loc_pos = -1;
    GLint loc_col = -1;
    bool failed = false;

    void ensure_ready() {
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
    }

    void draw_vertices(const std::vector<drawing::Vertex2D>& verts, float vw, float vh) {
        if (verts.empty() || vw <= 0.0f || vh <= 0.0f) return;
        ensure_ready();
        if (failed || program == 0 || vbo == 0 || loc_pos < 0 || loc_col < 0) return;

        // Save Roblox GLES state cleanly before drawing overlay pass
        GLint prev_prog = 0;
        GLint prev_vbo = 0;
        GLint prev_vp[4]{};
        GLboolean prev_blend = glIsEnabled(GL_BLEND);
        GLboolean prev_depth = glIsEnabled(GL_DEPTH_TEST);
        GLboolean prev_cull = glIsEnabled(GL_CULL_FACE);
        GLboolean prev_scissor = glIsEnabled(GL_SCISSOR_TEST);
        GLint prev_src_rgb = 0, prev_dst_rgb = 0;
        glGetIntegerv(GL_CURRENT_PROGRAM, &prev_prog);
        glGetIntegerv(GL_ARRAY_BUFFER_BINDING, &prev_vbo);
        glGetIntegerv(GL_VIEWPORT, prev_vp);
        glGetIntegerv(GL_BLEND_SRC_RGB, &prev_src_rgb);
        glGetIntegerv(GL_BLEND_DST_RGB, &prev_dst_rgb);

        glViewport(0, 0, static_cast<GLsizei>(vw), static_cast<GLsizei>(vh));
        glDisable(GL_DEPTH_TEST);
        glDisable(GL_CULL_FACE);
        glDisable(GL_SCISSOR_TEST);
        glEnable(GL_BLEND);
        glBlendFunc(GL_SRC_ALPHA, GL_ONE_MINUS_SRC_ALPHA);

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
        glDisableVertexAttribArray(static_cast<GLuint>(loc_pos));
        glDisableVertexAttribArray(static_cast<GLuint>(loc_col));

        // Restore Roblox GLES state
        glBindBuffer(GL_ARRAY_BUFFER, static_cast<GLuint>(prev_vbo));
        glUseProgram(static_cast<GLuint>(prev_prog));
        glViewport(prev_vp[0], prev_vp[1], prev_vp[2], prev_vp[3]);
        glBlendFunc(static_cast<GLenum>(prev_src_rgb), static_cast<GLenum>(prev_dst_rgb));
        if (!prev_blend) glDisable(GL_BLEND);
        if (prev_depth) glEnable(GL_DEPTH_TEST);
        if (prev_cull) glEnable(GL_CULL_FACE);
        if (prev_scissor) glEnable(GL_SCISSOR_TEST);
    }
};

GlOverlayProgram g_gl_overlay;

EGLBoolean hooked_egl_swap_buffers(EGLDisplay dpy, EGLSurface surf) {
    if (g_ui && g_broker) {
        EGLint w = 0, h = 0;
        eglQuerySurface(dpy, surf, EGL_WIDTH, &w);
        eglQuerySurface(dpy, surf, EGL_HEIGHT, &h);
        if (w > 0 && h > 0) {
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
                    } else if (o.type == PrimitiveType::Text && !o.text.empty()) {
                        ui::append_bitmap_text_tris(verts, o.position.x, o.position.y, std::max(1.0f, o.text_size / 8.0f), o.color, o.text);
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

std::int64_t hooked_task_spawn(void* lua_state) {
    if (lua_state && g_active_engine) {
        g_active_engine->on_luau_thread_tick(lua_state);
    }
    std::int64_t ret = 0;
    if (g_hooks && g_task_spawn_addr != 0) {
        g_hooks->restore_one(g_task_spawn_addr);
        ret = reinterpret_cast<FnTaskSpawn>(g_task_spawn_addr)(lua_state);
        // Keep persistent only while scripts still need Luau-thread ticks
        g_hooks->rearm_one(g_task_spawn_addr);
    }
    return ret;
}

void perm_prompt_cb(void*) {
    bool opened = android::request_all_files_access_popup();
    if (g_broker) {
        g_broker->log(opened ? "INFO" : "WARN",
                      opened ? "Opened Android All-Files Access settings dialog."
                             : "Settings popup unavailable; continuing with scoped app storage.");
    }
}
#endif

}  // namespace

ExecutorEngine::ExecutorEngine(unc::RuntimeBroker& broker) : broker_(broker) {
    status_.live_exec_ready = config::all_live_exec_hooks_verified();
    if (!status_.live_exec_ready) {
        status_.gate_reason =
            "GATED: task.spawn/loadstring/LuauCompile/LuauLoad/ExtraSpace RVAs verified for 2.749.1427, "
            "but lua_pcall, lua_pushcclosurek, lua_setfield, and ExtraSpace::identity/capabilities "
            "offsets are unset until inspected on full libroblox.so.";
    }
}

void ExecutorEngine::on_luau_thread_tick(void* lua_state) {
    if (!lua_state) return;
    const std::uintptr_t ptr_val = reinterpret_cast<std::uintptr_t>(lua_state);
    std::uintptr_t prev = captured_state_.exchange(ptr_val, std::memory_order_acq_rel);
    if (prev == 0) {
        broker_.log("INFO", "Captured live Luau thread state.");
    }

    if (!autoexec_ran_.exchange(true, std::memory_order_acq_rel)) {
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
            broker_.log("WARN",
                        "Script '" + scr.name + "' gated: missing verified lua_pcall/lua_pushcclosurek/ExtraSpace identity offsets for 2.749.1427.");
        }
        return;
    }

    // Once all config_2_749_1427.hpp slots are verified on full libroblox.so, compile via kFnLuauCompile,
    // load via kFnLuauLoadWrapper, elevate ExtraSpace identity/capabilities, register UNC globals, and spawn.
}

bool ExecutorEngine::start() {
    if (running_.exchange(true)) return true;
    {
        std::lock_guard<std::mutex> lk(g_engine_mu);
        g_active_engine = this;
    }

#ifdef __ANDROID__
    auto st = android::initialize_storage_paths(true);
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
    EPHS_LOGI("Validated libroblox.so base=0x%llx", static_cast<unsigned long long>(mod.base));

    static hook::HookManager s_hooks;
    static ui::DeltaOverlayController s_ui(broker_);
    s_ui.set_permission_callback(&perm_prompt_cb, nullptr);
    g_hooks = &s_hooks;
    g_ui = &s_ui;
    g_broker = &broker_;

    if (auto* swap_slot = stealth::find_got_slot_in_module(mod.base, "eglSwapBuffers")) {
        std::uintptr_t orig = 0;
        if (s_hooks.install_got_slot(swap_slot, reinterpret_cast<std::uintptr_t>(&hooked_egl_swap_buffers),
                                     &orig, "eglSwapBuffers")) {
            g_orig_egl_swap = reinterpret_cast<FnEglSwapBuffers>(orig);
            status_.egl_hook_installed = true;
            broker_.log("INFO", "Installed GOT eglSwapBuffers Delta-UI/Drawing hook.");
        }
    }

    if (config::kFnTaskSpawnWrapper.is_ready() &&
        stealth::is_rva_in_text(*config::kFnTaskSpawnWrapper.rva, mod.text_start, mod.text_end)) {
        g_task_spawn_addr = mod.base + *config::kFnTaskSpawnWrapper.rva;
        if (s_hooks.install_inline(g_task_spawn_addr, reinterpret_cast<std::uintptr_t>(&hooked_task_spawn),
                                   "task.spawn")) {
            status_.task_spawn_hook_installed = true;
            broker_.log("INFO", "Installed verified task.spawn Luau-state capture hook (0x023aac00).");
        }
    }
    return status_.egl_hook_installed || status_.task_spawn_hook_installed;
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
    return copy;
}

}  // namespace ephs::vm
