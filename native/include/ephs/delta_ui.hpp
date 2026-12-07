#pragma once

#include "ephs/drawing_renderer.hpp"
#include "ephs/unc_runtime.hpp"

#include <mutex>
#include <string>
#include <vector>

namespace ephs::ui {

enum class DeltaTab {
    Editor = 0,
    Console = 1,
    Scripts = 2,
    Settings = 3,
};

struct Rect {
    float x = 0.0f;
    float y = 0.0f;
    float w = 0.0f;
    float h = 0.0f;

    bool contains(float px, float py) const noexcept {
        return px >= x && px <= (x + w) && py >= y && py <= (y + h);
    }
};

struct ScriptTabBuffer {
    std::string title;
    std::string text;
};

// Pure-state Delta-style floating executor UI + touch hit-tester.
// Host-testable without OpenGL ES or Android Surface!
class DeltaOverlayController {
public:
    explicit DeltaOverlayController(unc::RuntimeBroker& broker);

    void set_viewport(float width, float height) noexcept;
    float viewport_width() const noexcept { return vw_; }
    float viewport_height() const noexcept { return vh_; }

    bool is_expanded() const noexcept { return expanded_; }
    void set_expanded(bool v) noexcept { expanded_ = v; }
    void toggle_expanded() noexcept { expanded_ = !expanded_; }

    DeltaTab active_tab() const noexcept { return active_tab_; }
    void set_active_tab(DeltaTab tab) noexcept { active_tab_ = tab; }

    bool auto_exec_enabled() const noexcept { return auto_exec_enabled_; }
    void set_auto_exec_enabled(bool v) noexcept { auto_exec_enabled_ = v; }

    bool drawing_esp_enabled() const noexcept { return drawing_esp_enabled_; }
    void set_drawing_esp_enabled(bool v) noexcept { drawing_esp_enabled_ = v; }

    void set_editor_text(std::string text);
    std::string editor_text() const;
    void add_script_tab(std::string title, std::string content);
    int active_script_tab() const noexcept { return active_script_idx_; }
    void select_script_tab(int idx) noexcept;

    // Touch event handler (returns true if UI consumed the touch so Roblox doesn't receive it).
    bool on_touch(int action, float x, float y);

    // Executes current script tab via broker (and logs cleanly if VM hooks are gated).
    void trigger_execute();
    void trigger_clear();
    void trigger_save_active();
    void trigger_load_file(const std::string& rel_path);
    void trigger_request_storage_permission();

    // Layout rects (computed deterministically from viewport size).
    Rect floating_pill_rect() const noexcept;
    Rect window_rect() const noexcept;
    Rect tab_rect(int idx) const noexcept;
    Rect action_button_rect(int idx) const noexcept; // 0=Execute, 1=Clear, 2=Save, 3=Close

    // Builds 2D vertex geometry + text labels for the GLES overlay pass.
    void build_draw_list(std::vector<drawing::Vertex2D>& out_verts,
                         std::vector<drawing::DrawTextCmd>& out_texts,
                         bool live_hooks_verified) const;

    void set_permission_callback(void (*cb)(void*), void* user) noexcept {
        perm_cb_ = cb;
        perm_user_ = user;
    }

private:
    unc::RuntimeBroker& broker_;
    mutable std::mutex mu_;
    float vw_ = 1280.0f;
    float vh_ = 720.0f;
    bool expanded_ = false;
    DeltaTab active_tab_ = DeltaTab::Editor;
    bool auto_exec_enabled_ = true;
    bool drawing_esp_enabled_ = true;
    float pill_x_ = 28.0f;
    float pill_y_ = 120.0f;
    bool dragging_pill_ = false;
    float drag_dx_ = 0.0f;
    float drag_dy_ = 0.0f;

    std::vector<ScriptTabBuffer> script_tabs_;
    int active_script_idx_ = 0;

    void (*perm_cb_)(void*) = nullptr;
    void* perm_user_ = nullptr;
};

// Minimal crisp 5x7 ASCII bitmap font rasterizer for self-contained GLES2/3 text without external deps.
void append_bitmap_text_tris(std::vector<drawing::Vertex2D>& verts,
                             float x, float y, float scale,
                             drawing::Color4 color, std::string_view text);

}  // namespace ephs::ui
