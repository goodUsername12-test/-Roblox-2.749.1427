#pragma once

#include "ephs/drawing_renderer.hpp"
#include "ephs/unc_runtime.hpp"

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace ephs::ui {

enum class DeltaTab {
    Editor = 0,
    Console = 1,
    Scripts = 2,
    Hub = 3,
    Settings = 4,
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

class DeltaOverlayController {
public:
    explicit DeltaOverlayController(unc::RuntimeBroker& broker);

    void set_viewport(float width, float height) noexcept;
    float viewport_width() const noexcept { return vw_; }
    float viewport_height() const noexcept { return vh_; }
    float ui_scale() const noexcept;

    bool is_expanded() const noexcept { return expanded_; }
    void set_expanded(bool v) noexcept { expanded_ = v; }
    void toggle_expanded() noexcept { expanded_ = !expanded_; }

    DeltaTab active_tab() const noexcept { return active_tab_; }
    void set_active_tab(DeltaTab tab) noexcept { active_tab_ = tab; }

    bool auto_exec_enabled() const noexcept { return auto_exec_enabled_; }
    void set_auto_exec_enabled(bool v) noexcept { auto_exec_enabled_ = v; }

    bool drawing_esp_enabled() const noexcept { return drawing_esp_enabled_; }
    void set_drawing_esp_enabled(bool v) noexcept { drawing_esp_enabled_ = v; }

    bool tablet_optimizer_enabled() const noexcept { return tablet_optimizer_enabled_; }
    void set_tablet_optimizer_enabled(bool v) noexcept { tablet_optimizer_enabled_ = v; }

    void set_device_summary(std::string summary);
    std::string device_summary() const;

    void set_editor_text(std::string text);
    void sync_editor_text_from_host(std::string text);
    std::string editor_text() const;
    std::uint64_t editor_revision() const noexcept;
    bool is_editor_focused() const noexcept;
    void set_editor_focused(bool v) noexcept;
    bool consume_focus_request() noexcept;
    void add_script_tab(std::string title, std::string content);
    int active_script_tab() const noexcept { return active_script_idx_; }
    int script_tab_count() const noexcept;
    void select_script_tab(int idx) noexcept;

    // Touch event handler (normalizes Android MotionEvent actions; returns true if UI consumed touch).
    bool on_touch(int action, float x, float y);

    void trigger_execute();
    void trigger_clear();
    void trigger_save_active();
    void trigger_paste();
    void trigger_load_file(const std::string& rel_path);
    void trigger_request_storage_permission();
    void trigger_hub_preset(int idx);

    Rect floating_pill_rect() const noexcept;
    Rect window_rect() const noexcept;
    Rect tab_rect(int idx) const noexcept;
    Rect script_tab_rect(int idx) const noexcept;
    Rect action_button_rect(int idx) const noexcept; // 0=Execute, 1=Clear, 2=Save, 3=Close, 4=Paste
    Rect hub_item_rect(int idx) const noexcept;
    Rect editor_rect() const noexcept;

    void build_draw_list(std::vector<drawing::Vertex2D>& out_verts,
                         std::vector<drawing::DrawTextCmd>& out_texts,
                         bool live_hooks_verified) const;

    void set_permission_callback(void (*cb)(void*), void* user) noexcept {
        perm_cb_ = cb;
        perm_user_ = user;
    }

    void set_clipboard_callback(std::string (*cb)(void*), void* user) noexcept {
        clip_cb_ = cb;
        clip_user_ = user;
    }

private:
    float ui_scale_locked() const noexcept;
    Rect floating_pill_rect_locked() const noexcept;
    Rect window_rect_locked() const noexcept;
    Rect tab_rect_locked(int idx) const noexcept;
    Rect script_tab_rect_locked(int idx) const noexcept;
    Rect action_button_rect_locked(int idx) const noexcept;
    Rect hub_item_rect_locked(int idx) const noexcept;
    Rect editor_rect_locked() const noexcept;

    unc::RuntimeBroker& broker_;
    mutable std::mutex mu_;
    float vw_ = 1280.0f;
    float vh_ = 720.0f;
    bool expanded_ = false;
    DeltaTab active_tab_ = DeltaTab::Editor;
    bool auto_exec_enabled_ = true;
    bool drawing_esp_enabled_ = true;
    bool tablet_optimizer_enabled_ = true;
    float pill_x_ = 36.0f;
    float pill_y_ = 120.0f;
    bool dragging_pill_ = false;
    bool pill_drag_moved_ = false;
    float drag_dx_ = 0.0f;
    float drag_dy_ = 0.0f;
    float drag_start_x_ = 0.0f;
    float drag_start_y_ = 0.0f;

    std::string device_summary_ = "ABI: pending | GFX: Auto";
    std::vector<ScriptTabBuffer> script_tabs_;
    int active_script_idx_ = 0;
    std::uint64_t editor_revision_ = 1;
    bool editor_focused_ = false;
    bool editor_focus_requested_ = false;

    void (*perm_cb_)(void*) = nullptr;
    void* perm_user_ = nullptr;
    std::string (*clip_cb_)(void*) = nullptr;
    void* clip_user_ = nullptr;
};

void append_bitmap_text_tris(std::vector<drawing::Vertex2D>& verts,
                             float x, float y, float scale,
                             drawing::Color4 color, std::string_view text);

}  // namespace ephs::ui
