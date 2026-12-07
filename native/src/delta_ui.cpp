#include "ephs/delta_ui.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <sstream>

namespace ephs::ui {

namespace {

// Compact 5x7 bitmap glyphs for printable ASCII (32..126), 5 bytes per char (each byte = column, 7 bits high).
struct Glyph5x7 {
    char ch;
    std::array<std::uint8_t, 5> cols;
};

constexpr std::array<std::uint8_t, 5> lookup_glyph(char c) noexcept {
    switch (c) {
        case ' ': return {0x00, 0x00, 0x00, 0x00, 0x00};
        case '!': return {0x00, 0x00, 0x5F, 0x00, 0x00};
        case '"': return {0x00, 0x07, 0x00, 0x07, 0x00};
        case '#': return {0x14, 0x7F, 0x14, 0x7F, 0x14};
        case '$': return {0x24, 0x2A, 0x7F, 0x2A, 0x12};
        case '%': return {0x23, 0x13, 0x08, 0x64, 0x62};
        case '&': return {0x36, 0x49, 0x55, 0x22, 0x50};
        case '\'': return {0x00, 0x05, 0x03, 0x00, 0x00};
        case '(': return {0x00, 0x1C, 0x22, 0x41, 0x00};
        case ')': return {0x00, 0x41, 0x22, 0x1C, 0x00};
        case '*': return {0x14, 0x08, 0x3E, 0x08, 0x14};
        case '+': return {0x08, 0x08, 0x3E, 0x08, 0x08};
        case ',': return {0x00, 0x50, 0x30, 0x00, 0x00};
        case '-': return {0x08, 0x08, 0x08, 0x08, 0x08};
        case '.': return {0x00, 0x60, 0x60, 0x00, 0x00};
        case '/': return {0x20, 0x10, 0x08, 0x04, 0x02};
        case '0': return {0x3E, 0x51, 0x49, 0x45, 0x3E};
        case '1': return {0x00, 0x42, 0x7F, 0x40, 0x00};
        case '2': return {0x42, 0x61, 0x51, 0x49, 0x46};
        case '3': return {0x21, 0x41, 0x45, 0x4B, 0x31};
        case '4': return {0x18, 0x14, 0x12, 0x7F, 0x10};
        case '5': return {0x27, 0x45, 0x45, 0x45, 0x39};
        case '6': return {0x3C, 0x4A, 0x49, 0x49, 0x30};
        case '7': return {0x01, 0x71, 0x09, 0x05, 0x03};
        case '8': return {0x36, 0x49, 0x49, 0x49, 0x36};
        case '9': return {0x06, 0x49, 0x49, 0x29, 0x1E};
        case ':': return {0x00, 0x36, 0x36, 0x00, 0x00};
        case ';': return {0x00, 0x56, 0x36, 0x00, 0x00};
        case '<': return {0x08, 0x14, 0x22, 0x41, 0x00};
        case '=': return {0x14, 0x14, 0x14, 0x14, 0x14};
        case '>': return {0x00, 0x41, 0x22, 0x14, 0x08};
        case '?': return {0x02, 0x01, 0x51, 0x09, 0x06};
        case '@': return {0x32, 0x49, 0x79, 0x41, 0x3E};
        case 'A': return {0x7E, 0x11, 0x11, 0x11, 0x7E};
        case 'B': return {0x7F, 0x49, 0x49, 0x49, 0x36};
        case 'C': return {0x3E, 0x41, 0x41, 0x41, 0x22};
        case 'D': return {0x7F, 0x41, 0x41, 0x22, 0x1C};
        case 'E': return {0x7F, 0x49, 0x49, 0x49, 0x41};
        case 'F': return {0x7F, 0x09, 0x09, 0x09, 0x01};
        case 'G': return {0x3E, 0x41, 0x49, 0x49, 0x7A};
        case 'H': return {0x7F, 0x08, 0x08, 0x08, 0x7F};
        case 'I': return {0x00, 0x41, 0x7F, 0x41, 0x00};
        case 'J': return {0x20, 0x40, 0x41, 0x3F, 0x01};
        case 'K': return {0x7F, 0x08, 0x14, 0x22, 0x41};
        case 'L': return {0x7F, 0x40, 0x40, 0x40, 0x40};
        case 'M': return {0x7F, 0x02, 0x0C, 0x02, 0x7F};
        case 'N': return {0x7F, 0x04, 0x08, 0x10, 0x7F};
        case 'O': return {0x3E, 0x41, 0x41, 0x41, 0x3E};
        case 'P': return {0x7F, 0x09, 0x09, 0x09, 0x06};
        case 'Q': return {0x3E, 0x41, 0x51, 0x21, 0x5E};
        case 'R': return {0x7F, 0x09, 0x19, 0x29, 0x46};
        case 'S': return {0x46, 0x49, 0x49, 0x49, 0x31};
        case 'T': return {0x01, 0x01, 0x7F, 0x01, 0x01};
        case 'U': return {0x3F, 0x40, 0x40, 0x40, 0x3F};
        case 'V': return {0x1F, 0x20, 0x40, 0x20, 0x1F};
        case 'W': return {0x3F, 0x40, 0x38, 0x40, 0x3F};
        case 'X': return {0x63, 0x14, 0x08, 0x14, 0x63};
        case 'Y': return {0x07, 0x08, 0x70, 0x08, 0x07};
        case 'Z': return {0x61, 0x51, 0x49, 0x45, 0x43};
        case '[': return {0x00, 0x7F, 0x41, 0x41, 0x00};
        case '\\': return {0x02, 0x04, 0x08, 0x10, 0x20};
        case ']': return {0x00, 0x41, 0x41, 0x7F, 0x00};
        case '^': return {0x04, 0x02, 0x01, 0x02, 0x04};
        case '_': return {0x40, 0x40, 0x40, 0x40, 0x40};
        case '`': return {0x00, 0x01, 0x02, 0x04, 0x00};
        case 'a': return {0x20, 0x54, 0x54, 0x54, 0x78};
        case 'b': return {0x7F, 0x48, 0x44, 0x44, 0x38};
        case 'c': return {0x38, 0x44, 0x44, 0x44, 0x20};
        case 'd': return {0x38, 0x44, 0x44, 0x48, 0x7F};
        case 'e': return {0x38, 0x54, 0x54, 0x54, 0x18};
        case 'f': return {0x08, 0x7E, 0x09, 0x01, 0x02};
        case 'g': return {0x0C, 0x52, 0x52, 0x52, 0x3E};
        case 'h': return {0x7F, 0x08, 0x04, 0x04, 0x78};
        case 'i': return {0x00, 0x44, 0x7D, 0x40, 0x00};
        case 'j': return {0x20, 0x40, 0x44, 0x3D, 0x00};
        case 'k': return {0x7F, 0x10, 0x28, 0x44, 0x00};
        case 'l': return {0x00, 0x41, 0x7F, 0x40, 0x00};
        case 'm': return {0x7C, 0x04, 0x18, 0x04, 0x78};
        case 'n': return {0x7C, 0x08, 0x04, 0x04, 0x78};
        case 'o': return {0x38, 0x44, 0x44, 0x44, 0x38};
        case 'p': return {0x7C, 0x14, 0x14, 0x14, 0x08};
        case 'q': return {0x08, 0x14, 0x14, 0x18, 0x7C};
        case 'r': return {0x7C, 0x08, 0x04, 0x04, 0x08};
        case 's': return {0x48, 0x54, 0x54, 0x54, 0x20};
        case 't': return {0x04, 0x3F, 0x44, 0x40, 0x20};
        case 'u': return {0x3C, 0x40, 0x40, 0x20, 0x7C};
        case 'v': return {0x1C, 0x20, 0x40, 0x20, 0x1C};
        case 'w': return {0x3C, 0x40, 0x30, 0x40, 0x3C};
        case 'x': return {0x44, 0x28, 0x10, 0x28, 0x44};
        case 'y': return {0x0C, 0x50, 0x50, 0x50, 0x3C};
        case 'z': return {0x44, 0x64, 0x54, 0x4C, 0x44};
        case '{': return {0x00, 0x08, 0x36, 0x41, 0x00};
        case '|': return {0x00, 0x00, 0x7F, 0x00, 0x00};
        case '}': return {0x00, 0x41, 0x36, 0x08, 0x00};
        case '~': return {0x10, 0x08, 0x08, 0x10, 0x08};
        default:  return {0x7F, 0x41, 0x41, 0x41, 0x7F};
    }
}

constexpr int kActionDown = 0;
constexpr int kActionUp = 1;
constexpr int kActionMove = 2;

}  // namespace

void append_bitmap_text_tris(std::vector<drawing::Vertex2D>& verts,
                             float x, float y, float scale,
                             drawing::Color4 color, std::string_view text) {
    const float px = std::max(1.0f, scale);
    float cur_x = x;
    float cur_y = y;
    for (char ch : text) {
        if (ch == '\n') {
            cur_x = x;
            cur_y += 9.0f * px;
            continue;
        }
        const auto cols = lookup_glyph(ch);
        for (int cx = 0; cx < 5; ++cx) {
            std::uint8_t col_bits = cols[static_cast<size_t>(cx)];
            for (int cy = 0; cy < 7; ++cy) {
                if ((col_bits & (1u << cy)) != 0) {
                    drawing::append_filled_rect_tris(
                        verts,
                        cur_x + static_cast<float>(cx) * px,
                        cur_y + static_cast<float>(cy) * px,
                        px, px, color);
                }
            }
        }
        cur_x += 6.0f * px;
    }
}

DeltaOverlayController::DeltaOverlayController(unc::RuntimeBroker& broker)
    : broker_(broker) {
    script_tabs_.push_back({
        "Main.luau",
        "-- EPHS Mobile Executor (Delta-style)\n"
        "local Players = cloneref(game:GetService(\"Players\"))\n"
        "print(\"EPHS ready:\", identifyexecutor())\n"
    });
    script_tabs_.push_back({
        "ESP.luau",
        "-- Clean UNC Drawing ESP template\n"
        "local Players = cloneref(game:GetService(\"Players\"))\n"
        "local RunService = cloneref(game:GetService(\"RunService\"))\n"
        "local Camera = workspace.CurrentCamera\n"
        "-- Render loop uses Drawing.new(\"Square\") & WorldToViewportPoint\n"
    });
}

void DeltaOverlayController::set_viewport(float width, float height) noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    if (width > 100.0f) vw_ = width;
    if (height > 100.0f) vh_ = height;
    pill_x_ = std::clamp(pill_x_, 8.0f, std::max(8.0f, vw_ - 64.0f));
    pill_y_ = std::clamp(pill_y_, 8.0f, std::max(8.0f, vh_ - 64.0f));
}

void DeltaOverlayController::set_editor_text(std::string text) {
    std::lock_guard<std::mutex> lk(mu_);
    if (script_tabs_.empty()) script_tabs_.push_back({"Main.luau", ""});
    script_tabs_[static_cast<size_t>(active_script_idx_)].text = std::move(text);
}

std::string DeltaOverlayController::editor_text() const {
    std::lock_guard<std::mutex> lk(mu_);
    if (script_tabs_.empty()) return "";
    return script_tabs_[static_cast<size_t>(active_script_idx_)].text;
}

void DeltaOverlayController::add_script_tab(std::string title, std::string content) {
    std::lock_guard<std::mutex> lk(mu_);
    if (script_tabs_.size() >= 8) return;
    script_tabs_.push_back({std::move(title), std::move(content)});
    active_script_idx_ = static_cast<int>(script_tabs_.size() - 1);
}

void DeltaOverlayController::select_script_tab(int idx) noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    if (idx >= 0 && idx < static_cast<int>(script_tabs_.size())) {
        active_script_idx_ = idx;
    }
}

Rect DeltaOverlayController::floating_pill_rect() const noexcept {
    return {pill_x_, pill_y_, 56.0f, 56.0f};
}

Rect DeltaOverlayController::window_rect() const noexcept {
    const float w = std::min(vw_ - 32.0f, 760.0f);
    const float h = std::min(vh_ - 32.0f, 440.0f);
    return {(vw_ - w) * 0.5f, (vh_ - h) * 0.5f, w, h};
}

Rect DeltaOverlayController::tab_rect(int idx) const noexcept {
    Rect win = window_rect();
    const float side_w = 136.0f;
    return {win.x + 10.0f, win.y + 52.0f + static_cast<float>(idx) * 44.0f, side_w - 20.0f, 36.0f};
}

Rect DeltaOverlayController::action_button_rect(int idx) const noexcept {
    Rect win = window_rect();
    const float btn_w = 108.0f;
    const float btn_h = 34.0f;
    const float y = win.y + win.h - 46.0f;
    if (idx == 3) { // Close button in top-right header
        return {win.x + win.w - 42.0f, win.y + 8.0f, 32.0f, 28.0f};
    }
    return {win.x + 148.0f + static_cast<float>(idx) * (btn_w + 10.0f), y, btn_w, btn_h};
}

void DeltaOverlayController::trigger_execute() {
    std::string title;
    std::string src;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (script_tabs_.empty()) return;
        const auto& t = script_tabs_[static_cast<size_t>(active_script_idx_)];
        title = t.title;
        src = t.text;
    }
    if (src.empty()) {
        broker_.log("WARN", "Editor buffer is empty.");
        return;
    }
    broker_.enqueue_script(title, src, false);
    broker_.log("EXEC", "Queued script '" + title + "' (" + std::to_string(src.size()) + " bytes).");
}

void DeltaOverlayController::trigger_clear() {
    set_editor_text("");
    broker_.log("INFO", "Cleared active script editor tab.");
}

void DeltaOverlayController::trigger_save_active() {
    std::string title;
    std::string src;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (script_tabs_.empty()) return;
        const auto& t = script_tabs_[static_cast<size_t>(active_script_idx_)];
        title = t.title;
        src = t.text;
    }
    std::string err;
    if (broker_.fs().write_file(title, src, &err)) {
        broker_.log("INFO", "Saved script to workspace/" + title);
    } else {
        broker_.log("ERR", "Save failed: " + err);
    }
}

void DeltaOverlayController::trigger_load_file(const std::string& rel_path) {
    std::string content;
    std::string err;
    if (broker_.fs().read_file(rel_path, content, &err)) {
        set_editor_text(std::move(content));
        broker_.log("INFO", "Loaded workspace/" + rel_path);
    } else {
        broker_.log("ERR", "Load failed: " + err);
    }
}

void DeltaOverlayController::trigger_request_storage_permission() {
    if (perm_cb_) {
        perm_cb_(perm_user_);
    } else {
        broker_.log("INFO", "Storage permission prompt requested.");
    }
}

bool DeltaOverlayController::on_touch(int action, float x, float y) {
    std::unique_lock<std::mutex> lk(mu_);
    if (!expanded_) {
        Rect pill = floating_pill_rect();
        if (action == kActionDown && pill.contains(x, y)) {
            dragging_pill_ = true;
            drag_dx_ = x - pill_x_;
            drag_dy_ = y - pill_y_;
            return true;
        }
        if (action == kActionMove && dragging_pill_) {
            pill_x_ = std::clamp(x - drag_dx_, 8.0f, std::max(8.0f, vw_ - 64.0f));
            pill_y_ = std::clamp(y - drag_dy_, 8.0f, std::max(8.0f, vh_ - 64.0f));
            return true;
        }
        if (action == kActionUp && dragging_pill_) {
            dragging_pill_ = false;
            // Tap without big drag toggles expanded Delta menu
            if (std::abs((x - drag_dx_) - pill_x_) < 10.0f && std::abs((y - drag_dy_) - pill_y_) < 10.0f) {
                expanded_ = true;
            }
            return true;
        }
        return false;
    }

    Rect win = window_rect();
    if (!win.contains(x, y)) {
        return false;
    }

    if (action == kActionUp) {
        if (action_button_rect(3).contains(x, y)) {
            expanded_ = false;
            return true;
        }
        for (int i = 0; i < 4; ++i) {
            if (tab_rect(i).contains(x, y)) {
                active_tab_ = static_cast<DeltaTab>(i);
                return true;
            }
        }
        if (active_tab_ == DeltaTab::Editor) {
            if (action_button_rect(0).contains(x, y)) {
                lk.unlock();
                trigger_execute();
                return true;
            }
            if (action_button_rect(1).contains(x, y)) {
                lk.unlock();
                trigger_clear();
                return true;
            }
            if (action_button_rect(2).contains(x, y)) {
                lk.unlock();
                trigger_save_active();
                return true;
            }
        } else if (active_tab_ == DeltaTab::Console) {
            if (action_button_rect(1).contains(x, y)) {
                lk.unlock();
                broker_.clear_logs();
                return true;
            }
        } else if (active_tab_ == DeltaTab::Settings) {
            if (action_button_rect(0).contains(x, y)) {
                lk.unlock();
                trigger_request_storage_permission();
                return true;
            }
            if (action_button_rect(1).contains(x, y)) {
                auto_exec_enabled_ = !auto_exec_enabled_;
                return true;
            }
            if (action_button_rect(2).contains(x, y)) {
                drawing_esp_enabled_ = !drawing_esp_enabled_;
                return true;
            }
        }
    }
    return true;
}

void DeltaOverlayController::build_draw_list(std::vector<drawing::Vertex2D>& out_verts,
                                             std::vector<drawing::DrawTextCmd>& out_texts,
                                             bool live_hooks_verified) const {
    std::lock_guard<std::mutex> lk(mu_);
    using namespace drawing;

    const Color4 bg_dark{0.06f, 0.08f, 0.12f, 0.94f};
    const Color4 bg_side{0.08f, 0.11f, 0.17f, 0.96f};
    const Color4 bg_card{0.10f, 0.14f, 0.22f, 0.95f};
    const Color4 border{0.20f, 0.29f, 0.44f, 1.0f};
    const Color4 accent_cyan{0.18f, 0.78f, 0.96f, 1.0f};
    const Color4 accent_green{0.13f, 0.77f, 0.37f, 1.0f};
    const Color4 accent_amber{0.96f, 0.62f, 0.04f, 1.0f};
    const Color4 accent_red{0.94f, 0.27f, 0.27f, 1.0f};
    const Color4 text_white{0.95f, 0.97f, 1.0f, 1.0f};
    const Color4 text_muted{0.62f, 0.69f, 0.80f, 1.0f};

    if (!expanded_) {
        Rect p = floating_pill_rect();
        append_filled_rect_tris(out_verts, p.x, p.y, p.w, p.h, bg_dark);
        append_stroked_rect_tris(out_verts, p.x, p.y, p.w, p.h, 2.0f, accent_cyan);
        append_bitmap_text_tris(out_verts, p.x + 12.0f, p.y + 21.0f, 2.0f, accent_cyan, "EPHS");
        out_texts.push_back({p.x + 12.0f, p.y + 21.0f, 2.0f, accent_cyan, "EPHS"});
        return;
    }

    Rect win = window_rect();
    append_filled_rect_tris(out_verts, win.x, win.y, win.w, win.h, bg_dark);
    append_stroked_rect_tris(out_verts, win.x, win.y, win.w, win.h, 1.5f, border);

    // Top bar
    append_filled_rect_tris(out_verts, win.x, win.y, win.w, 42.0f, bg_side);
    append_bitmap_text_tris(out_verts, win.x + 14.0f, win.y + 14.0f, 2.0f, accent_cyan, "EPHS DELTA-UI v1.0.0");
    out_texts.push_back({win.x + 14.0f, win.y + 14.0f, 2.0f, accent_cyan, "EPHS DELTA-UI v1.0.0"});

    const char* badge = live_hooks_verified ? "VM: READY" : "VM: GATED";
    Color4 badge_col = live_hooks_verified ? accent_green : accent_amber;
    append_bitmap_text_tris(out_verts, win.x + win.w - 175.0f, win.y + 15.0f, 1.6f, badge_col, badge);
    out_texts.push_back({win.x + win.w - 175.0f, win.y + 15.0f, 1.6f, badge_col, badge});

    // Close button [X]
    Rect cls = action_button_rect(3);
    append_filled_rect_tris(out_verts, cls.x, cls.y, cls.w, cls.h, accent_red);
    append_bitmap_text_tris(out_verts, cls.x + 11.0f, cls.y + 8.0f, 1.8f, text_white, "X");

    // Sidebar tabs
    append_filled_rect_tris(out_verts, win.x, win.y + 42.0f, 136.0f, win.h - 42.0f, bg_side);
    static constexpr const char* kTabNames[4] = {"Editor", "Console", "Scripts", "Settings"};
    for (int i = 0; i < 4; ++i) {
        Rect tr = tab_rect(i);
        bool sel = (static_cast<int>(active_tab_) == i);
        append_filled_rect_tris(out_verts, tr.x, tr.y, tr.w, tr.h, sel ? bg_card : bg_side);
        if (sel) append_stroked_rect_tris(out_verts, tr.x, tr.y, tr.w, tr.h, 1.5f, accent_cyan);
        append_bitmap_text_tris(out_verts, tr.x + 12.0f, tr.y + 12.0f, 1.7f, sel ? text_white : text_muted, kTabNames[i]);
        out_texts.push_back({tr.x + 12.0f, tr.y + 12.0f, 1.7f, sel ? text_white : text_muted, kTabNames[i]});
    }

    // Content frame
    const float cx = win.x + 148.0f;
    const float cy = win.y + 52.0f;
    const float cw = win.w - 160.0f;
    const float ch = win.h - 108.0f;
    append_filled_rect_tris(out_verts, cx, cy, cw, ch, bg_card);
    append_stroked_rect_tris(out_verts, cx, cy, cw, ch, 1.0f, border);

    if (active_tab_ == DeltaTab::Editor) {
        const std::string buf = script_tabs_.empty() ? "" : script_tabs_[static_cast<size_t>(active_script_idx_)].text;
        append_bitmap_text_tris(out_verts, cx + 10.0f, cy + 10.0f, 1.5f, text_white,
                                buf.size() > 512 ? buf.substr(0, 512) : buf);
        static constexpr const char* kBtns[3] = {"Execute", "Clear", "Save"};
        const Color4 bcols[3] = {accent_green, accent_amber, accent_cyan};
        for (int b = 0; b < 3; ++b) {
            Rect br = action_button_rect(b);
            append_filled_rect_tris(out_verts, br.x, br.y, br.w, br.h, bcols[b]);
            append_bitmap_text_tris(out_verts, br.x + 14.0f, br.y + 11.0f, 1.6f, bg_dark, kBtns[b]);
        }
    } else if (active_tab_ == DeltaTab::Console) {
        auto logs = broker_.snapshot_logs(16);
        float ly = cy + 10.0f;
        for (const auto& ln : logs) {
            Color4 lc = text_white;
            if (ln.level == "ERR") lc = accent_red;
            else if (ln.level == "WARN") lc = accent_amber;
            else if (ln.level == "EXEC") lc = accent_green;
            std::string row = "[" + ln.level + "] " + ln.text;
            if (row.size() > 74) row.resize(74);
            append_bitmap_text_tris(out_verts, cx + 10.0f, ly, 1.4f, lc, row);
            ly += 16.0f;
            if (ly > cy + ch - 18.0f) break;
        }
        Rect clr = action_button_rect(1);
        append_filled_rect_tris(out_verts, clr.x, clr.y, clr.w, clr.h, accent_amber);
        append_bitmap_text_tris(out_verts, clr.x + 10.0f, clr.y + 11.0f, 1.5f, bg_dark, "Clear Log");
    } else if (active_tab_ == DeltaTab::Scripts) {
        auto files = broker_.fs().list_files("");
        float fy = cy + 10.0f;
        append_bitmap_text_tris(out_verts, cx + 10.0f, fy, 1.5f, accent_cyan, "Workspace Scripts:");
        fy += 20.0f;
        for (const auto& f : files) {
            append_bitmap_text_tris(out_verts, cx + 14.0f, fy, 1.4f, text_white, f);
            fy += 16.0f;
            if (fy > cy + ch - 18.0f) break;
        }
    } else {
        float sy = cy + 12.0f;
        append_bitmap_text_tris(out_verts, cx + 10.0f, sy, 1.5f, text_white,
                                broker_.storage_permission_granted() ? "Storage Access: GRANTED" : "Storage Access: SCOPED FALLBACK");
        sy += 22.0f;
        append_bitmap_text_tris(out_verts, cx + 10.0f, sy, 1.5f, auto_exec_enabled_ ? accent_green : text_muted,
                                auto_exec_enabled_ ? "AutoExec: ON" : "AutoExec: OFF");
        sy += 22.0f;
        append_bitmap_text_tris(out_verts, cx + 10.0f, sy, 1.5f, drawing_esp_enabled_ ? accent_green : text_muted,
                                drawing_esp_enabled_ ? "Drawing/ESP Pass: ON" : "Drawing/ESP Pass: OFF");
        sy += 24.0f;
        append_bitmap_text_tris(out_verts, cx + 10.0f, sy, 1.35f, live_hooks_verified ? accent_green : accent_amber,
                                live_hooks_verified ? "Offsets 2.749.1427: VERIFIED" : "Offsets 2.749.1427: lua_pcall/ExtraSpace GATED");
        static constexpr const char* kSBtns[3] = {"Allow Files", "Toggle Auto", "Toggle ESP"};
        for (int b = 0; b < 3; ++b) {
            Rect br = action_button_rect(b);
            append_filled_rect_tris(out_verts, br.x, br.y, br.w, br.h, accent_cyan);
            append_bitmap_text_tris(out_verts, br.x + 6.0f, br.y + 11.0f, 1.4f, bg_dark, kSBtns[b]);
        }
    }
}

}  // namespace ephs::ui
