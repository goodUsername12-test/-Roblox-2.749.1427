#include "ephs/drawing_renderer.hpp"

#include <algorithm>
#include <cmath>

namespace ephs::drawing {

bool validate_finite_vec2(Vec2 v) noexcept {
    return std::isfinite(v.x) && std::isfinite(v.y) &&
           std::abs(v.x) < 100000.0f && std::abs(v.y) < 100000.0f;
}

DrawingObject sanitize_drawing_object(DrawingObject obj) noexcept {
    obj.thickness = std::clamp(std::isfinite(obj.thickness) ? obj.thickness : 1.0f, 0.5f, 32.0f);
    obj.num_sides = std::clamp(obj.num_sides, 3, 128);
    obj.radius = std::clamp(std::isfinite(obj.radius) ? obj.radius : 1.0f, 0.5f, 4096.0f);
    obj.text_size = std::clamp(std::isfinite(obj.text_size) ? obj.text_size : 14.0f, 6.0f, 96.0f);
    obj.color.r = std::clamp(obj.color.r, 0.0f, 1.0f);
    obj.color.g = std::clamp(obj.color.g, 0.0f, 1.0f);
    obj.color.b = std::clamp(obj.color.b, 0.0f, 1.0f);
    obj.color.a = std::clamp(obj.color.a, 0.0f, 1.0f);
    obj.outline_color.r = std::clamp(obj.outline_color.r, 0.0f, 1.0f);
    obj.outline_color.g = std::clamp(obj.outline_color.g, 0.0f, 1.0f);
    obj.outline_color.b = std::clamp(obj.outline_color.b, 0.0f, 1.0f);
    obj.outline_color.a = std::clamp(obj.outline_color.a, 0.0f, 1.0f);
    return obj;
}

std::uint64_t DrawingRegistry::create(PrimitiveType type) {
    std::lock_guard<std::mutex> lk(mu_);
    DrawingObject obj;
    obj.id = next_id_++;
    obj.type = type;
    objects_.push_back(std::move(obj));
    return objects_.back().id;
}

bool DrawingRegistry::exists(std::uint64_t id) const {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& o : objects_) {
        if (o.id == id) return true;
    }
    return false;
}

bool DrawingRegistry::update(std::uint64_t id, const DrawingObject& updated) {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& o : objects_) {
        if (o.id == id) {
            DrawingObject clean = sanitize_drawing_object(updated);
            clean.id = id;
            o = std::move(clean);
            return true;
        }
    }
    return false;
}

bool DrawingRegistry::get(std::uint64_t id, DrawingObject& out) const {
    std::lock_guard<std::mutex> lk(mu_);
    for (const auto& o : objects_) {
        if (o.id == id) {
            out = o;
            return true;
        }
    }
    return false;
}

bool DrawingRegistry::remove(std::uint64_t id) {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = std::remove_if(objects_.begin(), objects_.end(),
                             [id](const DrawingObject& o) { return o.id == id; });
    if (it == objects_.end()) return false;
    objects_.erase(it, objects_.end());
    return true;
}

void DrawingRegistry::clear_all() {
    std::lock_guard<std::mutex> lk(mu_);
    objects_.clear();
}

size_t DrawingRegistry::count() const {
    std::lock_guard<std::mutex> lk(mu_);
    return objects_.size();
}

std::vector<DrawingObject> DrawingRegistry::snapshot_sorted() const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<DrawingObject> out;
    out.reserve(objects_.size());
    for (const auto& o : objects_) {
        if (o.visible) out.push_back(o);
    }
    std::stable_sort(out.begin(), out.end(),
                     [](const DrawingObject& a, const DrawingObject& b) { return a.z_index < b.z_index; });
    return out;
}

void append_filled_rect_tris(std::vector<Vertex2D>& verts, float x, float y, float w, float h, Color4 c) {
    if (w <= 0.0f || h <= 0.0f || c.a <= 0.0f) return;
    const float x2 = x + w;
    const float y2 = y + h;
    verts.push_back({x,  y,  c.r, c.g, c.b, c.a});
    verts.push_back({x2, y,  c.r, c.g, c.b, c.a});
    verts.push_back({x2, y2, c.r, c.g, c.b, c.a});
    verts.push_back({x,  y,  c.r, c.g, c.b, c.a});
    verts.push_back({x2, y2, c.r, c.g, c.b, c.a});
    verts.push_back({x,  y2, c.r, c.g, c.b, c.a});
}

void append_stroked_rect_tris(std::vector<Vertex2D>& verts, float x, float y, float w, float h, float thickness, Color4 c) {
    if (w <= 0.0f || h <= 0.0f) return;
    const float t = std::max(0.5f, thickness);
    append_filled_rect_tris(verts, x, y, w, t, c);
    append_filled_rect_tris(verts, x, y + h - t, w, t, c);
    append_filled_rect_tris(verts, x, y, t, h, c);
    append_filled_rect_tris(verts, x + w - t, y, t, h, c);
}

void append_line_tris(std::vector<Vertex2D>& verts, float x1, float y1, float x2, float y2, float thickness, Color4 c) {
    const float dx = x2 - x1;
    const float dy = y2 - y1;
    const float len = std::sqrt(dx * dx + dy * dy);
    if (len < 0.001f || c.a <= 0.0f) return;
    const float half_t = std::max(0.5f, thickness) * 0.5f;
    const float nx = (-dy / len) * half_t;
    const float ny = (dx / len) * half_t;

    verts.push_back({x1 + nx, y1 + ny, c.r, c.g, c.b, c.a});
    verts.push_back({x2 + nx, y2 + ny, c.r, c.g, c.b, c.a});
    verts.push_back({x2 - nx, y2 - ny, c.r, c.g, c.b, c.a});
    verts.push_back({x1 + nx, y1 + ny, c.r, c.g, c.b, c.a});
    verts.push_back({x2 - nx, y2 - ny, c.r, c.g, c.b, c.a});
    verts.push_back({x1 - nx, y1 - ny, c.r, c.g, c.b, c.a});
}

void append_circle_tris(std::vector<Vertex2D>& verts, float cx, float cy, float radius, int sides, bool filled, float thickness, Color4 c) {
    if (c.a <= 0.0f) return;
    const int segs = std::clamp(sides, 6, 128);
    constexpr float kTwoPi = 6.2831853071795864769f;
    for (int i = 0; i < segs; ++i) {
        const float a0 = kTwoPi * static_cast<float>(i) / static_cast<float>(segs);
        const float a1 = kTwoPi * static_cast<float>(i + 1) / static_cast<float>(segs);
        const float x0 = cx + std::cos(a0) * radius;
        const float y0 = cy + std::sin(a0) * radius;
        const float x1 = cx + std::cos(a1) * radius;
        const float y1 = cy + std::sin(a1) * radius;
        if (filled) {
            verts.push_back({cx, cy, c.r, c.g, c.b, c.a});
            verts.push_back({x0, y0, c.r, c.g, c.b, c.a});
            verts.push_back({x1, y1, c.r, c.g, c.b, c.a});
        } else {
            append_line_tris(verts, x0, y0, x1, y1, thickness, c);
        }
    }
}

void append_triangle_tris(std::vector<Vertex2D>& verts, Vec2 a, Vec2 b, Vec2 c_pt, bool filled, float thickness, Color4 c) {
    if (c.a <= 0.0f) return;
    if (!validate_finite_vec2(a) || !validate_finite_vec2(b) || !validate_finite_vec2(c_pt)) return;
    if (filled) {
        verts.push_back({a.x, a.y, c.r, c.g, c.b, c.a});
        verts.push_back({b.x, b.y, c.r, c.g, c.b, c.a});
        verts.push_back({c_pt.x, c_pt.y, c.r, c.g, c.b, c.a});
    } else {
        append_line_tris(verts, a.x, a.y, b.x, b.y, thickness, c);
        append_line_tris(verts, b.x, b.y, c_pt.x, c_pt.y, thickness, c);
        append_line_tris(verts, c_pt.x, c_pt.y, a.x, a.y, thickness, c);
    }
}

void append_quad_tris(std::vector<Vertex2D>& verts, Vec2 a, Vec2 b, Vec2 c_pt, Vec2 d, bool filled, float thickness, Color4 c) {
    if (c.a <= 0.0f) return;
    if (!validate_finite_vec2(a) || !validate_finite_vec2(b) || !validate_finite_vec2(c_pt) || !validate_finite_vec2(d)) return;
    if (filled) {
        verts.push_back({a.x, a.y, c.r, c.g, c.b, c.a});
        verts.push_back({b.x, b.y, c.r, c.g, c.b, c.a});
        verts.push_back({c_pt.x, c_pt.y, c.r, c.g, c.b, c.a});
        verts.push_back({a.x, a.y, c.r, c.g, c.b, c.a});
        verts.push_back({c_pt.x, c_pt.y, c.r, c.g, c.b, c.a});
        verts.push_back({d.x, d.y, c.r, c.g, c.b, c.a});
    } else {
        append_line_tris(verts, a.x, a.y, b.x, b.y, thickness, c);
        append_line_tris(verts, b.x, b.y, c_pt.x, c_pt.y, thickness, c);
        append_line_tris(verts, c_pt.x, c_pt.y, d.x, d.y, thickness, c);
        append_line_tris(verts, d.x, d.y, a.x, a.y, thickness, c);
    }
}

void apply_vk_pretransform_pixels(std::vector<Vertex2D>& verts, float fb_w, float fb_h, int pretransform_deg) noexcept {
    if (pretransform_deg == 0 || fb_w <= 0.0f || fb_h <= 0.0f) return;
    for (auto& v : verts) {
        const float x = v.x;
        const float y = v.y;
        if (pretransform_deg == 90) {
            v.x = fb_w - y;
            v.y = x;
        } else if (pretransform_deg == 180) {
            v.x = fb_w - x;
            v.y = fb_h - y;
        } else if (pretransform_deg == 270) {
            v.x = y;
            v.y = fb_h - x;
        }
    }
}

int map_roblox_input_state_to_android_action(int rbx_event_type) noexcept {
    // Verified from classes2.dex Lpk/f;: 0 = DOWN, 1 = MOVE, 2 = UP/CANCEL
    if (rbx_event_type == 0) return 0; // ACTION_DOWN
    if (rbx_event_type == 1) return 2; // ACTION_MOVE
    if (rbx_event_type == 2) return 1; // ACTION_UP
    if (rbx_event_type == 3) return 3; // ACTION_CANCEL
    return -1;
}

void scale_roblox_input_coords(float in_x, float in_y, int view_w, int view_h,
                               float vp_w, float vp_h, float& out_x, float& out_y) noexcept {
    if (!std::isfinite(in_x) || !std::isfinite(in_y)) {
        out_x = 0.0f;
        out_y = 0.0f;
        return;
    }
    if (view_w > 0 && view_h > 0 && vp_w > 0.0f && vp_h > 0.0f) {
        out_x = in_x * (vp_w / static_cast<float>(view_w));
        out_y = in_y * (vp_h / static_cast<float>(view_h));
    } else {
        out_x = in_x;
        out_y = in_y;
    }
}

}  // namespace ephs::drawing
