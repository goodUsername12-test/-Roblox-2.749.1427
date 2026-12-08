#pragma once

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace ephs::drawing {

enum class PrimitiveType {
    Line = 0,
    Text = 1,
    Circle = 2,
    Square = 3,
    Quad = 4,
    Triangle = 5,
    Image = 6,
};

struct Color4 {
    float r = 1.0f;
    float g = 1.0f;
    float b = 1.0f;
    float a = 1.0f;
};

struct Vec2 {
    float x = 0.0f;
    float y = 0.0f;
};

struct DrawingObject {
    std::uint64_t id = 0;
    PrimitiveType type = PrimitiveType::Square;
    bool visible = true;
    int z_index = 1;
    Color4 color{1.0f, 1.0f, 1.0f, 1.0f};
    float thickness = 1.5f;
    bool filled = false;
    int num_sides = 24;
    float radius = 16.0f;
    float text_size = 14.0f;
    bool center_text = false;
    bool outline = false;
    Color4 outline_color{0.0f, 0.0f, 0.0f, 1.0f};

    Vec2 from{};
    Vec2 to{};
    Vec2 position{};
    Vec2 size{};
    Vec2 point_a{};
    Vec2 point_b{};
    Vec2 point_c{};
    Vec2 point_d{};
    std::string text;
};

struct DrawTextCmd {
    float x = 0.0f;
    float y = 0.0f;
    float scale = 1.0f;
    Color4 color;
    std::string text;
};

class DrawingRegistry {
public:
    std::uint64_t create(PrimitiveType type);
    bool exists(std::uint64_t id) const;
    bool update(std::uint64_t id, const DrawingObject& updated);
    bool get(std::uint64_t id, DrawingObject& out) const;
    bool remove(std::uint64_t id);
    void clear_all();
    size_t count() const;
    std::vector<DrawingObject> snapshot_sorted() const;

private:
    mutable std::mutex mu_;
    std::uint64_t next_id_ = 1;
    std::vector<DrawingObject> objects_;
};

bool validate_finite_vec2(Vec2 v) noexcept;
DrawingObject sanitize_drawing_object(DrawingObject obj) noexcept;

struct Vertex2D {
    float x, y;
    float r, g, b, a;
};

void append_filled_rect_tris(std::vector<Vertex2D>& verts, float x, float y, float w, float h, Color4 c);
void append_stroked_rect_tris(std::vector<Vertex2D>& verts, float x, float y, float w, float h, float thickness, Color4 c);
void append_line_tris(std::vector<Vertex2D>& verts, float x1, float y1, float x2, float y2, float thickness, Color4 c);
void append_circle_tris(std::vector<Vertex2D>& verts, float cx, float cy, float radius, int sides, bool filled, float thickness, Color4 c);
void append_triangle_tris(std::vector<Vertex2D>& verts, Vec2 a, Vec2 b, Vec2 c_pt, bool filled, float thickness, Color4 c);
void append_quad_tris(std::vector<Vertex2D>& verts, Vec2 a, Vec2 b, Vec2 c_pt, Vec2 d, bool filled, float thickness, Color4 c);

void apply_vk_pretransform_pixels(std::vector<Vertex2D>& verts, float fb_w, float fb_h, int pretransform_deg) noexcept;
int map_roblox_input_state_to_android_action(int rbx_event_type) noexcept;
void scale_roblox_input_coords(float in_x, float in_y, int view_w, int view_h, float vp_w, float vp_h, float& out_x, float& out_y) noexcept;

}  // namespace ephs::drawing
