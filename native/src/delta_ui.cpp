#include "ephs/delta_ui.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <sstream>

namespace ephs::ui {

namespace {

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
constexpr int kActionCancel = 3;
constexpr int kActionPointerDown = 5;
constexpr int kActionPointerUp = 6;

int normalize_motion_action(int raw_action) noexcept {
    int masked = raw_action & 0xFF;
    if (masked == kActionPointerDown) return kActionDown;
    if (masked == kActionPointerUp) return kActionUp;
    return masked;
}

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

namespace {

constexpr const char* kPresetUncTest = R"EPHS(-- EPHS Comprehensive Real UNC Self-Test Suite
local pass, total = 0, 0
local lines, failed_list = {}, {}
local function t(name, fn)
    total += 1
    local ok, err = pcall(fn)
    if ok then
        pass += 1
        local msg = "[PASS] " .. name
        table.insert(lines, msg)
        print(msg)
    else
        local msg = "[FAIL] " .. name .. ": " .. tostring(err)
        table.insert(lines, msg)
        table.insert(failed_list, name .. "(" .. tostring(err) .. ")")
        warn(msg)
    end
end
t("identifyexecutor", function() local n, v = identifyexecutor(); assert(n == "EPHS" and type(v) == "string", "bad name/ver") end)
t("getexecutorname", function() assert(getexecutorname() == "EPHS", "bad executor name") end)
t("checkcaller", function() assert(checkcaller() == true, "checkcaller false") end)
t("getgenv_isolation", function() getgenv().__ephs_probe = 42; assert(getgenv().__ephs_probe == 42 and getrenv().__ephs_probe == nil and (_G == nil or _G.__ephs_probe == nil), "genv leaked") end)
t("getrenv", function() assert(type(getrenv()) == "table" and getrenv().identifyexecutor == nil, "renv invalid") end)
t("getreg", function() assert(type(getreg()) == "table", "getreg=" .. type(getreg())) end)
t("getthread", function() assert(getthread() == coroutine.running(), "thread mismatch") end)
t("threadidentity", function()
    local id = getthreadidentity()
    assert(type(id) == "number" and id >= 2, "id=" .. tostring(id))
    setthreadidentity(8)
    assert(getthreadidentity() == 8, "id_after=" .. tostring(getthreadidentity()))
end)
t("loadstring", function()
    local fn = assert(loadstring("return 2 + 3"), "loadstring failed")
    assert(fn() == 5, "fn() != 5")
    local bad, err = loadstring("local x = (")
    assert(bad == nil and type(err) == "string", "syntax err missing")
end)
t("newcclosure", function()
    local lf = function(x) return x + 1 end
    local cf = newcclosure(lf)
    assert(islclosure(lf) and not iscclosure(lf), "lf flags")
    assert(iscclosure(cf) and not islclosure(cf), "cf flags")
    assert(isexecutorclosure(lf) and isexecutorclosure(cf) and checkclosure(cf) and isourclosure(cf), "isexec failed")
    local direct = cf(41)
    assert(direct == 42, "cf(41)=" .. tostring(direct))
    local ok1, r1 = pcall(cf, 41)
    assert(ok1 and r1 == 42, "pcall(cf)=" .. tostring(ok1) .. "," .. tostring(r1))
    local cf_err = newcclosure(function() error("probe_err") end)
    local ok2, err2 = pcall(cf_err)
    assert(not ok2 and tostring(err2):find("probe_err") ~= nil, "err=" .. tostring(ok2) .. "," .. tostring(err2))
end)
t("clonefunction", function()
    local f = function(a) return a * 3 end
    local cf = clonefunction(f)
    assert(cf ~= f and cf(4) == 12, "clone LClosure")
    local nc = newcclosure(f)
    local nc2 = clonefunction(nc)
    assert(nc2 ~= nc and iscclosure(nc2) and nc2(5) == 15, "clone CClosure=" .. tostring(nc2(5)))
end)
t("hookfunction", function()
    local target = function(x) return x + 10 end
    local orig
    orig = hookfunction(target, function(x) return orig(x) + 1 end)
    assert(isfunctionhooked(target) == true, "not hooked")
    assert(target(5) == 16, "hooked call")
    restorefunction(target)
    assert(isfunctionhooked(target) == false, "not restored")
    assert(target(5) == 15, "restored call")
end)
t("metatables_raw", function()
    local tb = setmetatable({}, { __metatable = "locked", __index = function() return 99 end })
    local mt = getrawmetatable(tb)
    assert(type(mt) == "table" and mt.__index() == 99, "table raw mt")
    local tb2 = {}
    setrawmetatable(tb2, { __index = function() return 77 end })
    assert(tb2.anything == 77, "setrawmetatable table")
    local gmt = getrawmetatable(game)
    assert(type(gmt) == "table" and type(gmt.__namecall) == "function", "game mt=" .. type(gmt))
    setreadonly(tb, true); assert(isreadonly(tb) == true, "ro true")
    make_writeable(tb); assert(isreadonly(tb) == false, "ro false")
    make_readonly(tb); assert(isreadonly(tb) == true, "ro true2")
end)
t("hookmetamethod_namecall", function()
    local old
    local hit = false
    local obj = newproxy(true)
    local omt = getmetatable(obj)
    omt.__metatable = "locked"
    omt.__namecall = function(self, v) return getnamecallmethod(), v end
    old = hookmetamethod(obj, "__namecall", function(self, v)
        if getnamecallmethod() == "Probe" then
            hit = true
            return "hooked", v
        end
        return old(self, v)
    end)
    local r1, r2 = obj:Probe(123)
    assert(hit and r1 == "hooked" and r2 == 123, "hit=" .. tostring(hit) .. " r1=" .. tostring(r1))
end)
t("cloneref", function()
    local c1 = cloneref(game)
    assert(c1 ~= game and compareinstances(c1, game) == true and typeof(c1) == "Instance", "cloneref")
end)
t("gethui", function() assert(gethui() ~= nil, "gethui nil") end)
t("filesystem_full", function()
    makefolder("ephs_unc")
    assert(isfolder("ephs_unc"), "isfolder failed")
    writefile("ephs_unc/a.txt", "hi")
    appendfile("ephs_unc/a.txt", "!")
    assert(isfile("ephs_unc/a.txt") and readfile("ephs_unc/a.txt") == "hi!", "read=" .. tostring(readfile("ephs_unc/a.txt")))
    assert(#listfiles("ephs_unc") >= 1, "listfiles=" .. tostring(#listfiles("ephs_unc")))
    writefile("ephs_unc/mod.lua", "return 1234")
    local lf = assert(loadfile("ephs_unc/mod.lua"), "loadfile nil")
    assert(lf() == 1234, "loadfile() != 1234")
    assert(dofile("ephs_unc/mod.lua") == 1234, "dofile != 1234")
    local asset = getcustomasset("ephs_unc/a.txt")
    assert(type(asset) == "string" and #asset > 0, "getcustomasset")
    delfile("ephs_unc/mod.lua")
    delfile("ephs_unc/a.txt")
    delfolder("ephs_unc")
end)
t("crypt_full", function()
    assert(base64_decode(base64_encode("EPHS")) == "EPHS", "b64")
    assert(crypt.base64.decode(crypt.base64.encode("ABC")) == "ABC", "crypt.b64")
    assert(base64.decode(base64.encode("XYZ")) == "XYZ", "base64.tbl")
    assert(crypt.hash("abc", "sha256") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "sha256")
    assert(crypt.hash("abc", "md5") == "900150983cd24fb0d6963f7d28e17f72", "md5")
    assert(crypt.hash("abc", "sha1") == "a9993e364706816aba3e25717850c26c9cd0d89d", "sha1")
    assert(#crypt.hash("abc", "sha384") == 96, "sha384")
    assert(#crypt.hash("abc", "sha512") == 128, "sha512")
    local enc = crypt.encrypt("secret", "k1")
    assert(crypt.decrypt(enc, "k1") == "secret", "encrypt/decrypt")
    assert(#crypt.generatebytes(16) == 16, "genbytes")
    assert(type(crypt.generatekey()) == "string", "genkey")
end)
t("lz4", function()
    local src = string.rep("EPHS_LZ4_TEST_", 20)
    local cmp = lz4compress(src)
    assert(lz4decompress(cmp, #src) == src, "lz4")
end)
t("drawing_full", function()
    local sq = Drawing.new("Square")
    sq.Size = Vector2.new(20, 20)
    sq.Position = Vector2.new(10, 10)
    sq.Color = Color3.fromRGB(0, 255, 0)
    sq.Visible = false
    assert(isrenderobj(sq) == true, "isrenderobj")
    assert(getrenderproperty(sq, "Visible") == false, "getrenderproperty")
    setrenderproperty(sq, "Visible", true)
    assert(getrenderproperty(sq, "Visible") == true, "setrenderproperty")
    sq:Remove()
    cleardrawcache()
end)
t("debug_lib", function()
    local upv = 99
    local function sample(a)
        local tag = "ephs_const"
        return tag, function() return upv + (a or 0) end
    end
    local info = debug.getinfo(sample)
    assert(type(info) == "table" and info.what == "Lua", "getinfo")
    local cs = debug.getconstants(sample)
    assert(type(cs) == "table", "getconstants")
    local found_idx
    for i, v in pairs(cs) do
        if v == "ephs_const" then found_idx = i break end
    end
    assert(found_idx ~= nil and debug.getconstant(sample, found_idx) == "ephs_const", "getconstant idx=" .. tostring(found_idx))
    debug.setconstant(sample, found_idx, "ephs_patched")
    assert(sample(1) == "ephs_patched", "setconstant")
    debug.setconstant(sample, found_idx, "ephs_const")
    local ps = debug.getprotos(sample)
    assert(type(ps) == "table" and #ps >= 1, "getprotos")
    assert(type(debug.getproto(sample, 1)) == "function", "getproto")
    assert(type(debug.getproto(sample, 1, true)) == "table", "getproto act")
    local _, inner = sample(1)
    assert(type(debug.getupvalues(inner)) == "table", "getupvalues")
end)
t("instances_env", function()
    assert(#getinstances() > 0, "getinstances")
    assert(type(getscripts()) == "table", "getscripts")
    assert(type(getrunningscripts()) == "table", "getrunningscripts")
    assert(type(getloadedmodules()) == "table", "getloadedmodules")
    assert(type(getnilinstances()) == "table", "getnilinstances")
    assert(type(getsenv(game)) == "table", "getsenv")
    assert(type(getmenv(game)) == "table", "getmenv")
    assert(type(getconnections) == "function" and type(firesignal) == "function", "signals")
    assert(type(fireclickdetector) == "function" and type(fireproximityprompt) == "function" and type(firetouchinterest) == "function", "fires")
    assert(type(gethiddenproperty) == "function" and type(sethiddenproperty) == "function" and type(setsimulationradius) == "function", "hidden")
end)
t("script_helpers", function()
    assert(type(getscriptbytecode) == "function" and type(getscripthash) == "function" and type(getscriptclosure) == "function" and type(getcallingscript) == "function", "script helpers")
end)
t("cache", function()
    local f = Instance.new("Folder")
    assert(cache.iscached(f) == true, "iscached1")
    cache.invalidate(f)
    assert(cache.iscached(f) == false, "iscached2")
end)
t("signals_and_string_mt", function()
    local smt = getrawmetatable("")
    assert(type(smt) == "table" and type(smt.__index) == "table", "string mt=" .. type(smt))
    local hits = 0
    local conn = game.Changed:Connect(function(prop) if prop == "EphsProbe" then hits += 1 end end)
    local conns = getconnections(game.Changed)
    assert(type(conns) == "table" and #conns >= 1, "conns=" .. tostring(#conns))
    firesignal(game.Changed, "EphsProbe")
    task.wait(0.05)
    assert(hits >= 1, "firesignal hits=" .. tostring(hits))
    conn:Disconnect()
end)

t("fps_clipboard_misc", function()
    setfpscap(60)
    assert(type(getfpscap()) == "number", "getfpscap")
    assert(type(setclipboard) == "function" and type(getclipboard) == "function", "clipboard")
    assert(type(queue_on_teleport) == "function", "queue_on_teleport")
    assert(type(request) == "function" and type(http_request) == "function" and type(http.request) == "function", "request")
    assert(type(WebSocket) == "table" and type(WebSocket.connect) == "function", "WebSocket")
end)
local summary = string.format("UNC Summary: %d / %d passed", pass, total)
table.insert(lines, summary)
pcall(writefile, "unc_selftest_result.txt", table.concat(lines, "\n"))
if #failed_list > 0 then
    warn("FAILED: " .. table.concat(failed_list, " | "))
end
print(summary)
)EPHS";

constexpr const char* kPresetTabletBoost = R"EPHS(-- EPHS Tablet Optimizer (PowerVR Rogue GE8320)
local changed = 0
pcall(function()
    settings().Rendering.QualityLevel = Enum.QualityLevel.Level01
    changed += 1
end)
local Lighting = cloneref(game:GetService("Lighting"))
pcall(function()
    Lighting.GlobalShadows = false
    Lighting.FogEnd = 9e9
    Lighting.ShadowSoftness = 0
    changed += 1
end)
for _, v in ipairs(Lighting:GetChildren()) do
    if v:IsA("PostEffect") then
        pcall(function() v.Enabled = false; changed += 1 end)
    end
end
local Terrain = workspace:FindFirstChildOfClass("Terrain")
if Terrain then
    pcall(function()
        Terrain.WaterWaveSize = 0
        Terrain.WaterWaveSpeed = 0
        Terrain.WaterReflectance = 0
        Terrain.WaterTransparency = 0
        changed += 1
    end)
end
local scanned = 0
for _, obj in ipairs(workspace:GetDescendants()) do
    scanned += 1
    if obj:IsA("BasePart") then
        pcall(function()
            if obj.CastShadow then obj.CastShadow = false; changed += 1 end
        end)
    elseif obj:IsA("ParticleEmitter") or obj:IsA("Trail") or obj:IsA("Smoke") or obj:IsA("Fire") or obj:IsA("Sparkles") then
        pcall(function()
            if obj.Enabled then obj.Enabled = false; changed += 1 end
        end)
    end
    if scanned % 800 == 0 then task.wait() end
end
if setfpscap then pcall(setfpscap, 60) end
print("[EPHS Optimizer] Applied PowerVR tablet boost, tuned objects:", changed)
)EPHS";

constexpr const char* kPresetEspDemo = R"EPHS(-- Clean UNC Drawing Test
cleardrawcache()
local box = Drawing.new("Square")
box.Position = Vector2.new(80, 220)
box.Size = Vector2.new(120, 80)
box.Color = Color3.fromRGB(46, 200, 245)
box.Thickness = 2
box.Filled = false
box.Visible = true
print("Drawing square active, isrenderobj =", isrenderobj(box))
)EPHS";

constexpr const char* kPresetGameInfo = R"EPHS(-- Experience & Runtime Info
local Players = cloneref(game:GetService("Players"))
local lp = Players.LocalPlayer
print("Executor:", identifyexecutor(), "Identity:", getthreadidentity())
print("PlaceId:", game.PlaceId, "GameId:", game.GameId, "Players:", #Players:GetPlayers())
if lp then print("LocalPlayer:", lp.Name, lp.UserId) end
)EPHS";

}  // namespace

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
        kPresetEspDemo
    });
}

float DeltaOverlayController::ui_scale_locked() const noexcept {
    const float m = std::min(vw_, vh_);
    return std::clamp(m / 600.0f, 1.0f, 2.4f);
}

float DeltaOverlayController::ui_scale() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return ui_scale_locked();
}

void DeltaOverlayController::set_viewport(float width, float height) noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    if (width > 100.0f) vw_ = width;
    if (height > 100.0f) vh_ = height;
    const Rect p = floating_pill_rect_locked();
    pill_x_ = std::clamp(pill_x_, 8.0f, std::max(8.0f, vw_ - p.w - 8.0f));
    pill_y_ = std::clamp(pill_y_, 8.0f, std::max(8.0f, vh_ - p.h - 8.0f));
}

void DeltaOverlayController::set_device_summary(std::string summary) {
    std::lock_guard<std::mutex> lk(mu_);
    device_summary_ = std::move(summary);
}

std::string DeltaOverlayController::device_summary() const {
    std::lock_guard<std::mutex> lk(mu_);
    return device_summary_;
}

void DeltaOverlayController::set_editor_text(std::string text) {
    std::lock_guard<std::mutex> lk(mu_);
    if (script_tabs_.empty()) script_tabs_.push_back({"Main.luau", ""});
    script_tabs_[static_cast<size_t>(active_script_idx_)].text = std::move(text);
    ++editor_revision_;
}

void DeltaOverlayController::sync_editor_text_from_host(std::string text) {
    std::lock_guard<std::mutex> lk(mu_);
    if (script_tabs_.empty()) script_tabs_.push_back({"Main.luau", ""});
    script_tabs_[static_cast<size_t>(active_script_idx_)].text = std::move(text);
}

std::string DeltaOverlayController::editor_text() const {
    std::lock_guard<std::mutex> lk(mu_);
    if (script_tabs_.empty()) return "";
    return script_tabs_[static_cast<size_t>(active_script_idx_)].text;
}

std::uint64_t DeltaOverlayController::editor_revision() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return editor_revision_;
}

bool DeltaOverlayController::is_editor_focused() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return editor_focused_;
}

void DeltaOverlayController::set_editor_focused(bool v) noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    editor_focused_ = v;
}

bool DeltaOverlayController::consume_focus_request() noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    const bool r = editor_focus_requested_;
    editor_focus_requested_ = false;
    return r;
}

void DeltaOverlayController::add_script_tab(std::string title, std::string content) {
    std::lock_guard<std::mutex> lk(mu_);
    if (script_tabs_.size() >= 6) return;
    script_tabs_.push_back({std::move(title), std::move(content)});
    active_script_idx_ = static_cast<int>(script_tabs_.size() - 1);
    ++editor_revision_;
}

int DeltaOverlayController::script_tab_count() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return static_cast<int>(script_tabs_.size());
}

void DeltaOverlayController::select_script_tab(int idx) noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    if (idx >= 0 && idx < static_cast<int>(script_tabs_.size())) {
        if (active_script_idx_ != idx) {
            active_script_idx_ = idx;
            ++editor_revision_;
        }
    }
}

Rect DeltaOverlayController::floating_pill_rect_locked() const noexcept {
    const float s = ui_scale_locked();
    return {pill_x_, pill_y_, 76.0f * s, 36.0f * s};
}

Rect DeltaOverlayController::floating_pill_rect() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return floating_pill_rect_locked();
}

Rect DeltaOverlayController::window_rect_locked() const noexcept {
    const float s = ui_scale_locked();
    const float w = std::min(vw_ - 24.0f, 740.0f * s);
    const float h = std::min(vh_ - 24.0f, 440.0f * s);
    return {(vw_ - w) * 0.5f, (vh_ - h) * 0.5f, w, h};
}

Rect DeltaOverlayController::window_rect() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return window_rect_locked();
}

Rect DeltaOverlayController::tab_rect_locked(int idx) const noexcept {
    const float s = ui_scale_locked();
    const Rect win = window_rect_locked();
    const float side_w = 138.0f * s;
    return {win.x + 10.0f * s, win.y + (52.0f + static_cast<float>(idx) * 44.0f) * s, side_w - 20.0f * s, 36.0f * s};
}

Rect DeltaOverlayController::tab_rect(int idx) const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return tab_rect_locked(idx);
}

Rect DeltaOverlayController::script_tab_rect_locked(int idx) const noexcept {
    const float s = ui_scale_locked();
    const Rect win = window_rect_locked();
    const float cx = win.x + 148.0f * s;
    const float cy = win.y + 52.0f * s;
    return {cx + static_cast<float>(idx) * 98.0f * s, cy, 92.0f * s, 26.0f * s};
}

Rect DeltaOverlayController::script_tab_rect(int idx) const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return script_tab_rect_locked(idx);
}

Rect DeltaOverlayController::action_button_rect_locked(int idx) const noexcept {
    const float s = ui_scale_locked();
    const Rect win = window_rect_locked();
    const float btn_w = 104.0f * s;
    const float btn_h = 34.0f * s;
    const float y = win.y + win.h - 46.0f * s;
    if (idx == 3) {
        return {win.x + win.w - 44.0f * s, win.y + 7.0f * s, 34.0f * s, 28.0f * s};
    }
    if (idx == 4) {
        return {win.x + 148.0f * s + 3.0f * (btn_w + 10.0f * s), y, btn_w, btn_h};
    }
    return {win.x + 148.0f * s + static_cast<float>(idx) * (btn_w + 10.0f * s), y, btn_w, btn_h};
}

Rect DeltaOverlayController::action_button_rect(int idx) const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return action_button_rect_locked(idx);
}

Rect DeltaOverlayController::hub_item_rect_locked(int idx) const noexcept {
    const float s = ui_scale_locked();
    const Rect win = window_rect_locked();
    const float cx = win.x + 148.0f * s;
    const float cy = win.y + 56.0f * s;
    const float cw = win.w - 162.0f * s;
    return {cx + 10.0f * s, cy + static_cast<float>(idx) * 52.0f * s, cw - 20.0f * s, 42.0f * s};
}

Rect DeltaOverlayController::hub_item_rect(int idx) const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return hub_item_rect_locked(idx);
}

Rect DeltaOverlayController::editor_rect_locked() const noexcept {
    const float s = ui_scale_locked();
    const Rect win = window_rect_locked();
    const float cx = win.x + 148.0f * s;
    const float cy = win.y + 52.0f * s;
    const float cw = win.w - 160.0f * s;
    const float ch = win.h - 108.0f * s;
    return {cx, cy + 30.0f * s, cw, std::max(24.0f, ch - 30.0f * s)};
}

Rect DeltaOverlayController::editor_rect() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return editor_rect_locked();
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

void DeltaOverlayController::trigger_paste() {
    if (!clip_cb_) {
        broker_.log("WARN", "Clipboard callback unavailable.");
        return;
    }
    std::string pasted = clip_cb_(clip_user_);
    if (pasted.empty()) {
        broker_.log("WARN", "Clipboard is empty.");
        return;
    }
    set_editor_text(pasted);
    broker_.log("INFO", "Pasted " + std::to_string(pasted.size()) + " bytes from clipboard.");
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

void DeltaOverlayController::trigger_hub_preset(int idx) {
    const char* name = nullptr;
    const char* src = nullptr;
    if (idx == 0) { name = "UNC_SelfTest.luau"; src = kPresetUncTest; }
    else if (idx == 1) { name = "Tablet_FPS_Boost.luau"; src = kPresetTabletBoost; }
    else if (idx == 2) { name = "Drawing_Demo.luau"; src = kPresetEspDemo; }
    else if (idx == 3) { name = "Game_Info.luau"; src = kPresetGameInfo; }
    if (!name || !src) return;
    broker_.enqueue_script(name, src, false);
    broker_.log("EXEC", std::string("Running Hub preset: ") + name);
}

bool DeltaOverlayController::on_touch(int raw_action, float x, float y) {
    const int action = normalize_motion_action(raw_action);
    std::unique_lock<std::mutex> lk(mu_);
    const float s = ui_scale_locked();
    if (!expanded_) {
        Rect pill = floating_pill_rect_locked();
        const float pad = 8.0f * s;
        const Rect hit_pill{pill.x - pad, pill.y - pad, pill.w + pad * 2.0f, pill.h + pad * 2.0f};
        if (action == kActionDown && hit_pill.contains(x, y)) {
            dragging_pill_ = true;
            pill_drag_moved_ = false;
            drag_dx_ = x - pill_x_;
            drag_dy_ = y - pill_y_;
            drag_start_x_ = x;
            drag_start_y_ = y;
            return true;
        }
        if (action == kActionMove && dragging_pill_) {
            if (std::abs(x - drag_start_x_) >= 12.0f * s || std::abs(y - drag_start_y_) >= 12.0f * s) {
                pill_drag_moved_ = true;
            }
            pill_x_ = std::clamp(x - drag_dx_, 8.0f, std::max(8.0f, vw_ - pill.w - 8.0f));
            pill_y_ = std::clamp(y - drag_dy_, 8.0f, std::max(8.0f, vh_ - pill.h - 8.0f));
            return true;
        }
        if (action == kActionCancel && dragging_pill_) {
            dragging_pill_ = false;
            pill_drag_moved_ = false;
            return true;
        }
        if (action == kActionUp && dragging_pill_) {
            const bool was_moved = pill_drag_moved_ ||
                                   std::abs(x - drag_start_x_) >= 12.0f * s ||
                                   std::abs(y - drag_start_y_) >= 12.0f * s;
            dragging_pill_ = false;
            pill_drag_moved_ = false;
            if (!was_moved) {
                expanded_ = true;
            }
            return true;
        }
        return false;
    }

    Rect win = window_rect_locked();
    if (!win.contains(x, y)) {
        return false;
    }

    if (action == kActionUp) {
        if (action_button_rect_locked(3).contains(x, y)) {
            expanded_ = false;
            editor_focused_ = false;
            return true;
        }
        for (int i = 0; i < 5; ++i) {
            if (tab_rect_locked(i).contains(x, y)) {
                active_tab_ = static_cast<DeltaTab>(i);
                if (active_tab_ != DeltaTab::Editor) editor_focused_ = false;
                return true;
            }
        }
        if (active_tab_ == DeltaTab::Editor) {
            if (editor_rect_locked().contains(x, y)) {
                editor_focused_ = true;
                editor_focus_requested_ = true;
                return true;
            }
            for (int ti = 0; ti < static_cast<int>(script_tabs_.size()); ++ti) {
                if (script_tab_rect_locked(ti).contains(x, y)) {
                    if (active_script_idx_ != ti) {
                        active_script_idx_ = ti;
                        ++editor_revision_;
                    }
                    return true;
                }
            }
            if (script_tabs_.size() < 6 && script_tab_rect_locked(static_cast<int>(script_tabs_.size())).contains(x, y)) {
                int n = static_cast<int>(script_tabs_.size()) + 1;
                script_tabs_.push_back({"Tab" + std::to_string(n) + ".luau", ""});
                active_script_idx_ = static_cast<int>(script_tabs_.size()) - 1;
                ++editor_revision_;
                return true;
            }
            if (action_button_rect_locked(0).contains(x, y)) {
                lk.unlock();
                trigger_execute();
                return true;
            }
            if (action_button_rect_locked(1).contains(x, y)) {
                lk.unlock();
                trigger_clear();
                return true;
            }
            if (action_button_rect_locked(2).contains(x, y)) {
                lk.unlock();
                trigger_save_active();
                return true;
            }
            if (action_button_rect_locked(4).contains(x, y)) {
                lk.unlock();
                trigger_paste();
                return true;
            }
        } else if (active_tab_ == DeltaTab::Console) {
            if (action_button_rect_locked(0).contains(x, y)) {
                lk.unlock();
                trigger_hub_preset(0);
                return true;
            }
            if (action_button_rect_locked(1).contains(x, y)) {
                lk.unlock();
                broker_.clear_logs();
                return true;
            }
        } else if (active_tab_ == DeltaTab::Scripts) {
            auto files = broker_.fs().list_files("");
            const float cx = win.x + 148.0f * s;
            const float cy = win.y + 52.0f * s;
            const float cw = win.w - 160.0f * s;
            const float ch = win.h - 108.0f * s;
            float fy = cy + 32.0f * s;
            for (const auto& f : files) {
                if (fy + 22.0f * s > cy + ch - 8.0f * s) break;
                Rect row{cx + 10.0f * s, fy - 3.0f * s, cw - 20.0f * s, 24.0f * s};
                if (row.contains(x, y)) {
                    lk.unlock();
                    trigger_load_file(f);
                    std::lock_guard<std::mutex> lk2(mu_);
                    active_tab_ = DeltaTab::Editor;
                    return true;
                }
                fy += 26.0f * s;
            }
        } else if (active_tab_ == DeltaTab::Hub) {
            for (int hi = 0; hi < 4; ++hi) {
                if (hub_item_rect_locked(hi).contains(x, y)) {
                    lk.unlock();
                    trigger_hub_preset(hi);
                    std::lock_guard<std::mutex> lk2(mu_);
                    active_tab_ = DeltaTab::Console;
                    return true;
                }
            }
        } else {
            if (action_button_rect_locked(0).contains(x, y)) {
                lk.unlock();
                trigger_request_storage_permission();
                return true;
            }
            if (action_button_rect_locked(1).contains(x, y)) {
                auto_exec_enabled_ = !auto_exec_enabled_;
                return true;
            }
            if (action_button_rect_locked(2).contains(x, y)) {
                drawing_esp_enabled_ = !drawing_esp_enabled_;
                return true;
            }
            if (action_button_rect_locked(4).contains(x, y)) {
                tablet_optimizer_enabled_ = !tablet_optimizer_enabled_;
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
    const float s = ui_scale_locked();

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
        Rect p = floating_pill_rect_locked();
        append_filled_rect_tris(out_verts, p.x, p.y, p.w, p.h, bg_dark);
        append_stroked_rect_tris(out_verts, p.x, p.y, p.w, p.h, 2.0f * s, accent_cyan);
        append_bitmap_text_tris(out_verts, p.x + 14.0f * s, p.y + 11.0f * s, 2.1f * s, accent_cyan, "EPHS");
        out_texts.push_back({p.x + 14.0f * s, p.y + 11.0f * s, 2.1f * s, accent_cyan, "EPHS"});
        return;
    }

    Rect win = window_rect_locked();
    append_filled_rect_tris(out_verts, win.x, win.y, win.w, win.h, bg_dark);
    append_stroked_rect_tris(out_verts, win.x, win.y, win.w, win.h, 1.5f * s, border);

    append_filled_rect_tris(out_verts, win.x, win.y, win.w, 42.0f * s, bg_side);
    append_bitmap_text_tris(out_verts, win.x + 14.0f * s, win.y + 14.0f * s, 2.0f * s, accent_cyan, "EPHS DELTA-UI v1.0.0");
    out_texts.push_back({win.x + 14.0f * s, win.y + 14.0f * s, 2.0f * s, accent_cyan, "EPHS DELTA-UI v1.0.0"});

    const char* badge = live_hooks_verified ? "VM: READY" : "VM: GATED";
    Color4 badge_col = live_hooks_verified ? accent_green : accent_amber;
    append_bitmap_text_tris(out_verts, win.x + win.w - 180.0f * s, win.y + 15.0f * s, 1.6f * s, badge_col, badge);
    out_texts.push_back({win.x + win.w - 180.0f * s, win.y + 15.0f * s, 1.6f * s, badge_col, badge});

    Rect cls = action_button_rect_locked(3);
    append_filled_rect_tris(out_verts, cls.x, cls.y, cls.w, cls.h, accent_red);
    append_bitmap_text_tris(out_verts, cls.x + 12.0f * s, cls.y + 8.0f * s, 1.8f * s, text_white, "X");

    append_filled_rect_tris(out_verts, win.x, win.y + 42.0f * s, 138.0f * s, win.h - 42.0f * s, bg_side);
    static constexpr const char* kTabNames[5] = {"Editor", "Console", "Scripts", "Hub", "Settings"};
    for (int i = 0; i < 5; ++i) {
        Rect tr = tab_rect_locked(i);
        bool sel = (static_cast<int>(active_tab_) == i);
        append_filled_rect_tris(out_verts, tr.x, tr.y, tr.w, tr.h, sel ? bg_card : bg_side);
        if (sel) append_stroked_rect_tris(out_verts, tr.x, tr.y, tr.w, tr.h, 1.5f * s, accent_cyan);
        append_bitmap_text_tris(out_verts, tr.x + 12.0f * s, tr.y + 12.0f * s, 1.7f * s, sel ? text_white : text_muted, kTabNames[i]);
        out_texts.push_back({tr.x + 12.0f * s, tr.y + 12.0f * s, 1.7f * s, sel ? text_white : text_muted, kTabNames[i]});
    }

    const float cx = win.x + 148.0f * s;
    const float cy = win.y + 52.0f * s;
    const float cw = win.w - 160.0f * s;
    const float ch = win.h - 108.0f * s;

    if (active_tab_ == DeltaTab::Editor) {
        for (int ti = 0; ti < static_cast<int>(script_tabs_.size()); ++ti) {
            Rect sr = script_tab_rect_locked(ti);
            bool sel = (ti == active_script_idx_);
            append_filled_rect_tris(out_verts, sr.x, sr.y, sr.w, sr.h, sel ? bg_card : bg_side);
            append_stroked_rect_tris(out_verts, sr.x, sr.y, sr.w, sr.h, 1.0f * s, sel ? accent_cyan : border);
            std::string lbl = script_tabs_[static_cast<size_t>(ti)].title;
            if (lbl.size() > 10) lbl.resize(10);
            append_bitmap_text_tris(out_verts, sr.x + 6.0f * s, sr.y + 8.0f * s, 1.25f * s, sel ? text_white : text_muted, lbl);
        }
        if (script_tabs_.size() < 6) {
            Rect pr = script_tab_rect_locked(static_cast<int>(script_tabs_.size()));
            append_filled_rect_tris(out_verts, pr.x, pr.y, 28.0f * s, pr.h, bg_side);
            append_stroked_rect_tris(out_verts, pr.x, pr.y, 28.0f * s, pr.h, 1.0f * s, border);
            append_bitmap_text_tris(out_verts, pr.x + 9.0f * s, pr.y + 8.0f * s, 1.5f * s, accent_cyan, "+");
        }

        const float ed_y = cy + 30.0f * s;
        const float ed_h = ch - 30.0f * s;
        append_filled_rect_tris(out_verts, cx, ed_y, cw, ed_h, bg_card);
        append_stroked_rect_tris(out_verts, cx, ed_y, cw, ed_h,
                                 editor_focused_ ? (1.5f * s) : (1.0f * s),
                                 editor_focused_ ? accent_cyan : border);

        const std::string buf = script_tabs_.empty() ? "" : script_tabs_[static_cast<size_t>(active_script_idx_)].text;
        const size_t max_ed_cols = static_cast<size_t>(std::max(12.0f, (cw - 20.0f * s) / (6.0f * 1.5f * s)));
        const size_t max_ed_rows = static_cast<size_t>(std::max(1.0f, (ed_h - 20.0f * s) / (9.0f * 1.5f * s)));
        std::string ed_clipped;
        ed_clipped.reserve(std::min<size_t>(buf.size(), 640));
        size_t cur_col = 0;
        size_t cur_row = 0;
        for (char c : buf) {
            if (cur_row >= max_ed_rows) break;
            if (c == '\r') continue;
            if (c == '\n') {
                ed_clipped.push_back('\n');
                cur_col = 0;
                ++cur_row;
                continue;
            }
            if (c == '\t') c = ' ';
            if (cur_col < max_ed_cols) {
                ed_clipped.push_back(c);
                ++cur_col;
            }
        }
        if (editor_focused_ && ed_clipped.size() + 1 < 640) ed_clipped.push_back('|');
        append_bitmap_text_tris(out_verts, cx + 10.0f * s, ed_y + 10.0f * s, 1.5f * s, text_white, ed_clipped);
        static constexpr const char* kBtns[4] = {"Execute", "Clear", "Save", "Paste"};
        const Color4 bcols[4] = {accent_green, accent_amber, accent_cyan, border};
        const int bidxs[4] = {0, 1, 2, 4};
        for (int b = 0; b < 4; ++b) {
            Rect br = action_button_rect_locked(bidxs[b]);
            append_filled_rect_tris(out_verts, br.x, br.y, br.w, br.h, bcols[b]);
            append_bitmap_text_tris(out_verts, br.x + 12.0f * s, br.y + 11.0f * s, 1.55f * s,
                                    (b == 3) ? text_white : bg_dark, kBtns[b]);
        }
    } else if (active_tab_ == DeltaTab::Console) {
        append_filled_rect_tris(out_verts, cx, cy, cw, ch, bg_card);
        append_stroked_rect_tris(out_verts, cx, cy, cw, ch, 1.0f * s, border);
        append_bitmap_text_tris(out_verts, cx + 10.0f * s, cy + 8.0f * s, 1.45f * s, accent_cyan,
                                "Delta + Live Roblox Console (newest at bottom):");
        auto logs = broker_.snapshot_logs(24);
        const float row_h = 16.0f * s;
        const size_t max_rows = static_cast<size_t>(std::max(1.0f, (ch - 34.0f * s) / row_h));
        const size_t start_idx = logs.size() > max_rows ? (logs.size() - max_rows) : 0;
        float ly = cy + 28.0f * s;
        for (size_t i = start_idx; i < logs.size(); ++i) {
            const auto& ln = logs[i];
            Color4 lc = text_white;
            if (ln.level == "ERR" || ln.level == "RBX-E") lc = accent_red;
            else if (ln.level == "WARN" || ln.level == "RBX-W") lc = accent_amber;
            else if (ln.level == "EXEC") lc = accent_green;
            else if (ln.level == "RBX") lc = accent_cyan;
            std::string row = "[" + ln.level + "] " + ln.text;
            for (char& c : row) {
                if (c == '\n' || c == '\r' || c == '\t') c = ' ';
            }
            const size_t max_con_chars = static_cast<size_t>(std::max(16.0f, (cw - 20.0f * s) / (6.0f * 1.35f * s)));
            if (row.size() > max_con_chars) {
                row.resize(max_con_chars > 3 ? max_con_chars - 3 : max_con_chars);
                if (max_con_chars > 3) row += "...";
            }
            append_bitmap_text_tris(out_verts, cx + 10.0f * s, ly, 1.35f * s, lc, row);
            ly += row_h;
            if (ly > cy + ch - 14.0f * s) break;
        }
        Rect unc_btn = action_button_rect_locked(0);
        append_filled_rect_tris(out_verts, unc_btn.x, unc_btn.y, unc_btn.w, unc_btn.h, accent_green);
        append_bitmap_text_tris(out_verts, unc_btn.x + 10.0f * s, unc_btn.y + 11.0f * s, 1.45f * s, bg_dark, "UNC Test");

        Rect clr = action_button_rect_locked(1);
        append_filled_rect_tris(out_verts, clr.x, clr.y, clr.w, clr.h, accent_amber);
        append_bitmap_text_tris(out_verts, clr.x + 10.0f * s, clr.y + 11.0f * s, 1.45f * s, bg_dark, "Clear Log");
    } else if (active_tab_ == DeltaTab::Scripts) {
        append_filled_rect_tris(out_verts, cx, cy, cw, ch, bg_card);
        append_stroked_rect_tris(out_verts, cx, cy, cw, ch, 1.0f * s, border);
        auto files = broker_.fs().list_files("");
        float fy = cy + 10.0f * s;
        append_bitmap_text_tris(out_verts, cx + 10.0f * s, fy, 1.5f * s, accent_cyan, "Workspace Scripts (tap to load):");
        fy += 24.0f * s;
        for (const auto& f : files) {
            if (fy + 18.0f * s > cy + ch - 8.0f * s) break;
            append_bitmap_text_tris(out_verts, cx + 14.0f * s, fy, 1.4f * s, text_white, f);
            fy += 26.0f * s;
        }
    } else if (active_tab_ == DeltaTab::Hub) {
        append_filled_rect_tris(out_verts, cx, cy, cw, ch, bg_card);
        append_stroked_rect_tris(out_verts, cx, cy, cw, ch, 1.0f * s, border);
        static constexpr const char* kHubLabels[4] = {
            "Run UNC Self-Test (45+ APIs -> Console)",
            "Optimize Tablet FPS (PowerVR GE8320 Boost)",
            "Test Drawing Overlay (Render Box Demo)",
            "Print Experience & Runtime Info"
        };
        const Color4 hcols[4] = {accent_green, accent_cyan, accent_amber, border};
        for (int hi = 0; hi < 4; ++hi) {
            Rect hr = hub_item_rect_locked(hi);
            append_filled_rect_tris(out_verts, hr.x, hr.y, hr.w, hr.h, bg_side);
            append_stroked_rect_tris(out_verts, hr.x, hr.y, hr.w, hr.h, 1.5f * s, hcols[hi]);
            append_bitmap_text_tris(out_verts, hr.x + 12.0f * s, hr.y + 14.0f * s, 1.5f * s, text_white, kHubLabels[hi]);
        }
    } else {
        append_filled_rect_tris(out_verts, cx, cy, cw, ch, bg_card);
        append_stroked_rect_tris(out_verts, cx, cy, cw, ch, 1.0f * s, border);
        float sy = cy + 14.0f * s;
        append_bitmap_text_tris(out_verts, cx + 10.0f * s, sy, 1.5f * s, text_white,
                                broker_.storage_permission_granted() ? "Storage Access: GRANTED" : "Storage Access: SCOPED FALLBACK");
        sy += 26.0f * s;
        append_bitmap_text_tris(out_verts, cx + 10.0f * s, sy, 1.5f * s, auto_exec_enabled_ ? accent_green : text_muted,
                                auto_exec_enabled_ ? "AutoExec: ON" : "AutoExec: OFF");
        sy += 26.0f * s;
        append_bitmap_text_tris(out_verts, cx + 10.0f * s, sy, 1.5f * s, drawing_esp_enabled_ ? accent_green : text_muted,
                                drawing_esp_enabled_ ? "Drawing/ESP Pass: ON" : "Drawing/ESP Pass: OFF");
        sy += 26.0f * s;
        append_bitmap_text_tris(out_verts, cx + 10.0f * s, sy, 1.5f * s, tablet_optimizer_enabled_ ? accent_green : text_muted,
                                tablet_optimizer_enabled_ ? "PowerVR Tablet Optimizer: ON" : "PowerVR Tablet Optimizer: OFF");
        sy += 28.0f * s;
        append_bitmap_text_tris(out_verts, cx + 10.0f * s, sy, 1.4f * s, live_hooks_verified ? accent_green : accent_amber,
                                live_hooks_verified ? "Offsets 2.749.1427: VERIFIED" : "Offsets 2.749.1427: GATED");
        sy += 24.0f * s;
        std::string dev_line = device_summary_;
        if (dev_line.size() > 54) dev_line.resize(54);
        append_bitmap_text_tris(out_verts, cx + 10.0f * s, sy, 1.25f * s, text_muted, dev_line);
        static constexpr const char* kSBtns[4] = {"Allow Files", "Toggle Auto", "Toggle ESP", "Tablet Opt"};
        const int sbidxs[4] = {0, 1, 2, 4};
        for (int b = 0; b < 4; ++b) {
            Rect br = action_button_rect_locked(sbidxs[b]);
            append_filled_rect_tris(out_verts, br.x, br.y, br.w, br.h, accent_cyan);
            append_bitmap_text_tris(out_verts, br.x + 8.0f * s, br.y + 11.0f * s, 1.35f * s, bg_dark, kSBtns[b]);
        }
    }
}

}  // namespace ephs::ui
