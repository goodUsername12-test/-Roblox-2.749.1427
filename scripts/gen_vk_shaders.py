#!/usr/bin/env python3
"""
Emit and structurally validate Khronos SPIR-V 1.0 vertex and fragment shaders
for the EPHS 2D Vulkan overlay (Vertex2D: vec2 aPos, vec4 aCol; push_constant vec2 uViewport).
"""
import struct
from pathlib import Path

SPIRV_MAGIC = 0x07230203
SPIRV_VERSION_1_0 = 0x00010000

# Opcodes (SPIR-V 1.0 spec)
OP_NOP = 0
OP_EXT_INST_IMPORT = 11
OP_MEMORY_MODEL = 14
OP_ENTRY_POINT = 15
OP_EXECUTION_MODE = 16
OP_CAPABILITY = 17
OP_TYPE_VOID = 19
OP_TYPE_INT = 21
OP_TYPE_FLOAT = 22
OP_TYPE_VECTOR = 23
OP_TYPE_STRUCT = 30
OP_TYPE_POINTER = 32
OP_TYPE_FUNCTION = 33
OP_CONSTANT = 43
OP_FUNCTION = 54
OP_FUNCTION_END = 56
OP_VARIABLE = 59
OP_LOAD = 61
OP_STORE = 62
OP_ACCESS_CHAIN = 65
OP_DECORATE = 71
OP_MEMBER_DECORATE = 72
OP_COMPOSITE_CONSTRUCT = 80
OP_COMPOSITE_EXTRACT = 81
OP_FSUB = 131
OP_FMUL = 134
OP_FDIV = 136
OP_LABEL = 248
OP_RETURN = 253

# Constants
CAP_SHADER = 1
ADDR_LOGICAL = 0
MEM_GLSL450 = 1
EXEC_MODEL_VERTEX = 0
EXEC_MODEL_FRAGMENT = 4
EXEC_MODE_ORIGIN_UPPER_LEFT = 7
SC_INPUT = 1
SC_OUTPUT = 3
SC_PUSH_CONSTANT = 9
DEC_BLOCK = 2
DEC_BUILTIN = 11
DEC_LOCATION = 30
DEC_OFFSET = 35
BUILTIN_POSITION = 0
FN_CONTROL_NONE = 0


def encode_str(s: str) -> list[int]:
    raw = s.encode("utf-8") + b"\x00"
    while len(raw) % 4 != 0:
        raw += b"\x00"
    return [struct.unpack("<I", raw[i:i + 4])[0] for i in range(0, len(raw), 4)]


def insn(op: int, *operands: int) -> list[int]:
    wc = 1 + len(operands)
    return [(wc << 16) | op, *operands]


class SpirvBuilder:
    def __init__(self):
        self.next_id = 1
        self.caps = []
        self.exts = []
        self.mem_model = []
        self.entries = []
        self.exec_modes = []
        self.decs = []
        self.types_consts = []
        self.globals = []
        self.funcs = []

    def id(self) -> int:
        i = self.next_id
        self.next_id += 1
        return i

    def build(self) -> list[int]:
        header = [SPIRV_MAGIC, SPIRV_VERSION_1_0, 0, self.next_id, 0]
        words = (
            header
            + self.caps
            + self.exts
            + self.mem_model
            + self.entries
            + self.exec_modes
            + self.decs
            + self.types_consts
            + self.globals
            + self.funcs
        )
        return words


def validate_spirv_module(words: list[int], expected_exec_model: int) -> None:
    assert len(words) >= 5, "SPIR-V too short"
    assert words[0] == SPIRV_MAGIC, f"Bad magic: {hex(words[0])}"
    assert words[1] == SPIRV_VERSION_1_0, f"Bad version: {hex(words[1])}"
    bound = words[3]
    assert bound > 1, "Invalid ID bound"

    i = 5
    seen_entry = False
    seen_mem_model = False
    in_func = False
    defined_ids = set()
    while i < len(words):
        hdr = words[i]
        wc = hdr >> 16
        op = hdr & 0xFFFF
        assert wc >= 1 and i + wc <= len(words), f"Invalid word count at {i}: wc={wc}"
        ops = words[i + 1 : i + wc]
        if op == OP_MEMORY_MODEL:
            seen_mem_model = True
        elif op == OP_ENTRY_POINT:
            seen_entry = True
            assert ops[0] == expected_exec_model
        elif op == OP_FUNCTION:
            assert not in_func
            in_func = True
            defined_ids.add(ops[1])
        elif op == OP_FUNCTION_END:
            assert in_func
            in_func = False
        elif op in (
            OP_EXT_INST_IMPORT, OP_TYPE_VOID, OP_TYPE_INT, OP_TYPE_FLOAT,
            OP_TYPE_VECTOR, OP_TYPE_STRUCT, OP_TYPE_POINTER, OP_TYPE_FUNCTION,
            OP_CONSTANT, OP_LABEL
        ):
            rid = ops[0] if op in (
                OP_EXT_INST_IMPORT, OP_TYPE_VOID, OP_TYPE_INT, OP_TYPE_FLOAT,
                OP_TYPE_VECTOR, OP_TYPE_STRUCT, OP_TYPE_POINTER, OP_TYPE_FUNCTION,
                OP_LABEL
            ) else ops[1]
            assert 1 <= rid < bound
            defined_ids.add(rid)
        elif op in (OP_VARIABLE, OP_LOAD, OP_ACCESS_CHAIN, OP_COMPOSITE_CONSTRUCT,
                    OP_COMPOSITE_EXTRACT, OP_FSUB, OP_FMUL, OP_FDIV):
            rid = ops[1]
            assert 1 <= rid < bound
            defined_ids.add(rid)
        i += wc

    assert seen_mem_model, "Missing OpMemoryModel"
    assert seen_entry, "Missing OpEntryPoint"
    assert not in_func, "Unclosed OpFunction"
    assert i == len(words)


def build_vert_spv() -> list[int]:
    b = SpirvBuilder()
    b.caps += insn(OP_CAPABILITY, CAP_SHADER)
    b.mem_model += insn(OP_MEMORY_MODEL, ADDR_LOGICAL, MEM_GLSL450)

    main_fn = b.id()
    gl_out = b.id()
    a_pos = b.id()
    a_col = b.id()
    v_col = b.id()
    b.entries += insn(OP_ENTRY_POINT, EXEC_MODEL_VERTEX, main_fn, *encode_str("main"), gl_out, a_pos, a_col, v_col)

    t_void = b.id()
    t_fn = b.id()
    t_f32 = b.id()
    t_v2f = b.id()
    t_v4f = b.id()
    t_i32 = b.id()
    t_pervert = b.id()
    t_push = b.id()
    ptr_out_pervert = b.id()
    ptr_out_v4f = b.id()
    ptr_in_v2f = b.id()
    ptr_in_v4f = b.id()
    ptr_push = b.id()
    ptr_push_v2f = b.id()

    b.decs += insn(OP_MEMBER_DECORATE, t_pervert, 0, DEC_BUILTIN, BUILTIN_POSITION)
    b.decs += insn(OP_DECORATE, t_pervert, DEC_BLOCK)
    b.decs += insn(OP_DECORATE, a_pos, DEC_LOCATION, 0)
    b.decs += insn(OP_DECORATE, a_col, DEC_LOCATION, 1)
    b.decs += insn(OP_DECORATE, v_col, DEC_LOCATION, 0)
    b.decs += insn(OP_MEMBER_DECORATE, t_push, 0, DEC_OFFSET, 0)
    b.decs += insn(OP_DECORATE, t_push, DEC_BLOCK)

    b.types_consts += insn(OP_TYPE_VOID, t_void)
    b.types_consts += insn(OP_TYPE_FUNCTION, t_fn, t_void)
    b.types_consts += insn(OP_TYPE_FLOAT, t_f32, 32)
    b.types_consts += insn(OP_TYPE_VECTOR, t_v2f, t_f32, 2)
    b.types_consts += insn(OP_TYPE_VECTOR, t_v4f, t_f32, 4)
    b.types_consts += insn(OP_TYPE_INT, t_i32, 32, 1)
    c_i0 = b.id()
    c_0 = b.id()
    c_1 = b.id()
    c_2 = b.id()
    b.types_consts += insn(OP_CONSTANT, t_i32, c_i0, 0)
    b.types_consts += insn(OP_CONSTANT, t_f32, c_0, struct.unpack("<I", struct.pack("<f", 0.0))[0])
    b.types_consts += insn(OP_CONSTANT, t_f32, c_1, struct.unpack("<I", struct.pack("<f", 1.0))[0])
    b.types_consts += insn(OP_CONSTANT, t_f32, c_2, struct.unpack("<I", struct.pack("<f", 2.0))[0])

    b.types_consts += insn(OP_TYPE_STRUCT, t_pervert, t_v4f)
    b.types_consts += insn(OP_TYPE_STRUCT, t_push, t_v2f)
    b.types_consts += insn(OP_TYPE_POINTER, ptr_out_pervert, SC_OUTPUT, t_pervert)
    b.types_consts += insn(OP_TYPE_POINTER, ptr_out_v4f, SC_OUTPUT, t_v4f)
    b.types_consts += insn(OP_TYPE_POINTER, ptr_in_v2f, SC_INPUT, t_v2f)
    b.types_consts += insn(OP_TYPE_POINTER, ptr_in_v4f, SC_INPUT, t_v4f)
    b.types_consts += insn(OP_TYPE_POINTER, ptr_push, SC_PUSH_CONSTANT, t_push)
    b.types_consts += insn(OP_TYPE_POINTER, ptr_push_v2f, SC_PUSH_CONSTANT, t_v2f)

    pc_var = b.id()
    b.globals += insn(OP_VARIABLE, ptr_out_pervert, gl_out, SC_OUTPUT)
    b.globals += insn(OP_VARIABLE, ptr_in_v2f, a_pos, SC_INPUT)
    b.globals += insn(OP_VARIABLE, ptr_in_v4f, a_col, SC_INPUT)
    b.globals += insn(OP_VARIABLE, ptr_out_v4f, v_col, SC_OUTPUT)
    b.globals += insn(OP_VARIABLE, ptr_push, pc_var, SC_PUSH_CONSTANT)

    lbl = b.id()
    pos_val = b.id()
    pc_ptr = b.id()
    vp_val = b.id()
    px = b.id()
    py = b.id()
    vx = b.id()
    vy = b.id()
    nx0 = b.id()
    nx1 = b.id()
    nx = b.id()
    ny0 = b.id()
    ny1 = b.id()
    ny = b.id()
    out_v4 = b.id()
    out_ptr = b.id()
    col_val = b.id()

    b.funcs += insn(OP_FUNCTION, t_void, main_fn, FN_CONTROL_NONE, t_fn)
    b.funcs += insn(OP_LABEL, lbl)
    b.funcs += insn(OP_LOAD, t_v2f, pos_val, a_pos)
    b.funcs += insn(OP_ACCESS_CHAIN, ptr_push_v2f, pc_ptr, pc_var, c_i0)
    b.funcs += insn(OP_LOAD, t_v2f, vp_val, pc_ptr)
    b.funcs += insn(OP_COMPOSITE_EXTRACT, t_f32, px, pos_val, 0)
    b.funcs += insn(OP_COMPOSITE_EXTRACT, t_f32, py, pos_val, 1)
    b.funcs += insn(OP_COMPOSITE_EXTRACT, t_f32, vx, vp_val, 0)
    b.funcs += insn(OP_COMPOSITE_EXTRACT, t_f32, vy, vp_val, 1)
    b.funcs += insn(OP_FDIV, t_f32, nx0, px, vx)
    b.funcs += insn(OP_FMUL, t_f32, nx1, nx0, c_2)
    b.funcs += insn(OP_FSUB, t_f32, nx, nx1, c_1)
    b.funcs += insn(OP_FDIV, t_f32, ny0, py, vy)
    b.funcs += insn(OP_FMUL, t_f32, ny1, ny0, c_2)
    b.funcs += insn(OP_FSUB, t_f32, ny, ny1, c_1)
    b.funcs += insn(OP_COMPOSITE_CONSTRUCT, t_v4f, out_v4, nx, ny, c_0, c_1)
    b.funcs += insn(OP_ACCESS_CHAIN, ptr_out_v4f, out_ptr, gl_out, c_i0)
    b.funcs += insn(OP_STORE, out_ptr, out_v4)
    b.funcs += insn(OP_LOAD, t_v4f, col_val, a_col)
    b.funcs += insn(OP_STORE, v_col, col_val)
    b.funcs += insn(OP_RETURN)
    b.funcs += insn(OP_FUNCTION_END)

    words = b.build()
    validate_spirv_module(words, EXEC_MODEL_VERTEX)
    return words


def build_frag_spv() -> list[int]:
    b = SpirvBuilder()
    b.caps += insn(OP_CAPABILITY, CAP_SHADER)
    b.mem_model += insn(OP_MEMORY_MODEL, ADDR_LOGICAL, MEM_GLSL450)

    main_fn = b.id()
    v_col = b.id()
    out_col = b.id()
    b.entries += insn(OP_ENTRY_POINT, EXEC_MODEL_FRAGMENT, main_fn, *encode_str("main"), v_col, out_col)
    b.exec_modes += insn(OP_EXECUTION_MODE, main_fn, EXEC_MODE_ORIGIN_UPPER_LEFT)

    b.decs += insn(OP_DECORATE, v_col, DEC_LOCATION, 0)
    b.decs += insn(OP_DECORATE, out_col, DEC_LOCATION, 0)

    t_void = b.id()
    t_fn = b.id()
    t_f32 = b.id()
    t_v4f = b.id()
    ptr_in_v4f = b.id()
    ptr_out_v4f = b.id()

    b.types_consts += insn(OP_TYPE_VOID, t_void)
    b.types_consts += insn(OP_TYPE_FUNCTION, t_fn, t_void)
    b.types_consts += insn(OP_TYPE_FLOAT, t_f32, 32)
    b.types_consts += insn(OP_TYPE_VECTOR, t_v4f, t_f32, 4)
    b.types_consts += insn(OP_TYPE_POINTER, ptr_in_v4f, SC_INPUT, t_v4f)
    b.types_consts += insn(OP_TYPE_POINTER, ptr_out_v4f, SC_OUTPUT, t_v4f)

    b.globals += insn(OP_VARIABLE, ptr_in_v4f, v_col, SC_INPUT)
    b.globals += insn(OP_VARIABLE, ptr_out_v4f, out_col, SC_OUTPUT)

    lbl = b.id()
    col_val = b.id()
    b.funcs += insn(OP_FUNCTION, t_void, main_fn, FN_CONTROL_NONE, t_fn)
    b.funcs += insn(OP_LABEL, lbl)
    b.funcs += insn(OP_LOAD, t_v4f, col_val, v_col)
    b.funcs += insn(OP_STORE, out_col, col_val)
    b.funcs += insn(OP_RETURN)
    b.funcs += insn(OP_FUNCTION_END)

    words = b.build()
    validate_spirv_module(words, EXEC_MODEL_FRAGMENT)
    return words


def format_u32_array(name: str, words: list[int]) -> str:
    lines = [f"inline constexpr std::array<std::uint32_t, {len(words)}> {name} = {{"]
    for idx in range(0, len(words), 6):
        chunk = ", ".join(f"0x{w:08x}u" for w in words[idx:idx + 6])
        lines.append(f"    {chunk},")
    lines.append("};")
    return "\n".join(lines)


def main() -> None:
    vert = build_vert_spv()
    frag = build_frag_spv()
    out_path = Path(__file__).resolve().parent.parent / "native" / "include" / "ephs" / "vk_overlay_shaders.hpp"
    header = (
        "#pragma once\n\n"
        "#include <array>\n"
        "#include <cstdint>\n\n"
        "namespace ephs::vk_shaders {\n\n"
        + format_u32_array("kOverlayVertSpv", vert)
        + "\n\n"
        + format_u32_array("kOverlayFragSpv", frag)
        + "\n\n}  // namespace ephs::vk_shaders\n"
    )
    out_path.write_text(header)
    print(f"Generated & validated {out_path} (vert={len(vert)} words, frag={len(frag)} words)")


if __name__ == "__main__":
    main()
