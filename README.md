# EPHS Mobile Executor (Roblox 2.749.1427, arm64-v8a)

Isolated native C++20 Android executor project kept separate from DustCode.

## Build-Verified vs. Gated Offsets (`config_2_749_1427.hpp`)

Verified from `dumps/` of `libroblox.so` (`com.roblox.client` `2.749.1427`, ELF64 AArch64):
- `0x023aac00`: `task.spawn` Luau C-closure (`dumps/disasm_luau.txt`)
- `0x040e4e64`: `loadstring` Luau C-closure (`dumps/disasm_pcall.txt`)
- `0x0230c860`: `luaL_checklstring`
- `0x02382578`: `luaL_optlstring`
- `0x01d023f4`: `Luau::compile` helper
- `0x02305ef8`: `luau_load` wrapper
- `0x02227cc4`: `lua_pushnil`
- `0x023a8fc0`: `lua_insert`
- `0x01f678e4`: `get_extraspace(lua_State*)`
- `0x02305970`: `ScriptContext` lookup from `lua_State*`
- `0x04089348`: `ScriptContext::spawn`
- `0x023aaf1c`: `lua_tothread` (`TValue::tt == 9` at `+0x0c`, `L->base` at `+0x58`, `L->top` at `+0x60`)
- `0x02a0d228`: `Java_com_roblox_engine_jni_NativeInputInterface_nativePassInputBatch`
- GOT import: `eglSwapBuffers`

Still `UNSET` / gated (not present in the partial `dumps/`, must be extracted from full 109 MB `libroblox.so`):
- `kFnLuaPCall`
- `kFnLuaPushCClosureK`
- `kFnLuaSetField`
- `kFnTaskSchedulerStep`
- `ExtraSpaceOffsets::identity` & `ExtraSpaceOffsets::capabilities` (disassemble `0x01f678e4` and `0x021b63ac` / `0x0213d454` from full `libroblox.so` in Ghidra/objdump)
- JNI `nativePassInputBatch` parameter signature (disassemble `0x02a0d228` before wiring touch forwarding into Roblox input)

## Host Verification (Linux x64)
```bash
make test
make asan-test
```

## Android ARM64 Build & APK Packaging
Push this repository to `goodUsername12-test/-Roblox-2.749.1427` and run `.github/workflows/build.yml`.
