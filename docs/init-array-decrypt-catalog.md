# libtiny init_array & string-decryptor layer — restoration catalog

Date: 2026-11-27. Live DB: `artifacts/jadx_out/resources/lib/arm64-v8a/libtiny.so.i64`
(input sha256 b5b85d75…ad483, MCP port 13337). All annotations applied and saved via `idb_save`.

## Architecture

- `.init_array` holds **89 constructors**; every entry resolves through
  `R_AARCH64_RELATIVE` fixups in the IDB (`ida_fixup`), and every one is plain ARM64
  (BR=0 in-DB: 89/89) — the CFF obfuscation lives one level down.
- Constructors follow a once-init pattern: `LDARB guard -> try-acquire sub_152BB8 ->
  trampoline() -> store -> sub_152CEC release`, plus `__stack_chk_fail` canary paths.
- **49 trampolines** (`tiny_str_*`, plain code): alloc (`sub_150E44`) -> copy .rodata
  ciphertext (or build tiny strings from immediates) -> `sub_5F69F4` memcpy ->
  **leaf byte-transform** (`tiny_dec_*`, CFF-flattened) -> return `char*`.
- **10 leaf decryptors** are the only CFF-flattened functions in this layer; all were
  restored here to validated closed forms.

## Restored leaf transforms

Every leaf is a positional byte map `out[i] = op_i(in[i])` with a 20-position cycle.
9 leaves use op cycle `x x + L L` (xor, xor, add, rol, rol); `tiny_dec_1b8e74` uses
`x x x L L`. Keys differ per leaf (20-byte key ring each). Fitted by
`artifacts/scripts/fit_leaf_transforms.py` from TinyEmu probes (6x128 random vectors),
then validated against every real trampoline ciphertext at full length.

| IDB name | extent | op cycle | key ring (20B) | full-length proofs | pass |
|---|---|---|---|---|---|
| `tiny_dec_1668b8` | sub_1668b8 | `xx+LLxx+LLxx+LLxx+LL` | `02a18c01035e8bec050474ebfe040514fda20307` | 7 | True |
| `tiny_dec_1673c0` | sub_1673c0 | `xx+LLxx+LLxx+LLxx+LL` | `b5ac5907075358ac0107a7ab4b0107544aad0101` | 4 | True |
| `tiny_dec_167ebc` | sub_167ebc | `xx+LLxx+LLxx+LLxx+LL` | `5a8cdc010773db0c0104240ba60402f4a58d0607` | 4 | True |
| `tiny_dec_168a04` | sub_168a04 | `xx+LLxx+LLxx+LLxx+LL` | `21af1b0306501a2a0204e529df0406d6deb00205` | 1 | True |
| `tiny_dec_16c080` | sub_16c080 | `xx+LLxx+LLxx+LLxx+LL` | `c82ed10605d1d08f03072f8e38010671372f0202` | 2 | True |
| `tiny_dec_1853fc` | sub_1853fc | `xx+LLxx+LLxx+LLxx+LL` | `2ca814030357130e0504ec0dd40406f2d3a90205` | 2 | True |
| `tiny_dec_185eec` | sub_185eec | `xx+LLxx+LLxx+LLxx+LL` | `c1831501057c14520306eb513f0205ae3e840307` | 3 | True |
| `tiny_dec_1b76cc` | sub_1b76cc | `xx+LLxx+LLxx+LLxx+LL` | `d195d005076acf3a010230392f0607c62e960103` | 0 | True |
| `tiny_dec_1b8188` | sub_1b8188 | `xx+LLxx+LLxx+LLxx+LL` | `2242970707bd964301016942de0701bddd430701` | 2 | True |
| `tiny_dec_1b8e74` | sub_1b8e74 | `xx+LLxx+LLxxxLLxx+LL` | `80e6d7040319d62405052923800307dc7fe70104` | 1 | True |

Validation evidence:

- 26/26 trampolines with .rodata ciphertexts: `leaf(cipher, len) == trampoline output`
  (`artifacts/emu_out/decrypt_catalog.json` -> `signature_proof`).
- Full-length reproduction includes the 12,787-byte blob (`tiny_str_blob_527d44`) —
  every one of its positions validated against the fitted model.
- `artifacts/scripts/leaf_refs.py` reproduces all 26 proof pairs and matches the
  pre-existing `sub1668b8_ref.py` oracle.
- The 4 BR sites previously uncovered by the repair manifest (0x168A04, 0x16C080,
  0x185EEC, 0x1B8E74) execute inside the original functions during these runs and
  are covered by the fitted models.

## Plaintext catalog (49 trampolines)

| IDB name | decrypted plaintext | len | leaf | caller(s) | consumer global |
|---|---|---|---|---|---|
| `tiny_str_sdswncxqwcgg` | sdswncxqwcgg | 12 | `0x1668b8` | `0x153bf0` | `g_str_sdswncxqwcgg` (0x8D2608) |
| `tiny_str_sdswncxqwcbt2` | sdswncxqwcbt2 | 13 | `0x1673c0` | `0x153b3c` | `g_str_sdswncxqwcbt2` (0x8D2620) |
| `tiny_str_application_json` | application/json | 16 | `0x167ebc` | `0x153a88` | `g_str_application_json` (0x8D2638) |
| `tiny_str_android_hardware_camera_flash` | android.hardware.camera.flash | 29 | `0x168a04` | `0x1539d4` | `g_str_android_hardware_camera_flash` (0x8D2650) |
| `tiny_str_blob_185118` | `0c0bda827b5bc7c6d87988f52e5a2609d361a1f7dbb7465618fe... | 32 | `0x16c080` | `0x154548` | `g_str_blob_8d2dd8` (0x8D2DD8) |
| `tiny_str_api_v1_dvf_vab_android` | /api/v1/dvf/vab/android | 23 | `0x1673c0` | `0x154244` | `g_str_api_v1_dvf_vab_android` (0x8D2E18) |
| `tiny_str_api_v1_dvf_vav_android` | api/v1/dvf/vav/android | 22 | `0x1668b8` | `0x154190` | `g_str_api_v1_dvf_vav_android` (0x8D2E30) |
| `tiny_str_api_v1_dvf_vat_android` | api/v1/dvf/vat/android | 22 | `0x1668b8` | `0x1540dc` | `g_str_api_v1_dvf_vat_android` (0x8D2E48) |
| `tiny_str_api_v1_dvf_gch_android` | api/v1/dvf/gch/android | 22 | `0x1668b8` | `0x154028` | `g_str_api_v1_dvf_gch_android` (0x8D2E60) |
| `tiny_str_api_v1_prb_android` | api/v1/prb/android | 18 | `0x1853fc` | `0x153f74` | `g_str_api_v1_prb_android` (0x8D2E78) |
| `tiny_str_api_v1_evd_upload` | api/v1/evd/upload | 17 | `0x185eec` | `0x153ec0` | `g_str_api_v1_evd_upload` (0x8D2E90) |
| `tiny_str_api_v1_register_android` | api/v1/register/android | 23 | `0x1673c0` | `0x153e0c` | `g_str_api_v1_register_android` (0x8D2EA8) |
| `tiny_str_api_v1_cfg_android` | api/v1/cfg/android | 18 | `0x1853fc` | `0x153d58` | `g_str_api_v1_cfg_android` (0x8D2EC0) |
| `tiny_str_api_v1_profile_android` | api/v1/profile/android | 22 | `0x1668b8` | `0x153ca4` | `g_str_api_v1_profile_android` (0x8D2ED8) |
| `tiny_str_empty` | = | 1 | `0x16c080` | `0x1551cc` | `g_str_empty` (0x8D3E38) |
| `tiny_str_proc_self_fd` | /proc/self/fd | 13 | `0x1673c0` | `0x155088` | `g_str_proc_self_fd` (0x8D3E50) |
| `tiny_str_launch_count` | launch_count | 12 | `0x1668b8` | `0x154fd4` | `g_str_launch_count` (0x8D3E68) |
| `tiny_str_y3` | y3 | 2 | `0x1668b8` | `0x154f20` | `g_str_y3` (0x8D3E80) |
| `tiny_str_y2` | y2 | 2 | `0x1668b8` | `0x154e6c` | `g_str_y2` (0x8D3E98) |
| `tiny_str_y1` | y1 | 2 | `0x1668b8` | `0x154db8` | `g_str_y1` (0x8D3EB0) |
| `tiny_str_x17` | x17 | 3 | `0x1673c0` | `0x154d04`, `0x1df15c` | `g_str_x17` (0x8D3EC8) |
| `tiny_str_x14` | x14 | 3 | `0x1673c0` | `0x154c50`, `0x1df15c` | `g_str_x14` (0x8D3EE0) |
| `tiny_str_x13` | x13 | 3 | `0x1673c0` | `0x154b9c` | `g_str_x13` (0x8D3EF8) |
| `tiny_str_x12` | x12 | 3 | `0x1673c0` | `0x154ae8` | `g_str_x12` (0x8D3F10) |
| `tiny_str_x11` | x11 | 3 | `0x1673c0` | `0x154a34` | `g_str_x11` (0x8D3F28) |
| `tiny_str_x9` | x9 | 2 | `0x1668b8` | `0x154980`, `0x1df15c` | `g_str_x9` (0x8D3F40) |
| `tiny_str_x8` | x8 | 2 | `0x1668b8` | `0x1548cc`, `0x1df15c` | `g_str_x8` (0x8D3F58) |
| `tiny_str_last_launch_time` | last_launch_time | 16 | `0x167ebc` | `0x154818` | `g_str_last_launch_time` (0x8D3F70) |
| `tiny_str_first_launch_time` | first_launch_time | 17 | `0x185eec` | `0x154764` | `g_str_first_launch_time` (0x8D3F88) |
| `tiny_str_uniform_id` | uniform_id | 10 | `0x1b8e74` | `0x1546b0` | `g_str_uniform_id` (0x8D3FA0) |
| `tiny_str_111` | 111 | 3 | `0x1673c0` | `0x1545fc` | `g_str_111` (0x8D3FB8) |
| `tiny_str_system_lib64_arm64_nb_libdl_so` | /system/lib64/arm64/nb/libdl.so | 31 | `0x16c080` | `0x15783c` | `g_str_system_lib64_arm64_nb_libdl_so` (0x8DCED0) |
| `tiny_str_global` | global | 6 | `0x167ebc` | `0x157584` | `g_str_global` (0x8DCF70) |
| `tiny_str_blob_527d44` | `0201011cbb01818080c005828080d004828280a0018484889007... | 12787 | `0x167ebc` | `0x159e20` | `g_str_blob_8e17a0` (0x8E17A0) |
| `tiny_str_blob_536508` | `010101107d818080c005828080e004838080f006858080a00585... | 3028 | `0x185eec` | `0x159ed4` | `g_str_blob_8e1990` (0x8E1990) |
| `tiny_str_blob_5435ec` | `0101010a3a818080c005828080e004838080f006858080a00585... | 1203 | `0x1668b8` | `0x15a074` | `g_str_blob_8e1ac0` (0x8E1AC0) |
| `tiny_str_JOBJ` | _JOBJ | 5 | `0x1b8188` | `0x15a6e0` | `g_str_JOBJ` (0x8E1EA8) |
| `tiny_str_JCLA` | _JCLA | 5 | `0x1b8188` | `0x15a6e0` | `g_str_JCLA` (0x8E1EB8) |
| `tiny_str_JOA` | _JOA | 4 | `0x1b76cc` | `0x15a6e0` | `g_str_JOA` (0x8E1EC8) |
| `tiny_str_JIA` | _JIA | 4 | `0x1b76cc` | `0x15a6e0` | `g_str_JIA` (0x8E1ED8) |
| `tiny_str_JTA` | _JTA | 4 | `0x1b76cc` | `0x15a6e0` | `g_str_JTA` (0x8E1EE8) |
| `tiny_str_JVA` | _JVA | 4 | `0x1b76cc` | `0x15a6e0` | `g_str_JVA` (0x8E1EF8) |
| `tiny_str_JZA` | _JZA | 4 | `0x1b76cc` | `0x15a6e0` | `g_str_JZA` (0x8E1F08) |
| `tiny_str_JBA` | _JBA | 4 | `0x1b76cc` | `0x15a6e0` | `g_str_JBA` (0x8E1F18) |
| `tiny_str_JCA` | _JCA | 4 | `0x1b76cc` | `0x15a6e0` | `g_str_JCA` (0x8E1F28) |
| `tiny_str_JSA` | _JSA | 4 | `0x1b76cc` | `0x15a6e0` | `g_str_JSA` (0x8E1F38) |
| `tiny_str_JDA` | _JDA | 4 | `0x1b76cc` | `0x15a6e0` | `g_str_JDA` (0x8E1F48) |
| `tiny_str_JFA` | _JFA | 4 | `0x1b76cc` | `0x15a6e0` | `g_str_JFA` (0x8E1F58) |
| `tiny_str_JJA` | _JJA | 4 | `0x1b76cc` | `0x15a6e0` | `g_str_JJA` (0x8E1F68) |

Notes:

- 23 trampolines build their 1-5 byte ciphertexts from MOV/STRB immediates inside
  the trampoline (no .rodata slot); they are decrypted but excluded from the 26
  end-to-end proofs.
- Binary entries (hex rows): three large blobs — 12,787 B (`tiny_str_blob_527d44`,
  stored `0x8E17A0`), 3,028 B (`0x8E1990`) and 1,203 B (`0x8E1AC0`) — and one 32-byte
  blob (`0x8D2DD8`). Each is consumed only by its own constructor (map-register
  pattern); header/LEB128-style structure suggests VM bytecode — format ID is a
  separate work item (see s1/wasm tracks).
- `_J*` strings are JNI type-descriptor prefixes (`_JOBJ` jobject, `_JCLA` jclass,
  plus `O/I/T/V/Z/B/C/S/D/F/J` + `A` array forms) registered by constructor 0x15A6E0
  into the table at `0x8E1EA8`.

## Method (IDA-first)

1. Live-DB inventory via IDA MCP/IDAPython: `.init_array` slots from fixups,
   extents via `ida_funcs`, BR/switch state via `ida_nalt.get_switch_info`
   (all repaired BR sites carry user switches), call/data refs via xrefs —
   `artifacts/emu_out/init_array_idb_inventory.json`, `trampolines_idb.json`,
   `trampoline_consumers.json`.
2. Plaintexts: one TinyEmu instance, call each trampoline directly (`trampoline_decrypt.py`).
3. Closed forms: probe + fit + full-length differential validation (`fit_leaf_transforms.py`).
4. Persist: `ida_annotate_decryptors.py` renamed 10 leaves + 49 trampolines + 49
   globals with types and repeatable comments; saved in place with `idb_save`.

