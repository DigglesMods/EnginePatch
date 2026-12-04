# EnginePatch developer notes

Everything in this folder stays in the repository; the release zip contains only the mod itself
(`config.json`, `dsound.dll`, `EnginePatch/catalog.json`, README, CHANGELOG, LICENSE).
The documentation for mod authors is in the [wiki](https://github.com/DigglesMods/EnginePatch/wiki).

| path | content |
| --- | --- |
| `src/enginepatch.c`, `src/dsound.def` | source of `dsound.dll` (C, one file) |
| `build.sh` | builds the DLL and copies it to `../dsound.dll` |
| `locate.py` | checks catalog entries and mod files against an exe without starting the game (Python 3) |
| `schema/` | JSON schemas (draft 7) of `catalog.json` and the mod files |
| `example-mod/BiggerBaskets` | example mod with settings (`$print:`) |

## Build

Needs Python 3 and zig (from pip):

```
pip install ziglang
sh .tools/build.sh
```

The DLL is 32-bit (`x86-windows-gnu`) and needs only the Universal C runtime (part of Windows 10/11 and Wine).
`dsound.dll` in the repository root is the built DLL that goes into the release; rebuild and commit it with every
change of the source.

## Internals

- The game imports only `DirectSoundCreate` (ordinal 1) from `dsound.dll` (CD and Steam/GOG). The DLL exports all 12
  functions of the real `dsound.dll` with the same ordinals (`src/dsound.def`) and forwards them to the system DLL.
- Everything happens in `DllMain`, before the game code runs: exe id `TimeDateStamp_EntryPoint` from the PE header →
  read `EnginePatch/catalog.json` → read `EnginePatch/mods/*.json` alphabetically, first all `catalog` sections, then
  all `values` → locate **all** addresses → check conflicts → write. Locating before writing matters because
  `fix.hamsterkarrenName` changes the anchor of `transport.Hamsterkarren`.
- Signature: the anchor must exist exactly once as a whole zero-terminated string. `xref` counts the 4-byte references
  in executable sections in address order. The window starts at reference + 4. Without `occurrence` all patterns
  together must match exactly once.
- `builds`: RVA relative to the load address (ASLR safe), bounded by `SizeOfImage`, `vanilla` is checked. Fallback only.
- Same id defined by several mods: one entry per definition (`dupof`), all must resolve to the same address.
  Two ids at the same address with different values: conflict. Unknown `check` type: never applied.
- Steam/GOG: the capacity table is contiguous, the transport pattern matches 4–6 times → `"occurrence" : 1` in the catalog.
- Own small JSON reader (8-bit strings, `\u00XX` = one byte). Numbers as text: decimal or `0x` hex, no octal.
- The list of features for `require` exists in four places: `g_features[]` in the DLL, `FEATURES` in `locate.py`,
  the table in the wiki page "Using EnginePatch in your mod" and `schema/mod.schema.json`. Change them together.
- `hooks`, `tclCommands` and `calls` are reserved sections for later versions.

## Known exes

| exe | id | notes |
| --- | --- | --- |
| Wiggles CD 1.0.844 | `3BE946EA_00336F33` | image base 0x400000 |
| Diggles Steam 2020 | `5FE4FAC3_002CF39B` | loaded with ASLR (e.g. base 0x000C0000) |
| Diggles GOG | `5FE4ED75_002CF39B` | other file than Steam, same RVAs |

## Tested

- CD 1.0.844, in-game: HD ground transition (`ground.maskPixels` 65536 with 256×256 textures and masks); guard with
  one 64×64 mask (value not applied, game starts normally); inventory sizes via `inv_getsize` for all catalog values
  (base 8, basket 15, big basket 20, barrow 17, hamster cart 18 with the name fix); numbers as text (`"0x9"`, `"010"`);
  format/require handling, invalid JSON, conflicts, own entries, duplicate definitions, `builds`.
- Steam 2020 and GOG, in-game with an earlier development version: all values found (also with ASLR), HD transition,
  inventory sizes. The current catalog was checked against both exes with `locate.py`.
- Diggles Mod Manager 1.4.0 (core code in a test folder): dependency order, optional directory, `$print:` settings,
  restore removes all files except `enginepatch.log`.
- Not tested: Linux/Wine (`WINEDLLOVERRIDES="dsound=n,b"`).
