# Changelog
All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/en/1.0.0/).

## [v1.0.0] - 2026-12-04
### Added
- first release: base mod that lets other mods change engine values in memory while the game starts (the game exe is not modified)
- works with the CD version 1.0.844 (Wiggles) and the Steam/GOG version (Diggles)
- values: ground transition blend size (for HD ground textures), extra slots of baskets, barrow and hamster cart, base inventory size, fix of the hamster cart name typo
- mods can describe their own values (own catalog entries), fixed addresses per exe as fallback
- documentation for mod authors in the [wiki](https://github.com/DigglesMods/EnginePatch/wiki)

### Compatibility
- needs DigglesModManager 1.4.0 or later
