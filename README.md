# Neo Geo ROM Tool

A small, read-only developer utility for auditing Neo Geo ROM ZIP archives against ClrMAMEPro DAT files and optional reference profiles.

This repository is a research/workbench project for investigating ROM-set differences before any conversion code is added. It does **not** modify ZIP files, decrypt ROMs, include game data, or produce `.NEO` images.

## Current capability

- Parse ClrMAMEPro `game` and `rom` records.
- Match ZIP members by exact filename, or by a unique filename stem when extensions differ.
- Always compare file size and CRC32; extension matching never overrides content validation.
- Compare a user-provided archive against an optional reference JSON profile.
- Report the exact member names, sizes, and checksums involved in a mismatch.

## Requirements

Python 3.10 or newer. No third-party packages required.

## Usage

```bash
python rom_audit.py /path/to/mslug.zip --dat "/path/to/NeoRAGEx 5.2a (CM).dat" --set mslug
```

Compare with the MAME Metal Slug reference profile as well:

```bash
python rom_audit.py /path/to/mslug.zip \
  --dat "/path/to/NeoRAGEx 5.2a (CM).dat" \
  --set mslug \
  --profile profiles/mame-mslug.json
```

Machine-readable output:

```bash
python rom_audit.py /path/to/mslug.zip --dat game.dat --set mslug --profile profiles/mame-mslug.json --json
```

## Extract the NeoRAGEx 5.2a DAT embedded in its DLL

Some NeoRAGEx builds embed their ClrMAMEPro DAT as a PE resource. This utility extracts that metadata without loading or executing the DLL:

```bash
python extract_neoragex_dll_dat.py /path/to/Snk-Neo.dll -o "NeoRAGEx 5.2a (CM).dat"
```

The extractor searches PE resources for a ClrMAMEPro text resource and writes it unchanged. It supports PE32 and PE32+ section/RVA mapping. It does not run the DLL, inspect or alter game ROM bytes, or convert ROMs.

The static findings from a user-supplied NeoRAGEx 5.2a DLL are recorded in [docs/SNK-NEO-DLL-ANALYSIS.md](docs/SNK-NEO-DLL-ANALYSIS.md). The DLL is not included.

## Mslug investigation

The included `profiles/mame-mslug.json` contains only public ROM metadata (filename, size, CRC32) sourced from the `ROM_START(mslug)` entry in MAME's `src/mame/snk/neogeo.cpp`. It contains no ROM contents.

The NeoRAGEx 5.2a DAT supplied separately by the user is the authority for auditing their NeoRAGEx archive. The MAME profile is a distinct comparison target. A mismatch means the archive differs from the MAME reference; it does not, by itself, prove whether the cause is encryption, a historical dump variation, or another layout transformation.

## Roadmap

1. Build reproducible tests for ROM-set identification and graphics-layout analysis.
2. Determine whether a specific NeoRAGEx ROM variant can be transformed losslessly into the Geolith/Lithogen input format.
3. Add a conversion profile only after transformed output matches trusted size and checksum references.

## Safety and preservation

- Input ZIP archives are opened read-only.
- No ROMs, BIOS files, proprietary executables, or game assets are included.
- Never disable strict checksum validation to force conversion. An unverified `.NEO` may boot with corrupted graphics or data.
- Outputs containing copyrighted game data must remain local and must not be committed or redistributed without rights.

## License

MIT License. See `LICENSE`.
