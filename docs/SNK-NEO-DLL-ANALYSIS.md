# Static analysis: Snk-Neo.dll (NeoRAGEx 5.2a)

## Input identity

This note records static findings from a user-supplied DLL examined locally on 2026-12-10. The binary itself is not stored in this repository.

- PE format: PE32, Intel 386 (32-bit Windows DLL)
- Header timestamp: 2009-04-01 19:56:15 UTC
- Image base: 0x67c40000
- File size: 495,616 bytes
- SHA-256: a14e194d5dbb758a7628efc24cd8d4a79abaa7e70d7e4282320027aa36a53701
- Version-resource strings: Company "Snk-NeoFighters Team", InternalName "nitro.dll", ProductName "snk-neo", FileDescription "POG Inside!"

The PE imports KERNEL32.dll, msvcrt.dll, and USER32.dll. The inspected import table has no LoadLibrary or GetProcAddress entry.

## Embedded resources

The PE resource tree has custom resource type 520, language 1033, with two data resources:

| Resource path | Bytes | Content |
|---|---:|---|
| 520/0/1033 | 108,816 | ClrMAMEPro DAT (NeoRAGEx 5.2a) |
| 520/1/1033 | 163,838 | RomCenter-style DAT / credits resource |

Both extracted resources were compared byte-for-byte with the matching files inside the user's Station.zip; both are identical.

- NeoRAGEx 5.2a (CM).dat SHA-256: f008125d8be428a4a4fb956ea65ef49b60377f57b90c1f8409d8f396d715fc0a
- NeoRAGEx 5.2a (RC).dat SHA-256: 427847cf584bc813fa760b7da0952a7385f442fed2ab92bb12edfbbb1e3c7eb4
- The ClrMAMEPro DAT contains 189 game sets.

### Metal Slug verification

The embedded DAT's mslug entry matches all nine files in the user-supplied NeoRAGEx mslug.zip by exact filename, size, and CRC32. In particular, all four C-ROM records are:

| File | Size | NeoRAGEx 5.2a CRC32 |
|---|---:|---|
| 201-c1.rom | 4,194,304 | d00bd152 |
| 201-c2.rom | 4,194,304 | ddff1dea |
| 201-c3.rom | 4,194,304 | d3d5f9e5 |
| 201-c4.rom | 4,194,304 | 5ac1d497 |

The other five files match the familiar MAME/GGPO records. This confirms that the user's C-ROMs are valid according to NeoRAGEx 5.2a's own embedded DAT; the CRC difference is not a naming or extraction mistake.

## Export table

The DLL exports 15 named functions:

- BlitEnhanced, GetBlitterName, GetBlitterSize
- GenerateCMDat, GenerateRCDat
- InitNitroSystem, LoadExtraNitro
- LoadMemoryCard, SaveMemoryCard
- PatchMode, PatchSystem
- SetBankPointers, SetBiosAddress, SetProgramAddress, SwapBios

Static disassembly and strings support these functional groupings:

- GenerateCMDat and GenerateRCDat write the embedded CM and RC DAT resources to their named files.
- BlitEnhanced is the software video-filter path. The associated name table contains Edge, HQ2X, 2xPM, Scale2x, SuperScale, SuperScale75, Eagle, 2xSaI, Super2xSaI, and SuperEagle.
- BIOS handling refers to ROMS/neogeo.zip and uni-bios.rom.
- Memory-card functions refer to MEMCARDS\<game>.mc<number>.
- Patch functions refer to IPS files such as <game>-p1.ips and <game>-<mode>.ips.

No exported function is an evident C-ROM decoder or ROM-set converter. This is not proof that no private/internal transformation routine exists anywhere in the binary, but the exported interface and inspected resource/functions identify the DLL primarily as a NeoRAGEx support layer for DAT generation, video blitters, BIOS selection, IPS patching, memory cards, and emulator integration.

## Historical release context

The public NeoRAGEx 5.2 release notes say the ROM sets were updated to more closely preserve the original encrypted ROM CRCs and layouts. They describe snk-neo.dll in connection with BIOS selection, IPS support, DAT generation, filters, language, and memory cards. The same notes specifically credit m1crypt for work on M1 ROM decryption.

These notes are useful context, not a complete technical specification of the C-ROM transformation.

## Conclusion and next reverse-engineering target

The DLL supplies the authentic DAT records, but it does not expose a documented C-ROM conversion API. Do not bypass strict CRC checks or treat the NeoRAGEx C-ROMs as corrupted.

The next useful evidence is the matching NeoRAGEx.exe build, inspected statically to identify how it reads and renders its C-ROM records. A byte-level comparison also requires both the NeoRAGEx mslug.zip and the working GGPO/MAME-compatible mslug.zip.

The Windows DLL is 32-bit and should not be bundled into the Android application. Any interoperability routine should be independently implemented and validated against known ROM sizes, checksums, and visible game graphics.
