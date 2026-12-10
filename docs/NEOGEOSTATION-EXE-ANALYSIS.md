# Static analysis: NeoGeoStation.exe and supplied Metal Slug archive

Analysis date: 2026-12-10. The executable was inspected as a PE file only; it was not run.

## Executable identity

- File: NeoGeoStation.exe
- Size: 1,155,072 bytes
- SHA-256: 548fe6323d47cbce7b706a21dabba4d28177c2212ff356134ce623253653842f
- PE architecture: 32-bit x86 (IMAGE_FILE_MACHINE_I386)
- PE optional header: PE32
- Version resource: CompanyName "Snk-NeoFighters Team"; FileVersion "NeoGeo Emulator Ver 5.2a"; InternalName "neoragex.exe"; ProductName "NeoRAGEx"
- The PE header timestamp is 1999-06-17. This disagrees with the 5.2a version resource and should not be treated as a reliable release date.

The executable imports DirectDraw and DirectSound, plus WinMM, GDI, User32, zlib, and OLE automation APIs. It imports LoadLibraryA, GetModuleHandleA, and GetProcAddress, indicating that it dynamically loads or resolves additional Windows modules. This is consistent with the separately supplied Snk-Neo.dll being an auxiliary module, but the import table alone does not prove which functions the EXE calls from that DLL.

The PE has seven sections, with most section names stripped, and very high measured entropy across code and resource sections. This is consistent with a packed, compressed, encrypted, or otherwise transformed executable image. No reliable packer identification was established. The static string surface is correspondingly sparse.

The resource tree includes a large resource at type 2 / ID 110 (921,640 bytes), a WAVE resource, icon resources, and a version resource. The large resource was not identified as ROM data. No ROM conversion routine can be inferred from its size or resource type alone.

## Supplied mslug.zip identity

- File: mslug.zip
- Size: 14,086,750 bytes
- SHA-256: bd1093270bdd2abef54b6331e5a8a62819efe3ea8ed0acc062cf33648735e25e
- ZIP members: 33 files
- Every member's decompressed CRC32 matched the ZIP central-directory CRC.

The nine Metal Slug game ROM members are the MAME/GGPO-compatible variant:

| Member | Size | CRC32 |
|---|---:|---|
| 201-c1.bin | 4,194,304 | 72813676 |
| 201-c2.bin | 4,194,304 | 96f62574 |
| 201-c3.bin | 4,194,304 | 5121456a |
| 201-c4.bin | 4,194,304 | f4ad59a3 |
| 201-m1.bin | 131,072 | c28b3253 |
| 201-p1.bin | 2,097,152 | 08d8daa5 |
| 201-s1.bin | 131,072 | 2f55958d |
| 201-v1.bin | 4,194,304 | 23d22ed1 |
| 201-v2.bin | 4,194,304 | 472cf9db |

The archive also contains BIOS/system resources including 000-lo.lo, sfix.sfix, sm1.sm1, sp-s2.sp1 and multiple BIOS variants. The ZIP member CRCs were all verified successfully.

The four C-ROM CRCs match the MAME/GGPO profile and differ from the NeoRAGEx 5.2a DAT values established from the separately supplied original archive:

- NeoRAGEx 5.2a: d00bd152, ddff1dea, d3d5f9e5, 5ac1d497
- MAME/GGPO-compatible: 72813676, 96f62574, 5121456a, f4ad59a3

Thus, the newly supplied mslug.zip is the working GGPO/MAME-compatible archive, not the NeoRAGEx-original variant. It is useful as the known-good reference side of a comparison.

## Findings and limits

1. The executable is indeed identified by its version resource as NeoRAGEx 5.2a.
2. It dynamically resolves Windows modules/functions. The supplied Snk-Neo.dll is a plausible companion component, but static import information does not reveal the full runtime interaction.
3. The newly supplied ZIP is the MAME/GGPO-compatible Metal Slug set, with all nine ROMs and archive CRCs verified.
4. This static pass does not reveal the exact NeoRAGEx C-ROM read/decode path. The executable appears transformed/packed, so ordinary strings and import inspection are insufficient.
5. Do not relax ROM CRC checks or add a conversion recipe based only on the differing C-ROM CRCs. A valid conversion must be established by a reproducible byte-level transform and verified output checksums and graphics.

## Recommended next evidence

Retain the NeoRAGEx-original mslug.zip (C-ROM CRCs d00bd152, ddff1dea, d3d5f9e5, 5ac1d497) and this GGPO/MAME-compatible ZIP as separate local reference inputs. Compare their C-ROM payloads byte-for-byte and test known reversible transforms before attempting executable unpacking or dynamic tracing. The Windows executable and ROM contents should not be committed to this repository.
