#!/usr/bin/env python3
"""Audit a Neo Geo ZIP against a ClrMAMEPro DAT and optional reference profile.

No ROM or BIOS data is bundled. The tool only reads user-supplied archives and
metadata, computes checksums, and reports differences; it never modifies ZIPs.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

GAME_START = re.compile(r"\bgame\s*\(", re.IGNORECASE)
GAME_NAME = re.compile(
    r"\bname\s+([a-zA-Z0-9][a-zA-Z0-9_-]{0,63})\s+description\s+\"([^\"]*)\"",
    re.IGNORECASE,
)
ROM = re.compile(
    r"\brom\s*\(\s*name\s+(?:\"([^\"]+)\"|([^\s)]+))"
    r"\s+size\s+(\d+)\s+crc\s+([0-9a-fA-F]{8})\s*\)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class RomRecord:
    name: str
    size: int
    crc32: int


@dataclass(frozen=True)
class GameRecord:
    name: str
    description: str
    roms: tuple[RomRecord, ...]


@dataclass(frozen=True)
class ZipRecord:
    name: str
    size: int
    crc32: int


def matching_paren(text: str, open_pos: int) -> int:
    depth = 0
    quoted = False
    escaped = False
    for index in range(open_pos, len(text)):
        char = text[index]
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
        elif char == '(':
            depth += 1
        elif char == ')':
            depth -= 1
            if depth == 0:
                return index
    raise ValueError("Unterminated game block in DAT")


def parse_clrmamepro(path: Path) -> dict[str, GameRecord]:
    raw = path.read_bytes()
    text = raw.decode("utf-8-sig", errors="replace")
    games: dict[str, GameRecord] = {}
    starts = GAME_START.finditer(text)
    for match in starts:
        opening = text.find("(", match.start())
        closing = matching_paren(text, opening)
        block = text[opening + 1:closing]
        info = GAME_NAME.search(block)
        if not info:
            continue
        game_id = info.group(1).lower()
        description = info.group(2).strip()
        roms: list[RomRecord] = []
        for rom_match in ROM.finditer(block):
            filename = rom_match.group(1) or rom_match.group(2)
            roms.append(RomRecord(
                filename,
                int(rom_match.group(3)),
                int(rom_match.group(4), 16),
            ))
        if roms:
            if game_id in games:
                raise ValueError(f"Duplicate DAT game ID: {game_id}")
            games[game_id] = GameRecord(game_id, description, tuple(roms))
    if not games:
        raise ValueError("No ClrMAMEPro game entries found")
    return games


def file_stem(name: str) -> str:
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[0] if "." in base else base


def read_zip(path: Path) -> list[ZipRecord]:
    """Read and verify each ZIP member, calculating CRC32 from its contents."""
    records: list[ZipRecord] = []
    with zipfile.ZipFile(path) as archive:
        for item in archive.infolist():
            if item.is_dir():
                continue
            byte_count = 0
            checksum = 0
            with archive.open(item, "r") as stream:
                while chunk := stream.read(1024 * 1024):
                    byte_count += len(chunk)
                    checksum = zlib.crc32(chunk, checksum)
            if byte_count != item.file_size or (checksum & 0xFFFFFFFF) != item.CRC:
                raise ValueError(f"ZIP integrity check failed for {item.filename}")
            records.append(ZipRecord(item.filename, byte_count, checksum & 0xFFFFFFFF))
    return records


def audit(game: GameRecord, actual: Iterable[ZipRecord]) -> dict:
    actual_items = list(actual)
    by_name: dict[str, ZipRecord] = {}
    by_stem: dict[str, list[ZipRecord]] = {}
    for item in actual_items:
        by_name.setdefault(item.name.lower(), item)
        by_stem.setdefault(file_stem(item.name).lower(), []).append(item)

    matched: list[dict] = []
    missing: list[str] = []
    wrong_size: list[dict] = []
    wrong_crc: list[dict] = []

    for expected in game.roms:
        found = by_name.get(expected.name.lower())
        alias = False
        if found is None:
            candidates = by_stem.get(file_stem(expected.name).lower(), [])
            if len(candidates) != 1:
                missing.append(expected.name + (" (ambiguous stem)" if candidates else ""))
                continue
            found = candidates[0]
            alias = True
        row = {
            "expected": expected.name,
            "actual": found.name,
            "extension_alias": alias,
            "expected_size": expected.size,
            "actual_size": found.size,
            "expected_crc32": f"{expected.crc32:08x}",
            "actual_crc32": f"{found.crc32:08x}",
        }
        if found.size != expected.size:
            wrong_size.append(row)
        elif found.crc32 != expected.crc32:
            wrong_crc.append(row)
        else:
            matched.append(row)
    return {
        "set": game.name,
        "description": game.description,
        "expected_count": len(game.roms),
        "matched": matched,
        "missing": missing,
        "wrong_size": wrong_size,
        "wrong_crc": wrong_crc,
    }


def compare_profile(actual: list[ZipRecord], profile_path: Path) -> dict:
    profile = json.loads(profile_path.read_text(encoding="utf-8"))
    by_stem: dict[str, list[ZipRecord]] = {}
    for item in actual:
        by_stem.setdefault(file_stem(item.name).lower(), []).append(item)
    results = []
    for expected in profile.get("roms", []):
        stem = file_stem(expected["name"]).lower()
        candidates = by_stem.get(stem, [])
        if len(candidates) != 1:
            results.append({"name": expected["name"], "status": "missing-or-ambiguous"})
            continue
        found = candidates[0]
        size_ok = found.size == int(expected["size"])
        crc_ok = found.crc32 == int(expected["crc32"], 16)
        results.append({
            "name": expected["name"],
            "actual_name": found.name,
            "size_match": size_ok,
            "crc_match": crc_ok,
            "expected_size": int(expected["size"]),
            "actual_size": found.size,
            "expected_crc32": expected["crc32"].lower(),
            "actual_crc32": f"{found.crc32:08x}",
            "status": "match" if size_ok and crc_ok else "different-content-or-layout",
        })
    return {
        "profile": profile.get("profile"),
        "source": profile.get("source"),
        "results": results,
    }


def print_report(report: dict, profile_report: dict | None) -> None:
    print(f"DAT set: {report['set']} — {report['description']}")
    print(
        f"DAT audit: {len(report['matched'])} matched; "
        f"{len(report['missing'])} missing; "
        f"{len(report['wrong_size'])} wrong size; "
        f"{len(report['wrong_crc'])} wrong CRC."
    )
    for row in report["matched"]:
        alias = f" (archive: {row['actual']})" if row["extension_alias"] else ""
        print(f"  OK   {row['expected']}{alias}")
    for label, key in (("MISSING", "missing"), ("SIZE", "wrong_size"), ("CRC", "wrong_crc")):
        for row in report[key]:
            if isinstance(row, str):
                print(f"  {label:6} {row}")
            else:
                print(
                    f"  {label:6} {row['expected']} <= {row['actual']} "
                    f"size {row['actual_size']}/{row['expected_size']} "
                    f"CRC {row['actual_crc32']}/{row['expected_crc32']}"
                )
    if profile_report:
        print(f"\nReference profile: {profile_report['profile']}")
        print(f"Source: {profile_report['source']}")
        for row in profile_report["results"]:
            print(
                f"  {row['status']:30} {row['name']} "
                f"actual={row.get('actual_crc32', 'n/a')} "
                f"expected={row.get('expected_crc32', 'n/a')}"
            )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="Input ROM ZIP (read-only)")
    parser.add_argument("--dat", type=Path, required=True, help="ClrMAMEPro DAT file")
    parser.add_argument("--set", dest="set_id", required=True, help="DAT set ID, e.g. mslug")
    parser.add_argument("--profile", type=Path, help="Optional JSON reference profile")
    parser.add_argument("--json", action="store_true", help="Print machine-readable JSON")
    args = parser.parse_args(argv)

    try:
        games = parse_clrmamepro(args.dat)
        game = games.get(args.set_id.lower())
        if game is None:
            raise ValueError(f"Set {args.set_id!r} is not present in {args.dat}")
        actual = read_zip(args.archive)
        report = audit(game, actual)
        reference = compare_profile(actual, args.profile) if args.profile else None
        if args.json:
            print(json.dumps({"dat_audit": report, "reference_comparison": reference}, indent=2))
        else:
            print_report(report, reference)
        return 0 if not report["missing"] and not report["wrong_size"] and not report["wrong_crc"] else 2
    except (OSError, ValueError, zipfile.BadZipFile, json.JSONDecodeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
