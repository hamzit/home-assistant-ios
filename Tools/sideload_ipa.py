#!/usr/bin/env python3
"""Package and check the unsigned iPhone app produced by the sideload workflow."""

import argparse
import plistlib
import stat
import struct
import sys
import unicodedata
import zipfile
import zlib
from pathlib import Path
from xml.parsers.expat import ExpatError


def require(condition, message):
    if not condition:
        raise ValueError(message)


def pack(staging, ipa):
    with zipfile.ZipFile(ipa, "w", zipfile.ZIP_DEFLATED, allowZip64=False) as archive:
        for path in sorted(staging.rglob("*")):
            require(not path.is_symlink(), f"Unexpected symbolic link: {path}")
            require(path.is_file() or path.is_dir(), f"Unexpected file type: {path}")
            # ZipFile marks non-ASCII names as UTF-8 and preserves Unix file modes.
            archive.write(path, path.relative_to(staging).as_posix())


def validate_macho(binary, *, dylib=False):
    require(len(binary) >= 32, "Truncated Mach-O header")
    magic, cpu, _, kind, count, size, _, _ = struct.unpack_from("<8I", binary)
    # MH_MAGIC_64, CPU_TYPE_ARM64, MH_DYLIB or MH_EXECUTE
    expected_kind = 6 if dylib else 2
    require((magic, cpu, kind) == (0xFEEDFACF, 0x0100000C, expected_kind),
            f"Expected a thin ARM64 Mach-O {'dylib' if dylib else 'executable'}")

    offset = 32
    end = offset + size
    require(end <= len(binary) and count <= size // 8, "Invalid Mach-O load command table")
    platforms = set()
    entry_point = None
    text_end = 0
    for _ in range(count):
        require(offset + 8 <= end, "Truncated Mach-O load command")
        command, length = struct.unpack_from("<2I", binary, offset)
        require(length >= 8 and length % 8 == 0 and offset + length <= end,
                "Invalid Mach-O load command size")
        if command in (0x21, 0x2C):  # LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64
            require(length >= (24 if command == 0x2C else 20), "Invalid encryption command")
            cryptid, = struct.unpack_from("<I", binary, offset + 16)
            require(cryptid == 0, f"Executable is encrypted (cryptid={cryptid})")
        elif command == 0x32:  # LC_BUILD_VERSION
            require(length >= 24, "Invalid build version command")
            platform, _, _, tools = struct.unpack_from("<4I", binary, offset + 8)
            require(length == 24 + tools * 8, "Invalid build version tool table")
            platforms.add(platform)
        elif command == 0x19:  # LC_SEGMENT_64
            require(length >= 72, "Invalid 64-bit segment command")
            name, _, _, file_offset, file_size, _, protection, sections, _ = (
                struct.unpack_from("<16s4Q4I", binary, offset + 8)
            )
            require(length == 72 + sections * 80 and file_offset + file_size <= len(binary),
                    "Invalid 64-bit segment range or section table")
            if name.rstrip(b"\0") == b"__TEXT" and file_offset == 0 and protection & 4:
                text_end = file_size
        elif command == 0x80000028:  # LC_MAIN
            require(length == 24 and entry_point is None, "Invalid executable entry command")
            entry_point, = struct.unpack_from("<Q", binary, offset + 8)
        offset += length

    require(offset == end, "Mach-O load command size mismatch")
    require(platforms == {2}, "Mach-O must target iOS devices (PLATFORM_IOS)")
    if not dylib:
        require(entry_point is not None and end <= entry_point < text_end,
                "Mach-O entry point is outside the executable __TEXT segment")


def validate(ipa):
    with zipfile.ZipFile(ipa) as archive:
        entries = {}
        folded_paths = set()
        for member in archive.infolist():
            name = member.filename
            path = name.removesuffix("/")
            parts = path.split("/")
            require(name == member.orig_filename and "\\" not in name
                    and parts[0] == "Payload" and not {"", ".", ".."}.intersection(parts),
                    f"Invalid IPA path: {member.orig_filename!r}")
            require(name.isascii() or member.flag_bits & 0x800,
                    f"ZIP path lacks the UTF-8 flag: {name!r}")
            require(member.flag_bits & 1 == 0
                    and member.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
                    and member.extract_version <= 20,
                    f"Unsupported ZIP format for {name!r}")
            mode = member.external_attr >> 16
            require(stat.S_ISDIR(mode) if member.is_dir() else stat.S_ISREG(mode),
                    f"Unexpected ZIP entry type: {name!r}")
            folded = unicodedata.normalize("NFC", path).casefold()
            require(folded not in folded_paths, f"Duplicate or colliding ZIP path: {name!r}")
            folded_paths.add(folded)
            entries[path] = member

        require("Payload" in entries and entries["Payload"].is_dir(), "Missing Payload directory")
        apps = [path for path in entries if path.count("/") == 1]
        require(len(apps) == 1 and apps[0].endswith(".app") and entries[apps[0]].is_dir(),
                "Payload must contain exactly one .app directory")
        app = apps[0]
        for path in entries:
            if "/" in path:
                parent = path.rsplit("/", 1)[0]
                require(parent in entries and entries[parent].is_dir(),
                        f"Missing parent directory for {path!r}")

        damaged = archive.testzip()
        require(damaged is None, f"ZIP CRC check failed for {damaged!r}")

        plist_path = f"{app}/Info.plist"
        require(plist_path in entries and not entries[plist_path].is_dir(),
                f"Missing {plist_path}")
        info = plistlib.loads(archive.read(entries[plist_path]))
        require(isinstance(info, dict) and info.get("CFBundlePackageType") == "APPL",
                "Info.plist must describe an APPL bundle")
        identifier = info.get("CFBundleIdentifier")
        require(identifier == "xyz.hamzit.HomeAssistant.dev",
                f"Unexpected CFBundleIdentifier: {identifier!r}")
        executable = info.get("CFBundleExecutable")
        require(isinstance(executable, str) and executable not in ("", ".", "..")
                and not any(char in executable for char in ("/", "\\", "\0")),
                f"Invalid CFBundleExecutable: {executable!r}")
        # Look up the literal ZIP member so case-insensitive or normalization-insensitive
        # filesystems cannot mask a mismatch.
        executable_path = f"{app}/{executable}"
        member = entries.get(executable_path)
        require(member is not None and not member.is_dir(),
                f"bundle_main_missing: exact ZIP path {executable_path!r} from CFBundleExecutable")
        require((member.external_attr >> 16) & 0o111, f"Missing execute bit on {executable_path!r}")
        validate_macho(archive.read(member))
        shared_path = f"{app}/Frameworks/Shared.framework/Shared"
        shared = entries.get(shared_path)
        require(shared is not None and not shared.is_dir(), f"Missing {shared_path}")
        require((shared.external_attr >> 16) & 0o111, f"Missing execute bit on {shared_path!r}")
        try:
            validate_macho(archive.read(shared), dylib=True)
        except ValueError as error:
            raise ValueError(f"{shared_path}: {error}") from error

        print(f"Validated {ipa}: {identifier}, executable {executable_path!r}, unencrypted ARM64 iOS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    pack_parser = commands.add_parser("pack")
    pack_parser.add_argument("staging", type=Path)
    pack_parser.add_argument("ipa", type=Path)
    commands.add_parser("validate").add_argument("ipa", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "pack":
            pack(args.staging, args.ipa)
        else:
            validate(args.ipa)
    except (OSError, ValueError, ExpatError, zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error) as error:
        print(f"IPA {args.command} failed for {args.ipa}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
