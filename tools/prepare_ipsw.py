#!/usr/bin/env python3
"""
prepare_ipsw.py — IPSW & Processed iOS Artifact Builder for iOS 11.4.1 (15G77 / iPhone9,1 / D10AP)

Key guarantees (no dummy-as-complete reporting):
  1. Verifies IPSW integrity (SHA-256) and reads BuildManifest.plist for D10AP.
  2. Parses ASN.1 DER IMG4/IM4P containers and decompresses LZFSE (`bvx2`/`bvx1`/`bvxn`) or
     Apple LZSS (`complzss`). Refuses to write compressed/encrypted bytes as `kernelcache.raw`.
  3. Validates real 64-bit ARM64 Mach-O segments (`__TEXT`, `__TEXT_EXEC`, etc.) and locates the
     real `LC_UNIXTHREAD` / `LC_MAIN` entry point.
  4. Parses Apple binary DeviceTree to extract actual `model` / `compatible` / `board-id` metadata.
  5. Converts Apple UDIF (`koly`) DMG to raw block image `ios11_rootfs.img` using `dmg2img` or the
     built-in UDIF `blkx`/`mish` decompressor (raw, zero, zlib, bz2, lzfse) and verifies GPT/HFS+/APFS
     magic bytes (`EFI PART`, `H+`, `HX`, `NXSB`).
  6. Records kernel patches separately from diagnostic anchors; writes `rootfs/` launchd overrides
     (including `com.apple.purplebuddy.plist` Setup Wizard skip) as clearly labeled paravirt overrides.
"""

from __future__ import annotations

import argparse
import bz2
import hashlib
import json
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

IPSW_OFFICIAL_URL = (
    "https://updates.cdn-apple.com/2018/ios/"
    "091-74947-20180709-8142FEBA-7C1C-11E8-B207-AC5B544C24EB/"
    "iPhone_4.7_P3_11.0_11.4.1_15G77_Restore.ipsw"
)
IPSW_OFFICIAL_SHA256 = "898bf7b3a96abe2631a5ea1832fc279286761e031c432f992081e3d5b7bae116"
TARGET_PRODUCT_TYPE = "iPhone9,1"
TARGET_BOARD_CONFIG = "D10AP"
TARGET_BUILD_VERSION = "15G77"
TARGET_IOS_VERSION = "11.4.1"
APPLE_A10_TIMEBASE_HZ = 24_000_000
APPLE_A10_CLOCK_HZ = 2_340_000_000
APPLE_A10_BUS_CLOCK_HZ = 100_000_000
APPLE_A10_MEM_CLOCK_HZ = 1_600_000_000

PARAVIRT_OVERRIDE_TARGETS = [
    "/usr/libexec/awdd",
    "/System/Library/PrivateFrameworks/AggregateDictionary.framework/Support/aggregated",
    "/System/Library/PrivateFrameworks/CrashReporterSupport.framework/SubmitDiagInfo",
    "/System/Library/CoreServices/ReportCrash",
    "/usr/libexec/symptomsd",
    "/usr/libexec/diagnosticd",
    "/System/Library/PrivateFrameworks/CoreAnalytics.framework/Support/analyticsd",
    "/usr/libexec/duetexpertd",
    "/System/Library/CoreServices/powerd.bundle/powerd",
    "/usr/libexec/thermalmonitord",
    "/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter",
    "/usr/libexec/locationd",
    "/usr/libexec/biometrickitd",
    "/usr/sbin/bluetoothd",
    "/usr/libexec/nfcd",
    "/usr/sbin/WirelessRadioManagerd",
    "/usr/libexec/mobileactivationd",
    "/System/Library/PrivateFrameworks/CloudKitDaemon.framework/Support/cloudd",
    "/Applications/Setup.app/Setup",
]

# Legacy alias preserved for external imports
DUMMY_STUB_TARGETS = PARAVIRT_OVERRIDE_TARGETS

KEPT_ESSENTIAL_SERVICES = [
    "launchd",
    "xpcproxy",
    "backboardd",
    "SpringBoard",
    "configd",
    "mDNSResponder",
    "UserEventAgent",
    "installd",
    "containermanagerd",
]

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64_ALL = 0x00000000
MH_EXECUTE = 0x2
MH_NOUNDEFS = 0x1
MH_DYLDLINK = 0x4
MH_PIE = 0x200000

LC_UNIXTHREAD = 0x5
LC_LOAD_DYLIB = 0xC
LC_LOAD_DYLINKER = 0xE
LC_SEGMENT_64 = 0x19
LC_MAIN = 0x80000028

UDIF_KOLY_MAGIC = b"koly"
UDIF_MISH_MAGIC = b"mish"
UDIF_BLOCK_ZERO = 0x00000000
UDIF_BLOCK_RAW = 0x00000001
UDIF_BLOCK_IGNORE = 0x00000002
UDIF_BLOCK_ZLIB = 0x80000005
UDIF_BLOCK_BZ2 = 0x80000006
UDIF_BLOCK_LZFSE = 0x80000007
UDIF_BLOCK_COMMENT = 0x7FFFFFFE
UDIF_BLOCK_TERMINATOR = 0xFFFFFFFF


@dataclass
class Im4pContainer:
    magic: str
    fourcc: str
    description: str
    payload: bytes
    compressed_hint: str


@dataclass
class MachOInspection:
    valid_arm64_macho: bool
    ncmds: int
    segment_count: int
    segment_names: List[str]
    min_virt: int
    max_virt: int
    entry_pc_virt: int
    entry_kind: str
    error: str = ""


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(4 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _encode_der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _encode_der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _encode_der_length(len(value)) + value


def _read_der_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    if offset >= len(data):
        raise ValueError("Unexpected EOF while parsing DER TLV")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Missing DER length byte")
    length_byte = data[offset]
    offset += 1
    if length_byte & 0x80:
        num_len_bytes = length_byte & 0x7F
        if num_len_bytes == 0 or offset + num_len_bytes > len(data):
            raise ValueError("Invalid DER multi-byte length")
        length = int.from_bytes(data[offset : offset + num_len_bytes], "big")
        offset += num_len_bytes
    else:
        length = length_byte
    if offset + length > len(data):
        raise ValueError(f"DER value exceeds buffer ({offset + length} > {len(data)})")
    val = data[offset : offset + length]
    return tag, val, offset + length


def parse_im4p_or_img4(raw: bytes) -> Im4pContainer:
    """Parses an Apple IMG4 or IM4P DER container and returns the inner IM4P payload."""
    tag, seq_body, _ = _read_der_tlv(raw, 0)
    if tag != 0x30:
        raise ValueError(f"Expected ASN.1 SEQUENCE (0x30), got 0x{tag:02x}")

    pos = 0
    tag0, val0, pos = _read_der_tlv(seq_body, pos)
    if tag0 != 0x16:
        raise ValueError(f"Expected IA5String magic (0x16), got 0x{tag0:02x}")
    magic = val0.decode("ascii", errors="replace")

    if magic == "IMG4":
        tag_im4p, im4p_seq, _ = _read_der_tlv(seq_body, pos)
        if tag_im4p != 0x30:
            raise ValueError("IMG4 container missing inner IM4P SEQUENCE")
        return parse_im4p_or_img4(_encode_der_tlv(0x30, im4p_seq))

    if magic != "IM4P":
        raise ValueError(f"Unsupported Apple container magic: {magic}")

    _, fourcc_bytes, pos = _read_der_tlv(seq_body, pos)
    _, desc_bytes, pos = _read_der_tlv(seq_body, pos)
    _, payload, _ = _read_der_tlv(seq_body, pos)

    if payload.startswith((b"bvx2", b"bvx1", b"bvxn", b"bvx-")):
        comp = "lzfse-bvx"
    elif payload.startswith(b"complzss"):
        comp = "lzss"
    elif len(payload) >= 4 and struct.unpack_from("<I", payload, 0)[0] == MH_MAGIC_64:
        comp = "macho-raw"
    else:
        comp = "raw-or-encrypted"

    return Im4pContainer(
        magic=magic,
        fourcc=fourcc_bytes.decode("ascii", errors="replace"),
        description=desc_bytes.decode("ascii", errors="replace"),
        payload=payload,
        compressed_hint=comp,
    )


def build_synthetic_im4p(fourcc: str, description: str, payload: bytes) -> bytes:
    body = (
        _encode_der_tlv(0x16, b"IM4P")
        + _encode_der_tlv(0x16, fourcc.encode("ascii"))
        + _encode_der_tlv(0x16, description.encode("ascii"))
        + _encode_der_tlv(0x04, payload)
    )
    return _encode_der_tlv(0x30, body)


def decode_complzss(data: bytes) -> bytes:
    header_size = 384
    if len(data) < header_size or not data.startswith(b"complzss"):
        raise ValueError("Invalid complzss payload")

    expected_adler, unpacked_size, packed_size = struct.unpack_from(">III", data, 8)
    if unpacked_size == 0 or header_size + packed_size > len(data):
        raise ValueError("Invalid complzss size metadata")

    n = 4096
    f = 18
    threshold = 2
    text_buf = bytearray([0x20] * (n + f - 1))
    r = n - f
    flags = 0
    out = bytearray()
    src_idx = header_size
    src_end = src_idx + packed_size

    while src_idx < src_end and len(out) < unpacked_size:
        flags >>= 1
        if (flags & 0x100) == 0:
            if src_idx >= src_end:
                break
            flags = data[src_idx] | 0xFF00
            src_idx += 1
        if flags & 1:
            if src_idx >= src_end:
                break
            c = data[src_idx]
            src_idx += 1
            out.append(c)
            text_buf[r] = c
            r = (r + 1) & (n - 1)
        else:
            if src_idx + 2 > src_end:
                break
            i_byte = data[src_idx]
            j_byte = data[src_idx + 1]
            src_idx += 2
            pos = i_byte | ((j_byte & 0xF0) << 4)
            match_len = (j_byte & 0x0F) + threshold
            for k in range(match_len + 1):
                if len(out) >= unpacked_size:
                    break
                c = text_buf[(pos + k) & (n - 1)]
                out.append(c)
                text_buf[r] = c
                r = (r + 1) & (n - 1)

    if len(out) != unpacked_size:
        raise ValueError(f"complzss decoded {len(out)} != expected {unpacked_size}")

    if expected_adler != 0:
        actual_adler = zlib.adler32(out) & 0xFFFFFFFF
        if actual_adler != expected_adler:
            raise ValueError("complzss Adler32 checksum mismatch")

    return bytes(out)


def decode_lzfse_payload(payload: bytes) -> Optional[bytes]:
    """Decompresses LZFSE (`bvx2`/`bvx1`/`bvxn`/`bvx-`) using `lzfse` CLI or `pylzfse`."""
    if payload.startswith(b"bvx-") and len(payload) >= 12:
        raw_size = struct.unpack_from("<I", payload, 4)[0]
        body_end = 8 + raw_size
        if body_end <= len(payload):
            return payload[8:body_end]

    lzfse_bin = shutil.which("lzfse")
    if lzfse_bin:
        with tempfile.TemporaryDirectory(prefix="lzfse_dec_") as td:
            in_p = Path(td) / "in.bvx2"
            out_p = Path(td) / "out.raw"
            in_p.write_bytes(payload)
            proc = subprocess.run(
                [lzfse_bin, "-decode", "-i", str(in_p), "-o", str(out_p)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0 and out_p.exists() and out_p.stat().st_size > 0:
                return out_p.read_bytes()

    try:
        import pylzfse  # type: ignore

        return pylzfse.decompress(payload)
    except Exception:
        return None


def decompress_im4p_payload(
    container: Im4pContainer,
    require_decompression: bool = True,
) -> Tuple[bytes, str]:
    """Decompresses IM4P payload (`complzss` or LZFSE `bvx*`). Refuses silent pass-through if compressed."""
    raw = container.payload
    if raw.startswith(b"complzss"):
        return decode_complzss(raw), "complzss-decoded"
    if raw.startswith((b"bvx2", b"bvx1", b"bvxn", b"bvx-")):
        decoded = decode_lzfse_payload(raw)
        if decoded:
            return decoded, "lzfse-decoded"
        if require_decompression:
            raise RuntimeError(
                f"IM4P '{container.fourcc}' uses Apple LZFSE ({raw[:4]!r}) but neither `lzfse` CLI nor `pylzfse` is available."
            )
        return raw, "lzfse-compressed-unpacked-failed"
    return raw, container.compressed_hint


def inspect_macho_arm64(blob: bytes) -> MachOInspection:
    if len(blob) < 32:
        return MachOInspection(False, 0, 0, [], 0, 0, 0, "none", "Buffer < 32 bytes")
    magic, cputype, _cpusub, _filetype, ncmds, sizeofcmds, _flags, _res = struct.unpack_from(
        "<IIIIIIII", blob, 0
    )
    if magic != MH_MAGIC_64:
        return MachOInspection(
            False, 0, 0, [], 0, 0, 0, "none",
            f"Not ARM64 Mach-O (magic=0x{magic:08x}, head={blob[:8]!r})"
        )
    if cputype != CPU_TYPE_ARM64:
        return MachOInspection(False, 0, 0, [], 0, 0, 0, "none", f"Unsupported cputype=0x{cputype:08x}")
    if 32 + sizeofcmds > len(blob):
        return MachOInspection(False, ncmds, 0, [], 0, 0, 0, "none", "Truncated Mach-O load commands")

    seg_names: List[str] = []
    min_virt = (1 << 64) - 1
    max_virt = 0
    entry_pc_virt = 0
    entry_kind = "none"
    off = 32
    cmd_end = 32 + sizeofcmds

    for _ in range(ncmds):
        if off + 8 > cmd_end:
            break
        cmd, cmdsize = struct.unpack_from("<II", blob, off)
        if cmdsize < 8 or off + cmdsize > cmd_end:
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            raw_segname, vmaddr, vmsize, _fileoff, _filesize = struct.unpack_from(
                "<16sQQQQ", blob, off + 8
            )
            segname = raw_segname.split(b"\x00", 1)[0].decode("ascii", errors="replace")
            seg_names.append(segname)
            if vmsize > 0 and vmaddr != 0:
                min_virt = min(min_virt, vmaddr)
                max_virt = max(max_virt, vmaddr + vmsize)
        elif cmd == LC_UNIXTHREAD and cmdsize >= 16 + 33 * 8:
            entry_pc_virt = struct.unpack_from("<Q", blob, off + 16 + 32 * 8)[0]
            entry_kind = "LC_UNIXTHREAD"
        elif cmd == LC_MAIN and cmdsize >= 24:
            entry_off = struct.unpack_from("<Q", blob, off + 8)[0]
            if entry_pc_virt == 0:
                entry_pc_virt = (min_virt + entry_off) if min_virt != (1 << 64) - 1 else entry_off
                entry_kind = "LC_MAIN"
        off += cmdsize

    if not seg_names or max_virt <= min_virt:
        return MachOInspection(False, ncmds, 0, seg_names, 0, 0, entry_pc_virt, entry_kind, "No valid LC_SEGMENT_64")

    return MachOInspection(
        valid_arm64_macho=True,
        ncmds=ncmds,
        segment_count=len(seg_names),
        segment_names=seg_names,
        min_virt=min_virt,
        max_virt=max_virt,
        entry_pc_virt=entry_pc_virt,
        entry_kind=entry_kind,
    )


def _parse_adt_node(blob: bytes, pos: int, depth: int = 0) -> Tuple[Dict[str, Any], int]:
    if depth > 32 or pos + 8 > len(blob):
        raise ValueError("Truncated Apple DeviceTree node header")
    n_props, n_children = struct.unpack_from("<II", blob, pos)
    pos += 8
    if (depth == 0 and n_props == 0) or n_props > 512 or n_children > 512:
        raise ValueError(f"Invalid Apple DeviceTree node header (props={n_props}, children={n_children})")

    props: Dict[str, bytes] = {}
    for _ in range(n_props):
        if pos + 36 > len(blob):
            raise ValueError("Truncated DeviceTree property header")
        raw_name = blob[pos : pos + 32]
        prop_name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="strict")
        if not prop_name or any(ord(c) < 0x20 or ord(c) >= 0x7F for c in prop_name):
            raise ValueError("Non-ASCII DeviceTree property name")
        prop_len = struct.unpack_from("<I", blob, pos + 32)[0] & 0x7FFFFFFF
        pos += 36
        padded_len = (prop_len + 3) & ~3
        if pos + padded_len > len(blob):
            raise ValueError(f"Truncated DeviceTree property value for '{prop_name}'")
        props[prop_name] = blob[pos : pos + prop_len]
        pos += padded_len

    children: List[Dict[str, Any]] = []
    for _ in range(n_children):
        child_node, pos = _parse_adt_node(blob, pos, depth + 1)
        children.append(child_node)

    return {"props": props, "children": children}, pos


def normalize_apple_devicetree_flags(blob: bytes) -> Tuple[bytes, int]:
    """
    Clears bit 31 (0x80000000 iBoot external/placeholder flag) from all DeviceTree
    property lengths in place so XNU's unmasked SecureDT walker reads valid child offsets.
    """
    buf = bytearray(blob)
    cleared = 0

    def _walk(pos: int, depth: int) -> int:
        nonlocal cleared
        if depth > 32 or pos + 8 > len(buf):
            raise ValueError("Truncated Apple DeviceTree node header")
        n_props, n_children = struct.unpack_from("<II", buf, pos)
        pos += 8
        if (depth == 0 and n_props == 0) or n_props > 512 or n_children > 512:
            raise ValueError(f"Invalid Apple DeviceTree node header (props={n_props}, children={n_children})")
        for _ in range(n_props):
            if pos + 36 > len(buf):
                raise ValueError("Truncated DeviceTree property header")
            raw_len = struct.unpack_from("<I", buf, pos + 32)[0]
            if raw_len & 0x80000000:
                struct.pack_into("<I", buf, pos + 32, raw_len & 0x7FFFFFFF)
                cleared += 1
            prop_len = raw_len & 0x7FFFFFFF
            pos += 36
            padded_len = (prop_len + 3) & ~3
            if pos + padded_len > len(buf):
                raise ValueError("Truncated DeviceTree property value")
            pos += padded_len
        for _ in range(n_children):
            pos = _walk(pos, depth + 1)
        return pos

    _walk(0, 0)
    return bytes(buf), cleared


def _serialize_adt_node(props: List[Tuple[str, bytes]], children: List[bytes]) -> bytes:
    buf = bytearray(struct.pack("<II", len(props), len(children)))
    for k, v in props:
        name_field = k.encode("ascii")[:31].ljust(32, b"\x00")
        buf.extend(name_field)
        buf.extend(struct.pack("<I", len(v)))
        buf.extend(v)
        rem = len(v) % 4
        if rem:
            buf.extend(b"\x00" * (4 - rem))
    for ch in children:
        buf.extend(ch)
    return bytes(buf)


def _parse_adt_node_ordered(blob: bytes, pos: int, depth: int = 0) -> Tuple[Dict[str, Any], int]:
    if depth > 32 or pos + 8 > len(blob):
        raise ValueError("Truncated Apple DeviceTree node header")
    n_props, n_children = struct.unpack_from("<II", blob, pos)
    pos += 8
    if (depth == 0 and n_props == 0) or n_props > 512 or n_children > 512:
        raise ValueError(f"Invalid Apple DeviceTree node header (props={n_props}, children={n_children})")

    props: List[Tuple[str, bytes]] = []
    for _ in range(n_props):
        if pos + 36 > len(blob):
            raise ValueError("Truncated DeviceTree property header")
        raw_name = blob[pos : pos + 32]
        prop_name = raw_name.split(b"\x00", 1)[0].decode("ascii", errors="strict")
        if not prop_name or any(ord(c) < 0x20 or ord(c) >= 0x7F for c in prop_name):
            raise ValueError("Non-ASCII DeviceTree property name")
        prop_len = struct.unpack_from("<I", blob, pos + 32)[0] & 0x7FFFFFFF
        pos += 36
        padded_len = (prop_len + 3) & ~3
        if pos + padded_len > len(blob):
            raise ValueError(f"Truncated DeviceTree property value for '{prop_name}'")
        props.append((prop_name, blob[pos : pos + prop_len]))
        pos += padded_len

    children: List[Dict[str, Any]] = []
    for _ in range(n_children):
        child_node, pos = _parse_adt_node_ordered(blob, pos, depth + 1)
        children.append(child_node)

    return {"props": props, "children": children}, pos


def _serialize_adt_tree_ordered(node: Dict[str, Any]) -> bytes:
    child_blobs = [_serialize_adt_tree_ordered(ch) for ch in node["children"]]
    return _serialize_adt_node(node["props"], child_blobs)


def _decode_dt_uint(val: bytes) -> int:
    if len(val) >= 8:
        return struct.unpack_from("<Q", val, 0)[0]
    if len(val) >= 4:
        return struct.unpack_from("<I", val, 0)[0]
    return 0


def _encode_dt_uint_matching_len(value: int, orig_len: int) -> bytes:
    if orig_len >= 8:
        return struct.pack("<Q", value)
    return struct.pack("<I", value & 0xFFFFFFFF)


def _patch_dt_uint_prop(
    props: List[Tuple[str, bytes]],
    key: str,
    target_val: int,
    only_if_zero: bool,
    create_if_missing: bool,
    create_width: int = 4,
    widen_to_create_width: bool = False,
) -> bool:
    for idx, (k, v) in enumerate(props):
        if k == key:
            if len(v) > 8:
                return False  # Preserve vector/array clock properties
            cur_val = _decode_dt_uint(v)
            width = 8 if len(v) >= 8 else 4
            if widen_to_create_width and create_width >= 8 and width < 8:
                width = 8
            needs_width_fix = len(v) < width
            should_update = ((cur_val == 0) if only_if_zero else (cur_val != target_val)) or needs_width_fix
            if should_update:
                val_to_write = cur_val if (only_if_zero and cur_val != 0) else target_val
                props[idx] = (k, _encode_dt_uint_matching_len(val_to_write, width))
                return True
            return False
    if create_if_missing:
        props.append((key, _encode_dt_uint_matching_len(target_val, create_width)))
        return True
    return False


def _decode_dt_compat_list(val: bytes) -> str:
    return ",".join(p.decode("ascii", errors="replace") for p in val.split(b"\x00") if p)


def _is_wdt_device_node(node_name: str, compat_csv: str) -> bool:
    if node_name == "wdt" or node_name.startswith("wdt@") or node_name == "watchdog":
        return True
    return (
        "wdt," in compat_csv
        or "s5l8960x-wdt" in compat_csv
        or "wdt-t8010" in compat_csv
    )


def _is_pmgr_device_node(node_name: str, compat_csv: str) -> bool:
    if node_name == "pmgr" or node_name.startswith("pmgr@"):
        return True
    return (
        "pmgr," in compat_csv
        or "pmgr-t8010" in compat_csv
        or "pmgr-s5l" in compat_csv
    )


def _is_aic_device_node(node_name: str, compat_csv: str) -> bool:
    if node_name == "aic" or node_name.startswith("aic@"):
        return True
    return (
        "aic," in compat_csv
        or "aic-t8010" in compat_csv
        or "aic-s5l" in compat_csv
    )


def patch_apple_devicetree_clocks(
    blob: bytes,
    timebase_hz: int = APPLE_A10_TIMEBASE_HZ,
    fallback_clock_hz: int = APPLE_A10_CLOCK_HZ,
    bus_clock_hz: int = APPLE_A10_BUS_CLOCK_HZ,
    mem_clock_hz: int = APPLE_A10_MEM_CLOCK_HZ,
) -> Tuple[bytes, int]:
    """
    Patches `/cpus` and `/cpus/cpu*` DeviceTree 64-bit clocks (`timebase-frequency`,
    `clock-frequency`, `fixed-frequency`, `peripheral-frequency`, `bus-frequency`,
    `memory-frequency`), `/arm-io/wdt` (`clock-frequency` + `clock-ids`),
    `/arm-io` `"clock-frequencies"` uint32 array zeros, and zero scalar `/arm-io` clocks.
    """
    root, _ = _parse_adt_node_ordered(blob, 0, 0)
    patched_count = 0

    for child in root["children"]:
        c_name = ""
        for k, v in child["props"]:
            if k == "name":
                c_name = v.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                break
        if c_name == "cpus":
            for key, target, widen in (
                ("timebase-frequency", timebase_hz, False),
                ("clock-frequency", fallback_clock_hz, False),
                ("fixed-frequency", timebase_hz, True),
                ("peripheral-frequency", timebase_hz, True),
                ("bus-frequency", bus_clock_hz, True),
                ("memory-frequency", mem_clock_hz, True),
            ):
                if _patch_dt_uint_prop(
                    child["props"], key, target,
                    only_if_zero=True, create_if_missing=False,
                    create_width=8, widen_to_create_width=widen,
                ):
                    patched_count += 1

            for cpu_node in child["children"]:
                n_str = ""
                t_str = ""
                for k, v in cpu_node["props"]:
                    if k == "name":
                        n_str = v.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    elif k == "device_type":
                        t_str = v.split(b"\x00", 1)[0].decode("ascii", errors="replace")
                if not (t_str == "cpu" or n_str.startswith("cpu")):
                    continue

                if _patch_dt_uint_prop(
                    cpu_node["props"], "timebase-frequency", timebase_hz,
                    only_if_zero=False, create_if_missing=True, create_width=8,
                ):
                    patched_count += 1
                for key, target, widen in (
                    ("clock-frequency", fallback_clock_hz, False),
                    ("fixed-frequency", timebase_hz, True),
                    ("peripheral-frequency", timebase_hz, True),
                    ("bus-frequency", bus_clock_hz, True),
                    ("memory-frequency", mem_clock_hz, True),
                ):
                    if _patch_dt_uint_prop(
                        cpu_node["props"], key, target,
                        only_if_zero=True, create_if_missing=True,
                        create_width=8, widen_to_create_width=widen,
                    ):
                        patched_count += 1
        elif c_name == "arm-io":
            wdt_clock_id0: Optional[int] = None

            def _walk_arm_io(node: Dict[str, Any]) -> None:
                nonlocal patched_count, wdt_clock_id0
                props = node["props"]
                n_val = _find_ordered_prop(props, "name")
                c_val = _find_ordered_prop(props, "compatible")
                node_name = n_val.split(b"\x00", 1)[0].decode("ascii", errors="replace") if n_val else ""
                compat_csv = _decode_dt_compat_list(c_val) if c_val else ""
                if _is_wdt_device_node(node_name, compat_csv):
                    if _patch_dt_uint_prop(props, "clock-frequency", timebase_hz, only_if_zero=False, create_if_missing=True):
                        patched_count += 1
                    if _patch_dt_uint_prop(props, "timebase-frequency", timebase_hz, only_if_zero=True, create_if_missing=False):
                        patched_count += 1
                    clk_ids_b = _find_ordered_prop(props, "clock-ids")
                    if clk_ids_b is None or len(clk_ids_b) < 4:
                        _set_ordered_prop(props, "clock-ids", struct.pack("<I", 4))
                        patched_count += 1
                        wdt_clock_id0 = 4
                    else:
                        wdt_clock_id0 = struct.unpack_from("<I", clk_ids_b, 0)[0]
                else:
                    if _patch_dt_uint_prop(props, "clock-frequency", timebase_hz, only_if_zero=True, create_if_missing=False):
                        patched_count += 1
                    if _patch_dt_uint_prop(props, "timebase-frequency", timebase_hz, only_if_zero=True, create_if_missing=False):
                        patched_count += 1
                if _is_pmgr_device_node(node_name, compat_csv):
                    bridges_b = _find_ordered_prop(props, "#bridges")
                    bridge_count = _decode_dt_uint(bridges_b) if bridges_b is not None else 0
                    single_bs = _find_ordered_prop(props, "bridge-settings")
                    if single_bs is None and 0 < bridge_count <= 32:
                        missing_mask = 0
                        for bi in range(bridge_count):
                            if _find_ordered_prop(props, f"bridge-settings-{bi}") is None:
                                missing_mask |= (1 << bi)
                        if missing_mask != 0:
                            opt_b = _find_ordered_prop(props, "optional-bridge-mask")
                            cur_mask = _decode_dt_uint(opt_b) if opt_b is not None else 0
                            if opt_b is None or len(opt_b) < 4 or (cur_mask & missing_mask) != missing_mask:
                                _set_ordered_prop(props, "optional-bridge-mask", struct.pack("<I", cur_mask | missing_mask))
                                patched_count += 1
                    def _encode_cpu_freq_word(target_mhz: int) -> Tuple[int, int]:
                        if target_mhz <= 0:
                            target_mhz = 600
                        w = max(1, 0x03E80000 // target_mhz)
                        if (0x03E80000 // w) == target_mhz:
                            return w, target_mhz
                        if (0x03E80000 // (w + 1)) == target_mhz:
                            return w + 1, target_mhz
                        if w > 1 and (0x03E80000 // (w - 1)) == target_mhz:
                            return w - 1, target_mhz
                        return w, (0x03E80000 // w)

                    devices_b = _find_ordered_prop(props, "devices")
                    max_min_ps_by_dom: Dict[int, int] = {}
                    if devices_b is not None:
                        dev_cnt = len(devices_b) // 48
                        for di in range(dev_cnt):
                            off = di * 48
                            min_ps = devices_b[off]
                            dom_id = devices_b[off + 2]
                            dev_id = devices_b[off + 3]
                            if dev_id != 0 and 1 <= dom_id <= 8:
                                if dom_id not in max_min_ps_by_dom or min_ps > max_min_ps_by_dom[dom_id]:
                                    max_min_ps_by_dom[dom_id] = min_ps

                    has_mcc_ctrl = _find_ordered_prop(props, "function-mcc_ctrl") is not None
                    mcx_fast_b = _find_ordered_prop(props, "mcx-fast-cpu-frequency")
                    has_mcx_fast_prop = mcx_fast_b is not None and len(mcx_fast_b) >= 4
                    mcx_fast_target_mhz = _decode_dt_uint(mcx_fast_b) if has_mcx_fast_prop else 0
                    mcx_fast_exact_word, mcx_fast_exact_mhz = (
                        _encode_cpu_freq_word(mcx_fast_target_mhz) if mcx_fast_target_mhz > 0 else (0, 0)
                    )

                    def _parse_vvfc_freqs_mhz(prop_name: str) -> List[int]:
                        vb = _find_ordered_prop(props, prop_name)
                        if vb is None or len(vb) < 8:
                            return []
                        freqs: List[int] = []
                        for k in range(len(vb) // 8):
                            w0, w1 = struct.unpack_from("<II", vb, k * 8)
                            fmhz = w0 >> 16
                            pmw = w1 >> 16
                            if fmhz > 0 and pmw > 0 and fmhz not in freqs:
                                freqs.append(fmhz)
                        freqs.sort()
                        return freqs

                    ecore_vvfc_mhz = _parse_vvfc_freqs_mhz("ecore-static-vvfc")
                    pcore_vvfc_mhz = _parse_vvfc_freqs_mhz("pcore-static-vvfc")
                    has_vvfc_split = (
                        len(ecore_vvfc_mhz) > 0
                        and len(pcore_vvfc_mhz) > 0
                        and pcore_vvfc_mhz[0] < ecore_vvfc_mhz[-1]
                    )

                    def _matches_vvfc(freq_mhz: int, vvfc_list: List[int]) -> bool:
                        return any(0 <= (freq_mhz - v) < 2 for v in vvfc_list)

                    perf_domains_b = _find_ordered_prop(props, "perf-domains")
                    if perf_domains_b is not None:
                        pd_cnt = len(perf_domains_b) // 28
                        for pi in range(pd_cnt):
                            off = pi * 28
                            vs_id = perf_domains_b[off]
                            dom_type = perf_domains_b[off + 2]
                            raw_dom_id = perf_domains_b[off + 3]
                            dom_id = raw_dom_id if (1 <= raw_dom_id <= 8) else vs_id
                            if not (1 <= dom_id <= 8):
                                continue
                            vs_key = f"voltage-states{vs_id}"
                            vs_b = _find_ordered_prop(props, vs_key)
                            min_req = min(15, max_min_ps_by_dom[dom_id] + 1) if dom_id in max_min_ps_by_dom else 1
                            existing_slots = (len(vs_b) // 8) if vs_b is not None else 0

                            cur_states = 0
                            if vs_b is not None and len(vs_b) >= 8:
                                if dom_type == 1:
                                    n = 0
                                    for k in range(existing_slots):
                                        w0, w1 = struct.unpack_from("<II", vs_b, k * 8)
                                        if w0 == 0 or w1 == 0:
                                            break
                                        n += 1
                                    cur_states = n if n < 16 else 0
                                else:
                                    last_w0 = struct.unpack_from("<I", vs_b, (existing_slots - 1) * 8)[0]
                                    ps_cnt = last_w0 + 1
                                    all_w0 = [struct.unpack_from("<I", vs_b, j * 8)[0] for j in range(existing_slots)]
                                    if all(any(w0 >= k for w0 in all_w0) for k in range(ps_cnt)):
                                        cur_states = ps_cnt

                            need_mcx_match = (dom_id == 2 and dom_type == 1 and (has_mcx_fast_prop or has_mcc_ctrl))
                            use_vvfc_split = (dom_id == 2 and dom_type == 1 and has_vvfc_split)
                            has_exact_mcx = False
                            has_over_756 = False
                            max_cur_mhz = 0
                            cur_pcore_lowest = 0
                            cur_vvfc_aligned = True
                            if dom_type == 1 and vs_b is not None and cur_states > 0:
                                prev_mhz = 0
                                drop_count = 0
                                for k in range(cur_states):
                                    w0 = struct.unpack_from("<I", vs_b, k * 8)[0]
                                    mhz = (0x03E80000 // w0) if w0 != 0 else 0
                                    if k > 0 and mhz < prev_mhz:
                                        cur_pcore_lowest = k
                                        drop_count += 1
                                    prev_mhz = mhz
                                    if mhz > max_cur_mhz:
                                        max_cur_mhz = mhz
                                    if mhz > 756:
                                        has_over_756 = True
                                    if mcx_fast_exact_mhz > 0 and mhz == mcx_fast_exact_mhz:
                                        has_exact_mcx = True
                                if use_vvfc_split:
                                    if cur_pcore_lowest == 0 or drop_count != 1:
                                        cur_vvfc_aligned = False
                                    else:
                                        for k in range(cur_states):
                                            w0 = struct.unpack_from("<I", vs_b, k * 8)[0]
                                            mhz = (0x03E80000 // w0) if w0 != 0 else 0
                                            tbl = ecore_vvfc_mhz if k < cur_pcore_lowest else pcore_vvfc_mhz
                                            if not _matches_vvfc(mhz, tbl):
                                                cur_vvfc_aligned = False
                                                break
                                        if need_mcx_match and mcx_fast_exact_mhz > 0:
                                            if not any(
                                                (0x03E80000 // struct.unpack_from("<I", vs_b, k * 8)[0]) == mcx_fast_exact_mhz
                                                for k in range(cur_pcore_lowest, cur_states)
                                            ):
                                                cur_vvfc_aligned = False
                            elif use_vvfc_split:
                                cur_vvfc_aligned = False

                            mcx_mismatch = need_mcx_match and (
                                mcx_fast_target_mhz == 0 or not has_exact_mcx or not has_over_756
                            )

                            needs_patch = (
                                vs_b is None
                                or existing_slots == 0
                                or (len(vs_b) % 8) != 0
                                or cur_states < min_req
                                or (use_vvfc_split and not cur_vvfc_aligned)
                                or mcx_mismatch
                            )
                            if needs_patch:
                                if need_mcx_match and mcx_fast_target_mhz == 0:
                                    chosen_mhz = pcore_vvfc_mhz[-1] if use_vvfc_split else (max_cur_mhz if max_cur_mhz > 756 else 2340)
                                    mcx_fast_exact_word, mcx_fast_exact_mhz = _encode_cpu_freq_word(chosen_mhz)
                                    _set_ordered_prop(props, "mcx-fast-cpu-frequency", struct.pack("<I", mcx_fast_exact_mhz))
                                    mcx_fast_target_mhz = mcx_fast_exact_mhz
                                    patched_count += 1
                                elif need_mcx_match and mcx_fast_exact_mhz != mcx_fast_target_mhz:
                                    _set_ordered_prop(props, "mcx-fast-cpu-frequency", struct.pack("<I", mcx_fast_exact_mhz))
                                    mcx_fast_target_mhz = mcx_fast_exact_mhz
                                    patched_count += 1

                                target_slots = max(existing_slots, min_req)
                                if dom_type == 1:
                                    pairs: List[Tuple[int, int, int]] = []
                                    if use_vvfc_split:
                                        e_list = list(ecore_vvfc_mhz)
                                        p_list = list(pcore_vvfc_mhz)
                                        if len(e_list) + len(p_list) > 15:
                                            e_list = e_list[:3]
                                            p_list = p_list[: 15 - len(e_list)]
                                        for ei, emhz in enumerate(e_list):
                                            w0, act_mhz = _encode_cpu_freq_word(emhz)
                                            volt_mv = (625 + (ei * 200) // (len(e_list) - 1)) if len(e_list) > 1 else 700
                                            pairs.append((act_mhz, w0, volt_mv))
                                        for pj, pmhz in enumerate(p_list):
                                            w0, act_mhz = _encode_cpu_freq_word(pmhz)
                                            volt_mv = (680 + (pj * 380) // (len(p_list) - 1)) if len(p_list) > 1 else 940
                                            pairs.append((act_mhz, w0, volt_mv))
                                    else:
                                        if cur_states >= min_req and cur_states > 0 and vs_b is not None:
                                            for k in range(cur_states):
                                                w0, w1 = struct.unpack_from("<II", vs_b, k * 8)
                                                pairs.append((0x03E80000 // w0, w0, w1))
                                        else:
                                            base_cnt = min(14, max(min_req, min(target_slots, 7)))
                                            for k in range(base_cnt):
                                                nom_mhz = 2340 if base_cnt <= 1 else (600 + (k * (2340 - 600)) // (base_cnt - 1))
                                                w0, act_mhz = _encode_cpu_freq_word(nom_mhz)
                                                volt_mv = 620 + k * 60
                                                pairs.append((act_mhz, w0, volt_mv))

                                        if need_mcx_match and mcx_fast_exact_mhz > 0:
                                            if not any(m == mcx_fast_exact_mhz for m, _, _ in pairs):
                                                if len(pairs) < 15:
                                                    pairs.append((mcx_fast_exact_mhz, mcx_fast_exact_word, 880))
                                                else:
                                                    best_idx = min(range(len(pairs)), key=lambda i: abs(pairs[i][0] - mcx_fast_exact_mhz))
                                                    pairs[best_idx] = (mcx_fast_exact_mhz, mcx_fast_exact_word, pairs[best_idx][2])
                                            if not any(m > 756 for m, _, _ in pairs) and mcx_fast_exact_mhz <= 756:
                                                hi_w, hi_m = _encode_cpu_freq_word(2340)
                                                if len(pairs) < 15:
                                                    pairs.append((hi_m, hi_w, 1020))
                                                else:
                                                    pairs[-1] = (hi_m, hi_w, 1020)
                                            pairs.sort(key=lambda t: t[0])

                                    active_cnt = min(15, len(pairs))
                                    target_slots = max(target_slots, active_cnt)
                                    buf = bytearray(target_slots * 8)
                                    for k in range(active_cnt):
                                        _act_mhz, freq_word, volt_mv = pairs[k]
                                        struct.pack_into("<II", buf, k * 8, freq_word, volt_mv or (620 + k * 60))
                                else:
                                    target_slots = max(target_slots, 4)
                                    buf = bytearray(target_slots * 8)
                                    for k in range(target_slots):
                                        volt_mv = 650 + k * 50
                                        if vs_b is not None and (k * 8 + 8) <= len(vs_b):
                                            old_v = struct.unpack_from("<I", vs_b, k * 8 + 4)[0]
                                            if old_v != 0:
                                                volt_mv = old_v
                                        struct.pack_into("<II", buf, k * 8, k, volt_mv)
                                _set_ordered_prop(props, vs_key, bytes(buf))
                                patched_count += 1
                if _is_aic_device_node(node_name, compat_csv):
                    ipid_b = _find_ordered_prop(props, "ipid-mask")
                    if ipid_b is None:
                        _set_ordered_prop(props, "ipid-mask", b"\x00" * 44)
                        patched_count += 1
                    elif len(ipid_b) < 44:
                        _set_ordered_prop(props, "ipid-mask", ipid_b + b"\x00" * (44 - len(ipid_b)))
                        patched_count += 1
                for ch in node["children"]:
                    _walk_arm_io(ch)

            _walk_arm_io(child)

            if _patch_dt_uint_prop(child["props"], "usbphy-frequency", timebase_hz, only_if_zero=True, create_if_missing=False):
                patched_count += 1

            min_wdt_need = max(66, (wdt_clock_id0 - 256) + 1) if (wdt_clock_id0 is not None and wdt_clock_id0 >= 256) else 0
            clk_freqs_b = _find_ordered_prop(child["props"], "clock-frequencies")
            if clk_freqs_b is None and min_wdt_need > 0:
                _set_ordered_prop(child["props"], "clock-frequencies", struct.pack(f"<{min_wdt_need}I", *([timebase_hz] * min_wdt_need)))
                patched_count += min_wdt_need
            elif clk_freqs_b is not None and (len(clk_freqs_b) >= 4 or min_wdt_need > 0):
                count = max(len(clk_freqs_b) // 4, min_wdt_need)
                arr = bytearray(clk_freqs_b[: count * 4])
                if len(arr) < count * 4:
                    arr.extend(b"\x00" * (count * 4 - len(arr)))
                slots_patched = 0
                for idx in range(count):
                    cur_v = struct.unpack_from("<I", arr, idx * 4)[0]
                    if cur_v == 0:
                        struct.pack_into("<I", arr, idx * 4, timebase_hz)
                        slots_patched += 1
                if slots_patched > 0 or len(arr) != len(clk_freqs_b):
                    _set_ordered_prop(child["props"], "clock-frequencies", bytes(arr))
                    patched_count += max(slots_patched, 1)

    if patched_count == 0:
        return blob, 0
    return _serialize_adt_tree_ordered(root), patched_count


CHOSEN_RANDOM_SEED_BYTES = 64
CHOSEN_NVRAM_PROXY_BYTES = 8192
GUEST_DRAM_BASE = 0x800000000
GUEST_DRAM_SIZE = 1536 * 1024 * 1024


def _generate_random_seed(length: int = CHOSEN_RANDOM_SEED_BYTES) -> bytes:
    seed = bytearray(os.urandom(length))
    if not any(seed):
        seed[0] = 0xA5
        seed[-1] = 0x5A
    return bytes(seed)


def _build_default_apple_nvram_buffer() -> bytes:
    buf = bytearray(CHOSEN_NVRAM_PROXY_BYTES)
    blocks = CHOSEN_NVRAM_PROXY_BYTES // 16  # 0x200
    buf[0] = 0x70  # CHRP NVRAM "common" partition signature
    buf[2] = (blocks >> 8) & 0xFF
    buf[3] = blocks & 0xFF
    buf[4:10] = b"common"
    cksum = buf[0] + sum(buf[2:16])
    while cksum > 0xFF:
        cksum = (cksum & 0xFF) + (cksum >> 8)
    buf[1] = cksum & 0xFF
    return bytes(buf)


def _set_ordered_prop(props: List[Tuple[str, bytes]], key: str, value: bytes) -> None:
    for idx, (k, _) in enumerate(props):
        if k == key:
            props[idx] = (key, value)
            return
    props.append((key, value))


def _find_ordered_prop(props: List[Tuple[str, bytes]], key: str) -> Optional[bytes]:
    for k, v in props:
        if k == key:
            return v
    return None


def patch_apple_devicetree_chosen(
    blob: bytes,
    boot_args: str = "serial=3",
    debug_enabled: int = 0,
) -> Tuple[bytes, int]:
    """
    Populates `/chosen/random-seed` with 64 bytes of OS entropy (`os.urandom(64)`)
    so XNU `early_random()` succeeds, and guards adjacent `/chosen` properties
    (`nvram-proxy-data`, `firmware-version`, `boot-args`, `debug-enabled`,
    `secure-root-prefix`, etc.) against 0-byte placeholders.
    """
    root, _ = _parse_adt_node_ordered(blob, 0, 0)
    patched_count = 0

    chosen_node: Optional[Dict[str, Any]] = None
    for child in root["children"]:
        name_val = _find_ordered_prop(child["props"], "name")
        if name_val is not None and name_val.split(b"\x00", 1)[0] == b"chosen":
            chosen_node = child
            break

    if chosen_node is None:
        chosen_node = {"props": [("name", b"chosen\x00")], "children": []}
        root["children"].append(chosen_node)
        patched_count += 1

    cprops = chosen_node["props"]

    seed_val = _find_ordered_prop(cprops, "random-seed")
    if seed_val is None or len(seed_val) != CHOSEN_RANDOM_SEED_BYTES or not any(seed_val):
        _set_ordered_prop(cprops, "random-seed", _generate_random_seed(CHOSEN_RANDOM_SEED_BYTES))
        patched_count += 1

    nvram_val = _find_ordered_prop(cprops, "nvram-proxy-data")
    if nvram_val is None or len(nvram_val) < CHOSEN_NVRAM_PROXY_BYTES:
        _set_ordered_prop(cprops, "nvram-proxy-data", _build_default_apple_nvram_buffer())
        patched_count += 1

    fw_val = _find_ordered_prop(cprops, "firmware-version")
    if fw_val is None or len(fw_val.split(b"\x00", 1)[0]) == 0:
        _set_ordered_prop(cprops, "firmware-version", b"iBoot-4076.70.11\x00")
        patched_count += 1

    args_val = _find_ordered_prop(cprops, "boot-args")
    if args_val is None or len(args_val.split(b"\x00", 1)[0]) == 0:
        _set_ordered_prop(cprops, "boot-args", boot_args.encode("ascii") + b"\x00")
        patched_count += 1

    dbg_val = _find_ordered_prop(cprops, "debug-enabled")
    if dbg_val is None or len(dbg_val) < 4:
        _set_ordered_prop(cprops, "debug-enabled", struct.pack("<I", debug_enabled & 0xFFFFFFFF))
        patched_count += 1

    sec_val = _find_ordered_prop(cprops, "secure-root-prefix")
    if sec_val is None or len(sec_val) == 0:
        _set_ordered_prop(cprops, "secure-root-prefix", b"\x00")
        patched_count += 1

    chosen_uint_guards = [
        ("dram-base", 8, GUEST_DRAM_BASE),
        ("dram-size", 8, GUEST_DRAM_SIZE),
        ("unique-chip-id", 8, 0x0010D10A00015771),
        ("die-id", 8, 0x0010D10A00015771),
        ("security-domain", 4, 1),
        ("chip-epoch", 4, 1),
        ("system-trusted", 4, 1),
        ("production-cert", 4, 1),
        ("effective-production-status-ap", 4, 1),
        ("effective-security-mode-ap", 4, 1),
        ("mix-n-match-prevention-status", 4, 0),
        ("dram-vendor-id", 4, 1),
    ]
    for key, width, val in chosen_uint_guards:
        cur = _find_ordered_prop(cprops, key)
        if cur is not None and len(cur) < width:
            packed = struct.pack("<Q", val) if width == 8 else struct.pack("<I", val & 0xFFFFFFFF)
            _set_ordered_prop(cprops, key, packed)
            patched_count += 1

    if patched_count == 0:
        return blob, 0
    return _serialize_adt_tree_ordered(root), patched_count


def parse_apple_devicetree(blob: bytes) -> Dict[str, Any]:
    """
    Recursively parses an Apple DeviceTree (`n_properties`, `n_children`, followed by
    properties and preorder DFS children), validating root metadata and `/cpus/cpu0`.
    """
    if len(blob) < 8:
        return {"valid": False, "error": "DeviceTree < 8 bytes"}
    if blob[0] == 0x30 and (b"IM4P" in blob[:32] or b"IMG4" in blob[:32]):
        return {"valid": False, "error": "DeviceTree still wrapped in ASN.1 IM4P/IMG4 container"}

    try:
        root, _ = _parse_adt_node(blob, 0, 0)
    except Exception as exc:
        return {"valid": False, "error": str(exc)}

    raw_props: Dict[str, bytes] = root["props"]
    props: Dict[str, Any] = {}
    for prop_name, val in raw_props.items():
        if prop_name in ("model", "compatible", "target-type", "platform-name"):
            parts = [p.decode("ascii", errors="replace") for p in val.split(b"\x00") if p]
            props[prop_name] = parts if len(parts) > 1 else (parts[0] if parts else "")
        elif prop_name in ("chip-id", "board-id") and len(val) >= 4:
            props[prop_name] = hex(struct.unpack_from("<I", val, 0)[0])

    cpus_count = 0
    cpu0_found = False
    cpu0_reg: Optional[int] = None
    cpu0_id: Optional[int] = None
    cpu0_state = ""
    cpu0_timebase_hz = 0
    cpu0_clock_hz = 0
    cpus_timebase_hz: List[int] = []

    for child in root["children"]:
        cname = child["props"].get("name", b"").split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if cname != "cpus":
            continue
        for cpu in child["children"]:
            cprops = cpu["props"]
            n_str = cprops.get("name", b"").split(b"\x00", 1)[0].decode("ascii", errors="replace")
            t_str = cprops.get("device_type", b"").split(b"\x00", 1)[0].decode("ascii", errors="replace")
            if t_str == "cpu" or n_str.startswith("cpu"):
                cpus_count += 1
                tb_val = _decode_dt_uint(cprops.get("timebase-frequency", b""))
                clk_val = _decode_dt_uint(cprops.get("clock-frequency", b""))
                cpus_timebase_hz.append(tb_val)
                if not cpu0_found or n_str == "cpu0":
                    cpu0_found = True
                    reg_b = cprops.get("reg", b"")
                    if len(reg_b) >= 8:
                        cpu0_reg = struct.unpack_from("<Q", reg_b, 0)[0]
                    elif len(reg_b) >= 4:
                        cpu0_reg = struct.unpack_from("<I", reg_b, 0)[0]
                    id_b = cprops.get("cpu-id", b"")
                    if len(id_b) >= 4:
                        cpu0_id = struct.unpack_from("<I", id_b, 0)[0]
                    cpu0_state = cprops.get("state", b"").split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    cpu0_timebase_hz = tb_val
                    cpu0_clock_hz = clk_val
        break

    chosen_found = False
    chosen_random_seed_len = 0
    chosen_random_seed_nonzero = False
    chosen_nvram_len = 0
    chosen_firmware_version = ""
    chosen_boot_args = ""
    chosen_debug_enabled: Optional[int] = None
    chosen_secure_root_len = 0
    chosen_zero_len_props: List[str] = []

    for child in root["children"]:
        cname = child["props"].get("name", b"").split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if cname != "chosen":
            continue
        chosen_found = True
        ch_props = child["props"]
        seed_b = ch_props.get("random-seed", b"")
        chosen_random_seed_len = len(seed_b)
        chosen_random_seed_nonzero = len(seed_b) > 0 and any(seed_b)
        chosen_nvram_len = len(ch_props.get("nvram-proxy-data", b""))
        chosen_firmware_version = ch_props.get("firmware-version", b"").split(b"\x00", 1)[0].decode("ascii", errors="replace")
        chosen_boot_args = ch_props.get("boot-args", b"").split(b"\x00", 1)[0].decode("ascii", errors="replace")
        dbg_b = ch_props.get("debug-enabled", b"")
        if len(dbg_b) >= 4:
            chosen_debug_enabled = struct.unpack_from("<I", dbg_b, 0)[0]
        chosen_secure_root_len = len(ch_props.get("secure-root-prefix", b""))
        chosen_zero_len_props = [k for k, v in ch_props.items() if len(v) == 0]
        break

    arm_io_found = False
    arm_io_nodes_count = 0
    arm_io_clk_freqs_count = 0
    arm_io_clk_freqs_zero_count = 0
    wdt_found = False
    wdt_clock_hz = 0
    wdt_clock_ids: List[int] = []
    pmgr_found = False
    pmgr_bridge_count = 0
    pmgr_optional_bridge_mask = 0
    pmgr_perf_domains_count = 0
    pmgr_mcx_fast_cpu_mhz = 0
    pmgr_mcx_fast_state_found = False
    aic_found = False
    aic_ipid_mask_len = 0
    arm_io_zero_clock_nodes: List[str] = []

    for child in root["children"]:
        cname = child["props"].get("name", b"").split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if cname != "arm-io":
            continue
        arm_io_found = True
        clk_freqs_b = child["props"].get("clock-frequencies", b"")
        arm_io_clk_freqs_count = len(clk_freqs_b) // 4
        if arm_io_clk_freqs_count > 0:
            vals = struct.unpack_from(f"<{arm_io_clk_freqs_count}I", clk_freqs_b, 0)
            arm_io_clk_freqs_zero_count = sum(1 for v in vals if v == 0)

        def _inspect_arm_io(n: Dict[str, Any]) -> None:
            nonlocal arm_io_nodes_count, wdt_found, wdt_clock_hz, wdt_clock_ids
            nonlocal pmgr_found, pmgr_bridge_count, pmgr_optional_bridge_mask, pmgr_perf_domains_count
            nonlocal pmgr_mcx_fast_cpu_mhz, pmgr_mcx_fast_state_found
            nonlocal aic_found, aic_ipid_mask_len
            arm_io_nodes_count += 1
            nprops = n["props"]
            n_str = nprops.get("name", b"").split(b"\x00", 1)[0].decode("ascii", errors="replace")
            comp_str = _decode_dt_compat_list(nprops.get("compatible", b""))
            if "clock-frequency" in nprops and len(nprops["clock-frequency"]) <= 8:
                clk_v = _decode_dt_uint(nprops["clock-frequency"])
                if clk_v == 0:
                    arm_io_zero_clock_nodes.append(n_str or "<unnamed>")
            if _is_wdt_device_node(n_str, comp_str):
                wdt_found = True
                wdt_clock_hz = _decode_dt_uint(nprops.get("clock-frequency", b""))
                ids_b = nprops.get("clock-ids", b"")
                if len(ids_b) >= 4:
                    cnt = len(ids_b) // 4
                    wdt_clock_ids = list(struct.unpack_from(f"<{cnt}I", ids_b, 0))
            if _is_pmgr_device_node(n_str, comp_str):
                pmgr_found = True
                pmgr_bridge_count = _decode_dt_uint(nprops.get("#bridges", b""))
                pmgr_optional_bridge_mask = _decode_dt_uint(nprops.get("optional-bridge-mask", b""))
                pd_b = nprops.get("perf-domains", b"")
                pmgr_perf_domains_count = len(pd_b) // 28
                pmgr_mcx_fast_cpu_mhz = _decode_dt_uint(nprops.get("mcx-fast-cpu-frequency", b""))
                if pmgr_mcx_fast_cpu_mhz > 0:
                    for pi in range(pmgr_perf_domains_count):
                        off = pi * 28
                        vs_id = pd_b[off]
                        dom_type = pd_b[off + 2]
                        raw_dom_id = pd_b[off + 3]
                        dom_id = raw_dom_id if (1 <= raw_dom_id <= 8) else vs_id
                        if dom_id != 2 or dom_type != 1:
                            continue
                        vs_b = nprops.get(f"voltage-states{vs_id}", b"")
                        slots = len(vs_b) // 8
                        for k in range(min(slots, 15)):
                            w0 = struct.unpack_from("<I", vs_b, k * 8)[0]
                            if w0 == 0:
                                break
                            if (0x03E80000 // w0) == pmgr_mcx_fast_cpu_mhz:
                                pmgr_mcx_fast_state_found = True
                                break
            if _is_aic_device_node(n_str, comp_str):
                aic_found = True
                aic_ipid_mask_len = len(nprops.get("ipid-mask", b""))
            for ch in n["children"]:
                _inspect_arm_io(ch)

        _inspect_arm_io(child)
        break

    cpu0_fixed_hz = 0
    for child in root["children"]:
        cname = child["props"].get("name", b"").split(b"\x00", 1)[0].decode("ascii", errors="replace")
        if cname == "cpus":
            for cpu in child["children"]:
                cprops = cpu["props"]
                n_str = cprops.get("name", b"").split(b"\x00", 1)[0].decode("ascii", errors="replace")
                if n_str == "cpu0":
                    cpu0_fixed_hz = _decode_dt_uint(cprops.get("fixed-frequency", b""))
                    break
            break

    return {
        "valid": True,
        "root_properties": len(raw_props),
        "root_children": len(root["children"]),
        "metadata": props,
        "cpus_count": cpus_count,
        "cpu0_found": cpu0_found,
        "cpu0_reg": cpu0_reg,
        "cpu0_id": cpu0_id,
        "cpu0_state": cpu0_state,
        "cpu0_timebase_hz": cpu0_timebase_hz,
        "cpu0_clock_hz": cpu0_clock_hz,
        "cpu0_fixed_hz": cpu0_fixed_hz,
        "cpus_timebase_hz": cpus_timebase_hz,
        "chosen_found": chosen_found,
        "chosen_random_seed_len": chosen_random_seed_len,
        "chosen_random_seed_nonzero": chosen_random_seed_nonzero,
        "chosen_nvram_len": chosen_nvram_len,
        "chosen_firmware_version": chosen_firmware_version,
        "chosen_boot_args": chosen_boot_args,
        "chosen_debug_enabled": chosen_debug_enabled,
        "chosen_secure_root_len": chosen_secure_root_len,
        "chosen_zero_len_props": chosen_zero_len_props,
        "arm_io_found": arm_io_found,
        "arm_io_nodes_count": arm_io_nodes_count,
        "arm_io_clk_freqs_count": arm_io_clk_freqs_count,
        "arm_io_clk_freqs_zero_count": arm_io_clk_freqs_zero_count,
        "wdt_found": wdt_found,
        "wdt_clock_hz": wdt_clock_hz,
        "wdt_clock_ids": wdt_clock_ids,
        "pmgr_found": pmgr_found,
        "pmgr_bridge_count": pmgr_bridge_count,
        "pmgr_optional_bridge_mask": pmgr_optional_bridge_mask,
        "pmgr_perf_domains_count": pmgr_perf_domains_count,
        "pmgr_mcx_fast_cpu_mhz": pmgr_mcx_fast_cpu_mhz,
        "pmgr_mcx_fast_state_found": pmgr_mcx_fast_state_found,
        "aic_found": aic_found,
        "aic_ipid_mask_len": aic_ipid_mask_len,
        "arm_io_zero_clock_nodes": arm_io_zero_clock_nodes,
    }


def build_synthetic_devicetree(model: str = "iPhone9,1", compatible: str = "D10AP") -> bytes:
    """Builds a real binary Apple DeviceTree with `/cpus/cpu0`, `/chosen`, and `/arm-io/wdt` placeholders."""
    cpu0_blob = _serialize_adt_node(
        [
            ("name", b"cpu0\x00"),
            ("device_type", b"cpu\x00"),
            ("reg", struct.pack("<I", 0)),
            ("cpu-id", struct.pack("<I", 0)),
            ("state", b"running\x00"),
            ("timebase-frequency", struct.pack("<I", 24000000)),
        ],
        [],
    )
    cpus_blob = _serialize_adt_node([("name", b"cpus\x00")], [cpu0_blob])
    chosen_blob = _serialize_adt_node(
        [
            ("name", b"chosen\x00"),
            ("random-seed", b""),
            ("nvram-proxy-data", b""),
            ("firmware-version", b""),
            ("boot-args", b""),
            ("debug-enabled", b""),
            ("secure-root-prefix", b""),
        ],
        [],
    )
    wdt_blob = _serialize_adt_node(
        [
            ("name", b"wdt\x00"),
            ("compatible", b"wdt,t8010\x00wdt,s5l8960x\x00"),
            ("reg", struct.pack("<QQ", 0x102B0000, 0x4000)),
            ("clock-frequency", struct.pack("<I", 0)),
        ],
        [],
    )
    uart0_blob = _serialize_adt_node(
        [
            ("name", b"uart0\x00"),
            ("compatible", b"uart-1,samsung\x00"),
            ("reg", struct.pack("<QQ", 0x0A0C0000, 0x1000)),
            ("clock-frequency", struct.pack("<I", 0)),
        ],
        [],
    )
    arm_io_blob = _serialize_adt_node(
        [
            ("name", b"arm-io\x00"),
            ("ranges", struct.pack("<QQQ", 0, 0x200000000, 0x20000000)),
        ],
        [wdt_blob, uart0_blob],
    )
    root_entries: List[Tuple[str, bytes]] = [
        ("name", b"device-tree\x00"),
        ("model", model.encode("ascii") + b"\x00"),
        ("compatible", (compatible + "\x00AppleARM64").encode("ascii") + b"\x00"),
        ("target-type", compatible.encode("ascii") + b"\x00"),
        ("board-id", struct.pack("<I", 0x08)),
        ("chip-id", struct.pack("<I", 0x8010)),
    ]
    return _serialize_adt_node(root_entries, [cpus_blob, chosen_blob, arm_io_blob])


def build_dummy_arm64_macho_stub(service_name: str) -> bytes:
    """
    Constructs an 8 KiB 64-bit ARM64 Mach-O (`MH_EXECUTE`) launchd daemon override stub.
    Used strictly for non-essential telemetry/absent-silicon daemon replacement inside `rootfs/`.
    """
    page_size = 4096
    total_size = page_size * 2
    buf = bytearray(total_size)

    ncmds = 6
    sizeofcmds = 72 + 152 + 72 + 32 + 56 + 24
    header_size = 32
    flags = MH_NOUNDEFS | MH_DYLDLINK | MH_PIE

    struct.pack_into(
        "<IIIIIIII",
        buf,
        0,
        MH_MAGIC_64,
        CPU_TYPE_ARM64,
        CPU_SUBTYPE_ARM64_ALL,
        MH_EXECUTE,
        ncmds,
        sizeofcmds,
        flags,
        0,
    )

    off = header_size
    struct.pack_into("<II16sQQQQIIII", buf, off, LC_SEGMENT_64, 72, b"__PAGEZERO", 0, 0x100000000, 0, 0, 0, 0, 0, 0)
    off += 72

    struct.pack_into(
        "<II16sQQQQIIII", buf, off, LC_SEGMENT_64, 152, b"__TEXT", 0x100000000, page_size, 0, page_size, 5, 5, 1, 0
    )
    off += 72
    entry_offset = 0x800
    code_size = 16
    struct.pack_into(
        "<16s16sQQIIIIIIII",
        buf,
        off,
        b"__text",
        b"__TEXT",
        0x100000000 + entry_offset,
        code_size,
        entry_offset,
        2,
        0,
        0,
        0x80000400,
        0,
        0,
        0,
    )
    off += 80

    struct.pack_into(
        "<II16sQQQQIIII", buf, off, LC_SEGMENT_64, 72, b"__LINKEDIT", 0x100001000, page_size, page_size, page_size, 1, 1, 0, 0
    )
    off += 72

    dyld_path = b"/usr/lib/dyld\x00"
    struct.pack_into("<III", buf, off, LC_LOAD_DYLINKER, 32, 12)
    buf[off + 12 : off + 12 + len(dyld_path)] = dyld_path
    off += 32

    libsys = b"/usr/lib/libSystem.B.dylib\x00"
    struct.pack_into("<IIIIII", buf, off, LC_LOAD_DYLIB, 56, 24, 2, 0x04E20000, 0x00010000)
    buf[off + 24 : off + 24 + len(libsys)] = libsys
    off += 56

    struct.pack_into("<IIQQ", buf, off, LC_MAIN, 24, entry_offset, 0)
    off += 24
    assert off == header_size + sizeofcmds

    arm64_insns = [0xD2800000, 0xD503205F, 0x17FFFFFF, 0xD65F03C0]
    for i, insn in enumerate(arm64_insns):
        struct.pack_into("<I", buf, entry_offset + i * 4, insn)

    tag_bytes = f"IOS11VM_PARAVIRT_OVERRIDE:{service_name}\n".encode("utf-8")
    buf[page_size : page_size + len(tag_bytes)] = tag_bytes
    return bytes(buf)


def patch_kernelcache_ktrr_amfi(kernel_bytes: bytes) -> Tuple[bytes, Dict[str, object]]:
    """
    Scans uncompressed ARM64 Mach-O kernelcache bytes for KTRR lockdown MSR writes (`0xD51CF240`)
    and applies deterministic ARM64 NOP patches. Records diagnostic string anchors separately
    without inflating `patch_count`.
    """
    patched = bytearray(kernel_bytes)
    patches_applied: List[Dict[str, object]] = []
    anchors_found: List[Dict[str, object]] = []

    amfi_marker = b"AMFI: code signature validation"
    marker_idx = kernel_bytes.find(amfi_marker)
    if marker_idx != -1:
        anchors_found.append({"name": "amfi_signature_string", "offset": hex(marker_idx)})

    msr_ktrr_prefix = bytes.fromhex("40f21cd5")  # MSR S3_4_C15_C2_2 (KTRR lock)
    pos = 0
    while True:
        hit = patched.find(msr_ktrr_prefix, pos)
        if hit == -1:
            break
        if (hit % 4) != 0:
            pos = hit + 1
            continue
        struct.pack_into("<I", patched, hit, 0xD503201F)  # ARM64 NOP
        patches_applied.append(
            {
                "name": "ktrr_msr_lock_nop",
                "offset": hex(hit),
                "original": "0xd51cf240",
                "patched": "0xd503201f",
            }
        )
        pos = hit + 4

    report = {
        "input_sha256": hashlib.sha256(kernel_bytes).hexdigest(),
        "output_sha256": hashlib.sha256(patched).hexdigest(),
        "patch_count": len(patches_applied),
        "patches": patches_applied,
        "anchors_found": anchors_found,
    }
    return bytes(patched), report


def build_prealigned_kernel_image(kernel_bytes: bytes) -> Tuple[bytes, Dict[str, Any]]:
    """
    Pre-flattens an ARM64 Mach-O kernelcache into a 32 MiB-aligned flat physical image
    (`firmware/kernel_prealigned.bin`) with a 16 KiB page-aligned header (`KPA1`) so Android 9
    can map the entire XNU kernel in a single contiguous `mmap(MAP_PRIVATE | MAP_FIXED)` call.
    """
    macho = inspect_macho_arm64(kernel_bytes)
    if not macho.valid_arm64_macho:
        raise ValueError(f"Cannot prealign invalid ARM64 Mach-O: {macho.error}")

    header_bytes = 0x4000  # 16 KiB page-aligned file offset for mmap()
    l2_block_align_mask = 0x01FFFFFF
    kernel_load_offset = 0x04000000 + (macho.min_virt & l2_block_align_mask)
    total_kernel_span = macho.max_virt - macho.min_virt
    image_size_bytes = (total_kernel_span + 0xFFF) & ~0xFFF

    buf = bytearray(header_bytes + image_size_bytes)
    ncmds, sizeofcmds = struct.unpack_from("<II", kernel_bytes, 16)
    off = 32
    cmd_end = 32 + sizeofcmds
    segments_mapped = 0

    for _ in range(ncmds):
        if off + 8 > cmd_end:
            break
        cmd, cmdsize = struct.unpack_from("<II", kernel_bytes, off)
        if cmdsize < 8 or off + cmdsize > cmd_end:
            break
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            _segname, vmaddr, vmsize, fileoff, filesize = struct.unpack_from(
                "<16sQQQQ", kernel_bytes, off + 8
            )
            if vmsize > 0 and vmaddr >= macho.min_virt and fileoff + filesize <= len(kernel_bytes):
                dst_rel = vmaddr - macho.min_virt
                if dst_rel + vmsize <= image_size_bytes:
                    copy_bytes = min(vmsize, filesize)
                    if copy_bytes > 0:
                        buf[header_bytes + dst_rel : header_bytes + dst_rel + copy_bytes] = kernel_bytes[
                            fileoff : fileoff + copy_bytes
                        ]
                    segments_mapped += 1
        off += cmdsize

    if segments_mapped == 0:
        raise ValueError("No LC_SEGMENT_64 regions mapped into kernel_prealigned.bin")

    # Pack PrealignedKernelHeader (64 bytes, matches C++ xnu_loader.cpp layout)
    struct.pack_into(
        "<IIIIQQQQQQ",
        buf,
        0,
        0x3141504B,  # "KPA1"
        1,
        header_bytes,
        segments_mapped,
        kernel_load_offset,
        image_size_bytes,
        total_kernel_span,
        macho.min_virt,
        macho.entry_pc_virt,
        len(kernel_bytes),
    )

    meta = {
        "file": "firmware/kernel_prealigned.bin",
        "header_bytes": header_bytes,
        "kernel_load_offset": hex(kernel_load_offset),
        "image_size_bytes": image_size_bytes,
        "total_kernel_span": total_kernel_span,
        "segments_mapped": segments_mapped,
        "min_virt": hex(macho.min_virt),
        "entry_pc_virt": hex(macho.entry_pc_virt),
        "total_file_bytes": len(buf),
    }
    return bytes(buf), meta


def locate_d10ap_paths(manifest: dict) -> Dict[str, str]:
    identities = manifest.get("BuildIdentities", [])
    selected = None
    for ident in identities:
        info = ident.get("Info", {})
        if info.get("DeviceClass", "").lower() == "d10ap" or info.get("Variant", "").startswith(
            "Customer Erase"
        ):
            manifest_map = ident.get("Manifest", {})
            if "KernelCache" in manifest_map and "DeviceTree" in manifest_map:
                selected = manifest_map
                if info.get("DeviceClass", "").lower() == "d10ap":
                    break
    if not selected:
        raise ValueError("Could not locate D10AP BuildIdentity in BuildManifest.plist")

    return {
        "kernelcache": selected["KernelCache"]["Info"]["Path"],
        "devicetree": selected["DeviceTree"]["Info"]["Path"],
        "os_dmg": selected.get("OS", {}).get("Info", {}).get("Path", ""),
        "restore_ramdisk": selected.get("RestoreRamDisk", {}).get("Info", {}).get("Path", ""),
    }


def extract_zip_member_streaming(zf: zipfile.ZipFile, member: str, out_path: Path) -> int:
    total = 0
    with zf.open(member, "r") as src, out_path.open("wb") as dst:
        while True:
            buf = src.read(8 * 1024 * 1024)
            if not buf:
                break
            dst.write(buf)
            total += len(buf)
    return total


def inspect_disk_image_format(img_path: Path) -> Dict[str, Any]:
    size = img_path.stat().st_size if img_path.exists() else 0
    if size < 512:
        return {"format": "invalid-too-small", "is_raw_block_device": False, "size_bytes": size}

    with img_path.open("rb") as f:
        head = f.read(min(size, 4096))
        f.seek(max(0, size - 512))
        tail = f.read(512)

    if tail[:4] == UDIF_KOLY_MAGIC:
        return {"format": "udif-dmg-koly-compressed", "is_raw_block_device": False, "size_bytes": size}

    has_gpt = len(head) >= 520 and head[512:520] == b"EFI PART"
    has_hfs = len(head) >= 1026 and head[1024:1026] in (b"H+", b"HX")
    has_apfs = (len(head) >= 36 and head[32:36] == b"NXSB") or (b"NXSB" in head[:4096])

    if has_gpt:
        fmt = "raw-gpt-disk"
    elif has_hfs:
        fmt = "raw-hfsplus-volume"
    elif has_apfs:
        fmt = "raw-apfs-container"
    else:
        fmt = "raw-binary-unclassified"

    return {
        "format": fmt,
        "is_raw_block_device": has_gpt or has_hfs or has_apfs,
        "size_bytes": size,
    }


def decompress_udif_dmg_python(dmg_path: Path, img_out: Path) -> str:
    """
    Pure-Python UDIF (`koly` + `blkx`/`mish`) extractor supporting raw, zero, zlib, bz2, and LZFSE.
    Raises RuntimeError if the file is encrypted or uses an unsupported chunk encoding.
    """
    file_size = dmg_path.stat().st_size
    if file_size < 512:
        raise RuntimeError("DMG file smaller than 512-byte koly trailer")

    with dmg_path.open("rb") as src:
        src.seek(file_size - 512)
        koly = src.read(512)
        if koly[:4] != UDIF_KOLY_MAGIC:
            raise RuntimeError("Not a valid UDIF koly DMG container")

        data_fork_offset = struct.unpack_from(">Q", koly, 24)[0]
        xml_offset = struct.unpack_from(">Q", koly, 216)[0]
        xml_length = struct.unpack_from(">Q", koly, 224)[0]
        if xml_length == 0 or xml_offset + xml_length > file_size:
            raise RuntimeError("Invalid UDIF XML plist offset/length in koly trailer")

        src.seek(xml_offset)
        plist_bytes = src.read(xml_length)
        plist_obj = plistlib.loads(plist_bytes)
        blkx_entries = plist_obj.get("resource-fork", {}).get("blkx", [])
        if not blkx_entries:
            raise RuntimeError("UDIF plist contains no resource-fork/blkx entries")

        with img_out.open("wb") as dst:
            for entry in blkx_entries:
                mish = entry.get("Data", b"")
                if len(mish) < 204 or mish[:4] != UDIF_MISH_MAGIC:
                    continue
                first_sector, sector_count, data_start, _debuf_sz, _flags, _chk_idx, num_runs = struct.unpack_from(
                    ">QQQIIII", mish, 8
                )
                # Number of chunk runs is at offset 200 inside mish header (4-byte uint32)
                num_runs = struct.unpack_from(">I", mish, 200)[0]
                run_off = 204
                for _ in range(num_runs):
                    if run_off + 40 > len(mish):
                        break
                    btype, _comment, sect_start, sect_cnt, comp_off, comp_len = struct.unpack_from(
                        ">IIQQQQ", mish, run_off
                    )
                    run_off += 40
                    if btype in (UDIF_BLOCK_TERMINATOR, UDIF_BLOCK_COMMENT):
                        continue
                    out_bytes_len = sect_cnt * 512
                    if btype in (UDIF_BLOCK_ZERO, UDIF_BLOCK_IGNORE):
                        dst.seek((first_sector + sect_start) * 512 + out_bytes_len)
                        continue

                    src.seek(data_fork_offset + data_start + comp_off)
                    chunk = src.read(comp_len)
                    if btype == UDIF_BLOCK_RAW:
                        dec = chunk
                    elif btype == UDIF_BLOCK_ZLIB:
                        dec = zlib.decompress(chunk)
                    elif btype == UDIF_BLOCK_BZ2:
                        dec = bz2.decompress(chunk)
                    elif btype == UDIF_BLOCK_LZFSE:
                        dec = decode_lzfse_payload(chunk)
                        if dec is None:
                            raise RuntimeError("UDIF chunk uses LZFSE (bvx2) but lzfse decoder is unavailable")
                    else:
                        raise RuntimeError(f"Unsupported UDIF block type 0x{btype:08x}")

                    dst.seek((first_sector + sect_start) * 512)
                    dst.write(dec)

            # Ensure file size matches final seek position
            end_pos = dst.tell()
            dst.truncate(end_pos)

    return "udif-python-decompressed"


def convert_dmg_to_rootfs_img(dmg_path: Path, img_out: Path) -> Dict[str, Any]:
    """
    Converts an Apple UDIF RootFS DMG into a verified raw disk image `ios11_rootfs.img`.
    Tries `dmg2img` first, then built-in pure-Python UDIF extractor.
    NEVER claims compressed `koly` DMG bytes are a raw block image.
    """
    info_in = inspect_disk_image_format(dmg_path)
    if info_in["is_raw_block_device"]:
        shutil.move(str(dmg_path), str(img_out))
        return inspect_disk_image_format(img_out)

    dmg2img_bin = shutil.which("dmg2img")
    if dmg2img_bin:
        proc = subprocess.run(
            [dmg2img_bin, "-v", "-i", str(dmg_path), "-o", str(img_out)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and img_out.exists() and img_out.stat().st_size > 0:
            res_info = inspect_disk_image_format(img_out)
            if res_info["is_raw_block_device"]:
                dmg_path.unlink(missing_ok=True)
                res_info["converter"] = "dmg2img"
                return res_info

    # Try pure-Python UDIF blkx extractor (supports raw/zero/zlib/bz2/lzfse)
    if info_in["format"] == "udif-dmg-koly-compressed":
        try:
            conv_mode = decompress_udif_dmg_python(dmg_path, img_out)
            res_info = inspect_disk_image_format(img_out)
            res_info["converter"] = conv_mode
            dmg_path.unlink(missing_ok=True)
            return res_info
        except Exception as exc:
            shutil.move(str(dmg_path), str(img_out))
            res_info = inspect_disk_image_format(img_out)
            res_info["converter"] = f"unconverted-dmg ({exc})"
            return res_info

    shutil.move(str(dmg_path), str(img_out))
    res_info = inspect_disk_image_format(img_out)
    res_info["converter"] = "direct-copy"
    return res_info


def prepare_sandbox_from_ipsw(ipsw_path: Path, out_sandbox_dir: Path) -> Dict[str, object]:
    firmware_dir = out_sandbox_dir / "firmware"
    rootfs_dir = out_sandbox_dir / "rootfs"
    logs_dir = out_sandbox_dir / "logs"
    shader_dir = out_sandbox_dir / "shader_cache"
    snapshots_dir = out_sandbox_dir / "snapshots"
    for d in (firmware_dir, rootfs_dir, logs_dir, shader_dir, snapshots_dir):
        d.mkdir(parents=True, exist_ok=True)

    rootfs_info: Dict[str, Any] = {"format": "none", "is_raw_block_device": False, "size_bytes": 0, "converter": "none"}

    with zipfile.ZipFile(ipsw_path, "r") as zf:
        manifest_bytes = zf.read("BuildManifest.plist")
        manifest = plistlib.loads(manifest_bytes)
        paths = locate_d10ap_paths(manifest)
        names = set(zf.namelist())

        kernel_raw_container = zf.read(paths["kernelcache"])
        kernel_im4p = parse_im4p_or_img4(kernel_raw_container)
        decompressed_kernel, dec_format = decompress_im4p_payload(kernel_im4p, require_decompression=True)
        macho_info = inspect_macho_arm64(decompressed_kernel)
        if not macho_info.valid_arm64_macho:
            raise RuntimeError(
                f"Decompressed kernelcache ({dec_format}) is NOT a valid 64-bit ARM64 Mach-O: {macho_info.error}"
            )

        patched_kernel, patch_report = patch_kernelcache_ktrr_amfi(decompressed_kernel)
        (firmware_dir / "kernelcache.d10ap.im4p.payload").write_bytes(kernel_im4p.payload)
        (firmware_dir / "kernelcache.raw").write_bytes(patched_kernel)
        prealigned_kernel, prealigned_meta = build_prealigned_kernel_image(patched_kernel)
        (firmware_dir / "kernel_prealigned.bin").write_bytes(prealigned_kernel)

        dt_raw = zf.read(paths["devicetree"])
        dt_im4p = parse_im4p_or_img4(dt_raw)
        dt_payload, dt_format = decompress_im4p_payload(dt_im4p, require_decompression=True)
        dt_payload, dt_cleared_ext = normalize_apple_devicetree_flags(dt_payload)
        dt_payload, dt_patched_clocks = patch_apple_devicetree_clocks(dt_payload)
        dt_payload, dt_patched_chosen = patch_apple_devicetree_chosen(dt_payload)
        dt_info = parse_apple_devicetree(dt_payload)
        dt_info["cleared_external_flags"] = dt_cleared_ext
        dt_info["patched_clock_props"] = dt_patched_clocks
        dt_info["patched_chosen_props"] = dt_patched_chosen
        (firmware_dir / "devicetree.d10ap.raw").write_bytes(dt_payload)
        (firmware_dir / "devicetree.raw").write_bytes(dt_payload)

        ramdisk_extracted = ""
        if paths["restore_ramdisk"] and paths["restore_ramdisk"] in names:
            rd_raw = zf.read(paths["restore_ramdisk"])
            rd_im4p = parse_im4p_or_img4(rd_raw)
            rd_payload, _ = decompress_im4p_payload(rd_im4p, require_decompression=False)
            rd_out = firmware_dir / "ramdisk.d10ap.raw"
            rd_out.write_bytes(rd_payload)
            ramdisk_extracted = str(rd_out.name)

        if paths["os_dmg"] and paths["os_dmg"] in names:
            tmp_dmg = out_sandbox_dir / "os_rootfs.dmg.tmp"
            extract_zip_member_streaming(zf, paths["os_dmg"], tmp_dmg)
            rootfs_img_path = out_sandbox_dir / "ios11_rootfs.img"
            rootfs_info = convert_dmg_to_rootfs_img(tmp_dmg, rootfs_img_path)

    override_records = []
    for guest_rel in PARAVIRT_OVERRIDE_TARGETS:
        target = rootfs_dir / guest_rel.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        stub_bytes = build_dummy_arm64_macho_stub(target.name)
        target.write_bytes(stub_bytes)
        os.chmod(target, 0o755)
        override_records.append(
            {
                "guest_path": guest_rel,
                "size_bytes": len(stub_bytes),
                "sha256": hashlib.sha256(stub_bytes).hexdigest(),
            }
        )

    prefs_dir = rootfs_dir / "var" / "mobile" / "Library" / "Preferences"
    prefs_dir.mkdir(parents=True, exist_ok=True)
    purplebuddy_plist = {
        "SetupDone": True,
        "SetupFinishedAllSteps": True,
        "SetupVersion": 11,
        "ForceNoBuddy": True,
        "SkipFirstLoginOptimization": True,
        "UserAssignedDeviceName": "HTC U11+ iOS11",
    }
    (prefs_dir / "com.apple.purplebuddy.plist").write_bytes(
        plistlib.dumps(purplebuddy_plist, fmt=plistlib.FMT_XML)
    )
    springboard_plist = {
        "SBShowFirstTimeTutorial": False,
        "SBDidShowFirstTimeAlert": True,
    }
    (prefs_dir / "com.apple.springboard.plist").write_bytes(
        plistlib.dumps(springboard_plist, fmt=plistlib.FMT_XML)
    )

    sandbox_manifest = {
        "schema_version": 4,
        "guest_model": TARGET_PRODUCT_TYPE,
        "guest_board": TARGET_BOARD_CONFIG,
        "ios_version": TARGET_IOS_VERSION,
        "build_version": TARGET_BUILD_VERSION,
        "ram_cap_mib": 1536,
        "framebuffer": {"width": 750, "height": 1334, "scale": 2},
        "kernel_compression": dec_format,
        "kernel_raw_size_bytes": len(patched_kernel),
        "kernel_macho_verification": {
            "valid_arm64_macho": macho_info.valid_arm64_macho,
            "segment_count": macho_info.segment_count,
            "segments": macho_info.segment_names,
            "entry_kind": macho_info.entry_kind,
            "entry_pc_virt": hex(macho_info.entry_pc_virt),
        },
        "kernel_patch_report": patch_report,
        "kernel_prealigned": prealigned_meta,
        "devicetree_format": dt_format,
        "devicetree_verification": dt_info,
        "ramdisk_file": ramdisk_extracted,
        "rootfs_image": "ios11_rootfs.img" if rootfs_info.get("size_bytes", 0) > 0 else "",
        "rootfs_image_format": rootfs_info.get("format", "none"),
        "rootfs_converter": rootfs_info.get("converter", "none"),
        "rootfs_is_raw_block_device": bool(rootfs_info.get("is_raw_block_device", False)),
        "rootfs_image_size_bytes": rootfs_info.get("size_bytes", 0),
        "wifi_bridge": "libslirp-10.0.2.15",
        "setup_wizard_skipped": True,
        "kept_essential_services": KEPT_ESSENTIAL_SERVICES,
        "paravirt_daemon_overrides": override_records,
        "dummy_stubs": override_records,
        "requires_guest_xnu_boot": True,
    }
    (out_sandbox_dir / "sandbox_manifest.json").write_text(
        json.dumps(sandbox_manifest, indent=2), encoding="utf-8"
    )
    return sandbox_manifest


def _build_test_arm64_macho_kernel() -> bytes:
    """Builds a real minimal ARM64 Mach-O kernel with __TEXT + LC_UNIXTHREAD + KTRR instruction."""
    buf = bytearray(8192)
    text_vm = 0xFFFFFFF007004000
    entry_pc = text_vm + 0x400
    # ncmds = 2: LC_SEGMENT_64 (72) + LC_UNIXTHREAD (16 + 34*8 = 288)
    struct.pack_into("<IIIIIIII", buf, 0, MH_MAGIC_64, CPU_TYPE_ARM64, 0, MH_EXECUTE, 2, 72 + 288, MH_NOUNDEFS, 0)
    struct.pack_into("<II16sQQQQIIII", buf, 32, LC_SEGMENT_64, 72, b"__TEXT", text_vm, 8192, 0, 8192, 5, 5, 0, 0)
    # LC_UNIXTHREAD (flavor=6 ARM_THREAD_STATE64, count=68 dwords)
    struct.pack_into("<IIII", buf, 32 + 72, LC_UNIXTHREAD, 288, 6, 68)
    struct.pack_into("<Q", buf, 32 + 72 + 16 + 32 * 8, entry_pc)

    # At 0x400: MSR S3_4_C15_C2_2 (0xD51CF240 -> will be patched to NOP), RET
    struct.pack_into("<II", buf, 0x400, 0xD51CF240, 0xD65F03C0)
    anchor = b"AMFI: code signature validation"
    buf[0x500 : 0x500 + len(anchor)] = anchor
    return bytes(buf)


def _build_test_udif_zlib_dmg() -> bytes:
    """Builds a real UDIF `koly` + zlib `blkx`/`mish` DMG wrapping a synthetic GPT + HFS+ disk image."""
    raw_disk = bytearray(64 * 512)
    raw_disk[512:520] = b"EFI PART"
    raw_disk[1024:1026] = b"H+"
    comp = zlib.compress(bytes(raw_disk))

    mish = bytearray(204 + 2 * 40)
    mish[0:4] = UDIF_MISH_MAGIC
    struct.pack_into(">II", mish, 4, 1, 0)
    struct.pack_into(">QQQIIII", mish, 8, 0, 64, 0, 128, 0, 0, 0)
    struct.pack_into(">I", mish, 200, 2)
    struct.pack_into(">IIQQQQ", mish, 204, UDIF_BLOCK_ZLIB, 0, 0, 64, 0, len(comp))
    struct.pack_into(">IIQQQQ", mish, 244, UDIF_BLOCK_TERMINATOR, 0, 64, 0, 0, 0)

    xml_bytes = plistlib.dumps({"resource-fork": {"blkx": [{"Data": bytes(mish)}]}}, fmt=plistlib.FMT_XML)
    koly = bytearray(512)
    koly[0:4] = UDIF_KOLY_MAGIC
    struct.pack_into(">Q", koly, 24, 0)  # data_fork_offset
    struct.pack_into(">Q", koly, 216, len(comp))  # xml_offset
    struct.pack_into(">Q", koly, 224, len(xml_bytes))  # xml_length
    return comp + xml_bytes + bytes(koly)


def run_self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="ios11_ipsw_selftest_") as tmp:
        tmp_path = Path(tmp)
        fake_ipsw = tmp_path / "test_d10ap.ipsw"
        sandbox_out = tmp_path / "ios11_sandbox"

        synthetic_kernel = _build_test_arm64_macho_kernel()
        kernel_im4p = build_synthetic_im4p("krnl", "KernelCacheBuilder_release", synthetic_kernel)
        dt_raw_test = bytearray(build_synthetic_devicetree())
        # Inject iBoot bit-31 external flag on root property #0 to verify normalization
        root_prop0_len = struct.unpack_from("<I", dt_raw_test, 8 + 32)[0]
        struct.pack_into("<I", dt_raw_test, 8 + 32, root_prop0_len | 0x80000000)
        dt_im4p = build_synthetic_im4p("dtre", "DeviceTree-d10ap", bytes(dt_raw_test))
        rd_im4p = build_synthetic_im4p("rdsk", "RamDisk-15G77", b"HFSJ_RAMDISK_PAYLOAD")
        os_dmg_payload = _build_test_udif_zlib_dmg()

        manifest = {
            "ProductVersion": TARGET_IOS_VERSION,
            "ProductBuildVersion": TARGET_BUILD_VERSION,
            "BuildIdentities": [
                {
                    "Info": {"DeviceClass": "d10ap", "Variant": "Customer Erase Install"},
                    "Manifest": {
                        "KernelCache": {"Info": {"Path": "kernelcache.release.iphone9"}},
                        "DeviceTree": {"Info": {"Path": "Firmware/all_flash/DeviceTree.d10ap.im4p"}},
                        "RestoreRamDisk": {"Info": {"Path": "058-00000-001.dmg"}},
                        "OS": {"Info": {"Path": "058-00000-002.dmg"}},
                    },
                }
            ],
        }

        with zipfile.ZipFile(fake_ipsw, "w") as zf:
            zf.writestr("BuildManifest.plist", plistlib.dumps(manifest))
            zf.writestr("kernelcache.release.iphone9", kernel_im4p)
            zf.writestr("Firmware/all_flash/DeviceTree.d10ap.im4p", dt_im4p)
            zf.writestr("058-00000-001.dmg", rd_im4p)
            zf.writestr("058-00000-002.dmg", os_dmg_payload)

        result = prepare_sandbox_from_ipsw(fake_ipsw, sandbox_out)
        assert result["kernel_macho_verification"]["valid_arm64_macho"] is True
        assert result["kernel_patch_report"]["patch_count"] == 1
        pre_path = sandbox_out / "firmware" / "kernel_prealigned.bin"
        assert pre_path.exists()
        pre_bytes = pre_path.read_bytes()
        magic, ver, hdr_bytes, segs, load_off, img_sz, span, min_va, entry_va, src_sz = struct.unpack_from(
            "<IIIIQQQQQQ", pre_bytes, 0
        )
        assert magic == 0x3141504B and ver == 1 and hdr_bytes == 0x4000 and segs >= 1
        assert (min_va - (0x800000000 + load_off)) & 0x01FFFFFF == 0
        assert len(pre_bytes) == hdr_bytes + img_sz
        assert src_sz == result["kernel_raw_size_bytes"]
        assert result["devicetree_verification"]["valid"] is True
        assert result["devicetree_verification"]["cleared_external_flags"] == 1
        out_dt_bytes = (sandbox_out / "firmware" / "devicetree.d10ap.raw").read_bytes()
        assert (struct.unpack_from("<I", out_dt_bytes, 8 + 32)[0] & 0x80000000) == 0
        assert result["devicetree_verification"]["metadata"]["model"] == "iPhone9,1"
        assert result["devicetree_verification"]["cpus_count"] == 1
        assert result["devicetree_verification"]["cpu0_found"] is True
        assert result["devicetree_verification"]["cpu0_reg"] == 0
        assert result["devicetree_verification"]["cpu0_state"] == "running"
        assert result["devicetree_verification"]["cpu0_timebase_hz"] == APPLE_A10_TIMEBASE_HZ
        assert result["devicetree_verification"]["chosen_found"] is True
        assert result["devicetree_verification"]["chosen_random_seed_len"] == CHOSEN_RANDOM_SEED_BYTES
        assert result["devicetree_verification"]["chosen_random_seed_nonzero"] is True
        assert result["devicetree_verification"]["chosen_nvram_len"] == CHOSEN_NVRAM_PROXY_BYTES
        assert result["devicetree_verification"]["chosen_firmware_version"].startswith("iBoot-")
        assert result["devicetree_verification"]["chosen_boot_args"] == "serial=3"
        assert result["devicetree_verification"]["chosen_debug_enabled"] == 0
        assert result["devicetree_verification"]["chosen_secure_root_len"] >= 1
        assert result["devicetree_verification"]["chosen_zero_len_props"] == []
        assert result["devicetree_verification"]["patched_chosen_props"] >= 6
        assert result["devicetree_verification"]["arm_io_found"] is True
        assert result["devicetree_verification"]["wdt_found"] is True
        assert result["devicetree_verification"]["wdt_clock_hz"] == APPLE_A10_TIMEBASE_HZ
        assert result["devicetree_verification"]["arm_io_zero_clock_nodes"] == []

        # Verify patching on multi-CPU DT + `/arm-io` (`wdt`, `uart0`, `aic`, `pmgr`, `spi0`) with 32/64-bit zero clocks
        cpu0_zero = _serialize_adt_node(
            [
                ("name", b"cpu0\x00"),
                ("device_type", b"cpu\x00"),
                ("reg", struct.pack("<I", 0)),
                ("state", b"running\x00"),
                ("timebase-frequency", struct.pack("<I", 0)),
                ("clock-frequency", struct.pack("<I", 0)),
            ],
            [],
        )
        cpu1_zero64 = _serialize_adt_node(
            [
                ("name", b"cpu1\x00"),
                ("device_type", b"cpu\x00"),
                ("reg", struct.pack("<I", 1)),
                ("state", b"waiting\x00"),
                ("timebase-frequency", struct.pack("<Q", 0)),
                ("clock-frequency", struct.pack("<Q", 0)),
            ],
            [],
        )
        arm_io_zero = _serialize_adt_node(
            [
                ("name", b"arm-io\x00"),
                ("ranges", struct.pack("<QQQ", 0, 0x200000000, 0x20000000)),
                ("clock-frequencies", struct.pack("<66I", *([0] * 66))),
            ],
            [
                _serialize_adt_node(
                    [
                        ("name", b"wdt\x00"),
                        ("compatible", b"wdt,s5l8960x\x00"),
                        ("clock-ids", struct.pack("<I", 260)),
                    ],
                    [],
                ),
                _serialize_adt_node(
                    [("name", b"spi0\x00"), ("clock-frequency", struct.pack("<Q", 0))],
                    [],
                ),
                _serialize_adt_node(
                    [("name", b"i2c0\x00"), ("clock-frequency", struct.pack("<I", 48000000))],
                    [],
                ),
                _serialize_adt_node(
                    [
                        ("name", b"pmgr\x00"),
                        ("compatible", b"pmgr,t8010\x00"),
                        ("#bridges", struct.pack("<I", 4)),
                        ("bridge-settings-0", struct.pack("<QQ", 1, 2)),
                        ("perf-domains", bytes([1, 0, 1]) + b"\x00" * 25 + bytes([2, 0, 0]) + b"\x00" * 25),
                        ("devices", bytes([0, 0, 1, 10]) + b"\x00" * 44 + bytes([2, 0, 2, 11]) + b"\x00" * 44),
                        ("voltage-states1", b"\x00" * (8 * 6)),
                        ("voltage-states2", b"\x00" * (8 * 4)),
                    ],
                    [],
                ),
                _serialize_adt_node(
                    [
                        ("name", b"aic\x00"),
                        ("compatible", b"aic,1\x00"),
                        ("ipid-mask", struct.pack("<10I", *([0xAAAAAAAA] * 10))),
                    ],
                    [],
                ),
            ],
        )
        zero_dt = _serialize_adt_node(
            [("name", b"device-tree\x00"), ("model", b"iPhone9,1\x00")],
            [_serialize_adt_node([("name", b"cpus\x00")], [cpu0_zero, cpu1_zero64]), arm_io_zero],
        )
        patched_zero_dt, patched_cnt = patch_apple_devicetree_clocks(zero_dt)
        # cpu0(2 updated + 4 created=6) + cpu1(2 updated + 4 created=6) + wdt(clock-frequency created=1) + spi0(1) + pmgr(optional-bridge-mask=1 + vs1=1 + vs2=1) + aic(ipid-mask=1) + clock-frequencies(66) = 84
        assert patched_cnt == 84
        patched_zero_dt, patched_chosen_cnt = patch_apple_devicetree_chosen(patched_zero_dt)
        assert patched_chosen_cnt >= 7  # created /chosen + 6 core properties
        parsed_zero_dt = parse_apple_devicetree(patched_zero_dt)
        assert parsed_zero_dt["cpu0_timebase_hz"] == APPLE_A10_TIMEBASE_HZ
        assert parsed_zero_dt["cpu0_clock_hz"] == APPLE_A10_CLOCK_HZ
        assert parsed_zero_dt["cpu0_fixed_hz"] == APPLE_A10_TIMEBASE_HZ
        assert parsed_zero_dt["cpus_timebase_hz"] == [APPLE_A10_TIMEBASE_HZ, APPLE_A10_TIMEBASE_HZ]
        assert parsed_zero_dt["arm_io_found"] is True
        assert parsed_zero_dt["arm_io_clk_freqs_count"] == 66
        assert parsed_zero_dt["arm_io_clk_freqs_zero_count"] == 0
        assert parsed_zero_dt["wdt_found"] is True
        assert parsed_zero_dt["wdt_clock_hz"] == APPLE_A10_TIMEBASE_HZ
        assert parsed_zero_dt["wdt_clock_ids"] == [260]
        assert parsed_zero_dt["pmgr_found"] is True
        assert parsed_zero_dt["pmgr_bridge_count"] == 4
        assert parsed_zero_dt["pmgr_optional_bridge_mask"] == 0xE
        assert parsed_zero_dt["pmgr_perf_domains_count"] == 2
        assert parsed_zero_dt["aic_found"] is True
        assert parsed_zero_dt["aic_ipid_mask_len"] == 44
        assert parsed_zero_dt["arm_io_zero_clock_nodes"] == []
        assert parsed_zero_dt["chosen_found"] is True
        assert parsed_zero_dt["chosen_random_seed_len"] == CHOSEN_RANDOM_SEED_BYTES
        assert parsed_zero_dt["chosen_random_seed_nonzero"] is True
        pmgr_props = dict(_parse_adt_node_ordered(patched_zero_dt, 0, 0)[0]["children"][1]["children"][3]["props"])
        assert len(pmgr_props["voltage-states1"]) == 8 * 6
        assert struct.unpack_from("<II", pmgr_props["voltage-states1"], 0)[0] != 0
        assert len(pmgr_props["voltage-states2"]) == 8 * 4
        assert struct.unpack_from("<I", pmgr_props["voltage-states2"], 3 * 8)[0] + 1 == 4
        aic_props = dict(_parse_adt_node_ordered(patched_zero_dt, 0, 0)[0]["children"][1]["children"][4]["props"])
        assert len(aic_props["ipid-mask"]) == 44
        assert aic_props["ipid-mask"][:40] == struct.pack("<10I", *([0xAAAAAAAA] * 10))
        assert aic_props["ipid-mask"][40:44] == b"\x00\x00\x00\x00"
        # Verify 64-bit property length preserved on cpu1 & created 8B on cpu0 fixed-frequency, 64-bit on spi0, and i2c0 preserved
        ordered_root, _ = _parse_adt_node_ordered(patched_zero_dt, 0, 0)
        cpu0_props = dict(ordered_root["children"][0]["children"][0]["props"])
        cpu1_props = dict(ordered_root["children"][0]["children"][1]["props"])
        assert len(cpu0_props["fixed-frequency"]) == 8
        assert len(cpu1_props["timebase-frequency"]) == 8
        assert len(cpu1_props["clock-frequency"]) == 8
        spi0_props = dict(ordered_root["children"][1]["children"][1]["props"])
        i2c0_props = dict(ordered_root["children"][1]["children"][2]["props"])
        assert len(spi0_props["clock-frequency"]) == 8
        assert _decode_dt_uint(spi0_props["clock-frequency"]) == APPLE_A10_TIMEBASE_HZ
        assert _decode_dt_uint(i2c0_props["clock-frequency"]) == 48000000

        # Verify D10AP perf-domains pd[0]=0 (voltage-states0), pd[3]=2, mcx-fast-cpu-frequency=1800
        d10_pmgr_dt = _serialize_adt_node(
            [("name", b"device-tree\x00"), ("model", b"iPhone9,1\x00")],
            [
                _serialize_adt_node(
                    [("name", b"cpus\x00")],
                    [
                        _serialize_adt_node(
                            [
                                ("name", b"cpu0\x00"),
                                ("device_type", b"cpu\x00"),
                                ("timebase-frequency", struct.pack("<Q", APPLE_A10_TIMEBASE_HZ)),
                                ("clock-frequency", struct.pack("<Q", APPLE_A10_CLOCK_HZ)),
                                ("fixed-frequency", struct.pack("<Q", APPLE_A10_TIMEBASE_HZ)),
                                ("peripheral-frequency", struct.pack("<Q", APPLE_A10_TIMEBASE_HZ)),
                                ("bus-frequency", struct.pack("<Q", APPLE_A10_BUS_CLOCK_HZ)),
                                ("memory-frequency", struct.pack("<Q", APPLE_A10_MEM_CLOCK_HZ)),
                            ],
                            [],
                        )
                    ],
                ),
                _serialize_adt_node(
                    [("name", b"arm-io\x00")],
                    [
                        _serialize_adt_node(
                            [
                                ("name", b"pmgr\x00"),
                                ("compatible", b"pmgr,t8010\x00"),
                                ("#bridges", struct.pack("<I", 2)),
                                ("optional-bridge-mask", struct.pack("<I", 0x3)),
                                ("function-mcc_ctrl", struct.pack("<I", 1)),
                                ("mcx-fast-cpu-frequency", struct.pack("<I", 1800)),
                                ("perf-domains", bytes([0, 0, 1, 2]) + b"\x00" * 24 + bytes([1, 0, 0, 3]) + b"\x00" * 24),
                                ("devices", bytes([1, 0, 2, 10]) + b"\x00" * 44),
                                ("voltage-states0", b"\x00" * (8 * 6)),
                            ],
                            [],
                        )
                    ],
                ),
            ],
        )
        patched_d10_pmgr_dt, d10_pmgr_cnt = patch_apple_devicetree_clocks(d10_pmgr_dt)
        assert d10_pmgr_cnt == 2  # voltage-states0 + voltage-states1
        parsed_d10_pmgr = parse_apple_devicetree(patched_d10_pmgr_dt)
        assert parsed_d10_pmgr["pmgr_mcx_fast_cpu_mhz"] == 1800
        assert parsed_d10_pmgr["pmgr_mcx_fast_state_found"] is True

        # Verify real D10AP AppleT8010PMGR VVFC E-core/P-core split (AppleT8010PMGR.cpp:602 & 683):
        # Monotonically sorted [600..2340] leaves _statePcoreLowest == 0 and must be repatched to
        # E-core [396, 732, 1092] + P-core [756, 1056, 1356, 1644, 1944, 2244, 2340] (_statePcoreLowest == 3).
        ecore_vvfc_entries = [(396, 114), (732, 233), (1092, 387)]
        pcore_vvfc_entries = [(756, 1390), (1056, 2195), (1356, 3630), (1644, 5260), (1944, 7895), (2244, 11678), (2340, 12498)]
        mono_vs1 = bytearray(16 * 8)
        for idx, nom_mhz in enumerate([600, 733, 867, 1001, 1135, 1269, 1403, 1536, 1670, 1804, 1938, 1944, 2072, 2206, 2340]):
            struct.pack_into("<II", mono_vs1, idx * 8, 0x03E80000 // nom_mhz, 620 + idx * 50)
        d10_vvfc_dt = _serialize_adt_node(
            [("name", b"device-tree\x00"), ("model", b"iPhone9,1\x00")],
            [
                _serialize_adt_node(
                    [("name", b"cpus\x00")],
                    [
                        _serialize_adt_node(
                            [
                                ("name", b"cpu0\x00"),
                                ("device_type", b"cpu\x00"),
                                ("timebase-frequency", struct.pack("<Q", APPLE_A10_TIMEBASE_HZ)),
                                ("clock-frequency", struct.pack("<Q", APPLE_A10_CLOCK_HZ)),
                                ("fixed-frequency", struct.pack("<Q", APPLE_A10_TIMEBASE_HZ)),
                                ("peripheral-frequency", struct.pack("<Q", APPLE_A10_TIMEBASE_HZ)),
                                ("bus-frequency", struct.pack("<Q", APPLE_A10_BUS_CLOCK_HZ)),
                                ("memory-frequency", struct.pack("<Q", APPLE_A10_MEM_CLOCK_HZ)),
                            ],
                            [],
                        )
                    ],
                ),
                _serialize_adt_node(
                    [("name", b"arm-io\x00")],
                    [
                        _serialize_adt_node(
                            [
                                ("name", b"pmgr\x00"),
                                ("compatible", b"pmgr,t8010\x00"),
                                ("#bridges", struct.pack("<I", 2)),
                                ("optional-bridge-mask", struct.pack("<I", 0x3)),
                                ("function-mcc_ctrl", struct.pack("<I", 1)),
                                ("mcx-fast-cpu-frequency", struct.pack("<I", 1944)),
                                ("e-overlap-low", struct.pack("<I", 3)),
                                ("p-overlap-high", struct.pack("<I", 2)),
                                ("ecore-static-vvfc", b"".join(struct.pack("<II", f << 16, p << 16) for f, p in ecore_vvfc_entries)),
                                ("pcore-static-vvfc", b"".join(struct.pack("<II", f << 16, p << 16) for f, p in pcore_vvfc_entries)),
                                ("perf-domains", bytes([0, 4, 0, 1]) + b"\x00" * 24 + bytes([1, 1, 1, 2]) + b"\x00" * 24),
                                ("voltage-states0", b"".join(struct.pack("<II", k, 650 + k * 50) for k in range(4))),
                                ("voltage-states1", bytes(mono_vs1)),
                            ],
                            [],
                        )
                    ],
                ),
            ],
        )
        patched_vvfc_dt, vvfc_cnt = patch_apple_devicetree_clocks(d10_vvfc_dt)
        assert vvfc_cnt == 1
        vvfc_cnt_idem_dt, vvfc_cnt_idem = patch_apple_devicetree_clocks(patched_vvfc_dt)
        assert vvfc_cnt_idem == 0 and vvfc_cnt_idem_dt == patched_vvfc_dt
        vvfc_pmgr_props = dict(_parse_adt_node_ordered(patched_vvfc_dt, 0, 0)[0]["children"][1]["children"][0]["props"])
        vs1_out = vvfc_pmgr_props["voltage-states1"]
        assert len(vs1_out) == 16 * 8
        freqs_out = []
        for idx in range(16):
            w0, w1 = struct.unpack_from("<II", vs1_out, idx * 8)
            if w0 == 0:
                assert w1 == 0
                break
            assert w1 > 0
            freqs_out.append(0x03E80000 // w0)
        assert freqs_out == [396, 732, 1092, 756, 1056, 1356, 1644, 1944, 2244, 2340]

        assert result["rootfs_is_raw_block_device"] is True
        assert result["rootfs_image_format"] == "raw-gpt-disk"
        assert result["setup_wizard_skipped"] is True
        assert len(result["paravirt_daemon_overrides"]) == len(PARAVIRT_OVERRIDE_TARGETS)
        print("prepare_ipsw.py self-test PASSED:", json.dumps({
            "kernel_entry": result["kernel_macho_verification"]["entry_pc_virt"],
            "patch_count": result["kernel_patch_report"]["patch_count"],
            "devicetree_model": result["devicetree_verification"]["metadata"]["model"],
            "cpu0_reg": result["devicetree_verification"]["cpu0_reg"],
            "cpu0_timebase_hz": result["devicetree_verification"]["cpu0_timebase_hz"],
            "wdt_clock_hz": result["devicetree_verification"]["wdt_clock_hz"],
            "chosen_random_seed_len": result["devicetree_verification"]["chosen_random_seed_len"],
            "chosen_nvram_len": result["devicetree_verification"]["chosen_nvram_len"],
            "rootfs_format": result["rootfs_image_format"],
        }))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Prepare iOS 11.4.1 (15G77 / D10AP) IPSW for HTC U11+ Userspace VM"
    )
    parser.add_argument("--ipsw", type=Path, help="Path to local iPhone9,1 11.4.1 IPSW file")
    parser.add_argument(
        "--download",
        action="store_true",
        help="Download official 15G77 IPSW (~2.7GB) from Apple CDN before extracting",
    )
    parser.add_argument(
        "--sha256",
        type=str,
        default="",
        help="Expected SHA-256 hex digest to verify IPSW integrity before extraction",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("./ios11_sandbox"),
        help="Output sandbox directory to copy onto HTC U11+ external files dir",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in verification against synthetic D10AP Mach-O / DT / UDIF-DMG IPSW",
    )
    args = parser.parse_args()

    if args.self_test:
        run_self_test()
        return 0

    ipsw_path = args.ipsw
    if args.download:
        ipsw_path = Path("iPhone_4.7_P3_11.0_11.4.1_15G77_Restore.ipsw")
        if not ipsw_path.exists():
            print(f"Downloading {IPSW_OFFICIAL_URL} -> {ipsw_path} ...")
            urllib.request.urlretrieve(IPSW_OFFICIAL_URL, ipsw_path)

    if not ipsw_path or not ipsw_path.exists():
        print("Error: Provide --ipsw <path_to_15G77.ipsw> or --download", file=sys.stderr)
        return 1

    if args.sha256:
        actual = compute_file_sha256(ipsw_path).lower()
        expected = args.sha256.strip().lower()
        if actual != expected:
            print(f"SHA-256 mismatch! expected={expected}, actual={actual}", file=sys.stderr)
            return 2
        print(f"Verified IPSW SHA-256: {actual}")

    manifest = prepare_sandbox_from_ipsw(ipsw_path, args.out)
    print(f"Sandbox prepared successfully at: {args.out.resolve()}")
    print(f"Kernel format: {manifest['kernel_compression']} ({manifest['kernel_raw_size_bytes']} bytes)")
    print(f"Kernel patches applied: {manifest['kernel_patch_report']['patch_count']}")
    print(
        f"RootFS image: {manifest['rootfs_image']} ({manifest['rootfs_image_format']}, "
        f"raw={manifest['rootfs_is_raw_block_device']}, {manifest['rootfs_image_size_bytes']} bytes)"
    )
    print(f"Paravirt daemon overrides deployed: {len(manifest['paravirt_daemon_overrides'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
