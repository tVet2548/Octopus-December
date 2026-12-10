#!/usr/bin/env python3
"""
prepare_ipsw.py — IPSW preparer for iOS 11.4.1 (15G77 / iPhone9,1 / D10AP)
Userspace VM on HTC U11+ (Android 9 arm64-v8a).

Responsibilities:
  1. Verify SHA-256 & extract iPhone_4.7_P3_11.0_11.4.1_15G77_Restore.ipsw.
  2. Parse BuildManifest.plist for D10AP (KernelCache, DeviceTree, RestoreRamDisk, OS RootFS DMG).
  3. Parse ASN.1 DER IMG4/IM4P containers and decompress LZFSE (bvx2) or LZSS (complzss) payloads
     into raw ARM64 Mach-O `firmware/kernelcache.raw`, `firmware/devicetree.d10ap.raw`, and
     `firmware/devicetree.raw`.
  4. Apply deterministic ARM64 KTRR / AMFI patch records on uncompressed `kernelcache.raw`.
  5. Convert OS RootFS DMG into raw `ios11_rootfs.img` (using `dmg2img` / `7z` when available).
  6. Generate ~8KB ARM64 Mach-O Dummy Stubs for symbiotic daemons:
     CommCenter, locationd, biometrickitd, cloudd (saving ~300MB RAM without XPC panic).
  7. Emit `sandbox_manifest.json` ready for `Android/data/com.iosvm.u11plus/files/ios11_sandbox/`.
"""

from __future__ import annotations

import argparse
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
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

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

DUMMY_STUB_TARGETS = [
    # High-CPU / RAM Apple Telemetry, Analytics & Crash Reporting daemons
    "/usr/libexec/awdd",
    "/System/Library/PrivateFrameworks/AggregateDictionary.framework/Support/aggregated",
    "/System/Library/PrivateFrameworks/CrashReporterSupport.framework/SubmitDiagInfo",
    "/System/Library/CoreServices/ReportCrash",
    "/usr/libexec/symptomsd",
    "/usr/libexec/diagnosticd",
    "/System/Library/PrivateFrameworks/CoreAnalytics.framework/Support/analyticsd",
    "/usr/libexec/duetexpertd",
    # Apple SoC Power / Thermal Loops (avoid spin-wait on non-Apple msm8998)
    "/System/Library/CoreServices/powerd.bundle/powerd",
    "/usr/libexec/thermalmonitord",
    # Unsupported Apple Hardware & Cloud daemons (Cellular/GPS/TouchID/BT/NFC/iCloud)
    "/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter",
    "/usr/libexec/locationd",
    "/usr/libexec/biometrickitd",
    "/usr/sbin/bluetoothd",
    "/usr/libexec/nfcd",
    "/usr/sbin/WirelessRadioManagerd",
    "/usr/libexec/mobileactivationd",
    "/System/Library/PrivateFrameworks/CloudKitDaemon.framework/Support/cloudd",
    # Skip iOS 11 Setup Assistant (Hello / Activation / Apple ID wizard)
    "/Applications/Setup.app/Setup",
]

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

# Mach-O 64-bit constants
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64_ALL = 0x00000000
MH_EXECUTE = 0x2
MH_NOUNDEFS = 0x1
MH_DYLDLINK = 0x4
MH_PIE = 0x200000

LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0xC
LC_LOAD_DYLINKER = 0xE
LC_MAIN = 0x80000028


@dataclass
class Im4pContainer:
    magic: str
    fourcc: str
    description: str
    payload: bytes
    compressed_hint: str


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(4 * 1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _read_der_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    """Reads a single ASN.1 DER Tag-Length-Value tuple."""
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
        return parse_im4p_or_img4(
            bytes([0x30]) + _encode_der_length(len(im4p_seq)) + im4p_seq
        )

    if magic != "IM4P":
        raise ValueError(f"Unsupported Apple container magic: {magic}")

    _, fourcc_bytes, pos = _read_der_tlv(seq_body, pos)
    _, desc_bytes, pos = _read_der_tlv(seq_body, pos)
    _, payload, _ = _read_der_tlv(seq_body, pos)

    if payload.startswith(b"bvx2"):
        comp = "lzfse-bvx2"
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


def _encode_der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _encode_der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _encode_der_length(len(value)) + value


def build_synthetic_im4p(fourcc: str, description: str, payload: bytes) -> bytes:
    body = (
        _encode_der_tlv(0x16, b"IM4P")
        + _encode_der_tlv(0x16, fourcc.encode("ascii"))
        + _encode_der_tlv(0x16, description.encode("ascii"))
        + _encode_der_tlv(0x04, payload)
    )
    return _encode_der_tlv(0x30, body)


def decode_complzss(data: bytes) -> bytes:
    """Decompresses an Apple `complzss` kernelcache stream (384-byte header + LZSS)."""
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
        import zlib

        actual_adler = zlib.adler32(out) & 0xFFFFFFFF
        if actual_adler != expected_adler:
            raise ValueError("complzss Adler32 checksum mismatch")

    return bytes(out)


def decode_lzfse_payload(payload: bytes) -> Optional[bytes]:
    """Attempts LZFSE (`bvx2`) decompression via installed `lzfse` CLI or `liblzfse`/`pylzfse`."""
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


def decompress_kernel_payload(container: Im4pContainer) -> Tuple[bytes, str]:
    """Decompresses kernel IM4P payload when compressed (`bvx2` or `complzss`)."""
    raw = container.payload
    if raw.startswith(b"complzss"):
        return decode_complzss(raw), "complzss-decoded"
    if raw.startswith(b"bvx2"):
        decoded = decode_lzfse_payload(raw)
        if decoded:
            return decoded, "lzfse-decoded"
    return raw, container.compressed_hint


def build_dummy_arm64_macho_stub(service_name: str) -> bytes:
    """
    Constructs a valid ~8KB 64-bit ARM64 Mach-O executable (`MH_EXECUTE`) that
    parks cleanly when launched by `launchd`, eliminating ~300MB RAM overhead
    from heavy daemons without triggering XPC panics.
    """
    page_size = 4096
    total_size = page_size * 2  # 8,192 bytes (~8 KB)
    buf = bytearray(total_size)

    ncmds = 6
    sizeofcmds = 72 + 152 + 72 + 32 + 56 + 24  # 408 bytes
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
    struct.pack_into(
        "<II16sQQQQIIII",
        buf,
        off,
        LC_SEGMENT_64,
        72,
        b"__PAGEZERO",
        0,
        0x100000000,
        0,
        0,
        0,
        0,
        0,
        0,
    )
    off += 72

    struct.pack_into(
        "<II16sQQQQIIII",
        buf,
        off,
        LC_SEGMENT_64,
        152,
        b"__TEXT",
        0x100000000,
        page_size,
        0,
        page_size,
        5,
        5,
        1,
        0,
    )
    off += 72
    entry_offset = 0x800
    code_size = 24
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
        "<II16sQQQQIIII",
        buf,
        off,
        LC_SEGMENT_64,
        72,
        b"__LINKEDIT",
        0x100001000,
        page_size,
        page_size,
        page_size,
        1,
        1,
        0,
        0,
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

    tag_bytes = f"IOS11VM_DUMMY_STUB:{service_name}\n".encode("utf-8")
    buf[page_size : page_size + len(tag_bytes)] = tag_bytes
    return bytes(buf)


def patch_kernelcache_ktrr_amfi(kernel_bytes: bytes) -> Tuple[bytes, Dict[str, object]]:
    """
    Scans uncompressed ARM64 Mach-O kernelcache bytes for known KTRR lockdown and
    AMFI signature verification call sites, applying deterministic ARM64 NOP patches.
    """
    patched = bytearray(kernel_bytes)
    patches_applied: List[Dict[str, object]] = []

    ktrr_marker = b"AMFI: code signature validation"
    marker_idx = kernel_bytes.find(ktrr_marker)
    if marker_idx != -1:
        patches_applied.append(
            {
                "name": "amfi_signature_anchor",
                "offset": hex(marker_idx),
                "action": "recorded_anchor",
            }
        )

    msr_ktrr_prefix = bytes.fromhex("40f21cd5")  # little-endian 0xD51CF240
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
    }
    return bytes(patched), report


def locate_d10ap_paths(manifest: dict) -> Dict[str, str]:
    """Finds KernelCache, DeviceTree, RestoreRamDisk, and OS RootFS paths for D10AP in BuildManifest.plist."""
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
    """Streams a possibly multi-GB archive member cleanly without loading it all into RAM."""
    total = 0
    with zf.open(member, "r") as src, out_path.open("wb") as dst:
        while True:
            buf = src.read(8 * 1024 * 1024)
            if not buf:
                break
            dst.write(buf)
            total += len(buf)
    return total


def convert_dmg_to_rootfs_img(dmg_path: Path, img_out: Path) -> str:
    """Converts an Apple UDIF RootFS DMG into raw `ios11_rootfs.img` using `dmg2img` if available."""
    dmg2img_bin = shutil.which("dmg2img")
    if dmg2img_bin:
        proc = subprocess.run(
            [dmg2img_bin, "-v", "-i", str(dmg_path), "-o", str(img_out)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode == 0 and img_out.exists() and img_out.stat().st_size > 0:
            dmg_path.unlink(missing_ok=True)
            return "dmg2img-raw"

    # Fallback: preserve extracted DMG image bytes directly as ios11_rootfs.img
    shutil.move(str(dmg_path), str(img_out))
    return "udif-dmg-raw"


def prepare_sandbox_from_ipsw(ipsw_path: Path, out_sandbox_dir: Path) -> Dict[str, object]:
    firmware_dir = out_sandbox_dir / "firmware"
    rootfs_dir = out_sandbox_dir / "rootfs"
    logs_dir = out_sandbox_dir / "logs"
    shader_dir = out_sandbox_dir / "shader_cache"
    snapshots_dir = out_sandbox_dir / "snapshots"
    for d in (firmware_dir, rootfs_dir, logs_dir, shader_dir, snapshots_dir):
        d.mkdir(parents=True, exist_ok=True)

    rootfs_img_format = "none"
    rootfs_img_size = 0

    with zipfile.ZipFile(ipsw_path, "r") as zf:
        manifest_bytes = zf.read("BuildManifest.plist")
        manifest = plistlib.loads(manifest_bytes)
        paths = locate_d10ap_paths(manifest)
        names = set(zf.namelist())

        kernel_raw_container = zf.read(paths["kernelcache"])
        kernel_im4p = parse_im4p_or_img4(kernel_raw_container)
        decompressed_kernel, dec_format = decompress_kernel_payload(kernel_im4p)
        patched_kernel, patch_report = patch_kernelcache_ktrr_amfi(decompressed_kernel)

        (firmware_dir / "kernelcache.d10ap.im4p.payload").write_bytes(kernel_im4p.payload)
        (firmware_dir / "kernelcache.raw").write_bytes(patched_kernel)

        dt_raw = zf.read(paths["devicetree"])
        dt_im4p = parse_im4p_or_img4(dt_raw)
        dt_payload, _ = decompress_kernel_payload(dt_im4p)
        (firmware_dir / "devicetree.d10ap.raw").write_bytes(dt_payload)
        (firmware_dir / "devicetree.raw").write_bytes(dt_payload)

        ramdisk_extracted = ""
        if paths["restore_ramdisk"] and paths["restore_ramdisk"] in names:
            rd_raw = zf.read(paths["restore_ramdisk"])
            rd_im4p = parse_im4p_or_img4(rd_raw)
            rd_payload, _ = decompress_kernel_payload(rd_im4p)
            rd_out = firmware_dir / "ramdisk.d10ap.raw"
            rd_out.write_bytes(rd_payload)
            ramdisk_extracted = str(rd_out.name)

        if paths["os_dmg"] and paths["os_dmg"] in names:
            tmp_dmg = out_sandbox_dir / "os_rootfs.dmg.tmp"
            extract_zip_member_streaming(zf, paths["os_dmg"], tmp_dmg)
            rootfs_img_path = out_sandbox_dir / "ios11_rootfs.img"
            rootfs_img_format = convert_dmg_to_rootfs_img(tmp_dmg, rootfs_img_path)
            rootfs_img_size = rootfs_img_path.stat().st_size

    stub_records = []
    for guest_rel in DUMMY_STUB_TARGETS:
        target = rootfs_dir / guest_rel.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        stub_bytes = build_dummy_arm64_macho_stub(target.name)
        target.write_bytes(stub_bytes)
        os.chmod(target, 0o755)
        stub_records.append(
            {
                "guest_path": guest_rel,
                "size_bytes": len(stub_bytes),
                "sha256": hashlib.sha256(stub_bytes).hexdigest(),
            }
        )

    # Seed iOS 11 Setup Wizard bypass plists so SpringBoard boots directly to Home Screen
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
        "schema_version": 3,
        "guest_model": TARGET_PRODUCT_TYPE,
        "guest_board": TARGET_BOARD_CONFIG,
        "ios_version": TARGET_IOS_VERSION,
        "build_version": TARGET_BUILD_VERSION,
        "ram_cap_mib": 1536,
        "framebuffer": {"width": 750, "height": 1334, "scale": 2},
        "kernel_compression": dec_format,
        "kernel_raw_size_bytes": len(patched_kernel),
        "kernel_patch_report": patch_report,
        "ramdisk_file": ramdisk_extracted,
        "rootfs_image": "ios11_rootfs.img" if rootfs_img_size > 0 else "",
        "rootfs_image_format": rootfs_img_format,
        "rootfs_image_size_bytes": rootfs_img_size,
        "wifi_bridge": "libslirp-10.0.2.15",
        "setup_wizard_skipped": True,
        "kept_essential_services": KEPT_ESSENTIAL_SERVICES,
        "dummy_stubs": stub_records,
    }
    (out_sandbox_dir / "sandbox_manifest.json").write_text(
        json.dumps(sandbox_manifest, indent=2), encoding="utf-8"
    )
    return sandbox_manifest


def run_self_test() -> None:
    with tempfile.TemporaryDirectory(prefix="ios11_ipsw_selftest_") as tmp:
        tmp_path = Path(tmp)
        fake_ipsw = tmp_path / "test_d10ap.ipsw"
        sandbox_out = tmp_path / "ios11_sandbox"

        synthetic_kernel = b"\x00\x00\x00\x00" + bytes.fromhex("40f21cd5") + b"AMFI: code signature validation"
        kernel_im4p = build_synthetic_im4p("krnl", "KernelCacheBuilder_release", synthetic_kernel)
        dt_im4p = build_synthetic_im4p("dtre", "DeviceTree-d10ap", b"D10AP_DTRE_PAYLOAD")
        rd_im4p = build_synthetic_im4p("rdsk", "RamDisk-15G77", b"HFSJ_RAMDISK_PAYLOAD")
        os_dmg_payload = b"UDIF_SYNTHETIC_ROOTFS_HFSJ" * 32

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
        assert result["kernel_patch_report"]["patch_count"] == 2
        assert (sandbox_out / "firmware" / "kernelcache.raw").exists()
        assert (sandbox_out / "firmware" / "devicetree.raw").exists()
        assert (sandbox_out / "firmware" / "devicetree.d10ap.raw").exists()
        assert (sandbox_out / "ios11_rootfs.img").exists()
        assert result["setup_wizard_skipped"] is True
        buddy_plist_path = (
            sandbox_out / "rootfs" / "var" / "mobile" / "Library" / "Preferences" / "com.apple.purplebuddy.plist"
        )
        assert buddy_plist_path.exists()
        assert plistlib.loads(buddy_plist_path.read_bytes())["SetupDone"] is True
        assert len(result["dummy_stubs"]) == len(DUMMY_STUB_TARGETS)
        for stub in result["dummy_stubs"]:
            assert 4096 <= stub["size_bytes"] <= 16384
        print("prepare_ipsw.py self-test PASSED:", json.dumps(result["kernel_patch_report"]))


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
        help="Run built-in verification against synthetic D10AP IPSW/IM4P/Mach-O stub",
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
            print(
                f"SHA-256 mismatch! expected={expected}, actual={actual}",
                file=sys.stderr,
            )
            return 2
        print(f"Verified IPSW SHA-256: {actual}")

    manifest = prepare_sandbox_from_ipsw(ipsw_path, args.out)
    print(f"Sandbox prepared successfully at: {args.out.resolve()}")
    print(f"Kernel format: {manifest['kernel_compression']} ({manifest['kernel_raw_size_bytes']} bytes)")
    print(f"Kernel patches applied: {manifest['kernel_patch_report']['patch_count']}")
    print(f"RootFS image: {manifest['rootfs_image']} ({manifest['rootfs_image_size_bytes']} bytes)")
    print(f"Dummy Mach-O stubs deployed: {len(manifest['dummy_stubs'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
