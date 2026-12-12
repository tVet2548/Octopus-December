#include "d10ap_machine.h"
#include "dual_logger.h"
#include "sandbox_ffi.h"
#include "vm_config.h"
#include "xnu_loader.h"

#include <array>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

std::string gSandboxRoot;

void appendLe32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFU));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFU));
}

void appendLe64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFFULL));
    }
}

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readLe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v |= static_cast<uint64_t>(p[i]) << (i * 8);
    }
    return v;
}

struct DtProp {
    std::string name;
    std::vector<uint8_t> val;
    bool externalFlag = false;
};

struct DtNode {
    std::vector<DtProp> props;
    std::vector<DtNode> children;
};

std::vector<uint8_t> makeBytes(const char* s) {
    std::vector<uint8_t> out;
    while (*s) {
        out.push_back(static_cast<uint8_t>(*s++));
    }
    out.push_back(0);
    return out;
}

std::vector<uint8_t> makeU32(uint32_t v) {
    std::vector<uint8_t> out;
    appendLe32(out, v);
    return out;
}

std::vector<uint8_t> makeU64(uint64_t v) {
    std::vector<uint8_t> out;
    appendLe64(out, v);
    return out;
}

void serializeDt(const DtNode& n, std::vector<uint8_t>& out) {
    appendLe32(out, static_cast<uint32_t>(n.props.size()));
    appendLe32(out, static_cast<uint32_t>(n.children.size()));
    for (const auto& p : n.props) {
        uint8_t nameBuf[32]{};
        std::strncpy(reinterpret_cast<char*>(nameBuf), p.name.c_str(), 31);
        out.insert(out.end(), nameBuf, nameBuf + 32);
        const uint32_t lenField = static_cast<uint32_t>(p.val.size()) |
                                  (p.externalFlag ? 0x80000000U : 0U);
        appendLe32(out, lenField);
        out.insert(out.end(), p.val.begin(), p.val.end());
        while ((out.size() & 3U) != 0U) {
            out.push_back(0);
        }
    }
    for (const auto& c : n.children) {
        serializeDt(c, out);
    }
}

bool parseDt(const uint8_t* p, size_t len, size_t& pos, DtNode& out) {
    if (pos + 8 > len) return false;
    const uint32_t nProps = readLe32(p + pos);
    const uint32_t nChildren = readLe32(p + pos + 4);
    pos += 8;
    out.props.reserve(nProps);
    for (uint32_t i = 0; i < nProps; ++i) {
        if (pos + 36 > len) return false;
        DtProp prop;
        prop.name = std::string(reinterpret_cast<const char*>(p + pos),
                                strnlen(reinterpret_cast<const char*>(p + pos), 32));
        const uint32_t rawLen = readLe32(p + pos + 32);
        prop.externalFlag = (rawLen & 0x80000000U) != 0U;
        const uint32_t propLen = rawLen & 0x7FFFFFFFU;
        pos += 36;
        const size_t aligned = (static_cast<size_t>(propLen) + 3ULL) & ~3ULL;
        if (pos + aligned > len) return false;
        prop.val.assign(p + pos, p + pos + propLen);
        pos += aligned;
        out.props.push_back(std::move(prop));
    }
    out.children.resize(nChildren);
    for (uint32_t i = 0; i < nChildren; ++i) {
        if (!parseDt(p, len, pos, out.children[i])) return false;
    }
    return true;
}

const DtProp* findProp(const DtNode& n, const char* name) {
    for (const auto& p : n.props) {
        if (p.name == name) return &p;
    }
    return nullptr;
}

std::vector<uint8_t> buildMiniArm64MachO(const std::vector<uint32_t>& insns,
                                         uint64_t textVirt = 0xFFFFFFF007004000ULL) {
    // Header (32) + LC_SEGMENT_64 (72) + LC_UNIXTHREAD (288) = 392 bytes; code at 0x4000
    constexpr uint32_t kHeaderSize = 32;
    constexpr uint32_t kSegSize = 72;
    constexpr uint32_t kUnixThreadSize = 16 + 34 * 8; // flavor=6, count=68, x0..x30, sp, pc, cpsr
    constexpr uint32_t kCodeOff = 0x4000;
    const uint32_t codeBytes = static_cast<uint32_t>(insns.size() * 4);
    const uint32_t totalSize = kCodeOff + ((codeBytes + 0x3FFFU) & ~0x3FFFU);

    std::vector<uint8_t> blob(totalSize, 0);
    auto write32 = [&](size_t off, uint32_t v) {
        blob[off + 0] = static_cast<uint8_t>(v & 0xFFU);
        blob[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
        blob[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
        blob[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFU);
    };
    auto write64 = [&](size_t off, uint64_t v) {
        for (int i = 0; i < 8; ++i) {
            blob[off + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFULL);
        }
    };

    // mach_header_64
    write32(0, 0xFEEDFACFU);
    write32(4, 0x0100000CU); // ARM64
    write32(8, 0U);
    write32(12, 2U); // MH_EXECUTE
    write32(16, 2U); // ncmds
    write32(20, kSegSize + kUnixThreadSize);

    // LC_SEGMENT_64 __TEXT
    size_t off = kHeaderSize;
    write32(off + 0, 0x19U); // LC_SEGMENT_64
    write32(off + 4, kSegSize);
    std::memcpy(blob.data() + off + 8, "__TEXT", 6);
    write64(off + 24, textVirt);
    write64(off + 32, totalSize);
    write64(off + 40, 0ULL);
    write64(off + 48, totalSize);
    write32(off + 56, 7U);
    write32(off + 60, 7U);

    // LC_UNIXTHREAD
    off += kSegSize;
    write32(off + 0, 0x5U); // LC_UNIXTHREAD
    write32(off + 4, kUnixThreadSize);
    write32(off + 8, 6U);  // ARM_THREAD_STATE64
    write32(off + 12, 68U);
    write64(off + 16 + 32 * 8, textVirt + kCodeOff); // PC

    for (size_t i = 0; i < insns.size(); ++i) {
        write32(kCodeOff + i * 4, insns[i]);
    }
    return blob;
}

} // namespace

extern "C" {
int32_t sandbox_init(const char* sandbox_root) {
    gSandboxRoot = sandbox_root ? sandbox_root : "";
    return 0;
}
int32_t sandbox_resolve_path(const char* guest_path, char* out_buf, size_t out_cap) {
    if (!guest_path || !out_buf || out_cap == 0 || gSandboxRoot.empty()) return -1;
    std::string rel(guest_path);
    if (rel.empty() || rel.front() != '/' || rel.find('\\') != std::string::npos) return -1;
    // Match Rust core-sandbox/src/vfs.rs: strictly reject any ".." traversal component (-6)
    size_t pos = 0U;
    while (pos < rel.size()) {
        const size_t next = rel.find('/', pos);
        const std::string seg = (next == std::string::npos)
            ? rel.substr(pos)
            : rel.substr(pos, next - pos);
        if (seg == "..") return -6;
        if (next == std::string::npos) break;
        pos = next + 1U;
    }
    const std::string full = gSandboxRoot + "/rootfs" + rel;
    if (full.size() + 1 > out_cap) return -1;
    std::memcpy(out_buf, full.c_str(), full.size() + 1);
    return static_cast<int32_t>(full.size());
}
int32_t sandbox_validate_macho(const uint8_t* data_ptr, size_t data_len) {
    if (!data_ptr || data_len < 4) return -1;
    return (readLe32(data_ptr) == 0xFEEDFACFU) ? 1 : 0;
}
int32_t sandbox_self_test(const char*) { return 0; }
int32_t sandbox_last_error(char* out_buf, size_t out_cap) {
    if (out_buf && out_cap > 0) out_buf[0] = '\0';
    return 0;
}
}

int main() {
    using namespace iosvm;

    const fs::path tempRoot = fs::temp_directory_path() / "ios11_d10ap_verify";
    std::error_code ec;
    fs::remove_all(tempRoot, ec);
    fs::create_directories(tempRoot / "firmware", ec);
    fs::create_directories(tempRoot / "logs", ec);

    // 1. Construct DeviceTree with timebase-frequency = 0 (both 32-bit cpu0 and 64-bit cpu1)
    DtNode root;
    root.props = {
        {"name", makeBytes("device-tree")},
        {"model", makeBytes("iPhone9,1"), true},
        {"compatible", makeBytes("iPhone9,1\0D10AP\0AppleARM")},
    };
    DtNode cpus;
    cpus.props = {
        {"name", makeBytes("cpus")},
        {"#address-cells", makeU32(1)},
        {"#size-cells", makeU32(0)},
        {"timebase-frequency", makeU32(0)},
    };
    DtNode cpu0;
    cpu0.props = {
        {"name", makeBytes("cpu0")},
        {"device_type", makeBytes("cpu")},
        {"reg", makeU32(0)},
        {"cpu-id", makeU32(0)},
        {"state", makeBytes("not-running")},
        {"timebase-frequency", makeU32(0)},
        {"clock-frequency", makeU32(0)},
    };
    DtNode cpu1;
    cpu1.props = {
        {"name", makeBytes("cpu1")},
        {"device_type", makeBytes("cpu")},
        {"reg", makeU32(1)},
        {"cpu-id", makeU32(1)},
        {"state", makeBytes("not-running")},
        {"timebase-frequency", makeU64(0ULL)},
        {"clock-frequency", makeU64(0ULL)},
    };
    cpus.children = {cpu0, cpu1};

    DtNode chosen;
    chosen.props = {
        {"name", makeBytes("chosen")},
        {"random-seed", std::vector<uint8_t>{}},
        {"nvram-proxy-data", std::vector<uint8_t>{}},
        {"firmware-version", std::vector<uint8_t>{}},
        {"boot-args", std::vector<uint8_t>{}},
        {"debug-enabled", std::vector<uint8_t>{}},
        {"secure-root-prefix", std::vector<uint8_t>{}},
        {"dram-base", std::vector<uint8_t>{}},
        {"unique-chip-id", std::vector<uint8_t>{}},
        {"system-trusted", std::vector<uint8_t>{}},
    };
    auto makeU64Pair = [](uint64_t a, uint64_t b) {
        std::vector<uint8_t> out = makeU64(a);
        const auto tail = makeU64(b);
        out.insert(out.end(), tail.begin(), tail.end());
        return out;
    };
    auto makeRangesEntry = [](uint64_t child, uint64_t parent, uint64_t len) {
        std::vector<uint8_t> out = makeU64(child);
        const auto p = makeU64(parent);
        const auto l = makeU64(len);
        out.insert(out.end(), p.begin(), p.end());
        out.insert(out.end(), l.begin(), l.end());
        return out;
    };
    DtNode wdtNode;
    wdtNode.props = {
        {"name", makeBytes("wdt")},
        {"compatible", makeBytes("wdt,t8010\0wdt,s5l8960x")},
        {"reg", makeU64Pair(0x102B0000ULL, 0x4000ULL)},
        {"clock-frequency", makeU32(0)},
    };
    DtNode uart0Node;
    uart0Node.props = {
        {"name", makeBytes("uart0")},
        {"reg", makeU64Pair(0x0A0C0000ULL, 0x1000ULL)},
        {"clock-frequency", makeU32(0)},
    };
    DtNode spi0Node;
    spi0Node.props = {
        {"name", makeBytes("spi0")},
        {"clock-frequency", makeU64(0ULL)},
    };
    DtNode i2c0Node;
    i2c0Node.props = {
        {"name", makeBytes("i2c0")},
        {"clock-frequency", makeU32(48000000U)},
    };
    DtNode pmgrNode;
    pmgrNode.props = {
        {"name", makeBytes("pmgr")},
        {"clock-frequencies", makeU64Pair(24000000ULL, 200000000ULL)},
    };
    DtNode armIo;
    armIo.props = {
        {"name", makeBytes("arm-io")},
        {"ranges", makeRangesEntry(0ULL, 0x200000000ULL, 0x20000000ULL)},
    };
    armIo.children = {wdtNode, uart0Node, spi0Node, i2c0Node, pmgrNode};
    root.children = {cpus, chosen, armIo};

    std::vector<uint8_t> dtBlob;
    serializeDt(root, dtBlob);
    {
        std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary);
        dtOut.write(reinterpret_cast<const char*>(dtBlob.data()), static_cast<std::streamsize>(dtBlob.size()));
    }

    // 2. Construct ARM64 Mach-O probe exercising rtclock_init system registers & UART print:
    // Checks CNTFRQ_EL0 == 24000000 (0x016E3600), CNTPCT_EL0 >= 0, CNTVCT_EL0 >= CNTPCT_EL0,
    // CNTP_TVAL/CTL & CNTV_TVAL/CTL enable bit, and prints "OK\n" to UART 0x20A0C0020 then WFI loop.
    // Code indices: 0..31 = main + loop, 32 = fail label.
    const std::vector<uint32_t> code = {
        // 0: MRS X0, CNTFRQ_EL0 (0xD53BE000)
        0xD53BE000U,
        // 1..4: Compare X0 against 0x016E3600 -> B.NE fail (+28 insns -> 32)
        0xD2A02DC1U, // 1: MOVZ X1, #0x16E, LSL #16
        0xF286C001U, // 2: MOVK X1, #0x3600
        0xEB01001FU, // 3: CMP X0, X1
        0x54000381U, // 4: B.NE #28 (idx 4 + 28 = 32)

        // 5..8: Check CNTPCT_EL0 (0xD53BE022) and CNTVCT_EL0 (0xD53BE043) -> B.LT fail
        0xD53BE022U, // 5: MRS X2, CNTPCT_EL0
        0xD53BE043U, // 6: MRS X3, CNTVCT_EL0
        0xEB02007FU, // 7: CMP X3, X2
        0x5400030BU, // 8: B.LT #24 (idx 8 + 24 = 32)

        // 9..15: Program CNTP_TVAL_EL0 = 1000, CNTP_CTL_EL0 = 1, read back CNTP_CTL_EL0
        0xD2807D04U, // 9: MOV X4, #1000
        0xD51BE204U, // 10: MSR CNTP_TVAL_EL0, X4
        0xD2800025U, // 11: MOV X5, #1
        0xD51BE225U, // 12: MSR CNTP_CTL_EL0, X5
        0xD53BE226U, // 13: MRS X6, CNTP_CTL_EL0
        0xF24000DFU, // 14: TST X6, #1
        0x54000220U, // 15: B.EQ #17 (idx 15 + 17 = 32)

        // 16..20: Program CNTV_TVAL_EL0 = 1000, CNTV_CTL_EL0 = 1, read back CNTV_CTL_EL0
        0xD51BE304U, // 16: MSR CNTV_TVAL_EL0, X4
        0xD51BE325U, // 17: MSR CNTV_CTL_EL0, X5
        0xD53BE327U, // 18: MRS X7, CNTV_CTL_EL0
        0xF24000FFU, // 19: TST X7, #1
        0x54000180U, // 20: B.EQ #12 (idx 20 + 12 = 32)

        // 21..31: Write "OK\n" to UART0 @ 0x20A0C0020 (X9 = 0x20A0C0020)
        0xD2C00049U, // 21: MOVZ X9, #0x2, LSL #32
        0xF2A14189U, // 22: MOVK X9, #0x0A0C, LSL #16
        0xF2800409U, // 23: MOVK X9, #0x0020
        0xD28009EAU, // 24: MOV X10, #'O' (0x4F)
        0xB900012AU, // 25: STR W10, [X9]
        0xD280096AU, // 26: MOV X10, #'K' (0x4B)
        0xB900012AU, // 27: STR W10, [X9]
        0xD280014AU, // 28: MOV X10, #'\n' (0x0A)
        0xB900012AU, // 29: STR W10, [X9]
        0xD503207FU, // 30: WFI
        0x17FFFFFFU, // 31: B -1 (idx 30)

        // 32+: fail: write "F\n"
        0xD2C00049U, 0xF2A14189U, 0xF2800409U,
        0xD28008CAU, 0xB900012AU, // 'F'
        0xD280014AU, 0xB900012AU, // '\n'
        0xD503207FU, 0x17FFFFFFU
    };
    const auto machoBlob = buildMiniArm64MachO(code);
    {
        std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary);
        kOut.write(reinterpret_cast<const char*>(machoBlob.data()), static_cast<std::streamsize>(machoBlob.size()));
    }

    // Part A: Direct loadXnuKernelIntoGuestRam test
    std::vector<uint8_t> ram(128ULL * 1024ULL * 1024ULL, 0);
    const LoadedXnuImage img = loadXnuKernelIntoGuestRam(
        tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, true, false);
    assert(img.ok);
    assert(img.hasDeviceTree);
    assert(img.hasCpu0Node);
    assert(img.cpuNodeCount == 2U);
    assert(img.bootCpuTimebaseHz == kGuestCntFrqHz);
    assert(img.dtPatchedClockProps >= 4U);
    assert(img.dtClearedExternalFlags >= 1U);
    assert(img.bootCpuState == "running");
    assert(img.hasChosenNode);
    assert(img.chosenRandomSeedLen == 64U);
    assert(img.chosenRandomSeedNonZero);
    assert(img.chosenNvramLen == 8192U);
    assert(img.chosenPatchedProps >= 6U);
    assert(img.chosenZeroLenProps == 0U);
    assert(img.hasArmIoNode);
    assert(img.hasWdtNode);
    assert(img.wdtClockAfterHz == kGuestCntFrqHz);
    assert(img.wdtRegPhys == kD10ApWdtBase);
    assert(img.armIoClockPropsPatched == 3U); // wdt + uart0 + spi0 (i2c0=48MHz untouched)

    // Inspect materialized DeviceTree directly in Guest RAM
    const uint64_t dtOff = img.deviceTreePhys - kGuestDramBase;
    DtNode ramDt;
    size_t parsePos = 0;
    assert(parseDt(ram.data() + dtOff, img.deviceTreeBytes, parsePos, ramDt));
    assert(parsePos == img.deviceTreeBytes);

    const DtNode* ramCpus = nullptr;
    const DtNode* ramChosen = nullptr;
    const DtNode* ramArmIo = nullptr;
    for (const auto& c : ramDt.children) {
        const auto* nm = findProp(c, "name");
        if (!nm) continue;
        const std::string nameStr(reinterpret_cast<const char*>(nm->val.data()));
        if (nameStr == "cpus") {
            ramCpus = &c;
        } else if (nameStr == "chosen") {
            ramChosen = &c;
        } else if (nameStr == "arm-io") {
            ramArmIo = &c;
        }
    }
    assert(ramArmIo != nullptr && ramArmIo->children.size() == 5U);
    const auto* ramWdtClk = findProp(ramArmIo->children[0], "clock-frequency");
    const auto* ramUartClk = findProp(ramArmIo->children[1], "clock-frequency");
    const auto* ramSpiClk = findProp(ramArmIo->children[2], "clock-frequency");
    const auto* ramI2cClk = findProp(ramArmIo->children[3], "clock-frequency");
    const auto* ramPmgrClks = findProp(ramArmIo->children[4], "clock-frequencies");
    assert(ramWdtClk && ramWdtClk->val.size() == 4 && readLe32(ramWdtClk->val.data()) == 24000000U);
    assert(ramUartClk && ramUartClk->val.size() == 4 && readLe32(ramUartClk->val.data()) == 24000000U);
    assert(ramSpiClk && ramSpiClk->val.size() == 8 && readLe64(ramSpiClk->val.data()) == 24000000ULL);
    assert(ramI2cClk && ramI2cClk->val.size() == 4 && readLe32(ramI2cClk->val.data()) == 48000000U);
    assert(ramPmgrClks && ramPmgrClks->val.size() == 16);
    assert(ramCpus != nullptr);
    assert(ramCpus->children.size() == 2U);
    const auto* ramCpusTb = findProp(*ramCpus, "timebase-frequency");
    assert(ramCpusTb && ramCpusTb->val.size() == 4 && readLe32(ramCpusTb->val.data()) == 24000000U);

    const auto* ramCpu0Tb = findProp(ramCpus->children[0], "timebase-frequency");
    const auto* ramCpu0Clk = findProp(ramCpus->children[0], "clock-frequency");
    assert(ramCpu0Tb && ramCpu0Tb->val.size() == 4 && readLe32(ramCpu0Tb->val.data()) == 24000000U);
    assert(ramCpu0Clk && ramCpu0Clk->val.size() == 4 && readLe32(ramCpu0Clk->val.data()) == 2340000000U);
    const auto* ramCpu0Fixed = findProp(ramCpus->children[0], "fixed-frequency");
    const auto* ramCpu0Periph = findProp(ramCpus->children[0], "peripheral-frequency");
    const auto* ramCpu0Bus = findProp(ramCpus->children[0], "bus-frequency");
    const auto* ramCpu0Mem = findProp(ramCpus->children[0], "memory-frequency");
    assert(ramCpu0Fixed && ramCpu0Fixed->val.size() == 8 && readLe64(ramCpu0Fixed->val.data()) == 24000000ULL);
    assert(ramCpu0Periph && ramCpu0Periph->val.size() == 8 && readLe64(ramCpu0Periph->val.data()) == 24000000ULL);
    assert(ramCpu0Bus && ramCpu0Bus->val.size() == 8 && readLe64(ramCpu0Bus->val.data()) == 100000000ULL);
    assert(ramCpu0Mem && ramCpu0Mem->val.size() == 8 && readLe64(ramCpu0Mem->val.data()) == 1600000000ULL);
    const auto* ramWdtIds = findProp(ramArmIo->children[0], "clock-ids");
    assert(ramWdtIds && ramWdtIds->val.size() == 4 && readLe32(ramWdtIds->val.data()) == 4U);

    const auto* ramCpu1Tb = findProp(ramCpus->children[1], "timebase-frequency");
    const auto* ramCpu1Clk = findProp(ramCpus->children[1], "clock-frequency");
    assert(ramCpu1Tb && ramCpu1Tb->val.size() == 8 && readLe64(ramCpu1Tb->val.data()) == 24000000ULL);
    assert(ramCpu1Clk && ramCpu1Clk->val.size() == 8 && readLe64(ramCpu1Clk->val.data()) == 2340000000ULL);

    assert(ramChosen != nullptr);
    const auto* ramSeed = findProp(*ramChosen, "random-seed");
    assert(ramSeed && !ramSeed->externalFlag && ramSeed->val.size() == 64U);
    bool seedNonZero = false;
    for (uint8_t b : ramSeed->val) {
        if (b != 0U) {
            seedNonZero = true;
            break;
        }
    }
    assert(seedNonZero);
    const auto* ramNvram = findProp(*ramChosen, "nvram-proxy-data");
    assert(ramNvram && ramNvram->val.size() == 8192U && ramNvram->val[0] == 0x70U);
    const auto* ramFwVer = findProp(*ramChosen, "firmware-version");
    assert(ramFwVer && std::string(reinterpret_cast<const char*>(ramFwVer->val.data())) == "iBoot-4076.70.11");
    const auto* ramBootArgs = findProp(*ramChosen, "boot-args");
    assert(ramBootArgs && std::string(reinterpret_cast<const char*>(ramBootArgs->val.data())) == "-v serial=3 debug=0x14e apcie=0x103");
    const auto* ramDbgEn = findProp(*ramChosen, "debug-enabled");
    assert(ramDbgEn && ramDbgEn->val.size() == 4U && readLe32(ramDbgEn->val.data()) == 1U);
    const auto* ramSecRoot = findProp(*ramChosen, "secure-root-prefix");
    assert(ramSecRoot && ramSecRoot->val.size() >= 1U && ramSecRoot->val[0] == 0U);
    const auto* ramDramBase = findProp(*ramChosen, "dram-base");
    assert(ramDramBase && ramDramBase->val.size() == 8U && readLe64(ramDramBase->val.data()) == kGuestDramBase);
    const auto* ramSysTrusted = findProp(*ramChosen, "system-trusted");
    assert(ramSysTrusted && ramSysTrusted->val.size() == 4U && readLe32(ramSysTrusted->val.data()) == 1U);
    for (const auto& prop : ramChosen->props) {
        assert(!prop.val.empty());
    }

    // Part B: Live D10ApMachine boot + rtclock/timer register verification + UART + snapshot round-trip
    D10ApMachine vm;
    VmBootConfig cfg;
    cfg.sandboxRoot = tempRoot.string();
    cfg.verboseBoot = true;
    cfg.hostWifiSlirp = false;
    cfg.dummyStubsEnabled = true;
    cfg.watchdogAutoAbort30s = false;
    cfg.vcpuCount = 1;

    assert(vm.start(cfg));
    auto endsWith = [](const std::string& s, const std::string& suffix) {
        return s.size() >= suffix.size() &&
               s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
    };
    bool sawOk = false;
    for (int i = 0; i < 40; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
        for (const auto& l : lines) {
            if (endsWith(l, "] OK")) {
                sawOk = true;
                break;
            }
            if (endsWith(l, "] F")) {
                std::cerr << "ARM64 rtclock test hit FAIL branch!\n";
                return 1;
            }
        }
        if (sawOk) break;
    }
    if (!sawOk) {
        const auto stErr = vm.status();
        std::cerr << "sawOk=false insns=" << stErr.instructionsExecuted
                  << " pc=0x" << std::hex << stErr.guestPc << std::dec
                  << " halt=" << stErr.haltReason << "\n";
        for (const auto& l : DualLogger::instance().recentLines(LogStream::UartKernel, 32)) {
            std::cerr << "LOG: " << l << "\n";
        }
    }
    assert(sawOk);

    const auto st = vm.status();
    assert(st.running);
    assert(st.instructionsExecuted > 0);
    assert(st.uartLinesEmitted >= 1);

    const auto snapPath = (tempRoot / "snapshot.vm").string();
    const auto snapSave = vm.saveSnapshot(snapPath);
    assert(snapSave.ok);
    vm.stop();

    const auto snapLoad = vm.loadSnapshot(snapPath, cfg);
    assert(snapLoad.ok);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    const auto st2 = vm.status();
    assert(st2.running);
    vm.stop();

    // Verify uart_kernel.log received A-to-Z logs including OK and Kryo 280 perf log
    {
        std::ifstream logIn(tempRoot / "logs" / "uart_kernel.log");
        std::string allLogs((std::istreambuf_iterator<char>(logIn)), std::istreambuf_iterator<char>());
        assert(allLogs.find("clockPropsPatched=") != std::string::npos);
        assert(allLogs.find("tb=24000000") != std::string::npos);
        assert(allLogs.find("randomSeedLen=64") != std::string::npos);
        assert(allLogs.find("nvramLen=8192") != std::string::npos);
        assert(allLogs.find("[CPU0_PERF]") != std::string::npos);
        assert(allLogs.find("] OK\n") != std::string::npos);
    }

    // Part C: Materialize firmware/kernel_prealigned.bin via processIosSandboxArtifacts and boot via single contiguous mmap
    const auto processed = processIosSandboxArtifacts(tempRoot.string());
    assert(processed.readyToBoot);
    assert(fs::exists(tempRoot / "firmware" / "kernel_prealigned.bin"));

    assert(vm.start(cfg));
    bool sawMmapOk = false;
    for (int i = 0; i < 40; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
        const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
        for (const auto& l : lines) {
            if (l.find("prealigned-mmap") != std::string::npos) {
                sawMmapOk = true;
            }
        }
        if (sawMmapOk && endsWith(lines.empty() ? std::string() : lines.back(), "] OK")) break;
    }
    assert(sawMmapOk);
    const auto st3 = vm.status();
    assert(st3.running);
    assert(st3.sourceFormat == "prealigned-mmap");
    vm.stop();

    // Part D: Verify 0xdac0112a (CLZ X10, X9) and newly added ARM64 ISA groups
    {
        const std::vector<uint32_t> isaCodeFixed = {
            0xD2C01FE9U, // 0: MOVZ X9, #0x00FF, LSL #32
            0xDAC0112AU, // 1: CLZ X10, X9 (exact opcode from 989,602 halt)
            0xF100615FU, // 2: CMP X10, #24
            0x540005A1U, // 3: B.NE +45 -> 48

            0xDAC0152BU, // 4: CLS X11, X9
            0xF1005D7FU, // 5: CMP X11, #23
            0x54000541U, // 6: B.NE +42 -> 48

            0xD2800060U, // 7: MOV X0, #3
            0xD28000A1U, // 8: MOV X1, #5
            0x9E670000U, // 9: FMOV D0, X0
            0x9E670021U, // 10: FMOV D1, X1
            0x0EE1E002U, // 11: PMULL V2.1Q, V0.1D, V1.1D
            0x9E660042U, // 12: FMOV X2, D2
            0xF1003C5FU, // 13: CMP X2, #15
            0x54000441U, // 14: B.NE +34 -> 48

            0x5F445408U, // 15: SHL D8, D0, #4
            0x9E660103U, // 16: FMOV X3, D8
            0xF100C07FU, // 17: CMP X3, #48
            0x540003C1U, // 18: B.NE +30 -> 48

            0x1E60100BU, // 19: FMOV D11, #2.0
            0x1E6F100CU, // 20: FMOV D12, #1.5
            0x1E6C496DU, // 21: FMAX D13, D11, D12
            0x1E64418EU, // 22: FRINTN D14, D12
            0x1E6C2170U, // 23: FCMPE D11, D12
            0x1E6C0563U, // 24: FCCMP D11, D12, #3, EQ
            0x9E60018EU, // 25: FCVTNS X14, D12 (rounds 1.5 -> 2)
            0x9E42F9CFU, // 26: SCVTF D15, X14, #2 (2/4 = 0.5)
            0x9E58F9EFU, // 27: FCVTZS X15, D15, #2 (0.5*4 = 2)
            0xF10009FFU, // 28: CMP X15, #2
            0x54000261U, // 29: B.NE +19 -> 48

            0xD10043FFU, // 30: SUB SP, SP, #16
            0xF90003E9U, // 31: STR X9, [SP]
            0x4D4087E7U, // 32: LD1 {V7.D}[1], [SP]
            0x9EAE00F0U, // 33: FMOV X16, V7.D[1]
            0x910043FFU, // 34: ADD SP, SP, #16
            0xEB09021FU, // 35: CMP X16, X9
            0x54000181U, // 36: B.NE +12 -> 48

            0xD2C00049U, // 37: MOVZ X9, #0x2, LSL #32
            0xF2A14189U, // 38: MOVK X9, #0x0A0C, LSL #16
            0xF2800409U, // 39: MOVK X9, #0x0020
            0xD2800A0AU, // 40: MOV X10, #'P' (0x50)
            0xB900012AU, // 41: STR W10, [X9]
            0xD280096AU, // 42: MOV X10, #'K' (0x4B)
            0xB900012AU, // 43: STR W10, [X9]
            0xD280014AU, // 44: MOV X10, #'\n' (0x0A)
            0xB900012AU, // 45: STR W10, [X9]
            0xD503207FU, // 46: WFI
            0x17FFFFFFU, // 47: B -1

            // 48+: FAIL
            0xD2C00049U, 0xF2A14189U, 0xF2800409U,
            0xD28008CAU, 0xB900012AU,
            0xD280014AU, 0xB900012AU,
            0xD503207FU, 0x17FFFFFFU
        };
        const auto isaMachO = buildMiniArm64MachO(isaCodeFixed);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(isaMachO.data()), static_cast<std::streamsize>(isaMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawPk = false;
        for (int i = 0; i < 40; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] PK")) {
                    sawPk = true;
                    break;
                }
                if (endsWith(l, "] F")) {
                    std::cerr << "ARM64 Part D ISA probe hit FAIL branch!\n";
                    return 1;
                }
            }
            if (sawPk) break;
        }
        if (!sawPk) {
            const auto stErr = vm.status();
            std::cerr << "Part D sawPk=false pc=0x" << std::hex << stErr.guestPc << std::dec
                      << " halt=" << stErr.haltReason << "\n";
        }
        assert(sawPk);
        vm.stop();
    }

    // Part E: XNU 16 KiB MMU (exact TCR=0x226519a519, SCTLR=0x3454593d) + Software TLB
    //         + exact OSUnserializeXML Base64 decoder opcodes + TLBI VMALLE1 + CNTP FIQ delivery
    {
        // Build 48 KB of Base64 input encoding a 36 KB deterministic pattern ending with "</data>"
        constexpr size_t kRawBytes = 36864U; // multiple of 3 -> 49152 Base64 chars (~1.8M insns)
        std::vector<uint8_t> expectedDecoded(kRawBytes);
        for (size_t i = 0; i < kRawBytes; ++i) {
            expectedDecoded[i] = static_cast<uint8_t>((i * 73U + 19U) & 0xFFU);
        }
        static const char kB64Alpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string b64Input;
        b64Input.reserve((kRawBytes / 3U) * 4U + 16U);
        for (size_t i = 0; i < kRawBytes; i += 3U) {
            const uint32_t v = (static_cast<uint32_t>(expectedDecoded[i]) << 16) |
                               (static_cast<uint32_t>(expectedDecoded[i + 1]) << 8) |
                               static_cast<uint32_t>(expectedDecoded[i + 2]);
            b64Input.push_back(kB64Alpha[(v >> 18) & 0x3FU]);
            b64Input.push_back(kB64Alpha[(v >> 12) & 0x3FU]);
            b64Input.push_back(kB64Alpha[(v >> 6) & 0x3FU]);
            b64Input.push_back(kB64Alpha[v & 0x3FU]);
            if ((i % 57U) == 54U) b64Input.push_back('\n'); // exercise whitespace skipping too!
        }
        b64Input += "</data>";

        // Physical layout inside 1.5 GiB DRAM:
        //   __TEXT loads at XnuLoader physBase 0x805004000 (entry PA 0x805008000)
        //   __DATA loads at 0x805004000 + (0xFFFFFFF008040000 - 0xFFFFFFF007004000) = 0x806040000
        constexpr uint64_t kArenaPa = 0x806040000ULL;
        std::vector<uint8_t> highArena(0x6C000U, 0U);
        auto w32A = [&](size_t off, uint32_t v) {
            highArena[off + 0] = static_cast<uint8_t>(v & 0xFFU);
            highArena[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
            highArena[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
            highArena[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFU);
        };
        auto w64A = [&](size_t off, uint64_t v) {
            for (int i = 0; i < 8; ++i) highArena[off + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFULL);
        };
        auto emit = [&](size_t off, const std::vector<uint32_t>& words) {
            for (size_t i = 0; i < words.size(); ++i) w32A(off + i * 4U, words[i]);
        };
        auto bImm = [](size_t from, size_t to) -> uint32_t {
            const int32_t disp = static_cast<int32_t>((to - from) / 4);
            return 0x14000000U | (static_cast<uint32_t>(disp) & 0x03FFFFFFU);
        };
        auto bCond = [](size_t from, size_t to, uint32_t cond) -> uint32_t {
            const int32_t disp = static_cast<int32_t>((to - from) / 4);
            return 0x54000000U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5) | (cond & 0xFU);
        };
        auto cbzW = [](size_t from, size_t to, uint32_t rt) -> uint32_t {
            const int32_t disp = static_cast<int32_t>((to - from) / 4);
            return 0x34000000U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5) | (rt & 0x1FU);
        };
        auto tbnz31 = [](size_t from, size_t to, uint32_t rt) -> uint32_t {
            const int32_t disp = static_cast<int32_t>((to - from) / 4);
            return 0x37F80000U | ((static_cast<uint32_t>(disp) & 0x3FFFU) << 5) | (rt & 0x1FU);
        };

        // At 0x0B00 (VBAR = 0xFFFFFFF00752C800 -> +0x300 = FIQ EL1h):
        emit(0x0B00, {
            0xD29F59D4U, // MOVZ X20, #0xFACE
            0xD51BE23FU, // MSR CNTP_CTL_EL0, XZR
            0xD69F03E0U  // ERET
        });

        // Base64 decode routine modeled on exact XNU OSUnserializeXML opcodes (VA 0xFFFFFFF00752D380..0xFFFFFFF00752D500)
        emit(0x1380, {
            0xD10103FFU, // 0x1380: SUB SP, SP, #0x40
            0xB90023FFU, // 0x1384: STR WZR, [SP, #0x20]
            0xB90027FFU, // 0x1388: STR WZR, [SP, #0x24]
            0xD2800016U, // 0x138C: MOV X22, #0
            bImm(0x1390, 0x14D0), // 0x1390: B 0x14D0 (fetch first char)
        });
        emit(0x13B4, {
            0x1200190BU,          // 0x13B4: AND W11, W8, #0x7F
            0x7100297FU,          // 0x13B8: CMP W11, #0x0A ('\n')
            bCond(0x13BC, 0x14D0, 0U), // 0x13BC: B.EQ 0x14D0
            0x7100F57FU,          // 0x13C0: CMP W11, #0x3D ('=')
            bCond(0x13C4, 0x1500, 0U), // 0x13C4: B.EQ 0x1500 (done)
            cbzW(0x13C8, 0x1500, 8U),  // 0x13C8: CBZ W8, 0x1500 (done)
            0x38E849A8U,          // 0x13CC: LDRSB W8, [X13, W8, UXTW]  <-- EXACT TRACE OPCODE!
            tbnz31(0x13D0, 0x1408, 8U),// 0x13D0: TBNZ W8, #31, 0x1408     <-- EXACT TRACE OPCODE!
            0x29442BE9U,          // 0x13D4: LDP W9, W10, [SP, #0x20]   <-- EXACT TRACE OPCODE!
            0x0B0A190AU,          // 0x13D8: ADD W10, W8, W10, LSL #6     <-- EXACT TRACE OPCODE!
            0x11000529U,          // 0x13DC: ADD W9, W9, #1
            0x7200053FU,          // 0x13E0: TST W9, #3
            bCond(0x13E4, 0x1414, 0U), // 0x13E4: B.EQ 0x1414
            0x29042BE9U,          // 0x13E8: STP W9, W10, [SP, #0x20]
            bImm(0x13EC, 0x14D0), // 0x13EC: B 0x14D0
        });
        emit(0x1408, {
            0xD2800016U,          // 0x1408: MOV X22, #0
            bImm(0x140C, 0x1500), // 0x140C: B 0x1500
        });
        emit(0x1414, {
            0x53105D49U,          // 0x1414: LSR W9, W10, #16
            0x38366AE9U,          // 0x1418: STRB W9, [X23, X22]        <-- EXACT TRACE OPCODE!
            0x910006D6U,          // 0x141C: ADD X22, X22, #1
            0x53083D49U,          // 0x1420: LSR W9, W10, #8
            0x38366AE9U,          // 0x1424: STRB W9, [X23, X22]
            0x910006D6U,          // 0x1428: ADD X22, X22, #1
            0x38366AEAU,          // 0x142C: STRB W10, [X23, X22]
            0x910006D6U,          // 0x1430: ADD X22, X22, #1
            0xB90023FFU,          // 0x1434: STR WZR, [SP, #0x20]
            0xB90027FFU,          // 0x1438: STR WZR, [SP, #0x24]
            bImm(0x143C, 0x14D0), // 0x143C: B 0x14D0
        });
        emit(0x14D0, {
            0xF9400269U,          // 0x14D0: LDR X9, [X19, #0]
            0xB9800A68U,          // 0x14D4: LDRSW X8, [X19, #8]
            0x9100050AU,          // 0x14D8: ADD X10, X8, #1
            0xB9000A6AU,          // 0x14DC: STR W10, [X19, #8]
            0x38EA6928U,          // 0x14E0: LDRSB W8, [X9, X10]        <-- EXACT TRACE OPCODE!
            0x7100F11FU,          // 0x14E4: CMP W8, #0x3C ('<')
            bCond(0x14E8, 0x13B4, 1U), // 0x14E8: B.NE 0x13B4
            bImm(0x14EC, 0x1500), // 0x14EC: B 0x1500 (saw '<')
        });

        // Compute host rolling 32-bit checksum of expectedDecoded:
        uint32_t expectedSum = 0U;
        for (uint8_t b : expectedDecoded) {
            expectedSum = expectedSum * 33U + b;
        }
        constexpr size_t kFailOff = 0x1600U;
        const uint64_t newPteB = (kArenaPa + 0x10000ULL) | 3ULL; // Page B @ 0x806050003
        emit(0x1500, {
            0x910103FFU,                // 0x1500: ADD SP, SP, #0x40
            0xD2920018U,                // 0x1504: MOVZ X24, #0x9000 (36864)
            0xEB1802DFU,                // 0x1508: CMP X22, X24
            bCond(0x150C, kFailOff, 1U),// 0x150C: B.NE fail

            // Checksum every decoded byte in [X23 .. X23 + kRawBytes)
            0xD2800000U,                // 0x1510: MOV X0, #0 (idx)
            0xD2800001U,                // 0x1514: MOV W1, #0 (hash)
            // loop @ 0x1518:
            0x38606AE2U,                // 0x1518: LDRB W2, [X23, X0]
            0x0B011421U,                // 0x151C: ADD W1, W1, W1, LSL #5  (W1 * 33)
            0x0B020021U,                // 0x1520: ADD W1, W1, W2
            0x91000400U,                // 0x1524: ADD X0, X0, #1
            0xEB18001FU,                // 0x1528: CMP X0, X24
            bCond(0x152C, 0x1518, 1U),  // 0x152C: B.NE 0x1518
            0xD2800002U | ((expectedSum & 0xFFFFU) << 5),        // 0x1530: MOVZ X2, #lo
            0xF2A00002U | (((expectedSum >> 16) & 0xFFFFU) << 5),// 0x1534: MOVK X2, #hi, LSL #16
            0x6B02003FU,                // 0x1538: CMP W1, W2
            bCond(0x153C, kFailOff, 1U),// 0x153C: B.NE fail

            // TLBI test: read [X25] (must be 0x11223344), patch PTE -> Page B, TLBI VMALLE1, re-read (must be 0xAABBCCDD)
            0xB9400320U,                // 0x1540: LDR W0, [X25]
            0xD2866881U,                // 0x1544: MOVZ X1, #0x3344
            0xF2A22441U,                // 0x1548: MOVK X1, #0x1122, LSL #16
            0x6B01001FU,                // 0x154C: CMP W0, W1
            bCond(0x1550, kFailOff, 1U),// 0x1550: B.NE fail

            0xD2800002U | ((newPteB & 0xFFFFU) << 5),         // 0x1554: MOVZ X2, #...
            0xF2A00002U | (((newPteB >> 16) & 0xFFFFU) << 5), // 0x1558: MOVK X2, #..., LSL #16
            0xF2C00002U | (((newPteB >> 32) & 0xFFFFU) << 5), // 0x155C: MOVK X2, #..., LSL #32
            0xD2874103U,                // 0x1560: MOVZ X3, #0x3A08 (L3[0x741])
            0xF8236B42U,                // 0x1564: STR X2, [X26, X3]
            0xD508871FU,                // 0x1568: TLBI VMALLE1
            0xD5033F9FU,                // 0x156C: DSB SY
            0xD5033FDFU,                // 0x1570: ISB
            0xB9400320U,                // 0x1574: LDR W0, [X25]
            0xD2999BA1U,                // 0x1578: MOVZ X1, #0xCCDD
            0xF2B55761U,                // 0x157C: MOVK X1, #0xAABB, LSL #16
            0x6B01001FU,                // 0x1580: CMP W0, W1
            bCond(0x1584, kFailOff, 1U),// 0x1584: B.NE fail

            // Test CNTP Timer FIQ delivery
            0xD2800144U,                // 0x1588: MOV X4, #10
            0xD51BE204U,                // 0x158C: MSR CNTP_TVAL_EL0, X4
            0xD2800025U,                // 0x1590: MOV X5, #1
            0xD51BE225U,                // 0x1594: MSR CNTP_CTL_EL0, X5
            0xD2800014U,                // 0x1598: MOV X20, #0
            0xD50341FFU,                // 0x159C: MSR DAIFClr, #1
            0xD503207FU,                // 0x15A0: WFI
            0xD29F59C6U,                // 0x15A4: MOVZ X6, #0xFACE
            0xEB06029FU,                // 0x15A8: CMP X20, X6
            bCond(0x15AC, kFailOff, 1U),// 0x15AC: B.NE fail

            // Print "PE\n" to UART0 MMIO
            0xD2800A07U,                // 0x15B0: MOV X7, #'P'
            0xB9000367U,                // 0x15B4: STR W7, [X27]
            0xD28008A7U,                // 0x15B8: MOV X7, #'E'
            0xB9000367U,                // 0x15BC: STR W7, [X27]
            0xD2800147U,                // 0x15C0: MOV X7, #'\n'
            0xB9000367U,                // 0x15C4: STR W7, [X27]
            0xD50343DFU,                // 0x15C8: MSR DAIFSet, #3
            0xD503207FU,                // 0x15CC: WFI
            bImm(0x15D0, 0x15CC),       // 0x15D0: B 0x15CC
        });
        emit(kFailOff, {
            0xD28008C7U,                // MOV X7, #'F'
            0xB9000367U,                // STR W7, [X27]
            0xD2800147U,                // MOV X7, #'\n'
            0xB9000367U,                // STR W7, [X27]
            0xD503207FU,                // WFI
            bImm(kFailOff + 0x14U, kFailOff + 0x10U)
        });

        // Populate State/Table page @ highArena + 0x8000 (VA 0xFFFFFFE01BD00000):
        w64A(0x8000 + 0, 0xFFFFFFE01BD10000ULL);
        w32A(0x8000 + 8, 0xFFFFFFFFU);
        std::memset(highArena.data() + 0x8100, 0xFF, 128);
        for (uint8_t idx = 0; idx < 64; ++idx) {
            highArena[0x8100 + static_cast<size_t>(kB64Alpha[idx])] = idx;
        }
        w32A(0xC000, 0x11223344U);  // TLBI Page A @ +0xC000
        w32A(0x10000, 0xAABBCCDDU); // TLBI Page B @ +0x10000
        std::memcpy(highArena.data() + 0x20000, b64Input.data(), b64Input.size());

        // 16 KiB VMSAv8-64 Page Tables inside highArena (PA base = kArenaPa = 0x806040000):
        //   +0x50000: L1_TTBR1
        //   +0x54000: L2_high (L1[7])
        //   +0x58000: L3_code (L2_high[0x3A])
        //   +0x5C000: L2_data (L1[6])
        //   +0x60000: L3_data (L2_data[0x0D])
        //   +0x64000: L1_TTBR0
        //   +0x68000: L2_TTBR0 (L1[0]) -> L2[0x402] maps 32 MiB block 0x804000000..0x805FFFFFF (trampoline idmap)
        w64A(0x50000 + 7U * 8U, (kArenaPa + 0x54000ULL) | 3ULL);
        w64A(0x50000 + 6U * 8U, (kArenaPa + 0x5C000ULL) | 3ULL);
        w64A(0x54000 + 0x003U * 8U, (kArenaPa + 0x58000ULL) | 3ULL);
        w64A(0x58000 + 0x54BU * 8U, (kArenaPa + 0x00000ULL) | 3ULL); // Code + VBAR (0xFFFFFFF00752C000)
        w64A(0x5C000 + 0x00DU * 8U, (kArenaPa + 0x60000ULL) | 3ULL);
        w64A(0x60000 + 0x740U * 8U, (kArenaPa + 0x08000ULL) | 3ULL); // State + Table
        w64A(0x60000 + 0x741U * 8U, (kArenaPa + 0x0C000ULL) | 3ULL); // TLBI VA (initially Page A)
        w64A(0x60000 + 0x742U * 8U, (kArenaPa + 0x60000ULL) | 3ULL); // Alias to L3_data for PTE update
        w64A(0x60000 + 0x743U * 8U, 0x20A0C0003ULL);                  // UART0 MMIO
        for (size_t p = 0; p < 4U; ++p) {
            w64A(0x60000 + (0x744U + p) * 8U, (kArenaPa + 0x20000ULL + p * 0x4000ULL) | 3ULL); // b64Input 64K
            w64A(0x60000 + (0x748U + p) * 8U, (kArenaPa + 0x40000ULL + p * 0x4000ULL) | 3ULL); // decodedOut 64K
        }
        w64A(0x60000 + 0x75AU * 8U, (kArenaPa + 0x04000ULL) | 3ULL); // Stack

        w64A(0x64000 + 0U * 8U, (kArenaPa + 0x68000ULL) | 3ULL);     // L1_TTBR0[0] -> L2_TTBR0
        w64A(0x68000 + 0x402U * 8U, 0x804000001ULL);                  // 32 MiB identity block for 0x805008000

        auto emitMov64 = [](std::vector<uint32_t>& out, uint32_t rd, uint64_t val) {
            out.push_back(0xD2800000U | ((val & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2A00000U | (((val >> 16) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2C00000U | (((val >> 32) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2E00000U | (((val >> 48) & 0xFFFFU) << 5) | rd);
        };
        std::vector<uint32_t> tramp;
        emitMov64(tramp, 0, kArenaPa + 0x64000ULL);
        tramp.push_back(0xD5182000U); // MSR TTBR0_EL1, X0 (identity map for MMU-on transition)
        emitMov64(tramp, 0, kArenaPa + 0x50000ULL);
        tramp.push_back(0xD5182020U); // MSR TTBR1_EL1, X0
        emitMov64(tramp, 1, 0x000000226519A519ULL);
        tramp.push_back(0xD5182041U); // MSR TCR_EL1, X1
        emitMov64(tramp, 2, 0xFFFFFFF00752C800ULL);
        tramp.push_back(0xD518C002U); // MSR VBAR_EL1, X2
        emitMov64(tramp, 3, 0xFFFFFFE01BD6BF00ULL);
        tramp.push_back(0x9100007FU); // MOV SP, X3
        emitMov64(tramp, 19, 0xFFFFFFE01BD00000ULL);
        emitMov64(tramp, 13, 0xFFFFFFE01BD00100ULL);
        emitMov64(tramp, 23, 0xFFFFFFE01BD20000ULL);
        emitMov64(tramp, 25, 0xFFFFFFE01BD04000ULL);
        emitMov64(tramp, 26, 0xFFFFFFE01BD08000ULL);
        emitMov64(tramp, 27, 0xFFFFFFE01BD0C020ULL);
        emitMov64(tramp, 4, 0xFFFFFFF00752D380ULL);
        emitMov64(tramp, 5, 0x000000003454593DULL); // exact XNU SCTLR_EL1!
        tramp.push_back(0xD5181005U); // MSR SCTLR_EL1, X5 (MMU ON!)
        tramp.push_back(0xD5033FDFU); // ISB
        tramp.push_back(0xD61F0080U); // BR X4

        // Build 2-segment Mach-O (__TEXT @ 0xFFFFFFF007004000 -> PA 0x805004000, __DATA @ 0xFFFFFFF008040000 -> PA 0x806040000)
        std::vector<uint8_t> machoE;
        {
            constexpr uint32_t kHdrSz = 32U;
            constexpr uint32_t kSegSz = 72U;
            constexpr uint32_t kUtSz = 16U + 34U * 8U;
            constexpr uint32_t kTextFileOff = 0x4000U;
            constexpr uint32_t kTextSize = 0x8000U;
            const uint32_t kDataFileOff = kTextFileOff + 0x4000U;
            const uint32_t kDataSize = static_cast<uint32_t>(highArena.size());
            machoE.assign(kDataFileOff + kDataSize, 0U);
            auto mW32 = [&](size_t off, uint32_t v) {
                machoE[off + 0] = static_cast<uint8_t>(v & 0xFFU);
                machoE[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFU);
                machoE[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFU);
                machoE[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFU);
            };
            auto mW64 = [&](size_t off, uint64_t v) {
                for (int i = 0; i < 8; ++i) machoE[off + i] = static_cast<uint8_t>((v >> (i * 8)) & 0xFFULL);
            };
            mW32(0, 0xFEEDFACFU);
            mW32(4, 0x0100000CU);
            mW32(12, 2U);
            mW32(16, 3U);
            mW32(20, 2U * kSegSz + kUtSz);

            size_t off = kHdrSz;
            mW32(off + 0, 0x19U);
            mW32(off + 4, kSegSz);
            std::memcpy(machoE.data() + off + 8, "__TEXT", 6);
            mW64(off + 24, 0xFFFFFFF007004000ULL);
            mW64(off + 32, kTextSize);
            mW64(off + 40, 0ULL);
            mW64(off + 48, kTextSize);
            mW32(off + 56, 7U);
            mW32(off + 60, 7U);
            off += kSegSz;

            mW32(off + 0, 0x19U);
            mW32(off + 4, kSegSz);
            std::memcpy(machoE.data() + off + 8, "__DATA", 6);
            mW64(off + 24, 0xFFFFFFF008040000ULL);
            mW64(off + 32, kDataSize);
            mW64(off + 40, kDataFileOff);
            mW64(off + 48, kDataSize);
            mW32(off + 56, 3U);
            mW32(off + 60, 3U);
            off += kSegSz;

            mW32(off + 0, 0x5U);
            mW32(off + 4, kUtSz);
            mW32(off + 8, 6U);
            mW32(off + 12, 68U);
            mW64(off + 16 + 32 * 8, 0xFFFFFFF007004000ULL + kTextFileOff);

            for (size_t i = 0; i < tramp.size(); ++i) mW32(kTextFileOff + i * 4U, tramp[i]);
            std::memcpy(machoE.data() + kDataFileOff, highArena.data(), highArena.size());
        }

        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(machoE.data()), static_cast<std::streamsize>(machoE.size()));
        }
        const auto tStart = std::chrono::steady_clock::now();
        assert(vm.start(cfg));
        bool sawPe = false;
        for (int i = 0; i < 80; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] PE")) {
                    sawPe = true;
                    break;
                }
                if (endsWith(l, "] F")) {
                    std::cerr << "Part E MMU+Base64+TLBI+FIQ test hit FAIL branch!\n";
                    return 1;
                }
            }
            if (sawPe) break;
        }
        const auto tEnd = std::chrono::steady_clock::now();
        const double elapsedMs = std::chrono::duration<double, std::milli>(tEnd - tStart).count();
        const auto stE = vm.status();
        if (!sawPe) {
            std::cerr << "Part E sawPe=false insns=" << stE.instructionsExecuted
                      << " mmu=" << stE.mmuEnabled
                      << " pc=0x" << std::hex << stE.guestPc << std::dec
                      << " halt=" << stE.haltReason << "\n";
            for (const auto& l : DualLogger::instance().recentLines(LogStream::UartKernel, 32)) {
                std::cerr << "LOG: " << l << "\n";
            }
        }
        assert(sawPe);
        assert(stE.mmuEnabled);
        assert(stE.instructionsExecuted > 1200000ULL);
        vm.stop();

        const double mips = (static_cast<double>(stE.instructionsExecuted) / 1e6) / (elapsedMs / 1000.0);
        std::cout << "Part E MMU(16K)+SW-TLB Base64 (" << kRawBytes << "B, " << stE.instructionsExecuted
                  << " insns) completed in " << elapsedMs << " ms (" << mips << " MIPS) | TLBI + CNTP FIQ OK\n";
    }

    // Part F: ARMv8.0-A Cryptographic Extensions KAT (AES-128 FIPS-197 Enc/Dec, SHA-1, Multi-Block SHA-256, LD4R, ID_AA64ISAR0_EL1)
    {
        // Standard FIPS-197 AES-128 key schedule for key 2b7e1516 28aed2a6 abf71588 09cf4f3c
        static const uint32_t kAes128RkWords[11][4] = {
            {0x16157e2bU, 0xa6d2ae28U, 0x8815f7abU, 0x3c4fcf09U},
            {0x17fefaa0U, 0xb12c5488U, 0x3939a323U, 0x05766c2aU},
            {0xf295c2f2U, 0x43b9967aU, 0x7a803559U, 0x7ff65973U},
            {0x7d47803dU, 0x3efe1647U, 0x447e231eU, 0x3b887a6dU},
            {0x41a544efU, 0x7f5b52a8U, 0x3b2571b6U, 0x00ad0bdbU},
            {0xf8c6d1d4U, 0x879d837cU, 0xbcb8f2caU, 0xbc15f911U},
            {0x7aa3886dU, 0xfd3e0b11U, 0x4186f9dbU, 0xfd9300caU},
            {0x0ef7544eU, 0xf3c95f5fU, 0xb24fa684U, 0x4fdca64eU},
            {0x2173d2eaU, 0xd2ba8db5U, 0x60f52b31U, 0x2f298d7fU},
            {0xf36677acU, 0x21dcfa19U, 0x4129d128U, 0x6e005c57U},
            {0xa8f914d0U, 0x8925eec9U, 0xc80c3fe1U, 0xa60c63b6U},
        };
        static const uint32_t kAesPtWords[4] = {0xa8f64332U, 0x8d305a88U, 0xa2983131U, 0x340737e0U};
        static const uint32_t kAesCtWords[4] = {0x1d842539U, 0xfb09dc02U, 0x978511dcU, 0x320b6a19U};
        static const uint32_t kSha256K[64] = {
            0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
            0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
            0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
            0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
            0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
            0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
            0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
            0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
        };
        static const uint32_t kSha256Init[8] = {
            0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
            0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
        };
        static const uint32_t kSha256Exp2Blk[8] = {
            0x248d6a61U, 0xd20638b8U, 0xe5c02693U, 0x0c3e6039U,
            0xa33ce459U, 0x64ff2167U, 0xf6ecedd4U, 0x19db06c1U
        };
        static const uint32_t kSha1Init[5] = {
            0x67452301U, 0xefcdab89U, 0x98badcfeU, 0x10325476U, 0xc3d2e1f0U
        };
        static const uint32_t kSha1K[4] = {
            0x5a827999U, 0x6ed9eba1U, 0x8f1bbcdcU, 0xca62c1d6U
        };
        static const uint32_t kSha1ExpAbc[5] = {
            0xa9993e36U, 0x4706816aU, 0xba3e2571U, 0x7850c26cU, 0x9cd0d89dU
        };

        auto emitMov64 = [](std::vector<uint32_t>& out, uint32_t rd, uint64_t val) {
            out.push_back(0xD2800000U | ((val & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2A00000U | (((val >> 16) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2C00000U | (((val >> 32) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2E00000U | (((val >> 48) & 0xFFFFU) << 5) | rd);
        };
        auto emitLdrQ = [](uint32_t rt, uint32_t rn, uint32_t qIdx) {
            return 0x3DC00000U | ((qIdx & 0xFFFU) << 10) | (rn << 5) | rt;
        };
        auto emitLdrS = [](uint32_t rt, uint32_t rn, uint32_t sIdx) {
            return 0xBD400000U | ((sIdx & 0xFFFU) << 10) | (rn << 5) | rt;
        };
        auto emitAese = [](uint32_t rd, uint32_t rn) { return 0x4E284800U | (rn << 5) | rd; };
        auto emitAesd = [](uint32_t rd, uint32_t rn) { return 0x4E285800U | (rn << 5) | rd; };
        auto emitAesmc = [](uint32_t rd, uint32_t rn) { return 0x4E286800U | (rn << 5) | rd; };
        auto emitAesimc = [](uint32_t rd, uint32_t rn) { return 0x4E287800U | (rn << 5) | rd; };
        auto emitEor16b = [](uint32_t rd, uint32_t rn, uint32_t rm) { return 0x6E201C00U | (rm << 16) | (rn << 5) | rd; };
        auto emitMov16b = [](uint32_t rd, uint32_t rn) { return 0x4EA01C00U | (rn << 16) | (rn << 5) | rd; };
        auto emitAdd4s = [](uint32_t rd, uint32_t rn, uint32_t rm) { return 0x4EA08400U | (rm << 16) | (rn << 5) | rd; };
        auto emitRev32_16b = [](uint32_t rd, uint32_t rn) { return 0x6E200800U | (rn << 5) | rd; };
        auto emitSha1C = [](uint32_t rd, uint32_t rn, uint32_t rm) { return 0x5E000000U | (rm << 16) | (rn << 5) | rd; };
        auto emitSha1P = [](uint32_t rd, uint32_t rn, uint32_t rm) { return 0x5E001000U | (rm << 16) | (rn << 5) | rd; };
        auto emitSha1M = [](uint32_t rd, uint32_t rn, uint32_t rm) { return 0x5E002000U | (rm << 16) | (rn << 5) | rd; };
        auto emitSha1Su0 = [](uint32_t rd, uint32_t rn, uint32_t rm) { return 0x5E003000U | (rm << 16) | (rn << 5) | rd; };
        auto emitSha1H = [](uint32_t rd, uint32_t rn) { return 0x5E280800U | (rn << 5) | rd; };
        auto emitSha1Su1 = [](uint32_t rd, uint32_t rn) { return 0x5E281800U | (rn << 5) | rd; };
        auto emitSha256H = [](uint32_t rd, uint32_t rn, uint32_t rm) { return 0x5E004000U | (rm << 16) | (rn << 5) | rd; };
        auto emitSha256H2 = [](uint32_t rd, uint32_t rn, uint32_t rm) { return 0x5E005000U | (rm << 16) | (rn << 5) | rd; };
        auto emitSha256Su1 = [](uint32_t rd, uint32_t rn, uint32_t rm) { return 0x5E006000U | (rm << 16) | (rn << 5) | rd; };
        auto emitSha256Su0 = [](uint32_t rd, uint32_t rn) { return 0x5E282800U | (rn << 5) | rd; };
        auto emitLd4r4s = [](uint32_t rt, uint32_t rn) { return 0x4D60E800U | (rn << 5) | rt; };
        auto emitBne = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x54000001U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5);
        };
        auto emitB = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x14000000U | (static_cast<uint32_t>(disp) & 0x03FFFFFFU);
        };

        // Build code and record patch locations for data pointers + fail jumps
        std::vector<uint32_t> code;
        std::vector<size_t> failBranchSites;
        size_t x20PatchIdx = 0, x21PatchIdx = 0, x22PatchIdx = 0, x23PatchIdx = 0;

        // 1) Check ID_AA64ISAR0_EL1 == 0x0000000000011120 (AES=2, SHA1=1, SHA2=1, CRC32=1)
        auto markStage = [&](uint32_t tag) {
            code.push_back(0xD2800000U | ((static_cast<uint32_t>('0' + tag) & 0xFFFFU) << 5) | 28U);
        };
        markStage(1U);
        code.push_back(0xD5380600U); // MRS X0, ID_AA64ISAR0_EL1
        emitMov64(code, 1, 0x0000000000011120ULL);
        code.push_back(0xEB01001FU); // CMP X0, X1
        failBranchSites.push_back(code.size());
        code.push_back(0); // patched B.NE fail

        // Setup base pointers into data table appended after code:
        x20PatchIdx = code.size();
        emitMov64(code, 20, 0);
        x21PatchIdx = code.size();
        emitMov64(code, 21, 0);
        x22PatchIdx = code.size();
        emitMov64(code, 22, 0);
        x23PatchIdx = code.size();
        emitMov64(code, 23, 0);

        auto emitCmpV0WithMemQ = [&](uint32_t baseReg, uint32_t qOff) {
            code.push_back(emitLdrQ(14U, baseReg, qOff));
            code.push_back(0x9E660000U); // FMOV X0, D0
            code.push_back(0x9EAE0001U); // FMOV X1, V0.D[1]
            code.push_back(0x9E6601C2U); // FMOV X2, D14
            code.push_back(0x9EAE01C3U); // FMOV X3, V14.D[1]
            code.push_back(0xEB02001FU); // CMP X0, X2
            failBranchSites.push_back(code.size());
            code.push_back(0);
            code.push_back(0xEB03003FU); // CMP X1, X3
            failBranchSites.push_back(code.size());
            code.push_back(0);
        };

        // 2) AES-128 Encrypt (FIPS-197 Appendix B): V7 = pt (matches exact AESE V7, V4 opcode 0x4e284887 on round 0!)
        markStage(2U);
        code.push_back(emitLdrQ(7U, 20U, 11U)); // V7 = PT
        for (uint32_t r = 0; r < 9U; ++r) {
            code.push_back(emitLdrQ(4U, 20U, r));
            code.push_back(emitAese(7U, 4U)); // round 0 emits 0x4e284887!
            code.push_back(emitAesmc(7U, 7U));
        }
        code.push_back(emitLdrQ(4U, 20U, 9U));
        code.push_back(emitAese(7U, 4U));
        code.push_back(emitLdrQ(4U, 20U, 10U));
        code.push_back(emitEor16b(0U, 7U, 4U)); // V0 = CT
        emitCmpV0WithMemQ(20U, 12U);            // Compare against expected CT!

        // 3) AES-128 Decrypt (Equivalent Inverse Cipher on V0 -> recover PT)
        markStage(3U);
        code.push_back(emitLdrQ(4U, 20U, 10U));
        code.push_back(emitAesd(0U, 4U));
        code.push_back(emitAesimc(0U, 0U));
        for (uint32_t r = 9U; r >= 2U; --r) {
            code.push_back(emitLdrQ(4U, 20U, r));
            code.push_back(emitAesimc(4U, 4U));
            code.push_back(emitAesd(0U, 4U));
            code.push_back(emitAesimc(0U, 0U));
        }
        code.push_back(emitLdrQ(4U, 20U, 1U));
        code.push_back(emitAesimc(4U, 4U));
        code.push_back(emitAesd(0U, 4U));
        code.push_back(emitLdrQ(4U, 20U, 0U));
        code.push_back(emitEor16b(0U, 0U, 4U));
        emitCmpV0WithMemQ(20U, 11U);            // Compare against original PT!

        // 4) SHA-256 Multi-Block (2 blocks @ X21 + 288B, K @ X21 + 32B, Init @ X21 + 0, Exp @ X21 + 416B)
        markStage(4U);
        code.push_back(emitLdrQ(0U, 21U, 0U));  // Init H0..H3
        code.push_back(emitLdrQ(1U, 21U, 1U));  // Init H4..H7
        for (uint32_t blk = 0; blk < 2U; ++blk) {
            code.push_back(emitMov16b(2U, 0U));
            code.push_back(emitMov16b(3U, 1U));
            for (uint32_t w = 0; w < 4U; ++w) {
                code.push_back(emitLdrQ(16U + w, 21U, 18U + blk * 4U + w));
                code.push_back(emitRev32_16b(16U + w, 16U + w));
            }
            for (uint32_t j = 0; j < 16U; ++j) {
                const uint32_t w0 = 16U + ((j + 0U) & 3U);
                const uint32_t w1 = 16U + ((j + 1U) & 3U);
                const uint32_t w2 = 16U + ((j + 2U) & 3U);
                const uint32_t w3 = 16U + ((j + 3U) & 3U);
                code.push_back(emitLdrQ(4U, 21U, 2U + j)); // K[j*4..j*4+3]
                code.push_back(emitAdd4s(5U, w0, 4U));
                code.push_back(emitMov16b(6U, 0U));
                code.push_back(emitSha256H(0U, 1U, 5U));
                code.push_back(emitSha256H2(1U, 6U, 5U));
                if (j + 4U < 16U) {
                    code.push_back(emitSha256Su0(w0, w1));
                    code.push_back(emitSha256Su1(w0, w2, w3));
                }
            }
            code.push_back(emitAdd4s(0U, 0U, 2U));
            code.push_back(emitAdd4s(1U, 1U, 3U));
        }
        emitCmpV0WithMemQ(21U, 26U);            // H0..H3 == kSha256Exp2Blk[0..3]
        code.push_back(emitMov16b(0U, 1U));
        emitCmpV0WithMemQ(21U, 27U);            // H4..H7 == kSha256Exp2Blk[4..7]

        // 5) SHA-1 Single Block ("abc") + LD4R replicate check on K constants
        markStage(5U);
        code.push_back(emitLdrQ(0U, 22U, 0U));  // Init H0..H3
        code.push_back(emitLdrS(1U, 22U, 4U));  // Init H4 (S1)
        code.push_back(0x910082C4U);            // ADD X4, X22, #32 -> K table for LD4R
        code.push_back(emitLd4r4s(8U, 4U));     // LD4R {V8.4S-V11.4S}, [X4]
        code.push_back(emitMov16b(2U, 0U));
        code.push_back(emitMov16b(3U, 1U));
        for (uint32_t w = 0; w < 4U; ++w) {
            code.push_back(emitLdrQ(16U + w, 22U, 3U + w));
            code.push_back(emitRev32_16b(16U + w, 16U + w));
        }
        for (uint32_t j = 0; j < 20U; ++j) {
            const uint32_t w0 = 16U + ((j + 0U) & 3U);
            const uint32_t w1 = 16U + ((j + 1U) & 3U);
            const uint32_t w2 = 16U + ((j + 2U) & 3U);
            const uint32_t w3 = 16U + ((j + 3U) & 3U);
            const uint32_t kReg = 8U + (j / 5U);
            code.push_back(emitAdd4s(5U, w0, kReg));
            code.push_back(emitMov16b(6U, 0U));
            if (j < 5U) code.push_back(emitSha1C(0U, 1U, 5U));
            else if (j < 10U || j >= 15U) code.push_back(emitSha1P(0U, 1U, 5U));
            else code.push_back(emitSha1M(0U, 1U, 5U));
            code.push_back(emitSha1H(1U, 6U));
            if (j + 4U < 20U) {
                code.push_back(emitSha1Su0(w0, w1, w2));
                code.push_back(emitSha1Su1(w0, w3));
            }
        }
        code.push_back(emitAdd4s(0U, 0U, 2U));
        code.push_back(emitAdd4s(1U, 1U, 3U));
        emitCmpV0WithMemQ(22U, 7U);             // Check H0..H3
        code.push_back(0x1E260020U);            // FMOV W0, S1
        code.push_back(0xB94082C1U);            // LDR W1, [X22, #128]
        code.push_back(0x6B01001FU);            // CMP W0, W1
        failBranchSites.push_back(code.size());
        code.push_back(0);

        // 6) Verify LD3R {V0.4S-V2.4S}, [X23] replicates all 3 distinct elements cleanly
        markStage(6U);
        code.push_back(0x4D40EAE0U);            // LD3R {V0.4S-V2.4S}, [X23]
        code.push_back(0x9E660000U);            // FMOV X0, D0 (elem0 | (elem0 << 32))
        code.push_back(0x9E660042U);            // FMOV X2, D2 (elem2 | (elem2 << 32))
        code.push_back(0xB94002E1U);            // LDR W1, [X23, #0]
        code.push_back(0xAA018021U);            // ORR X1, X1, X1, LSL #32
        code.push_back(0xEB01001FU);            // CMP X0, X1
        failBranchSites.push_back(code.size());
        code.push_back(0);
        code.push_back(0xB9400AE3U);            // LDR W3, [X23, #8]
        code.push_back(0xAA038063U);            // ORR X3, X3, X3, LSL #32
        code.push_back(0xEB03005FU);            // CMP X2, X3
        failBranchSites.push_back(code.size());
        code.push_back(0);

        // Print "CR\n" to UART0 MMIO (0x20A0C0020) and halt cleanly
        emitMov64(code, 9, 0x20A0C0020ULL);
        code.push_back(0xD280086AU); // MOV X10, #'C'
        code.push_back(0xB900012AU); // STR W10, [X9]
        code.push_back(0xD2800A4AU); // MOV X10, #'R'
        code.push_back(0xB900012AU); // STR W10, [X9]
        code.push_back(0xD280014AU); // MOV X10, #'\n'
        code.push_back(0xB900012AU); // STR W10, [X9]
        const size_t okWaitIdx = code.size();
        code.push_back(0xD503207FU); // WFI
        code.push_back(emitB(code.size(), okWaitIdx));

        const size_t failIdx = code.size();
        for (size_t site : failBranchSites) {
            code[site] = emitBne(site, failIdx);
        }
        emitMov64(code, 9, 0x20A0C0020ULL);
        code.push_back(0xB900013CU); // STR W28, [X9]
        code.push_back(0xD28008CAU); // MOV X10, #'F'
        code.push_back(0xB900012AU); // STR W10, [X9]
        code.push_back(0xD280014AU); // MOV X10, #'\n'
        code.push_back(0xB900012AU); // STR W10, [X9]
        const size_t failWaitIdx = code.size();
        code.push_back(0xD503207FU); // WFI
        code.push_back(emitB(code.size(), failWaitIdx));

        // Align data section to 16-byte boundary (multiple of 4 uint32 words)
        while ((code.size() & 3U) != 0U) code.push_back(0xD503201FU); // NOP

        constexpr uint64_t kCodePa = 0x805008000ULL;
        auto patchMov64 = [&](size_t idx, uint32_t rd, uint64_t val) {
            code[idx + 0] = 0xD2800000U | ((val & 0xFFFFU) << 5) | rd;
            code[idx + 1] = 0xF2A00000U | (((val >> 16) & 0xFFFFU) << 5) | rd;
            code[idx + 2] = 0xF2C00000U | (((val >> 32) & 0xFFFFU) << 5) | rd;
            code[idx + 3] = 0xF2E00000U | (((val >> 48) & 0xFFFFU) << 5) | rd;
        };

        // Append AES data
        patchMov64(x20PatchIdx, 20U, kCodePa + code.size() * 4ULL);
        for (int r = 0; r < 11; ++r) {
            for (int w = 0; w < 4; ++w) code.push_back(kAes128RkWords[r][w]);
        }
        for (int w = 0; w < 4; ++w) code.push_back(kAesPtWords[w]);
        for (int w = 0; w < 4; ++w) code.push_back(kAesCtWords[w]);

        // Append SHA-256 data ("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" -> 2 blocks)
        patchMov64(x21PatchIdx, 21U, kCodePa + code.size() * 4ULL);
        for (int w = 0; w < 8; ++w) code.push_back(kSha256Init[w]);
        for (int w = 0; w < 64; ++w) code.push_back(kSha256K[w]);
        {
            static const char kMsg2[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
            std::array<uint8_t, 128> blks{};
            std::memcpy(blks.data(), kMsg2, 56U);
            blks[56] = 0x80U;
            // bit length = 56 * 8 = 448 = 0x1C0 big-endian at [120..127]
            blks[126] = 0x01U;
            blks[127] = 0xC0U;
            for (size_t off = 0; off < 128U; off += 4U) {
                code.push_back(readLe32(blks.data() + off));
            }
        }
        for (int w = 0; w < 8; ++w) code.push_back(kSha256Exp2Blk[w]);

        // Append SHA-1 data ("abc")
        patchMov64(x22PatchIdx, 22U, kCodePa + code.size() * 4ULL);
        for (int w = 0; w < 4; ++w) code.push_back(kSha1Init[w]); // q0 (+0)
        code.push_back(kSha1Init[4]);                              // s4 (+16)
        code.push_back(0U); code.push_back(0U); code.push_back(0U);
        for (int w = 0; w < 4; ++w) code.push_back(kSha1K[w]);    // q2 (+32)
        {
            std::array<uint8_t, 64> blk{};
            blk[0] = 'a'; blk[1] = 'b'; blk[2] = 'c'; blk[3] = 0x80U;
            blk[63] = 24U;
            for (size_t off = 0; off < 64U; off += 4U) {
                code.push_back(readLe32(blk.data() + off));       // q3..q6 (+48..+96)
            }
        }
        for (int w = 0; w < 4; ++w) code.push_back(kSha1ExpAbc[w]); // q7 (+112)
        code.push_back(kSha1ExpAbc[4]);                              // s32 (+128)
        code.push_back(0U); code.push_back(0U); code.push_back(0U);

        // Append LD3R test vector
        patchMov64(x23PatchIdx, 23U, kCodePa + code.size() * 4ULL);
        code.push_back(0x11223344U);
        code.push_back(0x55667788U);
        code.push_back(0x99AABBCCU);

        const auto cryptoMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(cryptoMachO.data()), static_cast<std::streamsize>(cryptoMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawCr = false;
        for (int i = 0; i < 40; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] CR")) {
                    sawCr = true;
                    break;
                }
                if (endsWith(l, "F")) {
                    std::cerr << "ARM64 Part F Crypto KAT hit FAIL branch: " << l << "\n";
                    return 1;
                }
            }
            if (sawCr) break;
        }
        if (!sawCr) {
            const auto stErr = vm.status();
            std::cerr << "Part F sawCr=false insns=" << stErr.instructionsExecuted
                      << " pc=0x" << std::hex << stErr.guestPc << std::dec
                      << " halt=" << stErr.haltReason << "\n";
        }
        assert(sawCr);
        vm.stop();
        std::cout << "Part F ARMv8 Crypto KAT (AES-128 FIPS-197 Enc/Dec, SHA-1, Multi-Block SHA-256, LD3R/LD4R, ID_AA64ISAR0_EL1) OK\n";
    }

    // Part G: Apple Interrupt Controller (AIC) Regression Test for Null BLR X8 on early MSR DAIFClr, #3
    //         1) Verify AIC boots with all 256 IRQs masked (irqMask = 0xFFFFFFFF) & targetCpu = 1
    //         2) Fire touch (IRQ 40) + volume key (IRQ 24) + AIC_SW_SET while masked -> MSR DAIFClr, #3 must NOT enter IRQ vector
    //         3) Unmask IRQ 40 via AIC_MASK_CLR, wait in WFI -> fire touch -> IRQ vector pops 0x10028, re-masks IRQ 40, ERETs -> prints "IC"
    {
        auto emitMov64 = [](std::vector<uint32_t>& out, uint32_t rd, uint64_t val) {
            out.push_back(0xD2800000U | ((val & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2A00000U | (((val >> 16) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2C00000U | (((val >> 32) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2E00000U | (((val >> 48) & 0xFFFFU) << 5) | rd);
        };
        auto emitB = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x14000000U | (static_cast<uint32_t>(disp) & 0x03FFFFFFU);
        };
        auto emitBCond = [](size_t fromIdx, size_t toIdx, uint32_t cond) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x54000000U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5) | (cond & 0xFU);
        };
        auto emitLdrW = [](uint32_t rt, uint32_t rn, uint32_t byteOff) {
            return 0xB9400000U | (((byteOff / 4U) & 0xFFFU) << 10) | (rn << 5) | rt;
        };
        auto emitStrW = [](uint32_t rt, uint32_t rn, uint32_t byteOff) {
            return 0xB9000000U | (((byteOff / 4U) & 0xFFFU) << 10) | (rn << 5) | rt;
        };
        auto emitPrint2 = [&](std::vector<uint32_t>& out, char c0, char c1) {
            out.push_back(0xD280000AU | (static_cast<uint32_t>(c0) << 5)); // MOVZ X10, #c0
            out.push_back(emitStrW(10U, 19U, 0U));
            out.push_back(0xD280000AU | (static_cast<uint32_t>(c1) << 5)); // MOVZ X10, #c1
            out.push_back(emitStrW(10U, 19U, 0U));
            out.push_back(0xD280014AU); // MOVZ X10, #'\n'
            out.push_back(emitStrW(10U, 19U, 0U));
        };

        std::vector<uint32_t> code;
        std::vector<size_t> failSites;

        // 1) Install VBAR_EL1 = 0x805008800 (2 KiB aligned, right after main code)
        emitMov64(code, 0U, 0x805008800ULL);
        code.push_back(0xD518C000U); // MSR VBAR_EL1, X0
        code.push_back(0xD5033FDFU); // ISB

        emitMov64(code, 19U, 0x20A0C0020ULL); // UART0 TX
        code.push_back(0xD2800014U);          // MOV X20, #0 (IRQ handled flag)
        code.push_back(0xD2800015U);          // MOV X21, #0 (0 = masked phase, 1 = IRQ expected)
        emitMov64(code, 22U, 0x20E000000ULL); // AIC base
        emitMov64(code, 23U, 0x20E004000ULL); // AIC pending/mask bank
        emitMov64(code, 24U, 0x20E003000ULL); // AIC targetCpu bank

        // Check AIC reset mask == 0xFFFFFFFF for banks 0 & 1, and targetCpu[40] == 1
        code.push_back(0x12800001U);          // MOVN W1, #0 (0xFFFFFFFF)
        code.push_back(emitLdrW(0U, 23U, 0x100U)); // AIC_MASK_SET[0]
        code.push_back(0x6B01001FU);          // CMP W0, W1
        failSites.push_back(code.size());
        code.push_back(0U);
        code.push_back(emitLdrW(0U, 23U, 0x104U)); // AIC_MASK_SET[1]
        code.push_back(0x6B01001FU);          // CMP W0, W1
        failSites.push_back(code.size());
        code.push_back(0U);
        code.push_back(emitLdrW(0U, 24U, 40U * 4U)); // AIC_TARGET_CPU[40]
        code.push_back(0x7100041FU);          // CMP W0, #1
        failSites.push_back(code.size());
        code.push_back(0U);

        // Emit "M0\n" so host fires touch + key while all IRQs are masked, wait ~250ms (6,000,000 ticks @ 24MHz)
        emitPrint2(code, 'M', '0');
        code.push_back(0xD53BE022U);          // MRS X2, CNTPCT_EL0 (start)
        emitMov64(code, 3U, 6000000ULL);      // 250ms @ 24MHz
        const size_t waitLoopIdx = code.size();
        code.push_back(0xD53BE024U);          // MRS X4, CNTPCT_EL0
        code.push_back(0xCB020084U);          // SUB X4, X4, X2
        code.push_back(0xEB03009FU);          // CMP X4, X3
        code.push_back(emitBCond(code.size(), waitLoopIdx, 3U)); // B.CC waitLoopIdx

        // Force SW_SET bit for IRQ 40 while STILL masked (must stay suppressed)
        code.push_back(0xD2802005U);          // MOVZ X5, #0x100 (bit 8 = IRQ 40)
        code.push_back(emitStrW(5U, 23U, 0x004U)); // AIC_SW_SET[1] = 0x100

        // Unmask DAIF I+F just like XNU does at 0xfffffff00712afec (MSR DAIFClr, #3)
        code.push_back(0xD50343FFU);          // MSR DAIFClr, #3

        // Run >256 iterations (well past runCpuLoop's 64-insn IRQ poll) while IRQ 40 is masked
        code.push_back(0xD2802006U);          // MOV X6, #256
        const size_t pollWaitIdx = code.size();
        code.push_back(0xF10004C6U);          // SUBS X6, X6, #1
        code.push_back(emitBCond(code.size(), pollWaitIdx, 1U)); // B.NE pollWaitIdx

        // Verify ISR_EL1 bit 7 is 0 and X20 == 0
        code.push_back(0xD538C100U);          // MRS X0, ISR_EL1
        code.push_back(0xD2801001U);          // MOV X1, #0x80
        code.push_back(0xEA01001FU);          // TST X0, X1
        failSites.push_back(code.size());
        code.push_back(0U);
        code.push_back(0xEB1F029FU);          // CMP X20, XZR
        failSites.push_back(code.size());
        code.push_back(0U);

        // Clear the synthetic SW_SET bit before unmasking so only host touch IRQ 40 triggers
        code.push_back(emitStrW(5U, 23U, 0x084U)); // AIC_SW_CLR[1] = 0x100

        // Now unmask IRQ 40 via AIC_MASK_CLR[1] and verify readback == 0xFFFFFEFF
        code.push_back(0xD2800035U);          // MOV X21, #1 (IRQ expected)
        code.push_back(emitStrW(5U, 23U, 0x184U)); // AIC_MASK_CLR[1] = 0x100
        code.push_back(emitLdrW(0U, 23U, 0x104U)); // AIC_MASK_SET[1]
        emitMov64(code, 1U, 0xFFFFFEFFULL);
        code.push_back(0x6B01001FU);          // CMP W0, W1
        failSites.push_back(code.size());
        code.push_back(0U);

        // Print "U1\n" and enter WFI waiting for host touch IRQ 40
        emitPrint2(code, 'U', '1');
        const size_t waitIrqIdx = code.size();
        code.push_back(0xD503207FU);          // WFI
        code.push_back(0xD2995FC1U);          // MOVZ X1, #0xCAFE
        code.push_back(0xEB01029FU);          // CMP X20, X1
        code.push_back(emitBCond(code.size(), waitIrqIdx, 1U)); // B.NE waitIrqIdx

        // Verify IRQ handler re-masked IRQ 40 cleanly
        code.push_back(emitLdrW(0U, 23U, 0x104U)); // AIC_MASK_SET[1]
        code.push_back(0x12800001U);          // MOVN W1, #0 (0xFFFFFFFF)
        code.push_back(0x6B01001FU);          // CMP W0, W1
        failSites.push_back(code.size());
        code.push_back(0U);

        emitPrint2(code, 'I', 'C');
        const size_t doneWfiIdx = code.size();
        code.push_back(0xD503207FU);          // WFI
        code.push_back(emitB(code.size(), doneWfiIdx));

        // Pad to VBAR_EL1 at byte offset 0x800 (word index 512)
        assert(code.size() <= 512U);
        while (code.size() < 512U) code.push_back(0xD503201FU); // NOP

        // Vector table spans 0x800..0xFFF (word indices 512..1023)
        // Handlers start at word index 768 (VBAR + 0x400)
        constexpr size_t kVbarBaseIdx = 512U;
        constexpr size_t kIrqHandlerIdx = 768U;
        for (size_t i = 0; i < 256U; ++i) code.push_back(0xD503201FU); // reserve 512..767

        const size_t irqHandlerStart = code.size();
        assert(irqHandlerStart == kIrqHandlerIdx);
        // Fail if IRQ entered while X21 == 0
        code.push_back(0xEB1F02BFU);          // CMP X21, XZR
        failSites.push_back(code.size());     // patched below as B.EQ fail
        code.push_back(0U);
        const size_t irqExpectedCheckIdx = failSites.back();
        failSites.pop_back();                 // use B.EQ (cond=0) instead of B.NE

        // Pop AIC_IACK (0x20E002004): expect (1 << 16) | 40 = 0x10028, second read == 0
        code.push_back(emitLdrW(0U, 22U, 0x2004U));
        emitMov64(code, 1U, 0x00010028ULL);
        code.push_back(0x6B01001FU);          // CMP W0, W1
        failSites.push_back(code.size());
        code.push_back(0U);
        code.push_back(emitLdrW(0U, 22U, 0x2004U));
        code.push_back(0x6B1F001FU);          // CMP W0, WZR
        failSites.push_back(code.size());
        code.push_back(0U);

        // Re-mask IRQ 40 via AIC_MASK_SET[1]
        code.push_back(0xD2802005U);          // MOVZ X5, #0x100
        code.push_back(emitStrW(5U, 23U, 0x104U)); // AIC_MASK_SET[1] = 0x100
        code.push_back(0xD2995FD4U);          // MOVZ X20, #0xCAFE
        code.push_back(0xD69F03E0U);          // ERET

        const size_t failIdx = code.size();
        code[irqExpectedCheckIdx] = emitBCond(irqExpectedCheckIdx, failIdx, 0U); // B.EQ fail
        for (size_t site : failSites) {
            code[site] = emitBCond(site, failIdx, 1U); // B.NE fail
        }
        code.push_back(0xD28008CAU);          // MOVZ X10, #'F'
        code.push_back(emitStrW(10U, 19U, 0U));
        code.push_back(0xD280014AU);          // MOVZ X10, #'\n'
        code.push_back(emitStrW(10U, 19U, 0U));
        const size_t failWaitIdx = code.size();
        code.push_back(0xD503207FU);          // WFI
        code.push_back(emitB(code.size(), failWaitIdx));

        // Patch VBAR slots (0x000..0x380 in steps of 0x80 = 32 words)
        for (size_t offWords = 0; offWords < 256U; offWords += 32U) {
            const size_t slotIdx = kVbarBaseIdx + offWords;
            const bool isIrqSlot = (offWords == (0x080U / 4U)) || (offWords == (0x280U / 4U));
            code[slotIdx] = emitB(slotIdx, isIrqSlot ? irqHandlerStart : failIdx);
        }

        const auto aicMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(aicMachO.data()), static_cast<std::streamsize>(aicMachO.size()));
        }
        assert(vm.start(cfg));

        const std::vector<MappedTouchPoint> testTouch{
            MappedTouchPoint{0, 375.0f, 667.0f, 0.5f, true, false}
        };
        bool sawM0 = false;
        bool sentMaskedEvents = false;
        bool sentUnmaskedTouch = false;
        bool sawIc = false;
        for (int i = 0; i < 160; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] F")) {
                    std::cerr << "ARM64 Part G AIC regression hit FAIL branch: " << l << "\n";
                    return 1;
                }
                if (!sentMaskedEvents && endsWith(l, "] M0")) {
                    sawM0 = true;
                    sentMaskedEvents = true;
                    vm.dispatchGuestTouches(testTouch);
                    vm.sendVirtualKey("VOLUME_UP");
                }
                if (!sentUnmaskedTouch && endsWith(l, "] U1")) {
                    sentUnmaskedTouch = true;
                    vm.dispatchGuestTouches(testTouch);
                }
                if (endsWith(l, "] IC")) {
                    sawIc = true;
                    break;
                }
            }
            if (sawIc) break;
        }
        if (!sawIc) {
            const auto stErr = vm.status();
            std::cerr << "Part G sawM0=" << sawM0
                      << " sentUnmaskedTouch=" << sentUnmaskedTouch
                      << " sawIc=false insns=" << stErr.instructionsExecuted
                      << " pc=0x" << std::hex << stErr.guestPc << std::dec
                      << " halt=" << stErr.haltReason << "\n";
        }
        assert(sawM0 && sentUnmaskedTouch && sawIc);
        vm.stop();
        std::cout << "Part G AIC Regression (Masked Reset 0xFFFFFFFF, Pre-Driver Touch/Key Suppression on DAIFClr #3, AIC_MASK_CLR/SET, AIC_IACK IRQ40) OK\n";
    }

    // Part H: AdvSIMD Scalar Two-Register Misc (exact 0x7e61d800 UCVTF D0, D0 trace sequence + FCVT*S/U + SCVTF/UCVTF +
    //         FRECPE/FRSQRTE/FRECPX + SQABS/SQNEG + FADDP/FMAXNMP/FMINP + Scalar Indexed FMLA/FMULX + FP16 FCVT/FCVTL/FCVTN)
    {
        auto emitMov64 = [](std::vector<uint32_t>& out, uint32_t rd, uint64_t val) {
            out.push_back(0xD2800000U | ((val & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2A00000U | (((val >> 16) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2C00000U | (((val >> 32) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2E00000U | (((val >> 48) & 0xFFFFU) << 5) | rd);
        };
        auto emitB = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x14000000U | (static_cast<uint32_t>(disp) & 0x03FFFFFFU);
        };
        auto emitBne = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x54000001U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5);
        };

        std::vector<uint32_t> code;
        std::vector<size_t> failSites;
        auto pushFail = [&]() {
            failSites.push_back(code.size());
            code.push_back(0U);
        };
        auto markStage = [&](char c) {
            code.push_back(0xD2800000U | (static_cast<uint32_t>(c) << 5) | 28U); // MOV X28, #c
        };

        // Allocate stack scratch space
        code.push_back(0xD10103FFU); // SUB SP, SP, #0x40

        // 1) Exact kernel trace sequence from PC=0xfffffff006154250..0xfffffff006154260:
        //    numer=125, denom=3, delta*1000=125000000 -> (125000000.0 * (125.0 / 3.0)) -> FCVTZU D0, D0 == 5208333333
        markStage('1');
        emitMov64(code, 8U, 125000000ULL);
        code.push_back(0x9E630108U); // UCVTF D8, X8 (exact trace opcode)
        emitMov64(code, 0U, (3ULL << 32) | 125ULL);
        code.push_back(0xF90013E0U); // STR X0, [SP, #0x20]
        code.push_back(0x2D4407E0U); // LDP S0, S1, [SP, #0x20] (exact trace opcode)
        code.push_back(0x7E61D800U); // UCVTF D0, D0 (exact halting opcode!)
        code.push_back(0x7E61D821U); // UCVTF D1, D1
        code.push_back(0x1E611800U); // FDIV D0, D0, D1
        code.push_back(0x1E600900U); // FMUL D0, D8, D0
        code.push_back(0x7EE1B800U); // FCVTZU D0, D0
        code.push_back(0x9E660000U); // FMOV X0, D0
        emitMov64(code, 1U, 5208333333ULL);
        code.push_back(0xEB01001FU); // CMP X0, X1
        pushFail();

        // 2) Scalar SCVTF / UCVTF / FCVTNS / FCVTNU / FCVTAS / FCVTAU / FCVTMS / FCVTPS / saturation
        markStage('2');
        emitMov64(code, 2U, static_cast<uint64_t>(-42LL));
        code.push_back(0x9E670042U); // FMOV D2, X2
        code.push_back(0x5E61D842U); // SCVTF D2, D2
        code.push_back(0x5EE1B843U); // FCVTZS D3, D2
        code.push_back(0x9E660060U); // FMOV X0, D3
        code.push_back(0xEB02001FU); // CMP X0, X2 (-42)
        pushFail();

        // Test -2.5: FCVTNS -> -2 (ties to even), FCVTAS -> -3 (ties away), FCVTMS -> -3, FCVTPS -> -2
        emitMov64(code, 0U, 0xC004000000000000ULL); // -2.5 in IEEE-754 double
        code.push_back(0x9E670002U); // FMOV D2, X0
        code.push_back(0x5E61A843U); // FCVTNS D3, D2
        code.push_back(0x9E660061U); // FMOV X1, D3
        emitMov64(code, 2U, static_cast<uint64_t>(-2LL));
        code.push_back(0xEB02003FU); // CMP X1, X2
        pushFail();
        code.push_back(0x5E61C843U); // FCVTAS D3, D2
        code.push_back(0x9E660061U); // FMOV X1, D3
        emitMov64(code, 2U, static_cast<uint64_t>(-3LL));
        code.push_back(0xEB02003FU); // CMP X1, X2
        pushFail();
        code.push_back(0x5E61B843U); // FCVTMS D3, D2
        code.push_back(0x9E660061U); // FMOV X1, D3
        code.push_back(0xEB02003FU); // CMP X1, X2 (-3)
        pushFail();
        code.push_back(0x5EE1A843U); // FCVTPS D3, D2
        code.push_back(0x9E660061U); // FMOV X1, D3
        emitMov64(code, 2U, static_cast<uint64_t>(-2LL));
        code.push_back(0xEB02003FU); // CMP X1, X2 (-2)
        pushFail();

        // 32-bit float scalar UCVTF S4, S4 (300u -> 300.0f) & FCVTZU S4, S4 -> 300u
        code.push_back(0x52802580U); // MOV W0, #300
        code.push_back(0x1E270004U); // FMOV S4, W0
        code.push_back(0x7E21D884U); // UCVTF S4, S4
        code.push_back(0x7EA1B884U); // FCVTZU S4, S4
        code.push_back(0x1E260081U); // FMOV W1, S4
        code.push_back(0x6B00003FU); // CMP W1, W0
        pushFail();

        // 3) SQABS / SQNEG saturating on INT64_MIN, FRECPE / FRECPS / FRSQRTE / FRSQRTS / FMULX / FRECPX
        markStage('3');
        emitMov64(code, 0U, 0x8000000000000000ULL);
        code.push_back(0x9E670005U); // FMOV D5, X0
        code.push_back(0x5EE078A5U); // SQABS D5, D5 -> INT64_MAX
        code.push_back(0x9E6600A1U); // FMOV X1, D5
        emitMov64(code, 2U, 0x7FFFFFFFFFFFFFFFULL);
        code.push_back(0xEB02003FU); // CMP X1, X2
        pushFail();
        code.push_back(0x9E670005U); // FMOV D5, X0 (INT64_MIN)
        code.push_back(0x7EE078A5U); // SQNEG D5, D5 -> INT64_MAX
        code.push_back(0x9E6600A1U); // FMOV X1, D5
        code.push_back(0xEB02003FU); // CMP X1, X2
        pushFail();

        // FRECPE (1/4 = 0.25), FRSQRTE (1/sqrt(4) = 0.5), FRECPX (0x4010... -> exp=1025 -> 2045-1025=1020 -> 0x3FC0...)
        emitMov64(code, 0U, 0x4010000000000000ULL); // 4.0
        code.push_back(0x9E670005U); // FMOV D5, X0
        code.push_back(0x5EE1D8A6U); // FRECPE D6, D5 (0.25)
        code.push_back(0x9E6600C1U); // FMOV X1, D6
        emitMov64(code, 2U, 0x3FD0000000000000ULL); // 0.25
        code.push_back(0xEB02003FU); // CMP X1, X2
        pushFail();
        code.push_back(0x7EE1D8A6U); // FRSQRTE D6, D5 (0.5)
        code.push_back(0x9E6600C1U); // FMOV X1, D6
        emitMov64(code, 2U, 0x3FE0000000000000ULL); // 0.5
        code.push_back(0xEB02003FU); // CMP X1, X2
        pushFail();
        code.push_back(0x5EE1F8A6U); // FRECPX D6, D5 (0.125 = 2^(1020-1023) = 0x3FC0...)
        code.push_back(0x9E6600C1U); // FMOV X1, D6
        emitMov64(code, 2U, 0x3FC0000000000000ULL);
        code.push_back(0xEB02003FU); // CMP X1, X2
        pushFail();

        // Scalar FMULX (0.0 * -inf = -2.0) & FRECPS (2.0 - 4.0 * 0.25 = 1.0)
        code.push_back(0x9E6703E6U); // FMOV D6, XZR (+0.0)
        emitMov64(code, 0U, 0xFFF0000000000000ULL); // -inf
        code.push_back(0x9E670007U); // FMOV D7, X0
        code.push_back(0x7E67DCC6U); // FMULX D6, D6, D7 (-2.0)
        code.push_back(0x9E6600C1U); // FMOV X1, D6
        emitMov64(code, 2U, 0xC000000000000000ULL); // -2.0
        code.push_back(0xEB02003FU); // CMP X1, X2
        pushFail();
        emitMov64(code, 0U, 0x3FD0000000000000ULL); // 0.25
        code.push_back(0x9E670006U); // FMOV D6, X0
        code.push_back(0x5E66FCA6U); // FRECPS D6, D5, D6 -> 2.0 - 4.0*0.25 = 1.0
        code.push_back(0x9E6600C1U); // FMOV X1, D6
        emitMov64(code, 2U, 0x3FF0000000000000ULL); // 1.0
        code.push_back(0xEB02003FU); // CMP X1, X2
        pushFail();

        // 4) Scalar Pairwise FADDP D0, V5.2D & Scalar Indexed FMLA D0, D1, V5.D[1] & FP16 FCVT
        markStage('4');
        emitMov64(code, 0U, 0x3FF8000000000000ULL); // 1.5
        emitMov64(code, 1U, 0x4004000000000000ULL); // 2.5
        code.push_back(0x9E670005U); // FMOV D5, X0
        code.push_back(0x9EAF0025U); // FMOV V5.D[1], X1
        code.push_back(0x7E70D8A0U); // FADDP D0, V5.2D -> 4.0
        code.push_back(0x9E660002U); // FMOV X2, D0
        emitMov64(code, 3U, 0x4010000000000000ULL); // 4.0
        code.push_back(0xEB03005FU); // CMP X2, X3
        pushFail();
        // FMLA D0, D5, V5.D[1] -> 4.0 + 1.5 * 2.5 = 7.75 (0x401F000000000000)
        code.push_back(0x5F4518A0U); // FMLA D0, D5, V5.D[1]
        code.push_back(0x9E660002U); // FMOV X2, D0
        emitMov64(code, 3U, 0x401F000000000000ULL); // 7.75
        code.push_back(0xEB03005FU); // CMP X2, X3
        pushFail();

        // Scalar FP16 round-trip: FCVT H6, D0 (7.75 -> 0x47C0) then FCVT D7, H6 (0x47C0 -> 7.75)
        code.push_back(0x1E63C006U); // FCVT H6, D0
        code.push_back(0x1EE2C0C7U); // FCVT D7, H6
        code.push_back(0x9E6600E2U); // FMOV X2, D7
        code.push_back(0xEB03005FU); // CMP X2, X3 (7.75)
        pushFail();

        // Print "SC\n"
        emitMov64(code, 9U, 0x20A0C0020ULL);
        code.push_back(0xD2800A6AU); // MOV X10, #'S'
        code.push_back(0xB900012AU); // STR W10, [X9]
        code.push_back(0xD280086AU); // MOV X10, #'C'
        code.push_back(0xB900012AU); // STR W10, [X9]
        code.push_back(0xD280014AU); // MOV X10, #'\n'
        code.push_back(0xB900012AU); // STR W10, [X9]
        const size_t okWaitIdx = code.size();
        code.push_back(0xD503207FU); // WFI
        code.push_back(emitB(code.size(), okWaitIdx));

        const size_t failIdx = code.size();
        for (size_t site : failSites) code[site] = emitBne(site, failIdx);
        emitMov64(code, 9U, 0x20A0C0020ULL);
        code.push_back(0xB900013CU); // STR W28, [X9]
        code.push_back(0xD28008CAU); // MOV X10, #'F'
        code.push_back(0xB900012AU); // STR W10, [X9]
        code.push_back(0xD280014AU); // MOV X10, #'\n'
        code.push_back(0xB900012AU); // STR W10, [X9]
        const size_t failWaitIdx = code.size();
        code.push_back(0xD503207FU); // WFI
        code.push_back(emitB(code.size(), failWaitIdx));

        const auto simdMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(simdMachO.data()), static_cast<std::streamsize>(simdMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawSc = false;
        for (int i = 0; i < 40; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] SC")) {
                    sawSc = true;
                    break;
                }
                if (endsWith(l, "F")) {
                    std::cerr << "ARM64 Part H AdvSIMD Scalar regression hit FAIL branch: " << l << "\n";
                    return 1;
                }
            }
            if (sawSc) break;
        }
        if (!sawSc) {
            const auto stErr = vm.status();
            std::cerr << "Part H sawSc=false insns=" << stErr.instructionsExecuted
                      << " pc=0x" << std::hex << stErr.guestPc << std::dec
                      << " halt=" << stErr.haltReason << "\n";
        }
        assert(sawSc);
        vm.stop();
        std::cout << "Part H AdvSIMD Scalar (0x7e61d800 UCVTF D0,D0 / SCVTF / FCVT*S/U / SQABS / SQNEG / FRECPE / FRSQRTE / FRECPX / FRECPS / FMULX / FADDP / Indexed FMLA / FP16 FCVT) OK\n";
    }

    // Part I: Progress-aware Watchdog (30s dead-loop abort vs 120s valid-progress extend) &
    //         FastDecodeCache + Inline SW-TLB OSOrderedSet/OSDictionary throughput & correctness
    {
        // 1) Progress-aware VmWatchdog verification
        {
            VmWatchdog wdDead;
            std::atomic<bool> deadAborted{false};
            std::atomic<int> deadState{0};
            wdDead.start(
                [&](WatchdogState st, const std::string&) {
                    deadState.store(static_cast<int>(st));
                    deadAborted.store(true);
                },
                40ULL, 100ULL, 200ULL, 400ULL,
                [](std::string& note) {
                    note = "0.0 MIPS, 2 unique PCs";
                    return false; // Dead polling loop -> must NOT extend past 100ms
                });
            std::this_thread::sleep_for(std::chrono::milliseconds(180));
            assert(deadAborted.load());
            assert(deadState.load() == static_cast<int>(WatchdogState::KernelHangDetected));
            wdDead.stop();
        }
        {
            VmWatchdog wdProg;
            std::atomic<bool> progAborted{false};
            std::atomic<bool> allowExtend{true};
            wdProg.start(
                [&](WatchdogState, const std::string&) { progAborted.store(true); },
                40ULL, 100ULL, 200ULL, 450ULL,
                [&](std::string& note) {
                    note = "42.0 MIPS, 70 unique PCs";
                    return allowExtend.load();
                });
            std::this_thread::sleep_for(std::chrono::milliseconds(190));
            assert(!progAborted.load()); // Extended safely past 100ms because CPU is progressing!
            const auto midSnap = wdProg.snapshot();
            assert(midSnap.state == WatchdogState::UartIoWarning);
            wdProg.onUartLine("IOKit catalogue ready");
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            assert(!progAborted.load());
            assert(wdProg.snapshot().state == WatchdogState::BootMonitoring);
            wdProg.stop();
        }

        // 2) FastDecodeCache + Inline SW-TLB benchmark modeling OSOrderedSet / OSDictionary::getObject loop
        auto emitMov64 = [](std::vector<uint32_t>& out, uint32_t rd, uint64_t val) {
            out.push_back(0xD2800000U | ((val & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2A00000U | (((val >> 16) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2C00000U | (((val >> 32) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2E00000U | (((val >> 48) & 0xFFFFU) << 5) | rd);
        };
        auto emitB = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x14000000U | (static_cast<uint32_t>(disp) & 0x03FFFFFFU);
        };
        auto emitBl = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x94000000U | (static_cast<uint32_t>(disp) & 0x03FFFFFFU);
        };
        auto emitBcc = [](size_t fromIdx, size_t toIdx, uint32_t cond) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x54000000U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5) | (cond & 0xFU);
        };

        std::vector<uint32_t> code;
        code.push_back(0xD10403FFU); // SUB SP, SP, #0x100
        // Seed 8 entries of 16 bytes at SP+0x20: key = i+1, val = (i+1)*10
        for (uint32_t i = 0; i < 8U; ++i) {
            code.push_back(0xD2800000U | ((i + 1U) << 5) | 0U); // MOV X0, #(i+1)
            code.push_back(0xF9000000U | (((0x20U + i * 16U) / 8U) << 10) | (31U << 5) | 0U); // STR X0, [SP, #...]
        }
        // Build pointer array at SP+0xA0 (2 slots pointing to SP+0x20)
        code.push_back(0x910083E0U); // ADD X0, SP, #0x20
        code.push_back(0xF90053E0U); // STR X0, [SP, #0xA0]
        code.push_back(0xF90057E0U); // STR X0, [SP, #0xA8]

        // Forward-patch BL to helper subroutine after main loop
        emitMov64(code, 22U, 50000ULL); // X22 = outer iterations (~4M insns)
        code.push_back(0xD2800017U);    // MOV X23, #0 (checksum)
        code.push_back(0x910283F3U);    // ADD X19, SP, #0xA0 (callee-saved array ptr)
        code.push_back(0x9000000DU);    // ADRP X13, #0 (tests cached ADRP)

        const size_t outerLoopIdx = code.size();
        code.push_back(0x52800015U);    // MOV W21, #0 (inner idx)
        code.push_back(0x5280004EU);    // MOV W14, #2 (array count)
        const size_t setLoopIdx = code.size();
        code.push_back(0xF8755A60U);    // LDR X0, [X19, X21, UXTW #3]
        code.push_back(0xD28000C1U);    // MOV X1, #6 (search target)
        const size_t blSite = code.size();
        code.push_back(0U);             // BL dictLookup
        code.push_back(0x8B0002F7U);    // ADD X23, X23, X0
        code.push_back(0x110006B5U);    // ADD W21, W21, #1
        code.push_back(0x6B0E02BFU);    // CMP W21, W14
        code.push_back(emitBcc(code.size(), setLoopIdx, 3U)); // B.CC setLoopIdx
        code.push_back(0xF10006D6U);    // SUBS X22, X22, #1
        code.push_back(emitBcc(code.size(), outerLoopIdx, 1U)); // B.NE outerLoopIdx

        // Expected checksum: 50000 * 2 * 6 = 600000
        emitMov64(code, 1U, 600000ULL);
        code.push_back(0xEB0102FFU);    // CMP X23, X1
        const size_t failBranchSite = code.size();
        code.push_back(0U);             // B.NE fail
        code.push_back(0x924015ACU);    // AND X12, X13, #0x3F (LogicImm bitmask check, expected 0)
        const size_t failZeroSite = code.size();
        code.push_back(0U);             // CBNZ X12, fail

        emitMov64(code, 9U, 0x20A0C0020ULL);
        code.push_back(0xD28008AAU);    // MOV X10, #'E'
        code.push_back(0xB900012AU);
        code.push_back(0xD280086AU);    // MOV X10, #'C'
        code.push_back(0xB900012AU);
        code.push_back(0xD280014AU);    // MOV X10, #'\n'
        code.push_back(0xB900012AU);
        const size_t okWaitIdx = code.size();
        code.push_back(0xD503207FU);    // WFI
        code.push_back(emitB(code.size(), okWaitIdx));

        const size_t failIdx = code.size();
        code[failBranchSite] = emitBcc(failBranchSite, failIdx, 1U);
        code[failZeroSite] = 0xB500000CU | ((static_cast<uint32_t>(failIdx - failZeroSite) & 0x7FFFFU) << 5); // CBNZ X12
        emitMov64(code, 9U, 0x20A0C0020ULL);
        code.push_back(0xD28008CAU);    // MOV X10, #'F'
        code.push_back(0xB900012AU);
        code.push_back(0xD280014AU);    // MOV X10, #'\n'
        code.push_back(0xB900012AU);
        const size_t failWaitIdx = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitB(code.size(), failWaitIdx));

        // Subroutine dictLookup(X0 = dictPtr, X1 = key): models OSDictionary::getObject
        const size_t lookupIdx = code.size();
        code[blSite] = emitBl(blSite, lookupIdx);
        code.push_back(0xA9BE4FF4U);    // STP X20, X19, [SP, #-0x20]!
        code.push_back(0xA9017BFDU);    // STP X29, X30, [SP, #0x10]
        code.push_back(0x910043FDU);    // ADD X29, SP, #0x10
        code.push_back(0xAA0003E9U);    // MOV X9, X0
        code.push_back(0x5280010AU);    // MOV W10, #8
        code.push_back(0x52800008U);    // MOV W8, #0
        const size_t dictLoopIdx = code.size();
        code.push_back(0x2A0803EBU);    // MOV W11, W8
        code.push_back(0xD37CED6BU);    // LSL X11, X11, #4
        code.push_back(0xF86B692BU);    // LDR X11, [X9, X11]
        code.push_back(0xEB01017FU);    // CMP X11, X1
        const size_t foundBranchIdx = code.size();
        code.push_back(0U);             // B.EQ found
        code.push_back(0x11000508U);    // ADD W8, W8, #1
        code.push_back(0x6B0A011FU);    // CMP W8, W10
        code.push_back(emitBcc(code.size(), dictLoopIdx, 3U)); // B.CC dictLoopIdx
        code.push_back(0xD2800000U);    // MOV X0, #0
        const size_t retIdx = code.size();
        code.push_back(0xA9417BFDU);    // LDP X29, X30, [SP, #0x10]
        code.push_back(0xA8C24FF4U);    // LDP X20, X19, [SP], #0x20
        code.push_back(0xD65F03C0U);    // RET
        const size_t foundIdx = code.size();
        code[foundBranchIdx] = emitBcc(foundBranchIdx, foundIdx, 0U);
        code.push_back(0xAA0B03E0U);    // MOV X0, X11
        code.push_back(emitB(code.size(), retIdx));

        const auto cacheMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(cacheMachO.data()), static_cast<std::streamsize>(cacheMachO.size()));
        }
        const auto benchStart = std::chrono::steady_clock::now();
        assert(vm.start(cfg));
        bool sawEc = false;
        for (int i = 0; i < 200; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] EC")) {
                    sawEc = true;
                    break;
                }
                if (endsWith(l, "F")) {
                    std::cerr << "ARM64 Part I DecodeCache regression hit FAIL branch: " << l << "\n";
                    return 1;
                }
            }
            if (sawEc) break;
        }
        const auto benchEnd = std::chrono::steady_clock::now();
        const double benchMs = std::chrono::duration<double, std::milli>(benchEnd - benchStart).count();
        const auto stCache = vm.status();
        assert(sawEc);
        assert(stCache.instructionsExecuted >= 5000000ULL);
        vm.stop();
        const double cacheMips = static_cast<double>(stCache.instructionsExecuted) / (std::max(1.0, benchMs) * 1000.0);
        std::cout << "Part I Watchdog (100ms dead-abort / 450ms progress-extend) + DecodeCache ("
                  << stCache.instructionsExecuted << " insns in " << benchMs << " ms, ~"
                  << cacheMips << " MIPS) OK\n";
    }

    // Part J: AppleS5L8960XWatchDogTimer MMIO (0x2102B0000) read/write + SafeMode reboot-reset verification
    {
        // 1) Verify VmWatchdog clears safeModeNextBoot_ upon fresh boot start()
        VmWatchdog wdSafe;
        wdSafe.start([](WatchdogState, const std::string&) {}, 5000ULL, 10000ULL, 10000ULL);
        wdSafe.onUartLine("panic(cpu 0 caller 0x1234): test panic");
        assert(wdSafe.snapshot().safeModeNextBoot == true);
        wdSafe.start([](WatchdogState, const std::string&) {}, 5000ULL, 10000ULL, 10000ULL);
        assert(wdSafe.snapshot().safeModeNextBoot == false);
        wdSafe.stop();

        // 2) Verify guest ARM64 MMIO read/write on kD10ApWdtBase (0x2102B0000)
        auto emitMov64 = [](std::vector<uint32_t>& out, uint32_t rd, uint64_t val) {
            out.push_back(0xD2800000U | ((val & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2A00000U | (((val >> 16) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2C00000U | (((val >> 32) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2E00000U | (((val >> 48) & 0xFFFFU) << 5) | rd);
        };
        auto emitB = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x14000000U | (static_cast<uint32_t>(disp) & 0x03FFFFFFU);
        };
        auto emitBne = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x54000001U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5);
        };

        std::vector<uint32_t> code;
        std::vector<size_t> failSites;
        emitMov64(code, 0U, kD10ApWdtBase); // X0 = 0x2102B0000
        // Write SYS_WDT_RST (+0x14) = 0x016E3600 (1 sec @ 24MHz) and verify readback
        emitMov64(code, 1U, 0x016E3600ULL);
        code.push_back(0xB9001401U); // STR W1, [X0, #0x14]
        code.push_back(0xB9401402U); // LDR W2, [X0, #0x14]
        code.push_back(0x6B01005FU); // CMP W2, W1
        failSites.push_back(code.size());
        code.push_back(0U);          // B.NE fail

        // Write SYS_WDT_CTL (+0x1C) = 0xF (enable + W1C status bits 1|3) -> expect 0x5 back!
        code.push_back(0x528001E3U); // MOV W3, #0xF
        code.push_back(0xB9001C03U); // STR W3, [X0, #0x1C]
        code.push_back(0xB9401C04U); // LDR W4, [X0, #0x1C]
        code.push_back(0x528000A5U); // MOV W5, #0x5
        code.push_back(0x6B05009FU); // CMP W4, W5
        failSites.push_back(code.size());
        code.push_back(0U);          // B.NE fail

        // Reset SYS_WDT_TMR (+0x10) = 0 cleanly
        code.push_back(0xB900101FU); // STR WZR, [X0, #0x10]
        code.push_back(0xB9401006U); // LDR W6, [X0, #0x10]
        code.push_back(0x710000DFU); // CMP W6, #0
        failSites.push_back(code.size());
        code.push_back(0U);          // B.NE fail

        // Print "WD\n"
        emitMov64(code, 9U, 0x20A0C0020ULL);
        code.push_back(0xD2800AEAU); // 'W'
        code.push_back(0xB900012AU);
        code.push_back(0xD280088AU); // 'D'
        code.push_back(0xB900012AU);
        code.push_back(0xD280014AU); // '\n'
        code.push_back(0xB900012AU);
        const size_t okWaitIdx = code.size();
        code.push_back(0xD503207FU); // WFI
        code.push_back(emitB(code.size(), okWaitIdx));

        const size_t failIdx = code.size();
        for (size_t s : failSites) code[s] = emitBne(s, failIdx);
        emitMov64(code, 9U, 0x20A0C0020ULL);
        code.push_back(0xD28008CAU); // 'F'
        code.push_back(0xB900012AU);
        code.push_back(0xD280014AU); // '\n'
        code.push_back(0xB900012AU);
        const size_t failWaitIdx = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitB(code.size(), failWaitIdx));

        const auto wdtMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(wdtMachO.data()), static_cast<std::streamsize>(wdtMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawWd = false;
        for (int i = 0; i < 60; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] WD")) {
                    sawWd = true;
                    break;
                }
                if (endsWith(l, "F")) {
                    std::cerr << "ARM64 Part J WDT MMIO regression hit FAIL branch: " << l << "\n";
                    return 1;
                }
            }
            if (sawWd) break;
        }
        assert(sawWd);
        vm.stop();
        std::cout << "Part J WDT (/arm-io/wdt 24MHz DT patch + 0x2102B0000 MMIO + SafeMode Reset) OK\n";
    }

    // Part K: AppleT801xIO / AppleT8010IO clock table (`clock-frequencies` array + `/cpus/cpu0` 64-bit clocks + missing WDT props)
    {
        auto makeU64PairK = [](uint64_t a, uint64_t b) {
            std::vector<uint8_t> out = makeU64(a);
            const auto tail = makeU64(b);
            out.insert(out.end(), tail.begin(), tail.end());
            return out;
        };
        auto makeRangesK = [](uint64_t child, uint64_t parent, uint64_t len) {
            std::vector<uint8_t> out = makeU64(child);
            const auto p = makeU64(parent);
            const auto l = makeU64(len);
            out.insert(out.end(), p.begin(), p.end());
            out.insert(out.end(), l.begin(), l.end());
            return out;
        };

        // Scenario K1: real D10AP-like DT where `/cpus/cpu0` already has `tb=24M` + `clk=2.34G`,
        // lacks `fixed-frequency`/`peripheral-frequency`/`bus-frequency`/`memory-frequency`,
        // `/arm-io` has a 66-entry zero-filled `clock-frequencies` array + `usbphy-frequency=0`,
        // and `/arm-io/wdt` has `clock-ids=[260]` (`>=256`) and NO `clock-frequency`.
        DtNode rootK1;
        rootK1.props = {
            {"name", makeBytes("device-tree")},
            {"model", makeBytes("iPhone9,1")},
            {"compatible", makeBytes("iPhone9,1\0D10AP\0AppleARM")},
        };
        DtNode cpu0K1;
        cpu0K1.props = {
            {"name", makeBytes("cpu0")},
            {"device_type", makeBytes("cpu")},
            {"reg", makeU32(0)},
            {"cpu-id", makeU32(0)},
            {"state", makeBytes("running")},
            {"timebase-frequency", makeU32(24000000U)},
            {"clock-frequency", makeU32(2340000000U)},
        };
        DtNode cpusK1;
        cpusK1.props = {{"name", makeBytes("cpus")}};
        cpusK1.children = {cpu0K1};

        std::vector<uint8_t> zeroFreqArr(66U * 4U, 0U);
        // Put one custom non-zero clock in slot 10 (100 MHz) to ensure non-zero slots are preserved
        zeroFreqArr[10U * 4U + 0] = 0x00U;
        zeroFreqArr[10U * 4U + 1] = 0xE1U;
        zeroFreqArr[10U * 4U + 2] = 0xF5U;
        zeroFreqArr[10U * 4U + 3] = 0x05U; // 100,000,000 LE

        DtNode wdtK1;
        wdtK1.props = {
            {"name", makeBytes("wdt")},
            {"compatible", makeBytes("wdt,t8010\0wdt,s5l8960x")},
            {"reg", makeU64PairK(0x102B0000ULL, 0x4000ULL)},
            {"clock-ids", makeU32(260U)},
        };
        DtNode armIoK1;
        armIoK1.props = {
            {"name", makeBytes("arm-io")},
            {"ranges", makeRangesK(0ULL, 0x200000000ULL, 0x20000000ULL)},
            {"clock-frequencies", zeroFreqArr},
            {"usbphy-frequency", makeU32(0U)},
        };
        armIoK1.children = {wdtK1};
        rootK1.children = {cpusK1, armIoK1};

        std::vector<uint8_t> dtBlobK1;
        serializeDt(rootK1, dtBlobK1);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobK1.data()), static_cast<std::streamsize>(dtBlobK1.size()));
        }

        const LoadedXnuImage imgK1 = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgK1.ok);
        assert(imgK1.bootCpuFixedHz == 24000000ULL);
        assert(imgK1.bootCpuPeripheralHz == 24000000ULL);
        assert(imgK1.bootCpuBusHz == 100000000ULL);
        assert(imgK1.bootCpuMemoryHz == 1600000000ULL);
        assert(imgK1.hasWdtNode);
        assert(imgK1.wdtHasClockIds);
        assert(imgK1.wdtClockId0 == 260U);
        assert(imgK1.wdtClockAfterHz == 24000000ULL);
        assert(imgK1.armIoClkFreqArrayCount == 66U);
        assert(imgK1.armIoClkFreqArrayPatched == 65U); // 65 zeros patched, slot 10 preserved!
        assert(imgK1.armIoClkFreqArrayZeroLeft == 0U);

        // Read back directly from Guest RAM
        DtNode ramDtK1;
        size_t posK1 = 0U;
        assert(parseDt(ram.data() + (imgK1.deviceTreePhys - kGuestDramBase), imgK1.deviceTreeBytes, posK1, ramDtK1));
        assert(posK1 == imgK1.deviceTreeBytes);

        const DtNode* ramArmIoK1 = nullptr;
        const DtNode* ramCpusK1 = nullptr;
        for (const auto& c : ramDtK1.children) {
            const auto* nm = findProp(c, "name");
            if (!nm) continue;
            const std::string s(reinterpret_cast<const char*>(nm->val.data()));
            if (s == "arm-io") ramArmIoK1 = &c;
            else if (s == "cpus") ramCpusK1 = &c;
        }
        assert(ramArmIoK1 && ramCpusK1);
        const auto* rbFixed = findProp(ramCpusK1->children[0], "fixed-frequency");
        assert(rbFixed && rbFixed->val.size() == 8U && readLe64(rbFixed->val.data()) == 24000000ULL);
        const auto* rbFreqs = findProp(*ramArmIoK1, "clock-frequencies");
        assert(rbFreqs && rbFreqs->val.size() == 66U * 4U);
        assert(readLe32(rbFreqs->val.data() + 4U * 4U) == 24000000U);   // slot (260 - 256) == 24MHz
        assert(readLe32(rbFreqs->val.data() + 10U * 4U) == 100000000U); // preserved non-zero slot 10
        const auto* rbUsbPhy = findProp(*ramArmIoK1, "usbphy-frequency");
        assert(rbUsbPhy && rbUsbPhy->val.size() == 4U && readLe32(rbUsbPhy->val.data()) == 24000000U);
        const auto* rbWdtClk = findProp(ramArmIoK1->children[0], "clock-frequency");
        assert(rbWdtClk && rbWdtClk->val.size() == 4U && readLe32(rbWdtClk->val.data()) == 24000000U);

        // Verify [XNU_LOADER_DT_DIAG] logged exact RAM values
        {
            std::ifstream logIn(tempRoot / "logs" / "uart_kernel.log");
            std::string allLogs((std::istreambuf_iterator<char>(logIn)), std::istreambuf_iterator<char>());
            assert(allLogs.find("fixed=24000000,periph=24000000,bus=100000000,mem=1600000000") != std::string::npos);
            assert(allLogs.find("clkFreqs=66(patched=65,zeroLeft=0)") != std::string::npos);
            assert(allLogs.find("clkIds=[260],clkFreqSlot=24000000") != std::string::npos);
        }

        // Scenario K2: `/arm-io/wdt` missing both `clock-ids` and `clock-frequency` -> inserts `clock-ids=[4]` + `clock-frequency=24MHz`
        DtNode rootK2 = rootK1;
        rootK2.children[1].props.erase(rootK2.children[1].props.begin() + 2); // remove clock-frequencies
        rootK2.children[1].children[0].props.pop_back(); // remove clock-ids
        std::vector<uint8_t> dtBlobK2;
        serializeDt(rootK2, dtBlobK2);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobK2.data()), static_cast<std::streamsize>(dtBlobK2.size()));
        }
        const LoadedXnuImage imgK2 = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgK2.ok);
        assert(imgK2.hasWdtNode);
        assert(imgK2.wdtHasClockIds && imgK2.wdtClockId0 == 4U);
        assert(imgK2.wdtClockAfterHz == 24000000ULL);
        std::cout << "Part K AppleT8010IO Clock Table (cpu0 64-bit clocks, arm-io clock-frequencies[66], wdt clock-ids=[260]/[4]) OK\n";
    }

    // Part L: ARMv8 Exclusive Monitor & XNU lck_rw_lock_shared / lck_rw_done Timer FIQ & Exception Preemption Regression
    {
        auto emitMov64 = [](std::vector<uint32_t>& out, uint32_t rd, uint64_t val) {
            out.push_back(0xD2800000U | ((val & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2A00000U | (((val >> 16) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2C00000U | (((val >> 32) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2E00000U | (((val >> 48) & 0xFFFFU) << 5) | rd);
        };
        auto emitB = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x14000000U | (static_cast<uint32_t>(disp) & 0x03FFFFFFU);
        };
        auto emitBCond = [](size_t fromIdx, size_t toIdx, uint32_t cond) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x54000000U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5) | (cond & 0xFU);
        };
        auto emitCbnz32 = [](size_t fromIdx, size_t toIdx, uint32_t rt) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x35000000U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5) | (rt & 0x1FU);
        };
        auto emitCbnz64 = [](size_t fromIdx, size_t toIdx, uint32_t rt) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0xB5000000U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5) | (rt & 0x1FU);
        };
        auto emitLdrW = [](uint32_t rt, uint32_t rn, uint32_t byteOff) {
            return 0xB9400000U | (((byteOff >> 2) & 0xFFFU) << 10) | (rn << 5) | rt;
        };
        auto emitStrW = [](uint32_t rt, uint32_t rn, uint32_t byteOff) {
            return 0xB9000000U | (((byteOff >> 2) & 0xFFFU) << 10) | (rn << 5) | rt;
        };
        auto emitLdrX = [](uint32_t rt, uint32_t rn, uint32_t byteOff) {
            return 0xF9400000U | (((byteOff >> 3) & 0xFFFU) << 10) | (rn << 5) | rt;
        };
        auto emitStrX = [](uint32_t rt, uint32_t rn, uint32_t byteOff) {
            return 0xF9000000U | (((byteOff >> 3) & 0xFFFU) << 10) | (rn << 5) | rt;
        };
        auto emitLdaxrW = [](uint32_t rt, uint32_t rn) { return 0x885FFC00U | (rn << 5) | rt; };
        auto emitLdxrW  = [](uint32_t rt, uint32_t rn) { return 0x885F7C00U | (rn << 5) | rt; };
        auto emitStxrW  = [](uint32_t rs, uint32_t rt, uint32_t rn) {
            return 0x88007C00U | (rs << 16) | (rn << 5) | rt;
        };
        auto emitStlxrW = [](uint32_t rs, uint32_t rt, uint32_t rn) {
            return 0x8800FC00U | (rs << 16) | (rn << 5) | rt;
        };
        auto emitLdxrX = [](uint32_t rt, uint32_t rn) { return 0xC85F7C00U | (rn << 5) | rt; };
        auto emitStxrX = [](uint32_t rs, uint32_t rt, uint32_t rn) {
            return 0xC8007C00U | (rs << 16) | (rn << 5) | rt;
        };
        auto emitLdxpX = [](uint32_t rt, uint32_t rt2, uint32_t rn) {
            return 0xC87F0000U | (rt2 << 10) | (rn << 5) | rt;
        };
        auto emitStxpX = [](uint32_t rs, uint32_t rt, uint32_t rt2, uint32_t rn) {
            return 0xC8200000U | (rs << 16) | (rt2 << 10) | (rn << 5) | rt;
        };

        std::vector<uint32_t> code;
        std::vector<size_t> failSites;
        std::vector<std::pair<size_t, uint32_t>> cbnz64FailSites;
        auto pushFailBne = [&]() {
            failSites.push_back(code.size());
            code.push_back(0U);
        };

        // Install VBAR_EL1 = 0x805008800 (word index 512)
        emitMov64(code, 0U, 0x805008800ULL);
        code.push_back(0xD518C000U); // MSR VBAR_EL1, X0
        code.push_back(0xD5033FDFU); // ISB

        emitMov64(code, 19U, 0x20A0C0020ULL); // UART0 TX
        emitMov64(code, 20U, 0x805018000ULL); // Lock word / cache line A
        emitMov64(code, 21U, 0x805018080ULL); // Cache line B (+0x80, distinct 64B ERG)
        code.push_back(0xD2800018U);          // MOV X24, #0 (FIQ count)
        code.push_back(0xD2800019U);          // MOV X25, #0 (SVC preemption done flag)

        // Reset [X20] = 0 for lck_rw_lock_shared test, arm CNTP Timer FIQ, unmask DAIF
        code.push_back(emitStrX(31U, 20U, 0U)); // STR XZR, [X20]
        code.push_back(0xD51BE21FU);          // MSR CNTP_TVAL_EL0, XZR (fires immediately)
        code.push_back(0xD2800020U);          // MOV X0, #1
        code.push_back(0xD51BE220U);          // MSR CNTP_CTL_EL0, X0 (ENABLE=1, IMASK=0)
        code.push_back(0xD50343FFU);          // MSR DAIFClr, #3

        // Pad NOPs so LDAXR executes at insn 254, ADD at insn 255, and Timer FIQ fires
        // at localExecuted == 256 right BEFORE STXR at insn 256!
        assert(code.size() <= 254U);
        while (code.size() < 254U) {
            code.push_back(0xD503201FU); // NOP
        }

        // Phase 1: XNU lck_rw_lock_shared fast path preempted by Timer FIQ between LDAXR and STXR
        const size_t acqRetryIdx = code.size(); // index 254
        code.push_back(emitLdaxrW(8U, 20U));    // 254: LDAXR W8, [X20]
        code.push_back(0x11000508U);            // 255: ADD W8, W8, #1
        code.push_back(emitStxrW(9U, 8U, 20U)); // 256: STXR W9, W8, [X20] (Timer FIQ fires before this!)
        code.push_back(emitCbnz32(code.size(), acqRetryIdx, 9U)); // 257: CBNZ W9, retry

        // Must have executed FIQ handler (X24 == 1) AND preserved both increments ([X20] == 2)
        code.push_back(0xF100071FU);          // CMP X24, #1
        pushFailBne();
        code.push_back(emitLdrW(0U, 20U, 0U));
        code.push_back(0x7100081FU);          // CMP W0, #2
        pushFailBne();

        // Mask FIQ/IRQ now that Timer FIQ preemption is verified
        code.push_back(0xD50343DFU);          // MSR DAIFSet, #3

        // Phase 2: XNU lck_rw_done preempted by synchronous exception (SVC #0) between LDXR and STLXR.
        // SVC handler increments [X20] from 2 -> 3 and sets X25 = 1, then ERETs to STLXR.
        // STLXR MUST fail (W9 = 1) and NOT overwrite [X20]=3 with stale W8=1! Retry reads 3 -> stores 2.
        const size_t relRetryIdx = code.size();
        code.push_back(emitLdxrW(8U, 20U));     // LDXR W8, [X20]
        code.push_back(0x51000508U);            // SUB W8, W8, #1
        const size_t skipSvcBranchIdx = code.size();
        code.push_back(0U);                     // CBNZ X25, stlxr
        code.push_back(0xD4000001U);            // SVC #0 (preempts right before STLXR!)
        const size_t stlxrIdx = code.size();
        code[skipSvcBranchIdx] = emitCbnz64(skipSvcBranchIdx, stlxrIdx, 25U);
        code.push_back(emitStlxrW(9U, 8U, 20U)); // STLXR W9, W8, [X20]
        code.push_back(emitCbnz32(code.size(), relRetryIdx, 9U)); // CBNZ W9, retry

        // Verify X25 == 1 and [X20] == 2 (not corrupted to 1!)
        code.push_back(0xF100073FU);          // CMP X25, #1
        pushFailBne();
        code.push_back(emitLdrW(0U, 20U, 0U));
        code.push_back(0x7100081FU);          // CMP W0, #2
        pushFailBne();

        // Phase 3: Unit tests for ARMv8 Exclusive Monitor rules:
        // 3a) LDXR -> intervening STR to same 64B cache line (+8) -> STXR must fail (Ws=1) & preserve [X20]
        emitMov64(code, 3U, 0x1122334455667788ULL);
        emitMov64(code, 4U, 0xDEADBEEF12345678ULL);
        code.push_back(emitStrX(3U, 20U, 0U));
        code.push_back(emitLdxrX(0U, 20U));
        code.push_back(emitStrX(4U, 20U, 8U));  // Same 64B ERG (+8) clears exclusive monitor!
        code.push_back(emitStxrX(2U, 4U, 20U)); // Must fail with W2 == 1
        code.push_back(0x7100045FU);          // CMP W2, #1
        pushFailBne();
        code.push_back(emitLdrX(0U, 20U, 0U));
        code.push_back(0xEB03001FU);          // CMP X0, X3
        pushFailBne();

        // 3b) LDXR -> CLREX -> STXR must fail (Ws=1) & preserve [X20]
        code.push_back(emitLdxrX(0U, 20U));
        code.push_back(0xD503305FU);          // CLREX
        code.push_back(emitStxrX(2U, 4U, 20U));
        code.push_back(0x7100045FU);          // CMP W2, #1
        pushFailBne();
        code.push_back(emitLdrX(0U, 20U, 0U));
        code.push_back(0xEB03001FU);          // CMP X0, X3
        pushFailBne();

        // 3c) LDXR on line A (X20) -> STXR on line B (X21 = X20 + 0x80) must fail (Ws=1) & preserve [X21]
        emitMov64(code, 5U, 0xCAFEBABE00112233ULL);
        code.push_back(emitStrX(5U, 21U, 0U));
        code.push_back(emitLdxrX(0U, 20U));
        code.push_back(emitStxrX(2U, 4U, 21U));
        code.push_back(0x7100045FU);          // CMP W2, #1
        pushFailBne();
        code.push_back(emitLdrX(0U, 21U, 0U));
        code.push_back(0xEB05001FU);          // CMP X0, X5
        pushFailBne();

        // 3d) LDXP -> intervening STR -> STXP must fail (Ws=1) & preserve pair, then uncontended LDXP/STXP succeeds
        emitMov64(code, 6U, 0xAAAAAAAA11111111ULL);
        emitMov64(code, 7U, 0xBBBBBBBB22222222ULL);
        code.push_back(emitStrX(6U, 21U, 0U));
        code.push_back(emitStrX(7U, 21U, 8U));
        code.push_back(emitLdxpX(0U, 1U, 21U));
        code.push_back(emitStrX(4U, 21U, 0x10U)); // Same 64B cache line (+0x10)
        code.push_back(emitStxpX(2U, 4U, 5U, 21U));
        code.push_back(0x7100045FU);          // CMP W2, #1
        pushFailBne();
        code.push_back(emitLdrX(0U, 21U, 0U));
        code.push_back(0xEB06001FU);          // CMP X0, X6
        pushFailBne();
        code.push_back(emitLdrX(1U, 21U, 8U));
        code.push_back(0xEB07003FU);          // CMP X1, X7
        pushFailBne();

        // Uncontended LDXP -> STXP succeeds (W2 == 0) and writes (X4, X5)
        code.push_back(emitLdxpX(0U, 1U, 21U));
        code.push_back(emitStxpX(2U, 4U, 5U, 21U));
        cbnz64FailSites.emplace_back(code.size(), 2U); // CBNZ X2, fail
        code.push_back(0U);
        code.push_back(emitLdrX(0U, 21U, 0U));
        code.push_back(0xEB04001FU);          // CMP X0, X4
        pushFailBne();
        code.push_back(emitLdrX(1U, 21U, 8U));
        code.push_back(0xEB05003FU);          // CMP X1, X5
        pushFailBne();

        // Emit "EX\n" on full success
        code.push_back(0xD28008AAU); // MOVZ X10, #'E'
        code.push_back(emitStrW(10U, 19U, 0U));
        code.push_back(0xD2800B0AU); // MOVZ X10, #'X'
        code.push_back(emitStrW(10U, 19U, 0U));
        code.push_back(0xD280014AU); // MOVZ X10, #'\n'
        code.push_back(emitStrW(10U, 19U, 0U));
        const size_t okWfiIdx = code.size();
        code.push_back(0xD503207FU); // WFI
        code.push_back(emitB(code.size(), okWfiIdx));

        // Pad to VBAR_EL1 at word index 512 (0x805008800)
        assert(code.size() <= 512U);
        while (code.size() < 512U) code.push_back(0xD503201FU);

        constexpr size_t kVbarBaseIdx = 512U;
        for (size_t i = 0; i < 256U; ++i) code.push_back(0xD503201FU);

        // EL1h FIQ handler (word index 768): increments [X20] directly, X24++, disables timer, ERET
        const size_t fiqHandlerStart = code.size();
        code.push_back(emitLdrW(15U, 20U, 0U));
        code.push_back(0x110005EFU);          // ADD W15, W15, #1
        code.push_back(emitStrW(15U, 20U, 0U));
        code.push_back(0x91000718U);          // ADD X24, X24, #1
        code.push_back(0xD51BE23FU);          // MSR CNTP_CTL_EL0, XZR
        code.push_back(0xD69F03E0U);          // ERET

        // EL1h Sync handler (SVC #0): increments [X20] from 2 -> 3, sets X25 = 1, ERET
        const size_t syncHandlerStart = code.size();
        code.push_back(emitLdrW(15U, 20U, 0U));
        code.push_back(0x110005EFU);          // ADD W15, W15, #1
        code.push_back(emitStrW(15U, 20U, 0U));
        code.push_back(0xD2800039U);          // MOV X25, #1
        code.push_back(0xD69F03E0U);          // ERET

        const size_t failIdx = code.size();
        for (size_t site : failSites) {
            code[site] = emitBCond(site, failIdx, 1U); // B.NE fail
        }
        for (const auto& entry : cbnz64FailSites) {
            code[entry.first] = emitCbnz64(entry.first, failIdx, entry.second);
        }
        code.push_back(0xD28008CAU); // MOVZ X10, #'F'
        code.push_back(emitStrW(10U, 19U, 0U));
        code.push_back(0xD280014AU); // MOVZ X10, #'\n'
        code.push_back(emitStrW(10U, 19U, 0U));
        const size_t failWaitIdx = code.size();
        code.push_back(0xD503207FU); // WFI
        code.push_back(emitB(code.size(), failWaitIdx));

        // Patch VBAR slots (EL1h Sync @ +0x200, EL1h FIQ @ +0x300)
        for (size_t offWords = 0; offWords < 256U; offWords += 32U) {
            const size_t slotIdx = kVbarBaseIdx + offWords;
            if (offWords == (0x200U / 4U)) {
                code[slotIdx] = emitB(slotIdx, syncHandlerStart);
            } else if (offWords == (0x300U / 4U)) {
                code[slotIdx] = emitB(slotIdx, fiqHandlerStart);
            } else {
                code[slotIdx] = emitB(slotIdx, failIdx);
            }
        }

        const auto exclMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(exclMachO.data()), static_cast<std::streamsize>(exclMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawEx = false;
        for (int i = 0; i < 60; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] EX")) {
                    sawEx = true;
                    break;
                }
                if (endsWith(l, "] F")) {
                    std::cerr << "ARM64 Part L Exclusive Monitor regression hit FAIL branch: " << l << "\n";
                    return 1;
                }
            }
            if (sawEx) break;
        }
        if (!sawEx) {
            const auto stErr = vm.status();
            std::cerr << "Part L sawEx=false insns=" << stErr.instructionsExecuted
                      << " pc=0x" << std::hex << stErr.guestPc << std::dec
                      << " halt=" << stErr.haltReason << "\n";
        }
        assert(sawEx);
        vm.stop();
        std::cout << "Part L ARMv8 Exclusive Monitor (LDAXR/STXR FIQ preemption, LDXR/STLXR SVC preemption, store-invalidation, CLREX, granule mismatch, LDXP/STXP) OK\n";
    }

    // Part M: ApplePMGR /arm-io/pmgr `optional-bridge-mask` patching + PMGR/ACC MMIO busy-bit clearing
    {
        auto makeU64PairM = [](uint64_t a, uint64_t b) {
            std::vector<uint8_t> out = makeU64(a);
            const auto tail = makeU64(b);
            out.insert(out.end(), tail.begin(), tail.end());
            return out;
        };
        auto makeRangesM = [](uint64_t child, uint64_t parent, uint64_t len) {
            std::vector<uint8_t> out = makeU64(child);
            const auto p = makeU64(parent);
            const auto l = makeU64(len);
            out.insert(out.end(), p.begin(), p.end());
            out.insert(out.end(), l.begin(), l.end());
            return out;
        };

        // Scenario M1: `#bridges = 4`, only `bridge-settings-0` present, `optional-bridge-mask` missing
        // -> must insert `optional-bridge-mask = 0xE` while preserving `bridge-settings-0`.
        DtNode rootM1;
        rootM1.props = {
            {"name", makeBytes("device-tree")},
            {"model", makeBytes("iPhone9,1")},
            {"compatible", makeBytes("iPhone9,1\0D10AP\0AppleARM")},
        };
        DtNode cpu0M1;
        cpu0M1.props = {
            {"name", makeBytes("cpu0")},
            {"device_type", makeBytes("cpu")},
            {"reg", makeU32(0)},
            {"cpu-id", makeU32(0)},
            {"state", makeBytes("running")},
            {"timebase-frequency", makeU32(24000000U)},
            {"clock-frequency", makeU32(2340000000U)},
        };
        DtNode cpusM1;
        cpusM1.props = {{"name", makeBytes("cpus")}};
        cpusM1.children = {cpu0M1};

        DtNode pmgrM1;
        pmgrM1.props = {
            {"name", makeBytes("pmgr")},
            {"compatible", makeBytes("pmgr,t8010\0pmgr,s5l8960x")},
            {"#bridges", makeU32(4U)},
            {"bridge-settings-0", makeU64PairM(0x11223344ULL, 0x55667788ULL)},
        };
        DtNode armIoM1;
        armIoM1.props = {
            {"name", makeBytes("arm-io")},
            {"ranges", makeRangesM(0ULL, 0x200000000ULL, 0x20000000ULL)},
        };
        armIoM1.children = {pmgrM1};
        rootM1.children = {cpusM1, armIoM1};

        std::vector<uint8_t> dtBlobM1;
        serializeDt(rootM1, dtBlobM1);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobM1.data()), static_cast<std::streamsize>(dtBlobM1.size()));
        }

        const LoadedXnuImage imgM1 = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgM1.ok);
        assert(imgM1.hasPmgrNode);
        assert(imgM1.pmgrBridgeCount == 4U);
        assert(imgM1.pmgrOptionalBridgeMaskBefore == 0U);
        assert(imgM1.pmgrOptionalBridgeMaskAfter == 0xEU);

        DtNode ramDtM1;
        size_t posM1 = 0U;
        assert(parseDt(ram.data() + (imgM1.deviceTreePhys - kGuestDramBase), imgM1.deviceTreeBytes, posM1, ramDtM1));
        const DtNode* ramArmIoM1 = nullptr;
        for (const auto& c : ramDtM1.children) {
            const auto* nm = findProp(c, "name");
            if (nm && std::string(reinterpret_cast<const char*>(nm->val.data())) == "arm-io") {
                ramArmIoM1 = &c;
                break;
            }
        }
        assert(ramArmIoM1 && ramArmIoM1->children.size() == 1U);
        const DtNode& ramPmgrM1 = ramArmIoM1->children[0];
        const auto* rbOptMaskM1 = findProp(ramPmgrM1, "optional-bridge-mask");
        assert(rbOptMaskM1 && rbOptMaskM1->val.size() == 4U && readLe32(rbOptMaskM1->val.data()) == 0xEU);
        const auto* rbBs0M1 = findProp(ramPmgrM1, "bridge-settings-0");
        assert(rbBs0M1 && rbBs0M1->val.size() == 16U && readLe64(rbBs0M1->val.data()) == 0x11223344ULL);

        {
            std::ifstream logIn(tempRoot / "logs" / "uart_kernel.log");
            std::string allLogs((std::istreambuf_iterator<char>(logIn)), std::istreambuf_iterator<char>());
            assert(allLogs.find("pmgr=OK(bridges=4,optMask=0x0->0xe,bridgeSettings=per-bridge,perfDomains=0,vsPatched=0)") != std::string::npos);
        }

        // Scenario M2: existing `optional-bridge-mask = 0x1` must be preserved and OR'd with `0xE` -> `0xF`
        DtNode rootM2 = rootM1;
        rootM2.children[1].children[0].props.push_back({"optional-bridge-mask", makeU32(0x1U)});
        std::vector<uint8_t> dtBlobM2;
        serializeDt(rootM2, dtBlobM2);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobM2.data()), static_cast<std::streamsize>(dtBlobM2.size()));
        }
        const LoadedXnuImage imgM2 = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgM2.ok);
        assert(imgM2.pmgrOptionalBridgeMaskBefore == 0x1U);
        assert(imgM2.pmgrOptionalBridgeMaskAfter == 0xFU);

        // Scenario M3: single `bridge-settings` present -> `optional-bridge-mask` left untouched
        DtNode rootM3 = rootM1;
        rootM3.children[1].children[0].props.pop_back(); // remove bridge-settings-0
        rootM3.children[1].children[0].props.push_back({"bridge-settings", makeU64PairM(1ULL, 2ULL)});
        std::vector<uint8_t> dtBlobM3;
        serializeDt(rootM3, dtBlobM3);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobM3.data()), static_cast<std::streamsize>(dtBlobM3.size()));
        }
        const LoadedXnuImage imgM3 = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgM3.ok);
        assert(imgM3.pmgrOptionalBridgeMaskAfter == 0U);

        // Scenario M4: Execute ARM64 mini-Mach-O verifying PMGR PS/PLL & ACC DVFM MMIO behavior
        auto emitMov64 = [](std::vector<uint32_t>& out, uint32_t rd, uint64_t val) {
            out.push_back(0xD2800000U | ((val & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2A00000U | (((val >> 16) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2C00000U | (((val >> 32) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2E00000U | (((val >> 48) & 0xFFFFU) << 5) | rd);
        };
        auto emitB = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x14000000U | (static_cast<uint32_t>(disp) & 0x03FFFFFFU);
        };
        auto emitBne = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x54000000U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5) | 1U;
        };

        std::vector<uint32_t> code;
        std::vector<size_t> failSites;
        auto pushFailBne = [&]() {
            failSites.push_back(code.size());
            code.push_back(0U);
        };

        // 1. PMGR PS reg 0x20E0A0230 (off 0x80230): write 0x40000000 -> read 0x00000000 (bit 30 cleared, [7:4]=0)
        emitMov64(code, 0U, 0x20E0A0230ULL);
        emitMov64(code, 1U, 0x40000000ULL);
        code.push_back(0xB9000001U); // STR W1, [X0]
        code.push_back(0xB9400008U); // LDR W8, [X0]
        code.push_back(0x6B1F011FU); // CMP W8, WZR
        pushFailBne();

        // 2. PMGR PS reg 0x20E0A0230: write 0x4000000F -> read 0x000000FF (bit 30 cleared, [7:4]=0xF)
        emitMov64(code, 1U, 0x4000000FULL);
        emitMov64(code, 9U, 0x000000FFULL);
        code.push_back(0xB9000001U); // STR W1, [X0]
        code.push_back(0xB9400008U); // LDR W8, [X0]
        code.push_back(0x6B09011FU); // CMP W8, W9
        pushFailBne();

        // 3. PMGR PLL reg 0x20E06014C (off 0x4014C): write 0x82000001 -> read 0x80000001 (bit 25 cleared, [7:4] preserved = 0)
        emitMov64(code, 0U, 0x20E06014CULL);
        emitMov64(code, 1U, 0x82000001ULL);
        emitMov64(code, 9U, 0x80000001ULL);
        code.push_back(0xB9000001U); // STR W1, [X0]
        code.push_back(0xB9400008U); // LDR W8, [X0]
        code.push_back(0x6B09011FU); // CMP W8, W9
        pushFailBne();

        // 4. ACC DVFM reg 0x202F20020: write 0x814000E0 -> read 0x01400000 (bits 31,7,6,5 cleared; bits 24,22 preserved)
        emitMov64(code, 0U, 0x202F20020ULL);
        emitMov64(code, 1U, 0x814000E0ULL);
        emitMov64(code, 9U, 0x01400000ULL);
        code.push_back(0xB9000001U); // STR W1, [X0]
        code.push_back(0xB9400008U); // LDR W8, [X0]
        code.push_back(0x6B09011FU); // CMP W8, W9
        pushFailBne();

        // 5. ACC reg 0x203410020: write 0x00000801 -> read 0x00000001 (bit 11 cleared)
        emitMov64(code, 0U, 0x203410020ULL);
        emitMov64(code, 1U, 0x00000801ULL);
        emitMov64(code, 9U, 0x00000001ULL);
        code.push_back(0xB9000001U); // STR W1, [X0]
        code.push_back(0xB9400008U); // LDR W8, [X0]
        code.push_back(0x6B09011FU); // CMP W8, W9
        pushFailBne();

        // Print "PM\n"
        emitMov64(code, 19U, 0x20A0C0020ULL);
        code.push_back(0xD2800A0AU); // 'P'
        code.push_back(0xB900026AU);
        code.push_back(0xD28009AAU); // 'M'
        code.push_back(0xB900026AU);
        code.push_back(0xD280014AU); // '\n'
        code.push_back(0xB900026AU);
        const size_t okWaitIdx = code.size();
        code.push_back(0xD503207FU); // WFI
        code.push_back(emitB(code.size(), okWaitIdx));

        const size_t failIdx = code.size();
        for (size_t s : failSites) code[s] = emitBne(s, failIdx);
        emitMov64(code, 19U, 0x20A0C0020ULL);
        code.push_back(0xD28008CAU); // 'F'
        code.push_back(0xB900026AU);
        code.push_back(0xD280014AU); // '\n'
        code.push_back(0xB900026AU);
        const size_t failWaitIdx = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitB(code.size(), failWaitIdx));

        const auto pmgrMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(pmgrMachO.data()), static_cast<std::streamsize>(pmgrMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawPm = false;
        for (int i = 0; i < 60; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] PM")) {
                    sawPm = true;
                    break;
                }
                if (endsWith(l, "] F")) {
                    std::cerr << "ARM64 Part M PMGR/ACC MMIO regression hit FAIL branch: " << l << "\n";
                    return 1;
                }
            }
            if (sawPm) break;
        }
        assert(sawPm);
        vm.stop();
        std::cout << "Part M ApplePMGR (/arm-io/pmgr optional-bridge-mask + PMGR PS/PLL + T8010 ACC DVFM MMIO) OK\n";
    }

    // Part N: AppleInterruptController /arm-io/aic `ipid-mask` 40->44 expansion + dynamic AIC MMIO binding
    {
        auto makeU64PairN = [](uint64_t a, uint64_t b) {
            std::vector<uint8_t> out = makeU64(a);
            const auto tail = makeU64(b);
            out.insert(out.end(), tail.begin(), tail.end());
            return out;
        };
        auto makeRangesN = [](uint64_t child, uint64_t parent, uint64_t len) {
            std::vector<uint8_t> out = makeU64(child);
            const auto p = makeU64(parent);
            const auto l = makeU64(len);
            out.insert(out.end(), p.begin(), p.end());
            out.insert(out.end(), l.begin(), l.end());
            return out;
        };

        std::vector<uint8_t> mask40;
        for (uint32_t i = 0; i < 10U; ++i) {
            appendLe32(mask40, 0xA5A50000U | i);
        }
        assert(mask40.size() == 40U);

        DtNode rootN1;
        rootN1.props = {
            {"name", makeBytes("device-tree")},
            {"model", makeBytes("iPhone9,1")},
            {"compatible", makeBytes("iPhone9,1\0D10AP\0AppleARM")},
        };
        DtNode cpu0N1;
        cpu0N1.props = {
            {"name", makeBytes("cpu0")},
            {"device_type", makeBytes("cpu")},
            {"reg", makeU32(0)},
            {"cpu-id", makeU32(0)},
            {"state", makeBytes("running")},
            {"timebase-frequency", makeU32(24000000U)},
            {"clock-frequency", makeU32(2340000000U)},
        };
        DtNode cpusN1;
        cpusN1.props = {{"name", makeBytes("cpus")}};
        cpusN1.children = {cpu0N1};

        DtNode aicN1;
        aicN1.props = {
            {"name", makeBytes("aic")},
            {"compatible", makeBytes("aic,1")},
            {"reg", makeU64PairN(0x0E100000ULL, 0x10000ULL)}, // maps to 0x20E100000 (collides with kD10ApTimerBase if static!)
            {"aic-version", makeU32(2U)},
            {"ipid-mask", mask40, true}, // external flag bit also set -> must be cleared
        };
        DtNode armIoN1;
        armIoN1.props = {
            {"name", makeBytes("arm-io")},
            {"ranges", makeRangesN(0ULL, 0x200000000ULL, 0x20000000ULL)},
        };
        armIoN1.children = {aicN1};
        rootN1.children = {cpusN1, armIoN1};

        std::vector<uint8_t> dtBlobN1;
        serializeDt(rootN1, dtBlobN1);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobN1.data()), static_cast<std::streamsize>(dtBlobN1.size()));
        }

        const LoadedXnuImage imgN1 = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgN1.ok);
        assert(imgN1.hasAicNode);
        assert(imgN1.aicRegPhys == 0x20E100000ULL);
        assert(imgN1.aicRegSize == 0x10000ULL);
        assert(imgN1.aicIpidMaskLenBefore == 40U);
        assert(imgN1.aicIpidMaskLenAfter == 44U);

        DtNode ramDtN1;
        size_t posN1 = 0U;
        assert(parseDt(ram.data() + (imgN1.deviceTreePhys - kGuestDramBase), imgN1.deviceTreeBytes, posN1, ramDtN1));
        assert(posN1 == imgN1.deviceTreeBytes);
        const DtNode* ramArmIoN1 = nullptr;
        for (const auto& c : ramDtN1.children) {
            const auto* nm = findProp(c, "name");
            if (nm && std::string(reinterpret_cast<const char*>(nm->val.data())) == "arm-io") {
                ramArmIoN1 = &c;
                break;
            }
        }
        assert(ramArmIoN1 && ramArmIoN1->children.size() == 1U);
        const DtNode& ramAicN1 = ramArmIoN1->children[0];
        const auto* rbIpidN1 = findProp(ramAicN1, "ipid-mask");
        assert(rbIpidN1 && !rbIpidN1->externalFlag);
        assert(rbIpidN1->val.size() == 44U);
        assert(std::memcmp(rbIpidN1->val.data(), mask40.data(), 40U) == 0);
        assert(readLe32(rbIpidN1->val.data() + 40U) == 0U);

        {
            std::ifstream logIn(tempRoot / "logs" / "uart_kernel.log");
            std::string allLogs((std::istreambuf_iterator<char>(logIn)), std::istreambuf_iterator<char>());
            assert(allLogs.find("aic=OK(reg=0x20e100000+0x10000,ipidMask=40->44)") != std::string::npos);
        }

        // Scenario N2: 48-byte ipid-mask is preserved intact without truncation
        DtNode rootN2 = rootN1;
        std::vector<uint8_t> mask48 = mask40;
        appendLe32(mask48, 0x11223344U);
        appendLe32(mask48, 0x55667788U);
        rootN2.children[1].children[0].props[4].val = mask48;
        rootN2.children[1].children[0].props[4].externalFlag = false;
        std::vector<uint8_t> dtBlobN2;
        serializeDt(rootN2, dtBlobN2);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobN2.data()), static_cast<std::streamsize>(dtBlobN2.size()));
        }
        const LoadedXnuImage imgN2 = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgN2.ok);
        assert(imgN2.aicIpidMaskLenBefore == 48U);
        assert(imgN2.aicIpidMaskLenAfter == 48U);

        // Scenario N3: Restore 40-byte DT and boot ARM64 mini-Mach-O verifying AIC at 0x20E100000
        // reports numExtInts=352 ((352+31)>>5 * 4 == 44) and handles IRQ bank 10 (IRQs 320..351).
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobN1.data()), static_cast<std::streamsize>(dtBlobN1.size()));
        }
        auto emitMov64 = [](std::vector<uint32_t>& out, uint32_t rd, uint64_t val) {
            out.push_back(0xD2800000U | ((val & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2A00000U | (((val >> 16) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2C00000U | (((val >> 32) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2E00000U | (((val >> 48) & 0xFFFFU) << 5) | rd);
        };
        auto emitB = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x14000000U | (static_cast<uint32_t>(disp) & 0x03FFFFFFU);
        };
        auto emitBne = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x54000000U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5) | 1U;
        };

        std::vector<uint32_t> code;
        std::vector<size_t> failSites;
        auto pushFailBne = [&]() {
            failSites.push_back(code.size());
            code.push_back(0U);
        };

        // 1. Read AIC_CAP0 (0x20E100004): expect (w0 & 0x3FF) == 352 and ((352+31)>>5)*4 == 44
        emitMov64(code, 0U, 0x20E100004ULL);
        code.push_back(0xB9400008U); // LDR W8, [X0]
        code.push_back(0x12002508U); // AND W8, W8, #0x3FF
        emitMov64(code, 9U, 352ULL);
        code.push_back(0x6B09011FU); // CMP W8, W9
        pushFailBne();

        // 2. Write & read bank-10 mask clear/set (0x20E1041A8 = 0x4180 + 10*4) and targetCpu[325] (0x20E103514)
        emitMov64(code, 0U, 0x20E1041A8ULL);
        emitMov64(code, 1U, 0x00000020ULL); // unmask bit 5 of bank 10 (IRQ 325)
        code.push_back(0xB9000001U); // STR W1, [X0]
        emitMov64(code, 0U, 0x20E104128ULL); // 0x4100 + 10*4
        code.push_back(0xB9400008U); // LDR W8, [X0]
        emitMov64(code, 9U, 0xFFFFFFDFULL);
        code.push_back(0x6B09011FU); // CMP W8, W9
        pushFailBne();

        emitMov64(code, 0U, 0x20E103514ULL); // 0x3000 + 325*4
        emitMov64(code, 1U, 0x00000003ULL);
        code.push_back(0xB9000001U); // STR W1, [X0]
        code.push_back(0xB9400008U); // LDR W8, [X0]
        code.push_back(0x6B01011FU); // CMP W8, W1
        pushFailBne();

        // Print "AI\n"
        emitMov64(code, 19U, 0x20A0C0020ULL);
        code.push_back(0xD280082AU); // 'A'
        code.push_back(0xB900026AU);
        code.push_back(0xD280092AU); // 'I'
        code.push_back(0xB900026AU);
        code.push_back(0xD280014AU); // '\n'
        code.push_back(0xB900026AU);
        const size_t okWaitIdx = code.size();
        code.push_back(0xD503207FU); // WFI
        code.push_back(emitB(code.size(), okWaitIdx));

        const size_t failIdx = code.size();
        for (size_t s : failSites) code[s] = emitBne(s, failIdx);
        emitMov64(code, 19U, 0x20A0C0020ULL);
        code.push_back(0xD28008CAU); // 'F'
        code.push_back(0xB900026AU);
        code.push_back(0xD280014AU); // '\n'
        code.push_back(0xB900026AU);
        const size_t failWaitIdx = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitB(code.size(), failWaitIdx));

        const auto aicN3MachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(aicN3MachO.data()), static_cast<std::streamsize>(aicN3MachO.size()));
        }
        assert(vm.start(cfg));
        bool sawAi = false;
        for (int i = 0; i < 60; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] AI")) {
                    sawAi = true;
                    break;
                }
                if (endsWith(l, "] F")) {
                    std::cerr << "ARM64 Part N AIC MMIO regression hit FAIL branch: " << l << "\n";
                    return 1;
                }
            }
            if (sawAi) break;
        }
        assert(sawAi);
        vm.stop();
        std::cout << "Part N AppleInterruptController (/arm-io/aic ipid-mask 40->44 + dynamic AIC MMIO) OK\n";
    }

    // Part O: ApplePMGR /arm-io/pmgr `voltage-states*` patching (`ApplePMGR.cpp:1251`)
    {
        std::vector<uint8_t> perfDomains(3U * 28U, 0U);
        perfDomains[0U * 28U + 0U] = 1U; // domain 1: CPU (type = 1)
        perfDomains[0U * 28U + 2U] = 1U;
        perfDomains[1U * 28U + 0U] = 2U; // domain 2: SOC (type = 0)
        perfDomains[1U * 28U + 2U] = 0U;
        perfDomains[2U * 28U + 0U] = 3U; // domain 3: GFX (type = 0, missing voltage-states3)
        perfDomains[2U * 28U + 2U] = 0U;

        std::vector<uint8_t> pmgrDevices(3U * 48U, 0U);
        pmgrDevices[0U * 48U + 0U] = 0U; // minPerfState = 0
        pmgrDevices[0U * 48U + 2U] = 1U; // domain 1 (CPU)
        pmgrDevices[0U * 48U + 3U] = 10U;
        pmgrDevices[1U * 48U + 0U] = 3U; // minPerfState = 3 -> requires perfStateCount >= 4
        pmgrDevices[1U * 48U + 2U] = 2U; // domain 2
        pmgrDevices[1U * 48U + 3U] = 11U;
        pmgrDevices[2U * 48U + 0U] = 1U; // minPerfState = 1 -> requires perfStateCount >= 2
        pmgrDevices[2U * 48U + 2U] = 3U; // domain 3
        pmgrDevices[2U * 48U + 3U] = 12U;

        // Scenario O1:
        // - voltage-states1: 18 zeroed slots (active entries must stay < 16!)
        // - voltage-states2: 2 zeroed slots (must expand to >= 4 for minPerfState=3)
        // - voltage-states3: missing (must be created)
        DtNode rootO1;
        rootO1.props = {
            {"name", makeBytes("device-tree")},
            {"model", makeBytes("iPhone9,1")},
            {"compatible", makeBytes("iPhone9,1\0D10AP\0AppleARM")},
        };
        DtNode cpu0O1;
        cpu0O1.props = {
            {"name", makeBytes("cpu0")},
            {"device_type", makeBytes("cpu")},
            {"reg", makeU32(0)},
            {"cpu-id", makeU32(0)},
            {"state", makeBytes("running")},
            {"timebase-frequency", makeU32(24000000U)},
            {"clock-frequency", makeU32(2340000000U)},
        };
        DtNode cpusO1;
        cpusO1.props = {{"name", makeBytes("cpus")}};
        cpusO1.children = {cpu0O1};

        DtNode pmgrO1;
        pmgrO1.props = {
            {"name", makeBytes("pmgr")},
            {"compatible", makeBytes("pmgr,t8010")},
            {"#bridges", makeU32(2U)},
            {"optional-bridge-mask", makeU32(0x3U)},
            {"perf-domains", perfDomains},
            {"devices", pmgrDevices},
            {"voltage-states1", std::vector<uint8_t>(18U * 8U, 0U)},
            {"voltage-states2", std::vector<uint8_t>(2U * 8U, 0U)},
        };
        DtNode armIoO1;
        armIoO1.props = {{"name", makeBytes("arm-io")}};
        armIoO1.children = {pmgrO1};
        rootO1.children = {cpusO1, armIoO1};

        std::vector<uint8_t> dtBlobO1;
        serializeDt(rootO1, dtBlobO1);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobO1.data()), static_cast<std::streamsize>(dtBlobO1.size()));
        }

        const LoadedXnuImage imgO1 = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgO1.ok);
        assert(imgO1.hasPmgrNode);
        assert(imgO1.pmgrPerfDomainsCount == 3U);
        assert(imgO1.pmgrVoltageStatesPatched == 3U);

        DtNode ramDtO1;
        size_t posO1 = 0U;
        assert(parseDt(ram.data() + (imgO1.deviceTreePhys - kGuestDramBase), imgO1.deviceTreeBytes, posO1, ramDtO1));
        const DtNode* ramArmIoO1 = nullptr;
        for (const auto& c : ramDtO1.children) {
            const auto* nm = findProp(c, "name");
            if (nm && std::string(reinterpret_cast<const char*>(nm->val.data())) == "arm-io") {
                ramArmIoO1 = &c;
                break;
            }
        }
        assert(ramArmIoO1 && ramArmIoO1->children.size() == 1U);
        const DtNode& ramPmgrO1 = ramArmIoO1->children[0];

        const auto* rbVs1 = findProp(ramPmgrO1, "voltage-states1");
        assert(rbVs1 && rbVs1->val.size() == 18U * 8U);
        uint32_t cpuActive = 0U;
        uint32_t prevMhz = 0U;
        for (size_t k = 0U; k < 18U; ++k) {
            const uint32_t w0 = readLe32(rbVs1->val.data() + k * 8U);
            const uint32_t w1 = readLe32(rbVs1->val.data() + k * 8U + 4U);
            if (w0 == 0U) break;
            assert(w1 > 0U);
            const uint32_t mhz = 0x03E80000U / w0;
            assert(mhz >= prevMhz);
            prevMhz = mhz;
            cpuActive++;
        }
        assert(cpuActive > 0U && cpuActive < 16U);

        const auto* rbVs2 = findProp(ramPmgrO1, "voltage-states2");
        assert(rbVs2 && rbVs2->val.size() >= 4U * 8U);
        const size_t vs2Cnt = rbVs2->val.size() / 8U;
        assert(readLe32(rbVs2->val.data() + (vs2Cnt - 1U) * 8U) + 1U > 3U);

        const auto* rbVs3 = findProp(ramPmgrO1, "voltage-states3");
        assert(rbVs3 && rbVs3->val.size() >= 4U * 8U);
        const size_t vs3Cnt = rbVs3->val.size() / 8U;
        assert(readLe32(rbVs3->val.data() + (vs3Cnt - 1U) * 8U) + 1U > 1U);

        {
            std::ifstream logIn(tempRoot / "logs" / "uart_kernel.log");
            std::string allLogs((std::istreambuf_iterator<char>(logIn)), std::istreambuf_iterator<char>());
            assert(allLogs.find("perfDomains=3,vsPatched=3[") != std::string::npos);
        }

        // Scenario O2: Already-valid voltage-states* tables are preserved untouched
        DtNode rootO2 = rootO1;
        std::vector<uint8_t> customVs1(2U * 8U, 0U);
        const uint32_t cFreq0 = 0x03E80000U / 1000U;
        const uint32_t cFreq1 = 0x03E80000U / 2000U;
        std::memcpy(customVs1.data() + 0U, &cFreq0, 4U);
        const uint32_t cVolt0 = 700U;
        std::memcpy(customVs1.data() + 4U, &cVolt0, 4U);
        std::memcpy(customVs1.data() + 8U, &cFreq1, 4U);
        const uint32_t cVolt1 = 900U;
        std::memcpy(customVs1.data() + 12U, &cVolt1, 4U);

        auto makeIndexedTable = [](uint32_t n) {
            std::vector<uint8_t> v(n * 8U, 0U);
            for (uint32_t k = 0U; k < n; ++k) {
                const uint32_t mv = 777U + k;
                std::memcpy(v.data() + k * 8U, &k, 4U);
                std::memcpy(v.data() + k * 8U + 4U, &mv, 4U);
            }
            return v;
        };
        rootO2.children[1].children[0].props[6].val = customVs1;
        rootO2.children[1].children[0].props[7].val = makeIndexedTable(4U);
        rootO2.children[1].children[0].props.push_back({"voltage-states3", makeIndexedTable(2U)});

        std::vector<uint8_t> dtBlobO2;
        serializeDt(rootO2, dtBlobO2);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobO2.data()), static_cast<std::streamsize>(dtBlobO2.size()));
        }
        const LoadedXnuImage imgO2 = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgO2.ok);
        assert(imgO2.pmgrPerfDomainsCount == 3U);
        assert(imgO2.pmgrVoltageStatesPatched == 0U);

        // Scenario O3: D10AP layout where perf-domains uses pd[0]=vsId (0 -> voltage-states0!),
        // pd[2]=domType (1=CPU), pd[3]=domainID (2), with "function-mcc_ctrl" + "mcx-fast-cpu-frequency"=1800.
        std::vector<uint8_t> perfDomainsD10(2U * 28U, 0U);
        perfDomainsD10[0U * 28U + 0U] = 0U; // vsId = 0 -> voltage-states0!
        perfDomainsD10[0U * 28U + 2U] = 1U; // CPU domainType
        perfDomainsD10[0U * 28U + 3U] = 2U; // logical domainID = 2
        perfDomainsD10[1U * 28U + 0U] = 1U; // vsId = 1 -> voltage-states1
        perfDomainsD10[1U * 28U + 2U] = 0U; // non-CPU
        perfDomainsD10[1U * 28U + 3U] = 3U; // logical domainID = 3

        std::vector<uint8_t> pmgrDevicesD10(2U * 48U, 0U);
        pmgrDevicesD10[0U * 48U + 0U] = 1U; // minPerfState = 1
        pmgrDevicesD10[0U * 48U + 2U] = 2U; // logical domainID = 2
        pmgrDevicesD10[0U * 48U + 3U] = 10U;
        pmgrDevicesD10[1U * 48U + 0U] = 2U; // minPerfState = 2
        pmgrDevicesD10[1U * 48U + 2U] = 3U; // logical domainID = 3
        pmgrDevicesD10[1U * 48U + 3U] = 11U;

        DtNode rootO3 = rootO1;
        rootO3.children[1].children[0].props = {
            {"name", makeBytes("pmgr")},
            {"compatible", makeBytes("pmgr,t8010")},
            {"#bridges", makeU32(2U)},
            {"optional-bridge-mask", makeU32(0x3U)},
            {"function-mcc_ctrl", makeU32(1U)},
            {"mcx-fast-cpu-frequency", makeU32(1800U)},
            {"perf-domains", perfDomainsD10},
            {"devices", pmgrDevicesD10},
            {"voltage-states0", std::vector<uint8_t>(6U * 8U, 0U)},
        };
        std::vector<uint8_t> dtBlobO3;
        serializeDt(rootO3, dtBlobO3);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobO3.data()), static_cast<std::streamsize>(dtBlobO3.size()));
        }
        const LoadedXnuImage imgO3 = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgO3.ok);
        assert(imgO3.pmgrPerfDomainsCount == 2U);
        assert(imgO3.pmgrVoltageStatesPatched == 2U);
        assert(imgO3.pmgrMcxFastCpuFreqMhz == 1800U);
        assert(imgO3.pmgrMcxFastStateFound);

        // Scenario O4: Pre-populated voltage-states0 with valid states [600, 1200] that lacks mcx-fast-cpu-frequency=1800
        // -> must patch voltage-states0 to include exact 1800 MHz while preserving existing states.
        DtNode rootO4 = rootO3;
        std::vector<uint8_t> customVs0(2U * 8U, 0U);
        const uint32_t f600w = 0x03E80000U / 600U;
        const uint32_t f1200w = 0x03E80000U / 1200U;
        const uint32_t v600 = 620U;
        const uint32_t v1200 = 800U;
        std::memcpy(customVs0.data() + 0U, &f600w, 4U);
        std::memcpy(customVs0.data() + 4U, &v600, 4U);
        std::memcpy(customVs0.data() + 8U, &f1200w, 4U);
        std::memcpy(customVs0.data() + 12U, &v1200, 4U);
        rootO4.children[1].children[0].props.back().val = customVs0;
        rootO4.children[1].children[0].props.push_back({"voltage-states1", makeIndexedTable(3U)});
        std::vector<uint8_t> dtBlobO4;
        serializeDt(rootO4, dtBlobO4);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobO4.data()), static_cast<std::streamsize>(dtBlobO4.size()));
        }
        const LoadedXnuImage imgO4 = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgO4.ok);
        assert(imgO4.pmgrVoltageStatesPatched == 1U);
        assert(imgO4.pmgrMcxFastCpuFreqMhz == 1800U);
        assert(imgO4.pmgrMcxFastStateFound);

        std::cout << "Part O ApplePMGR (/arm-io/pmgr voltage-states0..8 CPU/non-CPU perfStateCount + mcx-fast-cpu-frequency match) OK\n";
    }

    // Part P: ARMv8.0-A Scalar FP Compare (FCMP/FCMPE #0.0 & reg, NaN->0011), FCCMP/FCCMPE,
    //         FCSEL (S/D/H), FMAX/FMIN/FMAXNM/FMINNM IEEE NaN/signed-zero, FABS/FNEG, FRINT*, FCVT Hd,Dn, FMADD/FMSUB/FNMADD/FNMSUB
    {
        auto emitMov64 = [](std::vector<uint32_t>& out, uint32_t rd, uint64_t val) {
            out.push_back(0xD2800000U | ((val & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2A00000U | (((val >> 16) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2C00000U | (((val >> 32) & 0xFFFFU) << 5) | rd);
            out.push_back(0xF2E00000U | (((val >> 48) & 0xFFFFU) << 5) | rd);
        };
        auto emitB = [](size_t fromIdx, size_t toIdx) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x14000000U | (static_cast<uint32_t>(disp) & 0x03FFFFFFU);
        };
        auto emitBcc = [](size_t fromIdx, size_t toIdx, uint32_t cond) {
            const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
            return 0x54000000U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5) | (cond & 0xFU);
        };

        std::vector<uint32_t> code;
        struct FailSite { size_t idx; uint32_t failCond; };
        std::vector<FailSite> failSites;
        auto markStage = [&](char ch) {
            code.push_back(0xD280001CU | (static_cast<uint32_t>(static_cast<uint8_t>(ch)) << 5)); // MOV X28, #ch
        };
        auto expectCond = [&](uint32_t cond) {
            failSites.push_back({code.size(), cond ^ 1U});
            code.push_back(0U);
        };
        auto expectEqX0 = [&](uint64_t expected) {
            emitMov64(code, 1U, expected);
            code.push_back(0xEB01001FU); // CMP X0, X1
            expectCond(0U);              // B.NE fail
        };

        // Enable FP/AdvSIMD via CPACR_EL1 (FPEN=3)
        emitMov64(code, 0U, 0x00300000ULL);
        code.push_back(0xD5181040U); // MSR CPACR_EL1, X0
        code.push_back(0xD5033FDFU); // ISB

        // Stage 'A': Exact 0x1e602008 (FCMP D0, #0.0) & FCMPE D0, #0.0 & FCMP S0/H0 #0.0
        markStage('A');
        emitMov64(code, 0U, 0xC004000000000000ULL); // -2.5
        code.push_back(0x9E670000U);                // FMOV D0, X0
        code.push_back(0x1E602008U);                // FCMP D0, #0.0 (exact halt opcode!)
        expectCond(4U);                             // MI
        code.push_back(0x1E602018U);                // FCMPE D0, #0.0
        expectCond(11U);                            // LT

        emitMov64(code, 0U, 0x8000000000000000ULL); // -0.0
        code.push_back(0x9E670000U);                // FMOV D0, X0
        code.push_back(0x1E602008U);                // FCMP D0, #0.0
        expectCond(0U);                             // EQ

        code.push_back(0x9E6703E0U);                // FMOV D0, XZR (+0.0)
        code.push_back(0x1E602008U);                // FCMP D0, #0.0
        expectCond(0U);                             // EQ

        emitMov64(code, 0U, 0x400C000000000000ULL); // +3.5
        code.push_back(0x9E670000U);                // FMOV D0, X0
        code.push_back(0x1E602008U);                // FCMP D0, #0.0
        expectCond(12U);                            // GT

        emitMov64(code, 0U, 0x7FF8000000001234ULL); // QNaN
        code.push_back(0x9E670000U);                // FMOV D0, X0
        code.push_back(0x1E602008U);                // FCMP D0, #0.0 -> NZCV=0011 (VS, CS, NE)
        expectCond(6U);                             // VS
        expectCond(2U);                             // CS/HS
        expectCond(1U);                             // NE

        // FCMP S0, #0.0 & FCMP H0, #0.0
        emitMov64(code, 0U, 0x3FC00000ULL);         // +1.5f
        code.push_back(0x1E270000U);                // FMOV S0, W0
        code.push_back(0x1E202008U);                // FCMP S0, #0.0
        expectCond(12U);                            // GT
        emitMov64(code, 0U, 0x7FC00001ULL);         // S QNaN
        code.push_back(0x1E270000U);                // FMOV S0, W0
        code.push_back(0x1E202008U);                // FCMP S0, #0.0
        expectCond(6U);                             // VS
        emitMov64(code, 0U, 0xBC00ULL);             // -1.0h (FP16)
        code.push_back(0x1EE70000U);                // FMOV H0, W0
        code.push_back(0x1EE02008U);                // FCMP H0, #0.0
        expectCond(4U);                             // MI

        // Stage 'B': FCMP register, FCCMP / FCCMPE, & FCSEL (D/S/H)
        markStage('B');
        emitMov64(code, 0U, 0xBFF0000000000000ULL); // -1.0
        emitMov64(code, 1U, 0x3FF0000000000000ULL); // +1.0
        code.push_back(0x9E670000U);                // FMOV D0, X0
        code.push_back(0x9E670021U);                // FMOV D1, X1
        code.push_back(0xEB1F03FFU);                // CMP XZR, XZR (sets Z=1 -> EQ true)
        code.push_back(0x1E610401U);                // FCCMP D0, D1, #0x1, EQ -> compares -1.0 vs +1.0 -> MI
        expectCond(4U);                             // MI (Z=0, N=1)
        code.push_back(0x1E610403U);                // FCCMP D0, D1, #0x3, EQ -> cond false -> sets NZCV=0x3 (VS!)
        expectCond(6U);                             // VS

        emitMov64(code, 0U, 0x40000000ULL);         // 2.0f
        code.push_back(0x1E270000U);                // FMOV S0, W0
        code.push_back(0x1E270001U);                // FMOV S1, W0
        code.push_back(0x1E216410U);                // FCCMPE S0, S1, #0x0, VS -> VS true -> 2.0==2.0 -> EQ!
        expectCond(0U);                             // EQ
        code.push_back(0x1E211418U);                // FCCMPE S0, S1, #0x8, NE -> NE false -> sets NZCV=0x8 (MI!)
        expectCond(4U);                             // MI

        // FCSEL D2, D0, D1, MI (selects D0) & FCSEL S3, S0, S1, MI (zeroes upper 32b) & FCSEL H4, H0, H1, PL (selects H1, zeroes upper 48b)
        // Note: run all three FCSEL before expectEqX0 because expectEqX0 executes CMP (overwriting NZCV).
        emitMov64(code, 0U, 0x1122334455667788ULL);
        emitMov64(code, 1U, 0x99AABBCCDDEEFF00ULL);
        code.push_back(0x9E670000U);                // FMOV D0, X0
        code.push_back(0x9E670021U);                // FMOV D1, X1
        code.push_back(0x9E670022U);                // FMOV D2, X1 (dirty upper bits)
        code.push_back(0x9E670023U);                // FMOV D3, X1 (dirty upper bits)
        code.push_back(0x9E670004U);                // FMOV D4, X0 (dirty upper bits)
        code.push_back(0x1E614C02U);                // FCSEL D2, D0, D1, MI -> X0
        code.push_back(0x1E214C03U);                // FCSEL S3, S0, S1, MI -> zeroes upper 32 bits of S0
        code.push_back(0x1EE15C04U);                // FCSEL H4, H0, H1, PL (false -> H1, zeroes upper 48 bits)
        code.push_back(0x9E660040U);                // FMOV X0, D2
        expectEqX0(0x1122334455667788ULL);
        code.push_back(0x9E660060U);                // FMOV X0, D3
        expectEqX0(0x0000000055667788ULL);
        code.push_back(0x9E660080U);                // FMOV X0, D4
        expectEqX0(0x000000000000FF00ULL);

        // Stage 'C': IEEE FMAX/FMIN/FMAXNM/FMINNM, FABS/FNEG NaN payload, FRINT*, FMOV #imm, FCVT Hd,Dn, FMADD/FMSUB/FNMADD/FNMSUB
        markStage('C');
        emitMov64(code, 0U, 0x7FF8000000000001ULL); // QNaN
        emitMov64(code, 1U, 0x4014000000000000ULL); // 5.0
        code.push_back(0x9E670000U);                // FMOV D0, X0
        code.push_back(0x9E670021U);                // FMOV D1, X1
        code.push_back(0x1E614802U);                // FMAX D2, D0, D1 -> QNaN
        code.push_back(0x9E660040U);                // FMOV X0, D2
        expectEqX0(0x7FF8000000000001ULL);
        code.push_back(0x1E605822U);                // FMIN D2, D1, D0 -> QNaN
        code.push_back(0x9E660040U);                // FMOV X0, D2
        expectEqX0(0x7FF8000000000001ULL);
        code.push_back(0x1E616802U);                // FMAXNM D2, D0, D1 -> 5.0
        code.push_back(0x9E660040U);                // FMOV X0, D2
        expectEqX0(0x4014000000000000ULL);
        code.push_back(0x1E607822U);                // FMINNM D2, D1, D0 -> 5.0
        code.push_back(0x9E660040U);                // FMOV X0, D2
        expectEqX0(0x4014000000000000ULL);

        // +0.0 vs -0.0 tie-breaking
        code.push_back(0x9E6703E0U);                // FMOV D0, XZR (+0.0)
        emitMov64(code, 1U, 0x8000000000000000ULL); // -0.0
        code.push_back(0x9E670021U);                // FMOV D1, X1
        code.push_back(0x1E604822U);                // FMAX D2, D1, D0 -> +0.0
        code.push_back(0x9E660040U);                // FMOV X0, D2
        expectEqX0(0x0000000000000000ULL);
        code.push_back(0x1E615802U);                // FMIN D2, D0, D1 -> -0.0
        code.push_back(0x9E660040U);                // FMOV X0, D2
        expectEqX0(0x8000000000000000ULL);

        // FABS / FNEG preserving negative NaN payload + flipping sign of +0.0
        emitMov64(code, 0U, 0xFFF8000000001234ULL);
        code.push_back(0x9E670000U);                // FMOV D0, X0
        code.push_back(0x1E60C002U);                // FABS D2, D0
        code.push_back(0x9E660040U);                // FMOV X0, D2
        expectEqX0(0x7FF8000000001234ULL);
        code.push_back(0x9E6703E0U);                // FMOV D0, XZR (+0.0)
        code.push_back(0x1E614002U);                // FNEG D2, D0 -> -0.0
        code.push_back(0x9E660040U);                // FMOV X0, D2
        expectEqX0(0x8000000000000000ULL);

        // FMOV #2.0, FRINTN(2.5)->2.0, FRINTA(2.5)->3.0, direct single-rounded FCVT H2, D0
        code.push_back(0x1E601000U);                // FMOV D0, #2.0
        code.push_back(0x9E660000U);                // FMOV X0, D0
        expectEqX0(0x4000000000000000ULL);
        emitMov64(code, 0U, 0x4004000000000000ULL); // 2.5
        code.push_back(0x9E670000U);                // FMOV D0, X0
        code.push_back(0x1E644002U);                // FRINTN D2, D0 -> 2.0
        code.push_back(0x9E660040U);                // FMOV X0, D2
        expectEqX0(0x4000000000000000ULL);
        code.push_back(0x1E664002U);                // FRINTA D2, D0 -> 3.0
        code.push_back(0x9E660040U);                // FMOV X0, D2
        expectEqX0(0x4008000000000000ULL);

        emitMov64(code, 0U, 0x3FF0020000000001ULL); // 1.0 + 2^-11 + 2^-52
        code.push_back(0x9E670000U);                // FMOV D0, X0
        code.push_back(0x1E63C002U);                // FCVT H2, D0 -> must be 0x3C01 (single-rounded!)
        code.push_back(0x1EE60040U);                // FMOV W0, H2
        expectEqX0(0x3C01ULL);

        // Fused FMA check: a = b = 1.0 + 2^-27, c = 1.0 + 2^-26, negc = -(1.0 + 2^-26)
        emitMov64(code, 0U, 0x3FF0000002000000ULL); // a = b = 1 + 2^-27
        emitMov64(code, 1U, 0x3FF0000004000000ULL); // c = 1 + 2^-26
        emitMov64(code, 2U, 0xBFF0000004000000ULL); // negc = -(1 + 2^-26)
        code.push_back(0x9E670000U);                // FMOV D0, X0
        code.push_back(0x9E670001U);                // FMOV D1, X0
        code.push_back(0x9E670022U);                // FMOV D2, X1
        code.push_back(0x9E670044U);                // FMOV D4, X2
        code.push_back(0x1F411003U);                // FMADD D3, D0, D1, D4 -> +2^-54
        code.push_back(0x9E660060U);                // FMOV X0, D3
        expectEqX0(0x3C90000000000000ULL);
        code.push_back(0x1F418803U);                // FMSUB D3, D0, D1, D2 -> -2^-54
        code.push_back(0x9E660060U);                // FMOV X0, D3
        expectEqX0(0xBC90000000000000ULL);
        code.push_back(0x1F611003U);                // FNMADD D3, D0, D1, D4 -> -2^-54
        code.push_back(0x9E660060U);                // FMOV X0, D3
        expectEqX0(0xBC90000000000000ULL);
        code.push_back(0x1F618803U);                // FNMSUB D3, D0, D1, D2 -> +2^-54
        code.push_back(0x9E660060U);                // FMOV X0, D3
        expectEqX0(0x3C90000000000000ULL);

        // Print "FP\n"
        emitMov64(code, 9U, 0x20A0C0020ULL);
        code.push_back(0xD28008CAU); // MOV X10, #'F'
        code.push_back(0xB900012AU);
        code.push_back(0xD2800A0AU); // MOV X10, #'P'
        code.push_back(0xB900012AU);
        code.push_back(0xD280014AU); // MOV X10, #'\n'
        code.push_back(0xB900012AU);
        const size_t okWaitIdx = code.size();
        code.push_back(0xD503207FU); // WFI
        code.push_back(emitB(code.size(), okWaitIdx));

        const size_t failIdx = code.size();
        for (const auto& site : failSites) {
            code[site.idx] = emitBcc(site.idx, failIdx, site.failCond);
        }
        emitMov64(code, 9U, 0x20A0C0020ULL);
        code.push_back(0xB900013CU); // STR W28, [X9]
        code.push_back(0xD28008CAU); // 'F'
        code.push_back(0xB900012AU);
        code.push_back(0xD280014AU); // '\n'
        code.push_back(0xB900012AU);
        const size_t failWaitIdx = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitB(code.size(), failWaitIdx));

        const auto fpMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(fpMachO.data()), static_cast<std::streamsize>(fpMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawFp = false;
        for (int i = 0; i < 60; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] FP")) {
                    sawFp = true;
                    break;
                }
                if (endsWith(l, "F")) {
                    std::cerr << "ARM64 Part P Scalar FP regression hit FAIL branch: " << l << "\n";
                    return 1;
                }
            }
            if (sawFp) break;
        }
        if (!sawFp) {
            const auto stErr = vm.status();
            std::cerr << "Part P sawFp=false insns=" << stErr.instructionsExecuted
                      << " pc=0x" << std::hex << stErr.guestPc << std::dec
                      << " halt=" << stErr.haltReason << "\n";
        }
        assert(sawFp);
        vm.stop();
        std::cout << "Part P Scalar FP (FCMP/FCMPE #0.0 & reg, NaN->0011, FCCMP/E, FCSEL D/S/H, FMAX/FMIN/FMAXNM/FMINNM, FABS/FNEG, FRINT*, FCVT Hd,Dn, FMADD/FMSUB/FNMADD/FNMSUB) OK\n";
    }

    // Helper lambdas shared across Parts Q, R, S
    auto emitMov64H = [](std::vector<uint32_t>& out, uint32_t rd, uint64_t val) {
        out.push_back(0xD2800000U | ((val & 0xFFFFU) << 5) | rd);
        out.push_back(0xF2A00000U | (((val >> 16) & 0xFFFFU) << 5) | rd);
        out.push_back(0xF2C00000U | (((val >> 32) & 0xFFFFU) << 5) | rd);
        out.push_back(0xF2E00000U | (((val >> 48) & 0xFFFFU) << 5) | rd);
    };
    auto emitBH = [](size_t fromIdx, size_t toIdx) {
        const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
        return 0x14000000U | (static_cast<uint32_t>(disp) & 0x03FFFFFFU);
    };
    auto emitBccH = [](size_t fromIdx, size_t toIdx, uint32_t cond) {
        const int32_t disp = static_cast<int32_t>(toIdx) - static_cast<int32_t>(fromIdx);
        return 0x54000000U | ((static_cast<uint32_t>(disp) & 0x7FFFFU) << 5) | (cond & 0xFU);
    };
    auto emitLdrWH = [](uint32_t rt, uint32_t rn, uint32_t byteOff) {
        return 0xB9400000U | (((byteOff / 4U) & 0xFFFU) << 10) | (rn << 5) | rt;
    };
    auto emitStrWH = [](uint32_t rt, uint32_t rn, uint32_t byteOff) {
        return 0xB9000000U | (((byteOff / 4U) & 0xFFFU) << 10) | (rn << 5) | rt;
    };
    auto emitStrHH = [](uint32_t rt, uint32_t rn, uint32_t byteOff) {
        return 0x79000000U | (((byteOff / 2U) & 0xFFFU) << 10) | (rn << 5) | rt;
    };
    auto emitLdrXH = [](uint32_t rt, uint32_t rn, uint32_t byteOff) {
        return 0xF9400000U | (((byteOff / 8U) & 0xFFFU) << 10) | (rn << 5) | rt;
    };
    auto emitStrXH = [](uint32_t rt, uint32_t rn, uint32_t byteOff) {
        return 0xF9000000U | (((byteOff / 8U) & 0xFFFU) << 10) | (rn << 5) | rt;
    };

    // Part Q: AppleEmbeddedPCIE (/arm-io/apcie, pci-bridge0, s3e NVMe 1.2) + AppleDART 16KB + ios11_rootfs.img CoW + MSI->AIC IRQ 90
    {
        // 1) Create 64 KiB (128 x 512B sectors) synthetic ios11_rootfs.img with GPT + HFS+ + sentinel LBA 3
        const fs::path rootfsPath = tempRoot / "ios11_rootfs.img";
        std::vector<uint8_t> diskImg(64U * 1024U, 0U);
        const char gptSig[8] = {'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T'};
        std::memcpy(diskImg.data() + 512U, gptSig, 8U);
        diskImg[1024U + 0U] = 'H';
        diskImg[1024U + 1U] = '+';
        const uint32_t hfsTag = 0x42443231U;
        std::memcpy(diskImg.data() + 1024U + 4U, &hfsTag, 4U);
        const uint64_t lba3Orig = 0xCAFEBABE11223344ULL;
        std::memcpy(diskImg.data() + 1536U, &lba3Orig, 8U);
        {
            std::ofstream dOut(rootfsPath, std::ios::binary | std::ios::trunc);
            dOut.write(reinterpret_cast<const char*>(diskImg.data()), static_cast<std::streamsize>(diskImg.size()));
        }

        // 2) Construct DT with aic, dart-apcie, and apcie -> pci-bridge0 -> s3e
        std::vector<uint8_t> apcieRegProp;
        appendLe64(apcieRegProp, 0x610000000ULL);
        appendLe64(apcieRegProp, 0x01000000ULL);
        appendLe64(apcieRegProp, 0x611000000ULL);
        appendLe64(apcieRegProp, 0x00004000ULL);

        // 28-byte IEEE1275 PCIe ranges: flags=0x02000000, pci=0x0000000080000000, cpu=0x600000000, size=0x10000000
        std::vector<uint8_t> apcieRangesProp;
        appendLe32(apcieRangesProp, 0x02000000U);
        appendLe32(apcieRangesProp, 0x00000000U);
        appendLe32(apcieRangesProp, 0x80000000U);
        appendLe64(apcieRangesProp, 0x600000000ULL);
        appendLe64(apcieRangesProp, 0x10000000ULL);

        std::vector<uint8_t> apcieIrqs;
        appendLe32(apcieIrqs, 90U);
        appendLe32(apcieIrqs, 91U);
        appendLe32(apcieIrqs, 92U);
        appendLe32(apcieIrqs, 93U);

        DtNode s3eNode;
        s3eNode.props = {
            {"name", makeBytes("s3e")},
            {"compatible", makeBytes("pci106b,2003\0nvme")},
            {"class-code", makeU32(0x010802U)},
        };
        std::vector<uint8_t> bridgeRegProp;
        appendLe32(bridgeRegProp, 0U);
        appendLe32(bridgeRegProp, 0U);
        appendLe32(bridgeRegProp, 0U);
        appendLe32(bridgeRegProp, 0U);
        DtNode bridge0Node;
        bridge0Node.props = {
            {"name", makeBytes("pci-bridge0")},
            {"reg", bridgeRegProp},
            {"msi-vector-offset", makeU32(0U)},
            {"msi-vectors", makeU32(8U)},
            {"interrupts", makeU32(90U)},
        };
        bridge0Node.children = {s3eNode};

        DtNode apcieNode;
        apcieNode.props = {
            {"name", makeBytes("apcie")},
            {"compatible", makeBytes("apcie,t8010")},
            {"reg", apcieRegProp},
            {"ranges", apcieRangesProp},
            {"interrupts", apcieIrqs},
        };
        apcieNode.children = {bridge0Node};

        DtNode dartApcieNode;
        dartApcieNode.props = {
            {"name", makeBytes("dart-apcie")},
            {"compatible", makeBytes("dart,t8010")},
            {"reg", makeU64Pair(0x11000000ULL, 0x4000ULL)},
        };

        DtNode aicNodeQ;
        aicNodeQ.props = {
            {"name", makeBytes("aic")},
            {"compatible", makeBytes("aic,t8010")},
            {"reg", makeU64Pair(0x0E100000ULL, 0x8000ULL)},
        };

        DtNode armIoQ;
        armIoQ.props = {
            {"name", makeBytes("arm-io")},
            {"ranges", makeRangesEntry(0ULL, 0x200000000ULL, 0x20000000ULL)},
        };
        armIoQ.children = {aicNodeQ, dartApcieNode, apcieNode};

        DtNode rootQ;
        rootQ.props = root.props;
        rootQ.children = {cpus, chosen, armIoQ};

        std::vector<uint8_t> dtBlobQ;
        serializeDt(rootQ, dtBlobQ);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobQ.data()), static_cast<std::streamsize>(dtBlobQ.size()));
        }

        // Verify DT loader extracted apcie, bridge0->s3e, and dart-apcie cleanly
        const LoadedXnuImage imgQ = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgQ.ok);
        assert(imgQ.hasApcieNode);
        assert(imgQ.apcieEcamBase == 0x610000000ULL);
        assert(imgQ.apcieEcamSize == 0x01000000ULL);
        assert(imgQ.apcieCtrlRegions.size() == 1U);
        assert(imgQ.apcieRanges.size() == 1U);
        assert(imgQ.apcieRanges[0].pciBase == 0x80000000ULL);
        assert(imgQ.apcieRanges[0].cpuBase == 0x600000000ULL);
        assert(imgQ.apcieBridges.size() == 1U);
        assert(imgQ.apcieBridges[0].endpointVendorId == 0x106BU);
        assert(imgQ.apcieBridges[0].endpointDeviceId == 0x2003U);
        assert(imgQ.apcieBridges[0].endpointClassCode == 0x010802U);
        assert(imgQ.dartDevices.size() == 1U);

        // 3) ARM64 test kernel driving PCIe ECAM + BAR0 + DART + NVMe Admin/IO + MSI->AIC IRQ 90
        std::vector<uint32_t> code;
        std::vector<size_t> failSites;
        auto expectEq32 = [&](uint32_t expected) {
            emitMov64H(code, 1U, expected);
            code.push_back(0x6B01001FU); // CMP W0, W1
            failSites.push_back(code.size());
            code.push_back(0U);
        };
        auto expectEq64 = [&](uint64_t expected) {
            emitMov64H(code, 1U, expected);
            code.push_back(0xEB01001FU); // CMP X0, X1
            failSites.push_back(code.size());
            code.push_back(0U);
        };

        // Install VBAR_EL1 = 0x805009000 (aligned 4 KiB, word index 1024)
        emitMov64H(code, 0U, 0x805009000ULL);
        code.push_back(0xD518C000U); // MSR VBAR_EL1, X0
        code.push_back(0xD5033FDFU); // ISB

        emitMov64H(code, 19U, 0x20A0C0020ULL); // UART0
        emitMov64H(code, 20U, 0x611000000ULL); // APCIE ctrl
        emitMov64H(code, 21U, 0x610000000ULL); // APCIE ECAM
        emitMov64H(code, 22U, 0x600000000ULL); // NVMe BAR0 CPU base
        emitMov64H(code, 23U, 0x20E100000ULL); // AIC base (/arm-io/aic @ 0x20E100000)
        code.push_back(0xD2800018U);           // MOV X24, #0 (IRQ90 count)

        // Check APCIE link status registers
        code.push_back(emitLdrWH(0U, 20U, 0x0208U));
        code.push_back(0x12000000U); // AND W0, W0, #1
        expectEq32(1U);
        code.push_back(emitLdrWH(0U, 20U, 0x0084U));
        code.push_back(0x12000400U); // AND W0, W0, #0x11 -> wait: #0x11 isn't bitmaskable? Let's use MOV + AND!
        code.pop_back();
        emitMov64H(code, 1U, 0x11U);
        code.push_back(0x0A010000U); // AND W0, W0, W1
        expectEq32(0x11U);

        // ECAM Bus 0 Dev 0 Bridge ID & Class
        code.push_back(emitLdrWH(0U, 21U, 0x000U));
        expectEq32(0x1003106BU);
        emitMov64H(code, 2U, 0x00010100ULL); // Pri=0, Sec=1, Sub=1
        code.push_back(emitStrWH(2U, 21U, 0x018U));
        emitMov64H(code, 2U, 0x81008000ULL); // MemBase/Limit
        code.push_back(emitStrWH(2U, 21U, 0x020U));
        emitMov64H(code, 2U, 0x0006ULL);
        code.push_back(emitStrWH(2U, 21U, 0x004U));

        // ECAM Bus 1 Dev 0 Endpoint (offset 0x100000)
        emitMov64H(code, 25U, 0x610100000ULL);
        code.push_back(emitLdrWH(0U, 25U, 0x000U));
        expectEq32(0x2003106BU);
        code.push_back(emitLdrWH(0U, 25U, 0x008U));
        code.push_back(0x53087C00U); // LSR W0, W0, #8
        expectEq32(0x010802U);

        // Size & assign BAR0 -> 0x80000000 (maps to 0x600000000) + enable MSI (Cap @ 0x50)
        code.push_back(0x12800002U); // MOVN W2, #0 (0xFFFFFFFF)
        code.push_back(emitStrWH(2U, 25U, 0x010U));
        code.push_back(emitLdrWH(0U, 25U, 0x010U));
        expectEq32(0xFFFF0004U);
        emitMov64H(code, 2U, 0x80000000ULL);
        code.push_back(emitStrWH(2U, 25U, 0x010U));
        code.push_back(emitStrWH(31U, 25U, 0x014U));
        emitMov64H(code, 2U, 0x0006ULL); // MemEn | BME
        code.push_back(emitStrWH(2U, 25U, 0x004U));
        emitMov64H(code, 2U, 0x11000100ULL); // MSI Addr Lo
        code.push_back(emitStrWH(2U, 25U, 0x054U));
        emitMov64H(code, 2U, 0x6ULL);        // MSI Addr Hi
        code.push_back(emitStrWH(2U, 25U, 0x058U));
        code.push_back(emitStrWH(31U, 25U, 0x05CU)); // MSI Data = 0
        emitMov64H(code, 2U, 0x0001ULL);
        code.push_back(emitStrHH(2U, 25U, 0x052U)); // Enable MSI (16-bit write)

        // Check NVMe BAR0 VS (0x0008) == 0x00010200
        code.push_back(emitLdrWH(0U, 22U, 0x0008U));
        expectEq32(0x00010200U);

        // Configure AppleDART @ 0x211000000 with 16KB page table:
        // L1=0x806000000, L2=0x806010000, IOVA 0x4000 -> PA 0x806024000, IOVA 0x8000 -> PA 0x806028000
        emitMov64H(code, 2U, 0x806000000ULL); // L1
        emitMov64H(code, 3U, 0x806010003ULL); // L1[0] valid L2
        code.push_back(emitStrXH(3U, 2U, 0U));
        emitMov64H(code, 2U, 0x806010000ULL); // L2
        emitMov64H(code, 3U, 0x806024003ULL); // IOVA 0x4000
        code.push_back(emitStrXH(3U, 2U, 8U));
        emitMov64H(code, 3U, 0x806028003ULL); // IOVA 0x8000
        code.push_back(emitStrXH(3U, 2U, 16U));
        emitMov64H(code, 4U, 0x211000000ULL); // dart-apcie MMIO
        emitMov64H(code, 3U, 0x80806000ULL);  // (0x806000000 >> 12) | 0x80000000
        code.push_back(emitStrWH(3U, 4U, 0x0200U));

        // Bring up NVMe Admin Queue: ASQ=0x806030000, ACQ=0x806034000, AQA=0x000F000F, CC=0x00460101 (MPS=2: 16KB)
        emitMov64H(code, 2U, 0x000F000FULL);
        code.push_back(emitStrWH(2U, 22U, 0x0024U));
        emitMov64H(code, 2U, 0x806030000ULL);
        code.push_back(emitStrXH(2U, 22U, 0x0028U));
        emitMov64H(code, 2U, 0x806034000ULL);
        code.push_back(emitStrXH(2U, 22U, 0x0030U));
        emitMov64H(code, 2U, 0x00460101ULL);
        code.push_back(emitStrWH(2U, 22U, 0x0014U));
        code.push_back(emitLdrWH(0U, 22U, 0x001CU)); // CSTS
        code.push_back(0x12000000U); // AND W0, W0, #1
        expectEq32(1U);

        // Helper to emit a 64B Admin SQE at slot S (PA = 0x806030000 + S*64)
        auto writeSqe = [&](uint64_t sqBasePa, uint32_t slot, uint32_t cdw0, uint32_t nsid,
                            uint64_t prp1, uint64_t prp2, uint32_t cdw10, uint32_t cdw11, uint32_t cdw12) {
            emitMov64H(code, 2U, sqBasePa + static_cast<uint64_t>(slot) * 64ULL);
            emitMov64H(code, 3U, cdw0);
            code.push_back(emitStrWH(3U, 2U, 0U));
            emitMov64H(code, 3U, nsid);
            code.push_back(emitStrWH(3U, 2U, 4U));
            emitMov64H(code, 3U, prp1);
            code.push_back(emitStrXH(3U, 2U, 24U));
            emitMov64H(code, 3U, prp2);
            code.push_back(emitStrXH(3U, 2U, 32U));
            emitMov64H(code, 3U, cdw10);
            code.push_back(emitStrWH(3U, 2U, 40U));
            emitMov64H(code, 3U, cdw11);
            code.push_back(emitStrWH(3U, 2U, 44U));
            emitMov64H(code, 3U, cdw12);
            code.push_back(emitStrWH(3U, 2U, 48U));
        };

        // SQ0[0]: Identify Controller (op=0x06, cid=1, prp1=0x806020000, cdw10=1)
        writeSqe(0x806030000ULL, 0U, 0x00010006U, 0U, 0x806020000ULL, 0ULL, 1U, 0U, 0U);
        emitMov64H(code, 2U, 1ULL);
        code.push_back(emitStrWH(2U, 22U, 0x1000U)); // Ring SQ0 tail=1
        // Verify NN == 1 @ 0x806020000 + 516
        emitMov64H(code, 2U, 0x806020000ULL);
        code.push_back(emitLdrWH(0U, 2U, 516U));
        expectEq32(1U);

        // SQ0[1]: Identify Namespace (op=0x06, nsid=1, cid=2, prp1=0x806020000, cdw10=0)
        writeSqe(0x806030000ULL, 1U, 0x00020006U, 1U, 0x806020000ULL, 0ULL, 0U, 0U, 0U);
        emitMov64H(code, 2U, 2ULL);
        code.push_back(emitStrWH(2U, 22U, 0x1000U)); // Ring SQ0 tail=2
        emitMov64H(code, 2U, 0x806020000ULL);
        code.push_back(emitLdrXH(0U, 2U, 0U)); // NSZE == 128 sectors
        expectEq64(128ULL);

        // SQ0[2]: Create I/O CQ (op=0x05, qid=1, size=15, prp1=0x806038000, IEN=1|PC=1=0x3, IV=0)
        writeSqe(0x806030000ULL, 2U, 0x00030005U, 0U, 0x806038000ULL, 0ULL, (15U << 16) | 1U, 0x3U, 0U);
        // SQ0[3]: Create I/O SQ (op=0x01, qid=1, size=15, prp1=0x80603C000, cqid=1, PC=1)
        writeSqe(0x806030000ULL, 3U, 0x00040001U, 0U, 0x80603C000ULL, 0ULL, (15U << 16) | 1U, (1U << 16) | 1U, 0U);
        emitMov64H(code, 2U, 4ULL);
        code.push_back(emitStrWH(2U, 22U, 0x1000U)); // Ring SQ0 tail=4
        // Consume CQ0 heads (4)
        code.push_back(emitStrWH(2U, 22U, 0x1004U));

        // Unmask AIC IRQ 90 (bank 2 = 0x4188, bit 26 = 0x04000000) and enable IRQs before I/O Read
        emitMov64H(code, 2U, 0x20E104000ULL);
        emitMov64H(code, 3U, 0x04000000ULL);
        code.push_back(emitStrWH(3U, 2U, 0x0188U));
        code.push_back(0xD50342FFU); // MSR DAIFClr, #2

        // SQ1[0]: NVMe Read LBA 1..2 (slba=1, nlb_minus_1=1 -> 1024B) into DART IOVA 0x4000!
        code.push_back(0xD2800018U); // Reset X24 = 0 before IO doorbell
        writeSqe(0x80603C000ULL, 0U, 0x00050002U, 1U, 0x4000ULL, 0ULL, 1U, 0U, 1U);
        emitMov64H(code, 2U, 1ULL);
        code.push_back(emitStrWH(2U, 22U, 0x1008U)); // Ring SQ1 tail=1

        // Wait until AIC IRQ 90 fires (X24 >= 1)
        const size_t waitQIrq = code.size();
        code.push_back(0xF100071FU); // CMP X24, #1
        code.push_back(emitBccH(code.size(), waitQIrq + 4U, 2U)); // B.CS past WFI + B
        code.push_back(0xD503207FU); // WFI
        code.push_back(emitBH(code.size(), waitQIrq));

        // Verify data DMA'd via DART IOVA 0x4000 -> PA 0x806024000 matches GPT + HFS+!
        emitMov64H(code, 2U, 0x806024000ULL);
        code.push_back(emitLdrXH(0U, 2U, 0U));
        expectEq64(0x5452415020494645ULL); // "EFI PART"
        code.push_back(emitLdrWH(0U, 2U, 516U));
        expectEq32(0x42443231U);

        // NVMe CoW Write LBA 3 from DART IOVA 0x8000 (PA 0x806028000), then Read LBA 3 back via PA 0x806024000
        emitMov64H(code, 2U, 0x806028000ULL);
        emitMov64H(code, 3U, 0xDEADBEEF12345678ULL);
        code.push_back(emitStrXH(3U, 2U, 0U));
        writeSqe(0x80603C000ULL, 1U, 0x00060001U, 1U, 0x8000ULL, 0ULL, 3U, 0U, 0U);
        emitMov64H(code, 2U, 2ULL);
        code.push_back(emitStrWH(2U, 22U, 0x1008U)); // Ring SQ1 tail=2
        writeSqe(0x80603C000ULL, 2U, 0x00070002U, 1U, 0x4000ULL, 0ULL, 3U, 0U, 0U);
        emitMov64H(code, 2U, 3ULL);
        code.push_back(emitStrWH(2U, 22U, 0x1008U)); // Ring SQ1 tail=3
        code.push_back(emitStrWH(2U, 22U, 0x100CU)); // Update CQ1 head=3

        emitMov64H(code, 2U, 0x806024000ULL);
        code.push_back(emitLdrXH(0U, 2U, 0U));
        expectEq64(0xDEADBEEF12345678ULL);

        // Print "Q0\n"
        code.push_back(0xD2800A2AU); // 'Q'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280060AU); // '0'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU); // '\n'
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t qOkWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), qOkWfi));

        assert(code.size() <= 1024U);
        while (code.size() < 1024U) code.push_back(0xD503201FU);
        constexpr size_t kQVbarIdx = 1024U;
        constexpr size_t kQIrqIdx = 1280U;
        for (size_t i = 0; i < 256U; ++i) code.push_back(0xD503201FU);
        assert(code.size() == kQIrqIdx);

        // IRQ handler: read AIC_IACK (0x2004) into X26, verify 0x1005A (IRQ 90) via X27, increment X24, ERET
        code.push_back(emitLdrWH(26U, 23U, 0x2004U));
        emitMov64H(code, 27U, 0x0001005AULL);
        code.push_back(0x6B1B035FU); // CMP W26, W27
        failSites.push_back(code.size());
        code.push_back(0U);
        code.push_back(0x91000718U); // ADD X24, X24, #1
        code.push_back(0xD69F03E0U); // ERET

        const size_t qFailIdx = code.size();
        for (size_t site : failSites) {
            code[site] = emitBccH(site, qFailIdx, 1U); // B.NE fail
        }
        code.push_back(0xD28008CAU); // 'F'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU);
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t qFailWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), qFailWfi));

        for (size_t offWords = 0; offWords < 256U; offWords += 32U) {
            const size_t slotIdx = kQVbarIdx + offWords;
            const bool isIrqSlot = (offWords == (0x080U / 4U)) || (offWords == (0x280U / 4U));
            code[slotIdx] = emitBH(slotIdx, isIrqSlot ? kQIrqIdx : qFailIdx);
        }

        const auto qMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(qMachO.data()), static_cast<std::streamsize>(qMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawQ0 = false;
        for (int i = 0; i < 120; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] F")) {
                    std::cerr << "ARM64 Part Q PCIe/NVMe/DART/CoW hit FAIL branch: " << l << "\n";
                    return 1;
                }
                if (endsWith(l, "] Q0")) {
                    sawQ0 = true;
                    break;
                }
            }
            if (sawQ0) break;
        }
        if (!sawQ0) {
            const auto stErr = vm.status();
            std::cerr << "Part Q sawQ0=false insns=" << stErr.instructionsExecuted
                      << " pc=0x" << std::hex << stErr.guestPc << std::dec
                      << " halt=" << stErr.haltReason << "\n";
        }
        assert(sawQ0);
        vm.stop();

        // Confirm ios11_rootfs.img on disk remained read-only untouched at LBA 3
        {
            std::ifstream dIn(rootfsPath, std::ios::binary);
            dIn.seekg(1536, std::ios::beg);
            uint64_t diskLba3 = 0ULL;
            dIn.read(reinterpret_cast<char*>(&diskLba3), 8);
            assert(diskLba3 == lba3Orig);
        }
        fs::remove(rootfsPath, ec);
        std::cout << "Part Q AppleEmbeddedPCIE (ECAM + 64-bit BAR0 + MSI->AIC + NVMe 1.2 + AppleDART 16KB + ios11_rootfs CoW) OK\n";
    }

    // Part R: IOMobileFramebuffer (disp0 dynamic VRAM PA + stride + BGRA->RGBA swizzle + 60Hz VBL IRQ)
    {
        DtNode aicNodeR;
        aicNodeR.props = {
            {"name", makeBytes("aic")},
            {"compatible", makeBytes("aic,t8010")},
            {"reg", makeU64Pair(0x0E100000ULL, 0x8000ULL)},
        };
        DtNode disp0NodeR;
        disp0NodeR.props = {
            {"name", makeBytes("disp0")},
            {"compatible", makeBytes("disp0,t8010")},
            {"reg", makeU64Pair(0x07000000ULL, 0x4000ULL)},
            {"interrupts", makeU32(45U)},
            {"width", makeU32(750U)},
            {"height", makeU32(1334U)},
        };
        DtNode armIoR;
        armIoR.props = {
            {"name", makeBytes("arm-io")},
            {"ranges", makeRangesEntry(0ULL, 0x200000000ULL, 0x20000000ULL)},
        };
        armIoR.children = {aicNodeR, disp0NodeR};

        DtNode rootR;
        rootR.props = root.props;
        rootR.children = {cpus, chosen, armIoR};
        std::vector<uint8_t> dtBlobR;
        serializeDt(rootR, dtBlobR);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobR.data()), static_cast<std::streamsize>(dtBlobR.size()));
        }

        std::vector<uint32_t> code;
        std::vector<size_t> failSites;

        emitMov64H(code, 0U, 0x805008800ULL);
        code.push_back(0xD518C000U); // MSR VBAR_EL1, X0
        code.push_back(0xD5033FDFU); // ISB

        emitMov64H(code, 19U, 0x20A0C0020ULL); // UART0
        emitMov64H(code, 20U, 0x207000000ULL); // disp0 MMIO
        emitMov64H(code, 21U, 0x810000000ULL); // Dynamic guest VRAM PA
        emitMov64H(code, 23U, 0x20E100000ULL); // AIC base (/arm-io/aic @ 0x20E100000)
        code.push_back(0xD2800018U);           // MOV X24, #0 (VBL count)

        // Program disp0 stride=3072 (0xC00) and surface PA=0x810000000 FIRST
        emitMov64H(code, 2U, 3072ULL);
        code.push_back(emitStrWH(2U, 20U, 0x0100U));
        code.push_back(emitStrXH(21U, 20U, 0x0200U));

        // Write BGRA pixel (0,0) = (B=0xAA, G=0x55, R=0x11, X=0x00) -> LE 0x001155AA
        emitMov64H(code, 2U, 0x001155AAULL);
        code.push_back(emitStrWH(2U, 21U, 0U));
        // Write BGRA pixel (x=2, y=1) at offset 1*3072 + 2*4 = 3080 -> (B=0x10, G=0x20, R=0x30, X=0x00)
        emitMov64H(code, 2U, 0x00302010ULL);
        code.push_back(emitStrWH(2U, 21U, 3080U));

        // Unmask AIC IRQ 45 (bank 1 = 0x4184, bit 13 = 0x2000) & wait for VBL IRQ
        emitMov64H(code, 2U, 0x20E104000ULL);
        emitMov64H(code, 3U, 0x2000ULL);
        code.push_back(emitStrWH(3U, 2U, 0x0184U));
        code.push_back(0xD50342FFU); // MSR DAIFClr, #2

        const size_t waitR = code.size();
        code.push_back(0xF100071FU); // CMP X24, #1
        code.push_back(emitBccH(code.size(), waitR + 4U, 2U)); // B.CS past WFI + B
        code.push_back(0xD503207FU); // WFI
        code.push_back(emitBH(code.size(), waitR));

        // Print "R0\n"
        code.push_back(0xD2800A4AU); // 'R'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280060AU); // '0'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU); // '\n'
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t rOkWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), rOkWfi));

        while (code.size() < 512U) code.push_back(0xD503201FU);
        constexpr size_t kRVbarIdx = 512U;
        constexpr size_t kRIrqIdx = 768U;
        for (size_t i = 0; i < 256U; ++i) code.push_back(0xD503201FU);
        assert(code.size() == kRIrqIdx);

        code.push_back(emitLdrWH(26U, 23U, 0x2004U)); // AIC_IACK
        emitMov64H(code, 27U, 0x0001002DULL);         // IRQ 45
        code.push_back(0x6B1B035FU);                  // CMP W26, W27
        failSites.push_back(code.size());
        code.push_back(0U);
        code.push_back(emitStrWH(31U, 20U, 0x0210U)); // Ack disp0 VBL
        code.push_back(0x91000718U);                  // ADD X24, X24, #1
        code.push_back(0xD69F03E0U);                  // ERET

        const size_t rFailIdx = code.size();
        for (size_t site : failSites) {
            code[site] = emitBccH(site, rFailIdx, 1U);
        }
        code.push_back(0xD28008CAU); // 'F'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU);
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t rFailWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), rFailWfi));

        for (size_t offWords = 0; offWords < 256U; offWords += 32U) {
            const size_t slotIdx = kRVbarIdx + offWords;
            const bool isIrqSlot = (offWords == (0x080U / 4U)) || (offWords == (0x280U / 4U));
            code[slotIdx] = emitBH(slotIdx, isIrqSlot ? kRIrqIdx : rFailIdx);
        }

        const auto rMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(rMachO.data()), static_cast<std::streamsize>(rMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawR0 = false;
        for (int i = 0; i < 120; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] F")) {
                    std::cerr << "ARM64 Part R disp0 hit FAIL branch: " << l << "\n";
                    return 1;
                }
                if (endsWith(l, "] R0")) {
                    sawR0 = true;
                    break;
                }
            }
            if (sawR0) break;
        }
        assert(sawR0);
        std::vector<uint8_t> rgba;
        assert(vm.copyGuestFramebuffer(rgba));
        assert(rgba.size() == static_cast<size_t>(kGuestFbWidth) * static_cast<size_t>(kGuestFbHeight) * 4U);
        // Pixel (0,0): BGRA(AA,55,11,00) -> RGBA(11,55,AA,FF)
        assert(rgba[0] == 0x11U && rgba[1] == 0x55U && rgba[2] == 0xAAU && rgba[3] == 0xFFU);
        // Pixel (2,1): row 1 col 2 at packed RGBA offset (1*750 + 2)*4 = 3008 -> RGBA(30,20,10,FF)
        const size_t packedOff = (1U * kGuestFbWidth + 2U) * 4U;
        assert(rgba[packedOff + 0U] == 0x30U && rgba[packedOff + 1U] == 0x20U &&
               rgba[packedOff + 2U] == 0x10U && rgba[packedOff + 3U] == 0xFFU);
        assert(vm.status().guestOwnsFramebuffer);
        vm.stop();
        std::cout << "Part R IOMobileFramebuffer (disp0 dynamic VRAM PA + stride 3072 + BGRA->RGBA + VBL IRQ 45) OK\n";
    }

    // Part S: AppleT700XTempSensor MMIO (priority over PMGR stub + enabled/valid + ~32C nominal ADC)
    {
        DtNode tempNodeS;
        tempNodeS.props = {
            {"name", makeBytes("temp-sensor0")},
            {"compatible", makeBytes("temp-sensor,t700x")},
            {"reg", makeU64Pair(0x0E080000ULL, 0x1000ULL)}, // Inside PMGR window 0x20E020000..0x20E0FFFFF
        };
        DtNode armIoS;
        armIoS.props = {
            {"name", makeBytes("arm-io")},
            {"ranges", makeRangesEntry(0ULL, 0x200000000ULL, 0x20000000ULL)},
        };
        armIoS.children = {tempNodeS};
        DtNode rootS;
        rootS.props = root.props;
        rootS.children = {cpus, chosen, armIoS};

        std::vector<uint8_t> dtBlobS;
        serializeDt(rootS, dtBlobS);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobS.data()), static_cast<std::streamsize>(dtBlobS.size()));
        }

        std::vector<uint32_t> code;
        std::vector<size_t> failSites;
        emitMov64H(code, 19U, 0x20A0C0020ULL);
        emitMov64H(code, 20U, 0x20E080000ULL);
        code.push_back(emitStrWH(31U, 20U, 0x0000U)); // Write 0 (should still report active+valid)
        emitMov64H(code, 2U, 0x40000000ULL);
        code.push_back(emitStrWH(2U, 20U, 0x0010U));  // Write fault/busy bit (must clear bit 30)

        for (uint32_t off : {0x0000U, 0x0010U}) {
            code.push_back(emitLdrWH(0U, 20U, off));
            emitMov64H(code, 1U, 0xC0010FFFULL);
            code.push_back(0x0A010000U); // AND W0, W0, W1
            emitMov64H(code, 1U, 0x80010201ULL);
            code.push_back(0x6B01001FU); // CMP W0, W1
            failSites.push_back(code.size());
            code.push_back(0U);
        }

        code.push_back(0xD2800A6AU); // 'S'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280060AU); // '0'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU); // '\n'
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t sOkWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), sOkWfi));

        const size_t sFailIdx = code.size();
        for (size_t site : failSites) {
            code[site] = emitBccH(site, sFailIdx, 1U);
        }
        code.push_back(0xD28008CAU); // 'F'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU);
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t sFailWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), sFailWfi));

        const auto sMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(sMachO.data()), static_cast<std::streamsize>(sMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawS0 = false;
        for (int i = 0; i < 60; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] F")) {
                    std::cerr << "ARM64 Part S TempSensor hit FAIL branch: " << l << "\n";
                    return 1;
                }
                if (endsWith(l, "] S0")) {
                    sawS0 = true;
                    break;
                }
            }
            if (sawS0) break;
        }
        assert(sawS0);
        vm.stop();
        std::cout << "Part S AppleT700XTempSensor MMIO (PMGR override + enabled/valid + ~32C nominal ADC) OK\n";
    }

    // Part T: Strict Rust VFS mock + RootFS multi-name/subfolder discovery + UDIF koly DMG rejection + 4K GPT + apcie ranges
    {
        char escBuf[256]{};
        assert(sandbox_resolve_path("/../ios11_rootfs.img", escBuf, sizeof(escBuf)) == -6);

        // 1) UDIF "koly" DMG at ios11_rootfs.img alone must be rejected (diskBytes=0), never mounted as raw NVMe
        const fs::path dmgPath = tempRoot / "ios11_rootfs.img";
        {
            std::vector<uint8_t> dmg(8192U, 0U);
            std::memcpy(dmg.data() + dmg.size() - 512U, "koly", 4U);
            std::ofstream dOut(dmgPath, std::ios::binary | std::ios::trunc);
            dOut.write(reinterpret_cast<const char*>(dmg.data()), static_cast<std::streamsize>(dmg.size()));
        }
        const auto inspDmg = inspectIosSandboxArtifacts(tempRoot.string());
        assert(inspDmg.rootfsPresent);
        assert(!inspDmg.rootfsRawReady);
        assert(inspDmg.rootfsFile == "ios11_rootfs.img");
        assert(inspDmg.rootfsFormat == "udif-koly-dmg");
        assert(!inspDmg.readyToBoot);

        // Write DT without apcie ranges (to test empty-ranges fallback + multi-layout parseApcieRangesProp)
        DtNode s3eT;
        s3eT.props = {{"name", makeBytes("s3e")}, {"compatible", makeBytes("pci106b,2003\0nvme")}, {"class-code", makeU32(0x010802U)}};
        DtNode bridge0T;
        bridge0T.props = {{"name", makeBytes("pci-bridge0")}, {"reg", std::vector<uint8_t>(16U, 0U)}};
        bridge0T.children = {s3eT};
        DtNode apcieEmptyRanges;
        apcieEmptyRanges.props = {
            {"name", makeBytes("apcie")},
            {"compatible", makeBytes("apcie,t8010")},
            {"reg", makeU64Pair(0x610000000ULL, 0x01000000ULL)},
            {"interrupts", makeU32(90U)}
        };
        apcieEmptyRanges.children = {bridge0T};
        DtNode armIoT;
        armIoT.props = {{"name", makeBytes("arm-io")}, {"ranges", makeRangesEntry(0ULL, 0x200000000ULL, 0x20000000ULL)}};
        armIoT.children = {apcieEmptyRanges};
        DtNode rootT;
        rootT.props = root.props;
        rootT.children = {cpus, chosen, armIoT};
        std::vector<uint8_t> dtBlobT;
        serializeDt(rootT, dtBlobT);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobT.data()), static_cast<std::streamsize>(dtBlobT.size()));
        }

        // Minimal ARM64 kernel that prints "T0\n" and WFI
        std::vector<uint32_t> tCode;
        emitMov64H(tCode, 19U, 0x20A0C0020ULL);
        tCode.push_back(0xD2800A8AU); // 'T'
        tCode.push_back(emitStrWH(10U, 19U, 0U));
        tCode.push_back(0xD280060AU); // '0'
        tCode.push_back(emitStrWH(10U, 19U, 0U));
        tCode.push_back(0xD280014AU); // '\n'
        tCode.push_back(emitStrWH(10U, 19U, 0U));
        const size_t tWfi = tCode.size();
        tCode.push_back(0xD503207FU);
        tCode.push_back(emitBH(tCode.size(), tWfi));
        const auto tMachO = buildMiniArm64MachO(tCode);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(tMachO.data()), static_cast<std::streamsize>(tMachO.size()));
        }

        // Start VM with only UDIF DMG present -> must reject DMG & log diskBytes=0
        assert(vm.start(cfg));
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        vm.stop();
        {
            const auto logs = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            bool sawRejectedDmg = false;
            bool sawDiskZero = false;
            for (const auto& l : logs) {
                if (l.find("[D10AP_STORAGE] Rejected RootFS") != std::string::npos &&
                    l.find("udif-koly-dmg") != std::string::npos) {
                    sawRejectedDmg = true;
                }
                if (l.find("[D10AP_HW_INIT]") != std::string::npos &&
                    l.find("diskBytes=0 ") != std::string::npos) {
                    sawDiskZero = true;
                }
            }
            assert(sawRejectedDmg && sawDiskZero);
        }

        // 2) Add raw GPT rootfs.img inside firmware/ while UDIF DMG remains at ios11_rootfs.img:
        //    discovery must prefer valid raw firmware/rootfs.img and mount diskBytes=65536 lbaSize=512!
        const fs::path fwRootfs = tempRoot / "firmware" / "rootfs.img";
        {
            std::vector<uint8_t> raw512(64U * 1024U, 0U);
            std::memcpy(raw512.data() + 512U, "EFI PART", 8U);
            std::memcpy(raw512.data() + 1024U, "H+", 2U);
            std::ofstream rOut(fwRootfs, std::ios::binary | std::ios::trunc);
            rOut.write(reinterpret_cast<const char*>(raw512.data()), static_cast<std::streamsize>(raw512.size()));
        }
        const auto inspFw = inspectIosSandboxArtifacts(tempRoot.string());
        assert(inspFw.rootfsPresent && inspFw.rootfsRawReady);
        assert(inspFw.rootfsFile == "rootfs.img");
        assert(inspFw.rootfsFormat == "gpt-raw");
        assert(inspFw.rootfsBytes == 65536ULL);
        assert(inspFw.toJson().find("\"rootfsFile\":\"rootfs.img\"") != std::string::npos);

        assert(vm.start(cfg));
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        vm.stop();
        {
            const auto logs = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            bool sawAttached512 = false;
            bool sawDisk64K = false;
            for (const auto& l : logs) {
                if (l.find("[D10AP_STORAGE] RootFS attached:") != std::string::npos &&
                    l.find("rootfs.img") != std::string::npos &&
                    l.find("bytes=65536") != std::string::npos &&
                    l.find("lbaSize=512") != std::string::npos) {
                    sawAttached512 = true;
                }
                if (l.find("[D10AP_HW_INIT]") != std::string::npos &&
                    l.find("diskBytes=65536 lbaSize=512") != std::string::npos) {
                    sawDisk64K = true;
                }
            }
            assert(sawAttached512 && sawDisk64K);
        }

        // 3) Explicit rootfsPath pointing to 4K-GPT disk0.img -> diskBytes=131072 lbaSize=4096
        const fs::path disk04k = tempRoot / "rootfs" / "disk0.img";
        fs::create_directories(disk04k.parent_path(), ec);
        {
            std::vector<uint8_t> raw4k(128U * 1024U, 0U);
            std::memcpy(raw4k.data() + 4096U, "EFI PART", 8U);
            std::ofstream d4Out(disk04k, std::ios::binary | std::ios::trunc);
            d4Out.write(reinterpret_cast<const char*>(raw4k.data()), static_cast<std::streamsize>(raw4k.size()));
        }
        VmBootConfig cfg4k = cfg;
        cfg4k.rootfsPath = disk04k.string();
        assert(vm.start(cfg4k));
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        vm.stop();
        {
            const auto logs = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            bool saw4k = false;
            for (const auto& l : logs) {
                if (l.find("[D10AP_HW_INIT]") != std::string::npos &&
                    l.find("diskBytes=131072 lbaSize=4096") != std::string::npos) {
                    saw4k = true;
                }
            }
            assert(saw4k);
        }

        // 4) parseApcieRangesProp with padded zero/IO entries alongside valid MMIO range
        {
            std::vector<uint8_t> paddedRanges;
            // Entry 0: PCI IO space (0x01000000) -> skipped cleanly without discarding entry 1
            appendLe32(paddedRanges, 0x01000000U);
            appendLe32(paddedRanges, 0U);
            appendLe32(paddedRanges, 0x1000U);
            appendLe64(paddedRanges, 0ULL);
            appendLe64(paddedRanges, 0x1000ULL);
            // Entry 1: PCI 32-bit MMIO 0x80000000 -> CPU 0x600000000 (size 0x10000000)
            appendLe32(paddedRanges, 0x02000000U);
            appendLe32(paddedRanges, 0U);
            appendLe32(paddedRanges, 0x80000000U);
            appendLe64(paddedRanges, 0x600000000ULL);
            appendLe64(paddedRanges, 0x10000000ULL);
            apcieEmptyRanges.props.push_back({"ranges", paddedRanges});
            armIoT.children = {apcieEmptyRanges};
            rootT.children = {cpus, chosen, armIoT};
            std::vector<uint8_t> dtPadded;
            serializeDt(rootT, dtPadded);
            {
                std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
                dtOut.write(reinterpret_cast<const char*>(dtPadded.data()), static_cast<std::streamsize>(dtPadded.size()));
            }
            const LoadedXnuImage imgRanges = loadXnuKernelIntoGuestRam(
                tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
            assert(imgRanges.ok && imgRanges.hasApcieNode);
            assert(imgRanges.apcieRanges.size() == 1U);
            assert(imgRanges.apcieRanges[0].pciBase == 0x80000000ULL);
            assert(imgRanges.apcieRanges[0].cpuBase == 0x600000000ULL);
        }

        fs::remove(dmgPath, ec);
        fs::remove(fwRootfs, ec);
        fs::remove(disk04k, ec);
        std::cout << "Part T RootFS Multi-Name/Subfolder + 4K GPT + UDIF koly DMG Rejection + Strict VFS + apcie Ranges OK\n";
    }

    // Part U: DT priority over 0x20C/0x20D + T8010 DART 1-level L2 DMA + APCIE PORT_STATUS/PERST + EP PMCSR + 20B arm-io ranges
    {
        const fs::path rootfsPathU = tempRoot / "ios11_rootfs.img";
        {
            std::vector<uint8_t> diskU(64U * 1024U, 0U);
            const char gptSig[8] = {'E', 'F', 'I', ' ', 'P', 'A', 'R', 'T'};
            std::memcpy(diskU.data() + 512U, gptSig, 8U);
            diskU[1024U + 0U] = 'H';
            diskU[1024U + 1U] = '+';
            std::ofstream dOut(rootfsPathU, std::ios::binary | std::ios::trunc);
            dOut.write(reinterpret_cast<const char*>(diskU.data()), static_cast<std::streamsize>(diskU.size()));
        }

        // 20-byte /arm-io/ranges entry: (u64 child=0, u64 parent=0x200000000, u32 len=0x20000000)
        std::vector<uint8_t> ranges20B;
        appendLe64(ranges20B, 0ULL);
        appendLe64(ranges20B, 0x200000000ULL);
        appendLe32(ranges20B, 0x20000000U);

        std::vector<uint8_t> apcieRegPropU;
        appendLe64(apcieRegPropU, 0x610000000ULL);
        appendLe64(apcieRegPropU, 0x01000000ULL);
        appendLe64(apcieRegPropU, 0x611000000ULL);
        appendLe64(apcieRegPropU, 0x00004000ULL);

        std::vector<uint8_t> apcieRangesPropU;
        appendLe32(apcieRangesPropU, 0x02000000U);
        appendLe32(apcieRangesPropU, 0x00000000U);
        appendLe32(apcieRangesPropU, 0x80000000U);
        appendLe64(apcieRangesPropU, 0x600000000ULL);
        appendLe64(apcieRangesPropU, 0x10000000ULL);

        DtNode s3eU;
        s3eU.props = {
            {"name", makeBytes("s3e")},
            {"compatible", makeBytes("pci106b,2003\0nvme")},
            {"class-code", makeU32(0x010802U)},
        };
        std::vector<uint8_t> bridgeRegU(16U, 0U);
        DtNode bridge0U;
        bridge0U.props = {
            {"name", makeBytes("pci-bridge0")},
            {"reg", bridgeRegU},
        };
        bridge0U.children = {s3eU};

        DtNode apcieU;
        apcieU.props = {
            {"name", makeBytes("apcie")},
            {"compatible", makeBytes("apcie,t8010")},
            {"reg", apcieRegPropU},
            {"ranges", apcieRangesPropU},
            {"interrupts", makeU32(90U)},
        };
        apcieU.children = {bridge0U};

        // Place dart-apcie inside 0x20C000000 to verify DT priority beats kD10ApNvmeDiskBase!
        DtNode dartApcieU;
        dartApcieU.props = {
            {"name", makeBytes("dart-apcie")},
            {"compatible", makeBytes("dart,t8010")},
            {"reg", makeU64Pair(0x0C000000ULL, 0x4000ULL)},
        };

        DtNode aicU;
        aicU.props = {
            {"name", makeBytes("aic")},
            {"compatible", makeBytes("aic,t8010")},
            {"reg", makeU64Pair(0x0E100000ULL, 0x8000ULL)},
        };

        DtNode armIoU;
        armIoU.props = {
            {"name", makeBytes("arm-io")},
            {"ranges", ranges20B},
        };
        armIoU.children = {aicU, dartApcieU, apcieU};

        DtNode rootU;
        rootU.props = root.props;
        rootU.children = {cpus, chosen, armIoU};

        std::vector<uint8_t> dtBlobU;
        serializeDt(rootU, dtBlobU);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobU.data()), static_cast<std::streamsize>(dtBlobU.size()));
        }

        const LoadedXnuImage imgU = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgU.ok);
        assert(imgU.aicRegPhys == 0x20E100000ULL);
        assert(imgU.dartDevices.size() == 1U);
        assert(imgU.dartDevices[0].regions[0].physBase == 0x20C000000ULL);

        std::vector<uint32_t> code;
        std::vector<size_t> failSites;
        auto expectEq32 = [&](uint32_t expected) {
            emitMov64H(code, 1U, expected);
            code.push_back(0x6B01001FU); // CMP W0, W1
            failSites.push_back(code.size());
            code.push_back(0U);
        };
        auto expectEq64 = [&](uint64_t expected) {
            emitMov64H(code, 1U, expected);
            code.push_back(0xEB01001FU); // CMP X0, X1
            failSites.push_back(code.size());
            code.push_back(0U);
        };

        emitMov64H(code, 19U, 0x20A0C0020ULL); // UART0
        emitMov64H(code, 20U, 0x611000000ULL); // APCIE ctrl
        emitMov64H(code, 21U, 0x610000000ULL); // ECAM
        emitMov64H(code, 22U, 0x600000000ULL); // NVMe BAR0 CPU base
        emitMov64H(code, 23U, 0x20C000000ULL); // dart-apcie overriding 0x20C000000

        // 1) Check DART T8010 Params1/2, TLB_OP busy clear, DART_CONFIG preserve
        code.push_back(emitLdrWH(0U, 23U, 0x0000U));
        expectEq32(0x02010010U);
        code.push_back(emitLdrWH(0U, 23U, 0x0004U));
        expectEq32(0x00004001U);
        emitMov64H(code, 2U, 0x00100005ULL); // FLUSH_ALL (1<<20) | BUSY (1<<2) | OP (1<<0)
        code.push_back(emitStrWH(2U, 23U, 0x0010U));
        code.push_back(emitLdrWH(0U, 23U, 0x0010U));
        expectEq32(0U);
        emitMov64H(code, 2U, 0x00000001ULL); // DART_CONFIG enable bit 0 preserved
        code.push_back(emitStrWH(2U, 23U, 0x0080U));
        code.push_back(emitLdrWH(0U, 23U, 0x0080U));
        expectEq32(1U);

        // 2) Check APCIE PORT_STATUS (0x0804) == READY & repeated reads of 0x0814 PERST keep bit 0
        code.push_back(emitLdrWH(0U, 20U, 0x0804U));
        code.push_back(0x12000000U); // AND W0, W0, #1
        expectEq32(1U);
        emitMov64H(code, 2U, 1ULL);
        code.push_back(emitStrWH(2U, 20U, 0x0814U));
        for (int rep = 0; rep < 10; ++rep) {
            code.push_back(emitLdrWH(0U, 20U, 0x0814U));
        }
        expectEq32(1U);

        // 3) Bring up Bridge 0 -> Bus 1 -> Endpoint BAR0 + PMCSR
        emitMov64H(code, 2U, 0x00010100ULL);
        code.push_back(emitStrWH(2U, 21U, 0x018U));
        emitMov64H(code, 2U, 0x0006ULL);
        code.push_back(emitStrWH(2U, 21U, 0x004U));
        emitMov64H(code, 25U, 0x610100000ULL);
        emitMov64H(code, 2U, 0x80000000ULL);
        code.push_back(emitStrWH(2U, 25U, 0x010U));
        code.push_back(emitStrWH(31U, 25U, 0x014U));
        emitMov64H(code, 2U, 0x0006ULL);
        code.push_back(emitStrWH(2U, 25U, 0x004U));
        emitMov64H(code, 2U, 0x0003ULL); // Set D3 then back to D0 via PMCSR @ 0x044
        code.push_back(emitStrWH(2U, 25U, 0x044U));
        code.push_back(emitLdrWH(0U, 25U, 0x044U));
        expectEq32(0x0003U);
        code.push_back(emitStrWH(31U, 25U, 0x044U));

        // 4) Configure T8010 1-level direct L2 DART table (no L1!) at 0x806040000
        // IOVA 0x4000 -> subIdx 0 (0x0200), l2Idx = 1 -> PA 0x806054000
        emitMov64H(code, 2U, 0x806040000ULL);
        emitMov64H(code, 3U, 0x806054003ULL);
        code.push_back(emitStrXH(3U, 2U, 8U));
        emitMov64H(code, 3U, 0x80806040ULL); // (0x806040000 >> 12) | VALID bit 31
        code.push_back(emitStrWH(3U, 23U, 0x0200U));

        // NVMe Admin + IO Read LBA 1 via 1-level direct L2 IOVA 0x4000
        emitMov64H(code, 2U, 0x000F000FULL);
        code.push_back(emitStrWH(2U, 22U, 0x0024U));
        emitMov64H(code, 2U, 0x806030000ULL);
        code.push_back(emitStrXH(2U, 22U, 0x0028U));
        emitMov64H(code, 2U, 0x806034000ULL);
        code.push_back(emitStrXH(2U, 22U, 0x0030U));
        emitMov64H(code, 2U, 0x00460101ULL);
        code.push_back(emitStrWH(2U, 22U, 0x0014U));

        auto writeSqeU = [&](uint64_t sqBasePa, uint32_t slot, uint32_t cdw0, uint32_t nsid,
                             uint64_t prp1, uint64_t prp2, uint32_t cdw10, uint32_t cdw11, uint32_t cdw12) {
            emitMov64H(code, 2U, sqBasePa + static_cast<uint64_t>(slot) * 64ULL);
            emitMov64H(code, 3U, cdw0);
            code.push_back(emitStrWH(3U, 2U, 0U));
            emitMov64H(code, 3U, nsid);
            code.push_back(emitStrWH(3U, 2U, 4U));
            emitMov64H(code, 3U, prp1);
            code.push_back(emitStrXH(3U, 2U, 24U));
            emitMov64H(code, 3U, prp2);
            code.push_back(emitStrXH(3U, 2U, 32U));
            emitMov64H(code, 3U, cdw10);
            code.push_back(emitStrWH(3U, 2U, 40U));
            emitMov64H(code, 3U, cdw11);
            code.push_back(emitStrWH(3U, 2U, 44U));
            emitMov64H(code, 3U, cdw12);
            code.push_back(emitStrWH(3U, 2U, 48U));
        };
        writeSqeU(0x806030000ULL, 0U, 0x00010005U, 0U, 0x806038000ULL, 0ULL, (15U << 16) | 1U, 0x1U, 0U);
        writeSqeU(0x806030000ULL, 1U, 0x00020001U, 0U, 0x80603C000ULL, 0ULL, (15U << 16) | 1U, (1U << 16) | 1U, 0U);
        emitMov64H(code, 2U, 2ULL);
        code.push_back(emitStrWH(2U, 22U, 0x1000U));

        writeSqeU(0x80603C000ULL, 0U, 0x00030002U, 1U, 0x4000ULL, 0ULL, 1U, 0U, 0U);
        emitMov64H(code, 2U, 1ULL);
        code.push_back(emitStrWH(2U, 22U, 0x1008U));

        emitMov64H(code, 2U, 0x806054000ULL);
        code.push_back(emitLdrXH(0U, 2U, 0U));
        expectEq64(0x5452415020494645ULL); // "EFI PART"

        // Print "U0\n"
        code.push_back(0xD2800AAAU); // 'U'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280060AU); // '0'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU); // '\n'
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t uOkWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), uOkWfi));

        const size_t uFailIdx = code.size();
        for (size_t site : failSites) {
            code[site] = emitBccH(site, uFailIdx, 1U);
        }
        code.push_back(0xD28008CAU); // 'F'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU);
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t uFailWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), uFailWfi));

        const auto uMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(uMachO.data()), static_cast<std::streamsize>(uMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawU0 = false;
        for (int i = 0; i < 90; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] F")) {
                    std::cerr << "ARM64 Part U T8010 DART/APCIE/MMIO priority hit FAIL branch: " << l << "\n";
                    return 1;
                }
                if (endsWith(l, "] U0")) {
                    sawU0 = true;
                    break;
                }
            }
            if (sawU0) break;
        }
        assert(sawU0);
        vm.stop();
        fs::remove(rootfsPathU, ec);
        std::cout << "Part U DT MMIO Priority + T8010 DART Direct-L2 DMA + APCIE PORT_STATUS/PERST + EP PMCSR + 20B arm-io ranges OK\n";
    }

    // Part V: AppleT8010PMGR 0x80230 (0x20E080230 APCIE/S3E) PS convergence, 4 KiB 0x80000..0x80FFF PS bank,
    // 0x00000000 initial unread PS state, raw 0x20E000000..0x20E01FFFF PLL handling, temp-sensor non-shadowing,
    // and 24B + 32B (64B) apcie/ranges [hi32, lo32] decoding
    {
        std::vector<uint8_t> apcieRegPropV;
        appendLe64(apcieRegPropV, 0x610000000ULL);
        appendLe64(apcieRegPropV, 0x01000000ULL);

        // Real T8010 32B apcie/ranges layout (2 entries = 64B):
        // [flags=0x02000000, pad=0, pci_hi=6, pci_lo=0x20000000, cpu64=0x620000000, sz64=0x1a0000000]
        std::vector<uint8_t> apcieRanges64V;
        appendLe32(apcieRanges64V, 0x02000000U);
        appendLe32(apcieRanges64V, 0x00000000U);
        appendLe32(apcieRanges64V, 0x00000006U);
        appendLe32(apcieRanges64V, 0x20000000U);
        appendLe64(apcieRanges64V, 0x620000000ULL);
        appendLe64(apcieRanges64V, 0x1A0000000ULL);
        appendLe32(apcieRanges64V, 0x02000000U);
        appendLe32(apcieRanges64V, 0x00000000U);
        appendLe32(apcieRanges64V, 0x00000007U);
        appendLe32(apcieRanges64V, 0xC0000000U);
        appendLe64(apcieRanges64V, 0x7C0000000ULL);
        appendLe64(apcieRanges64V, 0x040000000ULL);

        // Real T8010 24B apcie/ranges layout: [pci_hi=6, pci_lo=0x20000000, cpu64=0x620000000, sz64=0x1a0000000]
        std::vector<uint8_t> apcieRanges24V;
        appendLe32(apcieRanges24V, 0x00000006U);
        appendLe32(apcieRanges24V, 0x20000000U);
        appendLe64(apcieRanges24V, 0x620000000ULL);
        appendLe64(apcieRanges24V, 0x1A0000000ULL);

        DtNode pmgrV;
        pmgrV.props = {
            {"name", makeBytes("pmgr")},
            {"compatible", makeBytes("pmgr,t8010\0pmgr,s5l8960x")},
            {"reg", makeU64Pair(0x0E000000ULL, 0x100000ULL)},
        };
        DtNode tempNodeV;
        tempNodeV.props = {
            {"name", makeBytes("temp-sensor0")},
            {"compatible", makeBytes("temp-sensor,t700x")},
            {"reg", makeU64Pair(0x0E080000ULL, 0x1000ULL)},
        };
        DtNode aicV;
        aicV.props = {
            {"name", makeBytes("aic")},
            {"compatible", makeBytes("aic,t8010")},
            {"reg", makeU64Pair(0x0E100000ULL, 0x8000ULL)},
        };
        DtNode apcieV64;
        apcieV64.props = {
            {"name", makeBytes("apcie")},
            {"compatible", makeBytes("apcie,t8010")},
            {"reg", apcieRegPropV},
            {"ranges", apcieRanges64V},
        };
        DtNode armIoV64;
        armIoV64.props = {
            {"name", makeBytes("arm-io")},
            {"ranges", makeRangesEntry(0ULL, 0x200000000ULL, 0x20000000ULL)},
        };
        armIoV64.children = {pmgrV, tempNodeV, aicV, apcieV64};

        DtNode rootV64;
        rootV64.props = root.props;
        rootV64.children = {cpus, chosen, armIoV64};

        std::vector<uint8_t> dtBlobV64;
        serializeDt(rootV64, dtBlobV64);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobV64.data()), static_cast<std::streamsize>(dtBlobV64.size()));
        }
        const LoadedXnuImage imgV64 = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgV64.ok);
        assert(imgV64.apcieRanges.size() == 2U);
        assert(imgV64.apcieRanges[0].pciBase == 0x620000000ULL);
        assert(imgV64.apcieRanges[0].cpuBase == 0x620000000ULL);
        assert(imgV64.apcieRanges[0].sizeBytes == 0x1A0000000ULL);
        assert(imgV64.apcieRanges[1].pciBase == 0x7C0000000ULL);
        assert(imgV64.apcieRanges[1].cpuBase == 0x7C0000000ULL);
        assert(imgV64.apcieRanges[1].sizeBytes == 0x040000000ULL);

        DtNode apcieV;
        apcieV.props = {
            {"name", makeBytes("apcie")},
            {"compatible", makeBytes("apcie,t8010")},
            {"reg", apcieRegPropV},
            {"ranges", apcieRanges24V},
        };
        DtNode armIoV;
        armIoV.props = {
            {"name", makeBytes("arm-io")},
            {"ranges", makeRangesEntry(0ULL, 0x200000000ULL, 0x20000000ULL)},
        };
        armIoV.children = {pmgrV, tempNodeV, aicV, apcieV};

        DtNode rootV;
        rootV.props = root.props;
        rootV.children = {cpus, chosen, armIoV};

        std::vector<uint8_t> dtBlobV;
        serializeDt(rootV, dtBlobV);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobV.data()), static_cast<std::streamsize>(dtBlobV.size()));
        }

        const LoadedXnuImage imgV = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgV.ok);
        assert(imgV.hasPmgrNode);
        assert(imgV.pmgrRegPhys == 0x20E000000ULL);
        assert(imgV.pmgrRegSize == 0x100000ULL);
        assert(imgV.aicRegPhys == 0x20E100000ULL);
        assert(imgV.apcieRanges.size() == 1U);
        assert(imgV.apcieRanges[0].pciBase == 0x620000000ULL);
        assert(imgV.apcieRanges[0].cpuBase == 0x620000000ULL);
        assert(imgV.apcieRanges[0].sizeBytes == 0x1A0000000ULL);

        std::vector<uint32_t> code;
        std::vector<size_t> failSites;
        auto expectEq32 = [&](uint32_t expected) {
            emitMov64H(code, 1U, expected);
            code.push_back(0x6B01001FU); // CMP W0, W1
            failSites.push_back(code.size());
            code.push_back(0U);
        };
        std::vector<size_t> eqFailSites;
        auto pushPollWithFailTracking = [&](uint32_t baseReg, uint32_t offset) {
            emitMov64H(code, 12U, 16ULL);
            const size_t loopTop = code.size();
            code.push_back(0x7100058CU); // SUBS W12, W12, #1
            eqFailSites.push_back(code.size());
            code.push_back(0U);
            code.push_back(emitLdrWH(0U, baseReg, offset));
            code.push_back(0x4A401008U); // EOR W8, W0, W0, LSR #4
            code.push_back(0x72000D1FU); // TST W8, #0xF
            code.push_back(emitBccH(code.size(), loopTop, 1U)); // B.NE loopTop
        };

        emitMov64H(code, 19U, 0x20A0C0020ULL); // UART0
        emitMov64H(code, 20U, 0x20E080000ULL); // T8010 PMGR PS block base (0x20E000000 + 0x80000)

        // 1) Initial unread 0x20E080230 must start clean OFF & converged (0x00000000, ACTUAL_PS == TARGET_PS == 0)
        code.push_back(emitLdrWH(0U, 20U, 0x0230U));
        expectEq32(0x00000000U);

        // 2) Write power-off + pending bit 30 (0x40000000) to 0x20E080230, exit 0xfffffff006b0f824 poll, check 0x00000000
        emitMov64H(code, 2U, 0x40000000ULL);
        code.push_back(emitStrWH(2U, 20U, 0x0230U));
        pushPollWithFailTracking(20U, 0x0230U);
        expectEq32(0x00000000U);

        // 3) Write APCIE/S3E power-on + pending bit 30 (0x4000000F) to 0x20E080230, exit poll, check 0x000000FF
        emitMov64H(code, 2U, 0x4000000FULL);
        code.push_back(emitStrWH(2U, 20U, 0x0230U));
        pushPollWithFailTracking(20U, 0x0230U);
        expectEq32(0x000000FFU);

        // 4) Verify neighboring 4 KiB PS bank (0x20E080000, 0x20E080238, 0x20E080FFC) converges cleanly
        emitMov64H(code, 2U, 0x40000005ULL);
        code.push_back(emitStrWH(2U, 20U, 0x0000U));
        pushPollWithFailTracking(20U, 0x0000U);
        expectEq32(0x00000055U);

        emitMov64H(code, 2U, 0x4000000FULL);
        code.push_back(emitStrWH(2U, 20U, 0x0238U));
        pushPollWithFailTracking(20U, 0x0238U);
        expectEq32(0x000000FFU);

        emitMov64H(code, 21U, 0x20E080FFCUL);
        emitMov64H(code, 2U, 0x40000003ULL);
        code.push_back(emitStrWH(2U, 21U, 0x0000U));
        pushPollWithFailTracking(21U, 0x0000U);
        expectEq32(0x00000033U);

        // 5) Verify non-PS register 0x20E084000 (> 4 KiB PS bank) does NOT mirror [3:0] -> [7:4]
        emitMov64H(code, 23U, 0x20E084000ULL);
        emitMov64H(code, 2U, 0x40000003ULL);
        code.push_back(emitStrWH(2U, 23U, 0x0000U));
        code.push_back(emitLdrWH(0U, 23U, 0x0000U));
        expectEq32(0x00000003U);

        // 6) Verify low T8010 PLL reg 0x20E000000 (< 0x20E020000) stays raw on socMmioScratch_ (0x0 unread, bits preserved)
        emitMov64H(code, 24U, 0x20E000000ULL);
        code.push_back(emitLdrWH(0U, 24U, 0x0000U));
        expectEq32(0x00000000U);
        emitMov64H(code, 2U, 0x42000001ULL);
        code.push_back(emitStrWH(2U, 24U, 0x0000U));
        code.push_back(emitLdrWH(0U, 24U, 0x0000U));
        expectEq32(0x42000001U);

        // 7) Verify PLL reg 0x20E06014C keeps [7:4] unmodified
        emitMov64H(code, 22U, 0x20E06014CULL);
        emitMov64H(code, 2U, 0x82000001ULL);
        code.push_back(emitStrWH(2U, 22U, 0x0000U));
        code.push_back(emitLdrWH(0U, 22U, 0x0000U));
        expectEq32(0x80000001U);

        // 8) Verify ACC DVFM reg 0x202F20020 starts at boot P-state 0x2 (preventing AppleT8010PMGR.cpp:1195 OOB)
        emitMov64H(code, 25U, 0x202F20020ULL);
        code.push_back(emitLdrWH(0U, 25U, 0x0000U));
        expectEq32(0x00000002U);
        emitMov64H(code, 2U, 0x82000003ULL);
        code.push_back(emitStrWH(2U, 25U, 0x0000U));
        code.push_back(emitLdrWH(0U, 25U, 0x0000U));
        expectEq32(0x02000003U);

        // Print "V0\n"
        code.push_back(0xD2800ACAU); // 'V'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280060AU); // '0'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU); // '\n'
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t vOkWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), vOkWfi));

        const size_t vFailIdx = code.size();
        for (size_t site : failSites) {
            code[site] = emitBccH(site, vFailIdx, 1U); // B.NE
        }
        for (size_t site : eqFailSites) {
            code[site] = emitBccH(site, vFailIdx, 0U); // B.EQ
        }
        code.push_back(0xD28008CAU); // 'F'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU);
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t vFailWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), vFailWfi));

        const auto vMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(vMachO.data()), static_cast<std::streamsize>(vMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawV0 = false;
        for (int i = 0; i < 60; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] F")) {
                    std::cerr << "ARM64 Part V T8010 PMGR 0x80230 PS regression hit FAIL branch: " << l << "\n";
                    return 1;
                }
                if (endsWith(l, "] V0")) {
                    sawV0 = true;
                    break;
                }
            }
            if (sawV0) break;
        }
        assert(sawV0);
        vm.stop();
        std::cout << "Part V AppleT8010PMGR 0x80230 (4 KiB PS bank + 0x0 init + raw 0x20E000000 PLL + temp-sensor non-shadow + 24B/32B apcie ranges) OK\n";
    }

    // Part W: AppleT8010PMGR.cpp:602 `_statePcoreLowest > 0` & getPerfStatePower VVFC alignment regression
    {
        auto encodeVvfcTable = [](const std::vector<std::pair<uint32_t, uint32_t>>& entries) {
            std::vector<uint8_t> out(entries.size() * 8U, 0U);
            for (size_t i = 0U; i < entries.size(); ++i) {
                const uint32_t w0 = (entries[i].first & 0xFFFFU) << 16;
                const uint32_t w1 = (entries[i].second & 0xFFFFU) << 16;
                std::memcpy(out.data() + i * 8U + 0U, &w0, 4U);
                std::memcpy(out.data() + i * 8U + 4U, &w1, 4U);
            }
            return out;
        };
        auto encodeCpuFreqW0 = [](uint32_t targetMhz) -> uint32_t {
            uint32_t w0 = 0x03E80000U / targetMhz;
            if (w0 == 0U) w0 = 1U;
            if ((0x03E80000U / w0) < targetMhz && w0 > 1U) {
                const uint32_t cand = w0 - 1U;
                const uint32_t candMhz = 0x03E80000U / cand;
                if (candMhz >= targetMhz && (candMhz - targetMhz) < 2U) {
                    w0 = cand;
                }
            }
            return w0;
        };

        const std::vector<std::pair<uint32_t, uint32_t>> ecoreVvfc = {
            {396U, 114U},
            {732U, 233U},
            {1092U, 387U},
        };
        const std::vector<std::pair<uint32_t, uint32_t>> pcoreVvfc = {
            {756U, 1390U},
            {1056U, 2409U},
            {1356U, 3901U},
            {1644U, 5810U},
            {1944U, 8291U},
            {2244U, 11474U},
            {2340U, 12498U},
        };
        const std::vector<uint32_t> expectedMhz = {
            396U, 732U, 1092U, 756U, 1056U, 1356U, 1644U, 1944U, 2244U, 2340U
        };

        std::vector<uint8_t> perfDomainsW(1U * 28U, 0U);
        perfDomainsW[0U] = 1U; // vsId = 1 -> voltage-states1
        perfDomainsW[2U] = 1U; // domType = 1 (CPU)
        perfDomainsW[3U] = 2U; // domId = 2 (CPU)

        std::vector<uint8_t> pmgrDevicesW(1U * 48U, 0U);
        pmgrDevicesW[0U] = 1U; // minPerfState = 1
        pmgrDevicesW[2U] = 2U; // domId = 2
        pmgrDevicesW[3U] = 10U;

        DtNode rootW;
        rootW.props = {
            {"name", makeBytes("device-tree")},
            {"model", makeBytes("iPhone9,1")},
            {"compatible", makeBytes("iPhone9,1\0D10AP\0AppleARM")},
        };
        DtNode cpu0W;
        cpu0W.props = {
            {"name", makeBytes("cpu0")},
            {"device_type", makeBytes("cpu")},
            {"reg", makeU32(0U)},
            {"cpu-id", makeU32(0U)},
            {"state", makeBytes("running")},
            {"timebase-frequency", makeU32(24000000U)},
            {"clock-frequency", makeU32(2340000000U)},
        };
        DtNode cpusW;
        cpusW.props = {{"name", makeBytes("cpus")}};
        cpusW.children = {cpu0W};

        DtNode pmgrW;
        pmgrW.props = {
            {"name", makeBytes("pmgr")},
            {"compatible", makeBytes("pmgr,t8010")},
            {"#bridges", makeU32(2U)},
            {"optional-bridge-mask", makeU32(0x3U)},
            {"function-mcc_ctrl", makeU32(1U)},
            {"mcx-fast-cpu-frequency", makeU32(1944U)},
            {"e-overlap-low", makeU32(3U)},
            {"p-overlap-high", makeU32(2U)},
            {"ecore-static-vvfc", encodeVvfcTable(ecoreVvfc)},
            {"pcore-static-vvfc", encodeVvfcTable(pcoreVvfc)},
            {"perf-domains", perfDomainsW},
            {"devices", pmgrDevicesW},
            {"voltage-states1", std::vector<uint8_t>(16U * 8U, 0U)},
        };
        DtNode armIoW;
        armIoW.props = {{"name", makeBytes("arm-io")}};
        armIoW.children = {pmgrW};
        rootW.children = {cpusW, armIoW};

        auto writeAndLoadDt = [&](const DtNode& dtNode) -> LoadedXnuImage {
            std::vector<uint8_t> blob;
            serializeDt(dtNode, blob);
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(blob.data()), static_cast<std::streamsize>(blob.size()));
            dtOut.close();
            return loadXnuKernelIntoGuestRam(
                tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        };

        auto verifyCpuVoltageStates1 = [&](const LoadedXnuImage& img) -> DtNode {
            DtNode ramDt;
            size_t pos = 0U;
            assert(parseDt(ram.data() + (img.deviceTreePhys - kGuestDramBase), img.deviceTreeBytes, pos, ramDt));
            const DtNode* armIo = nullptr;
            for (const auto& c : ramDt.children) {
                const auto* nm = findProp(c, "name");
                if (nm && std::string(reinterpret_cast<const char*>(nm->val.data())) == "arm-io") {
                    armIo = &c;
                    break;
                }
            }
            assert(armIo && armIo->children.size() == 1U);
            const DtNode& ramPmgr = armIo->children[0];
            const auto* vs1 = findProp(ramPmgr, "voltage-states1");
            assert(vs1 && vs1->val.size() == 16U * 8U);

            std::vector<uint32_t> freqs;
            for (size_t k = 0U; k < 16U; ++k) {
                const uint32_t w0 = readLe32(vs1->val.data() + k * 8U);
                const uint32_t w1 = readLe32(vs1->val.data() + k * 8U + 4U);
                if (k < expectedMhz.size()) {
                    assert(w0 != 0U && w1 > 0U);
                    const uint32_t mhz = 0x03E80000U / w0;
                    assert(mhz == expectedMhz[k]);
                    freqs.push_back(mhz);
                } else {
                    assert(w0 == 0U && w1 == 0U);
                }
            }

            uint32_t pcoreLowest = 0U;
            uint32_t drops = 0U;
            for (size_t k = 1U; k < freqs.size(); ++k) {
                if (freqs[k] < freqs[k - 1U]) {
                    pcoreLowest = static_cast<uint32_t>(k);
                    drops++;
                }
            }
            assert(drops == 1U);
            assert(pcoreLowest == 3U); // 3 E-core states [396, 732, 1092], then P-core starts at 756
            return ramDt;
        };

        // Scenario W1: Raw all-zero D10AP voltage-states1 -> patched to non-monotonic E-core + P-core DVFM
        const LoadedXnuImage imgW1 = writeAndLoadDt(rootW);
        assert(imgW1.ok);
        assert(imgW1.pmgrVoltageStatesPatched == 1U);
        assert(imgW1.pmgrMcxFastCpuFreqMhz == 1944U);
        assert(imgW1.pmgrMcxFastStateFound);
        assert(imgW1.pmgrVoltageStatesDiag.find("pcore@3") != std::string::npos);
        const DtNode patchedDtW1 = verifyCpuVoltageStates1(imgW1);

        // Scenario W2: Broken monotonic voltage-states1 [600..2340] (exact failure in uart_kernel.log) -> repatched
        DtNode rootW2 = rootW;
        const std::vector<uint32_t> brokenMonotonicMhz = {
            600U, 818U, 1036U, 1252U, 1470U, 1688U, 1906U, 1944U, 2124U, 2340U
        };
        std::vector<uint8_t> brokenVs1(16U * 8U, 0U);
        for (size_t k = 0U; k < brokenMonotonicMhz.size(); ++k) {
            const uint32_t w0 = encodeCpuFreqW0(brokenMonotonicMhz[k]);
            const uint32_t w1 = 620U + static_cast<uint32_t>(k) * 45U;
            std::memcpy(brokenVs1.data() + k * 8U + 0U, &w0, 4U);
            std::memcpy(brokenVs1.data() + k * 8U + 4U, &w1, 4U);
        }
        rootW2.children[1].children[0].props.back().val = brokenVs1;
        const LoadedXnuImage imgW2 = writeAndLoadDt(rootW2);
        assert(imgW2.ok);
        assert(imgW2.pmgrVoltageStatesPatched == 1U);
        assert(imgW2.pmgrMcxFastStateFound);
        verifyCpuVoltageStates1(imgW2);

        // Scenario W3: Idempotency on already-patched E-core/P-core DeviceTree
        const LoadedXnuImage imgW3 = writeAndLoadDt(patchedDtW1);
        assert(imgW3.ok);
        assert(imgW3.pmgrVoltageStatesPatched == 0U);
        assert(imgW3.pmgrMcxFastStateFound);
        verifyCpuVoltageStates1(imgW3);

        std::cout << "Part W AppleT8010PMGR.cpp:602 (_statePcoreLowest > 0 VVFC E-core/P-core split + monotonic repatch) OK\n";
    }

    // Part X: T8010 GPU Fender (0x201D01000 bit 4) + AppleT8010PCIe nvme-mmu0 (+0x4 bit 16, +0x22C bit 0) regression
    {
        std::vector<uint8_t> apcieRegPropX;
        appendLe64(apcieRegPropX, 0x610000000ULL);
        appendLe64(apcieRegPropX, 0x01000000ULL);
        appendLe64(apcieRegPropX, 0x601000000ULL);
        appendLe64(apcieRegPropX, 0x00004000ULL);
        appendLe64(apcieRegPropX, 0x601004000ULL);
        appendLe64(apcieRegPropX, 0x00004000ULL);

        DtNode apcieX;
        apcieX.props = {
            {"name", makeBytes("apcie")},
            {"compatible", makeBytes("apcie,t8010")},
            {"reg", apcieRegPropX},
        };
        DtNode pmgrX;
        pmgrX.props = {
            {"name", makeBytes("pmgr")},
            {"compatible", makeBytes("pmgr,t8010\0pmgr,s5l8960x")},
            {"reg", makeU64Pair(0x0E000000ULL, 0x100000ULL)},
        };
        DtNode sgxX;
        sgxX.props = {
            {"name", makeBytes("sgx")},
            {"compatible", makeBytes("gpu,t8010")},
            {"reg", []() {
                std::vector<uint8_t> v;
                appendLe64(v, 0x01000000ULL);
                appendLe64(v, 0x00100000ULL);
                appendLe64(v, 0x01D00000ULL);
                appendLe64(v, 0x00020000ULL);
                return v;
            }()},
        };
        DtNode armIoX;
        armIoX.props = {
            {"name", makeBytes("arm-io")},
            {"ranges", makeRangesEntry(0ULL, 0x200000000ULL, 0x20000000ULL)},
        };
        armIoX.children = {pmgrX, sgxX, apcieX};

        DtNode rootX;
        rootX.props = root.props;
        rootX.children = {cpus, chosen, armIoX};

        std::vector<uint8_t> dtBlobX;
        serializeDt(rootX, dtBlobX);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobX.data()), static_cast<std::streamsize>(dtBlobX.size()));
        }

        std::vector<uint32_t> code;
        std::vector<size_t> failSites;
        std::vector<size_t> eqFailSites;
        auto expectEq32 = [&](uint32_t expected) {
            emitMov64H(code, 1U, expected);
            code.push_back(0x6B01001FU); // CMP W0, W1
            failSites.push_back(code.size());
            code.push_back(0U);
        };
        auto emitTbH = [&](bool isTbnz, uint32_t rt, uint32_t bit, size_t targetIdx) -> uint32_t {
            const int32_t delta = static_cast<int32_t>(targetIdx) - static_cast<int32_t>(code.size());
            const uint32_t op = isTbnz ? 0x37000000U : 0x36000000U;
            return op | ((bit & 0x1FU) << 19) | ((static_cast<uint32_t>(delta) & 0x3FFFU) << 5) | (rt & 0x1FU);
        };

        emitMov64H(code, 19U, 0x20A0C0020ULL); // UART0

        // 1) Exact AGXG9P ProbeConfig Fender sequence (PC=0xfffffff00640bd70..0x640bd88):
        //    [0x201D10000] <- 0xFFFF0000, [0x201D00000] <- 0x40000000, [0x201D01000] <- 0x11,
        //    then spin on `LDR W8, [X0, #0x1000]; TBNZ W8, #4` and confirm W0 = (W8 & 0xF) == 0x1.
        emitMov64H(code, 0U, 0x201D00000ULL);
        emitMov64H(code, 2U, 0x40000000ULL);
        code.push_back(emitStrWH(2U, 0U, 0x0000U));
        emitMov64H(code, 3U, 0x201D10000ULL);
        emitMov64H(code, 9U, 0xFFFF0000ULL);
        code.push_back(emitStrWH(9U, 3U, 0x0000U));
        code.push_back(0x52800228U); // MOVZ W8, #0x11
        code.push_back(emitStrWH(8U, 0U, 0x1000U));
        emitMov64H(code, 12U, 8ULL);
        const size_t fenderLoop = code.size();
        code.push_back(0x7100058CU); // SUBS W12, W12, #1
        eqFailSites.push_back(code.size());
        code.push_back(0U);
        code.push_back(0xB9500008U); // LDR W8, [X0, #0x1000]
        code.push_back(emitTbH(true, 8U, 4U, fenderLoop));
        code.push_back(0x2A0803E0U); // MOV W0, W8
        expectEq32(0x00000001U);

        // Also test exact un-counted 2-instruction loop (`0xB9500008; 0x3727FFE8`) with 0x10 -> 0x00
        emitMov64H(code, 0U, 0x201D00000ULL);
        code.push_back(0x52800208U); // MOVZ W8, #0x10
        code.push_back(emitStrWH(8U, 0U, 0x1000U));
        code.push_back(0xB9500008U); // LDR W8, [X0, #0x1000]
        code.push_back(0x3727FFE8U); // TBNZ W8, #4, .-4
        code.push_back(0x2A0803E0U); // MOV W0, W8
        expectEq32(0x00000000U);

        // 2) AppleT8010PCIe nvme-mmu0 (0x601004000) +0x4 bit 16 self-clear (`0x00010005` -> `0x00000005`)
        emitMov64H(code, 8U, 0x601004000ULL);
        emitMov64H(code, 9U, 0x00010005ULL);
        code.push_back(emitStrWH(9U, 8U, 0x0004U));
        emitMov64H(code, 12U, 8ULL);
        const size_t nvmeMmuLoop = code.size();
        code.push_back(0x7100058CU); // SUBS W12, W12, #1
        eqFailSites.push_back(code.size());
        code.push_back(0U);
        code.push_back(emitLdrWH(9U, 8U, 0x0004U));
        code.push_back(emitTbH(true, 9U, 16U, nvmeMmuLoop));
        code.push_back(0x2A0903E0U); // MOV W0, W9
        expectEq32(0x00000005U);

        // 3) AppleT8010PCIe port (0x601000000) +0x22C bit 0 ready (`TBZ W8, #0`)
        emitMov64H(code, 8U, 0x601000000ULL);
        code.push_back(emitLdrWH(8U, 8U, 0x022CU));
        emitMov64H(code, 10U, 1ULL);
        code.push_back(emitTbH(true, 8U, 0U, code.size() + 2U)); // TBNZ W8, #0, +2
        failSites.push_back(code.size()); // fallthrough when bit 0 == 0 -> fail
        code.push_back(0x14000000U);
        code.push_back(0x2A0803E0U); // MOV W0, W8
        expectEq32(0x00000001U);

        // Print "X0\n"
        code.push_back(0xD2800B0AU); // 'X'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280060AU); // '0'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU); // '\n'
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t xOkWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), xOkWfi));

        const size_t xFailIdx = code.size();
        for (size_t site : failSites) {
            if (code[site] == 0x14000000U) {
                code[site] = emitBH(site, xFailIdx);
            } else {
                code[site] = emitBccH(site, xFailIdx, 1U); // B.NE
            }
        }
        for (size_t site : eqFailSites) {
            code[site] = emitBccH(site, xFailIdx, 0U); // B.EQ
        }
        code.push_back(0xD28008CAU); // 'F'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU);
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t xFailWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), xFailWfi));

        const auto xMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(xMachO.data()), static_cast<std::streamsize>(xMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawX0 = false;
        for (int i = 0; i < 60; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] F")) {
                    std::cerr << "ARM64 Part X Fender/APCIE regression hit FAIL branch: " << l << "\n";
                    return 1;
                }
                if (endsWith(l, "] X0")) {
                    sawX0 = true;
                    break;
                }
            }
            if (sawX0) break;
        }
        assert(sawX0);
        vm.stop();
        std::cout << "Part X T8010 GPU Fender (0x201D01000 bit 4) + AppleT8010PCIe (+0x4 bit 16, +0x22C bit 0) OK\n";
    }

    // ---- Part Y: Real Apple D10AP 28-byte LE PCI ranges + #msi-vectors + ECAM Bus 0/1 (106b:1003 -> s3e 106b:2003 cls=0x018002) + 64-bit BAR0 @ 0x620000000 ----
    {
        auto putLe32Vec = [](std::vector<uint8_t>& v, uint32_t x) {
            for (int i = 0; i < 4; ++i) v.push_back(static_cast<uint8_t>((x >> (i * 8)) & 0xFFU));
        };
        auto putLe64Vec = [&](std::vector<uint8_t>& v, uint64_t x) {
            putLe32Vec(v, static_cast<uint32_t>(x & 0xFFFFFFFFULL));
            putLe32Vec(v, static_cast<uint32_t>((x >> 32) & 0xFFFFFFFFULL));
        };
        auto makeU32 = [](uint32_t x) {
            return std::vector<uint8_t>{
                static_cast<uint8_t>(x & 0xFFU),
                static_cast<uint8_t>((x >> 8) & 0xFFU),
                static_cast<uint8_t>((x >> 16) & 0xFFU),
                static_cast<uint8_t>((x >> 24) & 0xFFU),
            };
        };
        auto makeCStr = [](const char* s) {
            const size_t len = std::strlen(s);
            return std::vector<uint8_t>(reinterpret_cast<const uint8_t*>(s), reinterpret_cast<const uint8_t*>(s) + len + 1U);
        };

        // Exact D10AP /arm-io/apcie ranges from devicetree.d10ap.raw (2 x 28 bytes = 56 bytes)
        std::vector<uint8_t> d10Ranges;
        // Entry 0: 64-bit prefetchable mem, pci=0x620000000 -> cpu=0x620000000, size=0x1a0000000
        putLe32Vec(d10Ranges, 0x43000000U);
        putLe64Vec(d10Ranges, 0x620000000ULL);
        putLe64Vec(d10Ranges, 0x620000000ULL);
        putLe64Vec(d10Ranges, 0x1A0000000ULL);
        // Entry 1: 32-bit non-prefetchable mem, pci=0xc0000000 -> cpu=0x7c0000000, size=0x40000000
        putLe32Vec(d10Ranges, 0x02000000U);
        putLe64Vec(d10Ranges, 0x00000000C0000000ULL);
        putLe64Vec(d10Ranges, 0x00000007C0000000ULL);
        putLe64Vec(d10Ranges, 0x0000000040000000ULL);

        std::vector<uint8_t> apcieRegY;
        putLe64Vec(apcieRegY, 0x610000000ULL); putLe64Vec(apcieRegY, 0x01000000ULL); // ECAM @ 0x610000000
        putLe64Vec(apcieRegY, 0x600000000ULL); putLe64Vec(apcieRegY, 0x00008000ULL); // Common @ 0x600000000

        DtNode s3eNodeY;
        s3eNodeY.props = {
            {"name", makeCStr("s3e")},
            {"device_type", makeCStr("pcie-device")},
        };
        DtNode br0NodeY;
        br0NodeY.props = {
            {"name", makeCStr("pci-bridge0")},
            {"apcie-port", makeU32(0U)},
            {"#msi-vectors", makeU32(8U)},
            {"msi-vector-base", makeU32(0U)},
        };
        br0NodeY.children = {s3eNodeY};

        DtNode apcieNodeY;
        apcieNodeY.props = {
            {"name", makeCStr("apcie")},
            {"compatible", makeCStr("apcie,t8010")},
            {"#ports", makeU32(4U)},
            {"reg", apcieRegY},
            {"ranges", d10Ranges},
            {"interrupts", makeU32(0x10EU)},
        };
        apcieNodeY.children = {br0NodeY};

        DtNode armIoY;
        armIoY.props = armIo.props;
        // Reuse arm-io ranges: 0x0 -> 0x200000000 (so 0x410000000 -> 0x610000000)
        armIoY.children = {apcieNodeY};

        DtNode rootY;
        rootY.props = root.props;
        rootY.children = {cpus, chosen, armIoY};

        std::vector<uint8_t> dtBlobY;
        serializeDt(rootY, dtBlobY);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream dtOut(tempRoot / "firmware" / "devicetree.d10ap.raw", std::ios::binary | std::ios::trunc);
            dtOut.write(reinterpret_cast<const char*>(dtBlobY.data()), static_cast<std::streamsize>(dtBlobY.size()));
        }

        const LoadedXnuImage imgY = loadXnuKernelIntoGuestRam(
            tempRoot.string(), ram.data(), ram.size(), kGuestDramBase, false, false);
        assert(imgY.ok);
        assert(imgY.hasApcieNode);
        assert(imgY.apcieEcamBase == 0x610000000ULL);
        assert(imgY.apcieRanges.size() == 2U);
        assert(imgY.apcieRanges[0].pciBase == 0x620000000ULL);
        assert(imgY.apcieRanges[0].cpuBase == 0x620000000ULL);
        assert(imgY.apcieRanges[0].sizeBytes == 0x1A0000000ULL);
        assert(imgY.apcieRanges[1].pciBase == 0x0C0000000ULL);
        assert(imgY.apcieRanges[1].cpuBase == 0x7C0000000ULL);
        assert(imgY.apcieRanges[1].sizeBytes == 0x040000000ULL);
        assert(imgY.apcieBridges.size() == 1U);
        assert(imgY.apcieBridges[0].bridgeVendorId == 0x106BU);
        assert(imgY.apcieBridges[0].bridgeDeviceId == 0x1003U);
        assert(imgY.apcieBridges[0].endpointVendorId == 0x106BU);
        assert(imgY.apcieBridges[0].endpointDeviceId == 0x2003U);
        assert(imgY.apcieBridges[0].endpointClassCode == 0x018002U);
        assert(imgY.apcieBridges[0].msiVectorsCount == 8U);
        assert(imgY.apcieBridges[0].msiVectorOffset == 0U);
        {
            const uint64_t dtRamOffY = imgY.deviceTreePhys - kGuestDramBase;
            DtNode dtRamRootY;
            size_t dtOffY = 0U;
            assert(parseDt(ram.data() + dtRamOffY, imgY.deviceTreeBytes, dtOffY, dtRamRootY));
            const DtNode* armIoRamY = nullptr;
            for (const auto& c : dtRamRootY.children) {
                const auto* nm = findProp(c, "name");
                if (nm && std::string(reinterpret_cast<const char*>(nm->val.data())) == "arm-io") {
                    armIoRamY = &c;
                    break;
                }
            }
            assert(armIoRamY != nullptr && !armIoRamY->children.empty());
            const auto* phyParamsY = findProp(armIoRamY->children[0], "phy-params");
            assert(phyParamsY != nullptr && phyParamsY->val.empty());
            const DtNode* chosenRamY = nullptr;
            for (const auto& c : dtRamRootY.children) {
                const auto* nm = findProp(c, "name");
                if (nm && std::string(reinterpret_cast<const char*>(nm->val.data())) == "chosen") {
                    chosenRamY = &c;
                    break;
                }
            }
            assert(chosenRamY != nullptr);
            const auto* bootArgsY = findProp(*chosenRamY, "boot-args");
            assert(bootArgsY != nullptr && std::string(reinterpret_cast<const char*>(bootArgsY->val.data())) == "serial=3 debug=0x8 apcie=0x103");
        }

        // ARM64 guest verifies ECAM Bus 0 Root Port -> secondaryBus=1 -> ECAM Bus 1 s3e (0x018002)
        // AND BAR0=0x620000000 mapped through parsed 64-bit range window responds with NVMe CAP/VS!
        std::vector<uint32_t> code;
        std::vector<size_t> failSites;
        auto expectEq32 = [&](uint32_t expected) {
            emitMov64H(code, 1U, expected);
            code.push_back(0x6B01001FU);
            failSites.push_back(code.size());
            code.push_back(0U);
        };
        emitMov64H(code, 19U, 0x20A0C0020ULL); // UART0
        emitMov64H(code, 21U, 0x610000000ULL); // ECAM
        // Bus 0 Dev 0 Fn 0: VID:DID == 0x1003106B, Class == 0x06040001
        code.push_back(emitLdrWH(0U, 21U, 0x000U));
        expectEq32(0x1003106BU);
        code.push_back(emitLdrWH(0U, 21U, 0x008U));
        expectEq32(0x06040001U);
        // Program primary=0, secondary=1, subordinate=1
        emitMov64H(code, 0U, 0x00010100ULL);
        code.push_back(emitStrWH(0U, 21U, 0x018U));
        // Bus 1 Dev 0 Fn 0: VID:DID == 0x2003106B, Class == 0x01800201 (IONVMeFamily match!)
        emitMov64H(code, 22U, 0x610100000ULL);
        code.push_back(emitLdrWH(0U, 22U, 0x000U));
        expectEq32(0x2003106BU);
        code.push_back(emitLdrWH(0U, 22U, 0x008U));
        expectEq32(0x01800201U);
        // Assign 64-bit BAR0 = 0x620000000 & enable MemEn+BME (cmd=0x6)
        emitMov64H(code, 0U, 0x20000000ULL);
        code.push_back(emitStrWH(0U, 22U, 0x010U));
        emitMov64H(code, 0U, 0x00000006ULL);
        code.push_back(emitStrWH(0U, 22U, 0x014U));
        emitMov64H(code, 0U, 0x00000006ULL);
        code.push_back(emitStrWH(0U, 22U, 0x004U));
        // Read NVMe VS (offset 0x8) from CPU base 0x620000000 -> 0x00010200 (NVMe 1.2)
        emitMov64H(code, 23U, 0x620000000ULL);
        code.push_back(emitLdrWH(0U, 23U, 0x008U));
        expectEq32(0x00010200U);
        // Verify AppleT8010PCIe common register +0x28 reports ready bit 0 immediately
        emitMov64H(code, 24U, 0x600000000ULL);
        code.push_back(emitLdrWH(0U, 24U, 0x028U));
        expectEq32(0x00000001U);

        // Print "Y0\n"
        code.push_back(0xD2800B2AU); // 'Y'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280060AU); // '0'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU); // '\n'
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t yOkWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), yOkWfi));

        const size_t yFailIdx = code.size();
        for (size_t site : failSites) {
            code[site] = emitBccH(site, yFailIdx, 1U); // B.NE
        }
        code.push_back(0xD28008CAU); // 'F'
        code.push_back(emitStrWH(10U, 19U, 0U));
        code.push_back(0xD280014AU);
        code.push_back(emitStrWH(10U, 19U, 0U));
        const size_t yFailWfi = code.size();
        code.push_back(0xD503207FU);
        code.push_back(emitBH(code.size(), yFailWfi));

        const auto yMachO = buildMiniArm64MachO(code);
        fs::remove(tempRoot / "firmware" / "kernel_prealigned.bin", ec);
        {
            std::ofstream kOut(tempRoot / "firmware" / "kernelcache.raw", std::ios::binary | std::ios::trunc);
            kOut.write(reinterpret_cast<const char*>(yMachO.data()), static_cast<std::streamsize>(yMachO.size()));
        }
        assert(vm.start(cfg));
        bool sawY0 = false;
        for (int i = 0; i < 60; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(15));
            const auto lines = DualLogger::instance().recentLines(LogStream::UartKernel, 32);
            for (const auto& l : lines) {
                if (endsWith(l, "] F")) {
                    std::cerr << "ARM64 Part Y D10AP APCIE/ECAM/BAR0 regression hit FAIL branch: " << l << "\n";
                    return 1;
                }
                if (endsWith(l, "] Y0")) {
                    sawY0 = true;
                    break;
                }
            }
            if (sawY0) break;
        }
        assert(sawY0);
        vm.stop();
        std::cout << "Part Y D10AP 28-byte LE ranges + #msi-vectors + ECAM Bus 0/1 (106b:1003->106b:2003 cls=0x018002) + BAR0@0x620000000 OK\n";
    }

    fs::remove_all(tempRoot, ec);
    std::cout << "d10ap_verify PASSED: timebase=24000000Hz patched (32/64-bit), CNTFRQ/CNTPCT/CNTVCT/CTL verified, /chosen random-seed=64B + nvram=8192B verified, prealigned-mmap OK, Kryo280 pin + UART OK, snapshot round-trip OK, ARM64 ISA (CLZ/CLS/PMULL/SHL/ScalarFP/FixedPt) OK, XNU 16K MMU + SW-TLB + OSUnserializeXML Base64 + TLBI + FIQ OK, ARMv8 Crypto (AES/SHA1/SHA256) KAT OK, AIC Mask/IRQ40 Regression OK, AdvSIMD Scalar 0x7e61d800 Regression OK, ProgressWatchdog + FastDecodeCache OK, ArmIoWdtClock + WdtMmio + SafeModeReset OK, AppleT8010IOClockTable OK, Armv8ExclusiveMonitor OK, ApplePmgrOptionalBridgeMask OK, AppleAicIpidMask44 OK, ApplePmgrVoltageStates OK, ScalarFpCompareSelect OK, AppleEmbeddedPcieNvmeDartCow OK, IoMobileFramebufferDisp0 OK, AppleT700XTempSensor OK, RootfsDiscoveryAndStorage OK, T8010DartDirectL2AndApciePriority OK, AppleT8010Pmgr0x80230PsConvergence OK, AppleT8010PmgrVvfcPcoreSplit OK, T8010GpuFenderAndApcieCtrl OK, D10ApRangesAndS3eClass018002 OK\n";
    return 0;
}
