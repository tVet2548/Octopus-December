#include "d10ap_machine.h"
#include "dual_logger.h"
#include "sandbox_ffi.h"
#include "vm_config.h"
#include "xnu_loader.h"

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
    std::string full;
    if (rel.rfind("/../", 0) == 0) {
        full = gSandboxRoot + "/" + rel.substr(4);
    } else {
        full = gSandboxRoot + "/rootfs" + rel;
    }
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
    root.children = {cpus, chosen};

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

    // Inspect materialized DeviceTree directly in Guest RAM
    const uint64_t dtOff = img.deviceTreePhys - kGuestDramBase;
    DtNode ramDt;
    size_t parsePos = 0;
    assert(parseDt(ram.data() + dtOff, img.deviceTreeBytes, parsePos, ramDt));
    assert(parsePos == img.deviceTreeBytes);

    const DtNode* ramCpus = nullptr;
    const DtNode* ramChosen = nullptr;
    for (const auto& c : ramDt.children) {
        const auto* nm = findProp(c, "name");
        if (!nm) continue;
        const std::string nameStr(reinterpret_cast<const char*>(nm->val.data()));
        if (nameStr == "cpus") {
            ramCpus = &c;
        } else if (nameStr == "chosen") {
            ramChosen = &c;
        }
    }
    assert(ramCpus != nullptr);
    assert(ramCpus->children.size() == 2U);
    const auto* ramCpusTb = findProp(*ramCpus, "timebase-frequency");
    assert(ramCpusTb && ramCpusTb->val.size() == 4 && readLe32(ramCpusTb->val.data()) == 24000000U);

    const auto* ramCpu0Tb = findProp(ramCpus->children[0], "timebase-frequency");
    const auto* ramCpu0Clk = findProp(ramCpus->children[0], "clock-frequency");
    assert(ramCpu0Tb && ramCpu0Tb->val.size() == 4 && readLe32(ramCpu0Tb->val.data()) == 24000000U);
    assert(ramCpu0Clk && ramCpu0Clk->val.size() == 4 && readLe32(ramCpu0Clk->val.data()) == 2340000000U);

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
    assert(ramBootArgs && std::string(reinterpret_cast<const char*>(ramBootArgs->val.data())) == "-v serial=3 debug=0x14e");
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

    fs::remove_all(tempRoot, ec);
    std::cout << "d10ap_verify PASSED: timebase=24000000Hz patched (32/64-bit), CNTFRQ/CNTPCT/CNTVCT/CTL verified, /chosen random-seed=64B + nvram=8192B verified, prealigned-mmap OK, Kryo280 pin + UART OK, snapshot round-trip OK, ARM64 ISA (CLZ/CLS/PMULL/SHL/ScalarFP/FixedPt) OK\n";
    return 0;
}
