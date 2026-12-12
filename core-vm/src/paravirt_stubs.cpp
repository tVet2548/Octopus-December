#include "paravirt_stubs.h"
#include "vm_config.h"

namespace iosvm {

const std::vector<ParavirtStubDescriptor>& ParavirtStubRegistry::catalog() {
    static const std::vector<ParavirtStubDescriptor> kCatalog = {
        // Apple Telemetry, Analytics & Crash Reporting (high CPU/RAM overhead)
        {"awdd", "/usr/libexec/awdd", StubCategory::TelemetryAndAnalytics, 42, "No-op XPC reply (metrics dropped locally)"},
        {"aggregated", "/System/Library/PrivateFrameworks/AggregateDictionary.framework/Support/aggregated", StubCategory::TelemetryAndAnalytics, 36, "Returns empty metric store OK"},
        {"SubmitDiagInfo", "/System/Library/PrivateFrameworks/CrashReporterSupport.framework/SubmitDiagInfo", StubCategory::TelemetryAndAnalytics, 24, "Drops Apple diagnostic upload immediately"},
        {"ReportCrash", "/System/Library/CoreServices/ReportCrash", StubCategory::TelemetryAndAnalytics, 48, "Suppresses heavy symbolication/cores"},
        {"symptomsd", "/usr/libexec/symptomsd", StubCategory::TelemetryAndAnalytics, 38, "Returns healthy Wi-Fi 10.0.2.15 link quality"},
        {"diagnosticd", "/usr/libexec/diagnosticd", StubCategory::TelemetryAndAnalytics, 28, "Redirects trace sink without buffering"},
        {"analyticsd", "/System/Library/PrivateFrameworks/CoreAnalytics.framework/Support/analyticsd", StubCategory::TelemetryAndAnalytics, 32, "Returns XPC ACK without telemetry queueing"},
        {"duetexpertd", "/usr/libexec/duetexpertd", StubCategory::TelemetryAndAnalytics, 40, "Disables proactive ML background scoring"},

        // Apple SoC Power / Thermal Loops (non-existent on Snapdragon 835)
        {"powerd", "/System/Library/CoreServices/powerd.bundle/powerd", StubCategory::PowerAndThermal, 18, "Reports steady AC/Battery 100% online"},
        {"thermalmonitord", "/usr/libexec/thermalmonitord", StubCategory::PowerAndThermal, 16, "Reports nominal 31.0C SoC thermal zone"},

        // Unsupported Apple Hardware Daemons (modem, SEP/TouchID, BT, NFC, GPS)
        {"CommCenter", "/System/Library/Frameworks/CoreTelephony.framework/Support/CommCenter", StubCategory::UnsupportedAppleHardware, 54, "Airplane/Wi-Fi-only stub; data routed via libslirp"},
        {"locationd", "/usr/libexec/locationd", StubCategory::UnsupportedAppleHardware, 28, "Returns kCLErrorLocationUnknown cleanly"},
        {"biometrickitd", "/usr/libexec/biometrickitd", StubCategory::UnsupportedAppleHardware, 22, "Reports Touch ID unavailable (no SEP panic)"},
        {"bluetoothd", "/usr/sbin/bluetoothd", StubCategory::UnsupportedAppleHardware, 18, "HCI UART offline stub"},
        {"nfcd", "/usr/libexec/nfcd", StubCategory::UnsupportedAppleHardware, 14, "Stockholm NFC controller absent stub"},
        {"WirelessRadioManagerd", "/usr/sbin/WirelessRadioManagerd", StubCategory::UnsupportedAppleHardware, 14, "Wi-Fi active via VirtIO-Slirp 10.0.2.15"},

        // Apple Cloud, Activation & Setup Wizard Bypass
        {"mobileactivationd", "/usr/libexec/mobileactivationd", StubCategory::CloudAndActivation, 16, "Offline activated state stub"},
        {"cloudd", "/System/Library/PrivateFrameworks/CloudKitDaemon.framework/Support/cloudd", StubCategory::CloudAndActivation, 34, "CloudKit local stub"},
        {"purplebuddy", "/Applications/Setup.app/Setup", StubCategory::CloudAndActivation, 26, "Skips Setup Wizard (SetupDone=true)"},
    };
    return kCatalog;
}

const std::vector<const char*>& ParavirtStubRegistry::keptEssentialServices() {
    static const std::vector<const char*> kKept = {
        "launchd",
        "xpcproxy",
        "backboardd",
        "SpringBoard",
        "configd",
        "mDNSResponder",
        "UserEventAgent",
        "installd",
        "containermanagerd",
    };
    return kKept;
}

void ParavirtStubRegistry::reset(bool stubsEnabled, bool slirpWifiEnabled) {
    enabled_ = stubsEnabled;
    slirpWifiEnabled_ = slirpWifiEnabled;
    intercepts_ = 0;
    pmgrBase_ = kD10ApPmgrBase;
    pmgrSize_ = kD10ApPmgrSize;
    pmgrScratch_.clear();
    socMmioScratch_.clear();
}

void ParavirtStubRegistry::setPmgrRegion(uint64_t physBase, uint64_t sizeBytes) {
    if (physBase != 0ULL) {
        pmgrBase_ = physBase;
        pmgrSize_ = (sizeBytes >= 0x10000ULL) ? sizeBytes : 0x100000ULL;
    } else {
        pmgrBase_ = kD10ApPmgrBase;
        pmgrSize_ = kD10ApPmgrSize;
    }
}

namespace {

inline bool isPmgrWindowAddr(uint64_t paddr, uint64_t pmgrBase, uint64_t pmgrSize) {
    // Keep 0x20E000000..0x20E01FFFF (T8010 PLL0..PLL5/low regs) on raw socMmioScratch_
    // (0x0 initial, no bit-30/25 clearing) so AppleT8010PMGR clock/PLL checks are never
    // polluted by 0x00000F0F or cleared status bits.
    const uint64_t dtStart = (pmgrBase != 0ULL) ? pmgrBase : kD10ApPmgrBase;
    const uint64_t dtEnd = dtStart + ((pmgrSize > 0ULL) ? pmgrSize : kD10ApPmgrSize);
    const uint64_t winStart = kD10ApPmgrBase; // 0x20E020000
    const uint64_t winEnd = (dtEnd > 0x20E100000ULL) ? dtEnd : 0x20E100000ULL;
    return paddr >= winStart && paddr < winEnd;
}

inline bool isPmgrPsRegAddr(uint64_t aligned, uint64_t pmgrBase, uint64_t pmgrSize) {
    // Real Apple T8010 DT places /arm-io/pmgr at 0x20E000000 (+0x100000), putting
    // device PS registers (including APCIE/S3E at +0x80230) in the 4 KiB bank
    // 0x20E080000..0x20E080FFF. Keep 0x20E081000..0x20E08FFFF (thermal/misc/powergate)
    // untouched so non-PS registers and temp-sensors are not corrupted.
    if (aligned >= 0x20E080000ULL && aligned < 0x20E081000ULL) {
        return true;
    }
    if (aligned >= kD10ApPmgrBase + 0x80000ULL && aligned < kD10ApPmgrBase + 0x81000ULL) {
        return true;
    }
    if (pmgrBase != 0ULL && pmgrSize > 0x80000ULL) {
        const uint64_t psEnd = pmgrBase + ((pmgrSize < 0x81000ULL) ? pmgrSize : 0x81000ULL);
        if (aligned >= pmgrBase + 0x80000ULL && aligned < psEnd) {
            return true;
        }
    }
    return false;
}

} // namespace

uint64_t ParavirtStubRegistry::handleMmioRead(uint64_t paddr, uint8_t sizeBytes) {
    // 1. Apple T8010 PMGR Power & Clock Gate (0x20E020000..0x20E0FFFFF / DT end)
    if (isPmgrWindowAddr(paddr, pmgrBase_, pmgrSize_)) {
        intercepts_++;
        const uint64_t aligned = paddr & ~0x3ULL;
        auto readWord = [&](uint64_t wAligned) -> uint32_t {
            auto it = pmgrScratch_.find(wAligned);
            if (it != pmgrScratch_.end()) {
                return it->second;
            }
            // Initial unread PS state starts clean OFF & converged ([7:4] ACTUAL_PS == [3:0] TARGET_PS == 0,
            // busy=0) rather than 0x000000FFU, preventing AppleT8010PMGR::REQUIRE mismatches against
            // refcount=0 unpowered devices while still exiting the `EOR W8, W0, W0, LSR #4` loop cleanly.
            return isPmgrPsRegAddr(wAligned, pmgrBase_, pmgrSize_) ? 0x00000000U : 0x00000F0FU;
        };
        const uint32_t lo = readWord(aligned);
        if (sizeBytes == 8U) {
            const uint32_t hi = readWord(aligned + 4ULL);
            return static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
        }
        if (sizeBytes < 4U) {
            const uint32_t shift = static_cast<uint32_t>((paddr & 3ULL) * 8ULL);
            const uint32_t mask = (sizeBytes == 1U) ? 0xFFU : 0xFFFFU;
            return (lo >> shift) & mask;
        }
        return lo;
    }

    // 2. Apple PMU / GPIO / Battery (0x20E140000)
    if (paddr >= kD10ApPmuGpioBase && paddr < kD10ApPmuGpioBase + kD10ApPmuGpioSize) {
        intercepts_++;
        const uint64_t off = paddr - kD10ApPmuGpioBase;
        if (off == 0x0000) return 100ULL;    // Battery SOC = 100%
        if (off == 0x0004) return 4200ULL;   // Battery voltage = 4200 mV
        if (off == 0x0008) return 1ULL;      // External AC charger online
        if (off == 0x000C) return 3100ULL;   // SoC temp 31.00 C
        return 1ULL;
    }

    // 3. Paravirt Symbiotic Service Bridge (0x20F000000)
    if (paddr >= kD10ApParavirtBase && paddr < kD10ApParavirtBase + kD10ApParavirtSize) {
        intercepts_++;
        const uint64_t off = paddr - kD10ApParavirtBase;
        const auto s = summary();
        switch (off) {
            case 0x0000: return 0x54535650ULL; // "PVST"
            case 0x0004: return 1ULL;          // Paravirt ABI v1
            case 0x0008: return s.stubbedServiceCount;
            case 0x000C: return s.estimatedRamSavedMiB;
            case 0x0010: return slirpWifiEnabled_ ? 0x0A00020FULL : 0ULL; // 10.0.2.15
            case 0x0014: return intercepts_;
            default:     return enabled_ ? 1ULL : 0ULL;
        }
    }

    // 4. Apple T8010 AMCC / MCC / KTRR (0x200000000..0x2007FFFFF) & WDT / GPIO / General SoC MMIO
    if (paddr >= kD10ApSocMmioBase && paddr < kD10ApSocMmioEnd) {
        intercepts_++;
        const uint64_t aligned = paddr & ~0x3ULL;
        auto readSocWord = [&](uint64_t wAligned) -> uint32_t {
            auto it = socMmioScratch_.find(wAligned);
            if (it != socMmioScratch_.end()) {
                return static_cast<uint32_t>(it->second & 0xFFFFFFFFULL);
            }
            if (wAligned >= 0x202000000ULL && wAligned < 0x204000000ULL &&
                (wAligned & 0xFFFFFFULL) == 0x00F20020ULL) {
                // iBoot hands off T8010 ACC DVFM control with an active boot P-state in [3:0] (>= 2).
                // Returning 0 causes AppleT8010PMGR::setPerfStateCPU() to compute ((0 & 0xF) - 2) & 0xFF = 0xFE,
                // indexing out of bounds in getPerfStateTableIndex() -> readACCReg64() line 1195 panic.
                return 0x00000002U;
            }
            if (wAligned >= kD10ApAmccBase && wAligned < kD10ApAmccBase + kD10ApAmccSize) {
                const uint64_t off = wAligned - kD10ApAmccBase;
                if ((off & 0xFFFULL) == 0x680ULL || (off & 0xFFFULL) == 0x684ULL) {
                    return 0U; // RORGN_LOCK / KTRR unlocked
                }
            }
            return 0U;
        };
        const uint32_t lo = readSocWord(aligned);
        if (sizeBytes == 8U) {
            const uint32_t hi = readSocWord(aligned + 4ULL);
            return static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
        }
        if (sizeBytes < 4U) {
            const uint32_t shift = static_cast<uint32_t>((paddr & 3ULL) * 8ULL);
            const uint32_t mask = (sizeBytes == 1U) ? 0xFFU : 0xFFFFU;
            return (lo >> shift) & mask;
        }
        return lo;
    }

    return 0ULL;
}

bool ParavirtStubRegistry::handleMmioWrite(uint64_t paddr, uint64_t value, uint8_t sizeBytes) {
    if (isPmgrWindowAddr(paddr, pmgrBase_, pmgrSize_)) {
        intercepts_++;
        const uint64_t aligned = paddr & ~0x3ULL;
        auto writePmgrWord = [&](uint64_t wAligned, uint32_t nextVal) {
            // Mirror requested TARGET_PS nibble [3:0] into ACTUAL_PS [7:4] for PMGR PS registers
            // (0x80000..0x8FFFF relative to DT PMGR base or 0x20E020000), without corrupting
            // low bits of PLL/clock registers (< 0x20E080000, e.g. 0x20E06014C).
            if (isPmgrPsRegAddr(wAligned, pmgrBase_, pmgrSize_)) {
                const uint32_t target = nextVal & 0xFU;
                nextVal = (nextVal & ~0xF0U) | (target << 4);
            }
            // Clear self-clearing PMGR busy/pending status bits (bit 30 = PS/PLL/clk pending, bit 25 = bypass/update).
            nextVal &= ~((1U << 30) | (1U << 25));
            if (pmgrScratch_.size() < 4096U || pmgrScratch_.count(wAligned) > 0) {
                pmgrScratch_[wAligned] = nextVal;
            }
        };
        if (sizeBytes == 8U) {
            writePmgrWord(aligned, static_cast<uint32_t>(value & 0xFFFFFFFFULL));
            writePmgrWord(aligned + 4ULL, static_cast<uint32_t>((value >> 32) & 0xFFFFFFFFULL));
        } else {
            uint32_t nextVal = static_cast<uint32_t>(value & 0xFFFFFFFFULL);
            if (sizeBytes < 4U) {
                const uint32_t shift = static_cast<uint32_t>((paddr & 3ULL) * 8ULL);
                const uint32_t mask = ((sizeBytes == 1U) ? 0xFFU : 0xFFFFU) << shift;
                auto it = pmgrScratch_.find(aligned);
                const uint32_t cur = (it != pmgrScratch_.end())
                    ? it->second
                    : (isPmgrPsRegAddr(aligned, pmgrBase_, pmgrSize_) ? 0x00000000U : 0x00000F0FU);
                nextVal = (cur & ~mask) | ((nextVal << shift) & mask);
            }
            writePmgrWord(aligned, nextVal);
        }
        return true;
    }

    if (paddr >= kD10ApPmuGpioBase && paddr < kD10ApPmuGpioBase + kD10ApPmuGpioSize) {
        intercepts_++;
        return true;
    }

    if (paddr >= kD10ApParavirtBase && paddr < kD10ApParavirtBase + kD10ApParavirtSize) {
        intercepts_++;
        return true;
    }

    if (paddr >= kD10ApSocMmioBase && paddr < kD10ApSocMmioEnd) {
        intercepts_++;
        const uint64_t aligned = paddr & ~0x3ULL;
        auto writeSocWord = [&](uint64_t wAligned, uint32_t nextVal) {
            // Apple T8010 ACC DVFM / perf-state control registers (0x202000000..0x203FFFFFF):
            // clear self-clearing busy bits polled by AppleT8010PMGR while preserving enable/config bits.
            if (wAligned >= 0x202000000ULL && wAligned < 0x204000000ULL) {
                const uint64_t accOff = wAligned & 0xFFFFFFULL;
                if (accOff == 0x00F20020ULL) {
                    nextVal &= ~((1U << 31) | (1U << 7) | (1U << 6) | (1U << 5));
                } else if (accOff == 0x00410020ULL) {
                    nextVal &= ~(1U << 11);
                }
            } else if (wAligned == 0x201D01000ULL) {
                // Apple T8010 GPU Fender MMIO (DT //arm-io/sgx reg[1] = 0x201D00000+0x20000):
                // AGXG9P (ProbeConfig / kick helpers) writes 0x11 / (x | 0x10) to +0x1000 and
                // spins on `LDR W8, [X0, #0x1000]; TBNZ W8, #4, .-4` until busy bit 4 clears.
                // Clear bit 4 while preserving [3:0] (e.g. 0x11 -> 0x01).
                nextVal &= ~(1U << 4);
            }
            if (socMmioScratch_.size() < 4096U || socMmioScratch_.count(wAligned) > 0) {
                socMmioScratch_[wAligned] = nextVal;
            }
        };
        if (sizeBytes == 8U) {
            writeSocWord(aligned, static_cast<uint32_t>(value & 0xFFFFFFFFULL));
            writeSocWord(aligned + 4ULL, static_cast<uint32_t>((value >> 32) & 0xFFFFFFFFULL));
        } else {
            uint32_t nextVal = static_cast<uint32_t>(value & 0xFFFFFFFFULL);
            if (sizeBytes < 4U) {
                const uint32_t shift = static_cast<uint32_t>((paddr & 3ULL) * 8ULL);
                const uint32_t mask = ((sizeBytes == 1U) ? 0xFFU : 0xFFFFU) << shift;
                auto it = socMmioScratch_.find(aligned);
                uint32_t cur = 0U;
                if (it != socMmioScratch_.end()) {
                    cur = static_cast<uint32_t>(it->second);
                } else if (aligned >= 0x202000000ULL && aligned < 0x204000000ULL &&
                           (aligned & 0xFFFFFFULL) == 0x00F20020ULL) {
                    cur = 0x00000002U;
                }
                nextVal = (cur & ~mask) | ((nextVal << shift) & mask);
            }
            writeSocWord(aligned, nextVal);
        }
        return true;
    }

    return false;
}

ParavirtStubSummary ParavirtStubRegistry::summary() const {
    ParavirtStubSummary out{};
    out.enabled = enabled_;
    out.slirpWifiReady = slirpWifiEnabled_;
    out.mmioIntercepts = intercepts_;
    if (!enabled_) {
        return out;
    }
    for (const auto& entry : catalog()) {
        out.stubbedServiceCount++;
        out.estimatedRamSavedMiB += entry.savedRamMiB;
        if (entry.category == StubCategory::TelemetryAndAnalytics ||
            entry.category == StubCategory::PowerAndThermal) {
            out.telemetryStubCount++;
        } else {
            out.hardwareStubCount++;
        }
    }
    return out;
}

} // namespace iosvm
