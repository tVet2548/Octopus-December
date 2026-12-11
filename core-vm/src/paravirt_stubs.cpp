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
    pmgrScratch_.clear();
    socMmioScratch_.clear();
}

uint64_t ParavirtStubRegistry::handleMmioRead(uint64_t paddr, uint8_t sizeBytes) {
    // 1. Apple T8010 PMGR Power & Clock Gate (0x20E020000..0x20E0FFFFF)
    if (paddr >= kD10ApPmgrBase && paddr < kD10ApPmgrBase + kD10ApPmgrSize) {
        intercepts_++;
        const uint64_t aligned = paddr & ~0x3ULL;
        auto it = pmgrScratch_.find(aligned);
        // Mirror requested power target nibble [3:0] into actual state [7:4] and ready bit 31
        const uint32_t val = (it != pmgrScratch_.end())
            ? it->second
            : 0x00000F0FU;
        if (sizeBytes == 8) {
            return static_cast<uint64_t>(val) | (static_cast<uint64_t>(val) << 32);
        }
        return val;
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

    // 4. Apple T8010 AMCC / MCC / KTRR (0x200000000..0x2007FFFFF) & WDT / General SoC MMIO
    if (paddr >= kD10ApSocMmioBase && paddr < kD10ApSocMmioEnd) {
        intercepts_++;
        const uint64_t aligned = paddr & ~0x3ULL;
        auto it = socMmioScratch_.find(aligned);
        if (it != socMmioScratch_.end()) {
            return it->second;
        }
        if (paddr >= kD10ApAmccBase && paddr < kD10ApAmccBase + kD10ApAmccSize) {
            // Return unlocked/ready non-stalling AMCC defaults unless guest wrote explicit bounds/locks
            const uint64_t off = paddr - kD10ApAmccBase;
            if ((off & 0xFFFULL) == 0x680ULL || (off & 0xFFFULL) == 0x684ULL) {
                return 0ULL; // RORGN_LOCK / KTRR unlocked
            }
            return 0ULL;
        }
        return 0ULL;
    }

    return 0ULL;
}

bool ParavirtStubRegistry::handleMmioWrite(uint64_t paddr, uint64_t value, uint8_t sizeBytes) {
    if (paddr >= kD10ApPmgrBase && paddr < kD10ApPmgrBase + kD10ApPmgrSize) {
        intercepts_++;
        const uint64_t aligned = paddr & ~0x3ULL;
        const uint64_t off = aligned - kD10ApPmgrBase;
        uint32_t nextVal = static_cast<uint32_t>(value);
        // Mirror requested power target nibble [3:0] into actual state [7:4] for PMGR PS registers
        // (0x80000..0x8FFFF relative to 0x20E020000, e.g. 0x20E0A0230), without corrupting
        // low bits of PLL/clock registers (0x40000..0x7FFFF).
        if (off >= 0x80000ULL && off < 0x90000ULL) {
            const uint32_t target = nextVal & 0xFU;
            nextVal = (nextVal & ~0xF0U) | (target << 4);
        }
        // Clear self-clearing PMGR busy/pending status bits (bit 30 = PS/PLL/clk pending, bit 25 = bypass/update).
        nextVal &= ~((1U << 30) | (1U << 25));
        if (pmgrScratch_.size() < 4096U || pmgrScratch_.count(aligned) > 0) {
            pmgrScratch_[aligned] = nextVal;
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
        uint64_t nextVal = (sizeBytes == 8) ? value : (value & 0xFFFFFFFFULL);
        // Apple T8010 ACC DVFM / perf-state control registers (0x202000000..0x203FFFFFF):
        // clear self-clearing busy bits polled by AppleT8010PMGR while preserving enable/config bits.
        if (paddr >= 0x202000000ULL && paddr < 0x204000000ULL) {
            const uint64_t accOff = aligned & 0xFFFFFFULL;
            if (accOff == 0x00F20020ULL) {
                nextVal &= ~((1ULL << 31) | (1ULL << 7) | (1ULL << 6) | (1ULL << 5));
            } else if (accOff == 0x00410020ULL) {
                nextVal &= ~(1ULL << 11);
            }
        }
        if (socMmioScratch_.size() < 4096U || socMmioScratch_.count(aligned) > 0) {
            socMmioScratch_[aligned] = nextVal;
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
