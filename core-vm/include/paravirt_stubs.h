#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace iosvm {

enum class StubCategory {
    TelemetryAndAnalytics,
    PowerAndThermal,
    UnsupportedAppleHardware,
    CloudAndActivation,
};

struct ParavirtStubDescriptor {
    const char* daemonName;
    const char* guestBinaryPath;
    StubCategory category;
    uint32_t savedRamMiB;
    const char* responseBehavior;
};

struct ParavirtStubSummary {
    bool enabled = true;
    bool slirpWifiReady = true;
    uint32_t stubbedServiceCount = 0;
    uint32_t telemetryStubCount = 0;
    uint32_t hardwareStubCount = 0;
    uint32_t estimatedRamSavedMiB = 0;
    uint64_t mmioIntercepts = 0;
};

class ParavirtStubRegistry {
public:
    void reset(bool stubsEnabled, bool slirpWifiEnabled);
    void setPmgrRegion(uint64_t physBase, uint64_t sizeBytes);

    /// Handles guest MMIO reads to PMGR (0x20E000000/0x20E020000), PMU/GPIO (0x20E140000),
    /// AMCC/KTRR/WDT SoC MMIO (0x200000000..0x280000000), and Paravirt Bridge (0x20F000000).
    uint64_t handleMmioRead(uint64_t paddr, uint8_t sizeBytes);

    /// Handles guest MMIO writes to PMGR/PMU/SoC MMIO/Paravirt Bridge without stalling XNU.
    bool handleMmioWrite(uint64_t paddr, uint64_t value, uint8_t sizeBytes);

    ParavirtStubSummary summary() const;

    static const std::vector<ParavirtStubDescriptor>& catalog();
    static const std::vector<const char*>& keptEssentialServices();

private:
    bool enabled_ = true;
    bool slirpWifiEnabled_ = true;
    uint64_t intercepts_ = 0;
    uint64_t pmgrBase_ = 0x20E020000ULL;
    uint64_t pmgrSize_ = 0xE0000ULL;
    std::unordered_map<uint64_t, uint32_t> pmgrScratch_;
    std::unordered_map<uint64_t, uint64_t> socMmioScratch_;
};

} // namespace iosvm
