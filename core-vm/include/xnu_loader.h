#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace iosvm {

struct AppleBootVideo {
    uint64_t v_baseAddr;
    uint64_t v_display;
    uint64_t v_rowBytes;
    uint64_t v_width;
    uint64_t v_height;
    uint64_t v_depth;
};

struct AppleArm64BootArgs {
    uint16_t revision;
    uint16_t version;
    uint64_t virtBase;
    uint64_t physBase;
    uint64_t memSize;
    uint64_t topOfKernelData;
    AppleBootVideo video;
    uint32_t machineType;
    uint64_t deviceTreeP;
    uint32_t deviceTreeLength;
    char commandLine[256];
    uint64_t bootFlags;
    uint64_t memSizeActual;
};

static_assert(offsetof(AppleArm64BootArgs, virtBase) == 8, "XNU boot_args virtBase offset mismatch");
static_assert(offsetof(AppleArm64BootArgs, deviceTreeP) == 96, "XNU boot_args deviceTreeP offset mismatch");
static_assert(offsetof(AppleArm64BootArgs, bootFlags) == 368, "XNU boot_args bootFlags offset mismatch");
static_assert(sizeof(AppleArm64BootArgs) == 384, "XNU boot_args size mismatch");

struct DtMmioRegion {
    std::string label;
    uint64_t physBase = 0;
    uint64_t sizeBytes = 0;
};

struct DtApcieRangeWindow {
    uint32_t flags = 0;
    uint64_t pciBase = 0;
    uint64_t cpuBase = 0;
    uint64_t sizeBytes = 0;
};

struct DtApcieBridgeInfo {
    std::string name;
    uint32_t portIndex = 0;
    uint32_t devNum = 0;
    uint32_t bridgeVendorId = 0x106BU;
    uint32_t bridgeDeviceId = 0x1003U;
    uint32_t endpointVendorId = 0x106BU;
    uint32_t endpointDeviceId = 0x2003U;
    uint32_t endpointClassCode = 0x018002U; // Apple S3E Mass Storage / NVMe (matches IOPCIClassMatch 0x01800200&0xffffff00)
    uint32_t msiVectorOffset = 0;
    uint32_t msiVectorsCount = 0;
    std::string endpointName;
    std::string endpointCompat;
    std::vector<uint32_t> interrupts;
    std::vector<DtMmioRegion> regions;
};

struct DtDartDeviceInfo {
    std::string name;
    std::string compatible;
    std::vector<DtMmioRegion> regions;
    std::vector<uint32_t> interrupts;
};

struct LoadedXnuImage {
    bool ok = false;
    std::string sourceFormat; // "macho-raw", "macho-patched", "complzss-decoded", "lzfse-decoded"
    uint64_t entryPcVirt = 0;
    uint64_t entryPcPhys = 0;
    uint64_t kernelVirtBase = 0;
    uint64_t kernelPhysBase = 0;
    uint64_t bootArgsPhys = 0;
    uint64_t topOfKernelPhys = 0;
    uint32_t segmentsMapped = 0;
    bool hasDeviceTree = false;
    uint64_t deviceTreeVirt = 0;
    uint64_t deviceTreePhys = 0;
    uint32_t deviceTreeBytes = 0;
    std::string deviceTreeModel;
    bool hasCpu0Node = false;
    uint32_t cpuNodeCount = 0;
    uint64_t bootCpuReg = 0;
    uint32_t bootCpuId = 0;
    std::string bootCpuState;
    bool cpu0StatePatched = false;
    uint32_t dtClearedExternalFlags = 0;
    uint64_t bootCpuTimebaseHz = 0;
    uint64_t bootCpuFixedHz = 0;
    uint64_t bootCpuPeripheralHz = 0;
    uint64_t bootCpuBusHz = 0;
    uint64_t bootCpuMemoryHz = 0;
    uint32_t dtPatchedClockProps = 0;
    bool hasChosenNode = false;
    uint32_t chosenRandomSeedLen = 0;
    bool chosenRandomSeedNonZero = false;
    uint32_t chosenPatchedProps = 0;
    uint32_t chosenNvramLen = 0;
    uint32_t chosenZeroLenProps = 0;
    bool hasArmIoNode = false;
    uint32_t armIoNodesScanned = 0;
    uint32_t armIoClockPropsPatched = 0;
    uint32_t armIoClkFreqArrayCount = 0;
    uint32_t armIoClkFreqArrayPatched = 0;
    uint32_t armIoClkFreqArrayZeroLeft = 0;
    bool hasWdtNode = false;
    bool wdtHasClockIds = false;
    uint32_t wdtClockId0 = 0;
    std::string wdtClockIdsStr;
    uint64_t wdtClockBeforeHz = 0;
    uint64_t wdtClockAfterHz = 0;
    uint64_t wdtRegPhys = 0;
    uint64_t wdtRegSize = 0;
    bool hasPmgrNode = false;
    uint64_t pmgrRegPhys = 0;
    uint64_t pmgrRegSize = 0;
    uint32_t pmgrBridgeCount = 0;
    uint32_t pmgrOptionalBridgeMaskBefore = 0;
    uint32_t pmgrOptionalBridgeMaskAfter = 0;
    uint32_t pmgrPerfDomainsCount = 0;
    uint32_t pmgrVoltageStatesPatched = 0;
    std::string pmgrVoltageStatesDiag;
    uint32_t pmgrMcxFastCpuFreqMhz = 0;
    bool pmgrMcxFastStateFound = false;
    bool hasAicNode = false;
    uint64_t aicRegPhys = 0;
    uint64_t aicRegSize = 0;
    uint32_t aicIpidMaskLenBefore = 0;
    uint32_t aicIpidMaskLenAfter = 0;
    bool hasApcieNode = false;
    uint64_t apcieEcamBase = 0;
    uint64_t apcieEcamSize = 0;
    std::vector<DtMmioRegion> apcieCtrlRegions;
    std::vector<DtApcieRangeWindow> apcieRanges;
    std::vector<uint32_t> apcieInterrupts;
    std::vector<DtApcieBridgeInfo> apcieBridges;
    std::vector<DtDartDeviceInfo> dartDevices;
    bool hasDisp0Node = false;
    std::vector<DtMmioRegion> disp0Regions;
    std::vector<uint32_t> disp0Interrupts;
    uint32_t disp0Width = 0;
    uint32_t disp0Height = 0;
    std::vector<DtMmioRegion> tempSensorRegions;
    std::string armIoPatchedNodesList;
    std::string errorMessage;
};

struct IosSandboxInspection {
    bool kernelPresent = false;
    bool kernelRealMacho = false;
    bool kernelNeedsProcessing = false;
    std::string kernelSourceFile;
    std::string kernelFormat; // "macho-raw", "complzss", "lzfse-bvx2", "im4p-encrypted", "invalid", "missing"
    uint64_t kernelBytes = 0;
    uint64_t kernelEntryVirt = 0;
    uint32_t kernelSegmentsCount = 0;
    std::string kernelDetail;

    bool deviceTreePresent = false;
    bool deviceTreeValid = false;
    std::string deviceTreeFormat;
    std::string deviceTreeModel;
    std::string deviceTreeCompatible;
    uint32_t deviceTreeCpuCount = 0;
    bool deviceTreeCpu0Valid = false;

    bool rootfsPresent = false;
    bool rootfsRawReady = false;
    std::string rootfsFile;
    std::string rootfsFormat; // "gpt-raw", "hfsplus-raw", "apfs-raw", "udif-koly-dmg", "unknown", "missing"
    uint64_t rootfsBytes = 0;

    bool setupBypassReady = false;
    uint32_t paravirtOverridesCount = 0;
    bool readyToBoot = false;
    std::string summaryVi;

    std::string toJson() const;
};

struct RootfsCandidateInfo {
    bool present = false;
    bool rawReady = false;
    std::string path;
    std::string fileName;
    std::string format; // "gpt-raw", "hfsplus-raw", "apfs-raw", "udif-koly-dmg", "unknown", "invalid", "unreadable", "missing"
    uint64_t sizeBytes = 0;
    uint32_t lbaSize = 512U;
};

/// Discovers and validates the best raw RootFS image (ios11_rootfs.img / rootfs.img / disk0.img)
/// in `sandboxRoot`, `sandboxRoot/firmware/`, `sandboxRoot/rootfs/`, or an explicit preferred path.
RootfsCandidateInfo discoverBestRootfsCandidate(
    const std::string& sandboxRoot,
    const std::string& preferredPath = "");

/// Unwraps ASN.1 DER IMG4/IM4P container if present.
/// Sets outEncrypted=true if a KBAG / encrypted keybag header is detected alongside non-MachO ciphertext.
bool unwrapIm4pContainer(const std::vector<uint8_t>& input,
                         std::vector<uint8_t>& outPayload,
                         std::string& outTag,
                         bool& outEncrypted);

/// Decodes Apple `complzss` compressed kernel payload into raw bytes.
bool decodeAppleComplzss(const std::vector<uint8_t>& input,
                         std::vector<uint8_t>& outRaw,
                         std::string& outError);

/// Decodes Apple LZFSE (`bvx2` / `bvx1` / `bvxn` / `bvx-`) payload when built with LZFSE.
bool decodeAppleLzfse(const std::vector<uint8_t>& input,
                      std::vector<uint8_t>& outRaw,
                      std::string& outError);

/// Inspects `ios11_sandbox` artifacts strictly without faking readiness.
IosSandboxInspection inspectIosSandboxArtifacts(const std::string& sandboxRoot);

/// Processes raw / IM4P / complzss / bvx2 firmware files in `ios11_sandbox/firmware/` into
/// validated `kernelcache.raw` + `devicetree.d10ap.raw`, seeds Setup Wizard bypass plists,
/// and returns updated honest inspection results.
IosSandboxInspection processIosSandboxArtifacts(const std::string& sandboxRoot);

/// Loads verified ARM64 Mach-O XNU kernelcache + DeviceTree into guest physical RAM (`guestRam`, `guestRamSize`).
/// Fails with explicit diagnostic error if no valid real ARM64 Mach-O kernelcache can be decoded.
LoadedXnuImage loadXnuKernelIntoGuestRam(
    const std::string& sandboxRoot,
    uint8_t* guestRam,
    size_t guestRamSize,
    uint64_t guestPhysBase,
    bool verboseBoot,
    bool safeMode);

} // namespace iosvm
