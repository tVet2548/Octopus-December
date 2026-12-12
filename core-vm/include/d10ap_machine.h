#pragma once

#include "paravirt_stubs.h"
#include "slirp_net.h"
#include "touch_mapper.h"
#include "vm_config.h"
#include "watchdog.h"
#include "xnu_loader.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace iosvm {

struct VmBootConfig {
    std::string sandboxRoot;
    std::string rootfsPath;
    bool verboseBoot = false;
    bool hostWifiSlirp = true;
    bool dummyStubsEnabled = true;
    bool watchdogAutoAbort30s = true;
    bool safeMode = false;
    bool reduceShaderLoad = true;
    uint32_t vcpuCount = 2;
};

struct VmRuntimeStatus {
    bool running = false;
    std::string sourceFormat;
    uint64_t instructionsExecuted = 0;
    uint64_t uptimeMs = 0;
    uint64_t uartLinesEmitted = 0;
    uint64_t gpuFramesPresented = 0;
    uint64_t guestFbWrites = 0;
    uint64_t guestPc = 0;
    bool mmuEnabled = false;
    uint32_t unhandledOpcode = 0;
    uint64_t unhandledOpcodePc = 0;
    uint32_t vcpuThreads = 0;
    bool springBoardReady = false;
    bool guestOwnsFramebuffer = false;
    bool displayAsleep = false;
    uint32_t guestVolumePercent = 65;
    bool blurStubbedActive = true;
    SlirpStats slirp;
    ParavirtStubSummary paravirtStubs;
    WatchdogSnapshot watchdog;
    std::string haltReason;
    std::string lastError;
};

struct SnapshotResult {
    bool ok = false;
    uint64_t fileBytes = 0;
    uint32_t dirtyBlocks = 0;
    uint64_t elapsedMs = 0;
    std::string messageVi;
};

class D10ApMachine {
public:
    D10ApMachine() = default;
    ~D10ApMachine();

    D10ApMachine(const D10ApMachine&) = delete;
    D10ApMachine& operator=(const D10ApMachine&) = delete;

    bool start(const VmBootConfig& cfg);
    void stop();

    void sendVirtualKey(const std::string& keyName);
    void sendTextInput(const std::string& utf8Text);
    bool syncClipboardFromAndroid(const std::string& utf8Text);
    std::string readGuestClipboard();
    bool runSlirpProbe(std::string& outSummary);

    SnapshotResult saveSnapshot(const std::string& snapshotPath);
    SnapshotResult loadSnapshot(const std::string& snapshotPath, const VmBootConfig& cfg);

    void setReduceShaderLoad(bool reduce);
    bool copyGuestFramebuffer(std::vector<uint8_t>& outRgba);
    void notifyGpuFramePresented();
    void dispatchGuestTouches(const std::vector<MappedTouchPoint>& points);

    VmRuntimeStatus status() const;

private:
    struct InsnTraceEntry {
        uint64_t pc = 0;
        uint32_t insn = 0;
        uint64_t esrEl1 = 0;
        uint64_t farEl1 = 0;
    };

    static constexpr size_t kTraceRingCapacity = 256U;

    struct SwTlbEntry {
        uint64_t vaPage = ~0ULL;
        uint64_t epoch = 0ULL;
        uint64_t paPage = 0ULL;
        uint8_t* hostPtr = nullptr;
    };

    struct SwTlbCache {
        static constexpr size_t kEntries = 1024U;
        std::array<SwTlbEntry, kEntries> entries{};
        uint64_t ifetchVaPage = ~0ULL;
        uint64_t ifetchEpoch = 0ULL;
        uint64_t ifetchDramOffPage = ~0ULL;
        const uint8_t* ifetchHostPage = nullptr;
    };

    enum class FastOpKind : uint8_t {
        None = 0,
        Nop,
        B,
        BCond,
        Cbz,
        Tbz,
        BrReg,
        Adr,
        MovImm,
        AddSubImm,
        AddSubReg,
        LogicReg,
        LogicImm,
        Bitfield,
        LdrStrImm,
        LdrStrReg,
        LdpStpGpr
    };

    struct FastDecodeEntry {
        uint64_t pc = ~0ULL;
        uint32_t insn = 0U;
        FastOpKind kind = FastOpKind::None;
        uint8_t flags = 0U;
        uint8_t rd = 0U;
        uint8_t rn = 0U;
        uint8_t rm = 0U;
        uint8_t rt2 = 0U;
        uint8_t aux = 0U;
        uint8_t pad = 0U;
        int64_t imm = 0LL;
    };

    struct FastDecodeCache {
        static constexpr size_t kEntries = 8192U;
        std::array<FastDecodeEntry, kEntries> entries{};
    };

    struct Arm64VcpuState {
        uint32_t cpuId = 0;
        uint64_t mpidrEl1 = 0x80000000ULL;
        std::array<uint64_t, 31> x{}; // x0..x30 (x29=FP, x30=LR)
        std::array<uint64_t, 32> vLo{}; // SIMD/FP V0..V31 bits [63:0]
        std::array<uint64_t, 32> vHi{}; // SIMD/FP V0..V31 bits [127:64]
        uint32_t fpcr = 0;
        uint32_t fpsr = 0;
        uint64_t sp = 0;    // SP_EL1
        uint64_t spEl0 = 0; // SP_EL0
        uint64_t pc = 0;
        uint32_t nzcv = 0; // bit 31=N, 30=Z, 29=C, 28=V
        uint32_t daif = 0x3C0U;
        uint32_t spSel = 1U;
        uint64_t tpidrEl0 = 0;
        uint64_t tpidrRoEl0 = 0;
        uint64_t tpidrEl1 = 0;
        uint64_t ttbr0El1 = 0;
        uint64_t ttbr1El1 = 0;
        uint64_t tcrEl1 = 0;
        uint64_t mairEl1 = 0;
        uint64_t amairEl1 = 0;
        uint64_t sctlrEl1 = 0;
        uint64_t actlrEl1 = 0;
        uint64_t cpacrEl1 = 0x300000ULL;
        uint64_t vbarEl1 = 0;
        uint64_t elrEl1 = 0;
        uint64_t spsrEl1 = 0;
        uint64_t esrEl1 = 0;
        uint64_t farEl1 = 0;
        uint64_t parEl1 = 0;
        uint64_t afsr0El1 = 0;
        uint64_t afsr1El1 = 0;
        uint64_t csselrEl1 = 0;
        uint64_t cntkctlEl1 = 0;
        uint64_t cntpCtlEl0 = 0;
        uint64_t cntpCvalEl0 = 0;
        uint64_t cntvCtlEl0 = 0;
        uint64_t cntvCvalEl0 = 0;
        uint64_t pmcrEl0 = 0;
        uint64_t pmcntenEl0 = 0;
        uint64_t contextidrEl1 = 0;
        std::array<uint64_t, 64> implDefKeys{};
        std::array<uint64_t, 64> implDefVals{};
        uint32_t implDefCount = 0;
        std::array<InsnTraceEntry, kTraceRingCapacity> traceRing{};
        uint64_t traceWriteSeq = 0;
        bool exclusiveValid = false;
        uint64_t exclusiveAddr = 0;
        uint64_t exclusivePaGranule = ~0ULL;
        uint32_t trapLogCount = 0;
        uint32_t mmuFaultLogCount = 0;
        bool inEarlyTrapDispatch = false;
        uint64_t lastTrapPc = 0;
        std::string lastTrapMsg;
        std::string lastTrapPanic;
        bool wfiWaiting = false;
        bool halted = false;
        uint64_t tlbEpoch = 1ULL;
        SwTlbCache* tlb = nullptr; // non-owning per-thread cache bound in runCpuLoop()
    };

    struct AicState {
        std::array<uint32_t, 16> irqPending{};
        std::array<uint32_t, 16> irqMask{};
        std::array<uint32_t, 512> targetCpu{};
        uint32_t numExtInts = 256U;

        AicState() {
            irqMask.fill(0xFFFFFFFFU);
            targetCpu.fill(1U);
        }
    };

    struct AicMmioRegs {
        uint64_t basePhys = kD10ApAicBase;
        uint64_t sizeBytes = kD10ApAicSize;
    };

    struct NvmeMmioRegs {
        uint64_t lba = 0;
        uint64_t dmaPhys = 0;
        uint32_t sectorCount = 0;
        uint32_t lastStatus = 1;
    };

    struct SlirpNicMmioRegs {
        uint64_t txDmaPhys = 0;
        uint32_t txLen = 0;
        uint64_t rxDmaPhys = 0;
        std::vector<uint8_t> stagedRxFrame;
    };

    struct WdtMmioRegs {
        uint64_t basePhys = kD10ApWdtBase;
        uint64_t sizeBytes = kD10ApWdtSize;
        std::array<uint32_t, 128> regs{}; // 0x000..0x1FC (Chip WDT + Sys WDT)
        bool initializedLogged = false;
    };

    struct DartMmioInstance {
        std::string name;
        std::string compatible;
        bool isDisp0 = false;
        bool isApcie = false;
        std::vector<DtMmioRegion> regions;
        std::vector<uint32_t> interrupts;
        std::unordered_map<uint64_t, uint32_t> regs;
        std::array<uint32_t, 64> streamTcr{};
        std::array<uint64_t, 64> streamTtbr{};
        std::vector<uint64_t> candidateTtbrs;
        uint32_t dartLogCount = 0U;
    };

    struct NvmeQueuePair {
        uint64_t sqBase = 0ULL;
        uint64_t cqBase = 0ULL;
        uint32_t sqSize = 0U;
        uint32_t cqSize = 0U;
        uint32_t sqHead = 0U;
        uint32_t sqTail = 0U;
        uint32_t cqHead = 0U;
        uint32_t cqTail = 0U;
        uint16_t cqPhase = 1U;
        uint16_t irqVector = 0U;
        bool sqActive = false;
        bool cqActive = false;
        bool cqIrqEnabled = false;
    };

    struct NvmePciControllerState {
        bool present = true;
        uint64_t bar0PciAddr = 0ULL;
        bool bar0Assigned = false;
        uint16_t command = 0U; // Bit 1 MemEn, Bit 2 BME, Bit 10 IntDisable
        uint16_t msiMsgCtrl = (5U << 1) | (1U << 7); // 64-bit, up to 32 vectors
        uint32_t msiAddrLo = 0U;
        uint32_t msiAddrHi = 0U;
        uint16_t msiData = 0U;
        uint8_t cacheLineSize = 16U;
        uint8_t intLine = 0U;
        uint16_t pmCsr = 0U;

        uint32_t intMask = 0U;
        uint32_t cc = 0U;
        uint32_t csts = 0U;
        uint32_t aqa = 0U;
        uint64_t asq = 0ULL;
        uint64_t acq = 0ULL;
        uint32_t pageShift = 12U;
        uint32_t iosqes = 6U;
        uint32_t iocqes = 4U;
        uint32_t numQueuesFeature = (15U << 16) | 15U;
        uint32_t writeCacheFeature = 1U;
        uint32_t irqCoalescingFeature = 0U;
        uint32_t asyncEventCfgFeature = 0U;
        std::array<NvmeQueuePair, 32> queues{};
        std::unordered_map<uint64_t, uint32_t> vendorRegs;
        uint32_t mmioLogCount = 0U;
    };

    struct PciBridgeState {
        std::string name;
        uint32_t portIndex = 0U;
        uint32_t devNum = 0U;
        uint16_t bridgeVendorId = 0x106BU;
        uint16_t bridgeDeviceId = 0x1003U;
        uint16_t endpointVendorId = 0x106BU;
        uint16_t endpointDeviceId = 0x2003U;
        uint32_t endpointClassCode = 0x018002U;
        uint32_t msiVectorOffset = 0U;
        uint32_t msiVectorsCount = 0U;
        std::vector<uint32_t> interrupts;
        bool hasNvmeEndpoint = false;

        uint16_t command = 0U;
        uint16_t pmCsr = 0U;
        uint16_t linkCtl = 0U;
        uint16_t devCtl = 0U;
        uint16_t slotCtl = 0U;
        uint16_t rootCtl = 0U;
        uint16_t bridgeCtrl = 0U;
        uint8_t primaryBus = 0U;
        uint8_t secondaryBus = 0U;
        uint8_t subordinateBus = 0U;
        uint8_t cacheLineSize = 16U;
        uint8_t intLine = 0U;
        uint16_t memBase = 0xFFF0U;
        uint16_t memLimit = 0x0000U;
        uint16_t prefBase = 0xFFF1U;
        uint16_t prefLimit = 0x0001U;
        uint32_t prefBaseUpper = 0U;
        uint32_t prefLimitUpper = 0U;
    };

    struct ApcieCtrlRegionState {
        std::string label;
        uint64_t physBase = 0ULL;
        uint64_t sizeBytes = 0ULL;
        std::unordered_map<uint64_t, uint32_t> regs;
        std::unordered_map<uint64_t, uint32_t> readPolls;
        uint64_t lastPollOffset = ~0ULL;
        uint32_t msiStatusBitmap = 0U;
    };

    struct ApcieState {
        uint64_t ecamBase = 0x610000000ULL;
        uint64_t ecamSize = 0x01000000ULL;
        std::vector<ApcieCtrlRegionState> ctrlRegions;
        std::vector<DtApcieRangeWindow> ranges;
        std::vector<uint32_t> interrupts;
        std::vector<PciBridgeState> bridges;
        NvmePciControllerState nvme;
        uint32_t mmioLogCount = 0U;
        uint32_t ecamLogCount = 0U;
    };

    struct Disp0RegionState {
        std::string label;
        uint64_t physBase = 0ULL;
        uint64_t sizeBytes = 0ULL;
        std::unordered_map<uint64_t, uint32_t> regs;
    };

    struct Disp0State {
        std::vector<Disp0RegionState> regions;
        std::vector<uint32_t> interrupts;
        uint64_t lastSurfaceAddr = 0ULL;
        uint32_t width = kGuestFbWidth;
        uint32_t height = kGuestFbHeight;
        uint32_t strideBytes = kGuestFbWidth * 4U;
        bool vblPending = false;
        uint32_t mmioLogCount = 0U;
    };

    struct TempSensorRegionState {
        std::string label;
        uint64_t physBase = 0ULL;
        uint64_t sizeBytes = 0ULL;
        std::unordered_map<uint64_t, uint32_t> regs;
    };

    void startWatchdogMonitor(bool springBoardActive);
    void runCpuLoop(uint32_t cpuIdx);
    void runNetworkPollLoop();
    bool stepInstruction(Arm64VcpuState& cpu, bool& outFatalStop);
    bool stepInstructionSlow(Arm64VcpuState& cpu, uint32_t insn, bool& outFatalStop, FastDecodeEntry* outDecode);
    bool executeFastEntry(Arm64VcpuState& cpu, const FastDecodeEntry& e, bool& outHandledFast, bool& outFatalStop);
    bool fastReadRamChecked(uint64_t addr, uint8_t sizeBytes, Arm64VcpuState& cpu,
                            uint64_t& outVal, bool& outFaultRaised, bool& outFatalStop);
    bool fastWriteRamChecked(uint64_t addr, uint64_t value, uint8_t sizeBytes, Arm64VcpuState& cpu,
                             bool& outFaultRaised, bool& outFatalStop);
    void raiseSynchronousException(Arm64VcpuState& cpu, uint32_t ec, uint32_t iss, uint64_t trapPc, uint64_t farAddr);
    void raiseAsynchronousException(Arm64VcpuState& cpu, bool isFiq);
    void invalidateTlb(Arm64VcpuState& cpu);
    void clearExclusiveMonitor(Arm64VcpuState& cpu);
    void invalidateExclusiveOnWrite(uint64_t paddr, size_t sizeBytes, Arm64VcpuState* cpu);
    std::string readGuestCString(uint64_t va, const Arm64VcpuState& cpu, size_t maxLen = 192) const;
    void recordTraceEntry(Arm64VcpuState& cpu, uint64_t pc, uint32_t insn);
    void dumpLastTraceToLogger(const char* reasonTag, const Arm64VcpuState& cpu);

    uint64_t readPhysicalAtPa(uint64_t paddr, uint8_t sizeBytes, const Arm64VcpuState* cpu);
    void writePhysicalAtPa(uint64_t paddr, uint64_t value, uint8_t sizeBytes, Arm64VcpuState* cpu);
    uint64_t readPhysical(uint64_t addr, uint8_t sizeBytes, const Arm64VcpuState* cpu = nullptr);
    void writePhysical(uint64_t addr, uint64_t value, uint8_t sizeBytes, const Arm64VcpuState* cpu = nullptr);
    void readPhysical128(uint64_t addr, uint64_t& outLo, uint64_t& outHi, const Arm64VcpuState* cpu = nullptr);
    void writePhysical128(uint64_t addr, uint64_t lo, uint64_t hi, const Arm64VcpuState* cpu = nullptr);

    bool readPhysicalChecked(uint64_t addr, uint8_t sizeBytes, Arm64VcpuState& cpu,
                             uint64_t& outVal, bool isIfetch, bool& outFaultRaised, bool& outFatalStop);
    bool writePhysicalChecked(uint64_t addr, uint64_t value, uint8_t sizeBytes, Arm64VcpuState& cpu,
                              bool& outFaultRaised, bool& outFatalStop);
    bool readPhysical128Checked(uint64_t addr, uint64_t& outLo, uint64_t& outHi, Arm64VcpuState& cpu,
                                bool& outFaultRaised, bool& outFatalStop);
    bool writePhysical128Checked(uint64_t addr, uint64_t lo, uint64_t hi, Arm64VcpuState& cpu,
                                 bool& outFaultRaised, bool& outFatalStop);
    void reportTranslationFault(Arm64VcpuState& cpu, uint64_t faultAddr, bool isWrite, bool isIfetch,
                                uint32_t fsc, bool& outFaultRaised, bool& outFatalStop);

    uint64_t translateGuestAddress(uint64_t addr, const Arm64VcpuState* cpu = nullptr,
                                   bool* outFault = nullptr, uint32_t* outFsc = nullptr) const;
    bool translateWithTlb(uint64_t addr, Arm64VcpuState& cpu,
                          uint64_t& outPa, uint8_t*& outHostPtr, uint32_t& outFsc) const;
    bool walkPageTablesEx(uint64_t va, uint64_t ttbr, uint64_t tsz, uint32_t tgCode,
                          bool isHighVa, bool epd, bool tbi,
                          uint64_t& outPa, uint32_t& outFsc) const;
    bool walkPageTables(uint64_t va, uint64_t ttbr, uint64_t tsz, uint32_t tgCode, bool isHighVa, uint64_t& outPa) const;

    void handleUartWrite(uint64_t offset, uint32_t value);
    void flushUartChar(char ch);
    void raiseAicIrq(uint32_t irqNum);
    bool hasPendingAicIrq() const;
    bool recomputeAicPendingLocked() const;
    uint32_t popAicIrq();
    void markRamDirty(uint64_t offsetBytes, size_t lenBytes);
    void openStorageBackingFiles();
    void initHardwareFromDt();
    uint64_t diskBackingBytes() const;
    bool diskReadBytes(uint64_t byteOffset, uint8_t* dst, size_t len);
    bool diskWriteBytes(uint64_t byteOffset, const uint8_t* src, size_t len);

    uint64_t translateDmaAddrLocked(uint64_t iovaOrPa, bool preferDisp0) const;
    bool translateViaDartInstanceLocked(const DartMmioInstance& dart, uint64_t iova, uint64_t& outPa) const;
    bool readGuestRamDma(uint64_t physAddr, void* dst, size_t len) const;
    bool writeGuestRamDma(uint64_t physAddr, const void* src, size_t len);
    bool transferNvmePrpDataLocked(uint64_t prp1, uint64_t prp2, uint8_t* rwBuf, size_t totalBytes, bool isWriteToGuest);

    uint64_t resolveNvmeBar0CpuBaseLocked() const;
    uint64_t readEcamMmio(uint64_t offset, uint8_t sizeBytes);
    void writeEcamMmio(uint64_t offset, uint64_t value, uint8_t sizeBytes);
    uint64_t readApcieCtrlMmio(size_t regionIdx, uint64_t offset, uint8_t sizeBytes);
    void writeApcieCtrlMmio(size_t regionIdx, uint64_t offset, uint64_t value, uint8_t sizeBytes);
    uint64_t readNvmeBar0Mmio(uint64_t offset, uint8_t sizeBytes);
    void writeNvmeBar0Mmio(uint64_t offset, uint64_t value, uint8_t sizeBytes);
    void processNvmeSubmissionQueueLocked(uint16_t qid, std::vector<uint32_t>& outIrqsToRaise);
    void collectNvmeIrqsLocked(uint16_t vector, std::vector<uint32_t>& outIrqsToRaise) const;
    void recheckPendingDeviceIrqsAfterUnmask(const std::array<uint32_t, 16>& unmaskedWords);

    uint64_t readDartMmio(size_t dartIdx, uint64_t offset, uint8_t sizeBytes);
    void writeDartMmio(size_t dartIdx, uint64_t offset, uint64_t value, uint8_t sizeBytes);
    uint64_t readDisp0Mmio(size_t regionIdx, uint64_t offset, uint8_t sizeBytes);
    void writeDisp0Mmio(size_t regionIdx, uint64_t offset, uint64_t value, uint8_t sizeBytes);
    void maybeDetectDisp0SurfaceLocked(Disp0RegionState& reg, uint64_t offAligned, uint64_t rawVal, uint8_t sizeBytes);
    bool resolveHostPathInSandbox(const std::string& relPath, std::string& outHostPath) const;
    uint64_t readTempSensorMmio(size_t regionIdx, uint64_t offset, uint8_t sizeBytes);
    void writeTempSensorMmio(size_t regionIdx, uint64_t offset, uint64_t value, uint8_t sizeBytes);

    uint64_t readNvmeMmio(uint64_t offset);
    void writeNvmeMmio(uint64_t offset, uint64_t value);
    uint64_t readSlirpNicMmio(uint64_t offset);
    void writeSlirpNicMmio(uint64_t offset, uint64_t value);
    uint64_t readWdtMmio(uint64_t offset, uint8_t sizeBytes);
    void writeWdtMmio(uint64_t offset, uint64_t value, uint8_t sizeBytes);

    static constexpr uint32_t kSnapshotBlockSize = 65536U; // 64 KiB sparse pages

    mutable std::mutex stateMutex_;
    mutable std::mutex fbMutex_;
    mutable std::mutex ioMutex_;
    std::atomic<bool> running_{false};
    std::atomic<bool> fatalHaltTriggered_{false};
    std::atomic<bool> traceDumpRequested_{false};
    std::atomic<bool> traceDumped_{false};
    VmBootConfig config_{};
    LoadedXnuImage loadedKernel_{};

    uint8_t* guestRam_ = nullptr;
    size_t guestRamSize_ = 0;
    std::atomic<uint64_t> fbOffset_{0x50000000ULL};
    std::atomic<uint32_t> fbStrideBytes_{kGuestFbWidth * 4U};
    std::vector<uint8_t> dirtyBlocks_;
    std::vector<uint8_t> virtualDiskCache_;
    int rootfsFd_ = -1;
    uint64_t rootfsBytes_ = 0;
    uint32_t lbaShift_ = 9U;
    std::unordered_map<uint64_t, std::array<uint8_t, 512>> cowBlocks_;
    NvmeMmioRegs nvmeRegs_{};
    SlirpNicMmioRegs slirpNicRegs_{};
    WdtMmioRegs wdtRegs_{};
    AicMmioRegs aicRegs_{};
    ApcieState apcieState_{};
    std::vector<DartMmioInstance> dartDevices_{};
    Disp0State disp0State_{};
    std::vector<TempSensorRegionState> tempSensors_{};
    Arm64VcpuState vcpu0Snapshot_{};
    std::array<uint32_t, 8> uartRegs_{};

    AicState aic_{};
    std::atomic<bool> aicHasPending_{false};
    std::string uartLineBuf_;
    std::string guestClipboardCache_;
    uint64_t uartLinesCount_ = 0;
    uint64_t bootStartSteadyMs_ = 0;
    uint64_t restoredUptimeOffsetMs_ = 0;
    uint64_t lastTouchLogMs_ = 0;
    std::atomic<uint64_t> insnCount_{0};
    std::atomic<uint64_t> gpuFramesPresented_{0};
    std::atomic<uint64_t> guestFbWrites_{0};
    std::atomic<uint32_t> activeVcpuCount_{0};
    std::atomic<uint32_t> unhaltedVcpuCount_{0};
    mutable std::mutex exclMonitorMutex_;
    std::atomic<uint64_t> globalExclPaGranule_{~0ULL};
    std::atomic<uint32_t> globalExclOwnerCpu_{0};
    std::atomic<uint32_t> recentUniquePcCount_{0};
    std::atomic<bool> cpu0WfiSleeping_{false};
    // Diagnostic probe (AppleEmbeddedPCIE::start 0x..592d8 wait / 0x..59334 lookUp). stage: 0 none,
    // 1 waitForMatchingService called, 2 returned, 3 InterruptControllerName read, 4 lookUpInterruptController called, 5 returned.
    std::atomic<uint8_t> apcieProbeStage_{0};
    std::atomic<uint8_t> apcieProbeDumps_{0};
    uint64_t apcieProbeVal_[6]{};
    char apcieProbeName_[64]{};
    std::atomic<uint64_t> apcieProbeLr_{0};   // pending return PC of an in-flight IOService::passiveMatch
    uint32_t apcieProbePendIdx_{0};
    uint32_t apcieProbePmN_{0};                // passiveMatch(service, wait_dict) calls seen
    uint64_t apcieProbePmSvc_[32]{};
    uint8_t apcieProbePmRet_[32]{};            // 0 false, 1 true, 2 not returned yet
    uint32_t apcieProbeIcN_{0};
    uint64_t apcieProbeIc_[4]{};               // IODTInterruptControllerName(x0) nubs (interrupt controllers)
    void probeApcieStart(Arm64VcpuState& cpu);
    void dumpApcieProbe();
    std::atomic<uint64_t> watchdogLastInsns_{0};
    std::atomic<uint64_t> watchdogLastSampleMs_{0};
    std::atomic<bool> springBoardReady_{false};
    std::atomic<bool> guestOwnsFramebuffer_{false};
    std::atomic<bool> displayAsleep_{false};
    std::atomic<uint32_t> guestVolumePercent_{65};
    std::atomic<bool> reduceShaderLoad_{true};
    std::atomic<uint32_t> unmappedMmioLogCount_{0};
    std::atomic<uint32_t> gpioMmioLogCount_{0};
    uint32_t unhandledOpcode_ = 0;
    uint64_t unhandledOpcodePc_ = 0;
    std::string haltReason_;
    std::string lastError_;

    std::vector<std::thread> vcpuWorkers_;
    std::thread netWorker_;
    SlirpEngine slirp_;
    ParavirtStubRegistry paravirtStubs_;
    VmWatchdog watchdog_;
};

} // namespace iosvm
