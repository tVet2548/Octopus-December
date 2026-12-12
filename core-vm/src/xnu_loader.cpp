#include "xnu_loader.h"
#include "dual_logger.h"
#include "vm_config.h"

#if defined(HAS_REAL_LZFSE) && HAS_REAL_LZFSE
#include "lzfse.h"
#endif

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <random>
#include <sstream>

namespace fs = std::filesystem;

namespace iosvm {

namespace {

constexpr uint32_t kMhMagic64 = 0xFEEDFACFU;
constexpr uint32_t kCpuTypeArm64 = 0x0100000CU;
constexpr uint32_t kLcUnixThread = 0x5U;
constexpr uint32_t kLcSegment64 = 0x19U;
constexpr uint32_t kLcMain = 0x80000028U;
constexpr uint32_t kPrealignedMagic = 0x3141504BU; // "KPA1"
constexpr uint32_t kPrealignedVersion = 1U;
constexpr uint32_t kPrealignedHeaderBytes = 0x4000U; // 16 KiB host-page-aligned offset

struct PrealignedKernelHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t headerBytes;
    uint32_t segmentsMapped;
    uint64_t kernelLoadOffset;
    uint64_t imageSizeBytes;
    uint64_t totalKernelSpan;
    uint64_t minVirt;
    uint64_t entryPcVirt;
    uint64_t sourceFileBytes;
};
static_assert(sizeof(PrealignedKernelHeader) == 64, "PrealignedKernelHeader must remain 64 bytes");

uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readLe64(const uint8_t* p) {
    return static_cast<uint64_t>(readLe32(p)) |
           (static_cast<uint64_t>(readLe32(p + 4)) << 32);
}

bool hasMagicAt(const uint8_t* p, size_t avail, const char* magic, size_t magicLen) {
    return avail >= magicLen && std::memcmp(p, magic, magicLen) == 0;
}

bool isLzfseBlockMagic(const uint8_t* p, size_t avail) {
    return hasMagicAt(p, avail, "bvx2", 4) ||
           hasMagicAt(p, avail, "bvx1", 4) ||
           hasMagicAt(p, avail, "bvxn", 4) ||
           hasMagicAt(p, avail, "bvx-", 4);
}

bool readFileBytes(const fs::path& path, std::vector<uint8_t>& out, size_t maxBytes = 256ULL * 1024ULL * 1024ULL) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f.is_open()) return false;
    const std::streamsize sz = f.tellg();
    if (sz <= 0 || static_cast<uint64_t>(sz) > maxBytes) return false;
    out.resize(static_cast<size_t>(sz));
    f.seekg(0, std::ios::beg);
    return f.read(reinterpret_cast<char*>(out.data()), sz).good();
}

bool writeFileBytes(const fs::path& path, const std::vector<uint8_t>& data) {
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    const fs::path tmpPath = fs::path(path.string() + ".tmp");
    {
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) return false;
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        if (!out.good()) return false;
    }
    fs::rename(tmpPath, path, ec);
    if (ec) {
        fs::remove(tmpPath, ec);
        return false;
    }
    return true;
}

uint32_t computeAdler32(const uint8_t* data, size_t len) {
    constexpr uint32_t kModAdler = 65521U;
    uint32_t a = 1;
    uint32_t b = 0;
    for (size_t i = 0; i < len; ++i) {
        a = (a + data[i]) % kModAdler;
        b = (b + a) % kModAdler;
    }
    return (b << 16) | a;
}

bool readAsn1Tlv(const uint8_t* buf, size_t len, size_t& pos,
                 uint8_t& outTag, size_t& outValStart, size_t& outValLen) {
    if (pos + 2 > len) return false;
    outTag = buf[pos++];
    uint8_t lenByte = buf[pos++];
    size_t valLen = 0;
    if ((lenByte & 0x80U) == 0U) {
        valLen = lenByte;
    } else {
        const size_t nBytes = lenByte & 0x7FU;
        if (nBytes == 0 || nBytes > 4 || pos + nBytes > len) return false;
        for (size_t i = 0; i < nBytes; ++i) {
            valLen = (valLen << 8) | buf[pos++];
        }
    }
    if (pos + valLen > len) return false;
    outValStart = pos;
    outValLen = valLen;
    pos += valLen;
    return true;
}

bool containsKbagMarker(const std::vector<uint8_t>& blob, size_t start, size_t len) {
    const size_t end = std::min(blob.size(), start + len);
    for (size_t i = start; i + 4 <= end; ++i) {
        if (std::memcmp(blob.data() + i, "KBAG", 4) == 0) {
            return true;
        }
    }
    return false;
}

struct MachoSummary {
    bool validArm64 = false;
    uint32_t segmentsCount = 0;
    uint64_t entryVirt = 0;
    uint64_t minVirt = UINT64_MAX;
    uint64_t maxVirt = 0;
    std::string reason;
};

MachoSummary inspectArm64Macho(const std::vector<uint8_t>& blob) {
    MachoSummary s;
    if (blob.size() < 32) {
        s.reason = "Tệp nhỏ hơn 32 byte header Mach-O";
        return s;
    }
    const uint32_t magic = readLe32(blob.data());
    if (magic != kMhMagic64) {
        s.reason = "Không phải Mach-O 64-bit (MH_MAGIC_64)";
        return s;
    }
    const uint32_t cputype = readLe32(blob.data() + 4);
    if (cputype != kCpuTypeArm64) {
        s.reason = "Mach-O không thuộc kiến trúc ARM64";
        return s;
    }
    const uint32_t ncmds = readLe32(blob.data() + 16);
    const uint32_t sizeofcmds = readLe32(blob.data() + 20);
    if (32ULL + sizeofcmds > blob.size()) {
        s.reason = "Bảng load commands bị cắt cụt";
        return s;
    }

    size_t cmdOff = 32;
    for (uint32_t i = 0; i < ncmds; ++i) {
        if (cmdOff + 8 > 32ULL + sizeofcmds) break;
        const uint32_t cmd = readLe32(blob.data() + cmdOff);
        const uint32_t cmdsize = readLe32(blob.data() + cmdOff + 4);
        if (cmdsize < 8 || cmdOff + cmdsize > 32ULL + sizeofcmds) break;

        if (cmd == kLcSegment64 && cmdsize >= 72) {
            const uint64_t vmaddr = readLe64(blob.data() + cmdOff + 24);
            const uint64_t vmsize = readLe64(blob.data() + cmdOff + 32);
            const uint64_t fileoff = readLe64(blob.data() + cmdOff + 40);
            const uint64_t filesize = readLe64(blob.data() + cmdOff + 48);
            if (filesize > 0 && fileoff + filesize > blob.size()) {
                s.reason = "Segment vượt quá kích thước tệp kernelcache";
                return s;
            }
            if (vmsize > 0 && vmaddr != 0) {
                s.segmentsCount++;
                s.minVirt = std::min(s.minVirt, vmaddr);
                s.maxVirt = std::max(s.maxVirt, vmaddr + vmsize);
            }
        } else if (cmd == kLcUnixThread && cmdsize >= 16 + 33 * 8) {
            s.entryVirt = readLe64(blob.data() + cmdOff + 16 + 32 * 8);
        } else if (cmd == kLcMain && cmdsize >= 16) {
            const uint64_t entryOff = readLe64(blob.data() + cmdOff + 8);
            if (s.entryVirt == 0 && s.minVirt != UINT64_MAX) {
                s.entryVirt = s.minVirt + entryOff;
            }
        }
        cmdOff += cmdsize;
    }

    if (s.segmentsCount == 0 || s.minVirt == UINT64_MAX || s.maxVirt <= s.minVirt) {
        s.reason = "Không tìm thấy LC_SEGMENT_64 hợp lệ trong Mach-O";
        return s;
    }
    if (s.entryVirt == 0) {
        s.entryVirt = s.minVirt;
    }
    s.validArm64 = true;
    return s;
}

struct DtProperty {
    char name[32]{};
    uint32_t rawLengthFlags = 0;
    std::vector<uint8_t> value;
};

struct DtNode {
    std::vector<DtProperty> props;
    std::vector<DtNode> children;
};

struct DeviceTreeSummary {
    bool valid = false;
    std::string model;
    std::string compatible;
    bool hasCpusNode = false;
    uint32_t cpuCount = 0;
    bool hasCpu0 = false;
    uint64_t cpu0Reg = 0;
    uint32_t cpu0Id = 0;
    std::string cpu0State;
    bool cpu0StatePatched = false;
    uint64_t cpu0TimebaseHz = 0;
    uint64_t cpu0FixedHz = 0;
    uint64_t cpu0PeripheralHz = 0;
    uint64_t cpu0BusHz = 0;
    uint64_t cpu0MemoryHz = 0;
    uint32_t clearedExternalFlags = 0;
    uint32_t patchedClockProps = 0;
    bool hasChosenNode = false;
    uint32_t chosenRandomSeedLen = 0;
    bool chosenRandomSeedNonZero = false;
    uint32_t chosenPatchedProps = 0;
    uint32_t chosenNvramLen = 0;
    uint32_t chosenDebugEnabled = 0;
    uint32_t chosenSecureRootLen = 0;
    uint32_t chosenZeroLenProps = 0;
    std::string chosenFirmwareVersion;
    std::string chosenBootArgs;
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
    std::string wdtCompatible;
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
    bool pmgrHasBridgeSettings = false;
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
};

constexpr size_t kChosenRandomSeedBytes = 64U;
constexpr size_t kChosenNvramProxyBytes = 8192U;

bool isAllZeroBytes(const std::vector<uint8_t>& buf) {
    for (uint8_t b : buf) {
        if (b != 0U) return false;
    }
    return true;
}

void fillSecureEntropy(std::vector<uint8_t>& out, size_t len) {
    out.assign(len, 0U);
    if (len == 0U) return;

    size_t filled = 0U;
    const int fd = ::open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        while (filled < len) {
            const ssize_t rd = ::read(fd, out.data() + filled, len - filled);
            if (rd <= 0) break;
            filled += static_cast<size_t>(rd);
        }
        ::close(fd);
    }

    if (filled < len) {
        std::random_device rd;
        const uint64_t nowNs = static_cast<uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count());
        std::seed_seq seq{
            rd(),
            rd(),
            static_cast<uint32_t>(nowNs & 0xFFFFFFFFULL),
            static_cast<uint32_t>((nowNs >> 32) & 0xFFFFFFFFULL),
            static_cast<uint32_t>(::getpid())
        };
        std::mt19937_64 rng(seq);
        while (filled < len) {
            const uint64_t w = rng();
            for (int b = 0; b < 8 && filled < len; ++b) {
                out[filled++] = static_cast<uint8_t>((w >> (b * 8)) & 0xFFU);
            }
        }
    }

    if (isAllZeroBytes(out)) {
        out[0] = 0xA5U;
        out[len - 1U] = 0x5AU;
    }
}

std::vector<uint8_t> buildDefaultAppleNvramBuffer() {
    // 8 KiB Apple/CHRP NVRAM buffer with valid "common" partition header (signature 0x70)
    // and checksum so IONVRAM/AppleARMPE accepts `/chosen/nvram-proxy-data` cleanly.
    std::vector<uint8_t> buf(kChosenNvramProxyBytes, 0U);
    constexpr uint16_t kBlocks = static_cast<uint16_t>(kChosenNvramProxyBytes / 16U); // 0x200
    buf[0] = 0x70U; // CHRP NVRAM common partition signature
    buf[2] = static_cast<uint8_t>((kBlocks >> 8) & 0xFFU);
    buf[3] = static_cast<uint8_t>(kBlocks & 0xFFU);
    std::memcpy(buf.data() + 4, "common", 6U);
    uint32_t sum = buf[0];
    for (size_t i = 2U; i < 16U; ++i) {
        sum += buf[i];
    }
    while (sum > 0xFFU) {
        sum = (sum & 0xFFU) + (sum >> 8);
    }
    buf[1] = static_cast<uint8_t>(sum & 0xFFU);
    return buf;
}

std::vector<uint8_t> makeDtCString(const std::string& s) {
    std::vector<uint8_t> out(s.begin(), s.end());
    out.push_back(0U);
    return out;
}

bool looksLikeAsn1Container(const std::vector<uint8_t>& blob) {
    if (blob.size() < 8 || blob[0] != 0x30) return false;
    if ((blob[1] & 0x80U) != 0U) {
        const size_t nBytes = blob[1] & 0x7FU;
        if (nBytes >= 1 && nBytes <= 4 && 2 + nBytes < blob.size()) {
            const size_t scan = std::min<size_t>(blob.size(), 32);
            for (size_t i = 2; i + 4 <= scan; ++i) {
                if (std::memcmp(blob.data() + i, "IM4P", 4) == 0 ||
                    std::memcmp(blob.data() + i, "IMG4", 4) == 0) {
                    return true;
                }
            }
        }
    }
    return false;
}

std::string readDtCString(const std::vector<uint8_t>& val) {
    if (val.empty()) return {};
    const char* s = reinterpret_cast<const char*>(val.data());
    return std::string(s, ::strnlen(s, val.size()));
}

const DtProperty* findDtProp(const DtNode& node, const char* key) {
    for (const auto& p : node.props) {
        if (std::strncmp(p.name, key, 32) == 0) {
            return &p;
        }
    }
    return nullptr;
}

DtProperty* findDtPropMut(DtNode& node, const char* key) {
    for (auto& p : node.props) {
        if (std::strncmp(p.name, key, 32) == 0) {
            return &p;
        }
    }
    return nullptr;
}

void setDtPropValue(DtNode& node, const char* key, const std::vector<uint8_t>& val) {
    if (DtProperty* existing = findDtPropMut(node, key)) {
        existing->value = val;
        existing->rawLengthFlags = static_cast<uint32_t>(val.size() & 0x7FFFFFFFU);
        return;
    }
    DtProperty prop{};
    std::strncpy(prop.name, key, 31);
    prop.name[31] = '\0';
    prop.rawLengthFlags = static_cast<uint32_t>(val.size() & 0x7FFFFFFFU);
    prop.value = val;
    node.props.push_back(std::move(prop));
}

uint64_t readDtUint(const DtProperty& prop) {
    if (prop.value.size() >= 8U) {
        return readLe64(prop.value.data());
    }
    if (prop.value.size() >= 4U) {
        return readLe32(prop.value.data());
    }
    return 0ULL;
}

std::vector<uint8_t> encodeDtUintSized(uint64_t v, size_t widthBytes) {
    const size_t n = (widthBytes >= 8U) ? 8U : 4U;
    std::vector<uint8_t> out(n, 0U);
    for (size_t i = 0; i < n; ++i) {
        out[i] = static_cast<uint8_t>((v >> (i * 8U)) & 0xFFU);
    }
    return out;
}

bool patchDtUintProp(DtNode& node,
                     const char* key,
                     uint64_t targetVal,
                     bool onlyIfZero,
                     bool createIfMissing,
                     size_t createWidthBytes = 4U,
                     bool widenToCreateWidth = false) {
    if (DtProperty* existing = findDtPropMut(node, key)) {
        if (existing->value.size() > 8U) {
            return false; // Preserve array/vector clock properties (only patch scalar <= 8-byte props)
        }
        const uint64_t curVal = readDtUint(*existing);
        size_t width = (existing->value.size() >= 8U) ? 8U : 4U;
        if (widenToCreateWidth && createWidthBytes >= 8U && width < 8U) {
            width = 8U;
        }
        const bool needsWidthFix = (existing->value.size() < width);
        const bool shouldUpdate = (onlyIfZero ? (curVal == 0ULL) : (curVal != targetVal)) || needsWidthFix;
        if (shouldUpdate) {
            const uint64_t valToWrite = (onlyIfZero && curVal != 0ULL) ? curVal : targetVal;
            existing->value = encodeDtUintSized(valToWrite, width);
            existing->rawLengthFlags = static_cast<uint32_t>(existing->value.size() & 0x7FFFFFFFU);
            return true;
        }
        return false;
    }
    if (createIfMissing) {
        setDtPropValue(node, key, encodeDtUintSized(targetVal, createWidthBytes));
        return true;
    }
    return false;
}

std::string formatDtUint32Array(const DtProperty* prop, size_t maxEntries = 8U) {
    if (!prop || prop->value.size() < 4U) return "MISSING";
    const size_t n = prop->value.size() / 4U;
    std::string out = "[";
    const size_t limit = std::min(n, maxEntries);
    for (size_t i = 0; i < limit; ++i) {
        if (i > 0U) out += ",";
        out += std::to_string(readLe32(prop->value.data() + i * 4U));
    }
    if (n > limit) {
        out += ",+" + std::to_string(n - limit) + "more";
    }
    out += "]";
    return out;
}

std::string readDtCompatList(const DtProperty* prop) {
    if (!prop || prop->value.empty()) return {};
    const char* s = reinterpret_cast<const char*>(prop->value.data());
    std::string out;
    size_t k = 0;
    while (k < prop->value.size()) {
        const size_t sl = ::strnlen(s + k, prop->value.size() - k);
        if (sl > 0) {
            if (!out.empty()) out += ",";
            out.append(s + k, sl);
        }
        k += sl + 1;
    }
    return out;
}

bool isWdtDeviceNode(const std::string& nodeName, const std::string& compatList) {
    if (nodeName == "wdt" || nodeName.rfind("wdt@", 0) == 0 || nodeName == "watchdog") {
        return true;
    }
    return compatList.find("wdt,") != std::string::npos ||
           compatList.find("s5l8960x-wdt") != std::string::npos ||
           compatList.find("wdt-t8010") != std::string::npos;
}

bool isPmgrDeviceNode(const std::string& nodeName, const std::string& compatList) {
    if (nodeName == "pmgr" || nodeName.rfind("pmgr@", 0) == 0) {
        return true;
    }
    return compatList.find("pmgr,") != std::string::npos ||
           compatList.find("pmgr-t8010") != std::string::npos ||
           compatList.find("pmgr-s5l") != std::string::npos;
}

bool isAicDeviceNode(const std::string& nodeName, const std::string& compatList) {
    if (nodeName == "aic" || nodeName.rfind("aic@", 0) == 0) {
        return true;
    }
    return compatList.find("aic,") != std::string::npos ||
           compatList.find("aic-t8010") != std::string::npos ||
           compatList.find("aic-s5l") != std::string::npos;
}

bool isApcieDeviceNode(const std::string& nodeName, const std::string& compatList) {
    if (nodeName == "apcie" || nodeName.rfind("apcie@", 0) == 0) {
        return true;
    }
    return compatList.find("apcie") != std::string::npos;
}

bool isDartDeviceNode(const std::string& nodeName, const std::string& compatList) {
    if (nodeName.rfind("dart", 0) == 0) {
        return true;
    }
    return compatList.find("dart,") != std::string::npos ||
           compatList.find("dart-") != std::string::npos ||
           compatList.find("s5l8960x-dart") != std::string::npos;
}

bool isDisp0DeviceNode(const std::string& nodeName, const std::string& compatList) {
    if (nodeName == "disp0" || nodeName.rfind("disp0@", 0) == 0 ||
        nodeName == "ade" || nodeName == "adbe") {
        return true;
    }
    return compatList.find("disp0") != std::string::npos ||
           compatList.find("t8010,disp") != std::string::npos ||
           compatList.find("adbe") != std::string::npos ||
           compatList.find("display-pipe") != std::string::npos;
}

bool isTempSensorDeviceNode(const std::string& nodeName, const std::string& compatList) {
    if (nodeName.find("temp-sensor") != std::string::npos ||
        nodeName.find("tempsensor") != std::string::npos ||
        nodeName.find("die-temp") != std::string::npos) {
        return true;
    }
    return compatList.find("t700x") != std::string::npos ||
           compatList.find("temp-sensor") != std::string::npos ||
           compatList.find("tempsensor") != std::string::npos;
}

uint64_t translateArmIoAddress(const DtNode& armIoNode, uint64_t childAddr) {
    uint64_t translated = childAddr;
    if (const DtProperty* pRanges = findDtProp(armIoNode, "ranges")) {
        const size_t n = pRanges->value.size();
        bool matched = false;
        if (n >= 24U && (n % 24U) == 0U) {
            for (size_t off = 0; off + 24U <= n; off += 24U) {
                const uint64_t rChild = readLe64(pRanges->value.data() + off);
                const uint64_t rParent = readLe64(pRanges->value.data() + off + 8U);
                const uint64_t rLen = readLe64(pRanges->value.data() + off + 16U);
                if (rLen > 0ULL && childAddr >= rChild && childAddr < rChild + rLen) {
                    translated = rParent + (childAddr - rChild);
                    matched = true;
                    break;
                }
            }
        }
        if (!matched && n >= 20U && (n % 20U) == 0U) {
            for (size_t off = 0; off + 20U <= n; off += 20U) {
                const uint64_t rChild = readLe64(pRanges->value.data() + off);
                const uint64_t rParent = readLe64(pRanges->value.data() + off + 8U);
                const uint64_t rLen = readLe32(pRanges->value.data() + off + 16U);
                if (rLen > 0ULL && childAddr >= rChild && childAddr < rChild + rLen) {
                    translated = rParent + (childAddr - rChild);
                    matched = true;
                    break;
                }
            }
        }
        if (!matched && n >= 16U && (n % 16U) == 0U) {
            for (size_t off = 0; off + 16U <= n; off += 16U) {
                const uint64_t rChild = readLe32(pRanges->value.data() + off);
                const uint64_t rParent = readLe64(pRanges->value.data() + off + 4U);
                const uint64_t rLen = readLe32(pRanges->value.data() + off + 12U);
                if (rLen > 0ULL && childAddr >= rChild && childAddr < rChild + rLen) {
                    translated = rParent + (childAddr - rChild);
                    matched = true;
                    break;
                }
            }
        }
        if (!matched && childAddr < kD10ApSocMmioBase) {
            translated = kD10ApSocMmioBase + childAddr;
        }
    } else if (childAddr < kD10ApSocMmioBase) {
        translated = kD10ApSocMmioBase + childAddr;
    }
    return translated;
}

std::vector<DtMmioRegion> resolveArmIoAllRegRegions(const DtNode& armIoNode,
                                                    const DtNode& devNode,
                                                    const std::string& labelPrefix) {
    std::vector<DtMmioRegion> out;
    const DtProperty* pReg = findDtProp(devNode, "reg");
    if (!pReg || pReg->value.size() < 4U) return out;

    const size_t n = pReg->value.size();
    if (n >= 16U && (n % 16U) == 0U) {
        for (size_t off = 0U; off + 16U <= n; off += 16U) {
            const uint64_t childAddr = readLe64(pReg->value.data() + off);
            const uint64_t regSz = readLe64(pReg->value.data() + off + 8U);
            if (regSz == 0ULL) continue;
            const uint64_t pa = translateArmIoAddress(armIoNode, childAddr);
            out.push_back(DtMmioRegion{labelPrefix + "#" + std::to_string(off / 16U), pa, regSz});
        }
        return out;
    }
    if (n == 12U) {
        const uint64_t childAddr = readLe64(pReg->value.data());
        const uint64_t regSz = readLe32(pReg->value.data() + 8U);
        if (regSz > 0ULL) {
            out.push_back(DtMmioRegion{labelPrefix + "#0", translateArmIoAddress(armIoNode, childAddr), regSz});
        }
        return out;
    }
    if (n >= 8U && (n % 8U) == 0U) {
        for (size_t off = 0U; off + 8U <= n; off += 8U) {
            const uint64_t childAddr = readLe32(pReg->value.data() + off);
            const uint64_t regSz = readLe32(pReg->value.data() + off + 4U);
            if (regSz == 0ULL) continue;
            out.push_back(DtMmioRegion{labelPrefix + "#" + std::to_string(off / 8U),
                                       translateArmIoAddress(armIoNode, childAddr), regSz});
        }
        return out;
    }
    const uint64_t childAddr = readLe32(pReg->value.data());
    out.push_back(DtMmioRegion{labelPrefix + "#0", translateArmIoAddress(armIoNode, childAddr), 0x4000ULL});
    return out;
}

void resolveArmIoRegRegion(const DtNode& armIoNode, const DtNode& devNode,
                           uint64_t& outPhysBase, uint64_t& outSize) {
    outPhysBase = 0ULL;
    outSize = 0ULL;
    const auto regs = resolveArmIoAllRegRegions(armIoNode, devNode, "reg");
    if (!regs.empty()) {
        outPhysBase = regs.front().physBase;
        outSize = regs.front().sizeBytes;
    }
}

std::vector<uint32_t> readDtUint32Array(const DtProperty* prop) {
    std::vector<uint32_t> out;
    if (!prop || prop->value.size() < 4U) return out;
    const size_t cnt = prop->value.size() / 4U;
    out.reserve(cnt);
    for (size_t i = 0; i < cnt; ++i) {
        out.push_back(readLe32(prop->value.data() + i * 4U));
    }
    return out;
}

std::vector<DtApcieRangeWindow> parseApcieRangesProp(const DtNode& armIoNode, const DtProperty* prop) {
    std::vector<DtApcieRangeWindow> out;
    if (!prop || prop->value.size() < 24U) return out;
    const size_t n = prop->value.size();

    auto isSaneWindow = [](uint64_t cpu, uint64_t sz) {
        return sz >= 0x1000ULL && sz <= 0x200000000ULL &&
               cpu >= kD10ApSocMmioBase && cpu < kGuestDramBase &&
               cpu + sz <= kGuestDramBase;
    };

    auto mapCpu = [&](uint64_t rawCpu) -> uint64_t {
        return (rawCpu != 0ULL && rawCpu < kD10ApSocMmioBase)
            ? translateArmIoAddress(armIoNode, rawCpu)
            : rawCpu;
    };

    auto tryStride = [&](size_t stride, auto&& decoder) -> std::vector<DtApcieRangeWindow> {
        std::vector<DtApcieRangeWindow> cand;
        if (n == 0U || (n % stride) != 0U) return cand;
        for (size_t off = 0U; off + stride <= n; off += stride) {
            uint32_t flags = 0x02000000U;
            uint64_t pciAddr = 0ULL;
            uint64_t rawCpu = 0ULL;
            uint64_t sz = 0ULL;
            decoder(prop->value.data() + off, flags, pciAddr, rawCpu, sz);
            if (sz == 0ULL && rawCpu == 0ULL && pciAddr == 0ULL) {
                continue; // empty padding entry
            }
            if ((flags & 0x03000000U) == 0x01000000U) {
                continue; // PCI I/O space (not MMIO aperture)
            }
            const uint64_t cpu = mapCpu(rawCpu);
            const bool pciSane = (pciAddr < (1ULL << 48));
            if (isSaneWindow(cpu, sz) && pciSane) {
                cand.push_back(DtApcieRangeWindow{flags, pciAddr, cpu, sz});
            } else if (sz != 0ULL) {
                // Likely misaligned stride or swapped PCI address word order
                cand.clear();
                return cand;
            }
        }
        return cand;
    };

    if ((n % 28U) == 0U) {
        // Apple D10AP IEEE1275 3-cell PCI + 2-cell CPU + 2-cell size (7 x 4 = 28 bytes):
        // pci (p+4..p+11), cpu (p+12..p+19), and size (p+20..p+27) are stored little-endian low-word first
        // (e.g. devicetree.d10ap.raw: 0x43000000, 0x20000000, 0x6 -> pci=0x620000000).
        auto cand = tryStride(28U, [](const uint8_t* p, uint32_t& flags, uint64_t& pci, uint64_t& cpu, uint64_t& sz) {
            flags = readLe32(p);
            pci = readLe64(p + 4U);
            cpu = readLe64(p + 12U);
            sz = readLe64(p + 20U);
        });
        if (!cand.empty()) return cand;

        // Fallback: IEEE1275 3-cell PCI stored big-endian (mid, lo)
        cand = tryStride(28U, [](const uint8_t* p, uint32_t& flags, uint64_t& pci, uint64_t& cpu, uint64_t& sz) {
            flags = readLe32(p);
            const uint32_t pciMid = readLe32(p + 4U);
            const uint32_t pciLo = readLe32(p + 8U);
            pci = (static_cast<uint64_t>(pciMid) << 32) | pciLo;
            cpu = readLe64(p + 12U);
            sz = readLe64(p + 20U);
        });
        if (!cand.empty()) return cand;
    }

    if ((n % 32U) == 0U) {
        auto cand = tryStride(32U, [](const uint8_t* p, uint32_t& flags, uint64_t& pci, uint64_t& cpu, uint64_t& sz) {
            flags = readLe32(p);
            const uint64_t rawPciLe = readLe64(p + 8U);
            const uint32_t pciCell0 = readLe32(p + 8U);
            const uint32_t pciCell1 = readLe32(p + 12U);
            if (rawPciLe >= 0x10000000000ULL && pciCell0 <= 0xFFFFU && pciCell1 != 0U) {
                pci = (static_cast<uint64_t>(pciCell0) << 32) | pciCell1;
            } else {
                pci = rawPciLe;
            }
            cpu = readLe64(p + 16U);
            sz = readLe64(p + 24U);
        });
        if (!cand.empty()) return cand;
    }

    if ((n % 24U) == 0U) {
        // 3 x 64-bit: (pci64, cpu64, sz64), also handling Apple DT [hi32, lo32] PCI cell order
        // (e.g. pci=[0x00000006, 0x20000000] -> cpu=0x620000000, sz=0x1a0000000)
        auto cand = tryStride(24U, [](const uint8_t* p, uint32_t& flags, uint64_t& pci, uint64_t& cpu, uint64_t& sz) {
            flags = 0x02000000U;
            const uint64_t rawPciLe = readLe64(p);
            const uint32_t pciCell0 = readLe32(p);
            const uint32_t pciCell1 = readLe32(p + 4U);
            if (rawPciLe >= 0x10000000000ULL && pciCell0 <= 0xFFFFU && pciCell1 != 0U) {
                pci = (static_cast<uint64_t>(pciCell0) << 32) | pciCell1;
            } else {
                pci = rawPciLe;
            }
            cpu = readLe64(p + 8U);
            sz = readLe64(p + 16U);
        });
        if (!cand.empty()) return cand;

        // 3-cell PCI + 1-cell CPU + 2-cell size (6 x 4 = 24 bytes)
        cand = tryStride(24U, [](const uint8_t* p, uint32_t& flags, uint64_t& pci, uint64_t& cpu, uint64_t& sz) {
            flags = readLe32(p);
            const uint32_t pciMid = readLe32(p + 4U);
            const uint32_t pciLo = readLe32(p + 8U);
            pci = (static_cast<uint64_t>(pciMid) << 32) | pciLo;
            cpu = static_cast<uint64_t>(readLe32(p + 12U));
            sz = readLe64(p + 16U);
        });
        if (!cand.empty()) return cand;
    }

    if ((n % 36U) == 0U) {
        auto cand = tryStride(36U, [](const uint8_t* p, uint32_t& flags, uint64_t& pci, uint64_t& cpu, uint64_t& sz) {
            flags = readLe32(p);
            const uint32_t pciMid = readLe32(p + 4U);
            const uint32_t pciLo = readLe32(p + 8U);
            pci = (static_cast<uint64_t>(pciMid) << 32) | pciLo;
            cpu = readLe64(p + 12U);
            sz = readLe64(p + 20U);
        });
        if (!cand.empty()) return cand;
    }

    return out;
}

void parsePciCompatIds(const std::string& compatList, uint32_t& ioVendorId, uint32_t& ioDeviceId) {
    // Parse IEEE1275 "pciXXXX,YYYY" compatible strings if present (hexadecimal vendor/device)
    size_t pos = 0;
    while ((pos = compatList.find("pci", pos)) != std::string::npos) {
        const size_t comma = compatList.find(',', pos + 3U);
        if (comma != std::string::npos && comma > pos + 3U && comma - (pos + 3U) <= 4U) {
            const std::string vHex = compatList.substr(pos + 3U, comma - (pos + 3U));
            size_t endD = comma + 1U;
            while (endD < compatList.size() && std::isxdigit(static_cast<unsigned char>(compatList[endD]))) {
                endD++;
            }
            if (endD > comma + 1U && endD - (comma + 1U) <= 4U) {
                const std::string dHex = compatList.substr(comma + 1U, endD - (comma + 1U));
                unsigned int v = 0, d = 0;
                if (std::sscanf(vHex.c_str(), "%x", &v) == 1 &&
                    std::sscanf(dHex.c_str(), "%x", &d) == 1 &&
                    v != 0U && d != 0U) {
                    ioVendorId = v;
                    ioDeviceId = d;
                    return;
                }
            }
        }
        pos += 3U;
    }
}

void patchArmIoClocksRec(const DtNode& armIoRoot,
                         DtNode& node,
                         bool prepareForBoot,
                         DeviceTreeSummary& out,
                         std::vector<std::string>& patchedNames,
                         bool& modified) {
    out.armIoNodesScanned++;
    const DtProperty* pName = findDtProp(node, "name");
    const std::string nodeName = pName ? readDtCString(pName->value) : std::string("<unnamed>");
    const std::string compatList = readDtCompatList(findDtProp(node, "compatible"));
    const bool isWdt = isWdtDeviceNode(nodeName, compatList);

    if (isWdt) {
        out.hasWdtNode = true;
        out.wdtCompatible = compatList;
        resolveArmIoRegRegion(armIoRoot, node, out.wdtRegPhys, out.wdtRegSize);
        if (const DtProperty* pClkBefore = findDtProp(node, "clock-frequency")) {
            out.wdtClockBeforeHz = readDtUint(*pClkBefore);
        }
        if (prepareForBoot) {
            // AppleS5L8960XWatchDogTimer::start() queries AppleARMIODevice::getClockFrequency(0),
            // which indexes WDT's `clock-ids[0]` inside AppleT8010IO / AppleT801xIO.
            bool nodePatched = false;
            if (patchDtUintProp(node, "clock-frequency", kGuestCntFrqHz, false, true, 4U)) {
                out.armIoClockPropsPatched++;
                out.patchedClockProps++;
                modified = true;
                nodePatched = true;
            }
            if (patchDtUintProp(node, "timebase-frequency", kGuestCntFrqHz, true, false, 4U)) {
                out.armIoClockPropsPatched++;
                out.patchedClockProps++;
                modified = true;
                nodePatched = true;
            }
            const DtProperty* pClockIds = findDtProp(node, "clock-ids");
            if (!pClockIds || pClockIds->value.size() < 4U) {
                // Default to clock ID 4 ("nclk" -> gPEClockFrequencyInfo.fixed_frequency = 24 MHz)
                setDtPropValue(node, "clock-ids", encodeDtUintSized(4ULL, 4U));
                out.patchedClockProps++;
                modified = true;
                nodePatched = true;
            }
            if (nodePatched) {
                patchedNames.push_back(nodeName);
            }
        }
        if (const DtProperty* pClkAfter = findDtProp(node, "clock-frequency")) {
            out.wdtClockAfterHz = readDtUint(*pClkAfter);
        }
        if (const DtProperty* pClockIdsAfter = findDtProp(node, "clock-ids")) {
            if (pClockIdsAfter->value.size() >= 4U) {
                out.wdtHasClockIds = true;
                out.wdtClockId0 = readLe32(pClockIdsAfter->value.data());
                out.wdtClockIdsStr = formatDtUint32Array(pClockIdsAfter);
            }
        }
    } else if (prepareForBoot) {
        bool nodePatched = false;
        if (patchDtUintProp(node, "clock-frequency", kGuestCntFrqHz, true, false, 4U)) {
            out.armIoClockPropsPatched++;
            out.patchedClockProps++;
            modified = true;
            nodePatched = true;
        }
        if (patchDtUintProp(node, "timebase-frequency", kGuestCntFrqHz, true, false, 4U)) {
            out.armIoClockPropsPatched++;
            out.patchedClockProps++;
            modified = true;
            nodePatched = true;
        }
        if (nodePatched) {
            patchedNames.push_back(nodeName);
        }
    }

    if (isPmgrDeviceNode(nodeName, compatList)) {
        out.hasPmgrNode = true;
        resolveArmIoRegRegion(armIoRoot, node, out.pmgrRegPhys, out.pmgrRegSize);
        uint32_t bridgeCount = 0U;
        if (const DtProperty* pBridges = findDtProp(node, "#bridges")) {
            bridgeCount = static_cast<uint32_t>(readDtUint(*pBridges));
        }
        out.pmgrBridgeCount = bridgeCount;
        const DtProperty* pOptMask = findDtProp(node, "optional-bridge-mask");
        const uint32_t maskBefore = pOptMask ? static_cast<uint32_t>(readDtUint(*pOptMask)) : 0U;
        out.pmgrOptionalBridgeMaskBefore = maskBefore;
        const bool hasSingleBridgeSettings = (findDtProp(node, "bridge-settings") != nullptr);
        out.pmgrHasBridgeSettings = hasSingleBridgeSettings;

        // ApplePMGR::initDriver() (ApplePMGR.cpp:824) loops i = 0..#bridges-1 when
        // "bridge-settings" is absent: for each missing "bridge-settings-%d", it
        // REQUIRES (_optionalBridges & (1 << i)) != 0 from "optional-bridge-mask".
        if (prepareForBoot && !hasSingleBridgeSettings && bridgeCount > 0U && bridgeCount <= 32U) {
            uint32_t missingMask = 0U;
            for (uint32_t bi = 0U; bi < bridgeCount; ++bi) {
                const std::string key = "bridge-settings-" + std::to_string(bi);
                if (findDtProp(node, key.c_str()) == nullptr) {
                    missingMask |= (1U << bi);
                }
            }
            if (missingMask != 0U) {
                const uint32_t targetMask = maskBefore | missingMask;
                if (!pOptMask || pOptMask->value.size() < 4U ||
                    (maskBefore & missingMask) != missingMask) {
                    setDtPropValue(node, "optional-bridge-mask", encodeDtUintSized(targetMask, 4U));
                    modified = true;
                    patchedNames.push_back(nodeName + ":optional-bridge-mask");
                }
            }
        }
        if (const DtProperty* pOptAfter = findDtProp(node, "optional-bridge-mask")) {
            out.pmgrOptionalBridgeMaskAfter = static_cast<uint32_t>(readDtUint(*pOptAfter));
        } else {
            out.pmgrOptionalBridgeMaskAfter = maskBefore;
        }

        // ApplePMGR::initDriver() & AppleT8010PMGR::initDriver():
        //   - "perf-domains" has 28-byte (0x1c) entries:
        //       [0] = voltage-states index (`vsId`, CAN be 0 -> "voltage-states0"!)
        //       [2] = domainType (1 = CPU DVFM, != 1 = non-CPU)
        //       [3] = domainID (1..8; fallback to [0] if [3] == 0 in legacy synthetic DTs)
        //   - "devices" has 48-byte (0x30) entries: [0]=minPerfState, [2]=perfDomainID, [3]=deviceID.
        //   - "voltage-states<vsId>" has 8-byte (word0, word1) entries:
        //       * domainType == 1 (CPU): perfStateCount = leading count with word0 != 0 (< 16),
        //         freqMHz = 0x03e80000 / word0.
        //       * domainType != 1 (non-CPU): perfStateCount = lastEntry.word0 + 1, and each k < perfStateCount
        //         requires some entry with word0 >= k.
        //   - AppleT8010PMGR::initDriver() (AppleT8010PMGR.cpp:134):
        //     if "function-mcc_ctrl" is present, reads "mcx-fast-cpu-frequency" (MHz) and calls
        //     frequencyMHzToPerfState(domainID = 2, freqMHz), REQUIRING an exact match != kPerfStateNone (0xFF).
        uint32_t maxMinPerfStateByDomain[256]{};
        bool hasDeviceForDomain[256]{};
        if (const DtProperty* pDevices = findDtProp(node, "devices")) {
            const size_t devCount = pDevices->value.size() / 48U;
            for (size_t di = 0U; di < devCount; ++di) {
                const uint8_t* ent = pDevices->value.data() + di * 48U;
                const uint8_t devId = ent[3];
                const uint8_t domId = ent[2];
                const uint8_t minPs = ent[0];
                if (devId != 0U && domId >= 1U && domId <= 8U) {
                    if (!hasDeviceForDomain[domId] || minPs > maxMinPerfStateByDomain[domId]) {
                        maxMinPerfStateByDomain[domId] = minPs;
                        hasDeviceForDomain[domId] = true;
                    }
                }
            }
        }

        auto encodeCpuFreqWord = [](uint32_t targetMhz, uint32_t& outActualMhz) -> uint32_t {
            if (targetMhz == 0U) targetMhz = 600U;
            uint32_t w = 0x03E80000U / targetMhz;
            if (w == 0U) w = 1U;
            if (0x03E80000U / w == targetMhz) {
                outActualMhz = targetMhz;
                return w;
            }
            if (0x03E80000U / (w + 1U) == targetMhz) {
                outActualMhz = targetMhz;
                return w + 1U;
            }
            if (w > 1U && 0x03E80000U / (w - 1U) == targetMhz) {
                outActualMhz = targetMhz;
                return w - 1U;
            }
            outActualMhz = 0x03E80000U / w;
            return w;
        };

        const bool hasMccCtrl = (findDtProp(node, "function-mcc_ctrl") != nullptr);
        const DtProperty* pMcxFastProp = findDtProp(node, "mcx-fast-cpu-frequency");
        const bool hasMcxFastProp = (pMcxFastProp != nullptr && pMcxFastProp->value.size() >= 4U);
        uint32_t mcxFastTargetMhz = hasMcxFastProp ? static_cast<uint32_t>(readDtUint(*pMcxFastProp)) : 0U;
        uint32_t mcxFastExactMhz = mcxFastTargetMhz;
        uint32_t mcxFastExactWord = 0U;
        if (mcxFastTargetMhz > 0U) {
            mcxFastExactWord = encodeCpuFreqWord(mcxFastTargetMhz, mcxFastExactMhz);
        }

        auto parseVvfcFreqsMhz = [&](const char* propName) -> std::vector<uint32_t> {
            std::vector<uint32_t> freqs;
            const DtProperty* pVvfc = findDtProp(node, propName);
            if (!pVvfc || pVvfc->value.size() < 8U) {
                return freqs;
            }
            const size_t cnt = pVvfc->value.size() / 8U;
            freqs.reserve(cnt);
            for (size_t k = 0U; k < cnt; ++k) {
                const uint32_t w0 = readLe32(pVvfc->value.data() + k * 8U);
                const uint32_t w1 = readLe32(pVvfc->value.data() + k * 8U + 4U);
                const uint32_t freqMhz = w0 >> 16;
                const uint32_t powerMw = w1 >> 16;
                if (freqMhz == 0U || powerMw == 0U) {
                    continue;
                }
                if (std::find(freqs.begin(), freqs.end(), freqMhz) == freqs.end()) {
                    freqs.push_back(freqMhz);
                }
            }
            std::sort(freqs.begin(), freqs.end());
            return freqs;
        };
        const std::vector<uint32_t> ecoreVvfcMhz = parseVvfcFreqsMhz("ecore-static-vvfc");
        const std::vector<uint32_t> pcoreVvfcMhz = parseVvfcFreqsMhz("pcore-static-vvfc");
        const bool hasVvfcSplit =
            !ecoreVvfcMhz.empty() &&
            !pcoreVvfcMhz.empty() &&
            (pcoreVvfcMhz.front() < ecoreVvfcMhz.back());

        auto matchesVvfcTable = [](uint32_t freqMhz, const std::vector<uint32_t>& vvfc) -> bool {
            for (uint32_t v : vvfc) {
                if (freqMhz >= v && (freqMhz - v) < 2U) {
                    return true;
                }
            }
            return false;
        };

        if (const DtProperty* pPerfDomains = findDtProp(node, "perf-domains")) {
            const size_t pdCount = pPerfDomains->value.size() / 28U;
            out.pmgrPerfDomainsCount = static_cast<uint32_t>(pdCount);
            std::ostringstream vsDiag;
            for (size_t pi = 0U; pi < pdCount; ++pi) {
                const uint8_t* pd = pPerfDomains->value.data() + pi * 28U;
                const uint8_t vsId = pd[0];
                const uint8_t domType = pd[2];
                const uint8_t rawDomId = pd[3];
                const uint8_t domId = (rawDomId >= 1U && rawDomId <= 8U) ? rawDomId : vsId;
                if (domId < 1U || domId > 8U) {
                    continue;
                }
                const std::string vsKey = "voltage-states" + std::to_string(static_cast<uint32_t>(vsId));
                DtProperty* pVs = findDtPropMut(node, vsKey.c_str());

                const uint32_t minReqStates = hasDeviceForDomain[domId]
                    ? std::min<uint32_t>(15U, maxMinPerfStateByDomain[domId] + 1U)
                    : 1U;
                const size_t existingSlots = pVs ? (pVs->value.size() / 8U) : 0U;

                auto computeCurPerfStateCount = [&](const DtProperty* prop) -> uint32_t {
                    if (!prop || prop->value.size() < 8U) return 0U;
                    const size_t cnt = prop->value.size() / 8U;
                    if (domType == 1U) {
                        uint32_t n = 0U;
                        for (size_t k = 0U; k < cnt; ++k) {
                            const uint32_t w0 = readLe32(prop->value.data() + k * 8U);
                            const uint32_t w1 = readLe32(prop->value.data() + k * 8U + 4U);
                            if (w0 == 0U || w1 == 0U) break;
                            n++;
                        }
                        return (n < 16U) ? n : 0U;
                    }
                    const uint32_t lastW0 = readLe32(prop->value.data() + (cnt - 1U) * 8U);
                    const uint32_t psCnt = lastW0 + 1U;
                    for (uint32_t k = 0U; k < psCnt; ++k) {
                        bool ok = false;
                        for (size_t j = 0U; j < cnt; ++j) {
                            if (readLe32(prop->value.data() + j * 8U) >= k) {
                                ok = true;
                                break;
                            }
                        }
                        if (!ok) return 0U;
                    }
                    return psCnt;
                };

                const uint32_t curStates = computeCurPerfStateCount(pVs);
                const bool needMcxMatch = (domId == 2U && domType == 1U && (hasMcxFastProp || hasMccCtrl));
                const bool useVvfcSplit = (domId == 2U && domType == 1U && hasVvfcSplit);
                bool hasExactMcxInCur = false;
                bool hasOver756Mhz = false;
                uint32_t maxCurFreqMhz = 0U;
                uint32_t curPcoreLowest = 0U;
                bool curVvfcAligned = true;
                if (domType == 1U && pVs && curStates > 0U) {
                    uint32_t prevFreqMhz = 0U;
                    uint32_t dropCount = 0U;
                    for (uint32_t k = 0U; k < curStates; ++k) {
                        const uint32_t w0 = readLe32(pVs->value.data() + static_cast<size_t>(k) * 8U);
                        const uint32_t mhz = (w0 != 0U) ? (0x03E80000U / w0) : 0U;
                        if (k > 0U && mhz < prevFreqMhz) {
                            curPcoreLowest = k;
                            dropCount++;
                        }
                        prevFreqMhz = mhz;
                        if (mhz > maxCurFreqMhz) maxCurFreqMhz = mhz;
                        if (mhz > 756U) hasOver756Mhz = true;
                        if (mcxFastExactMhz > 0U && mhz == mcxFastExactMhz) {
                            hasExactMcxInCur = true;
                        }
                    }
                    if (useVvfcSplit) {
                        if (curPcoreLowest == 0U || dropCount != 1U) {
                            curVvfcAligned = false;
                        } else {
                            for (uint32_t k = 0U; k < curStates; ++k) {
                                const uint32_t w0 = readLe32(pVs->value.data() + static_cast<size_t>(k) * 8U);
                                const uint32_t mhz = (w0 != 0U) ? (0x03E80000U / w0) : 0U;
                                if (k < curPcoreLowest) {
                                    if (!matchesVvfcTable(mhz, ecoreVvfcMhz)) {
                                        curVvfcAligned = false;
                                        break;
                                    }
                                } else {
                                    if (!matchesVvfcTable(mhz, pcoreVvfcMhz)) {
                                        curVvfcAligned = false;
                                        break;
                                    }
                                }
                            }
                            if (needMcxMatch && mcxFastExactMhz > 0U) {
                                bool mcxInPcore = false;
                                for (uint32_t k = curPcoreLowest; k < curStates; ++k) {
                                    const uint32_t w0 = readLe32(pVs->value.data() + static_cast<size_t>(k) * 8U);
                                    const uint32_t mhz = (w0 != 0U) ? (0x03E80000U / w0) : 0U;
                                    if (mhz == mcxFastExactMhz) {
                                        mcxInPcore = true;
                                        break;
                                    }
                                }
                                if (!mcxInPcore) {
                                    curVvfcAligned = false;
                                }
                            }
                        }
                    }
                } else if (useVvfcSplit) {
                    curVvfcAligned = false;
                }

                const bool mcxMismatch = needMcxMatch &&
                    ((mcxFastTargetMhz == 0U) || !hasExactMcxInCur || !hasOver756Mhz);

                const bool needsPatch =
                    (pVs == nullptr) ||
                    (existingSlots == 0U) ||
                    (pVs->value.size() % 8U != 0U) ||
                    (curStates < minReqStates) ||
                    (useVvfcSplit && !curVvfcAligned) ||
                    mcxMismatch;

                if (prepareForBoot && needsPatch) {
                    if (needMcxMatch && mcxFastTargetMhz == 0U) {
                        uint32_t chosenMhz = (maxCurFreqMhz > 756U) ? maxCurFreqMhz : 2340U;
                        if (useVvfcSplit) {
                            chosenMhz = pcoreVvfcMhz.back();
                        }
                        mcxFastExactWord = encodeCpuFreqWord(chosenMhz, mcxFastExactMhz);
                        setDtPropValue(node, "mcx-fast-cpu-frequency", encodeDtUintSized(mcxFastExactMhz, 4U));
                        mcxFastTargetMhz = mcxFastExactMhz;
                        modified = true;
                        patchedNames.push_back(nodeName + ":mcx-fast-cpu-frequency");
                    } else if (needMcxMatch && mcxFastExactMhz != mcxFastTargetMhz) {
                        setDtPropValue(node, "mcx-fast-cpu-frequency", encodeDtUintSized(mcxFastExactMhz, 4U));
                        mcxFastTargetMhz = mcxFastExactMhz;
                        modified = true;
                        patchedNames.push_back(nodeName + ":mcx-fast-cpu-frequency");
                    }

                    uint32_t targetSlots = std::max<uint32_t>(
                        static_cast<uint32_t>(existingSlots), minReqStates);
                    if (domType == 1U) {
                        struct CpuDvfmPair {
                            uint32_t mhz;
                            uint32_t word0;
                            uint32_t voltMv;
                        };
                        std::vector<CpuDvfmPair> pairs;
                        uint32_t patchedPcoreLowest = 0U;
                        if (useVvfcSplit) {
                            // Real Apple T8010 / D10AP DVFM table layout:
                            // Indices [0 .. eCount-1] hold E-core states from `ecore-static-vvfc`,
                            // followed by indices [eCount .. total-1] holding P-core states from `pcore-static-vvfc`.
                            // Because pcore[0] < ecore.back() (e.g. 756 MHz < 1092 MHz), ApplePMGR::initDriver()
                            // detects freq[i] < freq[i-1] at i = eCount and sets _statePcoreLowest = eCount (> 0),
                            // avoiding AppleT8010PMGR.cpp:602 ASSERT while matching VVFC within < 2 MHz.
                            size_t eCount = ecoreVvfcMhz.size();
                            size_t pCount = pcoreVvfcMhz.size();
                            if (eCount + pCount > 15U) {
                                eCount = std::min<size_t>(eCount, 3U);
                                pCount = std::min<size_t>(pCount, 15U - eCount);
                            }
                            pairs.reserve(eCount + pCount);
                            for (size_t ei = 0U; ei < eCount; ++ei) {
                                uint32_t actualMhz = 0U;
                                const uint32_t w0 = encodeCpuFreqWord(ecoreVvfcMhz[ei], actualMhz);
                                const uint32_t voltMv = (eCount > 1U)
                                    ? (625U + static_cast<uint32_t>((ei * 200U) / (eCount - 1U)))
                                    : 700U;
                                pairs.push_back({actualMhz, w0, voltMv});
                            }
                            patchedPcoreLowest = static_cast<uint32_t>(pairs.size());
                            for (size_t pj = 0U; pj < pCount; ++pj) {
                                uint32_t actualMhz = 0U;
                                const uint32_t w0 = encodeCpuFreqWord(pcoreVvfcMhz[pj], actualMhz);
                                const uint32_t voltMv = (pCount > 1U)
                                    ? (680U + static_cast<uint32_t>((pj * 380U) / (pCount - 1U)))
                                    : 940U;
                                pairs.push_back({actualMhz, w0, voltMv});
                            }
                        } else {
                            if (curStates >= minReqStates && curStates > 0U && pVs != nullptr) {
                                // Preserve existing valid CPU table and inject any missing fast CPU state
                                pairs.reserve(curStates + 2U);
                                for (uint32_t k = 0U; k < curStates; ++k) {
                                    const uint32_t w0 = readLe32(pVs->value.data() + static_cast<size_t>(k) * 8U);
                                    const uint32_t w1 = readLe32(pVs->value.data() + static_cast<size_t>(k) * 8U + 4U);
                                    pairs.push_back({0x03E80000U / w0, w0, w1});
                                }
                            } else {
                                const uint32_t baseCount = std::min<uint32_t>(
                                    14U, std::max<uint32_t>(minReqStates, std::min<uint32_t>(targetSlots, 7U)));
                                pairs.reserve(baseCount + 2U);
                                for (uint32_t k = 0U; k < baseCount; ++k) {
                                    const uint32_t nominalMhz = (baseCount > 1U)
                                        ? (600U + (k * (2340U - 600U)) / (baseCount - 1U))
                                        : 2340U;
                                    uint32_t actualMhz = 0U;
                                    const uint32_t w0 = encodeCpuFreqWord(nominalMhz, actualMhz);
                                    const uint32_t voltMv = 620U + k * 60U;
                                    pairs.push_back({actualMhz, w0, voltMv});
                                }
                            }

                            if (needMcxMatch && mcxFastExactMhz > 0U) {
                                bool foundExact = false;
                                bool hasHigh = false;
                                for (const auto& p : pairs) {
                                    if (p.mhz == mcxFastExactMhz) foundExact = true;
                                    if (p.mhz > 756U) hasHigh = true;
                                }
                                if (!foundExact) {
                                    const uint32_t estVolt = 880U;
                                    if (pairs.size() < 15U) {
                                        pairs.push_back({mcxFastExactMhz, mcxFastExactWord, estVolt});
                                    } else {
                                        size_t bestIdx = 0U;
                                        uint32_t bestDiff = UINT32_MAX;
                                        for (size_t i = 0U; i < pairs.size(); ++i) {
                                            const uint32_t d = (pairs[i].mhz > mcxFastExactMhz)
                                                ? (pairs[i].mhz - mcxFastExactMhz)
                                                : (mcxFastExactMhz - pairs[i].mhz);
                                            if (d < bestDiff) {
                                                bestDiff = d;
                                                bestIdx = i;
                                            }
                                        }
                                        pairs[bestIdx] = {mcxFastExactMhz, mcxFastExactWord, pairs[bestIdx].voltMv};
                                    }
                                }
                                if (!hasHigh && mcxFastExactMhz <= 756U) {
                                    uint32_t hiMhz = 0U;
                                    const uint32_t hiWord = encodeCpuFreqWord(2340U, hiMhz);
                                    if (pairs.size() < 15U) {
                                        pairs.push_back({hiMhz, hiWord, 1020U});
                                    } else {
                                        pairs.back() = {hiMhz, hiWord, 1020U};
                                    }
                                }
                                std::sort(pairs.begin(), pairs.end(), [](const CpuDvfmPair& a, const CpuDvfmPair& b) {
                                    return a.mhz < b.mhz;
                                });
                            }
                        }

                        const uint32_t activeCount = std::min<uint32_t>(15U, static_cast<uint32_t>(pairs.size()));
                        targetSlots = std::max<uint32_t>(targetSlots, activeCount);
                        std::vector<uint8_t> newBytes(static_cast<size_t>(targetSlots) * 8U, 0U);
                        for (uint32_t k = 0U; k < activeCount; ++k) {
                            const size_t off = static_cast<size_t>(k) * 8U;
                            const uint32_t freqWord = pairs[k].word0;
                            const uint32_t voltMv = pairs[k].voltMv ? pairs[k].voltMv : (620U + k * 60U);
                            newBytes[off + 0U] = static_cast<uint8_t>(freqWord & 0xFFU);
                            newBytes[off + 1U] = static_cast<uint8_t>((freqWord >> 8) & 0xFFU);
                            newBytes[off + 2U] = static_cast<uint8_t>((freqWord >> 16) & 0xFFU);
                            newBytes[off + 3U] = static_cast<uint8_t>((freqWord >> 24) & 0xFFU);
                            newBytes[off + 4U] = static_cast<uint8_t>(voltMv & 0xFFU);
                            newBytes[off + 5U] = static_cast<uint8_t>((voltMv >> 8) & 0xFFU);
                            newBytes[off + 6U] = static_cast<uint8_t>((voltMv >> 16) & 0xFFU);
                            newBytes[off + 7U] = static_cast<uint8_t>((voltMv >> 24) & 0xFFU);
                        }
                        setDtPropValue(node, vsKey.c_str(), newBytes);
                        if (out.pmgrVoltageStatesPatched > 0U) vsDiag << ",";
                        vsDiag << "vs" << static_cast<uint32_t>(vsId)
                               << "(d" << static_cast<uint32_t>(domId) << ",cpu";
                        if (patchedPcoreLowest > 0U) {
                            vsDiag << ",pcore@" << patchedPcoreLowest;
                        }
                        vsDiag << "):" << curStates << "->" << activeCount;
                        out.pmgrVoltageStatesPatched++;
                        modified = true;
                        patchedNames.push_back(nodeName + ":" + vsKey);
                    } else {
                        targetSlots = std::max<uint32_t>(targetSlots, 4U);
                        std::vector<uint8_t> newBytes(static_cast<size_t>(targetSlots) * 8U, 0U);
                        for (uint32_t k = 0U; k < targetSlots; ++k) {
                            uint32_t voltMv = 650U + k * 50U;
                            if (pVs && (static_cast<size_t>(k) * 8U + 8U) <= pVs->value.size()) {
                                const uint32_t oldV = readLe32(pVs->value.data() + static_cast<size_t>(k) * 8U + 4U);
                                if (oldV != 0U) voltMv = oldV;
                            }
                            const size_t off = static_cast<size_t>(k) * 8U;
                            newBytes[off + 0U] = static_cast<uint8_t>(k & 0xFFU);
                            newBytes[off + 1U] = static_cast<uint8_t>((k >> 8) & 0xFFU);
                            newBytes[off + 2U] = static_cast<uint8_t>((k >> 16) & 0xFFU);
                            newBytes[off + 3U] = static_cast<uint8_t>((k >> 24) & 0xFFU);
                            newBytes[off + 4U] = static_cast<uint8_t>(voltMv & 0xFFU);
                            newBytes[off + 5U] = static_cast<uint8_t>((voltMv >> 8) & 0xFFU);
                            newBytes[off + 6U] = static_cast<uint8_t>((voltMv >> 16) & 0xFFU);
                            newBytes[off + 7U] = static_cast<uint8_t>((voltMv >> 24) & 0xFFU);
                        }
                        setDtPropValue(node, vsKey.c_str(), newBytes);
                        if (out.pmgrVoltageStatesPatched > 0U) vsDiag << ",";
                        vsDiag << "vs" << static_cast<uint32_t>(vsId)
                               << "(d" << static_cast<uint32_t>(domId) << "):"
                               << curStates << "->" << targetSlots;
                        out.pmgrVoltageStatesPatched++;
                        modified = true;
                        patchedNames.push_back(nodeName + ":" + vsKey);
                    }
                }
            }
            out.pmgrVoltageStatesDiag = vsDiag.str();

            if (const DtProperty* pMcxAfter = findDtProp(node, "mcx-fast-cpu-frequency")) {
                out.pmgrMcxFastCpuFreqMhz = static_cast<uint32_t>(readDtUint(*pMcxAfter));
                if (out.pmgrMcxFastCpuFreqMhz > 0U) {
                    for (size_t pi = 0U; pi < pdCount; ++pi) {
                        const uint8_t* pd = pPerfDomains->value.data() + pi * 28U;
                        const uint8_t vsId = pd[0];
                        const uint8_t domType = pd[2];
                        const uint8_t rawDomId = pd[3];
                        const uint8_t domId = (rawDomId >= 1U && rawDomId <= 8U) ? rawDomId : vsId;
                        if (domId != 2U || domType != 1U) continue;
                        const std::string vsKey = "voltage-states" + std::to_string(static_cast<uint32_t>(vsId));
                        if (const DtProperty* pVsAfter = findDtProp(node, vsKey.c_str())) {
                            const size_t slots = pVsAfter->value.size() / 8U;
                            for (size_t k = 0U; k < slots && k < 15U; ++k) {
                                const uint32_t w0 = readLe32(pVsAfter->value.data() + k * 8U);
                                if (w0 == 0U) break;
                                if ((0x03E80000U / w0) == out.pmgrMcxFastCpuFreqMhz) {
                                    out.pmgrMcxFastStateFound = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (isAicDeviceNode(nodeName, compatList)) {
        out.hasAicNode = true;
        resolveArmIoRegRegion(armIoRoot, node, out.aicRegPhys, out.aicRegSize);
        DtProperty* pIpidMask = findDtPropMut(node, "ipid-mask");
        if (pIpidMask) {
            out.aicIpidMaskLenBefore = static_cast<uint32_t>(pIpidMask->value.size());
            // AppleInterruptController::start() (AppleInterruptController.cpp:126) checks
            // ipid-mask byte length == ((numExtInts + 31) >> 5) * 4.
            // Expand undersized < 44-byte masks (e.g. 40 bytes on D10AP) to 44 bytes while
            // preserving existing mask words verbatim.
            if (prepareForBoot && pIpidMask->value.size() < 44U) {
                pIpidMask->value.resize(44U, 0U);
                pIpidMask->rawLengthFlags = static_cast<uint32_t>(pIpidMask->value.size() & 0x7FFFFFFFU);
                modified = true;
                patchedNames.push_back(nodeName + ":ipid-mask");
            }
            out.aicIpidMaskLenAfter = static_cast<uint32_t>(pIpidMask->value.size());
        } else if (prepareForBoot) {
            setDtPropValue(node, "ipid-mask", std::vector<uint8_t>(44U, 0U));
            out.aicIpidMaskLenBefore = 0U;
            out.aicIpidMaskLenAfter = 44U;
            modified = true;
            patchedNames.push_back(nodeName + ":ipid-mask");
        }
    }

    if (isApcieDeviceNode(nodeName, compatList)) {
        out.hasApcieNode = true;
        // AppleT8010PCIe::configure (0xfffffff006b1fe30..0xfffffff006b1fe84) reads
        // provider->getProperty("phy-params") and panics ("_phyTunables != nullptr")
        // if absent. Real iOS 11.4.1 D10AP devicetree.d10ap.raw omits it until iBoot
        // populates it; supply an empty 0-byte OSData so configuration proceeds safely
        // without fabricating register writes.
        if (prepareForBoot && !findDtProp(node, "phy-params")) {
            setDtPropValue(node, "phy-params", {});
            modified = true;
            patchedNames.push_back(nodeName + ":phy-params");
        }
        const auto regs = resolveArmIoAllRegRegions(armIoRoot, node, "apcie");
        for (const auto& r : regs) {
            if (r.sizeBytes >= 0x100000ULL &&
                (out.apcieEcamBase == 0ULL || r.sizeBytes > out.apcieEcamSize)) {
                if (out.apcieEcamBase != 0ULL) {
                    out.apcieCtrlRegions.push_back(DtMmioRegion{"apcie-alt", out.apcieEcamBase, out.apcieEcamSize});
                }
                out.apcieEcamBase = r.physBase;
                out.apcieEcamSize = r.sizeBytes;
            } else {
                out.apcieCtrlRegions.push_back(r);
            }
        }
        out.apcieRanges = parseApcieRangesProp(armIoRoot, findDtProp(node, "ranges"));
        out.apcieInterrupts = readDtUint32Array(findDtProp(node, "interrupts"));

        for (size_t bi = 0; bi < node.children.size(); ++bi) {
            const auto& br = node.children[bi];
            const DtProperty* brNameP = findDtProp(br, "name");
            const std::string brName = brNameP ? readDtCString(brNameP->value) : ("bridge" + std::to_string(bi));
            if (brName.find("bridge") == std::string::npos &&
                brName.find("pcie") == std::string::npos &&
                brName.find("port") == std::string::npos) {
                continue;
            }
            DtApcieBridgeInfo bInfo;
            bInfo.name = brName;
            bInfo.portIndex = static_cast<uint32_t>(out.apcieBridges.size());
            // Extract numeric port index from e.g. "pci-bridge0"
            for (size_t k = brName.size(); k > 0U; --k) {
                if (!std::isdigit(static_cast<unsigned char>(brName[k - 1U]))) {
                    if (k < brName.size()) {
                        bInfo.portIndex = static_cast<uint32_t>(std::strtoul(brName.substr(k).c_str(), nullptr, 10));
                    }
                    break;
                }
            }
            bInfo.devNum = bInfo.portIndex;
            if (const DtProperty* pBrReg = findDtProp(br, "reg")) {
                if (pBrReg->value.size() >= 4U) {
                    const uint32_t cell0 = readLe32(pBrReg->value.data());
                    // IEEE1275 PCI reg cell0: bits [23:16]=bus, [15:11]=device, [10:8]=fn
                    if (((cell0 >> 16) & 0xFFU) == 0U && pBrReg->value.size() <= 20U) {
                        const uint32_t pciDev = (cell0 >> 11) & 0x1FU;
                        if (pciDev != 0U || bInfo.portIndex == 0U) {
                            bInfo.devNum = pciDev;
                        }
                    }
                }
                if (pBrReg->value.size() >= 16U && (pBrReg->value.size() % 16U) == 0U) {
                    for (const auto& r : resolveArmIoAllRegRegions(armIoRoot, br, brName)) {
                        if (r.physBase >= kD10ApSocMmioBase && r.physBase < kGuestDramBase &&
                            r.sizeBytes >= 0x1000ULL && (r.physBase & 0xFFFULL) == 0ULL) {
                            bInfo.regions.push_back(r);
                        }
                    }
                }
            }
            if (const DtProperty* pBvid = findDtProp(br, "vendor-id")) {
                bInfo.bridgeVendorId = static_cast<uint32_t>(readDtUint(*pBvid));
            }
            if (const DtProperty* pBdid = findDtProp(br, "device-id")) {
                bInfo.bridgeDeviceId = static_cast<uint32_t>(readDtUint(*pBdid));
            }
            if (const DtProperty* pMsiOff = findDtProp(br, "msi-vector-offset")) {
                bInfo.msiVectorOffset = static_cast<uint32_t>(readDtUint(*pMsiOff));
            } else if (const DtProperty* pMsiBase = findDtProp(br, "msi-vector-base")) {
                bInfo.msiVectorOffset = static_cast<uint32_t>(readDtUint(*pMsiBase));
            }
            if (const DtProperty* pMsiVecs = findDtProp(br, "#msi-vectors")) {
                bInfo.msiVectorsCount = static_cast<uint32_t>(readDtUint(*pMsiVecs));
            } else if (const DtProperty* pMsiVecsAlt = findDtProp(br, "msi-vectors")) {
                bInfo.msiVectorsCount = static_cast<uint32_t>(readDtUint(*pMsiVecsAlt));
            }
            bInfo.interrupts = readDtUint32Array(findDtProp(br, "interrupts"));
            if (!br.children.empty()) {
                const DtNode& ep = br.children.front();
                const DtProperty* epNameP = findDtProp(ep, "name");
                bInfo.endpointName = epNameP ? readDtCString(epNameP->value) : std::string("ep");
                bInfo.endpointCompat = readDtCompatList(findDtProp(ep, "compatible"));
                parsePciCompatIds(bInfo.endpointCompat, bInfo.endpointVendorId, bInfo.endpointDeviceId);
                if (const DtProperty* pEvid = findDtProp(ep, "vendor-id")) {
                    const uint32_t v = static_cast<uint32_t>(readDtUint(*pEvid));
                    if (v != 0U) bInfo.endpointVendorId = v;
                }
                if (const DtProperty* pEdid = findDtProp(ep, "device-id")) {
                    const uint32_t d = static_cast<uint32_t>(readDtUint(*pEdid));
                    if (d != 0U) bInfo.endpointDeviceId = d;
                }
                if (const DtProperty* pCls = findDtProp(ep, "class-code")) {
                    const uint32_t c = static_cast<uint32_t>(readDtUint(*pCls));
                    if (c != 0U) bInfo.endpointClassCode = c & 0xFFFFFFU;
                }
            }
            out.apcieBridges.push_back(std::move(bInfo));
        }
    }

    if (isDartDeviceNode(nodeName, compatList)) {
        DtDartDeviceInfo dInfo;
        dInfo.name = nodeName;
        dInfo.compatible = compatList;
        dInfo.regions = resolveArmIoAllRegRegions(armIoRoot, node, nodeName);
        dInfo.interrupts = readDtUint32Array(findDtProp(node, "interrupts"));
        if (!dInfo.regions.empty()) {
            out.dartDevices.push_back(std::move(dInfo));
        }
    }

    if (isDisp0DeviceNode(nodeName, compatList)) {
        out.hasDisp0Node = true;
        const auto regs = resolveArmIoAllRegRegions(armIoRoot, node, nodeName);
        out.disp0Regions.insert(out.disp0Regions.end(), regs.begin(), regs.end());
        const auto irqs = readDtUint32Array(findDtProp(node, "interrupts"));
        out.disp0Interrupts.insert(out.disp0Interrupts.end(), irqs.begin(), irqs.end());
        if (const DtProperty* pW = findDtProp(node, "width")) {
            out.disp0Width = static_cast<uint32_t>(readDtUint(*pW));
        }
        if (const DtProperty* pH = findDtProp(node, "height")) {
            out.disp0Height = static_cast<uint32_t>(readDtUint(*pH));
        }
    }

    if (isTempSensorDeviceNode(nodeName, compatList)) {
        const auto regs = resolveArmIoAllRegRegions(armIoRoot, node, nodeName);
        out.tempSensorRegions.insert(out.tempSensorRegions.end(), regs.begin(), regs.end());
    }

    for (auto& ch : node.children) {
        patchArmIoClocksRec(armIoRoot, ch, prepareForBoot, out, patchedNames, modified);
    }
}

void normalizeArmIoClockTable(DtNode& armIoRoot,
                              bool prepareForBoot,
                              DeviceTreeSummary& out,
                              std::vector<std::string>& patchedNames,
                              bool& modified) {
    if (prepareForBoot) {
        if (patchDtUintProp(armIoRoot, "usbphy-frequency", kGuestCntFrqHz, true, false, 4U)) {
            out.patchedClockProps++;
            modified = true;
            patchedNames.push_back("arm-io:usbphy");
        }
    }

    DtProperty* pFreqs = findDtPropMut(armIoRoot, "clock-frequencies");
    if (prepareForBoot) {
        const size_t minWdtNeed = (out.wdtHasClockIds && out.wdtClockId0 >= 256U)
            ? std::max<size_t>(66U, static_cast<size_t>(out.wdtClockId0 - 256U) + 1U)
            : 0U;

        if (!pFreqs && minWdtNeed > 0U) {
            std::vector<uint8_t> arr(minWdtNeed * 4U, 0U);
            for (size_t i = 0; i < minWdtNeed; ++i) {
                const auto enc = encodeDtUintSized(kGuestCntFrqHz, 4U);
                std::memcpy(arr.data() + i * 4U, enc.data(), 4U);
            }
            setDtPropValue(armIoRoot, "clock-frequencies", arr);
            out.armIoClkFreqArrayPatched += static_cast<uint32_t>(minWdtNeed);
            out.patchedClockProps++;
            modified = true;
            patchedNames.push_back("arm-io:clock-frequencies");
            pFreqs = findDtPropMut(armIoRoot, "clock-frequencies");
        } else if (pFreqs && (pFreqs->value.size() >= 4U || minWdtNeed > 0U)) {
            if (minWdtNeed > 0U && pFreqs->value.size() < minWdtNeed * 4U) {
                pFreqs->value.resize(minWdtNeed * 4U, 0U);
                pFreqs->rawLengthFlags = static_cast<uint32_t>(pFreqs->value.size() & 0x7FFFFFFFU);
                modified = true;
            }
            const size_t count = pFreqs->value.size() / 4U;
            const auto enc24M = encodeDtUintSized(kGuestCntFrqHz, 4U);
            uint32_t slotsPatched = 0U;
            for (size_t i = 0; i < count; ++i) {
                const uint32_t cur = readLe32(pFreqs->value.data() + i * 4U);
                if (cur == 0U) {
                    std::memcpy(pFreqs->value.data() + i * 4U, enc24M.data(), 4U);
                    slotsPatched++;
                }
            }
            if (slotsPatched > 0U) {
                out.armIoClkFreqArrayPatched += slotsPatched;
                out.patchedClockProps += slotsPatched;
                modified = true;
                patchedNames.push_back("arm-io:clock-frequencies[" + std::to_string(slotsPatched) + "]");
            }
        }
    }

    if (const DtProperty* pFreqsAfter = findDtProp(armIoRoot, "clock-frequencies")) {
        const size_t count = pFreqsAfter->value.size() / 4U;
        out.armIoClkFreqArrayCount = static_cast<uint32_t>(count);
        uint32_t zeroLeft = 0U;
        for (size_t i = 0; i < count; ++i) {
            if (readLe32(pFreqsAfter->value.data() + i * 4U) == 0U) {
                zeroLeft++;
            }
        }
        out.armIoClkFreqArrayZeroLeft = zeroLeft;
    }
}

bool parseAppleDtNodeRec(const uint8_t* data, size_t len, size_t& pos, uint32_t depth, DtNode& outNode) {
    if (depth > 32U || pos + 8U > len) return false;
    const uint32_t nProps = readLe32(data + pos);
    const uint32_t nChildren = readLe32(data + pos + 4);
    pos += 8U;

    if (depth == 0U && nProps == 0U) return false;
    if (nProps > 512U || nChildren > 512U) return false;

    outNode.props.reserve(nProps);
    for (uint32_t i = 0; i < nProps; ++i) {
        if (pos + 36U > len) return false;
        DtProperty prop{};
        std::memcpy(prop.name, data + pos, 32U);
        // Validate printable ASCII property name up to first NUL
        size_t nameLen = 0;
        while (nameLen < 32U && prop.name[nameLen] != '\0') {
            const unsigned char ch = static_cast<unsigned char>(prop.name[nameLen]);
            if (ch < 0x20U || ch >= 0x7FU) return false;
            nameLen++;
        }
        if (nameLen == 0U) return false;

        prop.rawLengthFlags = readLe32(data + pos + 32U);
        const uint32_t propLen = prop.rawLengthFlags & 0x7FFFFFFFU;
        pos += 36U;
        const size_t aligned = (static_cast<size_t>(propLen) + 3ULL) & ~3ULL;
        if (propLen > 16U * 1024U * 1024U || pos + aligned > len) return false;
        prop.value.assign(data + pos, data + pos + propLen);
        pos += aligned;
        outNode.props.push_back(std::move(prop));
    }

    outNode.children.resize(nChildren);
    for (uint32_t c = 0; c < nChildren; ++c) {
        if (!parseAppleDtNodeRec(data, len, pos, depth + 1U, outNode.children[c])) {
            return false;
        }
    }
    return true;
}

uint32_t clearExternalFlagsRec(DtNode& node) {
    uint32_t cleared = 0;
    for (auto& prop : node.props) {
        if ((prop.rawLengthFlags & 0x80000000U) != 0U) {
            prop.rawLengthFlags &= 0x7FFFFFFFU;
            cleared++;
        }
    }
    for (auto& child : node.children) {
        cleared += clearExternalFlagsRec(child);
    }
    return cleared;
}

void serializeAppleDtNodeRec(const DtNode& node, std::vector<uint8_t>& out, bool stripExternalFlags = true) {
    auto pushLe32 = [&](uint32_t v) {
        out.push_back(static_cast<uint8_t>(v & 0xFFU));
        out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFU));
        out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFU));
        out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFU));
    };

    pushLe32(static_cast<uint32_t>(node.props.size()));
    pushLe32(static_cast<uint32_t>(node.children.size()));
    for (const auto& prop : node.props) {
        out.insert(out.end(), prop.name, prop.name + 32U);
        const uint32_t extFlag = stripExternalFlags ? 0U : (prop.rawLengthFlags & 0x80000000U);
        const uint32_t lenWord = static_cast<uint32_t>(prop.value.size() & 0x7FFFFFFFU) | extFlag;
        pushLe32(lenWord);
        out.insert(out.end(), prop.value.begin(), prop.value.end());
        const size_t pad = (4ULL - (prop.value.size() & 3ULL)) & 3ULL;
        for (size_t k = 0; k < pad; ++k) {
            out.push_back(0U);
        }
    }
    for (const auto& child : node.children) {
        serializeAppleDtNodeRec(child, out, stripExternalFlags);
    }
}

DeviceTreeSummary inspectAndPrepareAppleDeviceTree(
    std::vector<uint8_t>& blob,
    bool prepareForBoot,
    const std::string* bootCmdLine = nullptr,
    bool verboseBoot = false) {

    DeviceTreeSummary out;
    if (blob.size() < 44U || looksLikeAsn1Container(blob)) {
        return out;
    }

    DtNode root;
    size_t pos = 0;
    if (!parseAppleDtNodeRec(blob.data(), blob.size(), pos, 0U, root)) {
        return out;
    }

    if (const DtProperty* pModel = findDtProp(root, "model")) {
        out.model = readDtCString(pModel->value);
    }
    if (const DtProperty* pComp = findDtProp(root, "compatible")) {
        const char* s = reinterpret_cast<const char*>(pComp->value.data());
        std::string comp;
        size_t k = 0;
        while (k < pComp->value.size()) {
            const size_t sl = ::strnlen(s + k, pComp->value.size() - k);
            if (sl > 0) {
                if (!comp.empty()) comp += ", ";
                comp.append(s + k, sl);
            }
            k += sl + 1;
        }
        out.compatible = comp;
    }

    out.valid = !out.model.empty() || !out.compatible.empty() || root.props.size() >= 2U;
    if (!out.valid) return out;

    bool modified = false;
    if (prepareForBoot) {
        // Real iBoot clears bit 31 (0x80000000 external/placeholder flag) across all DeviceTree
        // property lengths before booting XNU; XNU SecureDT adds prop->length unmasked!
        const uint32_t clearedFlags = clearExternalFlagsRec(root);
        if (clearedFlags > 0U) {
            out.clearedExternalFlags = clearedFlags;
            modified = true;
        }
    }

    // Locate `/cpus` node and inspect / normalize `cpu0`..`cpuN` for XNU `pe_arm_init_clocks()`,
    // `ml_parse_cpu_topology()`, and `AppleT801xIO::start()` (`gPEClockFrequencyInfo` 64-bit clocks).
    constexpr uint64_t kAppleA10ClockHz = 2340000000ULL;    // 2.34 GHz Hurricane nominal (`fclk`)
    constexpr uint64_t kAppleA10BusClockHz = 100000000ULL;  // 100 MHz system bus (`hclk`)
    constexpr uint64_t kAppleA10MemClockHz = 1600000000ULL; // 1.60 GHz memory (`aclk`)
    for (auto& child : root.children) {
        const DtProperty* pName = findDtProp(child, "name");
        if (!pName || readDtCString(pName->value) != "cpus") {
            continue;
        }
        out.hasCpusNode = true;

        if (prepareForBoot) {
            if (patchDtUintProp(child, "timebase-frequency", kGuestCntFrqHz, true, false, 8U)) {
                out.patchedClockProps++;
                modified = true;
            }
            if (patchDtUintProp(child, "clock-frequency", kAppleA10ClockHz, true, false, 8U)) {
                out.patchedClockProps++;
                modified = true;
            }
            if (patchDtUintProp(child, "fixed-frequency", kGuestCntFrqHz, true, false, 8U, true)) {
                out.patchedClockProps++;
                modified = true;
            }
            if (patchDtUintProp(child, "peripheral-frequency", kGuestCntFrqHz, true, false, 8U, true)) {
                out.patchedClockProps++;
                modified = true;
            }
            if (patchDtUintProp(child, "bus-frequency", kAppleA10BusClockHz, true, false, 8U, true)) {
                out.patchedClockProps++;
                modified = true;
            }
            if (patchDtUintProp(child, "memory-frequency", kAppleA10MemClockHz, true, false, 8U, true)) {
                out.patchedClockProps++;
                modified = true;
            }
        }

        DtNode* cpu0Ptr = nullptr;
        for (auto& cpuNode : child.children) {
            const DtProperty* cType = findDtProp(cpuNode, "device_type");
            const DtProperty* cName = findDtProp(cpuNode, "name");
            const std::string cNameStr = cName ? readDtCString(cName->value) : std::string();
            const std::string cTypeStr = cType ? readDtCString(cType->value) : std::string();
            const bool isCpu = (cTypeStr == "cpu") || (cNameStr.rfind("cpu", 0) == 0);
            if (!isCpu) continue;

            if (prepareForBoot) {
                if (patchDtUintProp(cpuNode, "timebase-frequency", kGuestCntFrqHz, false, true, 8U)) {
                    out.patchedClockProps++;
                    modified = true;
                }
                if (patchDtUintProp(cpuNode, "clock-frequency", kAppleA10ClockHz, true, true, 8U)) {
                    out.patchedClockProps++;
                    modified = true;
                }
                if (patchDtUintProp(cpuNode, "fixed-frequency", kGuestCntFrqHz, true, true, 8U, true)) {
                    out.patchedClockProps++;
                    modified = true;
                }
                if (patchDtUintProp(cpuNode, "peripheral-frequency", kGuestCntFrqHz, true, true, 8U, true)) {
                    out.patchedClockProps++;
                    modified = true;
                }
                if (patchDtUintProp(cpuNode, "bus-frequency", kAppleA10BusClockHz, true, true, 8U, true)) {
                    out.patchedClockProps++;
                    modified = true;
                }
                if (patchDtUintProp(cpuNode, "memory-frequency", kAppleA10MemClockHz, true, true, 8U, true)) {
                    out.patchedClockProps++;
                    modified = true;
                }
            }

            if (cpu0Ptr == nullptr || cNameStr == "cpu0") {
                cpu0Ptr = &cpuNode;
            }
            out.cpuCount++;
        }

        if (cpu0Ptr != nullptr) {
            out.hasCpu0 = true;
            if (const DtProperty* pReg = findDtProp(*cpu0Ptr, "reg")) {
                if (pReg->value.size() >= 8U) {
                    out.cpu0Reg = readLe64(pReg->value.data());
                } else if (pReg->value.size() >= 4U) {
                    out.cpu0Reg = readLe32(pReg->value.data());
                }
            }
            if (const DtProperty* pCpuId = findDtProp(*cpu0Ptr, "cpu-id")) {
                if (pCpuId->value.size() >= 4U) {
                    out.cpu0Id = readLe32(pCpuId->value.data());
                }
            }
            if (const DtProperty* pState = findDtProp(*cpu0Ptr, "state")) {
                out.cpu0State = readDtCString(pState->value);
            }
            if (const DtProperty* pTb = findDtProp(*cpu0Ptr, "timebase-frequency")) {
                out.cpu0TimebaseHz = readDtUint(*pTb);
            }
            if (const DtProperty* pFixed = findDtProp(*cpu0Ptr, "fixed-frequency")) {
                out.cpu0FixedHz = readDtUint(*pFixed);
            }
            if (const DtProperty* pPeriph = findDtProp(*cpu0Ptr, "peripheral-frequency")) {
                out.cpu0PeripheralHz = readDtUint(*pPeriph);
            }
            if (const DtProperty* pBus = findDtProp(*cpu0Ptr, "bus-frequency")) {
                out.cpu0BusHz = readDtUint(*pBus);
            }
            if (const DtProperty* pMem = findDtProp(*cpu0Ptr, "memory-frequency")) {
                out.cpu0MemoryHz = readDtUint(*pMem);
            }

            if (prepareForBoot) {
                if (out.cpu0State != "running") {
                    const char kRunning[] = "running";
                    std::vector<uint8_t> runningVal(kRunning, kRunning + sizeof(kRunning)); // includes '\0' (8 bytes)
                    setDtPropValue(*cpu0Ptr, "state", runningVal);
                    if (DtProperty* st = findDtPropMut(*cpu0Ptr, "state")) {
                        st->rawLengthFlags &= 0x7FFFFFFFU;
                    }
                    out.cpu0State = "running";
                    out.cpu0StatePatched = true;
                    modified = true;
                }
                if (!findDtProp(*cpu0Ptr, "device_type")) {
                    const char kCpuType[] = "cpu";
                    setDtPropValue(*cpu0Ptr, "device_type",
                                   std::vector<uint8_t>(kCpuType, kCpuType + sizeof(kCpuType)));
                    modified = true;
                }
            }
        }
        break;
    }

    // Locate or materialize `/chosen` node: seed 64-byte `random-seed` for XNU `early_random()`
    // and guard adjacent iBoot runtime properties (`nvram-proxy-data`, `firmware-version`,
    // `boot-args`, `debug-enabled`, `secure-root-prefix`, etc.) against 0-byte placeholders.
    DtNode* chosenPtr = nullptr;
    for (auto& child : root.children) {
        const DtProperty* pName = findDtProp(child, "name");
        if (pName && readDtCString(pName->value) == "chosen") {
            chosenPtr = &child;
            break;
        }
    }
    if (chosenPtr == nullptr && prepareForBoot) {
        DtNode chosenNode;
        setDtPropValue(chosenNode, "name", makeDtCString("chosen"));
        root.children.push_back(std::move(chosenNode));
        chosenPtr = &root.children.back();
        modified = true;
    }

    if (chosenPtr != nullptr) {
        out.hasChosenNode = true;

        if (prepareForBoot) {
            // 1. `/chosen/random-seed`: mandatory 64 bytes of non-zero entropy for early_random()
            const DtProperty* pSeed = findDtProp(*chosenPtr, "random-seed");
            if (!pSeed || pSeed->value.size() != kChosenRandomSeedBytes || isAllZeroBytes(pSeed->value)) {
                std::vector<uint8_t> seed;
                fillSecureEntropy(seed, kChosenRandomSeedBytes);
                setDtPropValue(*chosenPtr, "random-seed", seed);
                out.chosenPatchedProps++;
                modified = true;
            }

            // 2. `/chosen/nvram-proxy-data`: 8192-byte CHRP NVRAM buffer (avoid 0-len placeholder)
            const DtProperty* pNvram = findDtProp(*chosenPtr, "nvram-proxy-data");
            if (!pNvram || pNvram->value.size() < kChosenNvramProxyBytes) {
                setDtPropValue(*chosenPtr, "nvram-proxy-data", buildDefaultAppleNvramBuffer());
                out.chosenPatchedProps++;
                modified = true;
            }

            // 3. `/chosen/firmware-version`: iOS 11.4.1 D10AP iBoot version C-string
            const DtProperty* pFw = findDtProp(*chosenPtr, "firmware-version");
            if (!pFw || pFw->value.empty() || readDtCString(pFw->value).empty()) {
                setDtPropValue(*chosenPtr, "firmware-version", makeDtCString("iBoot-4076.70.11"));
                out.chosenPatchedProps++;
                modified = true;
            }

            // 4. `/chosen/boot-args`: synchronize active boot command line if missing or empty
            const std::string targetArgs = (bootCmdLine && !bootCmdLine->empty()) ? *bootCmdLine : "serial=3";
            const DtProperty* pArgs = findDtProp(*chosenPtr, "boot-args");
            if (!pArgs || pArgs->value.empty() || readDtCString(pArgs->value).empty() ||
                (bootCmdLine && readDtCString(pArgs->value) != targetArgs)) {
                setDtPropValue(*chosenPtr, "boot-args", makeDtCString(targetArgs));
                out.chosenPatchedProps++;
                modified = true;
            }

            // 5. `/chosen/debug-enabled`: 4-byte LE uint32
            const DtProperty* pDbg = findDtProp(*chosenPtr, "debug-enabled");
            if (!pDbg || pDbg->value.size() < 4U) {
                setDtPropValue(*chosenPtr, "debug-enabled", encodeDtUintSized(verboseBoot ? 1ULL : 0ULL, 4U));
                out.chosenPatchedProps++;
                modified = true;
            }

            // 6. `/chosen/secure-root-prefix`: valid NUL-terminated C-string (1 byte `""`, never 0 bytes)
            const DtProperty* pSecRoot = findDtProp(*chosenPtr, "secure-root-prefix");
            if (!pSecRoot || pSecRoot->value.empty()) {
                setDtPropValue(*chosenPtr, "secure-root-prefix", std::vector<uint8_t>{0U});
                out.chosenPatchedProps++;
                modified = true;
            }

            // 7. Guard any other known iBoot `/chosen` placeholders that exist in DT with 0/undersized length
            const struct {
                const char* key;
                size_t width;
                uint64_t val;
            } kChosenUintGuards[] = {
                {"dram-base", 8U, kGuestDramBase},
                {"dram-size", 8U, kVmMaxGuestRamBytes},
                {"unique-chip-id", 8U, 0x0010D10A00015771ULL},
                {"die-id", 8U, 0x0010D10A00015771ULL},
                {"security-domain", 4U, 1ULL},
                {"chip-epoch", 4U, 1ULL},
                {"system-trusted", 4U, 1ULL},
                {"production-cert", 4U, 1ULL},
                {"effective-production-status-ap", 4U, 1ULL},
                {"effective-security-mode-ap", 4U, 1ULL},
                {"mix-n-match-prevention-status", 4U, 0ULL},
                {"dram-vendor-id", 4U, 1ULL},
            };
            for (const auto& g : kChosenUintGuards) {
                if (DtProperty* existing = findDtPropMut(*chosenPtr, g.key)) {
                    if (existing->value.size() < g.width) {
                        setDtPropValue(*chosenPtr, g.key, encodeDtUintSized(g.val, g.width));
                        out.chosenPatchedProps++;
                        modified = true;
                    }
                }
            }
        }

        if (const DtProperty* pSeed = findDtProp(*chosenPtr, "random-seed")) {
            out.chosenRandomSeedLen = static_cast<uint32_t>(pSeed->value.size());
            out.chosenRandomSeedNonZero = !pSeed->value.empty() && !isAllZeroBytes(pSeed->value);
        }
        if (const DtProperty* pNvram = findDtProp(*chosenPtr, "nvram-proxy-data")) {
            out.chosenNvramLen = static_cast<uint32_t>(pNvram->value.size());
        }
        if (const DtProperty* pFw = findDtProp(*chosenPtr, "firmware-version")) {
            out.chosenFirmwareVersion = readDtCString(pFw->value);
        }
        if (const DtProperty* pArgs = findDtProp(*chosenPtr, "boot-args")) {
            out.chosenBootArgs = readDtCString(pArgs->value);
        }
        if (const DtProperty* pDbg = findDtProp(*chosenPtr, "debug-enabled")) {
            out.chosenDebugEnabled = static_cast<uint32_t>(readDtUint(*pDbg));
        }
        if (const DtProperty* pSecRoot = findDtProp(*chosenPtr, "secure-root-prefix")) {
            out.chosenSecureRootLen = static_cast<uint32_t>(pSecRoot->value.size());
        }
        for (const auto& prop : chosenPtr->props) {
            if (prop.value.empty()) {
                out.chosenZeroLenProps++;
            }
        }
    }

    // Locate `/arm-io` subtree: patch `wdt` (`wdt,s5l8960x` / `wdt,t8010`) `clock-frequency` -> 24 MHz
    // matching `gPEClockFrequencyInfo.timebase_frequency_hz`, plus any zero scalar `clock-frequency`
    // placeholders on `/arm-io` peripherals (`uart0`, `aic`, `pmgr`, `timer`, `spi*`, `i2c*`, `gpio`, `usb*`).
    for (auto& child : root.children) {
        const DtProperty* pName = findDtProp(child, "name");
        if (!pName || readDtCString(pName->value) != "arm-io") {
            continue;
        }
        out.hasArmIoNode = true;
        std::vector<std::string> patchedNames;
        patchArmIoClocksRec(child, child, prepareForBoot, out, patchedNames, modified);
        normalizeArmIoClockTable(child, prepareForBoot, out, patchedNames, modified);
        for (size_t i = 0; i < patchedNames.size(); ++i) {
            if (i > 0U) out.armIoPatchedNodesList += ",";
            out.armIoPatchedNodesList += patchedNames[i];
        }
        break;
    }

    if (prepareForBoot && modified) {
        std::vector<uint8_t> rebuilt;
        rebuilt.reserve(blob.size() + 8704U);
        serializeAppleDtNodeRec(root, rebuilt, true);
        blob = std::move(rebuilt);
    }

    return out;
}

DeviceTreeSummary inspectAppleDeviceTree(const std::vector<uint8_t>& blob) {
    std::vector<uint8_t> copy = blob;
    return inspectAndPrepareAppleDeviceTree(copy, false);
}

bool isKnownPayloadBlob(const std::vector<uint8_t>& blob) {
    if (blob.size() < 8) return false;
    if (readLe32(blob.data()) == kMhMagic64) return true;
    if (std::memcmp(blob.data(), "complzss", 8) == 0) return true;
    if (isLzfseBlockMagic(blob.data(), blob.size())) return true;
    if (inspectAppleDeviceTree(blob).valid) return true;
    return false;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '"') out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') continue;
        else out += c;
    }
    return out;
}

std::string toLowerCopy(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool endsWith(const std::string& s, const char* suffix) {
    const size_t len = std::strlen(suffix);
    return s.size() >= len && s.compare(s.size() - len, len, suffix) == 0;
}

fs::path findBestKernelCandidate(const fs::path& fwDir) {
    const std::vector<fs::path> exact = {
        fwDir / "kernelcache.raw",
        fwDir / "kernelcache.d10ap.patched",
        fwDir / "kernelcache.d10ap.im4p.payload",
        fwDir / "kernelcache.d10ap.im4p",
        fwDir / "kernelcache.release.iphone9",
        fwDir / "kernelcache.release.n71",
    };
    std::error_code ec;
    for (const auto& p : exact) {
        if (fs::is_regular_file(p, ec)) return p;
    }
    if (fs::is_directory(fwDir, ec)) {
        for (const auto& entry : fs::directory_iterator(fwDir, ec)) {
            if (!entry.is_regular_file(ec)) continue;
            const std::string name = toLowerCopy(entry.path().filename().string());
            if (name.rfind("kernelcache", 0) == 0 && !endsWith(name, ".tmp")) {
                return entry.path();
            }
        }
    }
    return {};
}

fs::path findBestDeviceTreeCandidate(const fs::path& fwDir) {
    const std::vector<fs::path> exact = {
        fwDir / "devicetree.d10ap.raw",
        fwDir / "devicetree.raw",
        fwDir / "DeviceTree.d10ap.im4p.payload",
        fwDir / "DeviceTree.d10ap.im4p",
    };
    std::error_code ec;
    for (const auto& p : exact) {
        if (fs::is_regular_file(p, ec)) return p;
    }
    if (fs::is_directory(fwDir, ec)) {
        for (const auto& entry : fs::directory_iterator(fwDir, ec)) {
            if (!entry.is_regular_file(ec)) continue;
            const std::string name = toLowerCopy(entry.path().filename().string());
            if (name.rfind("devicetree", 0) == 0 && !endsWith(name, ".tmp")) {
                return entry.path();
            }
        }
    }
    return {};
}

bool decodeAnyPayloadBytes(const std::vector<uint8_t>& input,
                           std::vector<uint8_t>& outDecoded,
                           std::string& outFormat,
                           bool& outEncrypted,
                           std::string& outError) {
    std::vector<uint8_t> unwrapped = input;
    std::string im4pTag;
    outEncrypted = false;
    for (int pass = 0; pass < 2; ++pass) {
        std::vector<uint8_t> next;
        std::string passTag;
        bool passEnc = false;
        if (!unwrapIm4pContainer(unwrapped, next, passTag, passEnc)) {
            if (passEnc) outEncrypted = true;
            break;
        }
        if (!passTag.empty()) im4pTag = passTag;
        if (passEnc) outEncrypted = true;
        unwrapped = std::move(next);
        if (!looksLikeAsn1Container(unwrapped)) {
            break;
        }
    }

    if (unwrapped.size() >= 8 && std::memcmp(unwrapped.data(), "complzss", 8) == 0) {
        if (!decodeAppleComplzss(unwrapped, outDecoded, outError)) {
            outFormat = "complzss-corrupt";
            return false;
        }
        outFormat = "complzss-decoded";
        return true;
    }

    if (isLzfseBlockMagic(unwrapped.data(), unwrapped.size())) {
        if (!decodeAppleLzfse(unwrapped, outDecoded, outError)) {
            outFormat = "lzfse-bvx2";
            return false;
        }
        outFormat = "lzfse-decoded";
        return true;
    }

    if (outEncrypted) {
        outFormat = "im4p-encrypted";
        outError = "Tệp IM4P có KBAG bị mã hóa (Encrypted) — cần giải mã bằng IMG4/IV+Key hoặc prepare_ipsw.py.";
        return false;
    }

    outDecoded = std::move(unwrapped);
    outFormat = im4pTag.empty() ? "raw" : ("im4p-" + im4pTag);
    return true;
}

void inspectRootfsFile(const fs::path& rootfsPath,
                       bool& outPresent,
                       bool& outRawReady,
                       std::string& outFormat,
                       uint64_t& outSize,
                       uint32_t& outLbaSize) {
    outPresent = false;
    outRawReady = false;
    outFormat = "missing";
    outSize = 0;
    outLbaSize = 512U;

    std::error_code ec;
    if (!fs::is_regular_file(rootfsPath, ec)) return;
    outSize = fs::file_size(rootfsPath, ec);
    if (ec || outSize < 1024ULL) {
        outPresent = true;
        outFormat = "invalid";
        return;
    }
    outPresent = true;

    std::ifstream in(rootfsPath, std::ios::binary);
    if (!in.is_open()) {
        outFormat = "unreadable";
        return;
    }

    std::array<uint8_t, 8192> head{};
    in.read(reinterpret_cast<char*>(head.data()), static_cast<std::streamsize>(head.size()));
    const size_t headRead = static_cast<size_t>(std::max<std::streamsize>(0, in.gcount()));

    uint8_t tail[512]{};
    size_t tailRead = 0U;
    if (outSize >= 512ULL) {
        in.clear();
        in.seekg(static_cast<std::streamoff>(outSize - 512ULL), std::ios::beg);
        in.read(reinterpret_cast<char*>(tail), sizeof(tail));
        tailRead = static_cast<size_t>(std::max<std::streamsize>(0, in.gcount()));
    }

    if (tailRead >= 4U && std::memcmp(tail, "koly", 4) == 0) {
        outFormat = "udif-koly-dmg";
        outRawReady = false;
        return;
    }
    if (headRead >= 520U && std::memcmp(head.data() + 512U, "EFI PART", 8) == 0) {
        outFormat = "gpt-raw";
        outRawReady = true;
        outLbaSize = 512U;
        return;
    }
    if (headRead >= 4104U && std::memcmp(head.data() + 4096U, "EFI PART", 8) == 0) {
        outFormat = "gpt-raw";
        outRawReady = true;
        outLbaSize = 4096U;
        return;
    }
    if (headRead >= 1026U && (std::memcmp(head.data() + 1024U, "H+", 2) == 0 ||
                              std::memcmp(head.data() + 1024U, "HX", 2) == 0)) {
        outFormat = "hfsplus-raw";
        outRawReady = true;
        outLbaSize = 512U;
        return;
    }
    if (headRead >= 36U && std::memcmp(head.data() + 32U, "NXSB", 4) == 0) {
        outFormat = "apfs-raw";
        outRawReady = true;
        outLbaSize = 512U;
        return;
    }
    outFormat = "unknown";
    outRawReady = false;
}

uint32_t countMachoOverrides(const fs::path& rootfsDir) {
    uint32_t count = 0;
    std::error_code ec;
    if (!fs::is_directory(rootfsDir, ec)) return 0;
    for (const auto& entry : fs::recursive_directory_iterator(rootfsDir, ec)) {
        if (!entry.is_regular_file(ec)) continue;
        std::ifstream f(entry.path(), std::ios::binary);
        uint8_t hdr[4]{};
        if (f.read(reinterpret_cast<char*>(hdr), 4)) {
            if (readLe32(hdr) == kMhMagic64) {
                count++;
            }
        }
    }
    return count;
}

bool seedSetupBypassPlists(const fs::path& sandboxDir) {
    std::error_code ec;
    const fs::path prefsDir = sandboxDir / "rootfs" / "var" / "mobile" / "Library" / "Preferences";
    fs::create_directories(prefsDir, ec);

    const fs::path buddyPath = prefsDir / "com.apple.purplebuddy.plist";
    {
        std::ofstream out(buddyPath, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) return false;
        out << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            << "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
            << "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
            << "<plist version=\"1.0\"><dict>\n"
            << "<key>SetupDone</key><true/>\n"
            << "<key>SetupFinishedAllSteps</key><true/>\n"
            << "<key>ForceNoBuddy</key><true/>\n"
            << "<key>SetupVersion</key><integer>11</integer>\n"
            << "</dict></plist>\n";
    }

    const fs::path sbPath = prefsDir / "com.apple.springboard.plist";
    if (!fs::exists(sbPath, ec)) {
        std::ofstream sbOut(sbPath, std::ios::binary | std::ios::trunc);
        if (sbOut.is_open()) {
            sbOut << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                  << "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                  << "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                  << "<plist version=\"1.0\"><dict>\n"
                  << "<key>SBShowInternalSettings</key><false/>\n"
                  << "<key>SBReduceMotion</key><true/>\n"
                  << "</dict></plist>\n";
        }
    }
    return fs::is_regular_file(buddyPath, ec);
}

} // namespace

RootfsCandidateInfo discoverBestRootfsCandidate(
    const std::string& sandboxRoot,
    const std::string& preferredPath) {
    RootfsCandidateInfo bestInvalid;
    bestInvalid.format = "missing";

    std::vector<fs::path> candidates;
    auto pushUniquePath = [&](const fs::path& p) {
        std::error_code ec;
        const fs::path canon = fs::weakly_canonical(p, ec);
        const fs::path norm = ec ? p.lexically_normal() : canon;
        for (const auto& existing : candidates) {
            if (existing == norm) return;
        }
        candidates.push_back(norm);
    };

    if (!preferredPath.empty()) {
        bool hasTraversal = false;
        const fs::path p(preferredPath);
        for (const auto& part : p) {
            if (part == "..") {
                hasTraversal = true;
                break;
            }
        }
        if (!hasTraversal) {
            pushUniquePath(p);
        }
    }

    if (!sandboxRoot.empty()) {
        std::error_code ec;
        const fs::path rootCanon = fs::weakly_canonical(fs::path(sandboxRoot), ec);
        const fs::path rootBase = ec ? fs::path(sandboxRoot).lexically_normal() : rootCanon;
        const std::array<fs::path, 3> dirs = {
            rootBase,
            rootBase / "firmware",
            rootBase / "rootfs"
        };
        const std::array<const char*, 3> names = {
            "ios11_rootfs.img",
            "rootfs.img",
            "disk0.img"
        };
        for (const auto& d : dirs) {
            for (const char* name : names) {
                pushUniquePath(d / name);
            }
        }
    }

    for (const auto& candPath : candidates) {
        RootfsCandidateInfo info;
        inspectRootfsFile(
            candPath,
            info.present,
            info.rawReady,
            info.format,
            info.sizeBytes,
            info.lbaSize);
        if (!info.present) continue;
        info.path = candPath.string();
        info.fileName = candPath.filename().string();
        if (info.rawReady) {
            return info;
        }
        if (!bestInvalid.present) {
            bestInvalid = std::move(info);
        }
    }
    return bestInvalid;
}

std::string IosSandboxInspection::toJson() const {
    std::ostringstream js;
    char entryBuf[32];
    std::snprintf(entryBuf, sizeof(entryBuf), "0x%llx", static_cast<unsigned long long>(kernelEntryVirt));
    js << "{"
       << "\"kernelPresent\":" << (kernelPresent ? "true" : "false") << ","
       << "\"kernelRealMacho\":" << (kernelRealMacho ? "true" : "false") << ","
       << "\"kernelNeedsProcessing\":" << (kernelNeedsProcessing ? "true" : "false") << ","
       << "\"kernelSourceFile\":\"" << jsonEscape(kernelSourceFile) << "\","
       << "\"kernelFormat\":\"" << jsonEscape(kernelFormat) << "\","
       << "\"kernelBytes\":" << kernelBytes << ","
       << "\"kernelEntryVirt\":\"" << entryBuf << "\","
       << "\"kernelSegmentsCount\":" << kernelSegmentsCount << ","
       << "\"kernelDetail\":\"" << jsonEscape(kernelDetail) << "\","
       << "\"deviceTreePresent\":" << (deviceTreePresent ? "true" : "false") << ","
       << "\"deviceTreeValid\":" << (deviceTreeValid ? "true" : "false") << ","
       << "\"deviceTreeFormat\":\"" << jsonEscape(deviceTreeFormat) << "\","
       << "\"deviceTreeModel\":\"" << jsonEscape(deviceTreeModel) << "\","
       << "\"deviceTreeCompatible\":\"" << jsonEscape(deviceTreeCompatible) << "\","
       << "\"deviceTreeCpuCount\":" << deviceTreeCpuCount << ","
       << "\"deviceTreeCpu0Valid\":" << (deviceTreeCpu0Valid ? "true" : "false") << ","
       << "\"rootfsPresent\":" << (rootfsPresent ? "true" : "false") << ","
       << "\"rootfsRawReady\":" << (rootfsRawReady ? "true" : "false") << ","
       << "\"rootfsFile\":\"" << jsonEscape(rootfsFile) << "\","
       << "\"rootfsFormat\":\"" << jsonEscape(rootfsFormat) << "\","
       << "\"rootfsBytes\":" << rootfsBytes << ","
       << "\"setupBypassReady\":" << (setupBypassReady ? "true" : "false") << ","
       << "\"paravirtOverridesCount\":" << paravirtOverridesCount << ","
       << "\"readyToBoot\":" << (readyToBoot ? "true" : "false") << ","
       << "\"summaryVi\":\"" << jsonEscape(summaryVi) << "\""
       << "}";
    return js.str();
}

bool unwrapIm4pContainer(const std::vector<uint8_t>& input,
                         std::vector<uint8_t>& outPayload,
                         std::string& outTag,
                         bool& outEncrypted) {
    outTag.clear();
    outEncrypted = false;
    if (input.size() < 16 || input[0] != 0x30) {
        outPayload = input;
        return false;
    }

    auto extractFromIm4pSeq = [&](size_t seqStart, size_t seqLen) -> bool {
        size_t pos = seqStart;
        const size_t end = seqStart + seqLen;
        uint8_t t = 0;
        size_t vs = 0, vl = 0;
        if (!readAsn1Tlv(input.data(), end, pos, t, vs, vl) || t != 0x16 || vl != 4 ||
            std::memcmp(input.data() + vs, "IM4P", 4) != 0) {
            return false;
        }
        // Tag IA5String (e.g. "krnl", "dtre", "rdsk")
        if (readAsn1Tlv(input.data(), end, pos, t, vs, vl) && t == 0x16 && vl <= 16) {
            outTag.assign(reinterpret_cast<const char*>(input.data() + vs), vl);
        } else {
            return false;
        }
        // Description IA5String
        if (!readAsn1Tlv(input.data(), end, pos, t, vs, vl)) return false;
        // Payload OCTET STRING
        if (!readAsn1Tlv(input.data(), end, pos, t, vs, vl) || t != 0x04 || vl == 0) return false;
        const bool hasKbag = containsKbagMarker(input, pos, end - pos);
        outPayload.assign(input.begin() + static_cast<std::ptrdiff_t>(vs),
                          input.begin() + static_cast<std::ptrdiff_t>(vs + vl));
        if (hasKbag && !isKnownPayloadBlob(outPayload)) {
            outEncrypted = true;
        }
        return true;
    };

    size_t rootPos = 0;
    uint8_t rootTag = 0;
    size_t rootVs = 0, rootVl = 0;
    if (readAsn1Tlv(input.data(), input.size(), rootPos, rootTag, rootVs, rootVl) && rootTag == 0x30) {
        if (extractFromIm4pSeq(rootVs, rootVl)) {
            return true;
        }
        // IMG4 outer envelope: IA5String("IMG4"), SEQUENCE(IM4P...)
        size_t p = rootVs;
        const size_t end = rootVs + rootVl;
        uint8_t t = 0;
        size_t vs = 0, vl = 0;
        if (readAsn1Tlv(input.data(), end, p, t, vs, vl) && t == 0x16 && vl == 4 &&
            std::memcmp(input.data() + vs, "IMG4", 4) == 0) {
            if (readAsn1Tlv(input.data(), end, p, t, vs, vl) && t == 0x30) {
                if (extractFromIm4pSeq(vs, vl)) {
                    return true;
                }
            }
        }
    }

    // Fallback header magic scan if non-standard ASN.1 length encoding appears
    const size_t scanLimit = std::min<size_t>(input.size(), 512);
    for (size_t i = 0; i + 8 <= scanLimit; ++i) {
        if (std::memcmp(input.data() + i, "complzss", 8) == 0 ||
            isLzfseBlockMagic(input.data() + i, input.size() - i) ||
            readLe32(input.data() + i) == kMhMagic64) {
            outPayload.assign(input.begin() + static_cast<std::ptrdiff_t>(i), input.end());
            outTag = "scanned";
            return true;
        }
    }

    if (containsKbagMarker(input, 0, std::min<size_t>(input.size(), 256))) {
        outEncrypted = true;
    }
    outPayload = input;
    return false;
}

bool decodeAppleComplzss(const std::vector<uint8_t>& input,
                         std::vector<uint8_t>& outRaw,
                         std::string& outError) {
    constexpr size_t kHeaderSize = 384;
    if (input.size() < kHeaderSize || std::memcmp(input.data(), "complzss", 8) != 0) {
        outError = "Not a valid Apple complzss header";
        return false;
    }

    const uint32_t expectedAdler = readBe32(input.data() + 8);
    const uint32_t unpackedSize = readBe32(input.data() + 12);
    const uint32_t packedSize = readBe32(input.data() + 16);

    if (unpackedSize == 0 || unpackedSize > 128U * 1024U * 1024U) {
        outError = "Invalid complzss unpacked size";
        return false;
    }
    if (kHeaderSize + packedSize > input.size()) {
        outError = "Truncated complzss stream";
        return false;
    }

    constexpr size_t N = 4096;
    constexpr size_t F = 18;
    constexpr size_t THRESHOLD = 2;

    std::vector<uint8_t> textBuf(N + F - 1, 0x20);
    size_t r = N - F;
    uint32_t flags = 0;

    outRaw.clear();
    outRaw.reserve(unpackedSize);

    const uint8_t* src = input.data() + kHeaderSize;
    const uint8_t* srcEnd = src + packedSize;

    while (src < srcEnd && outRaw.size() < unpackedSize) {
        flags >>= 1;
        if ((flags & 0x100U) == 0U) {
            if (src >= srcEnd) break;
            flags = static_cast<uint32_t>(*src++) | 0xFF00U;
        }
        if (flags & 1U) {
            if (src >= srcEnd) break;
            const uint8_t c = *src++;
            outRaw.push_back(c);
            textBuf[r] = c;
            r = (r + 1) & (N - 1);
        } else {
            if (src + 2 > srcEnd) break;
            const size_t iByte = *src++;
            const size_t jByte = *src++;
            const size_t pos = iByte | ((jByte & 0xF0U) << 4);
            const size_t matchLen = (jByte & 0x0FU) + THRESHOLD;
            for (size_t k = 0; k <= matchLen && outRaw.size() < unpackedSize; ++k) {
                const uint8_t c = textBuf[(pos + k) & (N - 1)];
                outRaw.push_back(c);
                textBuf[r] = c;
                r = (r + 1) & (N - 1);
            }
        }
    }

    if (outRaw.size() != unpackedSize) {
        outError = "complzss output size mismatch";
        return false;
    }

    const uint32_t actualAdler = computeAdler32(outRaw.data(), outRaw.size());
    if (expectedAdler != 0 && actualAdler != expectedAdler) {
        outError = "complzss Adler32 checksum mismatch";
        return false;
    }
    return true;
}

bool decodeAppleLzfse(const std::vector<uint8_t>& input,
                      std::vector<uint8_t>& outRaw,
                      std::string& outError) {
    if (!isLzfseBlockMagic(input.data(), input.size())) {
        outError = "Dữ liệu không có chữ ký LZFSE (bvx2/bvx1/bvxn)";
        return false;
    }
#if defined(HAS_REAL_LZFSE) && HAS_REAL_LZFSE
    const size_t scratchSize = lzfse_decode_scratch_size();
    std::vector<uint8_t> scratch(scratchSize);
    size_t cap = std::max<size_t>(input.size() * 4ULL, 1024ULL * 1024ULL);
    constexpr size_t kMaxCap = 128ULL * 1024ULL * 1024ULL;
    while (cap <= kMaxCap) {
        outRaw.resize(cap);
        const size_t written = lzfse_decode_buffer(
            outRaw.data(), outRaw.size(),
            input.data(), input.size(),
            scratch.data());
        if (written > 0 && written < outRaw.size()) {
            outRaw.resize(written);
            return true;
        }
        if (written == 0) {
            outRaw.clear();
            outError = "LZFSE decode trả về 0 byte (stream hỏng hoặc chưa giải mã AES)";
            return false;
        }
        cap *= 2ULL;
    }
    outRaw.clear();
    outError = "Dữ liệu giải nén LZFSE vượt quá giới hạn 128 MiB";
    return false;
#else
    (void)outRaw;
    outError = "Bản build hiện tại không tích hợp thư viện giải nén LZFSE — hãy build qua CI hoặc chạy tools/prepare_ipsw.py.";
    return false;
#endif
}

IosSandboxInspection inspectIosSandboxArtifacts(const std::string& sandboxRoot) {
    IosSandboxInspection res;
    const fs::path root(sandboxRoot);
    const fs::path fwDir = root / "firmware";

    const fs::path kCand = findBestKernelCandidate(fwDir);
    if (kCand.empty()) {
        res.kernelFormat = "missing";
        res.kernelDetail = "Chưa có kernelcache trong ios11_sandbox/firmware/. Hãy nhập gói IPSW hoặc file kernelcache.";
    } else {
        res.kernelPresent = true;
        res.kernelSourceFile = kCand.filename().string();
        std::vector<uint8_t> kBytes;
        if (!readFileBytes(kCand, kBytes)) {
            res.kernelFormat = "invalid";
            res.kernelDetail = "Không đọc được " + res.kernelSourceFile;
        } else {
            res.kernelBytes = kBytes.size();
            std::vector<uint8_t> unwrapped;
            std::string im4pTag;
            bool encrypted = false;
            unwrapIm4pContainer(kBytes, unwrapped, im4pTag, encrypted);

            if (encrypted) {
                res.kernelFormat = "im4p-encrypted";
                res.kernelNeedsProcessing = false;
                res.kernelDetail = res.kernelSourceFile + " bị mã hóa IM4P KBAG (cần file đã giải mã hoặc IPSW iPhone9,1 15G77 chưa mã hóa kernel).";
            } else if (unwrapped.size() >= 8 && std::memcmp(unwrapped.data(), "complzss", 8) == 0) {
                res.kernelFormat = "complzss";
                res.kernelNeedsProcessing = true;
                res.kernelDetail = res.kernelSourceFile + " đang nén complzss — nhấn 'Xử lý file iOS' để giải nén thành kernelcache.raw.";
            } else if (isLzfseBlockMagic(unwrapped.data(), unwrapped.size())) {
                res.kernelFormat = "lzfse-bvx2";
                res.kernelNeedsProcessing = true;
                res.kernelDetail = res.kernelSourceFile + " đang nén LZFSE (bvx2) — nhấn 'Xử lý file iOS' để giải nén thành kernelcache.raw.";
            } else {
                const auto m = inspectArm64Macho(unwrapped);
                if (m.validArm64) {
                    res.kernelRealMacho = true;
                    res.kernelFormat = (unwrapped.size() == kBytes.size()) ? "macho-raw" : "im4p-macho-raw";
                    res.kernelNeedsProcessing = (kCand.filename() != "kernelcache.raw");
                    res.kernelEntryVirt = m.entryVirt;
                    res.kernelSegmentsCount = m.segmentsCount;
                    char buf[160];
                    std::snprintf(buf, sizeof(buf),
                                  "%s: Mach-O ARM64 hợp lệ (%u segments · entry 0x%llx)",
                                  res.kernelSourceFile.c_str(), m.segmentsCount,
                                  static_cast<unsigned long long>(m.entryVirt));
                    res.kernelDetail = buf;
                } else {
                    res.kernelFormat = "invalid";
                    res.kernelDetail = res.kernelSourceFile + ": " + m.reason;
                }
            }
        }
    }

    const fs::path dtCand = findBestDeviceTreeCandidate(fwDir);
    if (dtCand.empty()) {
        res.deviceTreeFormat = "missing";
    } else {
        res.deviceTreePresent = true;
        std::vector<uint8_t> dtBytes;
        if (readFileBytes(dtCand, dtBytes, 16ULL * 1024ULL * 1024ULL)) {
            std::vector<uint8_t> unwrapped;
            std::string fmt, err;
            bool enc = false;
            if (!decodeAnyPayloadBytes(dtBytes, unwrapped, fmt, enc, err)) {
                res.deviceTreeFormat = enc ? "im4p-encrypted" : fmt;
            } else {
                const auto dtSum = inspectAppleDeviceTree(unwrapped);
                res.deviceTreeValid = dtSum.valid;
                res.deviceTreeFormat = dtSum.valid ? "apple-dt-raw" : "invalid";
                res.deviceTreeModel = dtSum.model;
                res.deviceTreeCompatible = dtSum.compatible;
                res.deviceTreeCpuCount = dtSum.cpuCount;
                res.deviceTreeCpu0Valid = dtSum.hasCpu0;
            }
        }
    }

    const RootfsCandidateInfo rootfsCand = discoverBestRootfsCandidate(sandboxRoot);
    res.rootfsPresent = rootfsCand.present;
    res.rootfsRawReady = rootfsCand.rawReady;
    res.rootfsFile = rootfsCand.fileName;
    res.rootfsFormat = rootfsCand.format;
    res.rootfsBytes = rootfsCand.sizeBytes;

    std::error_code ec;
    res.setupBypassReady = fs::is_regular_file(
        root / "rootfs" / "var" / "mobile" / "Library" / "Preferences" / "com.apple.purplebuddy.plist", ec);
    res.paravirtOverridesCount = countMachoOverrides(root / "rootfs");

    res.readyToBoot = res.kernelRealMacho && (!res.rootfsPresent || res.rootfsRawReady);

    if (!res.kernelPresent) {
        res.summaryVi = "Chưa có firmware iOS. Hãy nhập gói IPSW (.ipsw / .7z.part / .zip / thư mục) rồi bấm 'Xử lý file iOS'.";
    } else if (res.kernelNeedsProcessing) {
        res.summaryVi = res.kernelDetail;
    } else if (!res.kernelRealMacho) {
        res.summaryVi = "Kernel chưa hợp lệ: " + res.kernelDetail;
    } else if (res.rootfsPresent && !res.rootfsRawReady) {
        const std::string rootName = res.rootfsFile.empty() ? "ios11_rootfs.img" : res.rootfsFile;
        res.summaryVi = "Đã có Mach-O kernelcache, nhưng " + rootName + " vẫn là UDIF DMG (" +
                        res.rootfsFormat + ") chưa xả raw (GPT/HFS+/APFS).";
    } else {
        const uint64_t rootMb = res.rootfsBytes / (1024ULL * 1024ULL);
        res.summaryVi = "Sẵn sàng boot nhân XNU thật (" + res.kernelSourceFile + " · " +
                        std::to_string(res.kernelSegmentsCount) + " seg" +
                        (res.deviceTreeValid && !res.deviceTreeModel.empty() ? (" · DT:" + res.deviceTreeModel) : "") +
                        (res.rootfsRawReady ? (" · RootFS " + res.rootfsFormat + " " + std::to_string(rootMb) + "MiB") : "") +
                        ").";
    }
    return res;
}

IosSandboxInspection processIosSandboxArtifacts(const std::string& sandboxRoot) {
    const fs::path root(sandboxRoot);
    const fs::path fwDir = root / "firmware";
    std::error_code ec;
    fs::create_directories(fwDir, ec);

    // 1. Decode/extract kernelcache -> firmware/kernelcache.raw
    const fs::path kCand = findBestKernelCandidate(fwDir);
    if (!kCand.empty()) {
        std::vector<uint8_t> kBytes;
        if (readFileBytes(kCand, kBytes)) {
            std::vector<uint8_t> decoded;
            std::string fmt, err;
            bool encrypted = false;
            if (decodeAnyPayloadBytes(kBytes, decoded, fmt, encrypted, err)) {
                const auto m = inspectArm64Macho(decoded);
                if (m.validArm64) {
                    writeFileBytes(fwDir / "kernelcache.raw", decoded);
                    // Also materialize 32 MiB-aligned flat physical kernel image for single-mmap boot
                    const uint64_t totalSpan = (m.maxVirt > m.minVirt) ? (m.maxVirt - m.minVirt) : 0ULL;
                    const uint64_t imageSize = (totalSpan + 0xFFFULL) & ~0xFFFULL;
                    const uint64_t kLoadOff = 0x04000000ULL + (m.minVirt & 0x01FFFFFFULL);
                    if (totalSpan > 0ULL && imageSize <= 128ULL * 1024ULL * 1024ULL) {
                        std::vector<uint8_t> prealigned(
                            static_cast<size_t>(kPrealignedHeaderBytes + imageSize), 0U);
                        const uint32_t ncmds = readLe32(decoded.data() + 16);
                        const uint32_t sizeofcmds = readLe32(decoded.data() + 20);
                        size_t cOff = 32;
                        uint32_t segsCopied = 0;
                        for (uint32_t i = 0; i < ncmds && cOff + 8 <= 32ULL + sizeofcmds; ++i) {
                            const uint32_t cmd = readLe32(decoded.data() + cOff);
                            const uint32_t cmdsize = readLe32(decoded.data() + cOff + 4);
                            if (cmdsize < 8 || cOff + cmdsize > 32ULL + sizeofcmds) break;
                            if (cmd == kLcSegment64 && cmdsize >= 72) {
                                const uint64_t vmaddr = readLe64(decoded.data() + cOff + 24);
                                const uint64_t vmsize = readLe64(decoded.data() + cOff + 32);
                                const uint64_t fileoff = readLe64(decoded.data() + cOff + 40);
                                const uint64_t filesize = readLe64(decoded.data() + cOff + 48);
                                if (vmsize > 0 && vmaddr >= m.minVirt && fileoff + filesize <= decoded.size()) {
                                    const uint64_t dstRel = vmaddr - m.minVirt;
                                    if (dstRel + vmsize <= imageSize) {
                                        const size_t copyBytes = static_cast<size_t>(std::min(vmsize, filesize));
                                        if (copyBytes > 0) {
                                            std::memcpy(prealigned.data() + kPrealignedHeaderBytes + dstRel,
                                                        decoded.data() + fileoff, copyBytes);
                                        }
                                        segsCopied++;
                                    }
                                }
                            }
                            cOff += cmdsize;
                        }
                        if (segsCopied > 0) {
                            PrealignedKernelHeader hdr{};
                            hdr.magic = kPrealignedMagic;
                            hdr.version = kPrealignedVersion;
                            hdr.headerBytes = kPrealignedHeaderBytes;
                            hdr.segmentsMapped = segsCopied;
                            hdr.kernelLoadOffset = kLoadOff;
                            hdr.imageSizeBytes = imageSize;
                            hdr.totalKernelSpan = totalSpan;
                            hdr.minVirt = m.minVirt;
                            hdr.entryPcVirt = m.entryVirt;
                            hdr.sourceFileBytes = decoded.size();
                            std::memcpy(prealigned.data(), &hdr, sizeof(hdr));
                            writeFileBytes(fwDir / "kernel_prealigned.bin", prealigned);
                        }
                    }
                    DualLogger::instance().log(
                        LogStream::UartKernel,
                        "[PROCESS] Materialized firmware/kernelcache.raw (" + fmt +
                        ", " + std::to_string(decoded.size()) + " bytes, " +
                        std::to_string(m.segmentsCount) + " segs)");
                } else {
                    DualLogger::instance().log(
                        LogStream::UartKernel,
                        "[PROCESS] Kernel payload invalid Mach-O ARM64: " + m.reason);
                }
            } else {
                DualLogger::instance().log(LogStream::UartKernel, "[PROCESS] Kernel decode skipped: " + err);
            }
        }
    }

    // 2. Decode/extract DeviceTree -> firmware/devicetree.d10ap.raw
    const fs::path dtCand = findBestDeviceTreeCandidate(fwDir);
    if (!dtCand.empty()) {
        std::vector<uint8_t> dtBytes;
        if (readFileBytes(dtCand, dtBytes, 16ULL * 1024ULL * 1024ULL)) {
            std::vector<uint8_t> decoded;
            std::string fmt, err;
            bool encrypted = false;
            if (decodeAnyPayloadBytes(dtBytes, decoded, fmt, encrypted, err)) {
                const auto dtSum = inspectAndPrepareAppleDeviceTree(decoded, true);
                if (dtSum.valid) {
                    writeFileBytes(fwDir / "devicetree.d10ap.raw", decoded);
                    DualLogger::instance().log(
                        LogStream::UartKernel,
                        "[PROCESS] Materialized firmware/devicetree.d10ap.raw (model=" + dtSum.model +
                        ", clearedExtFlags=" + std::to_string(dtSum.clearedExternalFlags) + ")");
                }
            } else {
                DualLogger::instance().log(LogStream::UartKernel, "[PROCESS] DeviceTree decode skipped: " + err);
            }
        }
    }

    // 3. Ensure Setup Wizard bypass plists exist in sandbox rootfs/
    seedSetupBypassPlists(root);

    DualLogger::instance().flush();
    return inspectIosSandboxArtifacts(sandboxRoot);
}

LoadedXnuImage loadXnuKernelIntoGuestRam(
    const std::string& sandboxRoot,
    uint8_t* guestRam,
    size_t guestRamSize,
    uint64_t guestPhysBase,
    bool verboseBoot,
    bool safeMode) {

    LoadedXnuImage result;
    if (!guestRam || guestRamSize < 64ULL * 1024ULL * 1024ULL) {
        result.errorMessage = "Guest RAM allocation invalid";
        return result;
    }

    const fs::path fwDir = fs::path(sandboxRoot) / "firmware";
    const fs::path kCand = findBestKernelCandidate(fwDir);
    const fs::path prealignedPath = fwDir / "kernel_prealigned.bin";

    uint64_t minVirt = 0;
    uint64_t entryPcVirt = 0;
    uint64_t kernelLoadOffset = 0;
    uint64_t totalKernelSpan = 0;
    uint32_t mapped = 0;
    bool mappedViaPrealignedMmap = false;

    // Fast path: if firmware/kernel_prealigned.bin exists and matches raw Mach-O size/freshness,
    // map it directly into Guest RAM in a single contiguous mmap(MAP_PRIVATE | MAP_FIXED) call.
    {
        struct stat stPre{};
        if (::stat(prealignedPath.c_str(), &stPre) == 0 &&
            stPre.st_size > static_cast<off_t>(kPrealignedHeaderBytes)) {
            const int fd = ::open(prealignedPath.c_str(), O_RDONLY);
            if (fd >= 0) {
                PrealignedKernelHeader hdr{};
                const ssize_t rd = ::pread(fd, &hdr, sizeof(hdr), 0);
                bool validPre = (rd == static_cast<ssize_t>(sizeof(hdr))) &&
                                (hdr.magic == kPrealignedMagic) &&
                                (hdr.version == kPrealignedVersion) &&
                                (hdr.headerBytes >= 4096U) &&
                                ((hdr.headerBytes & 0xFFFU) == 0U) &&
                                (hdr.segmentsMapped > 0U) &&
                                (hdr.imageSizeBytes > 0U) &&
                                ((hdr.kernelLoadOffset & 0xFFFULL) == 0ULL) &&
                                (static_cast<uint64_t>(stPre.st_size) >= hdr.headerBytes + hdr.imageSizeBytes) &&
                                (hdr.kernelLoadOffset + hdr.imageSizeBytes + 0x200000ULL < guestRamSize);

                if (validPre && !kCand.empty()) {
                    struct stat stRaw{};
                    if (::stat(kCand.c_str(), &stRaw) == 0) {
                        if (hdr.sourceFileBytes != 0ULL &&
                            hdr.sourceFileBytes != static_cast<uint64_t>(stRaw.st_size)) {
                            validPre = false;
                        }
                        if (stRaw.st_mtime > stPre.st_mtime) {
                            validPre = false;
                        }
                    }
                }

                if (validPre) {
                    void* resMap = ::mmap(guestRam + hdr.kernelLoadOffset,
                                          static_cast<size_t>(hdr.imageSizeBytes),
                                          PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_FIXED,
                                          fd,
                                          static_cast<off_t>(hdr.headerBytes));
                    if (resMap != MAP_FAILED) {
                        minVirt = hdr.minVirt;
                        entryPcVirt = hdr.entryPcVirt;
                        kernelLoadOffset = hdr.kernelLoadOffset;
                        totalKernelSpan = std::max(hdr.totalKernelSpan, hdr.imageSizeBytes);
                        mapped = hdr.segmentsMapped;
                        result.sourceFormat = "prealigned-mmap";
                        mappedViaPrealignedMmap = true;
                        DualLogger::instance().log(
                            LogStream::UartKernel,
                            "[XNU_LOADER] Single contiguous mmap(MAP_FIXED) mapped firmware/kernel_prealigned.bin (" +
                            std::to_string(hdr.imageSizeBytes) + " bytes @ offset 0x" +
                            [&]() {
                                char b[32];
                                std::snprintf(b, sizeof(b), "%llx",
                                              static_cast<unsigned long long>(hdr.kernelLoadOffset));
                                return std::string(b);
                            }() + ")");
                    }
                }
                ::close(fd);
            }
        }
    }

    if (!mappedViaPrealignedMmap) {
        if (kCand.empty()) {
            result.errorMessage = "Chưa có kernelcache trong ios11_sandbox/firmware/. Hãy nhập gói IPSW hoặc chạy 'Xử lý file iOS' trước khi boot.";
            DualLogger::instance().log(LogStream::UartKernel, "[XNU_LOADER] LỖI: " + result.errorMessage);
            return result;
        }

        std::vector<uint8_t> rawInput;
        if (!readFileBytes(kCand, rawInput)) {
            result.errorMessage = "Không thể đọc tệp kernel: " + kCand.filename().string();
            DualLogger::instance().log(LogStream::UartKernel, "[XNU_LOADER] LỖI: " + result.errorMessage);
            return result;
        }

        std::vector<uint8_t> kernelBlob;
        std::string decodeErr;
        bool encrypted = false;
        if (!decodeAnyPayloadBytes(rawInput, kernelBlob, result.sourceFormat, encrypted, decodeErr)) {
            result.errorMessage = decodeErr;
            DualLogger::instance().log(LogStream::UartKernel, "[XNU_LOADER] LỖI: " + result.errorMessage);
            return result;
        }
        if (kCand.filename() == "kernelcache.raw") result.sourceFormat = "macho-raw";
        else if (kCand.filename() == "kernelcache.d10ap.patched") result.sourceFormat = "macho-patched";

        const MachoSummary macho = inspectArm64Macho(kernelBlob);
        if (!macho.validArm64) {
            result.errorMessage = "Kernelcache (" + kCand.filename().string() + ") không phải ARM64 Mach-O hợp lệ: " + macho.reason;
            DualLogger::instance().log(LogStream::UartKernel, "[XNU_LOADER] LỖI: " + result.errorMessage);
            return result;
        }

        const uint32_t ncmds = readLe32(kernelBlob.data() + 16);
        const uint32_t sizeofcmds = readLe32(kernelBlob.data() + 20);
        minVirt = macho.minVirt;
        const uint64_t maxVirt = macho.maxVirt;
        entryPcVirt = macho.entryVirt;

        // XNU 16KB bootstrap page tables use 32 MiB (1<<25) L2 block descriptors and expect
        // (virtBase - physBase) to be 32 MiB aligned, matching iBoot kernel_phys_base placement.
        constexpr uint64_t kL2BlockAlignMask = 0x01FFFFFFULL;
        kernelLoadOffset = 0x04000000ULL + (minVirt & kL2BlockAlignMask);
        totalKernelSpan = maxVirt - minVirt;
        if (kernelLoadOffset + totalKernelSpan + 0x200000ULL >= guestRamSize) {
            result.errorMessage = "Kích thước kernel vượt giới hạn 1.5 GiB Guest RAM";
            DualLogger::instance().log(LogStream::UartKernel, "[XNU_LOADER] LỖI: " + result.errorMessage);
            return result;
        }

        // Map all LC_SEGMENT_64 regions and zero-fill BSS (vmsize > filesize)
        size_t cmdOff = 32;
        for (uint32_t i = 0; i < ncmds; ++i) {
            if (cmdOff + 8 > 32ULL + sizeofcmds) break;
            const uint32_t cmd = readLe32(kernelBlob.data() + cmdOff);
            const uint32_t cmdsize = readLe32(kernelBlob.data() + cmdOff + 4);
            if (cmdsize < 8 || cmdOff + cmdsize > 32ULL + sizeofcmds) break;

            if (cmd == kLcSegment64 && cmdsize >= 72) {
                const uint64_t vmaddr = readLe64(kernelBlob.data() + cmdOff + 24);
                const uint64_t vmsize = readLe64(kernelBlob.data() + cmdOff + 32);
                const uint64_t fileoff = readLe64(kernelBlob.data() + cmdOff + 40);
                const uint64_t filesize = readLe64(kernelBlob.data() + cmdOff + 48);
                if (vmsize > 0 && vmaddr >= minVirt && fileoff + filesize <= kernelBlob.size()) {
                    const uint64_t dstOff = kernelLoadOffset + (vmaddr - minVirt);
                    if (dstOff + vmsize <= guestRamSize) {
                        std::memset(guestRam + dstOff, 0, static_cast<size_t>(vmsize));
                        const size_t copyBytes = static_cast<size_t>(std::min(vmsize, filesize));
                        if (copyBytes > 0) {
                            std::memcpy(guestRam + dstOff, kernelBlob.data() + fileoff, copyBytes);
                        }
                        mapped++;
                    }
                }
            }
            cmdOff += cmdsize;
        }

        if (mapped == 0) {
            result.errorMessage = "Không nạp được segment nào của kernelcache vào Guest RAM";
            return result;
        }
    }

    const std::string bootCmdLine = verboseBoot
        ? (safeMode ? "-v -x serial=3 debug=0x8 apcie=0x103" : "-v serial=3 debug=0x14e apcie=0x103")
        : (safeMode ? "-x serial=3 debug=0x8 apcie=0x103" : "serial=3 debug=0x8 apcie=0x103");

    // Map real DeviceTree right after kernel image (inside [physBase .. topOfKernelData))
    uint64_t topOff = (kernelLoadOffset + totalKernelSpan + 0x3FFFULL) & ~0x3FFFULL;
    uint64_t dtPhys = 0;
    uint32_t dtLen = 0;
    const fs::path dtCand = findBestDeviceTreeCandidate(fwDir);
    if (!dtCand.empty()) {
        std::vector<uint8_t> dtRaw;
        if (readFileBytes(dtCand, dtRaw, 16ULL * 1024ULL * 1024ULL)) {
            std::vector<uint8_t> dtDecoded;
            std::string dtFmt, dtErr;
            bool dtEnc = false;
            if (decodeAnyPayloadBytes(dtRaw, dtDecoded, dtFmt, dtEnc, dtErr)) {
                const auto dtSum = inspectAndPrepareAppleDeviceTree(dtDecoded, true, &bootCmdLine, verboseBoot);
                if (dtSum.valid && topOff + dtDecoded.size() + 0x20000ULL < guestRamSize) {
                    std::memcpy(guestRam + topOff, dtDecoded.data(), dtDecoded.size());
                    dtPhys = guestPhysBase + topOff;
                    dtLen = static_cast<uint32_t>(dtDecoded.size());
                    topOff = (topOff + dtDecoded.size() + 0x3FFFULL) & ~0x3FFFULL;
                    result.hasDeviceTree = true;
                    result.deviceTreePhys = dtPhys;
                    result.deviceTreeBytes = dtLen;
                    result.deviceTreeModel = dtSum.model;
                    result.hasCpu0Node = dtSum.hasCpu0;
                    result.cpuNodeCount = dtSum.cpuCount;
                    result.bootCpuReg = dtSum.cpu0Reg;
                    result.bootCpuId = dtSum.cpu0Id;
                    result.bootCpuState = dtSum.cpu0State;
                    result.cpu0StatePatched = dtSum.cpu0StatePatched;
                    result.dtClearedExternalFlags = dtSum.clearedExternalFlags;
                    result.bootCpuTimebaseHz = dtSum.cpu0TimebaseHz;
                    result.bootCpuFixedHz = dtSum.cpu0FixedHz;
                    result.bootCpuPeripheralHz = dtSum.cpu0PeripheralHz;
                    result.bootCpuBusHz = dtSum.cpu0BusHz;
                    result.bootCpuMemoryHz = dtSum.cpu0MemoryHz;
                    result.dtPatchedClockProps = dtSum.patchedClockProps;
                    result.hasChosenNode = dtSum.hasChosenNode;
                    result.chosenRandomSeedLen = dtSum.chosenRandomSeedLen;
                    result.chosenRandomSeedNonZero = dtSum.chosenRandomSeedNonZero;
                    result.chosenPatchedProps = dtSum.chosenPatchedProps;
                    result.chosenNvramLen = dtSum.chosenNvramLen;
                    result.chosenZeroLenProps = dtSum.chosenZeroLenProps;
                    result.hasArmIoNode = dtSum.hasArmIoNode;
                    result.armIoNodesScanned = dtSum.armIoNodesScanned;
                    result.armIoClockPropsPatched = dtSum.armIoClockPropsPatched;
                    result.armIoClkFreqArrayCount = dtSum.armIoClkFreqArrayCount;
                    result.armIoClkFreqArrayPatched = dtSum.armIoClkFreqArrayPatched;
                    result.armIoClkFreqArrayZeroLeft = dtSum.armIoClkFreqArrayZeroLeft;
                    result.hasWdtNode = dtSum.hasWdtNode;
                    result.wdtHasClockIds = dtSum.wdtHasClockIds;
                    result.wdtClockId0 = dtSum.wdtClockId0;
                    result.wdtClockIdsStr = dtSum.wdtClockIdsStr;
                    result.wdtClockBeforeHz = dtSum.wdtClockBeforeHz;
                    result.wdtClockAfterHz = dtSum.wdtClockAfterHz;
                    result.wdtRegPhys = dtSum.wdtRegPhys;
                    result.wdtRegSize = dtSum.wdtRegSize;
                    result.hasPmgrNode = dtSum.hasPmgrNode;
                    result.pmgrRegPhys = dtSum.pmgrRegPhys;
                    result.pmgrRegSize = dtSum.pmgrRegSize;
                    result.pmgrBridgeCount = dtSum.pmgrBridgeCount;
                    result.pmgrOptionalBridgeMaskBefore = dtSum.pmgrOptionalBridgeMaskBefore;
                    result.pmgrOptionalBridgeMaskAfter = dtSum.pmgrOptionalBridgeMaskAfter;
                    result.pmgrPerfDomainsCount = dtSum.pmgrPerfDomainsCount;
                    result.pmgrVoltageStatesPatched = dtSum.pmgrVoltageStatesPatched;
                    result.pmgrVoltageStatesDiag = dtSum.pmgrVoltageStatesDiag;
                    result.pmgrMcxFastCpuFreqMhz = dtSum.pmgrMcxFastCpuFreqMhz;
                    result.pmgrMcxFastStateFound = dtSum.pmgrMcxFastStateFound;
                    result.hasAicNode = dtSum.hasAicNode;
                    result.aicRegPhys = dtSum.aicRegPhys;
                    result.aicRegSize = dtSum.aicRegSize;
                    result.aicIpidMaskLenBefore = dtSum.aicIpidMaskLenBefore;
                    result.aicIpidMaskLenAfter = dtSum.aicIpidMaskLenAfter;
                    result.hasApcieNode = dtSum.hasApcieNode;
                    result.apcieEcamBase = dtSum.apcieEcamBase;
                    result.apcieEcamSize = dtSum.apcieEcamSize;
                    result.apcieCtrlRegions = dtSum.apcieCtrlRegions;
                    result.apcieRanges = dtSum.apcieRanges;
                    result.apcieInterrupts = dtSum.apcieInterrupts;
                    result.apcieBridges = dtSum.apcieBridges;
                    result.dartDevices = dtSum.dartDevices;
                    result.hasDisp0Node = dtSum.hasDisp0Node;
                    result.disp0Regions = dtSum.disp0Regions;
                    result.disp0Interrupts = dtSum.disp0Interrupts;
                    result.disp0Width = dtSum.disp0Width;
                    result.disp0Height = dtSum.disp0Height;
                    result.tempSensorRegions = dtSum.tempSensorRegions;
                    result.armIoPatchedNodesList = dtSum.armIoPatchedNodesList;
                } else if (!dtSum.valid) {
                    DualLogger::instance().log(
                        LogStream::UartKernel,
                        "[XNU_LOADER] CẢNH BÁO: DeviceTree không hợp lệ (còn header ASN.1/IMG4 hoặc hỏng cấu trúc node).");
                }
            }
        }
    }

    // Write AppleArm64BootArgs at 16K-aligned topOff
    // NOTE: On ARM64 XNU, boot_args.deviceTreeP is the KERNEL VIRTUAL ADDRESS mapped via TTBR1
    // (virtBase + (dtPhys - physBase)), NOT the raw physical address.
    const uint64_t physBase = guestPhysBase + kernelLoadOffset;
    const uint64_t dtVirt = (dtPhys != 0ULL) ? (minVirt + (dtPhys - physBase)) : 0ULL;

    AppleArm64BootArgs args{};
    args.revision = 2;
    args.version = 2;
    args.virtBase = minVirt;
    args.physBase = physBase;
    args.memSize = guestRamSize;
    args.topOfKernelData = guestPhysBase + topOff + 0x4000ULL;
    args.video.v_baseAddr = guestPhysBase + 0x50000000ULL;
    args.video.v_display = 1;
    args.video.v_rowBytes = kGuestFbWidth * 4ULL;
    args.video.v_width = kGuestFbWidth;
    args.video.v_height = kGuestFbHeight;
    args.video.v_depth = 32;
    args.machineType = kGuestChipId;
    args.deviceTreeP = dtVirt;
    args.deviceTreeLength = dtLen;
    std::snprintf(args.commandLine, sizeof(args.commandLine), "%s", bootCmdLine.c_str());
    args.memSizeActual = guestRamSize;
    std::memcpy(guestRam + topOff, &args, sizeof(args));

    // Read back directly from Guest RAM to prove exact byte-level placement before CPU0 starts
    AppleArm64BootArgs argsReadBack{};
    std::memcpy(&argsReadBack, guestRam + topOff, sizeof(argsReadBack));

    result.ok = true;
    result.kernelVirtBase = minVirt;
    result.kernelPhysBase = physBase;
    result.entryPcVirt = entryPcVirt;
    result.entryPcPhys = physBase + (entryPcVirt - minVirt);
    result.bootArgsPhys = guestPhysBase + topOff;
    result.topOfKernelPhys = argsReadBack.topOfKernelData;
    result.deviceTreeVirt = argsReadBack.deviceTreeP;
    result.segmentsMapped = mapped;

    // Verify DeviceTree directly from Guest RAM using boot_args.deviceTreeP -> PA mapping
    std::string dtReadbackDiag = "unmapped";
    if (argsReadBack.deviceTreeP != 0ULL && argsReadBack.deviceTreeLength >= 44U) {
        const uint64_t rbDtPhys = (argsReadBack.deviceTreeP >= argsReadBack.virtBase)
            ? (argsReadBack.physBase + (argsReadBack.deviceTreeP - argsReadBack.virtBase))
            : argsReadBack.deviceTreeP;
        const uint64_t rbDtOff = (rbDtPhys >= guestPhysBase) ? (rbDtPhys - guestPhysBase) : UINT64_MAX;
        if (rbDtOff != UINT64_MAX && rbDtOff + argsReadBack.deviceTreeLength <= guestRamSize) {
            DtNode ramRoot;
            size_t parsePos = 0;
            if (parseAppleDtNodeRec(guestRam + rbDtOff, argsReadBack.deviceTreeLength, parsePos, 0U, ramRoot)) {
                const bool inTopBounds =
                    (rbDtPhys >= argsReadBack.physBase) &&
                    (rbDtPhys + argsReadBack.deviceTreeLength <= argsReadBack.topOfKernelData) &&
                    (result.bootArgsPhys >= argsReadBack.physBase) &&
                    (result.bootArgsPhys + sizeof(AppleArm64BootArgs) <= argsReadBack.topOfKernelData);

                // Verify XNU SecureDT unmasked root property walk directly on Guest RAM bytes
                bool unmaskedRootOk = false;
                uint32_t unmaskedChild0Props = 0U;
                const uint8_t* dtMem = guestRam + rbDtOff;
                const uint32_t dtBytesLen = argsReadBack.deviceTreeLength;
                if (dtBytesLen >= 8U) {
                    const uint32_t rootPropCnt = readLe32(dtMem);
                    const uint32_t rootChildCnt = readLe32(dtMem + 4U);
                    size_t uPos = 8U;
                    bool walkOk = (rootPropCnt > 0U);
                    for (uint32_t pi = 0; pi < rootPropCnt && walkOk; ++pi) {
                        if (uPos + 36U > dtBytesLen) {
                            walkOk = false;
                            break;
                        }
                        const uint32_t rawLen = readLe32(dtMem + uPos + 32U);
                        if ((rawLen & 0x80000000U) != 0U) {
                            walkOk = false;
                            break;
                        }
                        const size_t aligned = (static_cast<size_t>(rawLen) + 3ULL) & ~3ULL;
                        if (uPos + 36ULL + aligned > dtBytesLen) {
                            walkOk = false;
                            break;
                        }
                        uPos += 36ULL + aligned;
                    }
                    if (walkOk && rootChildCnt > 0U && uPos + 8U <= dtBytesLen) {
                        unmaskedChild0Props = readLe32(dtMem + uPos);
                        unmaskedRootOk = (unmaskedChild0Props > 0U);
                    } else if (walkOk && rootChildCnt == 0U) {
                        unmaskedRootOk = true;
                    }
                }

                std::ostringstream oss;
                oss << "ramParse=OK parsedBytes=" << parsePos << "/" << argsReadBack.deviceTreeLength
                    << " inTopOfKernel=" << (inTopBounds ? "YES" : "NO")
                    << " clearedExtFlags=" << result.dtClearedExternalFlags
                    << " unmaskedRootWalk=" << (unmaskedRootOk ? "OK" : "FAIL")
                    << " child0Props=" << unmaskedChild0Props
                    << " rootProps=" << ramRoot.props.size()
                    << " rootChildren=" << ramRoot.children.size();

                bool foundCpus = false;
                for (const auto& child : ramRoot.children) {
                    const DtProperty* pName = findDtProp(child, "name");
                    if (!pName || readDtCString(pName->value) != "cpus") continue;
                    foundCpus = true;
                    oss << " /cpus(props=" << child.props.size() << ",children=" << child.children.size() << ")";
                    for (size_t ci = 0; ci < child.children.size(); ++ci) {
                        const auto& cn = child.children[ci];
                        const auto* cName = findDtProp(cn, "name");
                        const auto* cType = findDtProp(cn, "device_type");
                        const auto* cReg = findDtProp(cn, "reg");
                        const auto* cId = findDtProp(cn, "cpu-id");
                        const auto* cState = findDtProp(cn, "state");
                        const auto* cTb = findDtProp(cn, "timebase-frequency");
                        const auto* cClk = findDtProp(cn, "clock-frequency");
                        const auto* cFixed = findDtProp(cn, "fixed-frequency");
                        const auto* cPeriph = findDtProp(cn, "peripheral-frequency");
                        const auto* cBus = findDtProp(cn, "bus-frequency");
                        const auto* cMem = findDtProp(cn, "memory-frequency");
                        const auto* cClus = findDtProp(cn, "cluster-id");

                        const uint64_t regVal = cReg ? (cReg->value.size() >= 8 ? readLe64(cReg->value.data())
                                                     : (cReg->value.size() >= 4 ? readLe32(cReg->value.data()) : 0ULL)) : 0ULL;
                        const uint32_t idVal = (cId && cId->value.size() >= 4) ? readLe32(cId->value.data()) : 0U;
                        const uint64_t tbVal = cTb ? readDtUint(*cTb) : 0ULL;
                        const uint64_t clkVal = cClk ? readDtUint(*cClk) : 0ULL;
                        const uint64_t fixedVal = cFixed ? readDtUint(*cFixed) : 0ULL;
                        const uint64_t periphVal = cPeriph ? readDtUint(*cPeriph) : 0ULL;
                        const uint64_t busVal = cBus ? readDtUint(*cBus) : 0ULL;
                        const uint64_t memVal = cMem ? readDtUint(*cMem) : 0ULL;
                        const uint32_t clVal = (cClus && cClus->value.size() >= 4) ? readLe32(cClus->value.data()) : 0U;

                        oss << " [" << (cName ? readDtCString(cName->value) : ("child" + std::to_string(ci)))
                            << ":type=" << (cType ? readDtCString(cType->value) : "-")
                            << ",reg=0x" << std::hex << regVal << std::dec
                            << ",id=" << idVal
                            << ",state=" << (cState ? readDtCString(cState->value) : "-")
                            << ",tb=" << tbVal
                            << ",clk=" << clkVal
                            << ",fixed=" << fixedVal
                            << ",periph=" << periphVal
                            << ",bus=" << busVal
                            << ",mem=" << memVal
                            << ",cluster=" << clVal << "]";
                    }
                    break;
                }
                if (!foundCpus) {
                    oss << " /cpus=NOT_FOUND";
                }

                bool foundChosen = false;
                for (const auto& child : ramRoot.children) {
                    const DtProperty* pName = findDtProp(child, "name");
                    if (!pName || readDtCString(pName->value) != "chosen") continue;
                    foundChosen = true;
                    const DtProperty* pSeed = findDtProp(child, "random-seed");
                    const DtProperty* pNvram = findDtProp(child, "nvram-proxy-data");
                    const DtProperty* pFw = findDtProp(child, "firmware-version");
                    const DtProperty* pArgs = findDtProp(child, "boot-args");
                    const DtProperty* pDbg = findDtProp(child, "debug-enabled");
                    const DtProperty* pSec = findDtProp(child, "secure-root-prefix");

                    const size_t seedLen = pSeed ? pSeed->value.size() : 0U;
                    const bool seedNonZero = pSeed && !pSeed->value.empty() && !isAllZeroBytes(pSeed->value);
                    const size_t nvramLen = pNvram ? pNvram->value.size() : 0U;
                    const std::string fwStr = pFw ? readDtCString(pFw->value) : "-";
                    const std::string argsStr = pArgs ? readDtCString(pArgs->value) : "-";
                    const uint32_t dbgVal = (pDbg && pDbg->value.size() >= 4U)
                        ? static_cast<uint32_t>(readDtUint(*pDbg)) : 0U;
                    const size_t secLen = pSec ? pSec->value.size() : 0U;

                    std::string zeroPropNames;
                    uint32_t zeroPropCnt = 0U;
                    for (const auto& prop : child.props) {
                        if (prop.value.empty()) {
                            zeroPropCnt++;
                            if (!zeroPropNames.empty()) zeroPropNames += ",";
                            zeroPropNames += prop.name;
                        }
                    }

                    oss << " /chosen(props=" << child.props.size()
                        << ",randomSeedLen=" << seedLen
                        << ",nonZero=" << (seedNonZero ? "YES" : "NO")
                        << ",nvramLen=" << nvramLen
                        << ",fwVer=\"" << fwStr << "\""
                        << ",bootArgs=\"" << argsStr << "\""
                        << ",debugEnabled=" << dbgVal
                        << ",secRootLen=" << secLen
                        << ",zeroLenProps=" << zeroPropCnt;
                    if (!zeroPropNames.empty()) {
                        oss << "[" << zeroPropNames << "]";
                    }
                    oss << ")";
                    break;
                }
                if (!foundChosen) {
                    oss << " /chosen=NOT_FOUND";
                }

                bool foundArmIo = false;
                for (const auto& child : ramRoot.children) {
                    const DtProperty* pName = findDtProp(child, "name");
                    if (!pName || readDtCString(pName->value) != "arm-io") continue;
                    foundArmIo = true;
                    const DtNode* wdtPtr = nullptr;
                    const DtNode* pmgrPtr = nullptr;
                    const DtNode* aicPtr = nullptr;
                    uint32_t armIoTotal = 0U;
                    uint32_t armIoStillZero = 0U;
                    auto scanArmIoRam = [&](auto& self, const DtNode& n) -> void {
                        armIoTotal++;
                        const DtProperty* nm = findDtProp(n, "name");
                        const std::string nStr = nm ? readDtCString(nm->value) : std::string();
                        const std::string cStr = readDtCompatList(findDtProp(n, "compatible"));
                        if (wdtPtr == nullptr && isWdtDeviceNode(nStr, cStr)) {
                            wdtPtr = &n;
                        }
                        if (pmgrPtr == nullptr && isPmgrDeviceNode(nStr, cStr)) {
                            pmgrPtr = &n;
                        }
                        if (aicPtr == nullptr && isAicDeviceNode(nStr, cStr)) {
                            aicPtr = &n;
                        }
                        if (const DtProperty* pClk = findDtProp(n, "clock-frequency")) {
                            if (pClk->value.size() <= 8U && readDtUint(*pClk) == 0ULL) {
                                armIoStillZero++;
                            }
                        }
                        for (const auto& ch : n.children) {
                            self(self, ch);
                        }
                    };
                    scanArmIoRam(scanArmIoRam, child);
                    const DtProperty* rbClkFreqs = findDtProp(child, "clock-frequencies");
                    const uint32_t rbClkFreqCount = rbClkFreqs ? static_cast<uint32_t>(rbClkFreqs->value.size() / 4U) : 0U;
                    uint32_t rbClkFreqZeroLeft = 0U;
                    if (rbClkFreqs) {
                        for (uint32_t fi = 0U; fi < rbClkFreqCount; ++fi) {
                            if (readLe32(rbClkFreqs->value.data() + fi * 4U) == 0U) {
                                rbClkFreqZeroLeft++;
                            }
                        }
                    }
                    const DtProperty* rbUsbPhy = findDtProp(child, "usbphy-frequency");
                    oss << " /arm-io(nodes=" << armIoTotal
                        << ",patchedClocks=" << result.armIoClockPropsPatched;
                    if (!result.armIoPatchedNodesList.empty()) {
                        oss << "[" << result.armIoPatchedNodesList << "]";
                    }
                    oss << ",zeroClocksLeft=" << armIoStillZero
                        << ",clkFreqs=" << rbClkFreqCount
                        << "(patched=" << result.armIoClkFreqArrayPatched
                        << ",zeroLeft=" << rbClkFreqZeroLeft << ")"
                        << ",usbphy=" << (rbUsbPhy ? readDtUint(*rbUsbPhy) : 0ULL);
                    if (wdtPtr != nullptr) {
                        uint64_t rbWdtPhys = 0ULL, rbWdtSize = 0ULL;
                        resolveArmIoRegRegion(child, *wdtPtr, rbWdtPhys, rbWdtSize);
                        const DtProperty* rbClk = findDtProp(*wdtPtr, "clock-frequency");
                        const uint64_t rbClkHz = rbClk ? readDtUint(*rbClk) : 0ULL;
                        const DtProperty* rbIds = findDtProp(*wdtPtr, "clock-ids");
                        const DtProperty* rbPanicBit = findDtProp(*wdtPtr, "panic-save-flag-bit");
                        oss << ",wdt=OK(reg=0x" << std::hex << rbWdtPhys
                            << "+0x" << rbWdtSize << std::dec
                            << ",clk=" << rbClkHz
                            << ",clkIds=" << formatDtUint32Array(rbIds);
                        if (rbIds && rbIds->value.size() >= 4U) {
                            const uint32_t id0 = readLe32(rbIds->value.data());
                            if (id0 >= 256U && rbClkFreqs && (id0 - 256U) < rbClkFreqCount) {
                                oss << ",clkFreqSlot=" << readLe32(rbClkFreqs->value.data() + (id0 - 256U) * 4U);
                            }
                        }
                        if (rbPanicBit) {
                            oss << ",panicSaveBit=" << readDtUint(*rbPanicBit);
                        } else {
                            oss << ",panicSaveBit=MISSING";
                        }
                        oss << ",comp=\"" << readDtCompatList(findDtProp(*wdtPtr, "compatible")) << "\")";
                    } else {
                        oss << ",wdt=MISSING";
                    }
                    if (pmgrPtr != nullptr) {
                        const DtProperty* rbBridges = findDtProp(*pmgrPtr, "#bridges");
                        const DtProperty* rbOptMask = findDtProp(*pmgrPtr, "optional-bridge-mask");
                        const DtProperty* rbSingleBs = findDtProp(*pmgrPtr, "bridge-settings");
                        const uint32_t rbBridgeCnt = rbBridges ? static_cast<uint32_t>(readDtUint(*rbBridges)) : 0U;
                        const uint32_t rbMaskAfter = rbOptMask ? static_cast<uint32_t>(readDtUint(*rbOptMask)) : 0U;
                        oss << ",pmgr=OK(bridges=" << rbBridgeCnt
                            << ",optMask=0x" << std::hex << result.pmgrOptionalBridgeMaskBefore
                            << "->0x" << rbMaskAfter << std::dec
                            << ",bridgeSettings=" << (rbSingleBs ? "single" : "per-bridge")
                            << ",perfDomains=" << result.pmgrPerfDomainsCount
                            << ",vsPatched=" << result.pmgrVoltageStatesPatched;
                        if (!result.pmgrVoltageStatesDiag.empty()) {
                            oss << "[" << result.pmgrVoltageStatesDiag << "]";
                        }
                        if (result.pmgrMcxFastCpuFreqMhz > 0U) {
                            oss << ",mcxFastMHz=" << result.pmgrMcxFastCpuFreqMhz
                                << "(state=" << (result.pmgrMcxFastStateFound ? "OK" : "MISSING") << ")";
                        }
                        if (result.pmgrRegPhys != 0ULL) {
                            oss << ",reg=0x" << std::hex << result.pmgrRegPhys
                                << "+0x" << result.pmgrRegSize << std::dec;
                        }
                        oss << ")";
                    } else {
                        oss << ",pmgr=MISSING";
                    }
                    if (aicPtr != nullptr) {
                        uint64_t rbAicPhys = 0ULL, rbAicSize = 0ULL;
                        resolveArmIoRegRegion(child, *aicPtr, rbAicPhys, rbAicSize);
                        const DtProperty* rbIpid = findDtProp(*aicPtr, "ipid-mask");
                        const size_t rbIpidLen = rbIpid ? rbIpid->value.size() : 0U;
                        oss << ",aic=OK(reg=0x" << std::hex << rbAicPhys
                            << "+0x" << rbAicSize << std::dec
                            << ",ipidMask=" << result.aicIpidMaskLenBefore
                            << "->" << rbIpidLen << ")";
                    } else {
                        oss << ",aic=MISSING";
                    }
                    if (result.hasApcieNode) {
                        oss << ",apcie=OK(ecam=0x" << std::hex << result.apcieEcamBase
                            << "+0x" << result.apcieEcamSize << std::dec
                            << ",ctrlRegs=" << result.apcieCtrlRegions.size();
                        if (!result.apcieCtrlRegions.empty()) {
                            oss << "[";
                            const size_t lim = std::min<size_t>(result.apcieCtrlRegions.size(), 4U);
                            for (size_t ci = 0U; ci < lim; ++ci) {
                                if (ci > 0U) oss << ",";
                                oss << "0x" << std::hex << result.apcieCtrlRegions[ci].physBase
                                    << "+0x" << result.apcieCtrlRegions[ci].sizeBytes << std::dec;
                            }
                            if (result.apcieCtrlRegions.size() > lim) oss << ",...";
                            oss << "]";
                        }
                        oss << ",ranges=" << result.apcieRanges.size();
                        if (!result.apcieRanges.empty()) {
                            oss << "[pci=0x" << std::hex << result.apcieRanges.front().pciBase
                                << "->cpu=0x" << result.apcieRanges.front().cpuBase
                                << "+0x" << result.apcieRanges.front().sizeBytes << std::dec << "]";
                        }
                        oss << ",bridges=" << result.apcieBridges.size();
                        if (!result.apcieInterrupts.empty()) {
                            oss << ",irqs=" << result.apcieInterrupts.size();
                        }
                        if (!result.apcieBridges.empty()) {
                            const auto& b0 = result.apcieBridges.front();
                            oss << ",br0=" << b0.name
                                << "(dev=" << b0.devNum
                                << ",ep=" << b0.endpointName
                                << " " << std::hex << b0.endpointVendorId
                                << ":" << b0.endpointDeviceId
                                << " cls=" << b0.endpointClassCode << std::dec
                                << ",irqs=" << b0.interrupts.size() << ")";
                        }
                        oss << ")";
                    } else {
                        oss << ",apcie=MISSING";
                    }
                    oss << ",darts=" << result.dartDevices.size();
                    for (const auto& dd : result.dartDevices) {
                        if (dd.name.find("pcie") != std::string::npos ||
                            dd.name.find("apcie") != std::string::npos ||
                            dd.name.find("s3e") != std::string::npos) {
                            if (!dd.regions.empty()) {
                                oss << "[" << dd.name << "@0x" << std::hex << dd.regions.front().physBase
                                    << "+0x" << dd.regions.front().sizeBytes << std::dec << "]";
                            }
                        }
                    }
                    if (result.hasDisp0Node) {
                        oss << ",disp0=OK(regs=" << result.disp0Regions.size();
                        if (!result.disp0Regions.empty()) {
                            oss << "@0x" << std::hex << result.disp0Regions.front().physBase << std::dec;
                        }
                        oss << ",irqs=" << result.disp0Interrupts.size() << ")";
                    }
                    oss << ",tempSensors=" << result.tempSensorRegions.size();
                    oss << ")";
                    break;
                }
                if (!foundArmIo) {
                    oss << " /arm-io=NOT_FOUND";
                }
                dtReadbackDiag = oss.str();
            } else {
                dtReadbackDiag = "ramParse=FAILED (header/node invalid at rbDtPhys)";
            }
        }
    }

    char dtLogBuf[1024];
    if (result.hasDeviceTree) {
        std::snprintf(dtLogBuf, sizeof(dtLogBuf),
                      "DT=%s VA=0x%llx PA=0x%llx len=%u extFlagsCleared=%u clockPropsPatched=%u "
                      "cpus=%u cpu0=%s reg=0x%llx id=%u tb=%llu state=\"%s\"%s "
                      "chosenPatched=%u randomSeedLen=%u nvramLen=%u armIoNodes=%u armIoClocksPatched=%u wdt=%s(clk=%llu)",
                      result.deviceTreeModel.c_str(),
                      static_cast<unsigned long long>(argsReadBack.deviceTreeP),
                      static_cast<unsigned long long>(dtPhys),
                      argsReadBack.deviceTreeLength,
                      result.dtClearedExternalFlags,
                      result.dtPatchedClockProps,
                      result.cpuNodeCount,
                      result.hasCpu0Node ? "OK" : "MISSING",
                      static_cast<unsigned long long>(result.bootCpuReg),
                      result.bootCpuId,
                      static_cast<unsigned long long>(result.bootCpuTimebaseHz),
                      result.bootCpuState.c_str(),
                      result.cpu0StatePatched ? "(patched->running)" : "",
                      result.chosenPatchedProps,
                      result.chosenRandomSeedLen,
                      result.chosenNvramLen,
                      result.armIoNodesScanned,
                      result.armIoClockPropsPatched,
                      result.hasWdtNode ? "OK" : "MISSING",
                      static_cast<unsigned long long>(result.wdtClockAfterHz));
    } else {
        std::snprintf(dtLogBuf, sizeof(dtLogBuf), "no DT");
    }

    DualLogger::instance().log(
        LogStream::UartKernel,
        "[XNU_LOADER] Loaded real ARM64 Mach-O (" + result.sourceFormat +
        ", segs=" + std::to_string(mapped) + ", " + dtLogBuf + ")");

    std::ostringstream bootDiag;
    char hdrBuf[512];
    std::snprintf(hdrBuf, sizeof(hdrBuf),
                  "[XNU_LOADER_DT_DIAG] bootArgsPA=0x%llx rev=%u ver=%u virtBase=0x%llx physBase=0x%llx "
                  "topOfKernelData=0x%llx dtP=0x%llx dtLen=%u cmd=\"%s\" | ",
                  static_cast<unsigned long long>(result.bootArgsPhys),
                  argsReadBack.revision,
                  argsReadBack.version,
                  static_cast<unsigned long long>(argsReadBack.virtBase),
                  static_cast<unsigned long long>(argsReadBack.physBase),
                  static_cast<unsigned long long>(argsReadBack.topOfKernelData),
                  static_cast<unsigned long long>(argsReadBack.deviceTreeP),
                  argsReadBack.deviceTreeLength,
                  argsReadBack.commandLine);
    bootDiag << hdrBuf << dtReadbackDiag;
    DualLogger::instance().log(LogStream::UartKernel, bootDiag.str());
    return result;
}

} // namespace iosvm
