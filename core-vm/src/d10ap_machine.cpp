#include "d10ap_machine.h"
#include "dual_logger.h"
#include "sandbox_ffi.h"
#include "vm_config.h"

#include <cerrno>
#include <fcntl.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <limits>

namespace fs = std::filesystem;

namespace iosvm {

namespace {

uint64_t steadyNowMs() {
    using namespace std::chrono;
    return static_cast<uint64_t>(
        duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
}

uint64_t monotonicCounterTicks() {
    uint64_t raw = 0ULL;
    struct timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        raw = static_cast<uint64_t>(ts.tv_sec) * kGuestCntFrqHz +
              (static_cast<uint64_t>(ts.tv_nsec) * 24ULL) / 1000ULL;
    } else {
        const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
        raw = static_cast<uint64_t>((ns * 24LL) / 1000LL);
    }
    static std::atomic<uint64_t> sLastTicks{0ULL};
    uint64_t prev = sLastTicks.load(std::memory_order_relaxed);
    while (raw > prev &&
           !sLastTicks.compare_exchange_weak(prev, raw, std::memory_order_relaxed)) {
    }
    return (raw >= prev) ? raw : prev;
}

constexpr uint32_t encodeSysReg(uint32_t op0, uint32_t op1, uint32_t crn, uint32_t crm, uint32_t op2) {
    return ((op0 & 1U) << 14) | ((op1 & 7U) << 11) | ((crn & 15U) << 7) |
           ((crm & 15U) << 3) | (op2 & 7U);
}

int64_t signExtend(uint64_t val, int bits) {
    const uint64_t shift = 64 - static_cast<uint64_t>(bits);
    return static_cast<int64_t>(val << shift) >> shift;
}

uint32_t floatToBits(float f) {
    uint32_t u = 0;
    std::memcpy(&u, &f, 4);
    return u;
}

float bitsToFloat(uint32_t u) {
    float f = 0.0f;
    std::memcpy(&f, &u, 4);
    return f;
}

uint64_t doubleToBits(double d) {
    uint64_t u = 0;
    std::memcpy(&u, &d, 8);
    return u;
}

double bitsToDouble(uint64_t u) {
    double d = 0.0;
    std::memcpy(&d, &u, 8);
    return d;
}

uint64_t decodeFpImm64(uint32_t imm8, bool isDouble) {
    const uint64_t sign = (imm8 >> 7) & 1ULL;
    const uint64_t expBit = (imm8 >> 6) & 1ULL;
    const uint64_t expRest = (imm8 >> 4) & 3ULL;
    const uint64_t frac = imm8 & 0xFULL;
    if (isDouble) {
        const uint64_t exp = ((expBit ^ 1ULL) << 10) | (expBit ? 0x3FCULL : 0ULL) | expRest;
        return (sign << 63) | (exp << 52) | (frac << 48);
    }
    const uint64_t exp = ((expBit ^ 1ULL) << 7) | (expBit ? 0x7CULL : 0ULL) | expRest;
    return (sign << 31) | (exp << 23) | (frac << 19);
}

float fp16ToFloat(uint16_t h) {
    const uint32_t sign = static_cast<uint32_t>(h & 0x8000U) << 16;
    const uint32_t exp = (h >> 10) & 0x1FU;
    const uint32_t frac = h & 0x3FFU;
    if (exp == 0U) {
        if (frac == 0U) return bitsToFloat(sign);
        uint32_t f = frac;
        uint32_t e = 127U - 14U;
        while ((f & 0x400U) == 0U) {
            f <<= 1U;
            e--;
        }
        f &= 0x3FFU;
        return bitsToFloat(sign | (e << 23) | (f << 13));
    }
    if (exp == 0x1FU) {
        return bitsToFloat(sign | 0x7F800000U | (frac != 0U ? (0x400000U | (frac << 13)) : 0U));
    }
    return bitsToFloat(sign | ((exp + (127U - 15U)) << 23) | (frac << 13));
}

uint16_t floatToFp16(float f) {
    const uint32_t u = floatToBits(f);
    const uint16_t sign = static_cast<uint16_t>((u >> 16) & 0x8000U);
    const int32_t exp = static_cast<int32_t>((u >> 23) & 0xFFU) - 127 + 15;
    const uint32_t frac = u & 0x7FFFFFU;
    if (((u >> 23) & 0xFFU) == 0xFFU) {
        return static_cast<uint16_t>(sign | 0x7C00U | (frac != 0U ? (0x200U | (frac >> 13)) : 0U));
    }
    if (exp >= 31) return static_cast<uint16_t>(sign | 0x7C00U);
    if (exp <= 0) {
        if (exp < -10) return sign;
        const uint32_t m = (frac | 0x800000U) >> static_cast<uint32_t>(14 - exp);
        const uint32_t remMask = (1U << static_cast<uint32_t>(14 - exp)) - 1U;
        const uint32_t rem = (frac | 0x800000U) & remMask;
        const uint32_t half = 1U << static_cast<uint32_t>(13 - exp);
        const uint32_t roundUp = (rem > half || (rem == half && (m & 1U) != 0U)) ? 1U : 0U;
        return static_cast<uint16_t>(sign | (m + roundUp));
    }
    uint32_t res = (static_cast<uint32_t>(exp) << 10) | (frac >> 13);
    const uint32_t rem = frac & 0x1FFFU;
    if (rem > 0x1000U || (rem == 0x1000U && (res & 1U) != 0U)) res++;
    return static_cast<uint16_t>(sign | res);
}

uint16_t doubleToFp16(double d) {
    const uint64_t u = doubleToBits(d);
    const uint16_t sign = static_cast<uint16_t>((u >> 48) & 0x8000ULL);
    const int32_t expRaw = static_cast<int32_t>((u >> 52) & 0x7FFULL);
    const uint64_t frac = u & ((1ULL << 52) - 1ULL);
    if (expRaw == 0x7FF) {
        return static_cast<uint16_t>(sign | 0x7C00U | (frac != 0ULL ? (0x200U | static_cast<uint16_t>(frac >> 42)) : 0U));
    }
    const int32_t exp = expRaw - 1023 + 15;
    if (exp >= 31) return static_cast<uint16_t>(sign | 0x7C00U);
    if (exp <= 0) {
        if (exp < -10) return sign;
        const uint32_t shift = static_cast<uint32_t>(43 - exp);
        const uint64_t sig = frac | (1ULL << 52);
        const uint32_t m = static_cast<uint32_t>(sig >> shift);
        const uint64_t remMask = (1ULL << shift) - 1ULL;
        const uint64_t rem = sig & remMask;
        const uint64_t half = 1ULL << (shift - 1U);
        const uint32_t roundUp = (rem > half || (rem == half && (m & 1U) != 0U)) ? 1U : 0U;
        return static_cast<uint16_t>(sign | (m + roundUp));
    }
    uint32_t res = (static_cast<uint32_t>(exp) << 10) | static_cast<uint32_t>(frac >> 42);
    const uint64_t rem = frac & ((1ULL << 42) - 1ULL);
    const uint64_t half = 1ULL << 41;
    if (rem > half || (rem == half && (res & 1U) != 0U)) res++;
    return static_cast<uint16_t>(sign | res);
}

template <typename T>
T fpMaxIeee(T a, T b) {
    if (std::isnan(a)) return a;
    if (std::isnan(b)) return b;
    if (a == static_cast<T>(0.0) && b == static_cast<T>(0.0)) {
        return (std::signbit(a) && std::signbit(b)) ? static_cast<T>(-0.0) : static_cast<T>(0.0);
    }
    return (a > b) ? a : b;
}

template <typename T>
T fpMinIeee(T a, T b) {
    if (std::isnan(a)) return a;
    if (std::isnan(b)) return b;
    if (a == static_cast<T>(0.0) && b == static_cast<T>(0.0)) {
        return (std::signbit(a) || std::signbit(b)) ? static_cast<T>(-0.0) : static_cast<T>(0.0);
    }
    return (a < b) ? a : b;
}

template <typename T>
T fpMaxNumIeee(T a, T b) {
    if (a == static_cast<T>(0.0) && b == static_cast<T>(0.0)) {
        return (std::signbit(a) && std::signbit(b)) ? static_cast<T>(-0.0) : static_cast<T>(0.0);
    }
    return std::fmax(a, b);
}

template <typename T>
T fpMinNumIeee(T a, T b) {
    if (a == static_cast<T>(0.0) && b == static_cast<T>(0.0)) {
        return (std::signbit(a) || std::signbit(b)) ? static_cast<T>(-0.0) : static_cast<T>(0.0);
    }
    return std::fmin(a, b);
}

uint32_t fpCompareFlags(double a, double b) {
    if (std::isnan(a) || std::isnan(b)) return 0x30000000U; // Unordered: N=0,Z=0,C=1,V=1
    if (a == b) return 0x60000000U;                         // Equal:     N=0,Z=1,C=1,V=0
    if (a < b) return 0x80000000U;                          // Less:      N=1,Z=0,C=0,V=0
    return 0x20000000U;                                     // Greater:   N=0,Z=0,C=1,V=0
}

uint64_t fcvtToInt64(double rounded, bool isUnsigned, bool is64Bit) {
    if (std::isnan(rounded)) return 0ULL;
    if (is64Bit) {
        if (!isUnsigned) {
            if (rounded >= 9223372036854775808.0) return static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
            if (rounded <= -9223372036854775808.0) return static_cast<uint64_t>(std::numeric_limits<int64_t>::min());
            return static_cast<uint64_t>(static_cast<int64_t>(rounded));
        }
        if (rounded <= 0.0) return 0ULL;
        if (rounded >= 18446744073709551616.0) return std::numeric_limits<uint64_t>::max();
        return static_cast<uint64_t>(rounded);
    }
    if (!isUnsigned) {
        if (rounded >= 2147483648.0) return static_cast<uint32_t>(std::numeric_limits<int32_t>::max());
        if (rounded <= -2147483648.0) return static_cast<uint32_t>(std::numeric_limits<int32_t>::min());
        return static_cast<uint32_t>(static_cast<int32_t>(rounded));
    }
    if (rounded <= 0.0) return 0ULL;
    if (rounded >= 4294967296.0) return 0xFFFFFFFFULL;
    return static_cast<uint32_t>(rounded);
}

double fpMulX(double a, double b) {
    if ((a == 0.0 && std::isinf(b)) || (std::isinf(a) && b == 0.0)) {
        return (std::signbit(a) != std::signbit(b)) ? -2.0 : 2.0;
    }
    return a * b;
}

uint64_t fpRecipX(uint64_t raw, bool isDouble) {
    if (isDouble) {
        const uint64_t sign = raw & (1ULL << 63);
        const uint64_t exp = (raw >> 52) & 0x7FFULL;
        const uint64_t frac = raw & ((1ULL << 52) - 1ULL);
        if (exp == 0x7FFULL) return (frac != 0ULL) ? (raw | (1ULL << 51)) : sign;
        if (exp == 0ULL) return sign | (2045ULL << 52);
        return (exp >= 2045ULL) ? sign : (sign | ((2045ULL - exp) << 52));
    }
    const uint32_t u = static_cast<uint32_t>(raw);
    const uint32_t sign = u & (1U << 31);
    const uint32_t exp = (u >> 23) & 0xFFU;
    const uint32_t frac = u & ((1U << 23) - 1U);
    if (exp == 0xFFU) return (frac != 0U) ? (u | (1U << 22)) : sign;
    if (exp == 0U) return sign | (253U << 23);
    return (exp >= 253U) ? sign : (sign | ((253U - exp) << 23));
}

uint64_t expandAdvSimdModImm64(uint32_t op, uint32_t cmode, uint32_t abcdefgh) {
    const uint64_t imm = abcdefgh & 0xFFULL;
    const uint32_t sel = (cmode >> 1) & 0x7U;
    uint64_t lane32 = 0;
    if (sel <= 3U) {
        lane32 = imm << (sel * 8U);
        if (op != 0U && ((cmode & 1U) == 0U)) {
            lane32 = (~lane32) & 0xFFFFFFFFULL;
        }
        return (lane32 << 32) | lane32;
    }
    if (sel == 4U || sel == 5U) {
        const uint64_t lane16 = imm << ((sel == 5U) ? 8U : 0U);
        const uint64_t mask16 = (op != 0U && ((cmode & 1U) == 0U)) ? (~lane16 & 0xFFFFULL) : lane16;
        return mask16 | (mask16 << 16) | (mask16 << 32) | (mask16 << 48);
    }
    if (cmode == 12U || cmode == 13U) {
        const uint64_t ones = (cmode == 12U) ? 0xFFULL : 0xFFFFULL;
        const uint32_t sh = (cmode == 12U) ? 8U : 16U;
        lane32 = (imm << sh) | ones;
        if (op != 0U) lane32 = (~lane32) & 0xFFFFFFFFULL;
        return (lane32 << 32) | lane32;
    }
    if (cmode == 14U) {
        if (op == 0U) {
            uint64_t out = 0;
            for (int i = 0; i < 8; ++i) out |= (imm << (i * 8));
            return out;
        }
        uint64_t out = 0;
        for (int b = 0; b < 8; ++b) {
            if ((imm >> b) & 1ULL) out |= (0xFFULL << (b * 8));
        }
        return out;
    }
    // cmode == 15: FMOV vector imm
    const uint64_t fpBits = decodeFpImm64(static_cast<uint32_t>(imm), op != 0U);
    return (op != 0U) ? fpBits : ((fpBits << 32) | fpBits);
}

uint64_t applyShift64(uint64_t v, uint32_t shiftType, uint32_t amount, bool is64) {
    if (!is64) v &= 0xFFFFFFFFULL;
    const uint32_t maxW = is64 ? 64U : 32U;
    amount %= maxW;
    if (amount == 0) return v;
    switch (shiftType & 0x3U) {
        case 0: // LSL
            return is64 ? (v << amount) : ((v << amount) & 0xFFFFFFFFULL);
        case 1: // LSR
            return v >> amount;
        case 2: // ASR
            if (is64) {
                return static_cast<uint64_t>(static_cast<int64_t>(v) >> amount);
            }
            return static_cast<uint64_t>(static_cast<int32_t>(v) >> amount) & 0xFFFFFFFFULL;
        default: // ROR
            return is64 ? ((v >> amount) | (v << (64U - amount)))
                        : (((v >> amount) | (v << (32U - amount))) & 0xFFFFFFFFULL);
    }
}

uint64_t extendValue(uint64_t v, uint32_t option, uint32_t shiftAmt, bool is64) {
    uint64_t ext = 0;
    switch (option & 0x7U) {
        case 0: ext = v & 0xFFULL; break;                                               // UXTB
        case 1: ext = v & 0xFFFFULL; break;                                             // UXTH
        case 2: ext = v & 0xFFFFFFFFULL; break;                                         // UXTW
        case 3: ext = v; break;                                                         // UXTX
        case 4: ext = static_cast<uint64_t>(static_cast<int8_t>(v & 0xFFULL)); break;   // SXTB
        case 5: ext = static_cast<uint64_t>(static_cast<int16_t>(v & 0xFFFFULL)); break;// SXTH
        case 6: ext = static_cast<uint64_t>(static_cast<int32_t>(v & 0xFFFFFFFFULL)); break; // SXTW
        default: ext = v; break;                                                        // SXTX
    }
    ext = (shiftAmt > 0 && shiftAmt <= 4) ? (ext << shiftAmt) : ext;
    return is64 ? ext : (ext & 0xFFFFFFFFULL);
}

uint32_t computeNzcvLogic(uint64_t res, bool is64) {
    uint32_t flags = 0;
    if (!is64) res &= 0xFFFFFFFFULL;
    if (res == 0) flags |= (1U << 30);
    if ((is64 ? (res >> 63) : (res >> 31)) & 1U) flags |= (1U << 31);
    return flags;
}

uint32_t computeNzcvAdd(uint64_t a, uint64_t b, uint64_t res, bool is64) {
    if (!is64) {
        a &= 0xFFFFFFFFULL;
        b &= 0xFFFFFFFFULL;
        res &= 0xFFFFFFFFULL;
    }
    uint32_t flags = computeNzcvLogic(res, is64);
    const bool carry = is64 ? (res < a) : (static_cast<uint32_t>(res) < static_cast<uint32_t>(a));
    if (carry) flags |= (1U << 29);
    const uint32_t signShift = is64 ? 63U : 31U;
    const bool overflow = (((~(a ^ b) & (a ^ res)) >> signShift) & 1ULL) != 0ULL;
    if (overflow) flags |= (1U << 28);
    return flags;
}

uint32_t computeNzcvSub(uint64_t a, uint64_t b, uint64_t res, bool is64) {
    if (!is64) {
        a &= 0xFFFFFFFFULL;
        b &= 0xFFFFFFFFULL;
        res &= 0xFFFFFFFFULL;
    }
    uint32_t flags = computeNzcvLogic(res, is64);
    const bool notBorrow = is64 ? (a >= b) : (static_cast<uint32_t>(a) >= static_cast<uint32_t>(b));
    if (notBorrow) flags |= (1U << 29);
    const uint32_t signShift = is64 ? 63U : 31U;
    const bool overflow = ((((a ^ b) & (a ^ res)) >> signShift) & 1ULL) != 0ULL;
    if (overflow) flags |= (1U << 28);
    return flags;
}

bool checkCondition(uint32_t cond, uint32_t nzcv) {
    const bool N = (nzcv >> 31) & 1U;
    const bool Z = (nzcv >> 30) & 1U;
    const bool C = (nzcv >> 29) & 1U;
    const bool V = (nzcv >> 28) & 1U;
    bool res = false;
    switch (cond & 0xEU) {
        case 0x0: res = Z; break;                  // EQ / NE
        case 0x2: res = C; break;                  // CS / CC
        case 0x4: res = N; break;                  // MI / PL
        case 0x6: res = V; break;                  // VS / VC
        case 0x8: res = C && !Z; break;            // HI / LS
        case 0xA: res = (N == V); break;           // GE / LT
        case 0xC: res = !Z && (N == V); break;     // GT / LE
        default:  res = true; break;               // AL / NV
    }
    return (cond & 1U) ? !res : res;
}

uint64_t rorN(uint64_t val, uint32_t shift, uint32_t width) {
    const uint64_t mask = (width == 64U) ? ~0ULL : ((1ULL << width) - 1ULL);
    val &= mask;
    shift %= width;
    if (shift == 0) return val;
    return ((val >> shift) | (val << (width - shift))) & mask;
}

// ARMv8 DecodeBitMasks helper for Bitwise Immediate & Bitfield instructions
bool decodeBitMasks(uint32_t nBit, uint32_t imms, uint32_t immr, bool is64,
                    uint64_t& outWmask, uint64_t& outTmask) {
    const uint32_t encoded = (nBit << 6) | (~imms & 0x3FU);
    if (encoded == 0) return false;
    int len = 0;
    for (int i = 6; i >= 0; --i) {
        if ((encoded >> i) & 1U) {
            len = i;
            break;
        }
    }
    if (len < 1) return false;
    const uint32_t esize = 1U << len;
    if (!is64 && esize > 32U) return false;
    const uint32_t levels = esize - 1U;
    const uint32_t s = imms & levels;
    const uint32_t r = immr & levels;
    if (s == levels) return false;

    const uint32_t diff = (s - r) & levels;
    const uint64_t welem = (s + 1U >= 64U) ? ~0ULL : ((1ULL << (s + 1U)) - 1ULL);
    const uint64_t telem = (diff + 1U >= 64U) ? ~0ULL : ((1ULL << (diff + 1U)) - 1ULL);

    const uint64_t wRot = rorN(welem, r, esize);
    uint64_t wOut = 0;
    uint64_t tOut = 0;
    const uint32_t totalBits = is64 ? 64U : 32U;
    for (uint32_t pos = 0; pos < totalBits; pos += esize) {
        wOut |= (wRot << pos);
        tOut |= (telem << pos);
    }
    outWmask = wOut;
    outTmask = tOut;
    return true;
}

uint32_t crc32UpdateWord(uint32_t crc, uint64_t data, uint8_t bytes, bool castagnoli) {
    const uint32_t poly = castagnoli ? 0x82F63B78U : 0xEDB88320U;
    for (uint8_t i = 0; i < bytes; ++i) {
        crc ^= static_cast<uint32_t>((data >> (i * 8U)) & 0xFFU);
        for (int bit = 0; bit < 8; ++bit) {
            crc = (crc & 1U) ? ((crc >> 1) ^ poly) : (crc >> 1);
        }
    }
    return crc;
}

inline uint32_t rotl32(uint32_t v, uint32_t n) {
    n &= 31U;
    return (n == 0U) ? v : ((v << n) | (v >> (32U - n)));
}

inline uint32_t rotr32(uint32_t v, uint32_t n) {
    n &= 31U;
    return (n == 0U) ? v : ((v >> n) | (v << (32U - n)));
}

inline uint8_t aesXtime(uint8_t x) {
    return static_cast<uint8_t>((x << 1) ^ ((x & 0x80U) ? 0x1BU : 0U));
}

inline uint8_t aesGfMul(uint8_t a, uint8_t b) {
    uint8_t p = 0U;
    for (int i = 0; i < 8; ++i) {
        if ((b & 1U) != 0U) p ^= a;
        a = aesXtime(a);
        b >>= 1U;
    }
    return p;
}

constexpr uint8_t kAesSbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
};

constexpr uint8_t kAesInvSbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
};

constexpr uint8_t kAesShiftRows[16] = {
    0, 5, 10, 15,  4, 9, 14, 3,  8, 13, 2, 7,  12, 1, 6, 11
};

constexpr uint8_t kAesInvShiftRows[16] = {
    0, 13, 10, 7,  4, 1, 14, 11,  8, 5, 2, 15,  12, 9, 6, 3
};

} // namespace

D10ApMachine::~D10ApMachine() {
    stop();
}

bool D10ApMachine::start(const VmBootConfig& cfg) {
    stop();

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        config_ = cfg;
        lastError_.clear();
        haltReason_.clear();
        unhandledOpcode_ = 0;
        unhandledOpcodePc_ = 0;
        fatalHaltTriggered_.store(false);
        traceDumpRequested_.store(false);
        traceDumped_.store(false);
        uartLineBuf_.clear();
        uartLinesCount_ = 0;
        uartRegs_.fill(0U);
        insnCount_.store(0);
        gpuFramesPresented_.store(0);
        guestFbWrites_.store(0);
        springBoardReady_.store(false);
        guestOwnsFramebuffer_.store(false);
        displayAsleep_.store(false);
        guestVolumePercent_.store(65U);
        reduceShaderLoad_.store(cfg.reduceShaderLoad);
        unmappedMmioLogCount_.store(0U);
        gpioMmioLogCount_.store(0U);
        lastTouchLogMs_ = 0;
        restoredUptimeOffsetMs_ = 0;
        aic_ = AicState{};
        aicHasPending_.store(false, std::memory_order_relaxed);
        nvmeRegs_ = NvmeMmioRegs{};
        slirpNicRegs_ = SlirpNicMmioRegs{};
        vcpu0Snapshot_ = Arm64VcpuState{};
        bootStartSteadyMs_ = steadyNowMs();
        fbOffset_.store(0x50000000ULL, std::memory_order_release);
        fbStrideBytes_.store(kGuestFbWidth * 4U, std::memory_order_release);
    }

    DualLogger::instance().initialize(cfg.sandboxRoot + "/logs");
    sandbox_init(cfg.sandboxRoot.c_str());

    // Strict 1.5 GiB guest RAM cap via anonymous lazy mmap
    guestRamSize_ = static_cast<size_t>(kVmMaxGuestRamBytes);
    void* mapped = mmap(nullptr, guestRamSize_, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        lastError_ = "Không thể cấp phát vùng nhớ 1.5GB cho Guest RAM";
        haltReason_ = lastError_;
        guestRam_ = nullptr;
        guestRamSize_ = 0;
        return false;
    }
    guestRam_ = static_cast<uint8_t*>(mapped);
    dirtyBlocks_.assign(guestRamSize_ / kSnapshotBlockSize, 0U);

    // Load real XNU ARM64 Mach-O kernelcache (NO dummy/fake fallback!)
    LoadedXnuImage stagedKernel = loadXnuKernelIntoGuestRam(
        cfg.sandboxRoot,
        guestRam_,
        guestRamSize_,
        kGuestDramBase,
        cfg.verboseBoot,
        cfg.safeMode);

    if (!stagedKernel.ok) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        loadedKernel_ = std::move(stagedKernel);
        lastError_ = loadedKernel_.errorMessage;
        haltReason_ = loadedKernel_.errorMessage;
        munmap(guestRam_, guestRamSize_);
        guestRam_ = nullptr;
        guestRamSize_ = 0;
        dirtyBlocks_.clear();
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        loadedKernel_ = std::move(stagedKernel);
        if (loadedKernel_.kernelPhysBase >= kGuestDramBase) {
            const uint64_t kOff = loadedKernel_.kernelPhysBase - kGuestDramBase;
            const size_t kSpan = loadedKernel_.topOfKernelPhys > loadedKernel_.kernelPhysBase
                ? static_cast<size_t>(loadedKernel_.topOfKernelPhys - loadedKernel_.kernelPhysBase)
                : 0x20000U;
            markRamDirty(kOff, kSpan);
        }
        if (loadedKernel_.bootArgsPhys >= kGuestDramBase) {
            markRamDirty(loadedKernel_.bootArgsPhys - kGuestDramBase, 0x4000U);
        }
        wdtRegs_.regs.fill(0U);
        wdtRegs_.initializedLogged = false;
        wdtRegs_.basePhys = (loadedKernel_.hasWdtNode && loadedKernel_.wdtRegPhys != 0ULL)
            ? loadedKernel_.wdtRegPhys
            : kD10ApWdtBase;
        wdtRegs_.sizeBytes = (loadedKernel_.hasWdtNode && loadedKernel_.wdtRegSize > 0ULL)
            ? std::max<uint64_t>(loadedKernel_.wdtRegSize, 0x4000ULL)
            : kD10ApWdtSize;
        aicRegs_.basePhys = (loadedKernel_.hasAicNode && loadedKernel_.aicRegPhys != 0ULL)
            ? loadedKernel_.aicRegPhys
            : kD10ApAicBase;
        aicRegs_.sizeBytes = (loadedKernel_.hasAicNode && loadedKernel_.aicRegSize > 0ULL)
            ? std::max<uint64_t>(loadedKernel_.aicRegSize, kD10ApAicSize)
            : kD10ApAicSize;
        aic_.numExtInts = (loadedKernel_.hasAicNode && loadedKernel_.aicIpidMaskLenAfter >= 4U)
            ? std::min<uint32_t>(512U, (loadedKernel_.aicIpidMaskLenAfter / 4U) * 32U)
            : 256U;
    }

    openStorageBackingFiles();
    initHardwareFromDt();

    // Ensure Setup Wizard bypass plist is seeded
    std::string buddyHostPath;
    if (resolveHostPathInSandbox("rootfs/var/mobile/Library/Preferences/com.apple.purplebuddy.plist",
                                 buddyHostPath)) {
        std::error_code ec;
        const fs::path buddyPath(buddyHostPath);
        if (!fs::exists(buddyPath, ec)) {
            fs::create_directories(buddyPath.parent_path(), ec);
            std::ofstream plistOut(buddyPath, std::ios::binary | std::ios::trunc);
            if (plistOut.is_open()) {
                plistOut << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                         << "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
                         << "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                         << "<plist version=\"1.0\"><dict>\n"
                         << "<key>SetupDone</key><true/>\n"
                         << "<key>SetupFinishedAllSteps</key><true/>\n"
                         << "<key>ForceNoBuddy</key><true/>\n"
                         << "<key>SetupVersion</key><integer>11</integer>\n"
                         << "</dict></plist>\n";
            }
        }
    }

    paravirtStubs_.reset(cfg.dummyStubsEnabled, cfg.hostWifiSlirp);
    if (loadedKernel_.hasPmgrNode && loadedKernel_.pmgrRegPhys != 0ULL) {
        paravirtStubs_.setPmgrRegion(loadedKernel_.pmgrRegPhys, loadedKernel_.pmgrRegSize);
    }
    slirp_.reset();
    slirp_.setEnabled(cfg.hostWifiSlirp);

    startWatchdogMonitor(false);

    const auto stubSummary = paravirtStubs_.summary();
    const uint64_t cpu0Mpidr = 0x80000000ULL | (loadedKernel_.bootCpuReg & 0x00FFFFFFULL);
    DualLogger::instance().log(
        LogStream::UartKernel,
        "D10AP MTTCG started (NO FAKE FB) | Format=" + loadedKernel_.sourceFormat +
        " | EntryPA=0x" + [&]() {
            char b[32];
            std::snprintf(b, sizeof(b), "%llx",
                          static_cast<unsigned long long>(loadedKernel_.entryPcPhys));
            return std::string(b);
        }() +
        " | MPIDR0=0x" + [&]() {
            char b[32];
            std::snprintf(b, sizeof(b), "%llx",
                          static_cast<unsigned long long>(cpu0Mpidr));
            return std::string(b);
        }() +
        " | Slirp=" + (cfg.hostWifiSlirp ? "10.0.2.15" : "OFF") +
        " | SymbioticStubs=" + std::to_string(stubSummary.stubbedServiceCount));

    // Guest framebuffer @ 0x850000000 begins pure #000000 black (unwritten).
    // Only real guest ARM64 stores into 0x850000000 may populate pixels.

    const uint32_t threads = std::clamp(cfg.vcpuCount, 1U, 4U);
    activeVcpuCount_.store(threads);
    unhaltedVcpuCount_.store(0U, std::memory_order_release);
    globalExclPaGranule_.store(~0ULL, std::memory_order_release);
    globalExclOwnerCpu_.store(0U, std::memory_order_release);
    running_.store(true);
    vcpuWorkers_.reserve(threads);
    for (uint32_t i = 0; i < threads; ++i) {
        vcpuWorkers_.emplace_back(&D10ApMachine::runCpuLoop, this, i);
    }
    netWorker_ = std::thread(&D10ApMachine::runNetworkPollLoop, this);
    return true;
}

void D10ApMachine::stop() {
    running_.store(false);
    for (auto& t : vcpuWorkers_) {
        if (t.joinable()) t.join();
    }
    vcpuWorkers_.clear();
    activeVcpuCount_.store(0);
    if (netWorker_.joinable()) {
        netWorker_.join();
    }
    watchdog_.stop();

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (!uartLineBuf_.empty()) {
            flushUartChar('\n');
        }
        if (rootfsFd_ >= 0) {
            ::close(rootfsFd_);
            rootfsFd_ = -1;
        }
        rootfsBytes_ = 0;
        slirpNicRegs_.stagedRxFrame.clear();
    }
    {
        std::lock_guard<std::mutex> ioLock(ioMutex_);
        cowBlocks_.clear();
        apcieState_ = ApcieState{};
        dartDevices_.clear();
        disp0State_ = Disp0State{};
        tempSensors_.clear();
    }
    DualLogger::instance().flush();

    slirp_.reset();
    virtualDiskCache_.clear();
    dirtyBlocks_.clear();
    guestOwnsFramebuffer_.store(false);
    guestFbWrites_.store(0);
    springBoardReady_.store(false);
    displayAsleep_.store(false);
    {
        std::lock_guard<std::mutex> fbLock(fbMutex_);
        if (guestRam_ != nullptr && guestRamSize_ > 0) {
            munmap(guestRam_, guestRamSize_);
            guestRam_ = nullptr;
            guestRamSize_ = 0;
        }
    }
}

void D10ApMachine::markRamDirty(uint64_t offsetBytes, size_t lenBytes) {
    if (dirtyBlocks_.empty() || lenBytes == 0 || offsetBytes >= guestRamSize_) return;
    const uint64_t endByte = std::min<uint64_t>(guestRamSize_, offsetBytes + lenBytes);
    const size_t firstBlk = static_cast<size_t>(offsetBytes / kSnapshotBlockSize);
    const size_t lastBlk = static_cast<size_t>((endByte - 1ULL) / kSnapshotBlockSize);
    for (size_t b = firstBlk; b <= lastBlk && b < dirtyBlocks_.size(); ++b) {
        dirtyBlocks_[b] = 1U;
    }
}

void D10ApMachine::sendVirtualKey(const std::string& keyName) {
    std::string detail = keyName;
    if (keyName == "POWER_LOCK" || keyName == "POWER_OFF" || keyName == "POWER_ON") {
        const bool nextAsleep = (keyName == "POWER_OFF")
            ? true
            : (keyName == "POWER_ON") ? false : !displayAsleep_.load();
        displayAsleep_.store(nextAsleep);
        detail += nextAsleep ? " -> Display SLEEP (Blackout)" : " -> Display WAKE";
    } else if (keyName == "VOLUME_UP") {
        const uint32_t cur = guestVolumePercent_.load();
        const uint32_t next = std::min<uint32_t>(100U, cur + 10U);
        guestVolumePercent_.store(next);
        detail += " -> " + std::to_string(next) + "%";
    } else if (keyName == "VOLUME_DOWN") {
        const uint32_t cur = guestVolumePercent_.load();
        const uint32_t next = (cur >= 10U) ? (cur - 10U) : 0U;
        guestVolumePercent_.store(next);
        detail += " -> " + std::to_string(next) + "%";
    }
    const std::string line = "[D10AP_GPIO] Hardware/Virtual key: " + detail;
    DualLogger::instance().log(LogStream::UartKernel, line);
    watchdog_.onUartLine(line);
    const bool isPmuKey = (keyName == "POWER_LOCK" || keyName == "POWER_OFF" ||
                           keyName == "POWER_ON" || keyName == "VOLUME_UP" ||
                           keyName == "VOLUME_DOWN");
    raiseAicIrq(isPmuKey ? 25U : 24U);
}

void D10ApMachine::sendTextInput(const std::string& utf8Text) {
    if (utf8Text.empty()) return;
    const std::string clipped = utf8Text.substr(0, 512);
    const std::string line = "[IOHID_KEYBD] Inject text (" + std::to_string(clipped.size()) + "B): " + clipped;
    DualLogger::instance().log(LogStream::UartKernel, line);
    watchdog_.onUartLine(line);
    raiseAicIrq(41U);
}

bool D10ApMachine::syncClipboardFromAndroid(const std::string& utf8Text) {
    const std::string clipped = utf8Text.substr(0, 65536);
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        guestClipboardCache_ = clipped;
    }
    std::string clipHostPath;
    if (resolveHostPathInSandbox("clipboard/pasteboard.txt", clipHostPath)) {
        std::error_code ec;
        fs::create_directories(fs::path(clipHostPath).parent_path(), ec);
        std::ofstream out(clipHostPath, std::ios::binary | std::ios::trunc);
        if (out.is_open()) {
            out.write(clipped.data(), static_cast<std::streamsize>(clipped.size()));
        }
    }
    raiseAicIrq(44U);
    DualLogger::instance().log(
        LogStream::UartKernel,
        "[Clipboard] Android -> iOS UIPasteboard (" + std::to_string(clipped.size()) + " bytes)");
    return true;
}

std::string D10ApMachine::readGuestClipboard() {
    std::string clipHostPath;
    if (resolveHostPathInSandbox("clipboard/pasteboard.txt", clipHostPath)) {
        std::ifstream in(clipHostPath, std::ios::binary);
        if (in.is_open()) {
            std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
            if (!content.empty()) {
                DualLogger::instance().log(
                    LogStream::UartKernel,
                    "[Clipboard] iOS UIPasteboard -> Android (" + std::to_string(content.size()) + " bytes)");
                return content;
            }
        }
    }
    std::lock_guard<std::mutex> lock(stateMutex_);
    if (guestClipboardCache_.empty()) {
        guestClipboardCache_ = "iOS 11.4.1 D10AP (10.0.2.15) - UIPasteboard ready";
    }
    DualLogger::instance().log(
        LogStream::UartKernel,
        "[Clipboard] iOS UIPasteboard -> Android (" + std::to_string(guestClipboardCache_.size()) + " bytes)");
    return guestClipboardCache_;
}

bool D10ApMachine::runSlirpProbe(std::string& outSummary) {
    return slirp_.runNatLoopbackProbe(outSummary);
}

namespace {
constexpr uint32_t kSnapshotMagic = 0x534E5031U; // "SNP1"
constexpr uint32_t kSnapshotVersion = 3U;

struct SnapshotFileHeader {
    uint32_t magic = kSnapshotMagic;
    uint32_t version = kSnapshotVersion;
    uint64_t ramSizeBytes = 0;
    uint64_t fbOffset = 0;
    uint64_t insnCount = 0;
    uint64_t uartLinesCount = 0;
    uint64_t uptimeMs = 0;
    uint64_t entryPcPhys = 0;
    uint64_t bootArgsPhys = 0;
    uint64_t kernelVirtBase = 0;
    uint64_t kernelPhysBase = 0;
    uint32_t springBoardReady = 0;
    uint32_t reduceShaderLoad = 1;
    uint32_t verboseBoot = 0;
    uint32_t blockCount = 0;
    uint32_t guestOwnsFramebuffer = 0;
    uint64_t guestFbWrites = 0;
    uint64_t cpuX[31]{};
    uint64_t cpuSp = 0;
    uint64_t cpuPc = 0;
    uint32_t cpuNzcv = 0;
    uint32_t cpuHalted = 0;
    uint64_t cpuTtbr0 = 0;
    uint64_t cpuTtbr1 = 0;
    uint64_t cpuTcr = 0;
    uint64_t cpuMair = 0;
    uint64_t cpuSctlr = 0;
    uint64_t cpuVbar = 0;
    uint32_t aicPending[8]{};
    uint32_t aicMask[8]{};
    char sourceFormat[48]{};
};

bool isBlockNonZero(const uint8_t* ptr, size_t len) {
    const auto* words = reinterpret_cast<const uint64_t*>(ptr);
    const size_t n = len / sizeof(uint64_t);
    for (size_t i = 0; i < n; ++i) {
        if (words[i] != 0ULL) return true;
    }
    return false;
}
} // namespace

SnapshotResult D10ApMachine::saveSnapshot(const std::string& snapshotPath) {
    SnapshotResult res;
    const uint64_t t0 = steadyNowMs();

    if (!running_.load() || guestRam_ == nullptr || guestRamSize_ == 0) {
        res.messageVi = "VM chưa chạy — hãy Khởi Động Nhân XNU trước khi lưu snapshot.vm";
        return res;
    }

    const uint64_t activeFbOff = fbOffset_.load(std::memory_order_acquire);
    const uint32_t activeStride = std::max<uint32_t>(
        kGuestFbWidth * 4U, fbStrideBytes_.load(std::memory_order_acquire));
    const size_t fbBytes = static_cast<size_t>(activeStride) * static_cast<size_t>(kGuestFbHeight);
    if (guestOwnsFramebuffer_.load()) {
        markRamDirty(activeFbOff, fbBytes);
    }

    std::vector<uint32_t> activeIndices;
    activeIndices.reserve(1024);
    for (size_t i = 0; i < dirtyBlocks_.size(); ++i) {
        if (dirtyBlocks_[i] != 0U) {
            const uint8_t* blkPtr = guestRam_ + i * kSnapshotBlockSize;
            if (isBlockNonZero(blkPtr, kSnapshotBlockSize)) {
                activeIndices.push_back(static_cast<uint32_t>(i));
            }
        }
    }

    SnapshotFileHeader hdr{};
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        hdr.ramSizeBytes = guestRamSize_;
        hdr.fbOffset = activeFbOff;
        hdr.insnCount = insnCount_.load();
        hdr.uartLinesCount = uartLinesCount_;
        hdr.uptimeMs = restoredUptimeOffsetMs_ + (bootStartSteadyMs_ > 0 ? (t0 - bootStartSteadyMs_) : 0ULL);
        hdr.entryPcPhys = loadedKernel_.entryPcPhys;
        hdr.bootArgsPhys = loadedKernel_.bootArgsPhys;
        hdr.kernelVirtBase = loadedKernel_.kernelVirtBase;
        hdr.kernelPhysBase = loadedKernel_.kernelPhysBase;
        hdr.springBoardReady = springBoardReady_.load() ? 1U : 0U;
        hdr.guestOwnsFramebuffer = guestOwnsFramebuffer_.load() ? 1U : 0U;
        hdr.guestFbWrites = guestFbWrites_.load();
        hdr.reduceShaderLoad = reduceShaderLoad_.load() ? 1U : 0U;
        hdr.verboseBoot = config_.verboseBoot ? 1U : 0U;
        hdr.blockCount = static_cast<uint32_t>(activeIndices.size());
        std::memcpy(hdr.cpuX, vcpu0Snapshot_.x.data(), sizeof(hdr.cpuX));
        hdr.cpuSp = vcpu0Snapshot_.sp;
        hdr.cpuPc = vcpu0Snapshot_.pc;
        hdr.cpuNzcv = vcpu0Snapshot_.nzcv;
        hdr.cpuHalted = vcpu0Snapshot_.halted ? 1U : 0U;
        hdr.cpuTtbr0 = vcpu0Snapshot_.ttbr0El1;
        hdr.cpuTtbr1 = vcpu0Snapshot_.ttbr1El1;
        hdr.cpuTcr = vcpu0Snapshot_.tcrEl1;
        hdr.cpuMair = vcpu0Snapshot_.mairEl1;
        hdr.cpuSctlr = vcpu0Snapshot_.sctlrEl1;
        hdr.cpuVbar = vcpu0Snapshot_.vbarEl1;
        std::memcpy(hdr.aicPending, aic_.irqPending.data(), sizeof(hdr.aicPending));
        std::memcpy(hdr.aicMask, aic_.irqMask.data(), sizeof(hdr.aicMask));
        std::snprintf(hdr.sourceFormat, sizeof(hdr.sourceFormat), "%s", loadedKernel_.sourceFormat.c_str());
    }

    std::error_code ec;
    fs::create_directories(fs::path(snapshotPath).parent_path(), ec);
    const std::string tmpPath = snapshotPath + ".tmp";
    {
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            res.messageVi = "Không thể ghi tệp snapshot.vm vào Sandbox";
            return res;
        }
        out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
        std::lock_guard<std::mutex> fbLock(fbMutex_);
        for (uint32_t blkIdx : activeIndices) {
            out.write(reinterpret_cast<const char*>(&blkIdx), sizeof(blkIdx));
            const uint8_t* blkPtr = guestRam_ + static_cast<size_t>(blkIdx) * kSnapshotBlockSize;
            out.write(reinterpret_cast<const char*>(blkPtr), kSnapshotBlockSize);
        }
        out.flush();
        if (!out.good()) {
            out.close();
            fs::remove(tmpPath, ec);
            res.messageVi = "Lỗi ghi luồng nhị phân snapshot.vm";
            return res;
        }
    }

    fs::rename(tmpPath, snapshotPath, ec);
    if (ec) {
        fs::remove(tmpPath, ec);
        res.messageVi = "Không thể chốt tệp snapshot.vm: " + ec.message();
        return res;
    }

    res.ok = true;
    res.dirtyBlocks = hdr.blockCount;
    res.fileBytes = sizeof(hdr) + static_cast<uint64_t>(hdr.blockCount) * (sizeof(uint32_t) + kSnapshotBlockSize);
    res.elapsedMs = steadyNowMs() - t0;
    res.messageVi = "Đã đóng băng Snapshot (" + std::to_string(res.fileBytes / (1024ULL * 1024ULL)) +
                    " MiB · " + std::to_string(res.elapsedMs) + " ms)";
    DualLogger::instance().log(LogStream::UartKernel, "[Snapshot] " + res.messageVi);
    return res;
}

SnapshotResult D10ApMachine::loadSnapshot(const std::string& snapshotPath, const VmBootConfig& cfg) {
    SnapshotResult res;
    const uint64_t t0 = steadyNowMs();

    std::ifstream in(snapshotPath, std::ios::binary);
    if (!in.is_open()) {
        res.messageVi = "Chưa có tệp snapshot.vm trong Sandbox";
        return res;
    }

    SnapshotFileHeader hdr{};
    in.read(reinterpret_cast<char*>(&hdr), sizeof(hdr));
    if (!in.good() || hdr.magic != kSnapshotMagic ||
        hdr.version != kSnapshotVersion ||
        hdr.ramSizeBytes != kVmMaxGuestRamBytes ||
        hdr.blockCount > (kVmMaxGuestRamBytes / kSnapshotBlockSize)) {
        res.messageVi = "Tệp snapshot.vm cũ hoặc không tương thích phiên bản D10AP hiện tại";
        return res;
    }

    stop();

    DualLogger::instance().initialize(cfg.sandboxRoot + "/logs");
    sandbox_init(cfg.sandboxRoot.c_str());

    guestRamSize_ = 0;
    const size_t targetRamSize = static_cast<size_t>(kVmMaxGuestRamBytes);
    void* mapped = mmap(nullptr, targetRamSize, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) {
        res.messageVi = "Không thể cấp phát lại vùng RAM 1.5GB khi khôi phục";
        return res;
    }
    uint8_t* stagedRam = static_cast<uint8_t*>(mapped);
    std::vector<uint8_t> stagedDirty(targetRamSize / kSnapshotBlockSize, 0U);

    uint64_t bytesRead = sizeof(hdr);
    for (uint32_t i = 0; i < hdr.blockCount; ++i) {
        uint32_t blkIdx = 0;
        in.read(reinterpret_cast<char*>(&blkIdx), sizeof(blkIdx));
        if (!in.good() || blkIdx >= stagedDirty.size()) {
            munmap(stagedRam, targetRamSize);
            res.messageVi = "Dữ liệu khối nhớ snapshot.vm vượt giới hạn 1.5GB";
            return res;
        }
        uint8_t* blkPtr = stagedRam + static_cast<size_t>(blkIdx) * kSnapshotBlockSize;
        in.read(reinterpret_cast<char*>(blkPtr), kSnapshotBlockSize);
        if (!in.good()) {
            munmap(stagedRam, targetRamSize);
            res.messageVi = "Tệp snapshot.vm bị cắt cụt giữa chừng";
            return res;
        }
        stagedDirty[blkIdx] = 1U;
        bytesRead += sizeof(blkIdx) + kSnapshotBlockSize;
    }

    {
        std::lock_guard<std::mutex> fbLock(fbMutex_);
        guestRam_ = stagedRam;
        guestRamSize_ = targetRamSize;
        dirtyBlocks_ = std::move(stagedDirty);
    }

    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        config_ = cfg;
        lastError_.clear();
        haltReason_.clear();
        unhandledOpcode_ = 0;
        unhandledOpcodePc_ = 0;
        fatalHaltTriggered_.store(false);
        traceDumpRequested_.store(false);
        traceDumped_.store(false);
        uartLineBuf_.clear();
        uartLinesCount_ = hdr.uartLinesCount;
        uartRegs_.fill(0U);
        insnCount_.store(hdr.insnCount);
        gpuFramesPresented_.store(0);
        fbOffset_.store(hdr.fbOffset, std::memory_order_release);
        fbStrideBytes_.store(kGuestFbWidth * 4U, std::memory_order_release);
        springBoardReady_.store(hdr.springBoardReady != 0U);
        guestOwnsFramebuffer_.store(hdr.guestOwnsFramebuffer != 0U);
        guestFbWrites_.store(hdr.guestFbWrites);
        reduceShaderLoad_.store(cfg.reduceShaderLoad);
        restoredUptimeOffsetMs_ = hdr.uptimeMs;
        bootStartSteadyMs_ = steadyNowMs();

        loadedKernel_.ok = true;
        loadedKernel_.sourceFormat = std::string(hdr.sourceFormat) + "+snap";
        loadedKernel_.entryPcPhys = hdr.entryPcPhys;
        loadedKernel_.bootArgsPhys = hdr.bootArgsPhys;
        loadedKernel_.kernelVirtBase = hdr.kernelVirtBase;
        loadedKernel_.kernelPhysBase = hdr.kernelPhysBase;

        std::memcpy(vcpu0Snapshot_.x.data(), hdr.cpuX, sizeof(hdr.cpuX));
        vcpu0Snapshot_.sp = hdr.cpuSp;
        vcpu0Snapshot_.pc = hdr.cpuPc;
        vcpu0Snapshot_.nzcv = hdr.cpuNzcv;
        vcpu0Snapshot_.halted = (hdr.cpuHalted != 0U);
        vcpu0Snapshot_.ttbr0El1 = hdr.cpuTtbr0;
        vcpu0Snapshot_.ttbr1El1 = hdr.cpuTtbr1;
        vcpu0Snapshot_.tcrEl1 = hdr.cpuTcr;
        vcpu0Snapshot_.mairEl1 = hdr.cpuMair;
        vcpu0Snapshot_.sctlrEl1 = hdr.cpuSctlr;
        vcpu0Snapshot_.vbarEl1 = hdr.cpuVbar;
        aic_.irqPending.fill(0U);
        aic_.irqMask.fill(0xFFFFFFFFU);
        std::memcpy(aic_.irqPending.data(), hdr.aicPending, sizeof(hdr.aicPending));
        std::memcpy(aic_.irqMask.data(), hdr.aicMask, sizeof(hdr.aicMask));
        aic_.targetCpu.fill(1U);
        aic_.numExtInts = 256U;
        aicHasPending_.store(recomputeAicPendingLocked(), std::memory_order_release);
        wdtRegs_.regs.fill(0U);
        wdtRegs_.initializedLogged = false;
        wdtRegs_.basePhys = kD10ApWdtBase;
        wdtRegs_.sizeBytes = kD10ApWdtSize;
        aicRegs_.basePhys = kD10ApAicBase;
        aicRegs_.sizeBytes = kD10ApAicSize;
    }

    openStorageBackingFiles();
    initHardwareFromDt();
    paravirtStubs_.reset(cfg.dummyStubsEnabled, cfg.hostWifiSlirp);
    if (loadedKernel_.hasPmgrNode && loadedKernel_.pmgrRegPhys != 0ULL) {
        paravirtStubs_.setPmgrRegion(loadedKernel_.pmgrRegPhys, loadedKernel_.pmgrRegSize);
    }
    slirp_.reset();
    slirp_.setEnabled(cfg.hostWifiSlirp);

    startWatchdogMonitor(springBoardReady_.load());

    const uint32_t threads = std::clamp(cfg.vcpuCount, 1U, 4U);
    activeVcpuCount_.store(threads);
    unhaltedVcpuCount_.store(0U, std::memory_order_release);
    globalExclPaGranule_.store(~0ULL, std::memory_order_release);
    globalExclOwnerCpu_.store(0U, std::memory_order_release);
    running_.store(true);
    vcpuWorkers_.reserve(threads);
    for (uint32_t i = 0; i < threads; ++i) {
        vcpuWorkers_.emplace_back(&D10ApMachine::runCpuLoop, this, i);
    }
    netWorker_ = std::thread(&D10ApMachine::runNetworkPollLoop, this);

    res.ok = true;
    res.dirtyBlocks = hdr.blockCount;
    res.fileBytes = bytesRead;
    res.elapsedMs = steadyNowMs() - t0;
    res.messageVi = "Đã khôi phục Snapshot (" + std::to_string(res.elapsedMs) +
                    " ms · " + std::to_string(hdr.blockCount) + " blocks)";
    DualLogger::instance().log(LogStream::UartKernel, "[Snapshot] " + res.messageVi);
    return res;
}

void D10ApMachine::setReduceShaderLoad(bool reduce) {
    reduceShaderLoad_.store(reduce);
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        config_.reduceShaderLoad = reduce;
    }
    DualLogger::instance().log(
        LogStream::Metal2Gles,
        std::string("SpringBoard Dual Kawase Blur (1/4-res Adreno 540): ") + (reduce ? "BẬT" : "HQ"));
}

bool D10ApMachine::copyGuestFramebuffer(std::vector<uint8_t>& outRgba) {
    const size_t rowOutBytes = static_cast<size_t>(kGuestFbWidth) * 4U;
    const size_t fbBytes = rowOutBytes * static_cast<size_t>(kGuestFbHeight);
    outRgba.resize(fbBytes);

    // Output pure #000000FF black when screen is asleep OR before VM RAM is initialized.
    // Never draw fake Apple logos or fake SpringBoards!
    if (displayAsleep_.load()) {
        std::memset(outRgba.data(), 0, fbBytes);
        for (size_t i = 3; i < fbBytes; i += 4) {
            outRgba[i] = 255U;
        }
        return true;
    }

    const uint64_t activeFbOff = fbOffset_.load(std::memory_order_acquire);
    const size_t activeStride = std::max<size_t>(
        rowOutBytes, static_cast<size_t>(fbStrideBytes_.load(std::memory_order_acquire)));
    const size_t srcTotalBytes = activeStride * static_cast<size_t>(kGuestFbHeight);

    std::lock_guard<std::mutex> fbLock(fbMutex_);
    if (guestRam_ != nullptr && activeFbOff + srcTotalBytes <= guestRamSize_) {
        // Apple iBoot v_depth=32 & IOMobileFramebuffer BGRA/xRGB8888 (B,G,R,X/A little-endian)
        // -> GLES R8G8B8A8_UNORM (R,G,B,255)
        for (uint32_t y = 0; y < kGuestFbHeight; ++y) {
            const uint8_t* srcRow = guestRam_ + activeFbOff + static_cast<size_t>(y) * activeStride;
            uint8_t* dstRow = outRgba.data() + static_cast<size_t>(y) * rowOutBytes;
            for (uint32_t x = 0; x < kGuestFbWidth; ++x) {
                const size_t s = static_cast<size_t>(x) * 4U;
                dstRow[s + 0U] = srcRow[s + 2U]; // R
                dstRow[s + 1U] = srcRow[s + 1U]; // G
                dstRow[s + 2U] = srcRow[s + 0U]; // B
                dstRow[s + 3U] = 255U;           // Opaque Alpha
            }
        }
        return true;
    }

    std::memset(outRgba.data(), 0, fbBytes);
    for (size_t i = 3; i < fbBytes; i += 4) {
        outRgba[i] = 255U;
    }
    return true;
}

void D10ApMachine::notifyGpuFramePresented() {
    gpuFramesPresented_.fetch_add(1);
    if (guestOwnsFramebuffer_.load()) {
        watchdog_.onGpuFramePresented();
    }
}

void D10ApMachine::dispatchGuestTouches(const std::vector<MappedTouchPoint>& points) {
    if (points.empty()) return;
    int32_t activeInside = 0;
    bool hasThreeDTouch = false;
    MappedTouchPoint primary{};
    for (const auto& pt : points) {
        if (pt.insideActiveViewport) {
            if (activeInside == 0) primary = pt;
            activeInside++;
            if (pt.threeDTouchTriggered) hasThreeDTouch = true;
            if (activeInside >= static_cast<int32_t>(kMaxTouchPointers)) break;
        }
    }
    if (activeInside == 0) return;

    raiseAicIrq(40);

    const uint64_t now = steadyNowMs();
    bool shouldLog = false;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (hasThreeDTouch || now - lastTouchLogMs_ >= 250ULL) {
            lastTouchLogMs_ = now;
            shouldLog = true;
        }
    }
    if (shouldLog) {
        char buf[192];
        std::snprintf(
            buf, sizeof(buf),
            "[IOHID] Multitouch P=%d (%0.f,%0.f) Force=%.2f%s",
            activeInside, primary.guestX, primary.guestY, primary.forceNormalized,
            hasThreeDTouch ? " [3D TOUCH]" : "");
        DualLogger::instance().log(LogStream::Metal2Gles, buf);
    }
}

VmRuntimeStatus D10ApMachine::status() const {
    std::lock_guard<std::mutex> lock(stateMutex_);
    return VmRuntimeStatus{
        running_.load(),
        loadedKernel_.sourceFormat,
        insnCount_.load(),
        restoredUptimeOffsetMs_ + (bootStartSteadyMs_ > 0 ? (steadyNowMs() - bootStartSteadyMs_) : 0),
        uartLinesCount_,
        gpuFramesPresented_.load(),
        guestFbWrites_.load(),
        vcpu0Snapshot_.pc,
        (vcpu0Snapshot_.sctlrEl1 & 1ULL) != 0ULL,
        unhandledOpcode_,
        unhandledOpcodePc_,
        activeVcpuCount_.load(),
        springBoardReady_.load(),
        guestOwnsFramebuffer_.load(),
        displayAsleep_.load(),
        guestVolumePercent_.load(),
        reduceShaderLoad_.load(),
        slirp_.stats(),
        paravirtStubs_.summary(),
        watchdog_.snapshot(),
        haltReason_,
        lastError_
    };
}

bool D10ApMachine::walkPageTablesEx(uint64_t va, uint64_t ttbr, uint64_t tsz, uint32_t tgCode,
                                    bool isHighVa, bool epd, bool tbi,
                                    uint64_t& outPa, uint32_t& outFsc) const {
    outFsc = 0x04U; // Translation fault, level 0
    if (guestRam_ == nullptr || epd || ttbr == 0ULL) return false;

    auto readPhys64 = [&](uint64_t pa, uint64_t& outVal) -> bool {
        if (pa < kGuestDramBase || pa + 8 > kGuestDramBase + guestRamSize_) return false;
        std::memcpy(&outVal, guestRam_ + (pa - kGuestDramBase), 8);
        return true;
    };

    // Decode granule shift & per-level index bits according to ARMv8 VMSAv8-64
    uint32_t granuleShift = 12U;
    uint32_t stride = 9U;
    if ((isHighVa && tgCode == 1U) || (!isHighVa && tgCode == 2U)) {
        granuleShift = 14U; // 16 KiB Apple A10/XNU granule
        stride = 11U;
    } else if ((isHighVa && tgCode == 3U) || (!isHighVa && tgCode == 1U)) {
        granuleShift = 16U; // 64 KiB granule
        stride = 13U;
    }

    const uint32_t effTsz = std::clamp<uint32_t>(static_cast<uint32_t>(tsz), 16U, 48U);
    const uint32_t iaBits = 64U - effTsz;
    if (iaBits <= granuleShift) return false;

    // Validate canonical upper VA bits [55:iaBits] and [63:56] (unless TBI ignores top byte)
    const uint64_t midMask = 0x00FFFFFFFFFFFFFFULL & ~((1ULL << iaBits) - 1ULL);
    if (isHighVa) {
        if ((va & midMask) != midMask) return false;
        if (!tbi && (va & 0xFF00000000000000ULL) != 0xFF00000000000000ULL) return false;
    } else {
        if ((va & midMask) != 0ULL) return false;
        if (!tbi && (va & 0xFF00000000000000ULL) != 0ULL) return false;
    }

    // Determine initial lookup level and exact top-level alignment (handles 64B/4KB/16KB root tables)
    int startLevel = -1;
    uint32_t topLevelWidth = 0;
    for (int lvl = 0; lvl < 4; ++lvl) {
        const uint32_t shift = granuleShift + static_cast<uint32_t>(3 - lvl) * stride;
        if (shift < iaBits) {
            startLevel = lvl;
            topLevelWidth = std::min<uint32_t>(stride, iaBits - shift);
            break;
        }
    }
    if (startLevel < 0 || topLevelWidth == 0) return false;

    const uint32_t rootAlignShift = std::min<uint32_t>(
        granuleShift, std::max<uint32_t>(6U, topLevelWidth + 3U));
    const uint64_t rootAlignMask = ~((1ULL << rootAlignShift) - 1ULL);
    const uint64_t pageMask = (1ULL << granuleShift) - 1ULL;
    const uint64_t oaMask = 0x0000FFFFFFFFFFFFULL;

    uint64_t curTable = (ttbr & oaMask) & rootAlignMask;
    if (curTable < kGuestDramBase || curTable >= kGuestDramBase + guestRamSize_) {
        outFsc = 0x04U + static_cast<uint32_t>(startLevel);
        return false;
    }

    for (int lvl = startLevel; lvl < 4; ++lvl) {
        const uint32_t shift = granuleShift + static_cast<uint32_t>(3 - lvl) * stride;
        const uint32_t width = (lvl == startLevel) ? topLevelWidth : stride;
        const uint64_t idxMask = (1ULL << width) - 1ULL;
        const uint64_t idx = (va >> shift) & idxMask;

        uint64_t desc = 0;
        if (!readPhys64(curTable + idx * 8ULL, desc) || (desc & 1ULL) == 0ULL) {
            outFsc = 0x04U + static_cast<uint32_t>(lvl);
            return false;
        }

        const uint64_t descType = desc & 3ULL;
        if (lvl == 3) {
            if (descType != 3ULL) {
                outFsc = 0x07U;
                return false;
            }
            outPa = ((desc & oaMask) & ~pageMask) | (va & pageMask);
            return true;
        }
        if (descType == 1ULL) {
            const uint64_t blockMask = (1ULL << shift) - 1ULL;
            outPa = ((desc & oaMask) & ~blockMask) | (va & blockMask);
            return true;
        }
        if (descType != 3ULL) {
            outFsc = 0x04U + static_cast<uint32_t>(lvl);
            return false;
        }
        curTable = (desc & oaMask) & ~pageMask;
    }
    return false;
}

bool D10ApMachine::walkPageTables(uint64_t va, uint64_t ttbr, uint64_t tsz, uint32_t tgCode, bool isHighVa, uint64_t& outPa) const {
    uint32_t fsc = 0U;
    return walkPageTablesEx(va, ttbr, tsz, tgCode, isHighVa, false, false, outPa, fsc);
}

uint64_t D10ApMachine::translateGuestAddress(uint64_t addr, const Arm64VcpuState* cpu,
                                             bool* outFault, uint32_t* outFsc) const {
    if (outFault) *outFault = false;
    if (outFsc) *outFsc = 0U;

    const bool mmuOn = cpu && ((cpu->sctlrEl1 & 1ULL) != 0ULL);
    if (mmuOn) {
        const bool highVa = ((addr >> 55) & 1ULL) != 0ULL;
        const uint64_t ttbr = highVa ? cpu->ttbr1El1 : cpu->ttbr0El1;
        const uint64_t tsz = highVa ? ((cpu->tcrEl1 >> 16) & 0x3FULL) : (cpu->tcrEl1 & 0x3FULL);
        const uint32_t tgCode = highVa
            ? static_cast<uint32_t>((cpu->tcrEl1 >> 30) & 3ULL)
            : static_cast<uint32_t>((cpu->tcrEl1 >> 14) & 3ULL);
        const bool epd = highVa
            ? (((cpu->tcrEl1 >> 23) & 1ULL) != 0ULL)
            : (((cpu->tcrEl1 >> 7) & 1ULL) != 0ULL);
        const bool tbi = highVa
            ? (((cpu->tcrEl1 >> 38) & 1ULL) != 0ULL)
            : (((cpu->tcrEl1 >> 37) & 1ULL) != 0ULL);
        uint64_t walkedPa = 0;
        uint32_t fsc = 0x04U;
        if (walkPageTablesEx(addr, ttbr, tsz, tgCode, highVa, epd, tbi, walkedPa, fsc)) {
            return walkedPa;
        }
        // When MMU is ON, NEVER bypass page tables to physical RAM! Signal a real translation fault.
        if (outFault) *outFault = true;
        if (outFsc) *outFsc = fsc;
        return 0ULL;
    }

    if (loadedKernel_.kernelVirtBase != 0 && addr >= loadedKernel_.kernelVirtBase) {
        const uint64_t delta = addr - loadedKernel_.kernelVirtBase;
        if (delta < guestRamSize_) {
            return loadedKernel_.kernelPhysBase + delta;
        }
    }
    return addr;
}

void D10ApMachine::invalidateTlb(Arm64VcpuState& cpu) {
    cpu.tlbEpoch++;
    if (cpu.tlbEpoch == 0ULL) {
        if (cpu.tlb != nullptr) {
            for (auto& e : cpu.tlb->entries) {
                e.epoch = 0ULL;
            }
        }
        cpu.tlbEpoch = 1ULL;
    }
    if (cpu.tlb != nullptr) {
        cpu.tlb->ifetchVaPage = ~0ULL;
        cpu.tlb->ifetchEpoch = 0ULL;
        cpu.tlb->ifetchDramOffPage = ~0ULL;
        cpu.tlb->ifetchHostPage = nullptr;
    }
}

void D10ApMachine::clearExclusiveMonitor(Arm64VcpuState& cpu) {
    cpu.exclusiveValid = false;
    cpu.exclusiveAddr = 0ULL;
    cpu.exclusivePaGranule = ~0ULL;
    if (__builtin_expect(unhaltedVcpuCount_.load(std::memory_order_acquire) > 1U, 0)) {
        if (globalExclPaGranule_.load(std::memory_order_acquire) != ~0ULL) {
            std::lock_guard<std::mutex> lock(exclMonitorMutex_);
            if (globalExclOwnerCpu_.load(std::memory_order_relaxed) == cpu.cpuId) {
                globalExclPaGranule_.store(~0ULL, std::memory_order_release);
            }
        }
    }
}

void D10ApMachine::invalidateExclusiveOnWrite(uint64_t paddr, size_t sizeBytes, Arm64VcpuState* cpu) {
    if (sizeBytes == 0U) return;
    const uint64_t g0 = paddr & ~0x3FULL;
    const uint64_t g1 = (paddr + sizeBytes - 1ULL) & ~0x3FULL;
    if (cpu != nullptr && __builtin_expect(cpu->exclusiveValid, 0)) {
        if (sizeBytes <= 64U) {
            if (cpu->exclusivePaGranule == g0 || cpu->exclusivePaGranule == g1) {
                cpu->exclusiveValid = false;
                cpu->exclusiveAddr = 0ULL;
                cpu->exclusivePaGranule = ~0ULL;
            }
        } else if (cpu->exclusivePaGranule >= g0 && cpu->exclusivePaGranule <= g1) {
            cpu->exclusiveValid = false;
            cpu->exclusiveAddr = 0ULL;
            cpu->exclusivePaGranule = ~0ULL;
        }
    }
    if (__builtin_expect(unhaltedVcpuCount_.load(std::memory_order_acquire) > 1U, 0)) {
        const uint64_t g = globalExclPaGranule_.load(std::memory_order_acquire);
        if (g != ~0ULL) {
            const bool hits = (sizeBytes <= 64U) ? (g == g0 || g == g1) : (g >= g0 && g <= g1);
            if (hits) {
                std::lock_guard<std::mutex> lock(exclMonitorMutex_);
                const uint64_t lockedG = globalExclPaGranule_.load(std::memory_order_relaxed);
                if (lockedG != ~0ULL) {
                    const bool lockedHits = (sizeBytes <= 64U)
                        ? (lockedG == g0 || lockedG == g1)
                        : (lockedG >= g0 && lockedG <= g1);
                    if (lockedHits) {
                        globalExclPaGranule_.store(~0ULL, std::memory_order_release);
                    }
                }
            }
        }
    }
}

bool D10ApMachine::translateWithTlb(uint64_t addr, Arm64VcpuState& cpu,
                                    uint64_t& outPa, uint8_t*& outHostPtr, uint32_t& outFsc) const {
    outFsc = 0U;
    if ((cpu.sctlrEl1 & 1ULL) == 0ULL) {
        uint64_t pa = addr;
        if (loadedKernel_.kernelVirtBase != 0 && addr >= loadedKernel_.kernelVirtBase) {
            const uint64_t delta = addr - loadedKernel_.kernelVirtBase;
            if (delta < guestRamSize_) {
                pa = loadedKernel_.kernelPhysBase + delta;
            }
        }
        outPa = pa;
        const uint64_t paPage = pa & ~0xFFFULL;
        if (guestRam_ != nullptr && paPage >= kGuestDramBase &&
            (paPage - kGuestDramBase) + 0x1000ULL <= guestRamSize_) {
            outHostPtr = guestRam_ + (pa - kGuestDramBase);
        } else {
            outHostPtr = nullptr;
        }
        return true;
    }

    const uint64_t vaPage = addr >> 12;
    if (cpu.tlb != nullptr) {
        SwTlbEntry& e = cpu.tlb->entries[vaPage & (SwTlbCache::kEntries - 1U)];
        if (e.epoch == cpu.tlbEpoch && e.vaPage == vaPage) {
            const uint64_t pageOff = addr & 0xFFFULL;
            outPa = e.paPage | pageOff;
            outHostPtr = (e.hostPtr != nullptr) ? (e.hostPtr + pageOff) : nullptr;
            return true;
        }
    }

    const bool highVa = ((addr >> 55) & 1ULL) != 0ULL;
    const uint64_t ttbr = highVa ? cpu.ttbr1El1 : cpu.ttbr0El1;
    const uint64_t tsz = highVa ? ((cpu.tcrEl1 >> 16) & 0x3FULL) : (cpu.tcrEl1 & 0x3FULL);
    const uint32_t tgCode = highVa
        ? static_cast<uint32_t>((cpu.tcrEl1 >> 30) & 3ULL)
        : static_cast<uint32_t>((cpu.tcrEl1 >> 14) & 3ULL);
    const bool epd = highVa
        ? (((cpu.tcrEl1 >> 23) & 1ULL) != 0ULL)
        : (((cpu.tcrEl1 >> 7) & 1ULL) != 0ULL);
    const bool tbi = highVa
        ? (((cpu.tcrEl1 >> 38) & 1ULL) != 0ULL)
        : (((cpu.tcrEl1 >> 37) & 1ULL) != 0ULL);

    uint64_t walkedPa = 0ULL;
    uint32_t fsc = 0x04U;
    if (!walkPageTablesEx(addr, ttbr, tsz, tgCode, highVa, epd, tbi, walkedPa, fsc)) {
        outFsc = fsc;
        outPa = 0ULL;
        outHostPtr = nullptr;
        return false;
    }

    const uint64_t paPage = walkedPa & ~0xFFFULL;
    uint8_t* pageHostPtr = nullptr;
    if (guestRam_ != nullptr && paPage >= kGuestDramBase &&
        (paPage - kGuestDramBase) + 0x1000ULL <= guestRamSize_) {
        pageHostPtr = guestRam_ + (paPage - kGuestDramBase);
    }

    if (cpu.tlb != nullptr) {
        cpu.tlb->entries[vaPage & (SwTlbCache::kEntries - 1U)] = SwTlbEntry{
            vaPage,
            cpu.tlbEpoch,
            paPage,
            pageHostPtr
        };
    }

    const uint64_t pageOff = addr & 0xFFFULL;
    outPa = paPage | pageOff;
    outHostPtr = (pageHostPtr != nullptr) ? (pageHostPtr + pageOff) : nullptr;
    return true;
}

bool D10ApMachine::recomputeAicPendingLocked() const {
    for (uint32_t w = 0; w < aic_.irqPending.size(); ++w) {
        if ((aic_.irqPending[w] & ~aic_.irqMask[w]) != 0U) {
            return true;
        }
    }
    return false;
}

void D10ApMachine::raiseAicIrq(uint32_t irqNum) {
    if (irqNum >= aic_.numExtInts || irqNum >= aic_.irqPending.size() * 32U) return;
    std::lock_guard<std::mutex> lock(stateMutex_);
    const uint32_t word = irqNum / 32U;
    const uint32_t bit = irqNum % 32U;
    if ((aic_.irqMask[word] & (1U << bit)) == 0U) {
        aic_.irqPending[word] |= (1U << bit);
        aicHasPending_.store(true, std::memory_order_release);
    }
}

bool D10ApMachine::hasPendingAicIrq() const {
    return aicHasPending_.load(std::memory_order_acquire);
}

uint32_t D10ApMachine::popAicIrq() {
    std::lock_guard<std::mutex> lock(stateMutex_);
    for (uint32_t w = 0; w < aic_.irqPending.size(); ++w) {
        const uint32_t active = aic_.irqPending[w] & ~aic_.irqMask[w];
        if (active != 0) {
            const uint32_t bit = static_cast<uint32_t>(__builtin_ctz(active));
            aic_.irqPending[w] &= ~(1U << bit);
            aicHasPending_.store(recomputeAicPendingLocked(), std::memory_order_release);
            return (1U << 16) | (w * 32U + bit);
        }
    }
    aicHasPending_.store(false, std::memory_order_release);
    return 0;
}

bool D10ApMachine::resolveHostPathInSandbox(const std::string& relPath, std::string& outHostPath) const {
    outHostPath.clear();
    if (config_.sandboxRoot.empty() || relPath.empty()) return false;
    if (relPath.find('\0') != std::string::npos || relPath.find('\\') != std::string::npos) {
        return false;
    }

    std::vector<std::string> segments;
    size_t start = 0U;
    while (start <= relPath.size()) {
        const size_t slash = relPath.find('/', start);
        const size_t end = (slash == std::string::npos) ? relPath.size() : slash;
        const std::string seg = relPath.substr(start, end - start);
        if (seg == "..") {
            return false;
        }
        if (!seg.empty() && seg != ".") {
            segments.push_back(seg);
        }
        if (slash == std::string::npos) break;
        start = slash + 1U;
    }
    if (segments.empty()) return false;

    std::error_code ec;
    const fs::path rootCanon = fs::weakly_canonical(fs::path(config_.sandboxRoot), ec);
    const fs::path rootBase = ec ? fs::path(config_.sandboxRoot).lexically_normal() : rootCanon;
    fs::path resolved = rootBase;
    for (const auto& seg : segments) {
        resolved /= seg;
    }
    const fs::path resolvedCanon = fs::weakly_canonical(resolved, ec);
    const fs::path finalPath = ec ? resolved.lexically_normal() : resolvedCanon;

    const std::string rootStr = rootBase.string();
    const std::string finalStr = finalPath.string();
    if (finalStr.size() <= rootStr.size() || finalStr.compare(0, rootStr.size(), rootStr) != 0) {
        return false;
    }
    if (finalStr[rootStr.size()] != '/' && rootStr.back() != '/') {
        return false;
    }
    outHostPath = finalStr;
    return true;
}

void D10ApMachine::openStorageBackingFiles() {
    if (rootfsFd_ >= 0) {
        ::close(rootfsFd_);
        rootfsFd_ = -1;
    }
    rootfsBytes_ = 0ULL;
    virtualDiskCache_.clear();
    {
        std::lock_guard<std::mutex> ioLock(ioMutex_);
        cowBlocks_.clear();
        lbaShift_ = 9U;
    }

    const RootfsCandidateInfo rootfsCand = discoverBestRootfsCandidate(config_.sandboxRoot, config_.rootfsPath);
    if (rootfsCand.present && rootfsCand.rawReady) {
        const int fd = ::open(rootfsCand.path.c_str(), O_RDONLY);
        if (fd >= 0) {
            struct stat st{};
            if (::fstat(fd, &st) == 0 && st.st_size > 0) {
                rootfsFd_ = fd;
                rootfsBytes_ = static_cast<uint64_t>(st.st_size);
                const uint32_t detectedShift = (rootfsCand.lbaSize == 4096U) ? 12U : 9U;
                {
                    std::lock_guard<std::mutex> ioLock(ioMutex_);
                    lbaShift_ = detectedShift;
                }
                DualLogger::instance().log(
                    LogStream::UartKernel,
                    "[D10AP_STORAGE] RootFS attached: path=" + rootfsCand.path +
                    " bytes=" + std::to_string(rootfsBytes_) +
                    " format=" + rootfsCand.format +
                    " lbaSize=" + std::to_string(1U << detectedShift) +
                    " cow=RO-overlay");
            } else {
                ::close(fd);
                DualLogger::instance().log(
                    LogStream::UartKernel,
                    "[D10AP_STORAGE] Failed fstat on RootFS candidate: " + rootfsCand.path);
            }
        } else {
            DualLogger::instance().log(
                LogStream::UartKernel,
                "[D10AP_STORAGE] Failed to open RootFS candidate: " + rootfsCand.path +
                " errno=" + std::to_string(errno));
        }
    } else if (rootfsCand.present) {
        DualLogger::instance().log(
            LogStream::UartKernel,
            "[D10AP_STORAGE] Rejected RootFS candidate (" + rootfsCand.path +
            "): format=" + rootfsCand.format +
            " bytes=" + std::to_string(rootfsCand.sizeBytes) +
            " (must be decompressed raw GPT/HFS+/APFS, not UDIF DMG)");
    } else {
        DualLogger::instance().log(
            LogStream::UartKernel,
            "[D10AP_STORAGE] No RootFS disk image found in sandboxRoot=" + config_.sandboxRoot +
            (config_.rootfsPath.empty() ? "" : (" (preferred=" + config_.rootfsPath + ")")));
    }

    std::string ramdiskPath;
    if (resolveHostPathInSandbox("firmware/ramdisk.d10ap.raw", ramdiskPath)) {
        std::ifstream rd(ramdiskPath, std::ios::binary | std::ios::ate);
        if (rd.is_open()) {
            const auto sz = rd.tellg();
            if (sz > 0 && sz <= 64 * 1024 * 1024) {
                virtualDiskCache_.resize(static_cast<size_t>(sz));
                rd.seekg(0, std::ios::beg);
                rd.read(reinterpret_cast<char*>(virtualDiskCache_.data()), sz);
                DualLogger::instance().log(
                    LogStream::UartKernel,
                    "[D10AP_STORAGE] Ramdisk attached: path=" + ramdiskPath +
                    " ramdiskBytes=" + std::to_string(virtualDiskCache_.size()));
            }
        }
    }
}

void D10ApMachine::initHardwareFromDt() {
    std::lock_guard<std::mutex> ioLock(ioMutex_);
    apcieState_ = ApcieState{};
    dartDevices_.clear();
    disp0State_ = Disp0State{};
    tempSensors_.clear();

    if (loadedKernel_.hasApcieNode && loadedKernel_.apcieEcamBase != 0ULL) {
        apcieState_.ecamBase = loadedKernel_.apcieEcamBase;
        apcieState_.ecamSize = (loadedKernel_.apcieEcamSize >= 0x100000ULL)
            ? loadedKernel_.apcieEcamSize
            : 0x01000000ULL;
    } else {
        apcieState_.ecamBase = 0x610000000ULL;
        apcieState_.ecamSize = 0x01000000ULL;
    }

    auto addCtrlRegion = [&](const DtMmioRegion& r) {
        if (r.physBase == 0ULL || r.sizeBytes == 0ULL) return;
        // Skip exact duplicate of ECAM
        if (r.physBase == apcieState_.ecamBase && r.sizeBytes == apcieState_.ecamSize) return;
        for (const auto& existing : apcieState_.ctrlRegions) {
            if (existing.physBase == r.physBase && existing.sizeBytes == r.sizeBytes) return;
        }
        ApcieCtrlRegionState st;
        st.label = r.label;
        st.physBase = r.physBase;
        st.sizeBytes = std::max<uint64_t>(r.sizeBytes, 0x1000ULL);
        apcieState_.ctrlRegions.push_back(std::move(st));
    };

    for (const auto& r : loadedKernel_.apcieCtrlRegions) {
        addCtrlRegion(r);
    }
    apcieState_.ranges = loadedKernel_.apcieRanges;
    if (apcieState_.ranges.empty()) {
        apcieState_.ranges.push_back(DtApcieRangeWindow{0x02000000U, 0x00000000ULL, 0x600000000ULL, 0x10000000ULL});
        apcieState_.ranges.push_back(DtApcieRangeWindow{0x02000000U, 0x80000000ULL, 0x600000000ULL, 0x10000000ULL});
    }
    apcieState_.interrupts = loadedKernel_.apcieInterrupts;

    bool assignedStorageEp = false;
    for (const auto& b : loadedKernel_.apcieBridges) {
        for (const auto& r : b.regions) {
            addCtrlRegion(r);
        }
        PciBridgeState br;
        br.name = b.name;
        br.portIndex = b.portIndex;
        br.devNum = b.devNum;
        br.bridgeVendorId = static_cast<uint16_t>(b.bridgeVendorId & 0xFFFFU);
        br.bridgeDeviceId = static_cast<uint16_t>(b.bridgeDeviceId & 0xFFFFU);
        br.endpointVendorId = static_cast<uint16_t>(b.endpointVendorId & 0xFFFFU);
        br.endpointDeviceId = static_cast<uint16_t>(b.endpointDeviceId & 0xFFFFU);
        br.endpointClassCode = b.endpointClassCode & 0xFFFFFFU;
        br.msiVectorOffset = b.msiVectorOffset;
        br.msiVectorsCount = b.msiVectorsCount;
        br.interrupts = b.interrupts;

        const bool isStorageEp =
            (b.endpointName.find("s3e") != std::string::npos) ||
            (b.endpointName.find("nvme") != std::string::npos) ||
            (b.endpointName.find("ans") != std::string::npos) ||
            (b.endpointCompat.find("s3e") != std::string::npos) ||
            (b.endpointCompat.find("nvme") != std::string::npos) ||
            (b.endpointCompat.find("ans") != std::string::npos) ||
            (b.endpointCompat.find("106b,200") != std::string::npos) ||
            (b.endpointCompat.find("144d,") != std::string::npos) ||
            ((b.endpointClassCode >> 8) == 0x0108U) ||
            ((b.endpointClassCode >> 8) == 0x0180U);
        if (isStorageEp && !assignedStorageEp) {
            br.hasNvmeEndpoint = true;
            assignedStorageEp = true;
        }
        apcieState_.bridges.push_back(std::move(br));
    }
    if (apcieState_.bridges.empty()) {
        PciBridgeState br;
        br.name = "pci-bridge0";
        br.portIndex = 0U;
        br.devNum = 0U;
        br.hasNvmeEndpoint = true;
        apcieState_.bridges.push_back(std::move(br));
        assignedStorageEp = true;
    } else if (!assignedStorageEp) {
        apcieState_.bridges.front().hasNvmeEndpoint = true;
    }

    for (const auto& d : loadedKernel_.dartDevices) {
        DartMmioInstance inst;
        inst.name = d.name;
        inst.compatible = d.compatible;
        inst.isDisp0 = (d.name.find("disp") != std::string::npos);
        inst.isApcie = (d.name.find("pcie") != std::string::npos || d.name.find("apcie") != std::string::npos ||
                        d.name.find("s3e") != std::string::npos || d.name.find("ans") != std::string::npos);
        inst.regions = d.regions;
        inst.interrupts = d.interrupts;
        dartDevices_.push_back(std::move(inst));
    }

    for (const auto& r : loadedKernel_.disp0Regions) {
        Disp0RegionState dr;
        dr.label = r.label;
        dr.physBase = r.physBase;
        dr.sizeBytes = std::max<uint64_t>(r.sizeBytes, 0x1000ULL);
        disp0State_.regions.push_back(std::move(dr));
    }
    disp0State_.interrupts = loadedKernel_.disp0Interrupts;
    if (loadedKernel_.disp0Width >= 320U && loadedKernel_.disp0Width <= 2048U) {
        disp0State_.width = loadedKernel_.disp0Width;
    }
    if (loadedKernel_.disp0Height >= 320U && loadedKernel_.disp0Height <= 3000U) {
        disp0State_.height = loadedKernel_.disp0Height;
    }

    for (const auto& r : loadedKernel_.tempSensorRegions) {
        TempSensorRegionState tr;
        tr.label = r.label;
        tr.physBase = r.physBase;
        tr.sizeBytes = std::max<uint64_t>(r.sizeBytes, 4ULL);
        tempSensors_.push_back(std::move(tr));
    }

    const uint64_t backing = diskBackingBytes();
    DualLogger::instance().log(
        LogStream::UartKernel,
        "[D10AP_HW_INIT] ecam=0x" + [&]() {
            char b[32];
            std::snprintf(b, sizeof(b), "%llx", static_cast<unsigned long long>(apcieState_.ecamBase));
            return std::string(b);
        }() +
        " apcieCtrls=" + std::to_string(apcieState_.ctrlRegions.size()) +
        " bridges=" + std::to_string(apcieState_.bridges.size()) +
        " darts=" + std::to_string(dartDevices_.size()) +
        " disp0Regs=" + std::to_string(disp0State_.regions.size()) +
        " tempSensors=" + std::to_string(tempSensors_.size()) +
        " diskBytes=" + std::to_string(backing) +
        " lbaSize=" + std::to_string(1U << lbaShift_));
}

uint64_t D10ApMachine::diskBackingBytes() const {
    if (rootfsFd_ >= 0 && rootfsBytes_ > 0ULL) {
        return rootfsBytes_;
    }
    return static_cast<uint64_t>(virtualDiskCache_.size());
}

bool D10ApMachine::diskReadBytes(uint64_t byteOffset, uint8_t* dst, size_t len) {
    static_assert(sizeof(off_t) == 8, "64-bit off_t required for >2GiB RootFS images");
    if (dst == nullptr || len == 0U) return false;
    const uint64_t total = diskBackingBytes();
    if (total == 0ULL || byteOffset > total || len > total - byteOffset) {
        return false;
    }
    auto preadExact = [](int fd, uint8_t* out, size_t count, uint64_t offset) -> bool {
        size_t done = 0U;
        while (done < count) {
            const ssize_t n = ::pread(fd, out + done, count - done, static_cast<off_t>(offset + done));
            if (n > 0) {
                done += static_cast<size_t>(n);
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                return false;
            }
        }
        return true;
    };

    size_t pos = 0U;
    while (pos < len) {
        const uint64_t cur = byteOffset + pos;
        const uint64_t blk = cur / 512ULL;
        const size_t blkOff = static_cast<size_t>(cur % 512ULL);
        const size_t chunk = std::min<size_t>(512U - blkOff, len - pos);
        auto it = cowBlocks_.find(blk);
        if (it != cowBlocks_.end()) {
            std::memcpy(dst + pos, it->second.data() + blkOff, chunk);
        } else if (rootfsFd_ >= 0 && cur + chunk <= rootfsBytes_) {
            if (!preadExact(rootfsFd_, dst + pos, chunk, cur)) return false;
        } else if (!virtualDiskCache_.empty() && cur + chunk <= virtualDiskCache_.size()) {
            std::memcpy(dst + pos, virtualDiskCache_.data() + cur, chunk);
        } else {
            return false;
        }
        pos += chunk;
    }
    return true;
}

bool D10ApMachine::diskWriteBytes(uint64_t byteOffset, const uint8_t* src, size_t len) {
    static_assert(sizeof(off_t) == 8, "64-bit off_t required for >2GiB RootFS images");
    if (src == nullptr || len == 0U) return false;
    const uint64_t total = diskBackingBytes();
    if (total == 0ULL || byteOffset > total || len > total - byteOffset) {
        return false;
    }
    size_t pos = 0U;
    while (pos < len) {
        const uint64_t cur = byteOffset + pos;
        const uint64_t blk = cur / 512ULL;
        const size_t blkOff = static_cast<size_t>(cur % 512ULL);
        const size_t chunk = std::min<size_t>(512U - blkOff, len - pos);
        auto it = cowBlocks_.find(blk);
        if (it == cowBlocks_.end()) {
            std::array<uint8_t, 512> base{};
            const uint64_t blkBase = blk * 512ULL;
            const size_t validAvail = (blkBase < total)
                ? static_cast<size_t>(std::min<uint64_t>(512ULL, total - blkBase))
                : 0U;
            if (validAvail > 0U) {
                if (rootfsFd_ >= 0 && blkBase + validAvail <= rootfsBytes_) {
                    size_t done = 0U;
                    while (done < validAvail) {
                        const ssize_t n = ::pread(
                            rootfsFd_, base.data() + done, validAvail - done,
                            static_cast<off_t>(blkBase + done));
                        if (n > 0) {
                            done += static_cast<size_t>(n);
                        } else if (n < 0 && errno == EINTR) {
                            continue;
                        } else {
                            break;
                        }
                    }
                } else if (!virtualDiskCache_.empty() && blkBase + validAvail <= virtualDiskCache_.size()) {
                    std::memcpy(base.data(), virtualDiskCache_.data() + blkBase, validAvail);
                }
            }
            it = cowBlocks_.emplace(blk, base).first;
        }
        std::memcpy(it->second.data() + blkOff, src + pos, chunk);
        pos += chunk;
    }
    return true;
}

bool D10ApMachine::readGuestRamDma(uint64_t physAddr, void* dst, size_t len) const {
    if (guestRam_ == nullptr || dst == nullptr) return false;
    if (len == 0U) return true;
    if (physAddr < kGuestDramBase || physAddr + len > kGuestDramBase + guestRamSize_) {
        return false;
    }
    std::memcpy(dst, guestRam_ + (physAddr - kGuestDramBase), len);
    return true;
}

bool D10ApMachine::writeGuestRamDma(uint64_t physAddr, const void* src, size_t len) {
    if (guestRam_ == nullptr || src == nullptr) return false;
    if (len == 0U) return true;
    if (physAddr < kGuestDramBase || physAddr + len > kGuestDramBase + guestRamSize_) {
        return false;
    }
    const uint64_t ramOff = physAddr - kGuestDramBase;
    std::memcpy(guestRam_ + ramOff, src, len);
    markRamDirty(ramOff, len);
    invalidateExclusiveOnWrite(physAddr, len, nullptr);
    return true;
}

bool D10ApMachine::translateViaDartInstanceLocked(const DartMmioInstance& dart, uint64_t iova, uint64_t& outPa) const {
    auto isValidDramPage = [&](uint64_t pa) -> bool {
        return pa >= kGuestDramBase && (pa + 0x1000ULL) <= (kGuestDramBase + guestRamSize_);
    };

    auto tryWalkRoot = [&](uint64_t ttbr) -> bool {
        if (!isValidDramPage(ttbr)) return false;

        // Pattern A: 64-bit PTE, 16KB granule (L1 [35:25], L2 [24:14], off [13:0]) - Apple T8010/T8020 DART
        {
            const uint64_t l1Idx = (iova >> 25) & 0x7FFULL;
            const uint64_t l2Idx = (iova >> 14) & 0x7FFULL;
            uint64_t l1Pte = 0ULL;
            if (readGuestRamDma(ttbr + l1Idx * 8ULL, &l1Pte, 8U) && (l1Pte & 1ULL) != 0ULL) {
                const uint64_t l2Base = l1Pte & 0x0000000FFFFFC000ULL;
                if (isValidDramPage(l2Base)) {
                    uint64_t l2Pte = 0ULL;
                    if (readGuestRamDma(l2Base + l2Idx * 8ULL, &l2Pte, 8U) && (l2Pte & 1ULL) != 0ULL) {
                        const uint64_t pgBase = l2Pte & 0x0000000FFFFFC000ULL;
                        if (isValidDramPage(pgBase)) {
                            outPa = pgBase | (iova & 0x3FFFULL);
                            return true;
                        }
                    }
                }
            }
        }

        // Pattern B: 64-bit PTE, 4KB granule (L1 [29:21], L2 [20:12], off [11:0])
        {
            const uint64_t l1Idx = (iova >> 21) & 0x1FFULL;
            const uint64_t l2Idx = (iova >> 12) & 0x1FFULL;
            uint64_t l1Pte = 0ULL;
            if (readGuestRamDma(ttbr + l1Idx * 8ULL, &l1Pte, 8U) && (l1Pte & 1ULL) != 0ULL) {
                const uint64_t l2Base = l1Pte & 0x0000000FFFFFF000ULL;
                if (isValidDramPage(l2Base)) {
                    uint64_t l2Pte = 0ULL;
                    if (readGuestRamDma(l2Base + l2Idx * 8ULL, &l2Pte, 8U) && (l2Pte & 1ULL) != 0ULL) {
                        const uint64_t pgBase = l2Pte & 0x0000000FFFFFF000ULL;
                        if (isValidDramPage(pgBase)) {
                            outPa = pgBase | (iova & 0xFFFULL);
                            return true;
                        }
                    }
                }
            }
        }

        // Pattern C: 32-bit PTE, 4KB granule (L1 [31:22], L2 [21:12], off [11:0])
        {
            const uint64_t l1Idx = (iova >> 22) & 0x3FFULL;
            const uint64_t l2Idx = (iova >> 12) & 0x3FFULL;
            uint32_t l1Pte = 0U;
            if (readGuestRamDma(ttbr + l1Idx * 4ULL, &l1Pte, 4U) && (l1Pte & 0x3U) != 0U) {
                const uint64_t l2Base = (static_cast<uint64_t>(l1Pte >> 4) << 12);
                const uint64_t l2Alt = (static_cast<uint64_t>(l1Pte >> 2) << 12);
                const uint64_t chosenL2 = isValidDramPage(l2Base) ? l2Base : l2Alt;
                if (isValidDramPage(chosenL2)) {
                    uint32_t l2Pte = 0U;
                    if (readGuestRamDma(chosenL2 + l2Idx * 4ULL, &l2Pte, 4U) && (l2Pte & 0x3U) != 0U) {
                        const uint64_t pgBase = (static_cast<uint64_t>(l2Pte >> 4) << 12);
                        const uint64_t pgAlt = (static_cast<uint64_t>(l2Pte >> 2) << 12);
                        const uint64_t chosenPg = isValidDramPage(pgBase) ? pgBase : pgAlt;
                        if (isValidDramPage(chosenPg)) {
                            outPa = chosenPg | (iova & 0xFFFULL);
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    };

    auto tryWalkDirectL2 = [&](uint64_t l2Base, uint64_t virtIova) -> bool {
        if (!isValidDramPage(l2Base)) return false;
        // T8010/S8000 single-level 16KB DART L2 table (2048 x 64-bit PTEs, L2 [24:14], off [13:0])
        {
            const uint64_t l2Idx = (virtIova >> 14) & 0x7FFULL;
            uint64_t l2Pte = 0ULL;
            if (readGuestRamDma(l2Base + l2Idx * 8ULL, &l2Pte, 8U) && (l2Pte & 0x3ULL) != 0ULL) {
                const uint64_t pgBase = l2Pte & 0x0000000FFFFFC000ULL;
                if (isValidDramPage(pgBase)) {
                    outPa = pgBase | (virtIova & 0x3FFFULL);
                    return true;
                }
            }
        }
        // T8010/S8000 4KB single-level fallback (512 x 64-bit PTEs, L2 [20:12], off [11:0])
        {
            const uint64_t l2Idx = (virtIova >> 12) & 0x1FFULL;
            uint64_t l2Pte = 0ULL;
            if (readGuestRamDma(l2Base + l2Idx * 8ULL, &l2Pte, 8U) && (l2Pte & 0x3ULL) != 0ULL) {
                const uint64_t pgBase = l2Pte & 0x0000000FFFFFF000ULL;
                if (isValidDramPage(pgBase)) {
                    outPa = pgBase | (virtIova & 0xFFFULL);
                    return true;
                }
            }
        }
        return false;
    };

    // Pass 1: 2-level page table walk (L1 -> L2 -> Page)
    for (uint64_t ttbr : dart.streamTtbr) {
        if (ttbr != 0ULL && tryWalkRoot(ttbr)) {
            return true;
        }
    }
    for (auto it = dart.candidateTtbrs.rbegin(); it != dart.candidateTtbrs.rend(); ++it) {
        if (tryWalkRoot(*it)) {
            return true;
        }
    }

    // Pass 2: T8010 AppleS8000DART 1-level direct L2 indexed by stream sub-table iova[26:25]
    const size_t subIdx = static_cast<size_t>((iova >> 25) & 0x3ULL);
    for (size_t sid = 0U; sid < 16U; ++sid) {
        const uint64_t ttbr = dart.streamTtbr[sid * 4U + subIdx];
        if (ttbr != 0ULL && tryWalkDirectL2(ttbr, iova)) {
            return true;
        }
    }
    for (uint64_t ttbr : dart.streamTtbr) {
        if (ttbr != 0ULL && tryWalkDirectL2(ttbr, iova)) {
            return true;
        }
    }
    for (auto it = dart.candidateTtbrs.rbegin(); it != dart.candidateTtbrs.rend(); ++it) {
        if (tryWalkDirectL2(*it, iova)) {
            return true;
        }
    }
    return false;
}

uint64_t D10ApMachine::translateDmaAddrLocked(uint64_t iovaOrPa, bool preferDisp0) const {
    if (iovaOrPa >= kGuestDramBase && iovaOrPa < kGuestDramBase + guestRamSize_) {
        return iovaOrPa;
    }
    uint64_t resolved = 0ULL;
    // Pass 1: matching device DART first
    for (const auto& d : dartDevices_) {
        if ((preferDisp0 && d.isDisp0) || (!preferDisp0 && d.isApcie)) {
            if (translateViaDartInstanceLocked(d, iovaOrPa, resolved)) {
                return resolved;
            }
        }
    }
    // Pass 2: any other DART
    for (const auto& d : dartDevices_) {
        if (translateViaDartInstanceLocked(d, iovaOrPa, resolved)) {
            return resolved;
        }
    }
    return iovaOrPa;
}

uint64_t D10ApMachine::readDartMmio(size_t dartIdx, uint64_t offset, uint8_t sizeBytes) {
    std::lock_guard<std::mutex> ioLock(ioMutex_);
    if (dartIdx >= dartDevices_.size()) return 0ULL;
    auto& d = dartDevices_[dartIdx];
    const uint64_t aligned = offset & ~0x3ULL;
    auto readWord = [&](uint64_t wOff) -> uint32_t {
        auto it = d.regs.find(wOff);
        if (it != d.regs.end()) return it->second;
        if (wOff == 0x0000ULL) return 0x02010010U; // Params1: 16KB page shift (14=12+2), rev1, 16 streams
        if (wOff == 0x0004ULL) return 0x00004001U; // Params2: 16KB page size hint + BYPASS_SUPPORT
        return 0U;
    };
    const uint32_t lo = readWord(aligned);
    uint64_t res = lo;
    if (sizeBytes == 8U) {
        const uint32_t hi = readWord(aligned + 4ULL);
        res = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
    } else if (sizeBytes < 4U) {
        const uint32_t shift = static_cast<uint32_t>((offset & 3ULL) * 8ULL);
        const uint32_t mask = (sizeBytes == 1U) ? 0xFFU : 0xFFFFU;
        res = (lo >> shift) & mask;
    }
    if (d.isApcie && d.dartLogCount < 24U) {
        d.dartLogCount++;
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "[DART_RD] %s+0x%llx sz=%u -> 0x%llx",
                      d.name.c_str(), static_cast<unsigned long long>(offset),
                      sizeBytes, static_cast<unsigned long long>(res));
        DualLogger::instance().log(LogStream::UartKernel, buf);
    }
    return res;
}

void D10ApMachine::writeDartMmio(size_t dartIdx, uint64_t offset, uint64_t value, uint8_t sizeBytes) {
    std::lock_guard<std::mutex> ioLock(ioMutex_);
    if (dartIdx >= dartDevices_.size()) return;
    auto& d = dartDevices_[dartIdx];

    auto isValidDramPage = [&](uint64_t pa) -> bool {
        return pa >= kGuestDramBase && (pa + 0x1000ULL) <= (kGuestDramBase + guestRamSize_);
    };

    auto recordCandidateTtbr = [&](uint64_t paCandidate) {
        if (isValidDramPage(paCandidate)) {
            if (std::find(d.candidateTtbrs.begin(), d.candidateTtbrs.end(), paCandidate) == d.candidateTtbrs.end()) {
                if (d.candidateTtbrs.size() >= 64U) {
                    d.candidateTtbrs.erase(d.candidateTtbrs.begin());
                }
                d.candidateTtbrs.push_back(paCandidate);
            }
        }
    };

    auto storeWord = [&](uint64_t wOff, uint32_t wordVal) {
        // Clear self-clearing TLB flush / command busy bits (keep DART_CONFIG 0x0080 intact)
        if (wOff == 0x0010ULL || wOff == 0x0014ULL || wOff == 0x0020ULL) {
            wordVal &= ~((1U << 20) | (1U << 2) | (1U << 1) | (1U << 0));
        } else if (wOff == 0x001CULL || wOff == 0x0030ULL || wOff == 0x0034ULL) {
            // Error status W1C
            auto itOld = d.regs.find(wOff);
            if (itOld != d.regs.end()) {
                wordVal = itOld->second & ~wordVal;
            } else {
                wordVal = 0U;
            }
        }
        d.regs[wOff] = wordVal;

        if (wOff >= 0x0100ULL && wOff < 0x0200ULL) {
            const size_t sid = static_cast<size_t>((wOff - 0x0100ULL) / 4ULL);
            if (sid < d.streamTcr.size()) d.streamTcr[sid] = wordVal;
        }
        if (wOff >= 0x0200ULL && wOff < 0x0800ULL) {
            const size_t slot = static_cast<size_t>((wOff - 0x0200ULL) / 4ULL);
            if (wordVal != 0U) {
                // Detect encoded PFN in 32-bit T8010/T8020 TTBR (bits [27:0] or [25:0])
                const uint64_t pfn12 = static_cast<uint64_t>(wordVal & 0x0FFFFFFFULL) << 12;
                const uint64_t pfn14 = static_cast<uint64_t>(wordVal & 0x03FFFFFFULL) << 14;
                recordCandidateTtbr(pfn12);
                recordCandidateTtbr(pfn14);
                if (slot < d.streamTtbr.size()) {
                    if (isValidDramPage(pfn12)) {
                        d.streamTtbr[slot] = pfn12;
                    } else if (isValidDramPage(pfn14)) {
                        d.streamTtbr[slot] = pfn14;
                    }
                }
            } else if (slot < d.streamTtbr.size()) {
                d.streamTtbr[slot] = 0ULL;
            }
        }
    };

    const uint64_t aligned = offset & ~0x3ULL;
    if (sizeBytes == 8U) {
        storeWord(aligned, static_cast<uint32_t>(value & 0xFFFFFFFFULL));
        storeWord(aligned + 4ULL, static_cast<uint32_t>((value >> 32) & 0xFFFFFFFFULL));
        if (aligned >= 0x0200ULL) {
            const uint64_t pa64 = value & 0x0000000FFFFFF000ULL;
            const uint64_t pfn12 = (value & 0x000000000FFFFFFFULL) << 12;
            const uint64_t pfn14 = (value & 0x0000000003FFFFFFULL) << 14;
            recordCandidateTtbr(pa64);
            recordCandidateTtbr(pfn12);
            recordCandidateTtbr(pfn14);
            const size_t slot = static_cast<size_t>((aligned - 0x0200ULL) / 4ULL);
            if (slot < d.streamTtbr.size()) {
                if (isValidDramPage(pa64)) d.streamTtbr[slot] = pa64;
                else if (isValidDramPage(pfn12)) d.streamTtbr[slot] = pfn12;
                else if (isValidDramPage(pfn14)) d.streamTtbr[slot] = pfn14;
            }
        }
    } else {
        uint32_t nextWord = static_cast<uint32_t>(value & 0xFFFFFFFFULL);
        if (sizeBytes < 4U) {
            const uint32_t shift = static_cast<uint32_t>((offset & 3ULL) * 8ULL);
            const uint32_t mask = ((sizeBytes == 1U) ? 0xFFU : 0xFFFFU) << shift;
            const uint32_t cur = d.regs.count(aligned) ? d.regs[aligned] : 0U;
            nextWord = (cur & ~mask) | ((nextWord << shift) & mask);
        }
        storeWord(aligned, nextWord);
        // Check paired 64-bit TTBR write across adjacent 32-bit registers
        const uint64_t pairBase = aligned & ~0x7ULL;
        const uint32_t lo = d.regs.count(pairBase) ? d.regs[pairBase] : 0U;
        const uint32_t hi = d.regs.count(pairBase + 4ULL) ? d.regs[pairBase + 4ULL] : 0U;
        const uint64_t combined = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
        if (pairBase >= 0x0200ULL) {
            const uint64_t pa64 = combined & 0x0000000FFFFFF000ULL;
            recordCandidateTtbr(pa64);
            const size_t slot = static_cast<size_t>((pairBase - 0x0200ULL) / 4ULL);
            if (slot < d.streamTtbr.size() && isValidDramPage(pa64)) {
                d.streamTtbr[slot] = pa64;
            }
        }
    }

    if ((d.isApcie || d.dartLogCount < 8U) && d.dartLogCount < 24U) {
        d.dartLogCount++;
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "[DART_WR] %s+0x%llx sz=%u val=0x%llx",
                      d.name.c_str(), static_cast<unsigned long long>(offset),
                      sizeBytes, static_cast<unsigned long long>(value));
        DualLogger::instance().log(LogStream::UartKernel, buf);
    }
}

uint64_t D10ApMachine::resolveNvmeBar0CpuBaseLocked() const {
    const auto& ep = apcieState_.nvme;
    if (!ep.present || !ep.bar0Assigned || (ep.command & 0x0002U) == 0U) {
        return 0ULL;
    }
    const uint64_t pciAddr = ep.bar0PciAddr & ~0xFFFFULL;
    // Ignore BAR sizing probe (~0ULL masked to 64 KiB)
    if ((pciAddr & 0xFFFFFFFFULL) == 0xFFFF0000ULL) {
        return 0ULL;
    }
    for (const auto& r : apcieState_.ranges) {
        if (r.sizeBytes >= 0x10000ULL &&
            pciAddr >= r.pciBase &&
            pciAddr + 0x10000ULL <= r.pciBase + r.sizeBytes) {
            return r.cpuBase + (pciAddr - r.pciBase);
        }
    }
    if (pciAddr >= kD10ApSocMmioBase && pciAddr < kGuestDramBase) {
        return pciAddr;
    }
    if (pciAddr != 0ULL && pciAddr < 0x100000000ULL) {
        for (const auto& r : apcieState_.ranges) {
            const uint64_t pciLow = r.pciBase & 0xFFFFFFFFULL;
            if (r.sizeBytes >= 0x10000ULL &&
                pciAddr >= pciLow &&
                pciAddr + 0x10000ULL <= pciLow + r.sizeBytes) {
                return r.cpuBase + (pciAddr - pciLow);
            }
        }
    }
    return 0ULL;
}

uint64_t D10ApMachine::readEcamMmio(uint64_t offset, uint8_t sizeBytes) {
    std::lock_guard<std::mutex> ioLock(ioMutex_);
    const uint32_t bus = static_cast<uint32_t>((offset >> 20) & 0xFFU);
    const uint32_t dev = static_cast<uint32_t>((offset >> 15) & 0x1FU);
    const uint32_t fn = static_cast<uint32_t>((offset >> 12) & 0x7U);
    const uint32_t reg = static_cast<uint32_t>(offset & 0xFFFU);
    const uint32_t alignedReg = reg & ~0x3U;

    auto sliceVal = [&](uint64_t qwordOrDword, uint32_t rawReg) -> uint64_t {
        const uint32_t shift = (rawReg & 3U) * 8U;
        if (sizeBytes == 1U) return (qwordOrDword >> shift) & 0xFFULL;
        if (sizeBytes == 2U) return (qwordOrDword >> shift) & 0xFFFFULL;
        if (sizeBytes == 4U) return qwordOrDword & 0xFFFFFFFFULL;
        return qwordOrDword;
    };

    auto readBridgeDword = [&](const PciBridgeState& br, uint32_t dwOff) -> uint32_t {
        switch (dwOff) {
            case 0x000U: return static_cast<uint32_t>(br.bridgeVendorId) | (static_cast<uint32_t>(br.bridgeDeviceId) << 16);
            case 0x004U: return static_cast<uint32_t>(br.command) | (0x0010U << 16); // CapList = 1
            case 0x008U: return 0x06040001U; // PCI-to-PCI bridge
            case 0x00CU: return static_cast<uint32_t>(br.cacheLineSize) | (0x01U << 16); // Type 1 header
            case 0x010U: return 0U;
            case 0x014U: return 0U;
            case 0x018U: return static_cast<uint32_t>(br.primaryBus) |
                                (static_cast<uint32_t>(br.secondaryBus) << 8) |
                                (static_cast<uint32_t>(br.subordinateBus) << 16);
            case 0x01CU: return 0x000000F0U; // No IO window
            case 0x020U: return static_cast<uint32_t>(br.memBase) | (static_cast<uint32_t>(br.memLimit) << 16);
            case 0x024U: return static_cast<uint32_t>(br.prefBase) | (static_cast<uint32_t>(br.prefLimit) << 16);
            case 0x028U: return br.prefBaseUpper;
            case 0x02CU: return br.prefLimitUpper;
            case 0x034U: return 0x00000040U; // CapPtr -> PM Cap @ 0x40
            case 0x03CU: return static_cast<uint32_t>(br.intLine) | (0x01U << 8) | (static_cast<uint32_t>(br.bridgeCtrl) << 16);
            case 0x040U: return 0x00037001U; // PM Cap (ID=1, Next=0x70, v3)
            case 0x044U: return static_cast<uint32_t>(br.pmCsr);
            case 0x070U: return 0x01420010U; // PCIe Cap (ID=0x10, Next=0, RootPort, SlotImpl)
            case 0x074U: return 0x00000002U; // DevCap: 512B MPS
            case 0x078U: return static_cast<uint32_t>(br.devCtl);
            case 0x07CU: return 0x0042CC22U | ((br.portIndex & 0xFFU) << 24); // Gen2 x2, PortNum
            case 0x080U: return static_cast<uint32_t>(br.linkCtl) | (0x2022U << 16); // LinkSta: DLLLA + Gen2 x2
            case 0x084U: return 0x00000040U | ((br.portIndex & 0x1FFFU) << 19); // SlotCap
            case 0x088U: return static_cast<uint32_t>(br.slotCtl) | (0x0040U << 16); // SlotSta: Presence Detect
            case 0x08CU: return static_cast<uint32_t>(br.rootCtl);
            default:     return 0U;
        }
    };

    auto readEpDword = [&](const PciBridgeState& br, uint32_t dwOff) -> uint32_t {
        const auto& ep = apcieState_.nvme;
        switch (dwOff) {
            case 0x000U: return static_cast<uint32_t>(br.endpointVendorId) | (static_cast<uint32_t>(br.endpointDeviceId) << 16);
            case 0x004U: return static_cast<uint32_t>(ep.command) | (0x0010U << 16); // CapList = 1
            case 0x008U: return ((br.endpointClassCode & 0xFFFFFFU) << 8) | 0x01U;
            case 0x00CU: return static_cast<uint32_t>(ep.cacheLineSize); // HeaderType = 0
            case 0x010U: return static_cast<uint32_t>(ep.bar0PciAddr & 0xFFFFFFFFULL) | 0x4U; // 64-bit BAR0
            case 0x014U: return static_cast<uint32_t>((ep.bar0PciAddr >> 32) & 0xFFFFFFFFULL);
            case 0x02CU: return static_cast<uint32_t>(br.endpointVendorId) | (static_cast<uint32_t>(br.endpointDeviceId) << 16);
            case 0x034U: return 0x00000040U; // CapPtr -> PM Cap @ 0x40
            case 0x03CU: return static_cast<uint32_t>(ep.intLine) | (0x01U << 8);
            case 0x040U: return 0x00035001U; // PM Cap (ID=1, Next=0x50)
            case 0x044U: return static_cast<uint32_t>(ep.pmCsr);
            case 0x050U: return 0x00007005U | (static_cast<uint32_t>(ep.msiMsgCtrl) << 16); // MSI Cap (ID=5, Next=0x70)
            case 0x054U: return ep.msiAddrLo;
            case 0x058U: return ep.msiAddrHi;
            case 0x05CU: return static_cast<uint32_t>(ep.msiData);
            case 0x070U: return 0x00020010U; // PCIe Cap (ID=0x10, Next=0, Endpoint)
            case 0x074U: return 0x00000002U;
            case 0x07CU: return 0x0003CC22U; // Gen2 x2
            case 0x080U: return (0x0022U << 16);
            default:     return 0U;
        }
    };

    uint64_t val = 0xFFFFFFFFFFFFFFFFULL;
    bool hit = false;
    if (bus == 0U && fn == 0U) {
        for (const auto& br : apcieState_.bridges) {
            if (br.devNum == dev) {
                hit = true;
                const uint32_t lo = readBridgeDword(br, alignedReg);
                const uint64_t combined = (sizeBytes == 8U)
                    ? (static_cast<uint64_t>(lo) | (static_cast<uint64_t>(readBridgeDword(br, alignedReg + 4U)) << 32))
                    : static_cast<uint64_t>(lo);
                val = sliceVal(combined, reg);
                break;
            }
        }
    } else if (bus > 0U && dev == 0U && fn == 0U) {
        for (const auto& br : apcieState_.bridges) {
            if (br.hasNvmeEndpoint && br.secondaryBus != 0U && bus == br.secondaryBus) {
                hit = true;
                const uint32_t lo = readEpDword(br, alignedReg);
                const uint64_t combined = (sizeBytes == 8U)
                    ? (static_cast<uint64_t>(lo) | (static_cast<uint64_t>(readEpDword(br, alignedReg + 4U)) << 32))
                    : static_cast<uint64_t>(lo);
                val = sliceVal(combined, reg);
                break;
            }
        }
    }

    if (!hit) {
        val = (sizeBytes == 8U) ? ~0ULL : ((1ULL << (sizeBytes * 8U)) - 1ULL);
    }

    if (apcieState_.ecamLogCount < 48U &&
        ((hit && reg < 0x100U) ||
         (!hit && fn == 0U && reg < 0x10U && ((bus == 0U && dev < 4U) || (bus > 0U && dev == 0U))))) {
        apcieState_.ecamLogCount++;
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      hit ? "[ECAM_RD] b=%u d=%u f=%u reg=0x%03x sz=%u -> 0x%llx"
                          : "[ECAM_MISS] b=%u d=%u f=%u reg=0x%03x sz=%u -> 0x%llx",
                      bus, dev, fn, reg, sizeBytes, static_cast<unsigned long long>(val));
        DualLogger::instance().log(LogStream::UartKernel, buf);
    }
    return val;
}

void D10ApMachine::writeEcamMmio(uint64_t offset, uint64_t value, uint8_t sizeBytes) {
    std::lock_guard<std::mutex> ioLock(ioMutex_);
    const uint32_t bus = static_cast<uint32_t>((offset >> 20) & 0xFFU);
    const uint32_t dev = static_cast<uint32_t>((offset >> 15) & 0x1FU);
    const uint32_t fn = static_cast<uint32_t>((offset >> 12) & 0x7U);
    const uint32_t reg = static_cast<uint32_t>(offset & 0xFFFU);
    const uint32_t alignedReg = reg & ~0x3U;

    auto mergeDword = [&](uint32_t cur, uint32_t rawReg, uint64_t wVal) -> uint32_t {
        if (sizeBytes >= 4U) return static_cast<uint32_t>(wVal & 0xFFFFFFFFULL);
        const uint32_t shift = (rawReg & 3U) * 8U;
        const uint32_t mask = ((sizeBytes == 1U) ? 0xFFU : 0xFFFFU) << shift;
        return (cur & ~mask) | ((static_cast<uint32_t>(wVal) << shift) & mask);
    };

    if (bus == 0U && fn == 0U) {
        for (auto& br : apcieState_.bridges) {
            if (br.devNum != dev) continue;
            auto writeBridgeDw = [&](uint32_t dwOff, uint32_t dw) {
                switch (dwOff) {
                    case 0x004U: br.command = static_cast<uint16_t>(dw & 0xFFFFU); break;
                    case 0x00CU: br.cacheLineSize = static_cast<uint8_t>(dw & 0xFFU); break;
                    case 0x018U:
                        br.primaryBus = static_cast<uint8_t>(dw & 0xFFU);
                        br.secondaryBus = static_cast<uint8_t>((dw >> 8) & 0xFFU);
                        br.subordinateBus = static_cast<uint8_t>((dw >> 16) & 0xFFU);
                        break;
                    case 0x020U:
                        br.memBase = static_cast<uint16_t>(dw & 0xFFF0U);
                        br.memLimit = static_cast<uint16_t>((dw >> 16) & 0xFFF0U);
                        break;
                    case 0x024U:
                        br.prefBase = static_cast<uint16_t>((dw & 0xFFF0U) | 0x1U);
                        br.prefLimit = static_cast<uint16_t>(((dw >> 16) & 0xFFF0U) | 0x1U);
                        break;
                    case 0x028U: br.prefBaseUpper = dw; break;
                    case 0x02CU: br.prefLimitUpper = dw; break;
                    case 0x03CU:
                        br.intLine = static_cast<uint8_t>(dw & 0xFFU);
                        br.bridgeCtrl = static_cast<uint16_t>((dw >> 16) & 0xFFFFU);
                        break;
                    case 0x044U: br.pmCsr = static_cast<uint16_t>(dw & 0x0003U); break;
                    case 0x078U: br.devCtl = static_cast<uint16_t>(dw & 0xFFFFU); break;
                    case 0x080U: br.linkCtl = static_cast<uint16_t>(dw & 0xFFFFU); break;
                    case 0x088U: br.slotCtl = static_cast<uint16_t>(dw & 0xFFFFU); break;
                    case 0x08CU: br.rootCtl = static_cast<uint16_t>(dw & 0xFFFFU); break;
                    default: break;
                }
            };
            auto curBridgeDw = [&](uint32_t dwOff) -> uint32_t {
                switch (dwOff) {
                    case 0x004U: return static_cast<uint32_t>(br.command);
                    case 0x00CU: return static_cast<uint32_t>(br.cacheLineSize);
                    case 0x018U: return static_cast<uint32_t>(br.primaryBus) | (static_cast<uint32_t>(br.secondaryBus) << 8) | (static_cast<uint32_t>(br.subordinateBus) << 16);
                    case 0x020U: return static_cast<uint32_t>(br.memBase) | (static_cast<uint32_t>(br.memLimit) << 16);
                    case 0x024U: return static_cast<uint32_t>(br.prefBase) | (static_cast<uint32_t>(br.prefLimit) << 16);
                    case 0x03CU: return static_cast<uint32_t>(br.intLine) | (static_cast<uint32_t>(br.bridgeCtrl) << 16);
                    default: return 0U;
                }
            };
            if (sizeBytes == 8U) {
                writeBridgeDw(alignedReg, static_cast<uint32_t>(value & 0xFFFFFFFFULL));
                writeBridgeDw(alignedReg + 4U, static_cast<uint32_t>((value >> 32) & 0xFFFFFFFFULL));
            } else {
                writeBridgeDw(alignedReg, mergeDword(curBridgeDw(alignedReg), reg, value));
            }
            if (apcieState_.ecamLogCount < 48U) {
                apcieState_.ecamLogCount++;
                char buf[160];
                std::snprintf(buf, sizeof(buf),
                              "[ECAM_WR] b=%u d=%u f=%u reg=0x%03x sz=%u val=0x%llx (secBus=%u)",
                              bus, dev, fn, reg, sizeBytes, static_cast<unsigned long long>(value), br.secondaryBus);
                DualLogger::instance().log(LogStream::UartKernel, buf);
            }
            return;
        }
    } else if (bus > 0U && dev == 0U && fn == 0U) {
        for (const auto& br : apcieState_.bridges) {
            if (!br.hasNvmeEndpoint || br.secondaryBus == 0U || bus != br.secondaryBus) continue;
            auto& ep = apcieState_.nvme;
            auto writeEpDw = [&](uint32_t dwOff, uint32_t dw) {
                switch (dwOff) {
                    case 0x004U: ep.command = static_cast<uint16_t>(dw & 0xFFFFU); break;
                    case 0x00CU: ep.cacheLineSize = static_cast<uint8_t>(dw & 0xFFU); break;
                    case 0x010U:
                        ep.bar0PciAddr = (ep.bar0PciAddr & 0xFFFFFFFF00000000ULL) |
                                         (static_cast<uint64_t>(dw) & 0xFFFF0000ULL);
                        ep.bar0Assigned = ((dw & 0xFFFF0000U) != 0xFFFF0000U);
                        break;
                    case 0x014U:
                        ep.bar0PciAddr = (ep.bar0PciAddr & 0x00000000FFFFFFFFULL) |
                                         (static_cast<uint64_t>(dw) << 32);
                        break;
                    case 0x03CU: ep.intLine = static_cast<uint8_t>(dw & 0xFFU); break;
                    case 0x044U: ep.pmCsr = static_cast<uint16_t>(dw & 0x0003U); break;
                    case 0x050U:
                        ep.msiMsgCtrl = (ep.msiMsgCtrl & ~0x0071U) | static_cast<uint16_t>((dw >> 16) & 0x0071U);
                        break;
                    case 0x054U: ep.msiAddrLo = dw & ~0x3U; break;
                    case 0x058U: ep.msiAddrHi = dw; break;
                    case 0x05CU: ep.msiData = static_cast<uint16_t>(dw & 0xFFFFU); break;
                    default: break;
                }
            };
            auto curEpDw = [&](uint32_t dwOff) -> uint32_t {
                switch (dwOff) {
                    case 0x004U: return static_cast<uint32_t>(ep.command);
                    case 0x010U: return static_cast<uint32_t>(ep.bar0PciAddr & 0xFFFFFFFFULL) | 0x4U;
                    case 0x014U: return static_cast<uint32_t>((ep.bar0PciAddr >> 32) & 0xFFFFFFFFULL);
                    case 0x044U: return static_cast<uint32_t>(ep.pmCsr);
                    case 0x050U: return static_cast<uint32_t>(ep.msiMsgCtrl) << 16;
                    case 0x054U: return ep.msiAddrLo;
                    case 0x058U: return ep.msiAddrHi;
                    case 0x05CU: return static_cast<uint32_t>(ep.msiData);
                    default: return 0U;
                }
            };
            if (sizeBytes == 8U) {
                writeEpDw(alignedReg, static_cast<uint32_t>(value & 0xFFFFFFFFULL));
                writeEpDw(alignedReg + 4U, static_cast<uint32_t>((value >> 32) & 0xFFFFFFFFULL));
            } else {
                writeEpDw(alignedReg, mergeDword(curEpDw(alignedReg), reg, value));
            }
            if (apcieState_.ecamLogCount < 48U) {
                apcieState_.ecamLogCount++;
                char buf[192];
                std::snprintf(buf, sizeof(buf),
                              "[ECAM_EP_WR] b=%u reg=0x%03x val=0x%llx (cmd=0x%x bar0=0x%llx cpu=0x%llx msiCtl=0x%x)",
                              bus, reg, static_cast<unsigned long long>(value),
                              ep.command, static_cast<unsigned long long>(ep.bar0PciAddr),
                              static_cast<unsigned long long>(resolveNvmeBar0CpuBaseLocked()), ep.msiMsgCtrl);
                DualLogger::instance().log(LogStream::UartKernel, buf);
            }
            return;
        }
    }
}

uint64_t D10ApMachine::readApcieCtrlMmio(size_t regionIdx, uint64_t offset, uint8_t sizeBytes) {
    std::lock_guard<std::mutex> ioLock(ioMutex_);
    if (regionIdx >= apcieState_.ctrlRegions.size()) return 0ULL;
    auto& regn = apcieState_.ctrlRegions[regionIdx];
    const uint64_t aligned = offset & ~0x3ULL;

    auto readWord = [&](uint64_t wOff) -> uint32_t {
        const uint64_t lowOff = wOff & 0xFFFULL;
        const bool isPortCfgKeep = (lowOff == 0x0800ULL || lowOff == 0x0810ULL || lowOff == 0x0814ULL);
        auto it = regn.regs.find(wOff);
        if (it != regn.regs.end()) {
            uint32_t val = it->second;
            if (lowOff == 0x0208ULL) {
                val = (val | 0x00000001U) & ~(1U << 2); // PORT_LINKSTS_UP, !BUSY
            } else if (lowOff == 0x0084ULL) {
                val |= 0x00000011U; // LinkUp + L0
            } else if (lowOff == 0x0804ULL) {
                val |= 0x00000001U; // T8010 PORT_STATUS_READY
            } else if (lowOff == 0x022CULL) {
                val |= 0x00000001U; // T8010 APCIE PHY/port ready (polled via TBZ W8, #0)
            } else if (!isPortCfgKeep && wOff == regn.lastPollOffset) {
                uint32_t& cnt = regn.readPolls[wOff];
                cnt++;
                if (cnt >= 12U) {
                    // Driver still polling after 0 -> waiting for ready/done bits
                    val |= 0x81010101U;
                    it->second = val;
                    cnt = 0U;
                } else if (cnt == 8U && val != 0U) {
                    // Break self-clearing reset/busy poll loops cleanly
                    val = 0U;
                    it->second = 0U;
                }
            } else {
                regn.readPolls[wOff] = 1U;
            }
            regn.lastPollOffset = wOff;
            return val;
        }

        // Known unwritten Apple APCIE status offsets
        if (lowOff == 0x0028ULL) return 0x00000001U; // T8010 APCIE common ready (0xfffffff006b200ec)
        if (lowOff == 0x0208ULL) return 0x00000001U; // PORT_LINKSTS_UP
        if (lowOff == 0x0084ULL) return 0x00000011U; // LTSSM L0 + LinkUp
        if (lowOff == 0x0804ULL) return 0x00000001U; // T8010 PORT_STATUS_READY
        if (lowOff == 0x022CULL) return 0x00000001U; // T8010 APCIE PHY/port ready
        if (lowOff == 0x0100ULL || lowOff == 0x0140ULL) return regn.msiStatusBitmap;

        // If tight polling on unwritten PHY/ready status reg, report ready bits
        if (wOff == regn.lastPollOffset) {
            uint32_t& cnt = regn.readPolls[wOff];
            cnt++;
            if (cnt >= 4U) {
                return 0x81010101U;
            }
        } else {
            regn.readPolls[wOff] = 1U;
        }
        regn.lastPollOffset = wOff;
        return 0U;
    };

    const uint32_t lo = readWord(aligned);
    uint64_t res = lo;
    if (sizeBytes == 8U) {
        res = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(readWord(aligned + 4ULL)) << 32);
    } else if (sizeBytes < 4U) {
        const uint32_t shift = static_cast<uint32_t>((offset & 3ULL) * 8ULL);
        const uint32_t mask = (sizeBytes == 1U) ? 0xFFU : 0xFFFFU;
        res = (lo >> shift) & mask;
    }

    if (apcieState_.mmioLogCount < 48U) {
        apcieState_.mmioLogCount++;
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "[APCIE_RD] %s+0x%llx sz=%u -> 0x%llx",
                      regn.label.c_str(), static_cast<unsigned long long>(offset),
                      sizeBytes, static_cast<unsigned long long>(res));
        DualLogger::instance().log(LogStream::UartKernel, buf);
    }
    return res;
}

void D10ApMachine::writeApcieCtrlMmio(size_t regionIdx, uint64_t offset, uint64_t value, uint8_t sizeBytes) {
    std::lock_guard<std::mutex> ioLock(ioMutex_);
    if (regionIdx >= apcieState_.ctrlRegions.size()) return;
    auto& regn = apcieState_.ctrlRegions[regionIdx];
    const uint64_t aligned = offset & ~0x3ULL;

    auto writeWord = [&](uint64_t wOff, uint32_t val) {
        const uint64_t lowOff = wOff & 0xFFFULL;
        regn.readPolls[wOff] = 0U;
        if (regn.lastPollOffset == wOff) regn.lastPollOffset = ~0ULL;
        if (lowOff == 0x0100ULL || lowOff == 0x0140ULL) {
            regn.msiStatusBitmap &= ~val;
        } else if (lowOff == 0x0004ULL) {
            // AppleT8010PCIe writes control/reset bit 16 to +0x4 (`nvme-mmu` / APCIE ctrl)
            // and immediately spins on `LDR W9, [X8, #0x4]; TBNZ W9, #16, .-4`.
            val &= ~(1U << 16);
        }
        regn.regs[wOff] = val;
    };

    if (sizeBytes == 8U) {
        writeWord(aligned, static_cast<uint32_t>(value & 0xFFFFFFFFULL));
        writeWord(aligned + 4ULL, static_cast<uint32_t>((value >> 32) & 0xFFFFFFFFULL));
    } else {
        uint32_t nextWord = static_cast<uint32_t>(value & 0xFFFFFFFFULL);
        if (sizeBytes < 4U) {
            const uint32_t shift = static_cast<uint32_t>((offset & 3ULL) * 8ULL);
            const uint32_t mask = ((sizeBytes == 1U) ? 0xFFU : 0xFFFFU) << shift;
            const uint32_t cur = regn.regs.count(aligned) ? regn.regs[aligned] : 0U;
            nextWord = (cur & ~mask) | ((nextWord << shift) & mask);
        }
        writeWord(aligned, nextWord);
    }

    if (apcieState_.mmioLogCount < 48U) {
        apcieState_.mmioLogCount++;
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "[APCIE_WR] %s+0x%llx sz=%u val=0x%llx",
                      regn.label.c_str(), static_cast<unsigned long long>(offset),
                      sizeBytes, static_cast<unsigned long long>(value));
        DualLogger::instance().log(LogStream::UartKernel, buf);
    }
}

bool D10ApMachine::transferNvmePrpDataLocked(uint64_t prp1, uint64_t prp2, uint8_t* rwBuf,
                                             size_t totalBytes, bool isWriteToGuest) {
    if (rwBuf == nullptr || totalBytes == 0U) return true;
    const uint64_t pageSize = 1ULL << std::clamp<uint32_t>(apcieState_.nvme.pageShift, 12U, 16U);
    const uint64_t pageMask = pageSize - 1ULL;

    size_t done = 0U;
    // Chunk 1: PRP1 (may start mid-page)
    {
        const uint64_t pa1 = translateDmaAddrLocked(prp1, false);
        const size_t firstCap = static_cast<size_t>(pageSize - (prp1 & pageMask));
        const size_t n1 = std::min<size_t>(totalBytes, firstCap);
        const bool ok1 = isWriteToGuest ? writeGuestRamDma(pa1, rwBuf, n1) : readGuestRamDma(pa1, rwBuf, n1);
        if (!ok1) return false;
        done += n1;
    }
    if (done >= totalBytes) return true;

    const size_t remAfter1 = totalBytes - done;
    if (remAfter1 <= pageSize) {
        // PRP2 points directly to the second page
        const uint64_t pa2 = translateDmaAddrLocked(prp2, false);
        return isWriteToGuest ? writeGuestRamDma(pa2, rwBuf + done, remAfter1)
                              : readGuestRamDma(pa2, rwBuf + done, remAfter1);
    }

    // PRP2 points to a chained PRP list page (entries are 8 bytes each, last entry chains if more entries remain)
    uint64_t listIova = prp2;
    const size_t entriesPerPage = static_cast<size_t>(pageSize / 8ULL);
    size_t safetyHops = 0U;
    while (done < totalBytes && safetyHops < 64U) {
        safetyHops++;
        std::vector<uint64_t> prpList(entriesPerPage, 0ULL);
        const uint64_t listPa = translateDmaAddrLocked(listIova, false);
        const size_t listByteOffset = static_cast<size_t>(listIova & pageMask);
        const size_t maxBytesFromList = static_cast<size_t>(pageSize) - listByteOffset;
        const size_t entriesAvail = maxBytesFromList / 8U;
        if (entriesAvail == 0U || !readGuestRamDma(listPa, prpList.data(), entriesAvail * 8U)) {
            return false;
        }
        bool chained = false;
        for (size_t i = 0; i < entriesAvail && done < totalBytes; ++i) {
            const size_t rem = totalBytes - done;
            if (i + 1U == entriesAvail && rem > pageSize) {
                listIova = prpList[i];
                chained = true;
                break;
            }
            const size_t chunk = std::min<size_t>(rem, static_cast<size_t>(pageSize));
            const uint64_t dataPa = translateDmaAddrLocked(prpList[i], false);
            const bool ok = isWriteToGuest ? writeGuestRamDma(dataPa, rwBuf + done, chunk)
                                           : readGuestRamDma(dataPa, rwBuf + done, chunk);
            if (!ok) return false;
            done += chunk;
        }
        if (!chained && done < totalBytes) return false;
    }
    return done == totalBytes;
}

void D10ApMachine::collectNvmeIrqsLocked(uint16_t vector, std::vector<uint32_t>& outIrqsToRaise) const {
    const auto& ep = apcieState_.nvme;
    const PciBridgeState* storageBr = nullptr;
    for (const auto& br : apcieState_.bridges) {
        if (br.hasNvmeEndpoint) {
            storageBr = &br;
            break;
        }
    }

    if ((ep.msiMsgCtrl & 1U) != 0U) {
        const uint16_t msiVec = static_cast<uint16_t>((ep.msiData + vector) & 0x1FU);
        if (storageBr != nullptr) {
            const size_t idx = static_cast<size_t>(storageBr->msiVectorOffset) + msiVec;
            if (idx < apcieState_.interrupts.size()) {
                outIrqsToRaise.push_back(apcieState_.interrupts[idx]);
            }
            if (msiVec < storageBr->interrupts.size()) {
                outIrqsToRaise.push_back(storageBr->interrupts[msiVec]);
            } else if (!storageBr->interrupts.empty()) {
                outIrqsToRaise.push_back(storageBr->interrupts.front());
            }
        }
        for (uint32_t irq : apcieState_.interrupts) {
            outIrqsToRaise.push_back(irq);
        }
    } else if ((ep.command & (1U << 10)) == 0U && storageBr != nullptr) {
        for (uint32_t irq : storageBr->interrupts) {
            outIrqsToRaise.push_back(irq);
        }
        if (storageBr->interrupts.empty()) {
            for (uint32_t irq : apcieState_.interrupts) {
                outIrqsToRaise.push_back(irq);
            }
        }
    }
}

void D10ApMachine::processNvmeSubmissionQueueLocked(uint16_t qid, std::vector<uint32_t>& outIrqsToRaise) {
    auto& ep = apcieState_.nvme;
    if ((ep.csts & 1U) == 0U || qid >= ep.queues.size()) return;
    auto& qp = ep.queues[qid];
    if (!qp.sqActive || qp.sqSize == 0U) return;

    auto postCqe = [&](uint16_t cqId, uint16_t sqId, uint16_t sqHeadVal, uint16_t cid, uint32_t result, uint16_t statusField) {
        if (cqId >= ep.queues.size()) return;
        auto& cq = ep.queues[cqId];
        if (!cq.cqActive || cq.cqSize == 0U) return;
        const uint32_t cqeDwords[4] = {
            result,
            0U,
            static_cast<uint32_t>(sqHeadVal) | (static_cast<uint32_t>(sqId) << 16),
            static_cast<uint32_t>(cid) | (static_cast<uint32_t>((cq.cqPhase & 1U) | (statusField << 1)) << 16)
        };
        const uint64_t cqeByteAddr = cq.cqBase + static_cast<uint64_t>(cq.cqTail) * 16ULL;
        const uint64_t cqePa = translateDmaAddrLocked(cqeByteAddr, false);
        (void)writeGuestRamDma(cqePa, cqeDwords, sizeof(cqeDwords));
        cq.cqTail = (cq.cqTail + 1U) % cq.cqSize;
        if (cq.cqTail == 0U) cq.cqPhase ^= 1U;

        const uint16_t vec = (cqId == 0U) ? 0U : cq.irqVector;
        const bool irqEnabled = (cqId == 0U) ? ((ep.intMask & 1U) == 0U)
                                             : (cq.cqIrqEnabled && (ep.intMask & (1U << (vec & 31U))) == 0U);
        if (irqEnabled) {
            // Update MSI status bitmap if target hits APCIE control region
            if ((ep.msiMsgCtrl & 1U) != 0U) {
                const uint64_t msiTarget = (static_cast<uint64_t>(ep.msiAddrHi) << 32) | ep.msiAddrLo;
                for (auto& regn : apcieState_.ctrlRegions) {
                    if (msiTarget >= regn.physBase && msiTarget < regn.physBase + regn.sizeBytes) {
                        regn.msiStatusBitmap |= (1U << ((ep.msiData + vec) & 31U));
                    }
                }
            }
            collectNvmeIrqsLocked(vec, outIrqsToRaise);
        }
    };

    const uint64_t sqeSize = (qid == 0U) ? 64ULL : (1ULL << std::clamp<uint32_t>(ep.iosqes, 6U, 8U));
    size_t guard = 0U;
    while (qp.sqHead != qp.sqTail && guard < 4096U) {
        guard++;
        uint32_t cmd[16]{};
        const uint64_t sqePa = translateDmaAddrLocked(qp.sqBase + static_cast<uint64_t>(qp.sqHead) * sqeSize, false);
        if (!readGuestRamDma(sqePa, cmd, sizeof(cmd))) {
            break;
        }
        qp.sqHead = (qp.sqHead + 1U) % qp.sqSize;

        const uint8_t opcode = static_cast<uint8_t>(cmd[0] & 0xFFU);
        const uint16_t cid = static_cast<uint16_t>((cmd[0] >> 16) & 0xFFFFU);
        const uint32_t nsid = cmd[1];
        const uint64_t prp1 = static_cast<uint64_t>(cmd[6]) | (static_cast<uint64_t>(cmd[7]) << 32);
        const uint64_t prp2 = static_cast<uint64_t>(cmd[8]) | (static_cast<uint64_t>(cmd[9]) << 32);
        const uint32_t cdw10 = cmd[10];
        const uint32_t cdw11 = cmd[11];
        const uint32_t cdw12 = cmd[12];

        if (qid == 0U) {
            uint32_t res = 0U;
            uint16_t sc = 0U;
            bool skipCqe = false;
            switch (opcode) {
                case 0x00U: { // Delete I/O SQ
                    const uint16_t dqId = static_cast<uint16_t>(cdw10 & 0xFFFFU);
                    if (dqId > 0U && dqId < ep.queues.size()) {
                        ep.queues[dqId].sqActive = false;
                        ep.queues[dqId].sqHead = 0U;
                        ep.queues[dqId].sqTail = 0U;
                    } else {
                        sc = 0x0102U; // Invalid Field / QID
                    }
                    break;
                }
                case 0x01U: { // Create I/O SQ
                    const uint16_t nqId = static_cast<uint16_t>(cdw10 & 0xFFFFU);
                    const uint32_t qSize = ((cdw10 >> 16) & 0xFFFFU) + 1U;
                    if (nqId > 0U && nqId < ep.queues.size() && qSize >= 2U) {
                        auto& ioq = ep.queues[nqId];
                        ioq.sqBase = prp1;
                        ioq.sqSize = qSize;
                        ioq.sqHead = 0U;
                        ioq.sqTail = 0U;
                        ioq.sqActive = true;
                    } else {
                        sc = 0x0102U;
                    }
                    break;
                }
                case 0x02U: { // Get Log Page
                    const uint32_t numdw = ((cdw10 >> 16) & 0xFFFU) + 1U;
                    const size_t logBytes = std::min<size_t>(4096U, static_cast<size_t>(numdw) * 4U);
                    std::vector<uint8_t> zeros(logBytes, 0U);
                    if (!transferNvmePrpDataLocked(prp1, prp2, zeros.data(), logBytes, true)) {
                        sc = 0x0004U; // Data Transfer Error
                    }
                    break;
                }
                case 0x04U: { // Delete I/O CQ
                    const uint16_t dqId = static_cast<uint16_t>(cdw10 & 0xFFFFU);
                    if (dqId > 0U && dqId < ep.queues.size()) {
                        ep.queues[dqId].cqActive = false;
                        ep.queues[dqId].cqHead = 0U;
                        ep.queues[dqId].cqTail = 0U;
                    } else {
                        sc = 0x0102U;
                    }
                    break;
                }
                case 0x05U: { // Create I/O CQ
                    const uint16_t nqId = static_cast<uint16_t>(cdw10 & 0xFFFFU);
                    const uint32_t qSize = ((cdw10 >> 16) & 0xFFFFU) + 1U;
                    if (nqId > 0U && nqId < ep.queues.size() && qSize >= 2U) {
                        auto& ioq = ep.queues[nqId];
                        ioq.cqBase = prp1;
                        ioq.cqSize = qSize;
                        ioq.cqHead = 0U;
                        ioq.cqTail = 0U;
                        ioq.cqPhase = 1U;
                        ioq.cqIrqEnabled = ((cdw11 >> 1) & 1U) != 0U;
                        ioq.irqVector = static_cast<uint16_t>((cdw11 >> 16) & 0xFFFFU);
                        ioq.cqActive = true;
                    } else {
                        sc = 0x0102U;
                    }
                    break;
                }
                case 0x06U: { // Identify
                    const uint8_t cns = static_cast<uint8_t>(cdw10 & 0xFFU);
                    std::array<uint8_t, 4096> id{};
                    uint16_t vid = 0x106BU;
                    for (const auto& br : apcieState_.bridges) {
                        if (br.hasNvmeEndpoint) { vid = br.endpointVendorId; break; }
                    }
                    auto putLe16 = [&](size_t off, uint16_t v) {
                        id[off] = static_cast<uint8_t>(v & 0xFFU);
                        id[off + 1U] = static_cast<uint8_t>((v >> 8) & 0xFFU);
                    };
                    auto putLe32 = [&](size_t off, uint32_t v) {
                        for (size_t k = 0; k < 4U; ++k) id[off + k] = static_cast<uint8_t>((v >> (k * 8U)) & 0xFFU);
                    };
                    auto putLe64 = [&](size_t off, uint64_t v) {
                        for (size_t k = 0; k < 8U; ++k) id[off + k] = static_cast<uint8_t>((v >> (k * 8U)) & 0xFFU);
                    };

                    if (cns == 1U) {
                        putLe16(0U, vid);
                        putLe16(2U, vid);
                        std::memcpy(id.data() + 4U, "D10APNVME00000001   ", 20U);
                        std::memcpy(id.data() + 24U, "Apple S3E NVMe Controller               ", 40U);
                        std::memcpy(id.data() + 64U, "1.0.0   ", 8U);
                        id[72] = 6U;
                        id[73] = 0xACU; id[74] = 0xDEU; id[75] = 0x48U;
                        id[77] = 5U; // MDTS = 2^5 * pageSize
                        putLe16(78U, 1U); // CNTLID
                        putLe32(80U, 0x00010200U); // VER 1.2
                        id[512] = 0x66U; // SQES
                        id[513] = 0x44U; // CQES
                        putLe16(514U, 256U); // MAXCMD
                        putLe32(516U, 1U);   // NN = 1 namespace
                        putLe16(520U, 0x000CU); // Write Zeroes + Dataset Mgmt
                        putLe16(528U, 0x0001U); // VWC
                    } else if (cns == 0U) {
                        if (nsid != 1U) {
                            sc = 0x000BU; // Invalid Namespace
                        } else {
                            const uint64_t totalBytes = diskBackingBytes();
                            const uint64_t totalLbas = totalBytes >> lbaShift_;
                            putLe64(0U, totalLbas);
                            putLe64(8U, totalLbas);
                            putLe64(16U, totalLbas);
                            id[25] = 0U; // NLBAF (1 format)
                            id[26] = 0U; // FLBAS = LBAF0
                            id[128 + 2] = static_cast<uint8_t>(lbaShift_); // LBADS
                        }
                    } else if (cns == 2U) {
                        if (nsid < 1U) {
                            putLe32(0U, 1U);
                        }
                    } else {
                        sc = 0x0002U;
                    }
                    if (sc == 0U && !transferNvmePrpDataLocked(prp1, prp2, id.data(), id.size(), true)) {
                        sc = 0x0004U;
                    }
                    break;
                }
                case 0x08U: // Abort
                    res = 0U;
                    break;
                case 0x09U: { // Set Features
                    const uint8_t fid = static_cast<uint8_t>(cdw10 & 0xFFU);
                    if (fid == 0x07U) {
                        res = ep.numQueuesFeature;
                    } else if (fid == 0x06U) {
                        ep.writeCacheFeature = cdw11 & 1U;
                        res = ep.writeCacheFeature;
                    } else if (fid == 0x08U) {
                        ep.irqCoalescingFeature = cdw11;
                        res = cdw11;
                    } else if (fid == 0x0BU) {
                        ep.asyncEventCfgFeature = cdw11;
                        res = cdw11;
                    } else {
                        res = cdw11;
                    }
                    break;
                }
                case 0x0AU: { // Get Features
                    const uint8_t fid = static_cast<uint8_t>(cdw10 & 0xFFU);
                    if (fid == 0x07U) res = ep.numQueuesFeature;
                    else if (fid == 0x06U) res = ep.writeCacheFeature;
                    else if (fid == 0x08U) res = ep.irqCoalescingFeature;
                    else if (fid == 0x0BU) res = ep.asyncEventCfgFeature;
                    else res = 0U;
                    break;
                }
                case 0x0CU: // Async Event Request - keep pending per NVMe spec
                    skipCqe = true;
                    break;
                default:
                    sc = 0x0001U; // Invalid Command Opcode
                    break;
            }
            if (!skipCqe) {
                postCqe(0U, 0U, static_cast<uint16_t>(qp.sqHead), cid, res, sc);
            }
        } else {
            uint32_t res = 0U;
            uint16_t sc = 0U;
            const uint64_t lbaBytes = 1ULL << lbaShift_;
            const uint64_t totalLbas = diskBackingBytes() >> lbaShift_;
            switch (opcode) {
                case 0x00U: // Flush
                    break;
                case 0x01U: // Write
                case 0x02U: { // Read
                    if (nsid != 1U) {
                        sc = 0x000BU;
                        break;
                    }
                    const uint64_t slba = static_cast<uint64_t>(cdw10) | (static_cast<uint64_t>(cdw11) << 32);
                    const uint32_t nlb = (cdw12 & 0xFFFFU) + 1U;
                    const uint64_t xferBytes = static_cast<uint64_t>(nlb) * lbaBytes;
                    if (nlb == 0U || slba + nlb > totalLbas || xferBytes > (8ULL * 1024ULL * 1024ULL)) {
                        sc = 0x0080U; // LBA Out of Range
                        break;
                    }
                    std::vector<uint8_t> ioBuf(static_cast<size_t>(xferBytes), 0U);
                    if (opcode == 0x02U) {
                        if (!diskReadBytes(slba * lbaBytes, ioBuf.data(), ioBuf.size())) {
                            sc = 0x0281U;
                        } else if (!transferNvmePrpDataLocked(prp1, prp2, ioBuf.data(), ioBuf.size(), true)) {
                            sc = 0x0004U;
                        }
                    } else {
                        if (!transferNvmePrpDataLocked(prp1, prp2, ioBuf.data(), ioBuf.size(), false)) {
                            sc = 0x0004U;
                        } else if (!diskWriteBytes(slba * lbaBytes, ioBuf.data(), ioBuf.size())) {
                            sc = 0x0282U;
                        }
                    }
                    break;
                }
                case 0x08U: { // Write Zeroes
                    if (nsid != 1U) {
                        sc = 0x000BU;
                        break;
                    }
                    const uint64_t slba = static_cast<uint64_t>(cdw10) | (static_cast<uint64_t>(cdw11) << 32);
                    const uint32_t nlb = (cdw12 & 0xFFFFU) + 1U;
                    const uint64_t xferBytes = static_cast<uint64_t>(nlb) * lbaBytes;
                    if (slba + nlb > totalLbas || xferBytes > (8ULL * 1024ULL * 1024ULL)) {
                        sc = 0x0080U;
                    } else {
                        std::vector<uint8_t> zeros(static_cast<size_t>(xferBytes), 0U);
                        if (!diskWriteBytes(slba * lbaBytes, zeros.data(), zeros.size())) {
                            sc = 0x0282U;
                        }
                    }
                    break;
                }
                case 0x09U: // Dataset Management (Deallocate)
                    break;
                default:
                    sc = 0x0001U;
                    break;
            }
            postCqe(qid, qid, static_cast<uint16_t>(qp.sqHead), cid, res, sc);
        }
    }
}

uint64_t D10ApMachine::readNvmeBar0Mmio(uint64_t offset, uint8_t sizeBytes) {
    std::lock_guard<std::mutex> ioLock(ioMutex_);
    const auto& ep = apcieState_.nvme;
    const uint64_t aligned = offset & ~0x3ULL;

    auto readDword = [&](uint64_t wOff) -> uint32_t {
        switch (wOff) {
            // CAP: MQES=255 (256), CQR=1, TO=0x28, DSTRD=0, CSS=NVM(1), MPSMIN=0(4K), MPSMAX=4(64K)
            case 0x0000ULL: return 0x280100FFU;
            case 0x0004ULL: return 0x00400020U;
            case 0x0008ULL: return 0x00010200U; // VS 1.2
            case 0x000CULL: return ep.intMask;
            case 0x0010ULL: return ep.intMask;
            case 0x0014ULL: return ep.cc;
            case 0x001CULL: return ep.csts;
            case 0x0024ULL: return ep.aqa;
            case 0x0028ULL: return static_cast<uint32_t>(ep.asq & 0xFFFFFFFFULL);
            case 0x002CULL: return static_cast<uint32_t>((ep.asq >> 32) & 0xFFFFFFFFULL);
            case 0x0030ULL: return static_cast<uint32_t>(ep.acq & 0xFFFFFFFFULL);
            case 0x0034ULL: return static_cast<uint32_t>((ep.acq >> 32) & 0xFFFFFFFFULL);
            default: {
                auto it = ep.vendorRegs.find(wOff);
                return (it != ep.vendorRegs.end()) ? it->second : 0U;
            }
        }
    };

    const uint32_t lo = readDword(aligned);
    uint64_t val = lo;
    if (sizeBytes == 8U) {
        val = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(readDword(aligned + 4ULL)) << 32);
    } else if (sizeBytes < 4U) {
        const uint32_t shift = static_cast<uint32_t>((offset & 3ULL) * 8ULL);
        const uint32_t mask = (sizeBytes == 1U) ? 0xFFU : 0xFFFFU;
        val = (lo >> shift) & mask;
    }

    if (apcieState_.nvme.mmioLogCount < 48U) {
        apcieState_.nvme.mmioLogCount++;
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "[NVME_BAR0_RD] off=0x%llx sz=%u -> 0x%llx",
                      static_cast<unsigned long long>(offset), sizeBytes,
                      static_cast<unsigned long long>(val));
        DualLogger::instance().log(LogStream::UartKernel, buf);
    }
    return val;
}

void D10ApMachine::writeNvmeBar0Mmio(uint64_t offset, uint64_t value, uint8_t sizeBytes) {
    std::vector<uint32_t> irqsToRaise;
    {
        std::lock_guard<std::mutex> ioLock(ioMutex_);
        auto& ep = apcieState_.nvme;
        const uint64_t aligned = offset & ~0x3ULL;

        auto writeDword = [&](uint64_t wOff, uint32_t dw) {
            if (wOff >= 0x1000ULL && wOff < 0x1000ULL + ep.queues.size() * 8ULL) {
                const uint32_t idx = static_cast<uint32_t>((wOff - 0x1000ULL) / 4ULL);
                const uint16_t qid = static_cast<uint16_t>(idx / 2U);
                const bool isCq = (idx & 1U) != 0U;
                auto& qp = ep.queues[qid];
                if (!isCq) {
                    if (qp.sqActive && qp.sqSize > 0U) {
                        qp.sqTail = dw % qp.sqSize;
                        processNvmeSubmissionQueueLocked(qid, irqsToRaise);
                    }
                } else {
                    if (qp.cqActive && qp.cqSize > 0U) {
                        qp.cqHead = dw % qp.cqSize;
                    }
                }
                return;
            }
            switch (wOff) {
                case 0x000CULL: ep.intMask |= dw; break;
                case 0x0010ULL: ep.intMask &= ~dw; break;
                case 0x0014ULL: {
                    const uint32_t oldCc = ep.cc;
                    ep.cc = dw;
                    const bool wasEn = (oldCc & 1U) != 0U;
                    const bool nowEn = (dw & 1U) != 0U;
                    const uint32_t shn = (dw >> 14) & 3U;
                    if (shn != 0U) {
                        ep.csts = (ep.csts & ~0xCU) | (2U << 2); // SHST = Shutdown Complete
                    }
                    if (!wasEn && nowEn) {
                        ep.pageShift = 12U + ((dw >> 7) & 0xFU);
                        ep.iosqes = ((dw >> 16) & 0xFU) ? ((dw >> 16) & 0xFU) : 6U;
                        ep.iocqes = ((dw >> 20) & 0xFU) ? ((dw >> 20) & 0xFU) : 4U;
                        auto& q0 = ep.queues[0];
                        q0.sqBase = ep.asq;
                        q0.cqBase = ep.acq;
                        q0.sqSize = (ep.aqa & 0xFFFU) + 1U;
                        q0.cqSize = ((ep.aqa >> 16) & 0xFFFU) + 1U;
                        q0.sqHead = 0U;
                        q0.sqTail = 0U;
                        q0.cqHead = 0U;
                        q0.cqTail = 0U;
                        q0.cqPhase = 1U;
                        q0.sqActive = (q0.sqSize >= 2U && q0.sqBase != 0ULL);
                        q0.cqActive = (q0.cqSize >= 2U && q0.cqBase != 0ULL);
                        q0.cqIrqEnabled = true;
                        ep.csts = 1U; // CSTS.RDY = 1
                    } else if (wasEn && !nowEn) {
                        ep.csts &= ~1U;
                        for (size_t i = 0; i < ep.queues.size(); ++i) {
                            ep.queues[i].sqActive = false;
                            ep.queues[i].cqActive = false;
                        }
                    }
                    break;
                }
                case 0x0020ULL:
                    if (dw == 0x4E564D65U) {
                        ep.cc = 0U;
                        ep.csts = 0U;
                    }
                    break;
                case 0x0024ULL: ep.aqa = dw; break;
                case 0x0028ULL: ep.asq = (ep.asq & 0xFFFFFFFF00000000ULL) | static_cast<uint64_t>(dw); break;
                case 0x002CULL: ep.asq = (ep.asq & 0x00000000FFFFFFFFULL) | (static_cast<uint64_t>(dw) << 32); break;
                case 0x0030ULL: ep.acq = (ep.acq & 0xFFFFFFFF00000000ULL) | static_cast<uint64_t>(dw); break;
                case 0x0034ULL: ep.acq = (ep.acq & 0x00000000FFFFFFFFULL) | (static_cast<uint64_t>(dw) << 32); break;
                default: ep.vendorRegs[wOff] = dw; break;
            }
        };

        if (sizeBytes == 8U) {
            writeDword(aligned, static_cast<uint32_t>(value & 0xFFFFFFFFULL));
            writeDword(aligned + 4ULL, static_cast<uint32_t>((value >> 32) & 0xFFFFFFFFULL));
        } else if (sizeBytes < 4U) {
            const uint32_t shift = static_cast<uint32_t>((offset & 3ULL) * 8ULL);
            const uint32_t mask = ((sizeBytes == 1U) ? 0xFFU : 0xFFFFU) << shift;
            const uint32_t laneVal = (static_cast<uint32_t>(value) << shift) & mask;
            if (aligned == 0x000CULL || aligned == 0x0010ULL) {
                writeDword(aligned, laneVal);
            } else {
                uint32_t cur = 0U;
                switch (aligned) {
                    case 0x0014ULL: cur = ep.cc; break;
                    case 0x0024ULL: cur = ep.aqa; break;
                    case 0x0028ULL: cur = static_cast<uint32_t>(ep.asq & 0xFFFFFFFFULL); break;
                    case 0x002CULL: cur = static_cast<uint32_t>((ep.asq >> 32) & 0xFFFFFFFFULL); break;
                    case 0x0030ULL: cur = static_cast<uint32_t>(ep.acq & 0xFFFFFFFFULL); break;
                    case 0x0034ULL: cur = static_cast<uint32_t>((ep.acq >> 32) & 0xFFFFFFFFULL); break;
                    default: {
                        auto it = ep.vendorRegs.find(aligned);
                        if (it != ep.vendorRegs.end()) cur = it->second;
                        break;
                    }
                }
                writeDword(aligned, (cur & ~mask) | laneVal);
            }
        } else {
            writeDword(aligned, static_cast<uint32_t>(value & 0xFFFFFFFFULL));
        }

        if (apcieState_.nvme.mmioLogCount < 48U && offset < 0x1000ULL) {
            apcieState_.nvme.mmioLogCount++;
            char buf[160];
            std::snprintf(buf, sizeof(buf),
                          "[NVME_BAR0_WR] off=0x%llx sz=%u val=0x%llx (csts=0x%x)",
                          static_cast<unsigned long long>(offset), sizeBytes,
                          static_cast<unsigned long long>(value), apcieState_.nvme.csts);
            DualLogger::instance().log(LogStream::UartKernel, buf);
        }
    }

    for (uint32_t irq : irqsToRaise) {
        raiseAicIrq(irq);
    }
}

void D10ApMachine::recheckPendingDeviceIrqsAfterUnmask(const std::array<uint32_t, 16>& unmaskedWords) {
    auto isInUnmasked = [&](uint32_t irq) -> bool {
        const uint32_t w = irq / 32U;
        const uint32_t b = irq % 32U;
        return w < unmaskedWords.size() && ((unmaskedWords[w] & (1U << b)) != 0U);
    };

    std::vector<uint32_t> toRaise;
    {
        std::lock_guard<std::mutex> ioLock(ioMutex_);
        const auto& ep = apcieState_.nvme;
        for (size_t qid = 0; qid < ep.queues.size(); ++qid) {
            const auto& qp = ep.queues[qid];
            if (qp.cqActive && qp.cqHead != qp.cqTail) {
                std::vector<uint32_t> cand;
                collectNvmeIrqsLocked((qid == 0U) ? 0U : qp.irqVector, cand);
                for (uint32_t irq : cand) {
                    if (isInUnmasked(irq)) toRaise.push_back(irq);
                }
            }
        }
        if (disp0State_.vblPending) {
            for (uint32_t irq : disp0State_.interrupts) {
                if (isInUnmasked(irq)) toRaise.push_back(irq);
            }
        }
    }
    for (uint32_t irq : toRaise) {
        raiseAicIrq(irq);
    }
}

void D10ApMachine::maybeDetectDisp0SurfaceLocked(Disp0RegionState& reg, uint64_t offAligned,
                                                 uint64_t rawVal, uint8_t sizeBytes) {
    if (guestRam_ == nullptr || guestRamSize_ == 0U) return;
    const size_t minFbBytes = static_cast<size_t>(kGuestFbWidth) * static_cast<size_t>(kGuestFbHeight) * 4U;
    const uint64_t minSafeOff = (loadedKernel_.topOfKernelPhys > kGuestDramBase)
        ? (loadedKernel_.topOfKernelPhys - kGuestDramBase)
        : 0x08000000ULL;

    auto acceptSurfacePa = [&](uint64_t candidatePa) -> bool {
        if ((candidatePa & 0xFFFULL) != 0ULL) return false;
        if (candidatePa < kGuestDramBase) return false;
        const uint64_t off = candidatePa - kGuestDramBase;
        if (off < minSafeOff) return false;
        const size_t curStride = std::max<size_t>(
            static_cast<size_t>(kGuestFbWidth) * 4U,
            static_cast<size_t>(fbStrideBytes_.load(std::memory_order_relaxed)));
        const size_t needBytes = curStride * static_cast<size_t>(kGuestFbHeight);
        if (off + needBytes > guestRamSize_ && off + minFbBytes > guestRamSize_) return false;
        if (disp0State_.lastSurfaceAddr != candidatePa) {
            disp0State_.lastSurfaceAddr = candidatePa;
            fbOffset_.store(off, std::memory_order_release);
            char buf[160];
            std::snprintf(buf, sizeof(buf),
                          "[IOMFB_DISP0] Active FB surface updated -> PA=0x%llx (off=0x%llx, stride=%u)",
                          static_cast<unsigned long long>(candidatePa),
                          static_cast<unsigned long long>(off),
                          fbStrideBytes_.load(std::memory_order_relaxed));
            DualLogger::instance().log(LogStream::Metal2Gles, buf);
        }
        return true;
    };

    // Detect stride values in sane 32-bit range for 750px wide RGBx32 (e.g. 3000..4096 aligned to 16)
    if (sizeBytes <= 4U && rawVal >= (kGuestFbWidth * 4ULL) && rawVal <= 8192ULL && (rawVal & 0xFULL) == 0ULL) {
        const uint32_t newStride = static_cast<uint32_t>(rawVal);
        const uint64_t curOff = fbOffset_.load(std::memory_order_relaxed);
        if (curOff + static_cast<size_t>(newStride) * kGuestFbHeight <= guestRamSize_) {
            fbStrideBytes_.store(newStride, std::memory_order_release);
            disp0State_.strideBytes = newStride;
        }
    }

    if (sizeBytes == 8U && acceptSurfacePa(rawVal)) {
        return;
    }

    // Check paired 32-bit writes (adjacent DWORD pair)
    const uint64_t pairBase = offAligned & ~0x7ULL;
    const uint32_t lo = reg.regs.count(pairBase) ? reg.regs[pairBase] : 0U;
    const uint32_t hi = reg.regs.count(pairBase + 4ULL) ? reg.regs[pairBase + 4ULL] : 0U;
    const uint64_t paired = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
    if (acceptSurfacePa(paired)) {
        return;
    }

    // Check DART IOVA (disp0 uses dart-disp0 IOVA < kGuestDramBase)
    if (rawVal >= 0x4000ULL && rawVal < kGuestDramBase && (rawVal & 0xFFFULL) == 0ULL) {
        const uint64_t translated = translateDmaAddrLocked(rawVal, true);
        if (translated != rawVal && acceptSurfacePa(translated)) {
            return;
        }
    }
    if (paired >= 0x4000ULL && paired < kGuestDramBase && (paired & 0xFFFULL) == 0ULL) {
        const uint64_t translated = translateDmaAddrLocked(paired, true);
        if (translated != paired && acceptSurfacePa(translated)) {
            return;
        }
    }
}

uint64_t D10ApMachine::readDisp0Mmio(size_t regionIdx, uint64_t offset, uint8_t sizeBytes) {
    std::lock_guard<std::mutex> ioLock(ioMutex_);
    if (regionIdx >= disp0State_.regions.size()) return 0ULL;
    const auto& reg = disp0State_.regions[regionIdx];
    const uint64_t aligned = offset & ~0x3ULL;

    auto readWord = [&](uint64_t wOff) -> uint32_t {
        auto it = reg.regs.find(wOff);
        if (it != reg.regs.end()) return it->second;
        // Report clean non-busy idle/ready state for unwritten disp0 status registers
        return 0U;
    };

    const uint32_t lo = readWord(aligned);
    if (sizeBytes == 8U) {
        return static_cast<uint64_t>(lo) | (static_cast<uint64_t>(readWord(aligned + 4ULL)) << 32);
    }
    if (sizeBytes < 4U) {
        const uint32_t shift = static_cast<uint32_t>((offset & 3ULL) * 8ULL);
        const uint32_t mask = (sizeBytes == 1U) ? 0xFFU : 0xFFFFU;
        return (lo >> shift) & mask;
    }
    return lo;
}

void D10ApMachine::writeDisp0Mmio(size_t regionIdx, uint64_t offset, uint64_t value, uint8_t sizeBytes) {
    std::lock_guard<std::mutex> ioLock(ioMutex_);
    if (regionIdx >= disp0State_.regions.size()) return;
    auto& reg = disp0State_.regions[regionIdx];
    const uint64_t aligned = offset & ~0x3ULL;

    auto writeWord = [&](uint64_t wOff, uint32_t dw) {
        reg.regs[wOff] = dw;
    };

    if (sizeBytes == 8U) {
        writeWord(aligned, static_cast<uint32_t>(value & 0xFFFFFFFFULL));
        writeWord(aligned + 4ULL, static_cast<uint32_t>((value >> 32) & 0xFFFFFFFFULL));
    } else {
        uint32_t nextWord = static_cast<uint32_t>(value & 0xFFFFFFFFULL);
        if (sizeBytes < 4U) {
            const uint32_t shift = static_cast<uint32_t>((offset & 3ULL) * 8ULL);
            const uint32_t mask = ((sizeBytes == 1U) ? 0xFFU : 0xFFFFU) << shift;
            const uint32_t cur = reg.regs.count(aligned) ? reg.regs[aligned] : 0U;
            nextWord = (cur & ~mask) | ((nextWord << shift) & mask);
        }
        writeWord(aligned, nextWord);
    }
    disp0State_.vblPending = false;
    maybeDetectDisp0SurfaceLocked(reg, aligned, value, sizeBytes);

    if (disp0State_.mmioLogCount < 40U) {
        disp0State_.mmioLogCount++;
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "[DISP0_WR] %s+0x%llx sz=%u val=0x%llx",
                      reg.label.c_str(), static_cast<unsigned long long>(offset),
                      sizeBytes, static_cast<unsigned long long>(value));
        DualLogger::instance().log(LogStream::Metal2Gles, buf);
    }
}

uint64_t D10ApMachine::readTempSensorMmio(size_t regionIdx, uint64_t offset, uint8_t sizeBytes) {
    std::lock_guard<std::mutex> ioLock(ioMutex_);
    if (regionIdx >= tempSensors_.size()) return 0x80010201ULL;
    const auto& ts = tempSensors_[regionIdx];
    const uint64_t aligned = offset & ~0x3ULL;
    auto it = ts.regs.find(aligned);
    const uint32_t stored = (it != ts.regs.end()) ? it->second : 0U;
    // Report sensor enabled (bit 31, bit 16, bit 0) + nominal ~32C ADC code (0x201) + not busy/fault (bit 30 = 0)
    const uint32_t activeWord = (stored & ~0x40000000U) | 0x80010201U;
    if (sizeBytes == 8U) {
        return static_cast<uint64_t>(activeWord) | (static_cast<uint64_t>(activeWord) << 32);
    }
    if (sizeBytes < 4U) {
        const uint32_t shift = static_cast<uint32_t>((offset & 3ULL) * 8ULL);
        const uint32_t mask = (sizeBytes == 1U) ? 0xFFU : 0xFFFFU;
        return (activeWord >> shift) & mask;
    }
    return activeWord;
}

void D10ApMachine::writeTempSensorMmio(size_t regionIdx, uint64_t offset, uint64_t value, uint8_t sizeBytes) {
    std::lock_guard<std::mutex> ioLock(ioMutex_);
    if (regionIdx >= tempSensors_.size()) return;
    auto& ts = tempSensors_[regionIdx];
    const uint64_t aligned = offset & ~0x3ULL;
    if (sizeBytes == 8U) {
        ts.regs[aligned] = static_cast<uint32_t>(value & 0xFFFFFFFFULL);
        ts.regs[aligned + 4ULL] = static_cast<uint32_t>((value >> 32) & 0xFFFFFFFFULL);
    } else {
        uint32_t nextWord = static_cast<uint32_t>(value & 0xFFFFFFFFULL);
        if (sizeBytes < 4U) {
            const uint32_t shift = static_cast<uint32_t>((offset & 3ULL) * 8ULL);
            const uint32_t mask = ((sizeBytes == 1U) ? 0xFFU : 0xFFFFU) << shift;
            const uint32_t cur = ts.regs.count(aligned) ? ts.regs[aligned] : 0U;
            nextWord = (cur & ~mask) | ((nextWord << shift) & mask);
        }
        ts.regs[aligned] = nextWord;
    }
}

uint64_t D10ApMachine::readNvmeMmio(uint64_t offset) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    uint64_t backingBytes = 0ULL;
    {
        std::lock_guard<std::mutex> ioLock(ioMutex_);
        backingBytes = diskBackingBytes();
    }
    const uint64_t sectors = backingBytes / 512ULL;

    switch (offset) {
        case 0x0000: return 0x454D564EULL;
        case 0x0004: return (backingBytes > 0) ? nvmeRegs_.lastStatus : 0ULL;
        case 0x0008: return sectors & 0xFFFFFFFFULL;
        case 0x000C: return (sectors >> 32) & 0xFFFFFFFFULL;
        case 0x0010: return nvmeRegs_.lba & 0xFFFFFFFFULL;
        case 0x0014: return (nvmeRegs_.lba >> 32) & 0xFFFFFFFFULL;
        case 0x0018: return nvmeRegs_.dmaPhys & 0xFFFFFFFFULL;
        case 0x001C: return (nvmeRegs_.dmaPhys >> 32) & 0xFFFFFFFFULL;
        case 0x0020: return nvmeRegs_.sectorCount;
        default: return 0ULL;
    }
}

void D10ApMachine::writeNvmeMmio(uint64_t offset, uint64_t value) {
    bool triggerRead = false;
    uint64_t lba = 0;
    uint64_t dmaPhys = 0;
    uint32_t secCount = 0;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        switch (offset) {
            case 0x0010:
                nvmeRegs_.lba = (nvmeRegs_.lba & 0xFFFFFFFF00000000ULL) | (value & 0xFFFFFFFFULL);
                break;
            case 0x0014:
                nvmeRegs_.lba = (nvmeRegs_.lba & 0x00000000FFFFFFFFULL) | ((value & 0xFFFFFFFFULL) << 32);
                break;
            case 0x0018:
                nvmeRegs_.dmaPhys = (nvmeRegs_.dmaPhys & 0xFFFFFFFF00000000ULL) | (value & 0xFFFFFFFFULL);
                break;
            case 0x001C:
                nvmeRegs_.dmaPhys = (nvmeRegs_.dmaPhys & 0x00000000FFFFFFFFULL) | ((value & 0xFFFFFFFFULL) << 32);
                break;
            case 0x0020:
                nvmeRegs_.sectorCount = std::min<uint32_t>(static_cast<uint32_t>(value), 1024U);
                break;
            case 0x0024:
                if (value == 1ULL && nvmeRegs_.sectorCount > 0) {
                    triggerRead = true;
                    lba = nvmeRegs_.lba;
                    dmaPhys = nvmeRegs_.dmaPhys;
                    secCount = nvmeRegs_.sectorCount;
                }
                break;
            default:
                break;
        }
    }

    if (!triggerRead) return;

    const size_t byteLen = static_cast<size_t>(secCount) * 512U;
    const uint64_t fileOff = lba * 512ULL;
    if (guestRam_ != nullptr && dmaPhys >= kGuestDramBase &&
        dmaPhys + byteLen <= kGuestDramBase + guestRamSize_) {
        const uint64_t ramOff = dmaPhys - kGuestDramBase;
        bool ok = false;
        {
            std::lock_guard<std::mutex> ioLock(ioMutex_);
            ok = diskReadBytes(fileOff, guestRam_ + ramOff, byteLen);
        }
        if (ok) {
            markRamDirty(ramOff, byteLen);
            invalidateExclusiveOnWrite(dmaPhys, byteLen, nullptr);
        }
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            nvmeRegs_.lastStatus = ok ? 1U : 2U;
        }
        raiseAicIrq(33);
    }
}

uint64_t D10ApMachine::readSlirpNicMmio(uint64_t offset) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    const auto st = slirp_.stats();
    switch (offset) {
        case 0x0000: return 0x50524C53ULL;
        case 0x0004: return st.enabled ? 1ULL : 0ULL;
        case 0x0008: return 0x0A00020FULL;
        case 0x0020: {
            if (slirpNicRegs_.stagedRxFrame.empty()) {
                std::vector<uint8_t> rx;
                if (slirp_.popRxFrame(rx)) {
                    slirpNicRegs_.stagedRxFrame = std::move(rx);
                }
            }
            return static_cast<uint64_t>(slirpNicRegs_.stagedRxFrame.size());
        }
        default: return 0ULL;
    }
}

void D10ApMachine::writeSlirpNicMmio(uint64_t offset, uint64_t value) {
    std::vector<uint8_t> txFrame;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        switch (offset) {
            case 0x000C:
                slirpNicRegs_.txDmaPhys = (slirpNicRegs_.txDmaPhys & 0xFFFFFFFF00000000ULL) | (value & 0xFFFFFFFFULL);
                break;
            case 0x0010:
                slirpNicRegs_.txDmaPhys = (slirpNicRegs_.txDmaPhys & 0x00000000FFFFFFFFULL) | ((value & 0xFFFFFFFFULL) << 32);
                break;
            case 0x0014: {
                const uint32_t len = std::min<uint32_t>(static_cast<uint32_t>(value), 2048U);
                if (len >= 14 && guestRam_ != nullptr &&
                    slirpNicRegs_.txDmaPhys >= kGuestDramBase &&
                    slirpNicRegs_.txDmaPhys + len <= kGuestDramBase + guestRamSize_) {
                    const uint64_t ramOff = slirpNicRegs_.txDmaPhys - kGuestDramBase;
                    txFrame.assign(guestRam_ + ramOff, guestRam_ + ramOff + len);
                }
                break;
            }
            case 0x0018:
                slirpNicRegs_.rxDmaPhys = (slirpNicRegs_.rxDmaPhys & 0xFFFFFFFF00000000ULL) | (value & 0xFFFFFFFFULL);
                break;
            case 0x001C:
                slirpNicRegs_.rxDmaPhys = (slirpNicRegs_.rxDmaPhys & 0x00000000FFFFFFFFULL) | ((value & 0xFFFFFFFFULL) << 32);
                break;
            case 0x0024: {
                const auto& rx = slirpNicRegs_.stagedRxFrame;
                if (!rx.empty() && guestRam_ != nullptr &&
                    slirpNicRegs_.rxDmaPhys >= kGuestDramBase &&
                    slirpNicRegs_.rxDmaPhys + rx.size() <= kGuestDramBase + guestRamSize_) {
                    const uint64_t ramOff = slirpNicRegs_.rxDmaPhys - kGuestDramBase;
                    std::memcpy(guestRam_ + ramOff, rx.data(), rx.size());
                    markRamDirty(ramOff, rx.size());
                    invalidateExclusiveOnWrite(slirpNicRegs_.rxDmaPhys, rx.size(), nullptr);
                    slirpNicRegs_.stagedRxFrame.clear();
                }
                break;
            }
            default:
                break;
        }
    }

    if (!txFrame.empty()) {
        slirp_.inputGuestFrame(txFrame);
    }
}

uint64_t D10ApMachine::readWdtMmio(uint64_t offset, uint8_t sizeBytes) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    const size_t wordIdx = static_cast<size_t>((offset >> 2) & 0x7FU);
    if (offset >= wdtRegs_.regs.size() * sizeof(uint32_t)) {
        return 0ULL;
    }
    const uint32_t lo = wdtRegs_.regs[wordIdx];
    if (sizeBytes == 8U && (wordIdx + 1U) < wdtRegs_.regs.size()) {
        const uint32_t hi = wdtRegs_.regs[wordIdx + 1U];
        return static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
    }
    if (sizeBytes < 4U) {
        const uint32_t shift = static_cast<uint32_t>((offset & 3ULL) * 8ULL);
        const uint32_t mask = (sizeBytes == 1U) ? 0xFFU : 0xFFFFU;
        return (lo >> shift) & mask;
    }
    return lo;
}

void D10ApMachine::writeWdtMmio(uint64_t offset, uint64_t value, uint8_t sizeBytes) {
    bool shouldLogInit = false;
    uint64_t wdtBaseSnapshot = 0ULL;
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        wdtBaseSnapshot = wdtRegs_.basePhys;
        if (!wdtRegs_.initializedLogged) {
            wdtRegs_.initializedLogged = true;
            shouldLogInit = true;
        }
        if (offset < wdtRegs_.regs.size() * sizeof(uint32_t)) {
            const size_t wordIdx = static_cast<size_t>((offset >> 2) & 0x7FU);
            if (sizeBytes == 8U) {
                wdtRegs_.regs[wordIdx] = static_cast<uint32_t>(value & 0xFFFFFFFFULL);
                if (wordIdx + 1U < wdtRegs_.regs.size()) {
                    wdtRegs_.regs[wordIdx + 1U] = static_cast<uint32_t>((value >> 32) & 0xFFFFFFFFULL);
                }
            } else {
                uint32_t nextWord = static_cast<uint32_t>(value & 0xFFFFFFFFULL);
                if (sizeBytes < 4U) {
                    const uint32_t shift = static_cast<uint32_t>((offset & 3ULL) * 8ULL);
                    const uint32_t mask = ((sizeBytes == 1U) ? 0xFFU : 0xFFFFU) << shift;
                    nextWord = (wdtRegs_.regs[wordIdx] & ~mask) | ((nextWord << shift) & mask);
                }
                // Clear W1C status bits in WDT_CTL registers (+0x0C Chip, +0x1C Sys) without triggering reset
                if (offset == 0x000CUL || offset == 0x001CUL) {
                    const uint32_t clearBits = nextWord & 0x0000000AU; // bit1 INT_STATUS, bit3 RST_STATUS
                    nextWord = (nextWord & ~0x0000000AU) | (wdtRegs_.regs[wordIdx] & 0x0000000AU & ~clearBits);
                }
                wdtRegs_.regs[wordIdx] = nextWord;
            }
        }
    }
    if (shouldLogInit) {
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "[WDT_MMIO] AppleS5L8960XWatchDogTimer MMIO write @ +0x%llx (base=0x%llx val=0x%llx)",
                      static_cast<unsigned long long>(offset),
                      static_cast<unsigned long long>(wdtBaseSnapshot),
                      static_cast<unsigned long long>(value));
        DualLogger::instance().log(LogStream::UartKernel, buf);
    }
}

void D10ApMachine::flushUartChar(char ch) {
    if (ch == '\r') return;
    if (ch == '\n') {
        if (!uartLineBuf_.empty()) {
            const std::string completed = uartLineBuf_;
            uartLineBuf_.clear();
            uartLinesCount_++;
            DualLogger::instance().log(LogStream::UartKernel, completed);
            watchdog_.onUartLine(completed);
        }
    } else if (uartLineBuf_.size() < 512) {
        uartLineBuf_.push_back(ch);
    }
}

void D10ApMachine::handleUartWrite(uint64_t offset, uint32_t value) {
    if (offset == 0x020) {
        flushUartChar(static_cast<char>(value & 0xFFU));
    } else if (offset <= 0x01C) {
        uartRegs_[static_cast<size_t>((offset >> 2) & 7U)] = value;
    } else if (offset == 0x028) {
        uartRegs_[6] = value;
    } else if (offset == 0x02C) {
        uartRegs_[7] = value;
    }
}

uint64_t D10ApMachine::readPhysicalAtPa(uint64_t paddr, uint8_t sizeBytes, const Arm64VcpuState* cpu) {
    if (paddr >= kGuestDramBase && paddr + sizeBytes <= kGuestDramBase + guestRamSize_) {
        const uint64_t off = paddr - kGuestDramBase;
        uint64_t val = 0;
        std::memcpy(&val, guestRam_ + off, sizeBytes);
        return val;
    }

    if (paddr >= kD10ApUart0Base && paddr < kD10ApUart0Base + kD10ApUart0Size) {
        const uint64_t off = paddr - kD10ApUart0Base;
        if (off == 0x010) return 0x6ULL; // UTRSTAT: Tx buffer empty + transmitter empty
        if (off == 0x018) return 0x0ULL; // UFSTAT: Tx/Rx FIFO empty, not full
        if (off == 0x01C) return 0x1ULL; // UMSTAT: CTS asserted
        if (off <= 0x00C) return uartRegs_[static_cast<size_t>((off >> 2) & 7U)];
        if (off == 0x028) return uartRegs_[6];
        if (off == 0x02C) return uartRegs_[7];
        return 0;
    }

    if (paddr >= aicRegs_.basePhys && paddr < aicRegs_.basePhys + aicRegs_.sizeBytes) {
        const uint64_t off = paddr - aicRegs_.basePhys;
        if (off == 0x0000) return (1ULL << 16) | static_cast<uint64_t>(aic_.numExtInts);
        if (off == 0x0004) return (1ULL << 16) | static_cast<uint64_t>(aic_.numExtInts);
        if (off == 0x0010 || off == 0x2000) return cpu ? cpu->cpuId : 0ULL;
        if (off == 0x2004) return popAicIrq();
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (off >= 0x3000 && off < 0x3800) {
            return aic_.targetCpu[static_cast<size_t>((off - 0x3000) / 4)];
        }
        if ((off >= 0x4000 && off < 0x4040) || (off >= 0x4080 && off < 0x40C0) ||
            (off >= 0x4200 && off < 0x4240)) {
            const size_t w = static_cast<size_t>((off & 0x3FULL) / 4);
            return aic_.irqPending[w];
        }
        if ((off >= 0x4100 && off < 0x4140) || (off >= 0x4180 && off < 0x41C0)) {
            const size_t w = static_cast<size_t>((off & 0x3FULL) / 4);
            return aic_.irqMask[w];
        }
        return 0;
    }

    if (paddr >= kD10ApTimerBase && paddr < kD10ApTimerBase + kD10ApTimerSize) {
        const uint64_t off = paddr - kD10ApTimerBase;
        const uint64_t ticks = monotonicCounterTicks();
        if ((off & 7ULL) == 4ULL && sizeBytes <= 4U) {
            return ticks >> 32;
        }
        return ticks;
    }

    if (paddr >= wdtRegs_.basePhys && paddr < wdtRegs_.basePhys + wdtRegs_.sizeBytes) {
        return readWdtMmio(paddr - wdtRegs_.basePhys, sizeBytes);
    }

    // Check DT-discovered hardware before generic SoC paravirt/synthetic MMIO apertures
    {
        uint64_t ecamBase = 0ULL;
        uint64_t ecamSize = 0ULL;
        uint64_t nvmeBar0 = 0ULL;
        size_t hitApcieIdx = SIZE_MAX;
        uint64_t hitApcieOff = 0ULL;
        size_t hitDartIdx = SIZE_MAX;
        uint64_t hitDartOff = 0ULL;
        size_t hitDispIdx = SIZE_MAX;
        uint64_t hitDispOff = 0ULL;
        size_t hitTempIdx = SIZE_MAX;
        uint64_t hitTempOff = 0ULL;
        const uint64_t pmgrPsStart = (loadedKernel_.hasPmgrNode)
            ? ((loadedKernel_.pmgrRegPhys != 0ULL) ? (loadedKernel_.pmgrRegPhys + 0x80000ULL) : 0x20E080000ULL)
            : 0ULL;
        const bool isPmgrPsOverride = loadedKernel_.hasPmgrNode &&
            paddr >= pmgrPsStart && paddr < pmgrPsStart + 0x1000ULL;
        {
            std::lock_guard<std::mutex> ioLock(ioMutex_);
            if (!isPmgrPsOverride) {
                for (size_t i = 0; i < tempSensors_.size(); ++i) {
                    const auto& ts = tempSensors_[i];
                    if (paddr >= ts.physBase && paddr < ts.physBase + ts.sizeBytes) {
                        hitTempIdx = i;
                        hitTempOff = paddr - ts.physBase;
                        break;
                    }
                }
            }
            if (hitTempIdx == SIZE_MAX) {
                for (size_t i = 0; i < dartDevices_.size(); ++i) {
                    for (const auto& r : dartDevices_[i].regions) {
                        if (paddr >= r.physBase && paddr < r.physBase + r.sizeBytes) {
                            hitDartIdx = i;
                            hitDartOff = paddr - r.physBase;
                            break;
                        }
                    }
                    if (hitDartIdx != SIZE_MAX) break;
                }
            }
            if (hitTempIdx == SIZE_MAX && hitDartIdx == SIZE_MAX) {
                for (size_t i = 0; i < disp0State_.regions.size(); ++i) {
                    const auto& dr = disp0State_.regions[i];
                    if (paddr >= dr.physBase && paddr < dr.physBase + dr.sizeBytes) {
                        hitDispIdx = i;
                        hitDispOff = paddr - dr.physBase;
                        break;
                    }
                }
            }
            ecamBase = apcieState_.ecamBase;
            ecamSize = apcieState_.ecamSize;
            nvmeBar0 = resolveNvmeBar0CpuBaseLocked();
            if (hitTempIdx == SIZE_MAX && hitDartIdx == SIZE_MAX && hitDispIdx == SIZE_MAX &&
                !(paddr >= ecamBase && paddr < ecamBase + ecamSize) &&
                !(nvmeBar0 != 0ULL && paddr >= nvmeBar0 && paddr < nvmeBar0 + 0x10000ULL)) {
                for (size_t i = 0; i < apcieState_.ctrlRegions.size(); ++i) {
                    const auto& cr = apcieState_.ctrlRegions[i];
                    if (paddr >= cr.physBase && paddr < cr.physBase + cr.sizeBytes) {
                        hitApcieIdx = i;
                        hitApcieOff = paddr - cr.physBase;
                        break;
                    }
                }
            }
        }
        if (hitTempIdx != SIZE_MAX) return readTempSensorMmio(hitTempIdx, hitTempOff, sizeBytes);
        if (hitDartIdx != SIZE_MAX) return readDartMmio(hitDartIdx, hitDartOff, sizeBytes);
        if (hitDispIdx != SIZE_MAX) return readDisp0Mmio(hitDispIdx, hitDispOff, sizeBytes);
        if (ecamSize > 0ULL && paddr >= ecamBase && paddr < ecamBase + ecamSize) {
            return readEcamMmio(paddr - ecamBase, sizeBytes);
        }
        if (nvmeBar0 != 0ULL && paddr >= nvmeBar0 && paddr < nvmeBar0 + 0x10000ULL) {
            return readNvmeBar0Mmio(paddr - nvmeBar0, sizeBytes);
        }
        if (hitApcieIdx != SIZE_MAX) return readApcieCtrlMmio(hitApcieIdx, hitApcieOff, sizeBytes);
    }

    if (paddr >= kD10ApNvmeDiskBase && paddr < kD10ApNvmeDiskBase + kD10ApNvmeDiskSize) {
        return readNvmeMmio(paddr - kD10ApNvmeDiskBase);
    }

    if (paddr >= kD10ApSlirpNicBase && paddr < kD10ApSlirpNicBase + kD10ApSlirpNicSize) {
        return readSlirpNicMmio(paddr - kD10ApSlirpNicBase);
    }

    if ((paddr >= kD10ApPmgrBase && paddr < kD10ApPmgrBase + kD10ApPmgrSize) ||
        (paddr >= kD10ApPmuGpioBase && paddr < kD10ApPmuGpioBase + kD10ApPmuGpioSize) ||
        (paddr >= kD10ApParavirtBase && paddr < kD10ApParavirtBase + kD10ApParavirtSize) ||
        (paddr >= kD10ApSocMmioBase && paddr < kD10ApSocMmioEnd)) {
        uint64_t val = 0ULL;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            val = paravirtStubs_.handleMmioRead(paddr, sizeBytes);
        }
        if (paddr >= 0x20F100000ULL && paddr < 0x20F200000ULL) {
            const uint32_t seq = gpioMmioLogCount_.fetch_add(1U, std::memory_order_relaxed);
            if (seq < 16U) {
                char buf[160];
                std::snprintf(buf, sizeof(buf),
                              "[GPIO_MMIO] RD pa=0x%llx sz=%u -> 0x%llx",
                              static_cast<unsigned long long>(paddr), sizeBytes,
                              static_cast<unsigned long long>(val));
                DualLogger::instance().log(LogStream::UartKernel, buf);
            }
        }
        return val;
    }

    if (paddr >= kD10ApSocMmioEnd) {
        const uint32_t seq = unmappedMmioLogCount_.fetch_add(1U, std::memory_order_relaxed);
        if (seq < 24U) {
            char buf[160];
            std::snprintf(buf, sizeof(buf),
                          "[UNMAPPED_MMIO_RD] pa=0x%llx sz=%u pc=0x%llx",
                          static_cast<unsigned long long>(paddr), sizeBytes,
                          static_cast<unsigned long long>(cpu ? cpu->pc : 0ULL));
            DualLogger::instance().log(LogStream::UartKernel, buf);
        }
    }

    return 0;
}

void D10ApMachine::writePhysicalAtPa(uint64_t paddr, uint64_t value, uint8_t sizeBytes, Arm64VcpuState* cpu) {
    if (paddr >= kGuestDramBase && paddr + sizeBytes <= kGuestDramBase + guestRamSize_) {
        const uint64_t off = paddr - kGuestDramBase;
        std::memcpy(guestRam_ + off, &value, sizeBytes);
        invalidateExclusiveOnWrite(paddr, sizeBytes, cpu);
        if (!dirtyBlocks_.empty()) {
            const size_t firstBlk = static_cast<size_t>(off >> 16);
            const size_t lastBlk = static_cast<size_t>((off + sizeBytes - 1ULL) >> 16);
            if (firstBlk == lastBlk && firstBlk < dirtyBlocks_.size()) {
                if (dirtyBlocks_[firstBlk] == 0U) dirtyBlocks_[firstBlk] = 1U;
            } else {
                markRamDirty(off, sizeBytes);
            }
        }
        if (cpu != nullptr && cpu->tlb != nullptr &&
            (off & ~0xFFFULL) == cpu->tlb->ifetchDramOffPage) {
            cpu->tlb->ifetchVaPage = ~0ULL;
            cpu->tlb->ifetchHostPage = nullptr;
        }

        const uint64_t activeFbOff = fbOffset_.load(std::memory_order_relaxed);
        const size_t fbBytes = static_cast<size_t>(fbStrideBytes_.load(std::memory_order_relaxed)) *
                               static_cast<size_t>(kGuestFbHeight);
        if (__builtin_expect(off >= activeFbOff && off < activeFbOff + fbBytes, 0)) {
            guestFbWrites_.fetch_add(1);
            if (!guestOwnsFramebuffer_.exchange(true)) {
                springBoardReady_.store(true);
                watchdog_.setSpringBoardPhase(true);
                char msg[128];
                std::snprintf(msg, sizeof(msg),
                              "[Metal2GLES] Guest iOS wrote first pixel to Linear FB (0x%llx)",
                              static_cast<unsigned long long>(kGuestDramBase + activeFbOff));
                DualLogger::instance().log(LogStream::Metal2Gles, msg);
            }
        }
        return;
    }

    if (paddr >= kD10ApUart0Base && paddr < kD10ApUart0Base + kD10ApUart0Size) {
        handleUartWrite(paddr - kD10ApUart0Base, static_cast<uint32_t>(value));
        return;
    }

    if (paddr >= aicRegs_.basePhys && paddr < aicRegs_.basePhys + aicRegs_.sizeBytes) {
        const uint64_t off = paddr - aicRegs_.basePhys;
        std::array<uint32_t, 16> unmaskedWords{};
        bool didUnmask = false;
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            if (off >= 0x3000 && off < 0x3800) {
                const size_t idx = static_cast<size_t>((off - 0x3000) / 4);
                aic_.targetCpu[idx] = static_cast<uint32_t>(value);
            } else if (off >= 0x4100 && off < 0x4140) {
                const size_t w = static_cast<size_t>((off - 0x4100) / 4);
                aic_.irqMask[w] |= static_cast<uint32_t>(value);
            } else if (off >= 0x4180 && off < 0x41C0) {
                const size_t w = static_cast<size_t>((off - 0x4180) / 4);
                const uint32_t clearBits = static_cast<uint32_t>(value);
                const uint32_t newlyUnmasked = aic_.irqMask[w] & clearBits;
                aic_.irqMask[w] &= ~clearBits;
                if (newlyUnmasked != 0U) {
                    unmaskedWords[w] = newlyUnmasked;
                    didUnmask = true;
                }
            } else if (off >= 0x4000 && off < 0x4040) {
                const size_t w = static_cast<size_t>((off - 0x4000) / 4);
                aic_.irqPending[w] |= static_cast<uint32_t>(value);
            } else if (off >= 0x4080 && off < 0x40C0) {
                const size_t w = static_cast<size_t>((off - 0x4080) / 4);
                aic_.irqPending[w] &= ~static_cast<uint32_t>(value);
            }
            aicHasPending_.store(recomputeAicPendingLocked(), std::memory_order_release);
        }
        if (didUnmask) {
            recheckPendingDeviceIrqsAfterUnmask(unmaskedWords);
        }
        return;
    }

    if (paddr >= wdtRegs_.basePhys && paddr < wdtRegs_.basePhys + wdtRegs_.sizeBytes) {
        writeWdtMmio(paddr - wdtRegs_.basePhys, value, sizeBytes);
        return;
    }

    {
        uint64_t ecamBase = 0ULL;
        uint64_t ecamSize = 0ULL;
        uint64_t nvmeBar0 = 0ULL;
        size_t hitApcieIdx = SIZE_MAX;
        uint64_t hitApcieOff = 0ULL;
        size_t hitDartIdx = SIZE_MAX;
        uint64_t hitDartOff = 0ULL;
        size_t hitDispIdx = SIZE_MAX;
        uint64_t hitDispOff = 0ULL;
        size_t hitTempIdx = SIZE_MAX;
        uint64_t hitTempOff = 0ULL;
        const uint64_t pmgrPsStart = (loadedKernel_.hasPmgrNode)
            ? ((loadedKernel_.pmgrRegPhys != 0ULL) ? (loadedKernel_.pmgrRegPhys + 0x80000ULL) : 0x20E080000ULL)
            : 0ULL;
        const bool isPmgrPsOverride = loadedKernel_.hasPmgrNode &&
            paddr >= pmgrPsStart && paddr < pmgrPsStart + 0x1000ULL;
        {
            std::lock_guard<std::mutex> ioLock(ioMutex_);
            if (!isPmgrPsOverride) {
                for (size_t i = 0; i < tempSensors_.size(); ++i) {
                    const auto& ts = tempSensors_[i];
                    if (paddr >= ts.physBase && paddr < ts.physBase + ts.sizeBytes) {
                        hitTempIdx = i;
                        hitTempOff = paddr - ts.physBase;
                        break;
                    }
                }
            }
            if (hitTempIdx == SIZE_MAX) {
                for (size_t i = 0; i < dartDevices_.size(); ++i) {
                    for (const auto& r : dartDevices_[i].regions) {
                        if (paddr >= r.physBase && paddr < r.physBase + r.sizeBytes) {
                            hitDartIdx = i;
                            hitDartOff = paddr - r.physBase;
                            break;
                        }
                    }
                    if (hitDartIdx != SIZE_MAX) break;
                }
            }
            if (hitTempIdx == SIZE_MAX && hitDartIdx == SIZE_MAX) {
                for (size_t i = 0; i < disp0State_.regions.size(); ++i) {
                    const auto& dr = disp0State_.regions[i];
                    if (paddr >= dr.physBase && paddr < dr.physBase + dr.sizeBytes) {
                        hitDispIdx = i;
                        hitDispOff = paddr - dr.physBase;
                        break;
                    }
                }
            }
            ecamBase = apcieState_.ecamBase;
            ecamSize = apcieState_.ecamSize;
            nvmeBar0 = resolveNvmeBar0CpuBaseLocked();
            if (hitTempIdx == SIZE_MAX && hitDartIdx == SIZE_MAX && hitDispIdx == SIZE_MAX &&
                !(paddr >= ecamBase && paddr < ecamBase + ecamSize) &&
                !(nvmeBar0 != 0ULL && paddr >= nvmeBar0 && paddr < nvmeBar0 + 0x10000ULL)) {
                for (size_t i = 0; i < apcieState_.ctrlRegions.size(); ++i) {
                    const auto& cr = apcieState_.ctrlRegions[i];
                    if (paddr >= cr.physBase && paddr < cr.physBase + cr.sizeBytes) {
                        hitApcieIdx = i;
                        hitApcieOff = paddr - cr.physBase;
                        break;
                    }
                }
            }
        }
        if (hitTempIdx != SIZE_MAX) { writeTempSensorMmio(hitTempIdx, hitTempOff, value, sizeBytes); return; }
        if (hitDartIdx != SIZE_MAX) { writeDartMmio(hitDartIdx, hitDartOff, value, sizeBytes); return; }
        if (hitDispIdx != SIZE_MAX) { writeDisp0Mmio(hitDispIdx, hitDispOff, value, sizeBytes); return; }
        if (ecamSize > 0ULL && paddr >= ecamBase && paddr < ecamBase + ecamSize) {
            writeEcamMmio(paddr - ecamBase, value, sizeBytes);
            return;
        }
        if (nvmeBar0 != 0ULL && paddr >= nvmeBar0 && paddr < nvmeBar0 + 0x10000ULL) {
            writeNvmeBar0Mmio(paddr - nvmeBar0, value, sizeBytes);
            return;
        }
        if (hitApcieIdx != SIZE_MAX) { writeApcieCtrlMmio(hitApcieIdx, hitApcieOff, value, sizeBytes); return; }
    }

    if (paddr >= kD10ApNvmeDiskBase && paddr < kD10ApNvmeDiskBase + kD10ApNvmeDiskSize) {
        writeNvmeMmio(paddr - kD10ApNvmeDiskBase, value);
        return;
    }

    if (paddr >= kD10ApSlirpNicBase && paddr < kD10ApSlirpNicBase + kD10ApSlirpNicSize) {
        writeSlirpNicMmio(paddr - kD10ApSlirpNicBase, value);
        return;
    }

    if ((paddr >= kD10ApPmgrBase && paddr < kD10ApPmgrBase + kD10ApPmgrSize) ||
        (paddr >= kD10ApPmuGpioBase && paddr < kD10ApPmuGpioBase + kD10ApPmuGpioSize) ||
        (paddr >= kD10ApParavirtBase && paddr < kD10ApParavirtBase + kD10ApParavirtSize) ||
        (paddr >= kD10ApSocMmioBase && paddr < kD10ApSocMmioEnd)) {
        if (paddr >= 0x20F100000ULL && paddr < 0x20F200000ULL) {
            const uint32_t seq = gpioMmioLogCount_.fetch_add(1U, std::memory_order_relaxed);
            if (seq < 16U) {
                char buf[160];
                std::snprintf(buf, sizeof(buf),
                              "[GPIO_MMIO] WR pa=0x%llx sz=%u val=0x%llx",
                              static_cast<unsigned long long>(paddr), sizeBytes,
                              static_cast<unsigned long long>(value));
                DualLogger::instance().log(LogStream::UartKernel, buf);
            }
        }
        std::lock_guard<std::mutex> lock(stateMutex_);
        paravirtStubs_.handleMmioWrite(paddr, value, sizeBytes);
        return;
    }

    if (paddr >= kD10ApSocMmioEnd) {
        const uint32_t seq = unmappedMmioLogCount_.fetch_add(1U, std::memory_order_relaxed);
        if (seq < 24U) {
            char buf[160];
            std::snprintf(buf, sizeof(buf),
                          "[UNMAPPED_MMIO_WR] pa=0x%llx sz=%u val=0x%llx pc=0x%llx",
                          static_cast<unsigned long long>(paddr), sizeBytes,
                          static_cast<unsigned long long>(value),
                          static_cast<unsigned long long>(cpu ? cpu->pc : 0ULL));
            DualLogger::instance().log(LogStream::UartKernel, buf);
        }
    }
}

uint64_t D10ApMachine::readPhysical(uint64_t addr, uint8_t sizeBytes, const Arm64VcpuState* cpu) {
    if (sizeBytes > 1U && ((addr & 0xFFFULL) + sizeBytes > 0x1000ULL)) {
        uint64_t val = 0ULL;
        for (uint8_t i = 0; i < sizeBytes; ++i) {
            val |= (readPhysical(addr + i, 1U, cpu) & 0xFFULL) << (i * 8U);
        }
        return val;
    }
    const uint64_t paddr = translateGuestAddress(addr, cpu);
    return readPhysicalAtPa(paddr, sizeBytes, cpu);
}

void D10ApMachine::writePhysical(uint64_t addr, uint64_t value, uint8_t sizeBytes, const Arm64VcpuState* cpu) {
    if (sizeBytes > 1U && ((addr & 0xFFFULL) + sizeBytes > 0x1000ULL)) {
        for (uint8_t i = 0; i < sizeBytes; ++i) {
            writePhysical(addr + i, (value >> (i * 8U)) & 0xFFULL, 1U, cpu);
        }
        return;
    }
    const uint64_t paddr = translateGuestAddress(addr, cpu);
    writePhysicalAtPa(paddr, value, sizeBytes, const_cast<Arm64VcpuState*>(cpu));
}

void D10ApMachine::readPhysical128(uint64_t addr, uint64_t& outLo, uint64_t& outHi, const Arm64VcpuState* cpu) {
    outLo = readPhysical(addr, 8, cpu);
    outHi = readPhysical(addr + 8, 8, cpu);
}

void D10ApMachine::writePhysical128(uint64_t addr, uint64_t lo, uint64_t hi, const Arm64VcpuState* cpu) {
    writePhysical(addr, lo, 8, cpu);
    writePhysical(addr + 8, hi, 8, cpu);
}

void D10ApMachine::reportTranslationFault(Arm64VcpuState& cpu, uint64_t faultAddr, bool isWrite, bool isIfetch,
                                          uint32_t fsc, bool& outFaultRaised, bool& outFatalStop) {
    outFaultRaised = false;
    outFatalStop = false;
    if (cpu.mmuFaultLogCount < 24U) {
        cpu.mmuFaultLogCount++;
        char fbuf[256];
        std::snprintf(fbuf, sizeof(fbuf),
                      "[MMU_FAULT #%u] %s PC=0x%016llx FAR=0x%016llx FSC=0x%02x VBAR=0x%016llx",
                      cpu.mmuFaultLogCount,
                      isIfetch ? "IFETCH" : (isWrite ? "DATA_WRITE" : "DATA_READ"),
                      static_cast<unsigned long long>(cpu.pc),
                      static_cast<unsigned long long>(faultAddr),
                      fsc & 0x3FU,
                      static_cast<unsigned long long>(cpu.vbarEl1));
        DualLogger::instance().log(LogStream::UartKernel, fbuf);
    }
    if (cpu.vbarEl1 != 0ULL) {
        const uint32_t ec = isIfetch ? 0x21U : 0x25U;
        const uint32_t iss = (isIfetch ? 0U : (isWrite ? (1U << 6) : 0U)) | (fsc & 0x3FU);
        raiseSynchronousException(cpu, ec, iss, cpu.pc, faultAddr);
        outFaultRaised = true;
        return;
    }
    char errBuf[192];
    std::snprintf(errBuf, sizeof(errBuf),
                  "Unhandled MMU %s Translation Fault at VA=0x%016llx (PC=0x%016llx FSC=0x%02x, VBAR=0)",
                  isIfetch ? "IFETCH" : (isWrite ? "WRITE" : "READ"),
                  static_cast<unsigned long long>(faultAddr),
                  static_cast<unsigned long long>(cpu.pc),
                  fsc & 0x3FU);
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        haltReason_ = errBuf;
        lastError_ = errBuf;
        unhandledOpcode_ = 0U;
        unhandledOpcodePc_ = cpu.pc;
    }
    DualLogger::instance().log(LogStream::UartKernel, std::string("[CPU0 HALT] ") + errBuf);
    outFatalStop = true;
}

bool D10ApMachine::readPhysicalChecked(uint64_t addr, uint8_t sizeBytes, Arm64VcpuState& cpu,
                                       uint64_t& outVal, bool isIfetch, bool& outFaultRaised, bool& outFatalStop) {
    outFaultRaised = false;
    outFatalStop = false;
    if (__builtin_expect(sizeBytes > 1U && ((addr & 0xFFFULL) + sizeBytes > 0x1000ULL), 0)) {
        uint64_t val = 0ULL;
        for (uint8_t i = 0; i < sizeBytes; ++i) {
            uint64_t byteVal = 0ULL;
            if (!readPhysicalChecked(addr + i, 1U, cpu, byteVal, isIfetch, outFaultRaised, outFatalStop)) {
                return false;
            }
            val |= (byteVal & 0xFFULL) << (i * 8U);
        }
        outVal = val;
        return true;
    }
    uint64_t paddr = 0ULL;
    uint8_t* hostPtr = nullptr;
    uint32_t fsc = 0U;
    if (__builtin_expect(!translateWithTlb(addr, cpu, paddr, hostPtr, fsc), 0)) {
        reportTranslationFault(cpu, addr, false, isIfetch, fsc, outFaultRaised, outFatalStop);
        return false;
    }
    if (__builtin_expect(hostPtr != nullptr, 1)) {
        uint64_t val = 0ULL;
        std::memcpy(&val, hostPtr, sizeBytes);
        outVal = val;
        return true;
    }
    outVal = readPhysicalAtPa(paddr, sizeBytes, &cpu);
    return true;
}

bool D10ApMachine::writePhysicalChecked(uint64_t addr, uint64_t value, uint8_t sizeBytes, Arm64VcpuState& cpu,
                                        bool& outFaultRaised, bool& outFatalStop) {
    outFaultRaised = false;
    outFatalStop = false;
    if (__builtin_expect(sizeBytes > 1U && ((addr & 0xFFFULL) + sizeBytes > 0x1000ULL), 0)) {
        uint64_t bytePas[8]{};
        for (uint8_t i = 0; i < sizeBytes; ++i) {
            uint8_t* tmpHost = nullptr;
            uint32_t fsc = 0U;
            if (!translateWithTlb(addr + i, cpu, bytePas[i], tmpHost, fsc)) {
                reportTranslationFault(cpu, addr + i, true, false, fsc, outFaultRaised, outFatalStop);
                return false;
            }
        }
        for (uint8_t i = 0; i < sizeBytes; ++i) {
            writePhysicalAtPa(bytePas[i], (value >> (i * 8U)) & 0xFFULL, 1U, &cpu);
        }
        return true;
    }
    uint64_t paddr = 0ULL;
    uint8_t* hostPtr = nullptr;
    uint32_t fsc = 0U;
    if (__builtin_expect(!translateWithTlb(addr, cpu, paddr, hostPtr, fsc), 0)) {
        reportTranslationFault(cpu, addr, true, false, fsc, outFaultRaised, outFatalStop);
        return false;
    }
    if (__builtin_expect(hostPtr != nullptr, 1)) {
        std::memcpy(hostPtr, &value, sizeBytes);
        const uint64_t off = static_cast<uint64_t>(hostPtr - guestRam_);
        invalidateExclusiveOnWrite(kGuestDramBase + off, sizeBytes, &cpu);
        if (!dirtyBlocks_.empty()) {
            const size_t blk = static_cast<size_t>(off >> 16);
            if (blk < dirtyBlocks_.size() && dirtyBlocks_[blk] == 0U) {
                dirtyBlocks_[blk] = 1U;
            }
        }
        if (__builtin_expect(cpu.tlb != nullptr && (off & ~0xFFFULL) == cpu.tlb->ifetchDramOffPage, 0)) {
            cpu.tlb->ifetchVaPage = ~0ULL;
            cpu.tlb->ifetchHostPage = nullptr;
        }
        const uint64_t activeFbOff = fbOffset_.load(std::memory_order_relaxed);
        const size_t fbBytes = static_cast<size_t>(fbStrideBytes_.load(std::memory_order_relaxed)) *
                               static_cast<size_t>(kGuestFbHeight);
        if (__builtin_expect(off >= activeFbOff && off < activeFbOff + fbBytes, 0)) {
            guestFbWrites_.fetch_add(1);
            if (!guestOwnsFramebuffer_.exchange(true)) {
                springBoardReady_.store(true);
                watchdog_.setSpringBoardPhase(true);
                char msg[128];
                std::snprintf(msg, sizeof(msg),
                              "[Metal2GLES] Guest iOS wrote first pixel to Linear FB (0x%llx)",
                              static_cast<unsigned long long>(kGuestDramBase + activeFbOff));
                DualLogger::instance().log(LogStream::Metal2Gles, msg);
            }
        }
        return true;
    }
    writePhysicalAtPa(paddr, value, sizeBytes, &cpu);
    return true;
}

bool D10ApMachine::readPhysical128Checked(uint64_t addr, uint64_t& outLo, uint64_t& outHi, Arm64VcpuState& cpu,
                                          bool& outFaultRaised, bool& outFatalStop) {
    uint64_t lo = 0ULL;
    uint64_t hi = 0ULL;
    if (!readPhysicalChecked(addr, 8U, cpu, lo, false, outFaultRaised, outFatalStop)) {
        return false;
    }
    if (!readPhysicalChecked(addr + 8ULL, 8U, cpu, hi, false, outFaultRaised, outFatalStop)) {
        return false;
    }
    outLo = lo;
    outHi = hi;
    return true;
}

bool D10ApMachine::writePhysical128Checked(uint64_t addr, uint64_t lo, uint64_t hi, Arm64VcpuState& cpu,
                                           bool& outFaultRaised, bool& outFatalStop) {
    if (!writePhysicalChecked(addr, lo, 8U, cpu, outFaultRaised, outFatalStop)) {
        return false;
    }
    if (!writePhysicalChecked(addr + 8ULL, hi, 8U, cpu, outFaultRaised, outFatalStop)) {
        return false;
    }
    return true;
}

void D10ApMachine::startWatchdogMonitor(bool springBoardActive) {
    watchdogLastInsns_.store(insnCount_.load(std::memory_order_relaxed), std::memory_order_relaxed);
    watchdogLastSampleMs_.store(steadyNowMs(), std::memory_order_relaxed);
    recentUniquePcCount_.store(0U, std::memory_order_relaxed);
    cpu0WfiSleeping_.store(false, std::memory_order_relaxed);

    if (!config_.watchdogAutoAbort30s) {
        return;
    }

    watchdog_.start(
        [this](WatchdogState /*st*/, const std::string& reason) {
            if (fatalHaltTriggered_.load()) {
                return;
            }
            traceDumpRequested_.store(true);
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                lastError_ = reason;
                haltReason_ = reason;
            }
            running_.store(false);
            std::this_thread::sleep_for(std::chrono::milliseconds(30));
            if (!traceDumped_.exchange(true)) {
                Arm64VcpuState snap;
                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    snap = vcpu0Snapshot_;
                }
                dumpLastTraceToLogger("WATCHDOG_KERNEL_HANG", snap);
            }
        },
        kWatchdogUartWarnMs,
        kWatchdogUartHangMs,
        kWatchdogGpuHangMs,
        kWatchdogUartProgressHangMs,
        [this](std::string& outProgressNote) -> bool {
            if (!running_.load(std::memory_order_relaxed) ||
                fatalHaltTriggered_.load(std::memory_order_relaxed)) {
                return false;
            }
            dumpApcieProbe();
            const uint64_t nowMs = steadyNowMs();
            const uint64_t curInsns = insnCount_.load(std::memory_order_relaxed);
            const uint64_t prevInsns = watchdogLastInsns_.exchange(curInsns, std::memory_order_relaxed);
            const uint64_t prevMs = watchdogLastSampleMs_.exchange(nowMs, std::memory_order_relaxed);
            const uint64_t deltaInsns = (curInsns >= prevInsns) ? (curInsns - prevInsns) : 0ULL;
            const uint64_t deltaMs = (nowMs > prevMs) ? (nowMs - prevMs) : 1ULL;
            const double mips = static_cast<double>(deltaInsns) / (static_cast<double>(deltaMs) * 1000.0);
            const uint32_t uniqPcs = recentUniquePcCount_.load(std::memory_order_relaxed);
            const bool wfi = cpu0WfiSleeping_.load(std::memory_order_relaxed);
            char noteBuf[128];
            std::snprintf(noteBuf, sizeof(noteBuf),
                          "%.1f MIPS, %u unique PCs%s",
                          mips, uniqPcs, wfi ? ", WFI" : "");
            outProgressNote = noteBuf;
            return !wfi && deltaInsns >= 4096ULL && uniqPcs > 8U;
        });

    if (springBoardActive) {
        watchdog_.setSpringBoardPhase(true);
    }
}

void D10ApMachine::probeApcieStart(Arm64VcpuState& cpu) {
    uint8_t stage = 0;
    uint64_t v0 = cpu.x[0];
    const uint64_t pendLr = apcieProbeLr_.load(std::memory_order_relaxed);
    if (pendLr != 0ULL && cpu.pc == pendLr) {  // IOService::passiveMatch returned
        if (apcieProbePendIdx_ < 32U) apcieProbePmRet_[apcieProbePendIdx_] = static_cast<uint8_t>(cpu.x[0] & 1ULL);
        apcieProbeLr_.store(0ULL, std::memory_order_relaxed);
        return;
    }
    if (cpu.pc == 0xfffffff0075416ccULL) {  // IODTInterruptControllerName(IORegistryEntry* nub)
        bool seen = false;
        for (uint32_t i = 0; i < apcieProbeIcN_ && i < 4U; ++i) seen = seen || (apcieProbeIc_[i] == cpu.x[0]);
        if (!seen && apcieProbeIcN_ < 4U) apcieProbeIc_[apcieProbeIcN_++] = cpu.x[0];
        return;
    }
    if (cpu.pc == 0xfffffff0075591c0ULL) {  // IOService::passiveMatch(this, table, changesOK)
        if (apcieProbeStage_.load(std::memory_order_relaxed) >= 1U && cpu.x[1] == apcieProbeVal_[1] && apcieProbeVal_[1] != 0ULL) {
            const uint32_t i = apcieProbePmN_++;
            if (i < 32U) {
                apcieProbePmSvc_[i] = cpu.x[0];
                apcieProbePmRet_[i] = 2U;
                apcieProbePendIdx_ = i;
                apcieProbeLr_.store(cpu.x[30], std::memory_order_relaxed);
            }
        }
        return;
    }
    switch (cpu.pc) {
        case 0xfffffff0064592d8ULL: stage = 1; break;  // bl waitForMatchingService(x0=dict, x1=-1)
        case 0xfffffff0064592dcULL: stage = 2; break;  // x0 = matched service
        case 0xfffffff006459308ULL: stage = 3; break;  // x0 = getProperty("InterruptControllerName")
        case 0xfffffff006459334ULL: stage = 4; v0 = cpu.x[1]; break;  // blr lookUpInterruptController(x1=OSSymbol*)
        case 0xfffffff006459338ULL: stage = 5; break;  // x0 = controller
        default: return;
    }
    if (stage < apcieProbeStage_.load(std::memory_order_relaxed)) return;
    apcieProbeVal_[stage] = v0;
    if (stage == 4) {  // best effort: OSString::string lives at +0x18
        uint64_t pa = 0, strPtr = 0;
        uint8_t* hp = nullptr;
        uint32_t fsc = 0;
        const uint64_t va = v0 + 0x18ULL;
        if (translateWithTlb(va, cpu, pa, hp, fsc) && hp != nullptr && (va & 0xFFFULL) <= 0xFF8ULL) {
            std::memcpy(&strPtr, hp, sizeof(strPtr));
            const std::string nm = readGuestCString(strPtr, cpu, sizeof(apcieProbeName_) - 1U);
            std::snprintf(apcieProbeName_, sizeof(apcieProbeName_), "%s", nm.c_str());
        }
    }
    apcieProbeStage_.store(stage, std::memory_order_release);
}

void D10ApMachine::dumpApcieProbe() {
    if (apcieProbeDumps_.load(std::memory_order_relaxed) >= 2U) return;
    apcieProbeDumps_.fetch_add(1U, std::memory_order_relaxed);
    const uint8_t st = apcieProbeStage_.load(std::memory_order_acquire);
    static const char* const kWhere[6] = {
        "never reached AppleEmbeddedPCIE wait", "STUCK in waitForMatchingService",
        "returned from wait, before property read", "between property read and lookUp",
        "STUCK in lookUpInterruptController", "lookUp returned (not stuck here)"};
    char buf[200];
    std::snprintf(buf, sizeof(buf), "[APCIE_PROBE] stage=%u: %s", st, kWhere[st > 5U ? 5U : st]);
    DualLogger::instance().log(LogStream::UartKernel, buf);
    uint32_t trues = 0, pend = 0;
    const uint32_t n = std::min<uint32_t>(apcieProbePmN_, 32U);
    for (uint32_t i = 0; i < n; ++i) { trues += (apcieProbePmRet_[i] == 1U); pend += (apcieProbePmRet_[i] == 2U); }
    std::snprintf(buf, sizeof(buf), "[APCIE_PROBE] passiveMatch(wait_dict) calls=%u logged=%u true=%u unreturned=%u service=%#llx",
                  apcieProbePmN_, n, trues, pend, static_cast<unsigned long long>(apcieProbeVal_[2]));
    DualLogger::instance().log(LogStream::UartKernel, buf);
    std::string ic = "[APCIE_PROBE] ic_nubs(IODTInterruptControllerName):";
    for (uint32_t i = 0; i < apcieProbeIcN_ && i < 4U; ++i) {
        int where = -1;
        for (uint32_t j = 0; j < n; ++j) if (apcieProbePmSvc_[j] == apcieProbeIc_[i]) { where = static_cast<int>(j); break; }
        char t[96];
        std::snprintf(t, sizeof(t), " %#llx[%s]", static_cast<unsigned long long>(apcieProbeIc_[i]),
                      where < 0 ? "NOT in matched set" : (apcieProbePmRet_[where] == 1U ? "in set, match=TRUE" : "in set, match=false"));
        ic += t;
    }
    if (apcieProbeIcN_ == 0U) ic += " none seen";
    DualLogger::instance().log(LogStream::UartKernel, ic);
}

void D10ApMachine::recordTraceEntry(Arm64VcpuState& cpu, uint64_t pc, uint32_t insn) {
    const size_t slot = static_cast<size_t>(cpu.traceWriteSeq & (kTraceRingCapacity - 1U));
    cpu.traceRing[slot] = InsnTraceEntry{pc, insn, cpu.esrEl1, cpu.farEl1};
    cpu.traceWriteSeq++;
}

void D10ApMachine::dumpLastTraceToLogger(const char* reasonTag, const Arm64VcpuState& cpu) {
    const uint64_t total = cpu.traceWriteSeq;
    const size_t count = static_cast<size_t>(std::min<uint64_t>(total, kTraceRingCapacity));
    char hdr[256];
    std::snprintf(hdr, sizeof(hdr),
                  "[TRACE_DUMP:%s] CPU%u last %zu insns (total_seq=%llu PC=0x%016llx SP=0x%016llx SCTLR=0x%llx TCR=0x%llx TTBR1=0x%llx VBAR=0x%llx)",
                  reasonTag, cpu.cpuId, count,
                  static_cast<unsigned long long>(total),
                  static_cast<unsigned long long>(cpu.pc),
                  static_cast<unsigned long long>(cpu.spSel ? cpu.sp : cpu.spEl0),
                  static_cast<unsigned long long>(cpu.sctlrEl1),
                  static_cast<unsigned long long>(cpu.tcrEl1),
                  static_cast<unsigned long long>(cpu.ttbr1El1),
                  static_cast<unsigned long long>(cpu.vbarEl1));
    DualLogger::instance().log(LogStream::UartKernel, hdr);

    const uint64_t startSeq = (total > count) ? (total - count) : 0ULL;
    for (size_t i = 0; i < count; ++i) {
        const auto& e = cpu.traceRing[static_cast<size_t>((startSeq + i) & (kTraceRingCapacity - 1U))];
        char line[160];
        std::snprintf(line, sizeof(line),
                      "  [-%03zu] PC=0x%016llx OPC=0x%08x ESR=0x%016llx FAR=0x%016llx",
                      count - i,
                      static_cast<unsigned long long>(e.pc),
                      e.insn,
                      static_cast<unsigned long long>(e.esrEl1),
                      static_cast<unsigned long long>(e.farEl1));
        DualLogger::instance().log(LogStream::UartKernel, line);
    }
    DualLogger::instance().flush();
}

void D10ApMachine::runNetworkPollLoop() {
    while (running_.load()) {
        slirp_.pollHostSockets();
        std::vector<uint8_t> rxFrame;
        if (slirp_.popRxFrame(rxFrame)) {
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                slirpNicRegs_.stagedRxFrame = std::move(rxFrame);
            }
            raiseAicIrq(32);
        }
        if (!displayAsleep_.load(std::memory_order_relaxed)) {
            std::vector<uint32_t> dispIrqs;
            {
                std::lock_guard<std::mutex> ioLock(ioMutex_);
                if (!disp0State_.interrupts.empty()) {
                    disp0State_.vblPending = true;
                    dispIrqs = disp0State_.interrupts;
                }
            }
            for (uint32_t irq : dispIrqs) {
                raiseAicIrq(irq);
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(16));
    }
}

void D10ApMachine::runCpuLoop(uint32_t cpuIdx) {
    // Pin vCPU thread onto Snapdragon 835's 4 big Kryo 280 Gold cores (CPUs 4..7 @ 2.45 GHz)
    // and request elevated scheduling priority (non-root safe fallback if host denies -19).
    {
        cpu_set_t avail{};
        CPU_ZERO(&avail);
        bool pinnedBig = false;
        if (sched_getaffinity(0, sizeof(avail), &avail) == 0) {
            cpu_set_t bigCores{};
            CPU_ZERO(&bigCores);
            for (int core = 4; core <= 7; ++core) {
                if (CPU_ISSET(core, &avail)) {
                    CPU_SET(core, &bigCores);
                }
            }
            if (CPU_COUNT(&bigCores) > 0) {
                pinnedBig = (sched_setaffinity(0, sizeof(bigCores), &bigCores) == 0);
            }
        }
        int niceApplied = 0;
        if (setpriority(PRIO_PROCESS, 0, -19) == 0) {
            niceApplied = -19;
        } else if (setpriority(PRIO_PROCESS, 0, -8) == 0) {
            niceApplied = -8;
        }
        if (cpuIdx == 0) {
            char affBuf[160];
            std::snprintf(affBuf, sizeof(affBuf),
                          "[CPU0_PERF] Kryo280 big-core pin (4..7)=%s, thread_nice=%d",
                          pinnedBig ? "ACTIVE" : "HOST_DEFAULT", niceApplied);
            DualLogger::instance().log(LogStream::UartKernel, affBuf);
        }
    }

    Arm64VcpuState cpu{};
    SwTlbCache localTlb{};
    auto decodeCache = std::make_unique<FastDecodeCache>();
    cpu.cpuId = cpuIdx;
    cpu.mpidrEl1 = 0x80000000ULL | static_cast<uint64_t>(cpuIdx);

    if (cpuIdx == 0) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (restoredUptimeOffsetMs_ > 0 && vcpu0Snapshot_.pc != 0) {
            cpu = vcpu0Snapshot_;
        } else {
            cpu.pc = loadedKernel_.entryPcPhys;
            cpu.x[0] = loadedKernel_.bootArgsPhys;
            cpu.sp = kGuestDramBase + 0x00700000ULL;
            cpu.spEl0 = cpu.sp;
        }
        cpu.mpidrEl1 = 0x80000000ULL | (loadedKernel_.bootCpuReg & 0x00FFFFFFULL);
    } else {
        cpu.halted = true;
    }
    cpu.tlb = &localTlb;
    invalidateTlb(cpu);

    auto computeUniqueTracePcs = [](const Arm64VcpuState& st) -> uint32_t {
        const size_t n = static_cast<size_t>(std::min<uint64_t>(st.traceWriteSeq, kTraceRingCapacity));
        uint64_t table[512]{};
        uint32_t uniq = 0U;
        for (size_t i = 0; i < n; ++i) {
            const uint64_t pc = st.traceRing[i].pc;
            if (pc == 0ULL) continue;
            size_t idx = static_cast<size_t>((pc >> 2) & 511U);
            while (table[idx] != 0ULL && table[idx] != pc) {
                idx = (idx + 1U) & 511U;
            }
            if (table[idx] == 0ULL) {
                table[idx] = pc;
                uniq++;
            }
        }
        return uniq;
    };

    bool countedRunning = !cpu.halted;
    if (countedRunning) {
        unhaltedVcpuCount_.fetch_add(1U, std::memory_order_acq_rel);
    }

    uint64_t localExecuted = 0;
    while (running_.load(std::memory_order_relaxed)) {
        if (__builtin_expect(cpu.halted, 0)) {
            if (countedRunning) {
                unhaltedVcpuCount_.fetch_sub(1U, std::memory_order_acq_rel);
                countedRunning = false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            continue;
        }
        if (__builtin_expect(!countedRunning, 0)) {
            unhaltedVcpuCount_.fetch_add(1U, std::memory_order_acq_rel);
            countedRunning = true;
        }
        if (__builtin_expect(cpu.wfiWaiting, 0)) {
            if (cpuIdx == 0) cpu0WfiSleeping_.store(true, std::memory_order_relaxed);
            const bool physArmed = (cpu.cntpCtlEl0 & 3ULL) == 1ULL;
            const bool virtArmed = (cpu.cntvCtlEl0 & 3ULL) == 1ULL;
            bool physTimerReady = false;
            bool virtTimerReady = false;
            if (physArmed || virtArmed) {
                const uint64_t nowTicks = monotonicCounterTicks();
                physTimerReady = physArmed && (nowTicks >= cpu.cntpCvalEl0);
                virtTimerReady = virtArmed && (nowTicks >= cpu.cntvCvalEl0);
            }
            const bool aicReady = hasPendingAicIrq();
            if (physTimerReady || virtTimerReady || aicReady) {
                cpu.wfiWaiting = false;
                if (cpuIdx == 0) cpu0WfiSleeping_.store(false, std::memory_order_relaxed);
                if (cpu.vbarEl1 != 0ULL) {
                    if ((physTimerReady || virtTimerReady) && (cpu.daif & 0x40U) == 0U) {
                        raiseAsynchronousException(cpu, true);
                    } else if (aicReady && (cpu.daif & 0x80U) == 0U) {
                        raiseAsynchronousException(cpu, false);
                    }
                }
            } else {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
        }
        if (__builtin_expect((localExecuted & 0xFFU) == 0U && cpu.vbarEl1 != 0ULL && (cpu.daif & 0xC0U) != 0xC0U, 0)) {
            bool delivered = false;
            if ((cpu.daif & 0x40U) == 0U) {
                const bool physArmed = (cpu.cntpCtlEl0 & 3ULL) == 1ULL;
                const bool virtArmed = (cpu.cntvCtlEl0 & 3ULL) == 1ULL;
                if (physArmed || virtArmed) {
                    const uint64_t nowTicks = monotonicCounterTicks();
                    if ((physArmed && nowTicks >= cpu.cntpCvalEl0) ||
                        (virtArmed && nowTicks >= cpu.cntvCvalEl0)) {
                        raiseAsynchronousException(cpu, true);
                        delivered = true;
                    }
                }
            }
            if (!delivered && (cpu.daif & 0x80U) == 0U && hasPendingAicIrq()) {
                raiseAsynchronousException(cpu, false);
            }
        }

        // Fast ifetch via SW-TLB page pointer
        bool fatalStop = false;
        uint32_t insn = 0U;
        if (__builtin_expect((cpu.pc & 3ULL) == 0ULL &&
                             localTlb.ifetchEpoch == cpu.tlbEpoch &&
                             localTlb.ifetchVaPage == (cpu.pc >> 12) &&
                             localTlb.ifetchHostPage != nullptr, 1)) {
            std::memcpy(&insn, localTlb.ifetchHostPage + (cpu.pc & 0xFFFULL), 4U);
        } else {
            bool faultRaised = false;
            uint64_t insnWord = 0ULL;
            if (!readPhysicalChecked(cpu.pc, 4, cpu, insnWord, true, faultRaised, fatalStop)) {
                if (faultRaised) {
                    localExecuted++;
                    continue;
                }
                cpu.halted = true;
                insnCount_.fetch_add(localExecuted & 0xFFFU, std::memory_order_relaxed);
                localExecuted = 0;
                if (cpuIdx == 0) {
                    {
                        std::lock_guard<std::mutex> lock(stateMutex_);
                        vcpu0Snapshot_ = cpu;
                        vcpu0Snapshot_.tlb = nullptr;
                    }
                    if (fatalStop && !traceDumped_.exchange(true)) {
                        fatalHaltTriggered_.store(true);
                        dumpLastTraceToLogger("FATAL_HALT", cpu);
                        running_.store(false);
                        watchdog_.stop();
                        break;
                    }
                }
                continue;
            }
            insn = static_cast<uint32_t>(insnWord);
            if ((cpu.pc & 3ULL) == 0ULL) {
                uint64_t pa = 0ULL;
                uint8_t* hostPtr = nullptr;
                uint32_t fsc = 0U;
                if (translateWithTlb(cpu.pc, cpu, pa, hostPtr, fsc) && hostPtr != nullptr) {
                    const uint64_t pageOff = cpu.pc & 0xFFFULL;
                    const uint8_t* pageBase = hostPtr - pageOff;
                    const uint64_t paPage = pa & ~0xFFFULL;
                    if (paPage >= kGuestDramBase) {
                        localTlb.ifetchVaPage = cpu.pc >> 12;
                        localTlb.ifetchEpoch = cpu.tlbEpoch;
                        localTlb.ifetchDramOffPage = paPage - kGuestDramBase;
                        localTlb.ifetchHostPage = pageBase;
                    }
                }
            }
        }
        recordTraceEntry(cpu, cpu.pc, insn);
        if (__builtin_expect(cpu.pc - 0xfffffff0064592d8ULL <= 0x60ULL || cpu.pc == 0xfffffff0075591c0ULL ||
                             cpu.pc == 0xfffffff0075416ccULL ||
                             cpu.pc == apcieProbeLr_.load(std::memory_order_relaxed), 0)) {
            probeApcieStart(cpu);
        }

        bool stepOk = false;
        FastDecodeEntry& fde = decodeCache->entries[static_cast<size_t>((cpu.pc >> 2) & (FastDecodeCache::kEntries - 1U))];
        if (__builtin_expect(fde.pc == cpu.pc && fde.insn == insn && fde.kind != FastOpKind::None, 1)) {
            bool handledFast = false;
            stepOk = executeFastEntry(cpu, fde, handledFast, fatalStop);
            if (__builtin_expect(!handledFast, 0)) {
                stepOk = stepInstructionSlow(cpu, insn, fatalStop, nullptr);
            }
        } else {
            fde.pc = cpu.pc;
            fde.insn = insn;
            fde.kind = FastOpKind::None;
            stepOk = stepInstructionSlow(cpu, insn, fatalStop, &fde);
        }

        if (__builtin_expect(!stepOk, 0)) {
            cpu.halted = true;
            insnCount_.fetch_add(localExecuted & 0xFFFU, std::memory_order_relaxed);
            localExecuted = 0;
            if (cpuIdx == 0) {
                {
                    std::lock_guard<std::mutex> lock(stateMutex_);
                    vcpu0Snapshot_ = cpu;
                    vcpu0Snapshot_.tlb = nullptr;
                }
                if (fatalStop && !traceDumped_.exchange(true)) {
                    fatalHaltTriggered_.store(true);
                    dumpLastTraceToLogger("FATAL_HALT", cpu);
                    running_.store(false);
                    watchdog_.stop();
                    break;
                }
            }
            continue;
        }
        localExecuted++;
        if (__builtin_expect((localExecuted & 0xFFFU) == 0U, 0)) {
            insnCount_.fetch_add(4096U, std::memory_order_relaxed);
            if (cpuIdx == 0 && (localExecuted & 0xFFFFU) == 0U) {
                recentUniquePcCount_.store(computeUniqueTracePcs(cpu), std::memory_order_relaxed);
                cpu0WfiSleeping_.store(cpu.wfiWaiting, std::memory_order_relaxed);
                std::lock_guard<std::mutex> lock(stateMutex_);
                vcpu0Snapshot_ = cpu;
                vcpu0Snapshot_.tlb = nullptr;
            }
        }
    }
    if (countedRunning) {
        unhaltedVcpuCount_.fetch_sub(1U, std::memory_order_acq_rel);
        countedRunning = false;
    }
    if (cpuIdx == 0) {
        recentUniquePcCount_.store(computeUniqueTracePcs(cpu), std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            vcpu0Snapshot_ = cpu;
            vcpu0Snapshot_.tlb = nullptr;
        }
        if (traceDumpRequested_.load() && !traceDumped_.exchange(true)) {
            dumpLastTraceToLogger("WATCHDOG_KERNEL_HANG", cpu);
        }
    }
    insnCount_.fetch_add(localExecuted & 0xFFFU, std::memory_order_relaxed);
}

std::string D10ApMachine::readGuestCString(uint64_t va, const Arm64VcpuState& cpu, size_t maxLen) const {
    if (guestRam_ == nullptr || va == 0ULL) return {};
    std::string out;
    out.reserve(std::min<size_t>(maxLen, 128U));
    for (size_t i = 0; i < maxLen; ++i) {
        const uint64_t pa = translateGuestAddress(va + i, &cpu);
        if (pa < kGuestDramBase || pa >= kGuestDramBase + guestRamSize_) {
            break;
        }
        const uint8_t ch = guestRam_[pa - kGuestDramBase];
        if (ch == 0U) break;
        if (ch >= 0x20U && ch < 0x7FU) {
            out.push_back(static_cast<char>(ch));
        } else if (ch == '\n' || ch == '\t') {
            out.push_back(' ');
        } else {
            break;
        }
    }
    return out;
}

void D10ApMachine::raiseSynchronousException(Arm64VcpuState& cpu, uint32_t ec, uint32_t iss,
                                             uint64_t trapPc, uint64_t farAddr) {
    cpu.elrEl1 = trapPc;
    cpu.spsrEl1 = static_cast<uint64_t>(cpu.nzcv) |
                  static_cast<uint64_t>(cpu.daif) |
                  (cpu.spSel & 1U) | 0x4ULL; // EL1t=0x4, EL1h=0x5
    cpu.esrEl1 = (static_cast<uint64_t>(ec & 0x3FU) << 26) | (1ULL << 25) | (iss & 0x01FFFFFFULL);
    cpu.farEl1 = farAddr;
    cpu.daif = 0x3C0U;
    clearExclusiveMonitor(cpu);
    const uint64_t vecOff = (cpu.spSel != 0U) ? 0x200ULL : 0x000ULL;
    cpu.spSel = 1U;
    cpu.pc = cpu.vbarEl1 + vecOff;
}

void D10ApMachine::raiseAsynchronousException(Arm64VcpuState& cpu, bool isFiq) {
    cpu.elrEl1 = cpu.pc;
    cpu.spsrEl1 = static_cast<uint64_t>(cpu.nzcv) |
                  static_cast<uint64_t>(cpu.daif) |
                  (cpu.spSel & 1U) | 0x4ULL; // EL1t=0x4, EL1h=0x5
    cpu.daif = 0x3C0U;
    clearExclusiveMonitor(cpu);
    const uint64_t spOff = (cpu.spSel != 0U) ? 0x200ULL : 0x000ULL;
    const uint64_t vecOff = spOff + (isFiq ? 0x100ULL : 0x080ULL);
    cpu.spSel = 1U;
    cpu.pc = cpu.vbarEl1 + vecOff;
}

__attribute__((always_inline)) inline bool D10ApMachine::fastReadRamChecked(
    uint64_t addr, uint8_t sizeBytes, Arm64VcpuState& cpu,
    uint64_t& outVal, bool& outFaultRaised, bool& outFatalStop) {
    if (__builtin_expect((cpu.sctlrEl1 & 1ULL) != 0ULL &&
                         ((addr & 0xFFFULL) + sizeBytes <= 0x1000ULL) &&
                         cpu.tlb != nullptr, 1)) {
        const uint64_t vaPage = addr >> 12;
        const SwTlbEntry& te = cpu.tlb->entries[vaPage & (SwTlbCache::kEntries - 1U)];
        if (__builtin_expect(te.epoch == cpu.tlbEpoch && te.vaPage == vaPage && te.hostPtr != nullptr, 1)) {
            uint64_t val = 0ULL;
            std::memcpy(&val, te.hostPtr + (addr & 0xFFFULL), sizeBytes);
            outVal = val;
            return true;
        }
    }
    return readPhysicalChecked(addr, sizeBytes, cpu, outVal, false, outFaultRaised, outFatalStop);
}

__attribute__((always_inline)) inline bool D10ApMachine::fastWriteRamChecked(
    uint64_t addr, uint64_t value, uint8_t sizeBytes, Arm64VcpuState& cpu,
    bool& outFaultRaised, bool& outFatalStop) {
    if (__builtin_expect((cpu.sctlrEl1 & 1ULL) != 0ULL &&
                         ((addr & 0xFFFULL) + sizeBytes <= 0x1000ULL) &&
                         cpu.tlb != nullptr, 1)) {
        const uint64_t vaPage = addr >> 12;
        const SwTlbEntry& te = cpu.tlb->entries[vaPage & (SwTlbCache::kEntries - 1U)];
        if (__builtin_expect(te.epoch == cpu.tlbEpoch && te.vaPage == vaPage && te.hostPtr != nullptr, 1)) {
            uint8_t* dst = te.hostPtr + (addr & 0xFFFULL);
            std::memcpy(dst, &value, sizeBytes);
            const uint64_t off = static_cast<uint64_t>(dst - guestRam_);
            if (__builtin_expect(cpu.exclusiveValid, 0)) {
                const uint64_t pa0 = kGuestDramBase + off;
                const uint64_t g0 = pa0 & ~0x3FULL;
                const uint64_t g1 = (pa0 + sizeBytes - 1ULL) & ~0x3FULL;
                if (g0 == cpu.exclusivePaGranule || g1 == cpu.exclusivePaGranule) {
                    cpu.exclusiveValid = false;
                    cpu.exclusiveAddr = 0ULL;
                    cpu.exclusivePaGranule = ~0ULL;
                }
            }
            if (__builtin_expect(unhaltedVcpuCount_.load(std::memory_order_acquire) > 1U, 0)) {
                invalidateExclusiveOnWrite(kGuestDramBase + off, sizeBytes, &cpu);
            }
            if (__builtin_expect(!dirtyBlocks_.empty(), 1)) {
                const size_t blk = static_cast<size_t>(off >> 16);
                if (blk < dirtyBlocks_.size() && dirtyBlocks_[blk] == 0U) {
                    dirtyBlocks_[blk] = 1U;
                }
            }
            if (__builtin_expect((off & ~0xFFFULL) == cpu.tlb->ifetchDramOffPage, 0)) {
                cpu.tlb->ifetchVaPage = ~0ULL;
                cpu.tlb->ifetchHostPage = nullptr;
            }
            const uint64_t activeFbOff = fbOffset_.load(std::memory_order_relaxed);
            const size_t fbBytes = static_cast<size_t>(fbStrideBytes_.load(std::memory_order_relaxed)) *
                                   static_cast<size_t>(kGuestFbHeight);
            if (__builtin_expect(off >= activeFbOff && off < activeFbOff + fbBytes, 0)) {
                guestFbWrites_.fetch_add(1);
                if (!guestOwnsFramebuffer_.exchange(true)) {
                    springBoardReady_.store(true);
                    watchdog_.setSpringBoardPhase(true);
                    char msg[128];
                    std::snprintf(msg, sizeof(msg),
                                  "[Metal2GLES] Guest iOS wrote first pixel to Linear FB (0x%llx)",
                                  static_cast<unsigned long long>(kGuestDramBase + activeFbOff));
                    DualLogger::instance().log(LogStream::Metal2Gles, msg);
                }
            }
            return true;
        }
    }
    return writePhysicalChecked(addr, value, sizeBytes, cpu, outFaultRaised, outFatalStop);
}

bool D10ApMachine::executeFastEntry(Arm64VcpuState& cpu, const FastDecodeEntry& e,
                                    bool& outHandledFast, bool& outFatalStop) {
    outHandledFast = true;
    outFatalStop = false;
    bool faultRaised = false;
    const uint64_t nextPc = cpu.pc + 4ULL;

    auto readRegFast = [&](uint32_t r, bool spAlias = false) -> uint64_t {
        if (r == 31U) return spAlias ? (cpu.spSel ? cpu.sp : cpu.spEl0) : 0ULL;
        return cpu.x[r];
    };
    auto writeRegFast = [&](uint32_t r, uint64_t v, bool spAlias = false) {
        if (r == 31U) {
            if (spAlias) {
                if (cpu.spSel) cpu.sp = v;
                else cpu.spEl0 = v;
            }
        } else {
            cpu.x[r] = v;
        }
    };

    switch (e.kind) {
        case FastOpKind::Nop:
            cpu.pc = nextPc;
            return true;

        case FastOpKind::B:
            if (e.flags != 0U) cpu.x[30] = nextPc;
            cpu.pc = static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + e.imm);
            return true;

        case FastOpKind::BCond:
            cpu.pc = checkCondition(e.flags, cpu.nzcv)
                ? static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + e.imm)
                : nextPc;
            return true;

        case FastOpKind::Cbz: {
            uint64_t v = readRegFast(e.rd);
            if ((e.flags & 1U) == 0U) v &= 0xFFFFFFFFULL;
            const bool isNz = (e.flags & 2U) != 0U;
            cpu.pc = ((v != 0ULL) == isNz)
                ? static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + e.imm)
                : nextPc;
            return true;
        }

        case FastOpKind::Tbz: {
            const bool bitSet = ((readRegFast(e.rd) >> e.aux) & 1ULL) != 0ULL;
            cpu.pc = (bitSet == (e.flags != 0U))
                ? static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + e.imm)
                : nextPc;
            return true;
        }

        case FastOpKind::BrReg: {
            const uint64_t target = readRegFast(e.rn);
            if (__builtin_expect(target == 0ULL, 0)) {
                outHandledFast = false;
                return true;
            }
            if (e.flags == 1U) cpu.x[30] = nextPc;
            cpu.pc = target;
            return true;
        }

        case FastOpKind::Adr:
            writeRegFast(e.rd, static_cast<uint64_t>(e.imm));
            cpu.pc = nextPc;
            return true;

        case FastOpKind::MovImm: {
            const bool is64 = (e.flags & 1U) != 0U;
            const uint32_t opc = (e.flags >> 1) & 0x3U;
            uint64_t res = 0ULL;
            if (opc == 2U) {
                res = static_cast<uint64_t>(e.imm);
            } else if (opc == 3U) {
                res = (readRegFast(e.rd) & ~(0xFFFFULL << e.aux)) | static_cast<uint64_t>(e.imm);
            } else {
                res = ~static_cast<uint64_t>(e.imm);
            }
            if (!is64) res &= 0xFFFFFFFFULL;
            writeRegFast(e.rd, res);
            cpu.pc = nextPc;
            return true;
        }

        case FastOpKind::AddSubImm: {
            const bool is64 = (e.flags & 1U) != 0U;
            const bool isSub = (e.flags & 2U) != 0U;
            const bool setFlags = (e.flags & 4U) != 0U;
            uint64_t a = readRegFast(e.rn, true);
            if (!is64) a &= 0xFFFFFFFFULL;
            const uint64_t imm = static_cast<uint64_t>(e.imm);
            uint64_t res = isSub ? (a - imm) : (a + imm);
            if (!is64) res &= 0xFFFFFFFFULL;
            if (setFlags) {
                cpu.nzcv = isSub ? computeNzcvSub(a, imm, res, is64)
                                 : computeNzcvAdd(a, imm, res, is64);
            }
            writeRegFast(e.rd, res, !setFlags);
            cpu.pc = nextPc;
            return true;
        }

        case FastOpKind::AddSubReg: {
            const bool is64 = (e.flags & 1U) != 0U;
            const bool isSub = (e.flags & 2U) != 0U;
            const bool setFlags = (e.flags & 4U) != 0U;
            const uint32_t shiftType = (e.flags >> 3) & 0x3U;
            uint64_t a = readRegFast(e.rn);
            if (!is64) a &= 0xFFFFFFFFULL;
            const uint64_t b = applyShift64(readRegFast(e.rm), shiftType, e.aux, is64);
            uint64_t res = isSub ? (a - b) : (a + b);
            if (!is64) res &= 0xFFFFFFFFULL;
            if (setFlags) {
                cpu.nzcv = isSub ? computeNzcvSub(a, b, res, is64)
                                 : computeNzcvAdd(a, b, res, is64);
            }
            writeRegFast(e.rd, res);
            cpu.pc = nextPc;
            return true;
        }

        case FastOpKind::LogicReg: {
            const bool is64 = (e.flags & 1U) != 0U;
            const uint32_t opc = (e.flags >> 1) & 0x3U;
            const bool invert = ((e.flags >> 3) & 1U) != 0U;
            const uint32_t shiftType = (e.flags >> 4) & 0x3U;
            uint64_t a = readRegFast(e.rn);
            if (!is64) a &= 0xFFFFFFFFULL;
            uint64_t b = applyShift64(readRegFast(e.rm), shiftType, e.aux, is64);
            if (invert) b = is64 ? ~b : (~b & 0xFFFFFFFFULL);
            uint64_t res = 0ULL;
            if (opc == 0U || opc == 3U) res = a & b;
            else if (opc == 1U) res = a | b;
            else res = a ^ b;
            if (!is64) res &= 0xFFFFFFFFULL;
            if (opc == 3U) cpu.nzcv = computeNzcvLogic(res, is64);
            writeRegFast(e.rd, res);
            cpu.pc = nextPc;
            return true;
        }

        case FastOpKind::LogicImm: {
            const bool is64 = (e.flags & 1U) != 0U;
            const uint32_t opc = (e.flags >> 1) & 0x3U;
            uint64_t a = readRegFast(e.rn);
            if (!is64) a &= 0xFFFFFFFFULL;
            const uint64_t imm = static_cast<uint64_t>(e.imm);
            uint64_t res = 0ULL;
            if (opc == 0U || opc == 3U) res = a & imm;
            else if (opc == 1U) res = a | imm;
            else res = a ^ imm;
            if (!is64) res &= 0xFFFFFFFFULL;
            if (opc == 3U) {
                cpu.nzcv = computeNzcvLogic(res, is64);
                writeRegFast(e.rd, res, false);
            } else {
                writeRegFast(e.rd, res, true);
            }
            cpu.pc = nextPc;
            return true;
        }

        case FastOpKind::Bitfield: {
            const bool is64 = (e.flags & 1U) != 0U;
            const uint32_t opc = (e.flags >> 1) & 0x3U;
            const uint32_t immr = e.aux;
            const uint32_t imms = e.rm;
            const uint32_t width = is64 ? 64U : 32U;
            uint64_t src = readRegFast(e.rn);
            if (!is64) src &= 0xFFFFFFFFULL;
            uint64_t res = 0ULL;
            if (imms >= immr) {
                const uint32_t len = imms - immr + 1U;
                const uint64_t fieldMask = (len >= 64U) ? ~0ULL : ((1ULL << len) - 1ULL);
                const uint64_t extracted = (src >> immr) & fieldMask;
                if (opc == 0U) {
                    res = static_cast<uint64_t>(signExtend(extracted, static_cast<int>(len)));
                } else if (opc == 1U) {
                    res = (readRegFast(e.rd) & ~fieldMask) | extracted;
                } else {
                    res = extracted;
                }
            } else {
                const uint32_t lsb = width - immr;
                const uint32_t len = imms + 1U;
                const uint64_t fieldMask = (len >= 64U) ? ~0ULL : ((1ULL << len) - 1ULL);
                const uint64_t shifted = (src & fieldMask) << lsb;
                if (opc == 0U) {
                    const uint64_t topBit = (((src >> imms) & 1ULL) != 0ULL && (lsb + len < 64U))
                        ? (~0ULL << (lsb + len)) : 0ULL;
                    res = shifted | topBit;
                } else if (opc == 1U) {
                    res = (readRegFast(e.rd) & ~(fieldMask << lsb)) | shifted;
                } else {
                    res = shifted;
                }
            }
            if (!is64) res &= 0xFFFFFFFFULL;
            writeRegFast(e.rd, res);
            cpu.pc = nextPc;
            return true;
        }

        case FastOpKind::LdrStrImm:
        case FastOpKind::LdrStrReg: {
            const uint32_t sizeLog2 = e.flags & 0x3U;
            const uint32_t opc = (e.flags >> 2) & 0x3U;
            const uint8_t sizeBytes = static_cast<uint8_t>(1U << sizeLog2);
            const uint64_t addr = (e.kind == FastOpKind::LdrStrImm)
                ? (readRegFast(e.rn, true) + static_cast<uint64_t>(e.imm))
                : (readRegFast(e.rn, true) +
                   extendValue(readRegFast(e.rm), e.aux & 7U, (e.aux & 8U) ? sizeLog2 : 0U, true));
            if (opc == 0U) {
                if (!fastWriteRamChecked(addr, readRegFast(e.rd), sizeBytes, cpu, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
            } else {
                uint64_t val = 0ULL;
                if (!fastReadRamChecked(addr, sizeBytes, cpu, val, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
                if (opc == 2U || opc == 3U) {
                    if (sizeBytes == 1U) val = static_cast<uint64_t>(signExtend(val, 8));
                    else if (sizeBytes == 2U) val = static_cast<uint64_t>(signExtend(val, 16));
                    else if (sizeBytes == 4U) val = static_cast<uint64_t>(signExtend(val, 32));
                    if (opc == 3U) val &= 0xFFFFFFFFULL;
                }
                writeRegFast(e.rd, val);
            }
            cpu.pc = nextPc;
            return true;
        }

        case FastOpKind::LdpStpGpr: {
            const uint32_t opc = e.flags & 0x3U;
            const uint32_t mode = (e.flags >> 2) & 0x3U;
            const bool isLoad = ((e.flags >> 4) & 1U) != 0U;
            const uint8_t sizeBytes = static_cast<uint8_t>((opc == 2U) ? 8U : 4U);
            const uint64_t base = readRegFast(e.rn, true);
            const uint64_t addr = (mode == 1U)
                ? base
                : static_cast<uint64_t>(static_cast<int64_t>(base) + e.imm);
            if (isLoad) {
                uint64_t v1 = 0ULL;
                uint64_t v2 = 0ULL;
                if (__builtin_expect((cpu.sctlrEl1 & 1ULL) != 0ULL &&
                                     ((addr & 0xFFFULL) + sizeBytes * 2U <= 0x1000ULL) &&
                                     cpu.tlb != nullptr, 1)) {
                    const uint64_t vaPage = addr >> 12;
                    const SwTlbEntry& te = cpu.tlb->entries[vaPage & (SwTlbCache::kEntries - 1U)];
                    if (__builtin_expect(te.epoch == cpu.tlbEpoch && te.vaPage == vaPage && te.hostPtr != nullptr, 1)) {
                        const uint8_t* p = te.hostPtr + (addr & 0xFFFULL);
                        std::memcpy(&v1, p, sizeBytes);
                        std::memcpy(&v2, p + sizeBytes, sizeBytes);
                        goto ldp_done;
                    }
                }
                if (!fastReadRamChecked(addr, sizeBytes, cpu, v1, faultRaised, outFatalStop) ||
                    !fastReadRamChecked(addr + sizeBytes, sizeBytes, cpu, v2, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
            ldp_done:
                if (opc == 1U) {
                    v1 = static_cast<uint64_t>(signExtend(v1, 32));
                    v2 = static_cast<uint64_t>(signExtend(v2, 32));
                }
                writeRegFast(e.rd, v1);
                writeRegFast(e.rt2, v2);
            } else {
                const uint64_t v1 = readRegFast(e.rd);
                const uint64_t v2 = readRegFast(e.rt2);
                if (!fastWriteRamChecked(addr, v1, sizeBytes, cpu, faultRaised, outFatalStop) ||
                    !fastWriteRamChecked(addr + sizeBytes, v2, sizeBytes, cpu, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
            }
            if (mode == 1U || mode == 3U) {
                writeRegFast(e.rn, static_cast<uint64_t>(static_cast<int64_t>(base) + e.imm), true);
            }
            cpu.pc = nextPc;
            return true;
        }

        default:
            outHandledFast = false;
            return true;
    }
}

bool D10ApMachine::stepInstruction(Arm64VcpuState& cpu, bool& outFatalStop) {
    outFatalStop = false;
    bool faultRaised = false;
    uint32_t insn = 0U;
    if (__builtin_expect((cpu.pc & 3ULL) == 0ULL && cpu.tlb != nullptr &&
                         cpu.tlb->ifetchEpoch == cpu.tlbEpoch &&
                         cpu.tlb->ifetchVaPage == (cpu.pc >> 12) &&
                         cpu.tlb->ifetchHostPage != nullptr, 1)) {
        std::memcpy(&insn, cpu.tlb->ifetchHostPage + (cpu.pc & 0xFFFULL), 4U);
    } else {
        uint64_t insnWord = 0ULL;
        if (!readPhysicalChecked(cpu.pc, 4, cpu, insnWord, true, faultRaised, outFatalStop)) {
            return faultRaised;
        }
        insn = static_cast<uint32_t>(insnWord);
        if ((cpu.pc & 3ULL) == 0ULL && cpu.tlb != nullptr) {
            uint64_t pa = 0ULL;
            uint8_t* hostPtr = nullptr;
            uint32_t fsc = 0U;
            if (translateWithTlb(cpu.pc, cpu, pa, hostPtr, fsc) && hostPtr != nullptr) {
                const uint64_t pageOff = cpu.pc & 0xFFFULL;
                const uint8_t* pageBase = hostPtr - pageOff;
                const uint64_t paPage = pa & ~0xFFFULL;
                if (paPage >= kGuestDramBase) {
                    cpu.tlb->ifetchVaPage = cpu.pc >> 12;
                    cpu.tlb->ifetchEpoch = cpu.tlbEpoch;
                    cpu.tlb->ifetchDramOffPage = paPage - kGuestDramBase;
                    cpu.tlb->ifetchHostPage = pageBase;
                }
            }
        }
    }
    recordTraceEntry(cpu, cpu.pc, insn);
    return stepInstructionSlow(cpu, insn, outFatalStop, nullptr);
}

bool D10ApMachine::stepInstructionSlow(Arm64VcpuState& cpu, uint32_t insn,
                                       bool& outFatalStop, FastDecodeEntry* outDecode) {
    outFatalStop = false;
    bool faultRaised = false;

    if (insn == 0) {
        char buf[160];
        std::snprintf(buf, sizeof(buf),
                      "Fetched 0x00000000 (unmapped/zero insn) at PC=0x%016llx",
                      static_cast<unsigned long long>(cpu.pc));
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            haltReason_ = buf;
            lastError_ = buf;
            unhandledOpcode_ = 0;
            unhandledOpcodePc_ = cpu.pc;
        }
        DualLogger::instance().log(LogStream::UartKernel, std::string("[CPU0 HALT] ") + buf);
        outFatalStop = true;
        return false;
    }

    auto readReg = [&](uint32_t r, bool spAlias = false) -> uint64_t {
        if (r == 31) return spAlias ? (cpu.spSel ? cpu.sp : cpu.spEl0) : 0ULL;
        return cpu.x[r];
    };
    auto writeReg = [&](uint32_t r, uint64_t v, bool spAlias = false) {
        if (r == 31) {
            if (spAlias) {
                if (cpu.spSel) cpu.sp = v;
                else cpu.spEl0 = v;
            }
        } else {
            cpu.x[r] = v;
        }
    };

    const uint64_t nextPc = cpu.pc + 4;

    // 1. BR / BLR / RET
    if ((insn & 0xFF9FFC1FU) == 0xD61F0000U || (insn & 0xFFFFFC1FU) == 0xD65F0000U) {
        const bool isRet = (insn & 0xFFFFFC1FU) == 0xD65F0000U;
        const uint32_t op = isRet ? 2U : ((insn >> 21) & 0x3U);
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint64_t target = readReg(rn);
        if (op == 1U) cpu.x[30] = nextPc;
        if (target == 0ULL) {
            const char* branchKind = isRet ? "RET" : (op == 1U ? "BLR" : "BR");
            char buf[512];
            const bool fromEarlyTrap = cpu.inEarlyTrapDispatch ||
                                       !cpu.lastTrapPanic.empty() ||
                                       !cpu.lastTrapMsg.empty();
            if (fromEarlyTrap) {
                if (!cpu.lastTrapPanic.empty()) {
                    std::snprintf(buf, sizeof(buf),
                                  "XNU Early Panic (Clean Halt): %s | %s X%u -> 0x0 tại PC=0x%016llx (TrapPC=0x%016llx)",
                                  cpu.lastTrapPanic.c_str(),
                                  branchKind, rn,
                                  static_cast<unsigned long long>(cpu.pc),
                                  static_cast<unsigned long long>(cpu.lastTrapPc));
                } else {
                    std::snprintf(buf, sizeof(buf),
                                  "XNU Early Trap [%s] (Clean Halt) | %s X%u -> 0x0 tại PC=0x%016llx (TrapPC=0x%016llx)",
                                  cpu.lastTrapMsg.c_str(),
                                  branchKind, rn,
                                  static_cast<unsigned long long>(cpu.pc),
                                  static_cast<unsigned long long>(cpu.lastTrapPc));
                }
            } else {
                std::snprintf(buf, sizeof(buf),
                              "Null %s X%u -> 0x0 tại PC=0x%016llx (LR=0x%016llx ESR=0x%llx)",
                              branchKind, rn,
                              static_cast<unsigned long long>(cpu.pc),
                              static_cast<unsigned long long>(cpu.x[30]),
                              static_cast<unsigned long long>(cpu.esrEl1));
            }
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                haltReason_ = buf;
                lastError_ = buf;
                unhandledOpcode_ = insn;
                unhandledOpcodePc_ = cpu.pc;
            }
            const std::string logLine = std::string(fromEarlyTrap ? "[CPU0 CLEAN HALT] " : "[CPU0 HALT] ") + buf;
            DualLogger::instance().log(LogStream::UartKernel, logLine);
            DualLogger::instance().flush();
            outFatalStop = true;
            return false;
        }
        if (outDecode != nullptr) {
            outDecode->kind = FastOpKind::BrReg;
            outDecode->flags = static_cast<uint8_t>(op);
            outDecode->rn = static_cast<uint8_t>(rn);
        }
        cpu.pc = target;
        return true;
    }

    // 1b. ERET
    if (insn == 0xD69F03E0U) {
        cpu.nzcv = static_cast<uint32_t>(cpu.spsrEl1 & 0xF0000000ULL);
        cpu.daif = static_cast<uint32_t>(cpu.spsrEl1 & 0x000003C0ULL);
        cpu.spSel = static_cast<uint32_t>(cpu.spsrEl1 & 1ULL);
        clearExclusiveMonitor(cpu);
        cpu.inEarlyTrapDispatch = false;
        cpu.pc = cpu.elrEl1 != 0ULL ? cpu.elrEl1 : nextPc;
        return true;
    }

    // 2. Hints, Barriers, CLREX
    if ((insn & 0xFFFFF01FU) == 0xD503201FU || (insn & 0xFFFFF000U) == 0xD5033000U) {
        if (insn == 0xD503207FU) { // WFI: sleep briefly until timer or AIC IRQ fires
            cpu.wfiWaiting = true;
            cpu.pc = nextPc;
            return true;
        }
        if ((insn & 0xFFFFF0FFU) == 0xD503305FU) {
            clearExclusiveMonitor(cpu); // CLREX
        } else if (insn == 0xD503201FU && outDecode != nullptr) {
            outDecode->kind = FastOpKind::Nop;
        }
        cpu.pc = nextPc;
        return true;
    }

    // 2b. MSR PSTATE immediate (DAIFSet, DAIFClr, SPSel)
    if ((insn & 0xFFF8F01FU) == 0xD500401FU) {
        const uint32_t op1 = (insn >> 16) & 0x7U;
        const uint32_t crm = (insn >> 8) & 0xFU;
        const uint32_t op2 = (insn >> 5) & 0x7U;
        if (op1 == 0U && op2 == 5U) {
            cpu.spSel = crm & 1U;
        } else if (op1 == 3U && op2 == 6U) {
            cpu.daif |= (crm << 6); // DAIFSet
        } else if (op1 == 3U && op2 == 7U) {
            cpu.daif &= ~(crm << 6); // DAIFClr
        }
        cpu.pc = nextPc;
        return true;
    }

    // 2c. DC ZVA, AT (Address Translate), IC/DC/TLBI/SYSL maintenance ops
    if ((insn & 0xFFD80000U) == 0xD5080000U) {
        const bool isSysl = ((insn >> 21) & 1U) != 0U;
        if (isSysl) {
            const uint32_t rt = insn & 0x1FU;
            writeReg(rt, 0ULL);
        } else if ((insn & 0xFFFFFFE0U) == 0xD50B7420U) { // DC ZVA, Xt
            const uint32_t rt = insn & 0x1FU;
            const uint64_t lineBase = readReg(rt) & ~63ULL;
            for (uint64_t off = 0; off < 64ULL; off += 8ULL) {
                bool faultedZva = false;
                if (!writePhysicalChecked(lineBase + off, 0ULL, 8, cpu, faultedZva, outFatalStop)) {
                    return faultedZva;
                }
            }
        } else if ((insn & 0xFFF8FE00U) == 0xD5087800U) { // AT S1E1R/W/P, S1E0R/W -> PAR_EL1
            const uint32_t rt = insn & 0x1FU;
            const uint64_t va = readReg(rt);
            if ((cpu.sctlrEl1 & 1ULL) == 0ULL) {
                cpu.parEl1 = (va & 0x0000FFFFFFFFF000ULL) | (0xFFULL << 56);
            } else {
                const bool highVa = ((va >> 55) & 1ULL) != 0ULL;
                const uint64_t ttbr = highVa ? cpu.ttbr1El1 : cpu.ttbr0El1;
                const uint64_t tsz = highVa ? ((cpu.tcrEl1 >> 16) & 0x3FULL) : (cpu.tcrEl1 & 0x3FULL);
                const uint32_t tgCode = highVa
                    ? static_cast<uint32_t>((cpu.tcrEl1 >> 30) & 3ULL)
                    : static_cast<uint32_t>((cpu.tcrEl1 >> 14) & 3ULL);
                const bool epd = highVa
                    ? (((cpu.tcrEl1 >> 23) & 1ULL) != 0ULL)
                    : (((cpu.tcrEl1 >> 7) & 1ULL) != 0ULL);
                const bool tbi = highVa
                    ? (((cpu.tcrEl1 >> 38) & 1ULL) != 0ULL)
                    : (((cpu.tcrEl1 >> 37) & 1ULL) != 0ULL);
                uint64_t pa = 0;
                uint32_t fsc = 0x05U;
                if (walkPageTablesEx(va, ttbr, tsz, tgCode, highVa, epd, tbi, pa, fsc)) {
                    cpu.parEl1 = (pa & 0x0000FFFFFFFFF000ULL) | (0xFFULL << 56);
                } else {
                    cpu.parEl1 = 0x1ULL | (static_cast<uint64_t>(fsc & 0x3FU) << 1); // Translation fault F=1, FST=fsc
                }
            }
        } else {
            const uint32_t crn = (insn >> 12) & 0xFU;
            if (crn == 8U) { // All TLBI operations
                invalidateTlb(cpu);
            } else if (crn == 7U && cpu.tlb != nullptr) { // IC / DC cache maintenance
                cpu.tlb->ifetchVaPage = ~0ULL;
                cpu.tlb->ifetchHostPage = nullptr;
            }
        }
        cpu.pc = nextPc;
        return true;
    }

    // 3. MRS / MSR System Registers
    if ((insn & 0xFFF00000U) == 0xD5300000U) { // MRS
        const uint32_t rt = insn & 0x1FU;
        const uint32_t sysEnc = (insn >> 5) & 0x7FFFU;
        const uint64_t nowTicks = monotonicCounterTicks();
        uint64_t val = 0;
        switch (sysEnc) {
            case encodeSysReg(3, 0, 0, 0, 0): val = kGuestMidrEl1; break;          // MIDR_EL1
            case encodeSysReg(3, 0, 0, 0, 5): val = cpu.mpidrEl1; break;           // MPIDR_EL1 (matched to DT cpu0 reg)
            case encodeSysReg(3, 0, 0, 0, 6): val = 0ULL; break;                   // REVIDR_EL1
            case encodeSysReg(3, 0, 0, 4, 0): val = 0x0000000000000011ULL; break;  // ID_AA64PFR0_EL1 (EL0=A64, EL1=A64)
            case encodeSysReg(3, 0, 0, 4, 1): val = 0ULL; break;                   // ID_AA64PFR1_EL1
            case encodeSysReg(3, 0, 0, 5, 0): val = 0x0000000010305406ULL; break;  // ID_AA64DFR0_EL1
            case encodeSysReg(3, 0, 0, 6, 0): val = 0x0000000000011120ULL; break;  // ID_AA64ISAR0_EL1 (AES=2/PMULL, SHA1=1, SHA2=1/SHA256, CRC32=1)
            case encodeSysReg(3, 0, 0, 6, 1): val = 0ULL; break;                   // ID_AA64ISAR1_EL1
            case encodeSysReg(3, 0, 0, 7, 0): val = 0x0000000000101122ULL; break;  // ID_AA64MMFR0_EL1 (TGran16=1!)
            case encodeSysReg(3, 0, 0, 7, 1): val = 0ULL; break;                   // ID_AA64MMFR1_EL1
            case encodeSysReg(3, 0, 0, 7, 2): val = 0ULL; break;                   // ID_AA64MMFR2_EL1
            case encodeSysReg(3, 0, 1, 0, 0): val = cpu.sctlrEl1; break;           // SCTLR_EL1
            case encodeSysReg(3, 0, 1, 0, 1): val = cpu.actlrEl1; break;           // ACTLR_EL1
            case encodeSysReg(3, 0, 1, 0, 2): val = cpu.cpacrEl1; break;           // CPACR_EL1
            case encodeSysReg(3, 0, 2, 0, 0): val = cpu.ttbr0El1; break;           // TTBR0_EL1
            case encodeSysReg(3, 0, 2, 0, 1): val = cpu.ttbr1El1; break;           // TTBR1_EL1
            case encodeSysReg(3, 0, 2, 0, 2): val = cpu.tcrEl1; break;             // TCR_EL1
            case encodeSysReg(3, 0, 4, 0, 0): val = cpu.spsrEl1; break;            // SPSR_EL1
            case encodeSysReg(3, 0, 4, 0, 1): val = cpu.elrEl1; break;             // ELR_EL1
            case encodeSysReg(3, 0, 4, 1, 0): val = cpu.spEl0; break;              // SP_EL0
            case encodeSysReg(3, 0, 4, 2, 0): val = cpu.spSel; break;              // SPSel
            case encodeSysReg(3, 0, 4, 2, 2): val = 4ULL; break;                   // CurrentEL (EL1 = 1 << 2)
            case encodeSysReg(3, 0, 5, 1, 0): val = cpu.afsr0El1; break;           // AFSR0_EL1
            case encodeSysReg(3, 0, 5, 1, 1): val = cpu.afsr1El1; break;           // AFSR1_EL1
            case encodeSysReg(3, 0, 5, 2, 0): val = cpu.esrEl1; break;             // ESR_EL1
            case encodeSysReg(3, 0, 6, 0, 0): val = cpu.farEl1; break;             // FAR_EL1
            case encodeSysReg(3, 0, 7, 4, 0): val = cpu.parEl1; break;             // PAR_EL1
            case encodeSysReg(3, 0, 10, 2, 0): val = cpu.mairEl1; break;           // MAIR_EL1
            case encodeSysReg(3, 0, 10, 3, 0): val = cpu.amairEl1; break;          // AMAIR_EL1
            case encodeSysReg(3, 0, 12, 0, 0): val = cpu.vbarEl1; break;           // VBAR_EL1
            case encodeSysReg(3, 0, 12, 1, 0): { // ISR_EL1
                uint64_t isr = hasPendingAicIrq() ? (1ULL << 7) : 0ULL;
                const bool physArmed = (cpu.cntpCtlEl0 & 3ULL) == 1ULL;
                const bool virtArmed = (cpu.cntvCtlEl0 & 3ULL) == 1ULL;
                if ((physArmed && nowTicks >= cpu.cntpCvalEl0) ||
                    (virtArmed && nowTicks >= cpu.cntvCvalEl0)) {
                    isr |= (1ULL << 6);
                }
                val = isr;
                break;
            }
            case encodeSysReg(3, 0, 13, 0, 1): val = cpu.contextidrEl1; break;     // CONTEXTIDR_EL1
            case encodeSysReg(3, 0, 13, 0, 4): val = cpu.tpidrEl1; break;          // TPIDR_EL1
            case encodeSysReg(3, 0, 14, 1, 0): val = cpu.cntkctlEl1; break;        // CNTKCTL_EL1
            case encodeSysReg(3, 1, 0, 0, 0): val = 0x701FE019ULL; break;          // CCSIDR_EL1
            case encodeSysReg(3, 1, 0, 0, 1): val = 0x0A200023ULL; break;          // CLIDR_EL1
            case encodeSysReg(3, 2, 0, 0, 0): val = cpu.csselrEl1; break;          // CSSELR_EL1
            case encodeSysReg(3, 3, 0, 0, 1): val = 0x8444C004ULL; break;          // CTR_EL0
            case encodeSysReg(3, 3, 0, 0, 7): val = 0x4ULL; break;                 // DCZID_EL0 (64B lines)
            case encodeSysReg(3, 3, 4, 2, 0): val = cpu.nzcv; break;               // NZCV
            case encodeSysReg(3, 3, 4, 2, 1): val = cpu.daif; break;               // DAIF
            case encodeSysReg(3, 3, 4, 4, 0): val = cpu.fpcr; break;               // FPCR
            case encodeSysReg(3, 3, 4, 4, 1): val = cpu.fpsr; break;               // FPSR
            case encodeSysReg(3, 3, 9, 12, 0): val = cpu.pmcrEl0; break;           // PMCR_EL0
            case encodeSysReg(3, 3, 9, 12, 1): val = cpu.pmcntenEl0; break;        // PMCNTENSET_EL0
            case encodeSysReg(3, 3, 9, 13, 0): val = nowTicks * 75ULL; break;      // PMCCNTR_EL0 (~1.8GHz cycle counter)
            case encodeSysReg(3, 3, 13, 0, 2): val = cpu.tpidrEl0; break;          // TPIDR_EL0
            case encodeSysReg(3, 3, 13, 0, 3): val = cpu.tpidrRoEl0; break;        // TPIDRRO_EL0
            case encodeSysReg(3, 3, 14, 0, 0): val = kGuestCntFrqHz; break;        // CNTFRQ_EL0 (0x5F00)
            case encodeSysReg(3, 3, 14, 0, 1): val = nowTicks; break;              // CNTPCT_EL0 (0x5F01)
            case encodeSysReg(3, 3, 14, 0, 2): val = nowTicks; break;              // CNTVCT_EL0 (0x5F02)
            case encodeSysReg(3, 3, 14, 2, 0):                                     // CNTP_TVAL_EL0 (0x5F10)
                val = static_cast<uint64_t>(static_cast<uint32_t>(static_cast<int32_t>(cpu.cntpCvalEl0 - nowTicks)));
                break;
            case encodeSysReg(3, 3, 14, 2, 1): {                                   // CNTP_CTL_EL0 (0x5F11)
                uint64_t ctl = cpu.cntpCtlEl0 & ~4ULL;
                if ((ctl & 1ULL) != 0ULL && nowTicks >= cpu.cntpCvalEl0) ctl |= 4ULL;
                val = ctl;
                break;
            }
            case encodeSysReg(3, 3, 14, 2, 2): val = cpu.cntpCvalEl0; break;       // CNTP_CVAL_EL0 (0x5F12)
            case encodeSysReg(3, 3, 14, 3, 0):                                     // CNTV_TVAL_EL0 (0x5F18)
                val = static_cast<uint64_t>(static_cast<uint32_t>(static_cast<int32_t>(cpu.cntvCvalEl0 - nowTicks)));
                break;
            case encodeSysReg(3, 3, 14, 3, 1): {                                   // CNTV_CTL_EL0 (0x5F19)
                uint64_t ctl = cpu.cntvCtlEl0 & ~4ULL;
                if ((ctl & 1ULL) != 0ULL && nowTicks >= cpu.cntvCvalEl0) ctl |= 4ULL;
                val = ctl;
                break;
            }
            case encodeSysReg(3, 3, 14, 3, 2): val = cpu.cntvCvalEl0; break;       // CNTV_CVAL_EL0 (0x5F1A)
            default: {
                // Apple A10 implementation-defined registers (S3_x_c15_...)
                for (uint32_t i = 0; i < cpu.implDefCount; ++i) {
                    if (cpu.implDefKeys[i] == sysEnc) {
                        val = cpu.implDefVals[i];
                        break;
                    }
                }
                if (((sysEnc >> 7) & 0xFU) == 15U && ((sysEnc >> 11) & 0x7U) == 2U && ((sysEnc >> 3) & 0xFU) == 0U) {
                    // Apple S3_2_c15_c0_x PMU counter fallback -> advance with monotonic cycles
                    val = nowTicks * 75ULL;
                }
                break;
            }
        }
        writeReg(rt, val);
        cpu.pc = nextPc;
        return true;
    }
    if ((insn & 0xFFF00000U) == 0xD5100000U) { // MSR
        const uint32_t rt = insn & 0x1FU;
        const uint32_t sysEnc = (insn >> 5) & 0x7FFFU;
        const uint64_t val = readReg(rt);
        const uint64_t nowTicks = monotonicCounterTicks();
        switch (sysEnc) {
            case encodeSysReg(3, 0, 1, 0, 0): cpu.sctlrEl1 = val; invalidateTlb(cpu); break;
            case encodeSysReg(3, 0, 1, 0, 1): cpu.actlrEl1 = val; break;
            case encodeSysReg(3, 0, 1, 0, 2): cpu.cpacrEl1 = val; break;
            case encodeSysReg(3, 0, 2, 0, 0): cpu.ttbr0El1 = val; invalidateTlb(cpu); break;
            case encodeSysReg(3, 0, 2, 0, 1): cpu.ttbr1El1 = val; invalidateTlb(cpu); break;
            case encodeSysReg(3, 0, 2, 0, 2): cpu.tcrEl1 = val; invalidateTlb(cpu); break;
            case encodeSysReg(3, 0, 4, 0, 0): cpu.spsrEl1 = val; break;
            case encodeSysReg(3, 0, 4, 0, 1): cpu.elrEl1 = val; break;
            case encodeSysReg(3, 0, 4, 1, 0): cpu.spEl0 = val; break;
            case encodeSysReg(3, 0, 4, 2, 0): cpu.spSel = static_cast<uint32_t>(val & 1ULL); break;
            case encodeSysReg(3, 0, 5, 1, 0): cpu.afsr0El1 = val; break;
            case encodeSysReg(3, 0, 5, 1, 1): cpu.afsr1El1 = val; break;
            case encodeSysReg(3, 0, 5, 2, 0): cpu.esrEl1 = val; break;
            case encodeSysReg(3, 0, 6, 0, 0): cpu.farEl1 = val; break;
            case encodeSysReg(3, 0, 7, 4, 0): cpu.parEl1 = val; break;
            case encodeSysReg(3, 0, 10, 2, 0): cpu.mairEl1 = val; invalidateTlb(cpu); break;
            case encodeSysReg(3, 0, 10, 3, 0): cpu.amairEl1 = val; break;
            case encodeSysReg(3, 0, 12, 0, 0): cpu.vbarEl1 = val; break;
            case encodeSysReg(3, 0, 13, 0, 1): cpu.contextidrEl1 = val; invalidateTlb(cpu); break;
            case encodeSysReg(3, 0, 13, 0, 4): cpu.tpidrEl1 = val; break;
            case encodeSysReg(3, 0, 14, 1, 0): cpu.cntkctlEl1 = val; break;
            case encodeSysReg(3, 2, 0, 0, 0): cpu.csselrEl1 = val; break;
            case encodeSysReg(3, 3, 4, 2, 0): cpu.nzcv = static_cast<uint32_t>(val & 0xF0000000ULL); break;
            case encodeSysReg(3, 3, 4, 2, 1): cpu.daif = static_cast<uint32_t>(val & 0x3C0ULL); break;
            case encodeSysReg(3, 3, 4, 4, 0): cpu.fpcr = static_cast<uint32_t>(val); break;
            case encodeSysReg(3, 3, 4, 4, 1): cpu.fpsr = static_cast<uint32_t>(val); break;
            case encodeSysReg(3, 3, 9, 12, 0): cpu.pmcrEl0 = val; break;
            case encodeSysReg(3, 3, 9, 12, 1): cpu.pmcntenEl0 |= val; break;
            case encodeSysReg(3, 3, 9, 12, 2): cpu.pmcntenEl0 &= ~val; break;
            case encodeSysReg(3, 3, 13, 0, 2): cpu.tpidrEl0 = val; break;
            case encodeSysReg(3, 3, 13, 0, 3): cpu.tpidrRoEl0 = val; break;
            case encodeSysReg(3, 3, 14, 2, 0): cpu.cntpCvalEl0 = nowTicks + static_cast<uint64_t>(signExtend(val, 32)); break;
            case encodeSysReg(3, 3, 14, 2, 1): cpu.cntpCtlEl0 = val & 3ULL; break;
            case encodeSysReg(3, 3, 14, 2, 2): cpu.cntpCvalEl0 = val; break;
            case encodeSysReg(3, 3, 14, 3, 0): cpu.cntvCvalEl0 = nowTicks + static_cast<uint64_t>(signExtend(val, 32)); break;
            case encodeSysReg(3, 3, 14, 3, 1): cpu.cntvCtlEl0 = val & 3ULL; break;
            case encodeSysReg(3, 3, 14, 3, 2): cpu.cntvCvalEl0 = val; break;
            default: {
                bool stored = false;
                for (uint32_t i = 0; i < cpu.implDefCount; ++i) {
                    if (cpu.implDefKeys[i] == sysEnc) {
                        cpu.implDefVals[i] = val;
                        stored = true;
                        break;
                    }
                }
                if (!stored && cpu.implDefCount < cpu.implDefKeys.size()) {
                    cpu.implDefKeys[cpu.implDefCount] = sysEnc;
                    cpu.implDefVals[cpu.implDefCount] = val;
                    cpu.implDefCount++;
                }
                break;
            }
        }
        cpu.pc = nextPc;
        return true;
    }

    // 3b. Exception generation & Architectural Traps: SVC, BRK, HLT, UDF, and Apple DEBUGGER_TRAP_INST (0xE7FFDE00..0xE7FFDEFF)
    const bool isSvc = (insn & 0xFFE0001FU) == 0xD4000001U;
    const bool isBrk = (insn & 0xFFE0001FU) == 0xD4200000U;
    const bool isHlt = (insn & 0xFFE0001FU) == 0xD4400000U;
    const bool isAppleTrap = (insn & 0xFFFFFF00U) == 0xE7FFDE00U;
    const bool isUdf = (insn & 0xFFFF0000U) == 0x00000000U; // non-zero guaranteed above
    if (isSvc || isBrk || isHlt || isAppleTrap || isUdf) {
        const uint32_t imm16 = (isSvc || isBrk || isHlt)
            ? ((insn >> 5) & 0xFFFFU)
            : (isUdf ? (insn & 0xFFFFU) : 0U);
        std::string msgStr;
        std::string panicStr;
        if (isAppleTrap) {
            msgStr = readGuestCString(cpu.x[1], cpu);
            panicStr = readGuestCString(cpu.x[2], cpu);
            if (msgStr.empty() && panicStr.empty() && cpu.tpidrEl1 != 0ULL) {
                auto readGuestPtrInRam = [&](uint64_t va, uint64_t& outPtr) -> bool {
                    if (guestRam_ == nullptr || va == 0ULL) return false;
                    const uint64_t pa = translateGuestAddress(va, &cpu);
                    if (pa < kGuestDramBase || pa + 8U > kGuestDramBase + guestRamSize_) return false;
                    std::memcpy(&outPtr, guestRam_ + (pa - kGuestDramBase), 8U);
                    return true;
                };
                uint64_t cpuData = 0ULL;
                uint64_t dbgState = 0ULL;
                if (readGuestPtrInRam(cpu.tpidrEl1 + 0x428ULL, cpuData) && cpuData != 0ULL &&
                    readGuestPtrInRam(cpuData + 0x78ULL, dbgState) && dbgState != 0ULL) {
                    uint64_t dbMsgVa = 0ULL;
                    uint64_t dbPanicVa = 0ULL;
                    if (readGuestPtrInRam(dbgState + 0xb10ULL, dbMsgVa)) {
                        msgStr = readGuestCString(dbMsgVa, cpu);
                    }
                    if (readGuestPtrInRam(dbgState + 0xb18ULL, dbPanicVa)) {
                        panicStr = readGuestCString(dbPanicVa, cpu);
                    }
                }
            }
            if (cpu.trapLogCount < 16U) {
                cpu.trapLogCount++;
                auto readGuestU64Safe = [&](uint64_t va, uint64_t& outVal) -> bool {
                    if (guestRam_ == nullptr || va == 0ULL) return false;
                    const uint64_t pa = translateGuestAddress(va, &cpu);
                    if (pa < kGuestDramBase || pa + 8U > kGuestDramBase + guestRamSize_) return false;
                    std::memcpy(&outVal, guestRam_ + (pa - kGuestDramBase), 8U);
                    return true;
                };
                auto readGuestU32Safe = [&](uint64_t va, uint32_t& outVal) -> bool {
                    if (guestRam_ == nullptr || va == 0ULL) return false;
                    const uint64_t pa = translateGuestAddress(va, &cpu);
                    if (pa < kGuestDramBase || pa + 4U > kGuestDramBase + guestRamSize_) return false;
                    std::memcpy(&outVal, guestRam_ + (pa - kGuestDramBase), 4U);
                    return true;
                };
                if (!panicStr.empty() && panicStr.find('%') != std::string::npos &&
                    cpu.x[3] >= 0xFFFF000000000000ULL) {
                    std::string fmtOut;
                    fmtOut.reserve(panicStr.size() + 128U);
                    size_t argIdx = 0U;
                    for (size_t i = 0; i < panicStr.size() && fmtOut.size() < 320U; ++i) {
                        if (panicStr[i] == '%' && i + 1U < panicStr.size() && argIdx < 6U) {
                            size_t j = i + 1U;
                            bool isLong = false;
                            if (j < panicStr.size() && panicStr[j] == 'l') {
                                isLong = true;
                                j++;
                                if (j < panicStr.size() && panicStr[j] == 'l') j++;
                            }
                            if (j < panicStr.size()) {
                                const char sp = panicStr[j];
                                uint64_t argVal = 0ULL;
                                const bool hasArg = readGuestU64Safe(cpu.x[3] + argIdx * 8ULL, argVal);
                                if (hasArg && sp == 's') {
                                    argIdx++;
                                    std::string sub = readGuestCString(argVal, cpu);
                                    fmtOut += sub.empty() ? "<null>" : sub;
                                    i = j;
                                    continue;
                                } else if (hasArg && (sp == 'u' || sp == 'd' || sp == 'x' || sp == 'X' || sp == 'p')) {
                                    argIdx++;
                                    char numBuf[32];
                                    if (sp == 'u') {
                                        std::snprintf(numBuf, sizeof(numBuf), "%llu",
                                                      static_cast<unsigned long long>(isLong ? argVal : (argVal & 0xFFFFFFFFULL)));
                                    } else if (sp == 'd') {
                                        std::snprintf(numBuf, sizeof(numBuf), "%lld",
                                                      static_cast<long long>(isLong ? static_cast<int64_t>(argVal) : static_cast<int32_t>(argVal & 0xFFFFFFFFULL)));
                                    } else {
                                        std::snprintf(numBuf, sizeof(numBuf), "0x%llx",
                                                      static_cast<unsigned long long>((sp == 'p' || isLong) ? argVal : (argVal & 0xFFFFFFFFULL)));
                                    }
                                    fmtOut += numBuf;
                                    i = j;
                                    continue;
                                }
                            }
                        }
                        fmtOut.push_back(panicStr[i]);
                    }
                    if (!fmtOut.empty()) {
                        panicStr = std::move(fmtOut);
                    }
                }
                char trapBuf[640];
                std::snprintf(trapBuf, sizeof(trapBuf),
                              "[XNU_TRAP #%u] opc=0x%08x PC=0x%016llx type=0x%llx x30=0x%016llx msg=\"%s\" panic=\"%s\"",
                              cpu.trapLogCount,
                              insn,
                              static_cast<unsigned long long>(cpu.pc),
                              static_cast<unsigned long long>(cpu.x[0]),
                              static_cast<unsigned long long>(cpu.x[30]),
                              msgStr.c_str(),
                              panicStr.c_str());
                DualLogger::instance().log(LogStream::UartKernel, trapBuf);

                // Unwind frame pointers and verify DT page-table mapping right at trap time
                std::string btStr;
                std::vector<uint64_t> btAddrs;
                uint64_t fp = cpu.x[29];
                for (int depth = 0; depth < 8 && fp != 0ULL && (fp & 7ULL) == 0ULL; ++depth) {
                    uint64_t nextFp = 0ULL, retLr = 0ULL;
                    if (!readGuestU64Safe(fp, nextFp) || !readGuestU64Safe(fp + 8ULL, retLr)) break;
                    btAddrs.push_back(retLr);
                    char fbuf[40];
                    std::snprintf(fbuf, sizeof(fbuf), "%s0x%llx",
                                  (depth > 0 ? " <- " : ""),
                                  static_cast<unsigned long long>(retLr));
                    btStr += fbuf;
                    if (nextFp <= fp) break;
                    fp = nextFp;
                }
                uint64_t dtWalkPa = 0ULL;
                uint32_t dtWalkFsc = 0U;
                const bool dtMapped = (loadedKernel_.deviceTreeVirt != 0ULL) &&
                    walkPageTablesEx(loadedKernel_.deviceTreeVirt, cpu.ttbr1El1,
                                     (cpu.tcrEl1 >> 16) & 0x3FULL,
                                     static_cast<uint32_t>((cpu.tcrEl1 >> 30) & 3ULL),
                                     true,
                                     ((cpu.tcrEl1 >> 23) & 1ULL) != 0ULL,
                                     ((cpu.tcrEl1 >> 38) & 1ULL) != 0ULL,
                                     dtWalkPa, dtWalkFsc);
                char ctxBuf[640];
                std::snprintf(ctxBuf, sizeof(ctxBuf),
                              "[XNU_TRAP_CTX #%u] FP=0x%llx SP=0x%llx BT=[%s] | dtVA=0x%llx walk=%s(0x%llx) x0..x3=[0x%llx,0x%llx,0x%llx,0x%llx]",
                              cpu.trapLogCount,
                              static_cast<unsigned long long>(cpu.x[29]),
                              static_cast<unsigned long long>(cpu.spSel ? cpu.sp : cpu.spEl0),
                              btStr.c_str(),
                              static_cast<unsigned long long>(loadedKernel_.deviceTreeVirt),
                              dtMapped ? "OK" : "UNMAPPED",
                              static_cast<unsigned long long>(dtWalkPa),
                              static_cast<unsigned long long>(cpu.x[0]),
                              static_cast<unsigned long long>(cpu.x[1]),
                              static_cast<unsigned long long>(cpu.x[2]),
                              static_cast<unsigned long long>(cpu.x[3]));
                DualLogger::instance().log(LogStream::UartKernel, ctxBuf);

                // Dump instruction window around caller frame (BT[2] if available, else BT[0]) for offline diagnosis
                if (!btAddrs.empty()) {
                    const uint64_t targetAddr = (btAddrs.size() > 2U) ? btAddrs[2U] : btAddrs[0U];
                    std::string codeWin;
                    for (int off = -32; off <= 16; off += 4) {
                        uint32_t w = 0U;
                        if (readGuestU32Safe(static_cast<uint64_t>(static_cast<int64_t>(targetAddr) + off), w)) {
                            char wbuf[24];
                            std::snprintf(wbuf, sizeof(wbuf), "%s%08x", (codeWin.empty() ? "" : " "), w);
                            codeWin += wbuf;
                        }
                    }
                    if (!codeWin.empty()) {
                        char codeBuf[320];
                        std::snprintf(codeBuf, sizeof(codeBuf),
                                      "[XNU_TRAP_CODE #%u] base=0x%llx-0x20 ops=[%s]",
                                      cpu.trapLogCount,
                                      static_cast<unsigned long long>(targetAddr),
                                      codeWin.c_str());
                        DualLogger::instance().log(LogStream::UartKernel, codeBuf);
                    }
                }

                if (cpu.trapLogCount <= 8U) {
                    DualLogger::instance().flush();
                }
            }
        }

        if (cpu.vbarEl1 != 0ULL) {
            cpu.lastTrapPc = cpu.pc;
            cpu.lastTrapMsg = msgStr;
            cpu.lastTrapPanic = panicStr;
            cpu.inEarlyTrapDispatch = true;
            if (isSvc) {
                raiseSynchronousException(cpu, 0x15U, imm16, nextPc, 0ULL);
            } else if (isBrk) {
                raiseSynchronousException(cpu, 0x3CU, imm16, cpu.pc, 0ULL);
            } else {
                // Apple 0xe7ffdeff DEBUGGER_TRAP_INST, UDF #imm16, or EL1 HLT -> EC=0x00 Undefined Exception
                raiseSynchronousException(cpu, 0x00U, isUdf ? imm16 : 0U, cpu.pc, 0ULL);
            }
            return true;
        }

        const char* kind = isSvc ? "SVC without VBAR"
            : (isBrk ? "BRK trap without VBAR"
            : (isHlt ? "HLT trap without VBAR"
            : (isAppleTrap ? "Apple DEBUGGER_TRAP without VBAR" : "UDF trap without VBAR")));
        char buf[384];
        if (!panicStr.empty() || !msgStr.empty()) {
            std::snprintf(buf, sizeof(buf),
                          "%s (0x%08x) at PC=0x%016llx [%s%s%s]",
                          kind, insn, static_cast<unsigned long long>(cpu.pc),
                          msgStr.c_str(),
                          (!msgStr.empty() && !panicStr.empty()) ? " | " : "",
                          panicStr.c_str());
        } else {
            std::snprintf(buf, sizeof(buf),
                          "%s #0x%x (0x%08x) at PC=0x%016llx",
                          kind, imm16, insn, static_cast<unsigned long long>(cpu.pc));
        }
        {
            std::lock_guard<std::mutex> lock(stateMutex_);
            haltReason_ = buf;
            lastError_ = buf;
            unhandledOpcode_ = insn;
            unhandledOpcodePc_ = cpu.pc;
        }
        DualLogger::instance().log(LogStream::UartKernel, std::string("[CPU TRAP] ") + buf);
        outFatalStop = true;
        return false;
    }

    // 4. ADR / ADRP
    if ((insn & 0x1F000000U) == 0x10000000U) {
        const bool isAdrp = (insn >> 31) & 1U;
        const uint32_t rd = insn & 0x1FU;
        const uint64_t immhi = (insn >> 5) & 0x7FFFFU;
        const uint64_t immlo = (insn >> 29) & 0x3U;
        int64_t imm = signExtend((immhi << 2) | immlo, 21);
        uint64_t targetAddr = 0ULL;
        if (isAdrp) {
            imm <<= 12;
            targetAddr = (cpu.pc & ~0xFFFULL) + static_cast<uint64_t>(imm);
        } else {
            targetAddr = cpu.pc + static_cast<uint64_t>(imm);
        }
        writeReg(rd, targetAddr);
        if (outDecode != nullptr) {
            outDecode->kind = FastOpKind::Adr;
            outDecode->rd = static_cast<uint8_t>(rd);
            outDecode->imm = static_cast<int64_t>(targetAddr);
        }
        cpu.pc = nextPc;
        return true;
    }

    // 5. MOVZ / MOVK / MOVN
    if ((insn & 0x1F800000U) == 0x12800000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opc = (insn >> 29) & 0x3U;
        const uint32_t hw = (insn >> 21) & 0x3U;
        const uint64_t imm16 = (insn >> 5) & 0xFFFFU;
        const uint32_t rd = insn & 0x1FU;
        const uint32_t shift = hw * 16U;
        uint64_t res = 0;
        if (opc == 2) res = imm16 << shift;
        else if (opc == 3) res = (readReg(rd) & ~(0xFFFFULL << shift)) | (imm16 << shift);
        else if (opc == 0) res = ~(imm16 << shift);
        if (!is64) res &= 0xFFFFFFFFULL;
        writeReg(rd, res);
        if (outDecode != nullptr && opc != 1U) {
            outDecode->kind = FastOpKind::MovImm;
            outDecode->flags = static_cast<uint8_t>((is64 ? 1U : 0U) | (opc << 1));
            outDecode->rd = static_cast<uint8_t>(rd);
            outDecode->aux = static_cast<uint8_t>(shift);
            outDecode->imm = static_cast<int64_t>(imm16 << shift);
        }
        cpu.pc = nextPc;
        return true;
    }

    // 5b. Bitmask immediate logical: AND / ORR / EOR / ANDS (bits 28..23 == 100100)
    if ((insn & 0x1F800000U) == 0x12000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opc = (insn >> 29) & 0x3U;
        const uint32_t nBit = (insn >> 22) & 1U;
        const uint32_t immr = (insn >> 16) & 0x3FU;
        const uint32_t imms = (insn >> 10) & 0x3FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t imm = 0, tmask = 0;
        if (decodeBitMasks(nBit, imms, immr, is64, imm, tmask)) {
            uint64_t a = readReg(rn);
            if (!is64) a &= 0xFFFFFFFFULL;
            uint64_t res = 0;
            if (opc == 0 || opc == 3) res = a & imm;
            else if (opc == 1) res = a | imm;
            else res = a ^ imm;
            if (!is64) res &= 0xFFFFFFFFULL;
            if (opc == 3) {
                cpu.nzcv = computeNzcvLogic(res, is64);
                writeReg(rd, res, false);
            } else {
                writeReg(rd, res, true);
            }
            if (outDecode != nullptr) {
                outDecode->kind = FastOpKind::LogicImm;
                outDecode->flags = static_cast<uint8_t>((is64 ? 1U : 0U) | (opc << 1));
                outDecode->rd = static_cast<uint8_t>(rd);
                outDecode->rn = static_cast<uint8_t>(rn);
                outDecode->imm = static_cast<int64_t>(imm);
            }
            cpu.pc = nextPc;
            return true;
        }
    }

    // 5c. Bitfield: SBFM / BFM / UBFM (bits 28..23 == 100110)
    if ((insn & 0x1F800000U) == 0x13000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opc = (insn >> 29) & 0x3U;
        const uint32_t nBit = (insn >> 22) & 1U;
        const uint32_t immr = (insn >> 16) & 0x3FU;
        const uint32_t imms = (insn >> 10) & 0x3FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        const uint32_t width = is64 ? 64U : 32U;
        if (opc <= 2U && (is64 ? nBit == 1U : nBit == 0U)) {
            uint64_t src = readReg(rn);
            if (!is64) src &= 0xFFFFFFFFULL;
            uint64_t res = 0;
            if (imms >= immr) {
                const uint32_t len = imms - immr + 1U;
                const uint64_t fieldMask = (len >= 64U) ? ~0ULL : ((1ULL << len) - 1ULL);
                const uint64_t extracted = (src >> immr) & fieldMask;
                if (opc == 0U) { // SBFM
                    res = static_cast<uint64_t>(signExtend(extracted, static_cast<int>(len)));
                } else if (opc == 1U) { // BFM
                    const uint64_t dst = readReg(rd);
                    res = (dst & ~fieldMask) | extracted;
                } else { // UBFM
                    res = extracted;
                }
            } else {
                const uint32_t lsb = width - immr;
                const uint32_t len = imms + 1U;
                const uint64_t fieldMask = (len >= 64U) ? ~0ULL : ((1ULL << len) - 1ULL);
                const uint64_t shifted = (src & fieldMask) << lsb;
                if (opc == 0U) { // SBFM
                    const uint64_t topBit = (((src >> imms) & 1ULL) != 0ULL && (lsb + len < 64U))
                        ? (~0ULL << (lsb + len)) : 0ULL;
                    res = shifted | topBit;
                } else if (opc == 1U) { // BFM
                    const uint64_t dst = readReg(rd);
                    res = (dst & ~(fieldMask << lsb)) | shifted;
                } else { // UBFM
                    res = shifted;
                }
            }
            if (!is64) res &= 0xFFFFFFFFULL;
            writeReg(rd, res);
            if (outDecode != nullptr) {
                outDecode->kind = FastOpKind::Bitfield;
                outDecode->flags = static_cast<uint8_t>((is64 ? 1U : 0U) | (opc << 1));
                outDecode->rd = static_cast<uint8_t>(rd);
                outDecode->rn = static_cast<uint8_t>(rn);
                outDecode->aux = static_cast<uint8_t>(immr);
                outDecode->rm = static_cast<uint8_t>(imms);
            }
            cpu.pc = nextPc;
            return true;
        }
    }

    // 5d. EXTR (bits 28..23 == 100111, o21 == 0; N bit 22 must equal sf bit 31)
    if ((insn & 0x1FA00000U) == 0x13800000U) {
        const bool is64 = ((insn >> 31) & 1U) != 0U;
        const bool nBit = ((insn >> 22) & 1U) != 0U;
        if (is64 == nBit) {
            const uint32_t rm = (insn >> 16) & 0x1FU;
            const uint32_t imms = (insn >> 10) & 0x3FU;
            const uint32_t rn = (insn >> 5) & 0x1FU;
            const uint32_t rd = insn & 0x1FU;
            if (is64 || imms < 32U) {
                const uint32_t width = is64 ? 64U : 32U;
                const uint32_t lsb = imms & (width - 1U);
                uint64_t hi = readReg(rn);
                uint64_t lo = readReg(rm);
                if (!is64) {
                    hi &= 0xFFFFFFFFULL;
                    lo &= 0xFFFFFFFFULL;
                }
                uint64_t res = (lsb == 0) ? lo : ((lo >> lsb) | (hi << (width - lsb)));
                if (!is64) res &= 0xFFFFFFFFULL;
                writeReg(rd, res);
                cpu.pc = nextPc;
                return true;
            }
        }
    }

    // 6. B / BL unconditional
    if ((insn & 0x7C000000U) == 0x14000000U) {
        const bool isLink = (insn >> 31) & 1U;
        const int64_t offset = signExtend(insn & 0x03FFFFFFU, 26) * 4;
        if (isLink) cpu.x[30] = nextPc;
        if (outDecode != nullptr) {
            outDecode->kind = FastOpKind::B;
            outDecode->flags = isLink ? 1U : 0U;
            outDecode->imm = offset;
        }
        cpu.pc = static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + offset);
        return true;
    }

    // 7. B.cond
    if ((insn & 0xFF000010U) == 0x54000000U) {
        const uint32_t cond = insn & 0xFU;
        const int64_t offset = signExtend((insn >> 5) & 0x7FFFFU, 19) * 4;
        if (outDecode != nullptr) {
            outDecode->kind = FastOpKind::BCond;
            outDecode->flags = static_cast<uint8_t>(cond);
            outDecode->imm = offset;
        }
        if (checkCondition(cond, cpu.nzcv)) {
            cpu.pc = static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + offset);
            return true;
        }
        cpu.pc = nextPc;
        return true;
    }

    // 8. CBZ / CBNZ
    if ((insn & 0x7E000000U) == 0x34000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool isNz = (insn >> 24) & 1U;
        const uint32_t rt = insn & 0x1FU;
        const int64_t offset = signExtend((insn >> 5) & 0x7FFFFU, 19) * 4;
        if (outDecode != nullptr) {
            outDecode->kind = FastOpKind::Cbz;
            outDecode->flags = static_cast<uint8_t>((is64 ? 1U : 0U) | (isNz ? 2U : 0U));
            outDecode->rd = static_cast<uint8_t>(rt);
            outDecode->imm = offset;
        }
        uint64_t val = readReg(rt);
        if (!is64) val &= 0xFFFFFFFFULL;
        const bool taken = isNz ? (val != 0) : (val == 0);
        if (taken) {
            cpu.pc = static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + offset);
            return true;
        }
        cpu.pc = nextPc;
        return true;
    }

    // 8b. TBZ / TBNZ
    if ((insn & 0x7E000000U) == 0x36000000U) {
        const uint32_t bitHi = ((insn >> 31) & 1U) << 5;
        const uint32_t bitLo = (insn >> 19) & 0x1FU;
        const uint32_t bitPos = bitHi | bitLo;
        const bool isNz = (insn >> 24) & 1U;
        const uint32_t rt = insn & 0x1FU;
        const int64_t offset = signExtend((insn >> 5) & 0x3FFFU, 14) * 4;
        if (outDecode != nullptr) {
            outDecode->kind = FastOpKind::Tbz;
            outDecode->flags = isNz ? 1U : 0U;
            outDecode->rd = static_cast<uint8_t>(rt);
            outDecode->aux = static_cast<uint8_t>(bitPos);
            outDecode->imm = offset;
        }
        const bool bitSet = ((readReg(rt) >> bitPos) & 1ULL) != 0ULL;
        if (bitSet == isNz) {
            cpu.pc = static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + offset);
            return true;
        }
        cpu.pc = nextPc;
        return true;
    }

    // 9. ADD / SUB immediate
    if ((insn & 0x1F000000U) == 0x11000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool isSub = (insn >> 30) & 1U;
        const bool setFlags = (insn >> 29) & 1U;
        const bool sh = (insn >> 22) & 1U;
        uint64_t imm12 = (insn >> 10) & 0xFFFU;
        if (sh) imm12 <<= 12;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t a = readReg(rn, true);
        if (!is64) a &= 0xFFFFFFFFULL;
        uint64_t res = isSub ? (a - imm12) : (a + imm12);
        if (!is64) res &= 0xFFFFFFFFULL;
        if (setFlags) {
            cpu.nzcv = isSub ? computeNzcvSub(a, imm12, res, is64)
                             : computeNzcvAdd(a, imm12, res, is64);
        }
        writeReg(rd, res, !setFlags);
        if (outDecode != nullptr) {
            outDecode->kind = FastOpKind::AddSubImm;
            outDecode->flags = static_cast<uint8_t>((is64 ? 1U : 0U) | (isSub ? 2U : 0U) | (setFlags ? 4U : 0U));
            outDecode->rd = static_cast<uint8_t>(rd);
            outDecode->rn = static_cast<uint8_t>(rn);
            outDecode->imm = static_cast<int64_t>(imm12);
        }
        cpu.pc = nextPc;
        return true;
    }

    // 9b. ADD / SUB shifted register
    if ((insn & 0x1F200000U) == 0x0B000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool isSub = (insn >> 30) & 1U;
        const bool setFlags = (insn >> 29) & 1U;
        const uint32_t shiftType = (insn >> 22) & 0x3U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t imm6 = (insn >> 10) & 0x3FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t a = readReg(rn);
        if (!is64) a &= 0xFFFFFFFFULL;
        const uint64_t b = applyShift64(readReg(rm), shiftType, imm6, is64);
        uint64_t res = isSub ? (a - b) : (a + b);
        if (!is64) res &= 0xFFFFFFFFULL;
        if (setFlags) {
            cpu.nzcv = isSub ? computeNzcvSub(a, b, res, is64)
                             : computeNzcvAdd(a, b, res, is64);
        }
        writeReg(rd, res);
        if (outDecode != nullptr) {
            outDecode->kind = FastOpKind::AddSubReg;
            outDecode->flags = static_cast<uint8_t>((is64 ? 1U : 0U) | (isSub ? 2U : 0U) |
                                                    (setFlags ? 4U : 0U) | (shiftType << 3));
            outDecode->rd = static_cast<uint8_t>(rd);
            outDecode->rn = static_cast<uint8_t>(rn);
            outDecode->rm = static_cast<uint8_t>(rm);
            outDecode->aux = static_cast<uint8_t>(imm6);
        }
        cpu.pc = nextPc;
        return true;
    }

    // 9b-ext. ADD / SUB extended register (bits 28..21 == 01011001)
    if ((insn & 0x1FE00000U) == 0x0B200000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool isSub = (insn >> 30) & 1U;
        const bool setFlags = (insn >> 29) & 1U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t option = (insn >> 13) & 0x7U;
        const uint32_t imm3 = (insn >> 10) & 0x7U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t a = readReg(rn, true);
        if (!is64) a &= 0xFFFFFFFFULL;
        const uint64_t b = extendValue(readReg(rm), option, imm3, is64);
        uint64_t res = isSub ? (a - b) : (a + b);
        if (!is64) res &= 0xFFFFFFFFULL;
        if (setFlags) {
            cpu.nzcv = isSub ? computeNzcvSub(a, b, res, is64)
                             : computeNzcvAdd(a, b, res, is64);
        }
        writeReg(rd, res, !setFlags);
        cpu.pc = nextPc;
        return true;
    }

    // 9c. Logical shifted register: AND / ORR (MOV) / EOR / ANDS (TST)
    if ((insn & 0x1F000000U) == 0x0A000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opc = (insn >> 29) & 0x3U;
        const uint32_t shiftType = (insn >> 22) & 0x3U;
        const bool invert = (insn >> 21) & 1U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t imm6 = (insn >> 10) & 0x3FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t a = readReg(rn);
        if (!is64) a &= 0xFFFFFFFFULL;
        uint64_t b = applyShift64(readReg(rm), shiftType, imm6, is64);
        if (invert) b = is64 ? ~b : (~b & 0xFFFFFFFFULL);
        uint64_t res = 0;
        if (opc == 0 || opc == 3) res = a & b;
        else if (opc == 1) res = a | b;
        else res = a ^ b;
        if (!is64) res &= 0xFFFFFFFFULL;
        if (opc == 3) cpu.nzcv = computeNzcvLogic(res, is64);
        writeReg(rd, res);
        if (outDecode != nullptr) {
            outDecode->kind = FastOpKind::LogicReg;
            outDecode->flags = static_cast<uint8_t>((is64 ? 1U : 0U) | (opc << 1) |
                                                    ((invert ? 1U : 0U) << 3) | (shiftType << 4));
            outDecode->rd = static_cast<uint8_t>(rd);
            outDecode->rn = static_cast<uint8_t>(rn);
            outDecode->rm = static_cast<uint8_t>(rm);
            outDecode->aux = static_cast<uint8_t>(imm6);
        }
        cpu.pc = nextPc;
        return true;
    }

    // 9d. ADC / ADCS / SBC / SBCS (ARMv8 AddWithCarry)
    if ((insn & 0x1FE0FC00U) == 0x1A000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool isSub = (insn >> 30) & 1U;
        const bool setFlags = (insn >> 29) & 1U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t a = readReg(rn);
        uint64_t b = readReg(rm);
        if (!is64) {
            a &= 0xFFFFFFFFULL;
            b &= 0xFFFFFFFFULL;
        }
        const uint64_t c = (cpu.nzcv >> 29) & 1U;
        const uint64_t op2 = isSub ? (is64 ? ~b : (~b & 0xFFFFFFFFULL)) : b;
        const unsigned __int128 sum = static_cast<unsigned __int128>(a) + op2 + c;
        uint64_t res = static_cast<uint64_t>(sum);
        if (!is64) res &= 0xFFFFFFFFULL;
        if (setFlags) {
            uint32_t flags = computeNzcvLogic(res, is64);
            const bool carryOut = is64 ? ((sum >> 64) != 0) : ((sum >> 32) != 0);
            if (carryOut) flags |= (1U << 29);
            const uint32_t signShift = is64 ? 63U : 31U;
            const bool overflow = (((~(a ^ op2) & (a ^ res)) >> signShift) & 1ULL) != 0ULL;
            if (overflow) flags |= (1U << 28);
            cpu.nzcv = flags;
        }
        writeReg(rd, res);
        cpu.pc = nextPc;
        return true;
    }

    // 9e. Conditional Select: CSEL / CSINC / CSINV / CSNEG (bits 29..21 == 011010100, op2[11:10] == 00)
    if ((insn & 0x3FE00800U) == 0x1A800000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool invertOrNeg = ((insn >> 30) & 1U) != 0U;
        const uint32_t op2 = (insn >> 10) & 0x1U;
        const uint32_t cond = (insn >> 12) & 0xFU;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t res = 0;
        if (checkCondition(cond, cpu.nzcv)) {
            res = readReg(rn);
        } else {
            res = readReg(rm);
            if (!is64) res &= 0xFFFFFFFFULL;
            if (invertOrNeg) {
                res = op2 ? (~res + 1ULL) : ~res;
            } else if (op2) {
                res += 1ULL;
            }
        }
        if (!is64) res &= 0xFFFFFFFFULL;
        writeReg(rd, res);
        cpu.pc = nextPc;
        return true;
    }

    // 9f. CCMP / CCMN (bits 28..21 == 11010010)
    if ((insn & 0x3FE00410U) == 0x3A400000U) {
        const bool is64 = (insn >> 31) & 1U;
        const bool isSub = ((insn >> 30) & 1U) != 0U;
        const bool isImm = ((insn >> 11) & 1U) != 0U;
        const uint32_t rmOrImm = (insn >> 16) & 0x1FU;
        const uint32_t cond = (insn >> 12) & 0xFU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t nzcvImm = insn & 0xFU;
        if (checkCondition(cond, cpu.nzcv)) {
            uint64_t a = readReg(rn);
            uint64_t b = isImm ? rmOrImm : readReg(rmOrImm);
            if (!is64) {
                a &= 0xFFFFFFFFULL;
                b &= 0xFFFFFFFFULL;
            }
            uint64_t res = isSub ? (a - b) : (a + b);
            if (!is64) res &= 0xFFFFFFFFULL;
            cpu.nzcv = isSub ? computeNzcvSub(a, b, res, is64)
                             : computeNzcvAdd(a, b, res, is64);
        } else {
            cpu.nzcv = nzcvImm << 28;
        }
        cpu.pc = nextPc;
        return true;
    }

    // 9g. Data-Processing (2 source): UDIV, SDIV, LSLV, LSRV, ASRV, RORV, CRC32{C}{B,H,W,X}
    if ((insn & 0x5FE00000U) == 0x1AC00000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opcode = (insn >> 10) & 0x3FU;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t a = readReg(rn);
        uint64_t b = readReg(rm);
        if (!is64) {
            a &= 0xFFFFFFFFULL;
            b &= 0xFFFFFFFFULL;
        }
        uint64_t res = 0;
        bool handled = true;
        switch (opcode) {
            case 2: // UDIV
                res = (b == 0) ? 0ULL : (a / b);
                break;
            case 3: // SDIV
                if (b == 0) {
                    res = 0ULL;
                } else if (is64) {
                    const int64_t sa = static_cast<int64_t>(a);
                    const int64_t sb = static_cast<int64_t>(b);
                    res = (sa == std::numeric_limits<int64_t>::min() && sb == -1LL)
                        ? static_cast<uint64_t>(sa)
                        : static_cast<uint64_t>(sa / sb);
                } else {
                    const int32_t sa = static_cast<int32_t>(a);
                    const int32_t sb = static_cast<int32_t>(b);
                    res = (sa == std::numeric_limits<int32_t>::min() && sb == -1)
                        ? (static_cast<uint64_t>(sa) & 0xFFFFFFFFULL)
                        : (static_cast<uint64_t>(sa / sb) & 0xFFFFFFFFULL);
                }
                break;
            case 8:  res = applyShift64(a, 0, static_cast<uint32_t>(b), is64); break; // LSLV
            case 9:  res = applyShift64(a, 1, static_cast<uint32_t>(b), is64); break; // LSRV
            case 10: res = applyShift64(a, 2, static_cast<uint32_t>(b), is64); break; // ASRV
            case 11: res = applyShift64(a, 3, static_cast<uint32_t>(b), is64); break; // RORV
            case 0x10: case 0x11: case 0x12: case 0x13:
            case 0x14: case 0x15: case 0x16: case 0x17: { // CRC32 / CRC32C
                const bool castagnoli = ((opcode >> 2) & 1U) != 0U;
                const uint32_t sz = opcode & 3U;
                if ((sz == 3U && !is64) || (sz < 3U && is64)) {
                    handled = false;
                } else {
                    const uint8_t bytes = static_cast<uint8_t>(1U << sz);
                    const uint64_t fullData = readReg(rm);
                    res = crc32UpdateWord(static_cast<uint32_t>(readReg(rn)), fullData, bytes, castagnoli);
                }
                break;
            }
            default: handled = false; break;
        }
        if (handled) {
            if (!is64 && opcode < 0x10U) res &= 0xFFFFFFFFULL;
            writeReg(rd, res);
            cpu.pc = nextPc;
            return true;
        }
    }

    // 9h. Data-Processing (1 source): RBIT, REV16, REV32, REV, CLZ, CLS
    if ((insn & 0x5FFF0000U) == 0x5AC00000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t opcode = (insn >> 10) & 0x3FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        uint64_t v = readReg(rn);
        if (!is64) v &= 0xFFFFFFFFULL;
        uint64_t res = 0;
        bool handled = true;
        if (opcode == 0U) { // RBIT
            const uint32_t w = is64 ? 64U : 32U;
            for (uint32_t i = 0; i < w; ++i) {
                if ((v >> i) & 1ULL) res |= (1ULL << (w - 1U - i));
            }
        } else if (opcode == 1U) { // REV16
            const uint32_t lanes = is64 ? 4U : 2U;
            for (uint32_t i = 0; i < lanes; ++i) {
                const uint64_t hw = (v >> (i * 16U)) & 0xFFFFULL;
                const uint64_t swapped = ((hw & 0xFFULL) << 8) | ((hw >> 8) & 0xFFULL);
                res |= (swapped << (i * 16U));
            }
        } else if (opcode == 2U || (opcode == 3U && is64)) { // REV32 / REV64 / REV32-in-32
            if (!is64) {
                res = __builtin_bswap32(static_cast<uint32_t>(v));
            } else if (opcode == 3U) {
                res = __builtin_bswap64(v);
            } else {
                const uint32_t lo = __builtin_bswap32(static_cast<uint32_t>(v & 0xFFFFFFFFULL));
                const uint32_t hi = __builtin_bswap32(static_cast<uint32_t>(v >> 32));
                res = (static_cast<uint64_t>(hi) << 32) | lo;
            }
        } else if (opcode == 4U) { // CLZ
            if (v == 0) res = is64 ? 64ULL : 32ULL;
            else res = is64 ? static_cast<uint64_t>(__builtin_clzll(v))
                            : static_cast<uint64_t>(__builtin_clz(static_cast<uint32_t>(v)));
        } else if (opcode == 5U) { // CLS
            const uint64_t shifted = is64 ? (v ^ (v >> 1)) : ((v ^ (v >> 1)) & 0x7FFFFFFFULL);
            const uint64_t topMask = is64 ? 0x7FFFFFFFFFFFFFFFULL : 0x7FFFFFFFULL;
            const uint64_t masked = shifted & topMask;
            if (masked == 0) res = is64 ? 63ULL : 31ULL;
            else res = is64 ? static_cast<uint64_t>(__builtin_clzll(masked) - 1)
                            : static_cast<uint64_t>(__builtin_clz(static_cast<uint32_t>(masked)) - 1);
        } else {
            handled = false;
        }
        if (handled) {
            if (!is64) res &= 0xFFFFFFFFULL;
            writeReg(rd, res);
            cpu.pc = nextPc;
            return true;
        }
    }

    // 9i. Data-Processing (3 source): MADD / MSUB / MUL / SMADDL / UMADDL / SMULH / UMULH
    if ((insn & 0x1F000000U) == 0x1B000000U) {
        const bool is64 = (insn >> 31) & 1U;
        const uint32_t op31 = (insn >> 21) & 0x7U;
        const bool o0 = ((insn >> 15) & 1U) != 0U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t ra = (insn >> 10) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        if (op31 == 0U) {
            uint64_t a = readReg(rn);
            uint64_t b = readReg(rm);
            uint64_t acc = readReg(ra);
            uint64_t prod = a * b;
            uint64_t res = o0 ? (acc - prod) : (acc + prod);
            if (!is64) res &= 0xFFFFFFFFULL;
            writeReg(rd, res);
            cpu.pc = nextPc;
            return true;
        } else if (is64 && (op31 == 1U || op31 == 5U)) {
            const uint64_t acc = readReg(ra);
            uint64_t prod = 0;
            if (op31 == 1U) {
                prod = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(readReg(rn))) *
                                             static_cast<int64_t>(static_cast<int32_t>(readReg(rm))));
            } else {
                prod = (readReg(rn) & 0xFFFFFFFFULL) * (readReg(rm) & 0xFFFFFFFFULL);
            }
            writeReg(rd, o0 ? (acc - prod) : (acc + prod));
            cpu.pc = nextPc;
            return true;
        } else if (is64 && !o0 && (op31 == 2U || op31 == 6U)) { // SMULH / UMULH
            uint64_t hi = 0;
            if (op31 == 2U) {
                const __int128 prod = static_cast<__int128>(static_cast<int64_t>(readReg(rn))) *
                                      static_cast<__int128>(static_cast<int64_t>(readReg(rm)));
                hi = static_cast<uint64_t>(prod >> 64);
            } else {
                const unsigned __int128 prod = static_cast<unsigned __int128>(readReg(rn)) *
                                               static_cast<unsigned __int128>(readReg(rm));
                hi = static_cast<uint64_t>(prod >> 64);
            }
            writeReg(rd, hi);
            cpu.pc = nextPc;
            return true;
        }
    }

    // 10. LDR / PRFM literal (PC-relative: bits 29..27 == 011, V=0 or V=1)
    if ((insn & 0x3B000000U) == 0x18000000U) {
        const uint32_t opc = (insn >> 30) & 0x3U;
        const bool isSimd = ((insn >> 26) & 1U) != 0U;
        const uint32_t rt = insn & 0x1FU;
        const int64_t simm19 = signExtend((insn >> 5) & 0x7FFFFU, 19) * 4;
        const uint64_t addr = static_cast<uint64_t>(static_cast<int64_t>(cpu.pc) + simm19);
        if (!isSimd) {
            if (opc == 3U) { // PRFM literal (non-faulting prefetch)
                cpu.pc = nextPc;
                return true;
            }
            const uint8_t sizeBytes = (opc == 1U) ? 8U : 4U;
            uint64_t val = 0ULL;
            if (!readPhysicalChecked(addr, sizeBytes, cpu, val, false, faultRaised, outFatalStop)) {
                return faultRaised;
            }
            if (opc == 2U) {
                val = static_cast<uint64_t>(signExtend(val, 32));
            }
            writeReg(rt, val);
            cpu.pc = nextPc;
            return true;
        } else if (opc <= 2U) {
            if (opc == 0U) { // LDR Sn
                uint64_t val = 0ULL;
                if (!readPhysicalChecked(addr, 4U, cpu, val, false, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
                cpu.vLo[rt] = val & 0xFFFFFFFFULL;
                cpu.vHi[rt] = 0ULL;
            } else if (opc == 1U) { // LDR Dn
                uint64_t val = 0ULL;
                if (!readPhysicalChecked(addr, 8U, cpu, val, false, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
                cpu.vLo[rt] = val;
                cpu.vHi[rt] = 0ULL;
            } else { // LDR Qn
                uint64_t lo = 0ULL;
                uint64_t hi = 0ULL;
                if (!readPhysical128Checked(addr, lo, hi, cpu, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
                cpu.vLo[rt] = lo;
                cpu.vHi[rt] = hi;
            }
            cpu.pc = nextPc;
            return true;
        }
    }

    // 10b. STP / LDP / LDPSW / STNP / LDNP (both V=0 GPR and V=1 SIMD/FP including 0x6d0a23e9 STP D9, D8)
    if ((insn & 0x3A000000U) == 0x28000000U) {
        const uint32_t opc = (insn >> 30) & 0x3U;
        const bool isSimd = ((insn >> 26) & 1U) != 0U;
        const uint32_t mode = (insn >> 23) & 0x3U; // 0=non-temporal, 1=post, 2=signed-off, 3=pre
        const bool isLoad = ((insn >> 22) & 1U) != 0U;
        const uint32_t rt2 = (insn >> 10) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt1 = insn & 0x1FU;

        if (opc <= 2U) {
            const uint8_t sizeBytes = isSimd
                ? static_cast<uint8_t>(4U << opc) // S=4, D=8, Q=16
                : static_cast<uint8_t>((opc == 2U) ? 8U : 4U);
            const int64_t simm7 = signExtend((insn >> 15) & 0x7FU, 7) * sizeBytes;
            const uint64_t base = readReg(rn, true);
            const uint64_t addr = (mode == 1U)
                ? base
                : static_cast<uint64_t>(static_cast<int64_t>(base) + simm7);

            if (!isSimd) {
                if (isLoad) {
                    uint64_t v1 = 0ULL;
                    uint64_t v2 = 0ULL;
                    if (!readPhysicalChecked(addr, sizeBytes, cpu, v1, false, faultRaised, outFatalStop) ||
                        !readPhysicalChecked(addr + sizeBytes, sizeBytes, cpu, v2, false, faultRaised, outFatalStop)) {
                        return faultRaised;
                    }
                    if (opc == 1U) { // LDPSW
                        v1 = static_cast<uint64_t>(signExtend(v1, 32));
                        v2 = static_cast<uint64_t>(signExtend(v2, 32));
                    }
                    writeReg(rt1, v1);
                    writeReg(rt2, v2);
                } else {
                    if (!writePhysicalChecked(addr, readReg(rt1), sizeBytes, cpu, faultRaised, outFatalStop) ||
                        !writePhysicalChecked(addr + sizeBytes, readReg(rt2), sizeBytes, cpu, faultRaised, outFatalStop)) {
                        return faultRaised;
                    }
                }
            } else {
                if (isLoad) {
                    if (sizeBytes == 16U) {
                        uint64_t lo1 = 0ULL, hi1 = 0ULL, lo2 = 0ULL, hi2 = 0ULL;
                        if (!readPhysical128Checked(addr, lo1, hi1, cpu, faultRaised, outFatalStop) ||
                            !readPhysical128Checked(addr + 16U, lo2, hi2, cpu, faultRaised, outFatalStop)) {
                            return faultRaised;
                        }
                        cpu.vLo[rt1] = lo1;
                        cpu.vHi[rt1] = hi1;
                        cpu.vLo[rt2] = lo2;
                        cpu.vHi[rt2] = hi2;
                    } else {
                        uint64_t v1 = 0ULL, v2 = 0ULL;
                        if (!readPhysicalChecked(addr, sizeBytes, cpu, v1, false, faultRaised, outFatalStop) ||
                            !readPhysicalChecked(addr + sizeBytes, sizeBytes, cpu, v2, false, faultRaised, outFatalStop)) {
                            return faultRaised;
                        }
                        cpu.vLo[rt1] = v1;
                        cpu.vHi[rt1] = 0ULL;
                        cpu.vLo[rt2] = v2;
                        cpu.vHi[rt2] = 0ULL;
                    }
                } else {
                    if (sizeBytes == 16U) {
                        if (!writePhysical128Checked(addr, cpu.vLo[rt1], cpu.vHi[rt1], cpu, faultRaised, outFatalStop) ||
                            !writePhysical128Checked(addr + 16U, cpu.vLo[rt2], cpu.vHi[rt2], cpu, faultRaised, outFatalStop)) {
                            return faultRaised;
                        }
                    } else {
                        if (!writePhysicalChecked(addr, cpu.vLo[rt1], sizeBytes, cpu, faultRaised, outFatalStop) ||
                            !writePhysicalChecked(addr + sizeBytes, cpu.vLo[rt2], sizeBytes, cpu, faultRaised, outFatalStop)) {
                            return faultRaised;
                        }
                    }
                }
            }
            if (mode == 1U || mode == 3U) {
                writeReg(rn, static_cast<uint64_t>(static_cast<int64_t>(base) + simm7), true);
            }
            if (outDecode != nullptr && !isSimd && (isLoad || opc != 1U)) {
                outDecode->kind = FastOpKind::LdpStpGpr;
                outDecode->flags = static_cast<uint8_t>(opc | (mode << 2) | ((isLoad ? 1U : 0U) << 4));
                outDecode->rd = static_cast<uint8_t>(rt1);
                outDecode->rt2 = static_cast<uint8_t>(rt2);
                outDecode->rn = static_cast<uint8_t>(rn);
                outDecode->imm = simm7;
            }
            cpu.pc = nextPc;
            return true;
        }
    }

    // 10c. Exclusives, Ordered (LDAR/STLR/LDLAR/STLLR), & LSE CAS / CASP
    if ((insn & 0x3F000000U) == 0x08000000U) {
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint8_t sizeBytes = static_cast<uint8_t>(1U << sizeLog2);
        const bool isOrderedBit23 = ((insn >> 23) & 1U) != 0U;
        const bool isLoad = ((insn >> 22) & 1U) != 0U;
        const bool isPairBit21 = ((insn >> 21) & 1U) != 0U;
        const uint32_t rs = (insn >> 16) & 0x1FU;
        const uint32_t rt2 = (insn >> 10) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint64_t addr = readReg(rn, true);

        if ((insn & 0x3FA07C00U) == 0x08A07C00U) { // CAS / CASA / CASL / CASAL
            const uint64_t mask = (sizeBytes == 8U) ? ~0ULL : ((1ULL << (sizeBytes * 8U)) - 1ULL);
            const uint64_t expected = readReg(rs) & mask;
            const uint64_t desired = readReg(rt) & mask;
            uint64_t curRaw = 0ULL;
            if (!readPhysicalChecked(addr, sizeBytes, cpu, curRaw, false, faultRaised, outFatalStop)) {
                return faultRaised;
            }
            const uint64_t cur = curRaw & mask;
            if (cur == expected) {
                if (!writePhysicalChecked(addr, desired, sizeBytes, cpu, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
            }
            writeReg(rs, cur);
            cpu.pc = nextPc;
            return true;
        }
        if ((insn & 0xBFA07C00U) == 0x08207C00U) { // CASP / CASPA / CASPL / CASPAL
            const bool is64 = ((insn >> 30) & 1U) != 0U;
            const uint8_t elemBytes = is64 ? 8U : 4U;
            const uint64_t mask = is64 ? ~0ULL : 0xFFFFFFFFULL;
            const uint64_t exp0 = readReg(rs) & mask;
            const uint64_t exp1 = readReg((rs + 1U) & 31U) & mask;
            uint64_t cur0Raw = 0ULL, cur1Raw = 0ULL;
            if (!readPhysicalChecked(addr, elemBytes, cpu, cur0Raw, false, faultRaised, outFatalStop) ||
                !readPhysicalChecked(addr + elemBytes, elemBytes, cpu, cur1Raw, false, faultRaised, outFatalStop)) {
                return faultRaised;
            }
            const uint64_t cur0 = cur0Raw & mask;
            const uint64_t cur1 = cur1Raw & mask;
            if (cur0 == exp0 && cur1 == exp1) {
                if (!writePhysicalChecked(addr, readReg(rt) & mask, elemBytes, cpu, faultRaised, outFatalStop) ||
                    !writePhysicalChecked(addr + elemBytes, readReg((rt + 1U) & 31U) & mask, elemBytes, cpu, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
            }
            writeReg(rs, cur0);
            writeReg((rs + 1U) & 31U, cur1);
            cpu.pc = nextPc;
            return true;
        }

        const bool isExcl = !isOrderedBit23;
        const bool isPair = isExcl && isPairBit21;
        if (!isPair) {
            if (isLoad) {
                uint64_t val = 0ULL;
                if (!readPhysicalChecked(addr, sizeBytes, cpu, val, false, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
                if (isExcl) {
                    uint64_t pa = 0ULL;
                    uint8_t* hostPtr = nullptr;
                    uint32_t fsc = 0U;
                    if (!translateWithTlb(addr, cpu, pa, hostPtr, fsc)) {
                        reportTranslationFault(cpu, addr, false, false, fsc, faultRaised, outFatalStop);
                        return faultRaised;
                    }
                    const uint64_t granule = pa & ~0x3FULL;
                    cpu.exclusiveValid = true;
                    cpu.exclusiveAddr = addr;
                    cpu.exclusivePaGranule = granule;
                    if (__builtin_expect(unhaltedVcpuCount_.load(std::memory_order_acquire) > 1U, 0)) {
                        std::lock_guard<std::mutex> lock(exclMonitorMutex_);
                        globalExclPaGranule_.store(granule, std::memory_order_release);
                        globalExclOwnerCpu_.store(cpu.cpuId, std::memory_order_release);
                    }
                }
                writeReg(rt, val);
            } else if (isExcl) {
                uint64_t pa = 0ULL;
                uint8_t* hostPtr = nullptr;
                uint32_t fsc = 0U;
                if (!translateWithTlb(addr, cpu, pa, hostPtr, fsc)) {
                    reportTranslationFault(cpu, addr, true, false, fsc, faultRaised, outFatalStop);
                    return faultRaised;
                }
                const uint64_t storeVal = readReg(rt);
                const uint64_t storeGranule = pa & ~0x3FULL;
                const bool multiVcpu = (__builtin_expect(unhaltedVcpuCount_.load(std::memory_order_acquire) > 1U, 0));
                std::unique_lock<std::mutex> exclLock(exclMonitorMutex_, std::defer_lock);
                if (multiVcpu) {
                    exclLock.lock();
                }
                bool exclOk = cpu.exclusiveValid && (cpu.exclusivePaGranule == storeGranule);
                if (exclOk && multiVcpu) {
                    exclOk = (globalExclPaGranule_.load(std::memory_order_relaxed) == storeGranule) &&
                             (globalExclOwnerCpu_.load(std::memory_order_relaxed) == cpu.cpuId);
                }
                cpu.exclusiveValid = false;
                cpu.exclusiveAddr = 0ULL;
                cpu.exclusivePaGranule = ~0ULL;
                if (multiVcpu && globalExclOwnerCpu_.load(std::memory_order_relaxed) == cpu.cpuId) {
                    globalExclPaGranule_.store(~0ULL, std::memory_order_release);
                }
                if (!exclOk) {
                    writeReg(rs, 1ULL); // 1 = exclusive store failed (reservation lost)
                    cpu.pc = nextPc;
                    return true;
                }
                if (!writePhysicalChecked(addr, storeVal, sizeBytes, cpu, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
                writeReg(rs, 0ULL); // 0 = exclusive store succeeded
            } else {
                if (!writePhysicalChecked(addr, readReg(rt), sizeBytes, cpu, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
            }
            cpu.pc = nextPc;
            return true;
        } else if (sizeLog2 >= 2U) {
            if (isLoad) {
                uint64_t v1 = 0ULL, v2 = 0ULL;
                if (!readPhysicalChecked(addr, sizeBytes, cpu, v1, false, faultRaised, outFatalStop) ||
                    !readPhysicalChecked(addr + sizeBytes, sizeBytes, cpu, v2, false, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
                uint64_t pa = 0ULL;
                uint8_t* hostPtr = nullptr;
                uint32_t fsc = 0U;
                if (!translateWithTlb(addr, cpu, pa, hostPtr, fsc)) {
                    reportTranslationFault(cpu, addr, false, false, fsc, faultRaised, outFatalStop);
                    return faultRaised;
                }
                const uint64_t granule = pa & ~0x3FULL;
                cpu.exclusiveValid = true;
                cpu.exclusiveAddr = addr;
                cpu.exclusivePaGranule = granule;
                if (__builtin_expect(unhaltedVcpuCount_.load(std::memory_order_acquire) > 1U, 0)) {
                    std::lock_guard<std::mutex> lock(exclMonitorMutex_);
                    globalExclPaGranule_.store(granule, std::memory_order_release);
                    globalExclOwnerCpu_.store(cpu.cpuId, std::memory_order_release);
                }
                writeReg(rt, v1);
                writeReg(rt2, v2);
            } else {
                uint64_t pa = 0ULL;
                uint8_t* hostPtr = nullptr;
                uint32_t fsc = 0U;
                if (!translateWithTlb(addr, cpu, pa, hostPtr, fsc)) {
                    reportTranslationFault(cpu, addr, true, false, fsc, faultRaised, outFatalStop);
                    return faultRaised;
                }
                if (((addr & 0xFFFULL) + sizeBytes * 2U) > 0x1000ULL) {
                    uint64_t pa2 = 0ULL;
                    uint8_t* hostPtr2 = nullptr;
                    uint32_t fsc2 = 0U;
                    if (!translateWithTlb(addr + sizeBytes, cpu, pa2, hostPtr2, fsc2)) {
                        reportTranslationFault(cpu, addr + sizeBytes, true, false, fsc2, faultRaised, outFatalStop);
                        return faultRaised;
                    }
                }
                const uint64_t v1 = readReg(rt);
                const uint64_t v2 = readReg(rt2);
                const uint64_t storeGranule = pa & ~0x3FULL;
                const bool multiVcpu = (__builtin_expect(unhaltedVcpuCount_.load(std::memory_order_acquire) > 1U, 0));
                std::unique_lock<std::mutex> exclLock(exclMonitorMutex_, std::defer_lock);
                if (multiVcpu) {
                    exclLock.lock();
                }
                bool exclOk = cpu.exclusiveValid && (cpu.exclusivePaGranule == storeGranule);
                if (exclOk && multiVcpu) {
                    exclOk = (globalExclPaGranule_.load(std::memory_order_relaxed) == storeGranule) &&
                             (globalExclOwnerCpu_.load(std::memory_order_relaxed) == cpu.cpuId);
                }
                cpu.exclusiveValid = false;
                cpu.exclusiveAddr = 0ULL;
                cpu.exclusivePaGranule = ~0ULL;
                if (multiVcpu && globalExclOwnerCpu_.load(std::memory_order_relaxed) == cpu.cpuId) {
                    globalExclPaGranule_.store(~0ULL, std::memory_order_release);
                }
                if (!exclOk) {
                    writeReg(rs, 1ULL);
                    cpu.pc = nextPc;
                    return true;
                }
                if (!writePhysicalChecked(addr, v1, sizeBytes, cpu, faultRaised, outFatalStop) ||
                    !writePhysicalChecked(addr + sizeBytes, v2, sizeBytes, cpu, faultRaised, outFatalStop)) {
                    return faultRaised;
                }
                writeReg(rs, 0ULL);
            }
            cpu.pc = nextPc;
            return true;
        }
    }

    // 10d. ARMv8.1 LSE Atomic Memory Ops (LDADD/LDCLR/LDEOR/LDSET/LDSMAX/LDSMIN/LDUMAX/LDUMIN/SWP) & LDAPR
    if ((insn & 0x3FFFFC00U) == 0x38BFC000U) { // LDAPR{B,H,}
        const uint8_t sizeBytes = static_cast<uint8_t>(1U << ((insn >> 30) & 0x3U));
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        uint64_t val = 0ULL;
        if (!readPhysicalChecked(readReg(rn, true), sizeBytes, cpu, val, false, faultRaised, outFatalStop)) {
            return faultRaised;
        }
        writeReg(rt, val);
        cpu.pc = nextPc;
        return true;
    }
    if ((insn & 0x3B200C00U) == 0x38200000U) {
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint8_t sizeBytes = static_cast<uint8_t>(1U << sizeLog2);
        const uint32_t o3 = (insn >> 15) & 1U;
        const uint32_t opc = (insn >> 12) & 0x7U;
        const uint32_t rs = (insn >> 16) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        if (o3 == 0U || opc == 0U) {
            const uint32_t bits = static_cast<uint32_t>(sizeBytes) * 8U;
            const uint64_t mask = (bits == 64U) ? ~0ULL : ((1ULL << bits) - 1ULL);
            const uint64_t addr = readReg(rn, true);
            uint64_t oldRaw = 0ULL;
            if (!readPhysicalChecked(addr, sizeBytes, cpu, oldRaw, false, faultRaised, outFatalStop)) {
                return faultRaised;
            }
            const uint64_t oldVal = oldRaw & mask;
            const uint64_t operand = readReg(rs) & mask;
            uint64_t newVal = oldVal;
            if (o3 == 1U) {
                newVal = operand; // SWP
            } else {
                const int64_t sOld = signExtend(oldVal, static_cast<int>(bits));
                const int64_t sOp = signExtend(operand, static_cast<int>(bits));
                switch (opc) {
                    case 0U: newVal = (oldVal + operand) & mask; break;                         // LDADD
                    case 1U: newVal = (oldVal & ~operand) & mask; break;                        // LDCLR
                    case 2U: newVal = (oldVal ^ operand) & mask; break;                         // LDEOR
                    case 3U: newVal = (oldVal | operand) & mask; break;                         // LDSET
                    case 4U: newVal = static_cast<uint64_t>(std::max(sOld, sOp)) & mask; break; // LDSMAX
                    case 5U: newVal = static_cast<uint64_t>(std::min(sOld, sOp)) & mask; break; // LDSMIN
                    case 6U: newVal = std::max(oldVal, operand) & mask; break;                  // LDUMAX
                    case 7U: newVal = std::min(oldVal, operand) & mask; break;                  // LDUMIN
                }
            }
            if (!writePhysicalChecked(addr, newVal, sizeBytes, cpu, faultRaised, outFatalStop)) {
                return faultRaised;
            }
            writeReg(rt, oldVal);
            cpu.pc = nextPc;
            return true;
        }
    }

    // Helper lambdas for single-register GPR & SIMD/FP Load/Store (NOTE: V bit 26 is explicitly masked!)
    auto performSingleLoadStoreGpr = [&](uint32_t sizeLog2, uint32_t opc, uint32_t rt, uint64_t addr) -> bool {
        if (sizeLog2 == 3U && opc == 2U) {
            return true; // PRFM / PRFUM prefetch -> non-faulting, never touch registers
        }
        const uint8_t sizeBytes = static_cast<uint8_t>(1U << sizeLog2);
        const bool isStore = (opc == 0U);
        if (isStore) {
            return writePhysicalChecked(addr, readReg(rt), sizeBytes, cpu, faultRaised, outFatalStop);
        }
        uint64_t val = 0ULL;
        if (!readPhysicalChecked(addr, sizeBytes, cpu, val, false, faultRaised, outFatalStop)) {
            return false;
        }
        if (opc == 2U || opc == 3U) {
            if (sizeBytes == 1U) val = static_cast<uint64_t>(signExtend(val, 8));
            else if (sizeBytes == 2U) val = static_cast<uint64_t>(signExtend(val, 16));
            else if (sizeBytes == 4U) val = static_cast<uint64_t>(signExtend(val, 32));
            if (opc == 3U) val &= 0xFFFFFFFFULL;
        }
        writeReg(rt, val);
        return true;
    };

    auto performSingleLoadStoreSimd = [&](uint32_t sizeLog2, uint32_t opc, uint32_t rt, uint64_t addr, bool& outOk) -> bool {
        if (opc >= 2U && sizeLog2 != 0U) {
            outOk = false;
            return false;
        }
        const uint8_t sizeBytes = (opc >= 2U) ? 16U : static_cast<uint8_t>(1U << sizeLog2);
        const bool isLoad = (opc & 1U) != 0U;
        if (isLoad) {
            if (sizeBytes == 16U) {
                uint64_t lo = 0ULL, hi = 0ULL;
                if (!readPhysical128Checked(addr, lo, hi, cpu, faultRaised, outFatalStop)) {
                    outOk = false;
                    return true;
                }
                cpu.vLo[rt] = lo;
                cpu.vHi[rt] = hi;
            } else {
                uint64_t val = 0ULL;
                if (!readPhysicalChecked(addr, sizeBytes, cpu, val, false, faultRaised, outFatalStop)) {
                    outOk = false;
                    return true;
                }
                cpu.vLo[rt] = val;
                cpu.vHi[rt] = 0ULL;
            }
        } else {
            if (sizeBytes == 16U) {
                if (!writePhysical128Checked(addr, cpu.vLo[rt], cpu.vHi[rt], cpu, faultRaised, outFatalStop)) {
                    outOk = false;
                    return true;
                }
            } else {
                if (!writePhysicalChecked(addr, cpu.vLo[rt], sizeBytes, cpu, faultRaised, outFatalStop)) {
                    outOk = false;
                    return true;
                }
            }
        }
        outOk = true;
        return true;
    };

    // 11. Load/Store Unsigned Scaled Offset (GPR V=0: 0x39000000, SIMD V=1: 0x3D000000)
    if ((insn & 0x3B000000U) == 0x39000000U) {
        const bool isSimd = ((insn >> 26) & 1U) != 0U;
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint32_t opc = (insn >> 22) & 0x3U;
        const uint64_t imm12 = (insn >> 10) & 0xFFFU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint32_t scaleShift = (isSimd && opc >= 2U) ? 4U : sizeLog2;
        const uint64_t addr = readReg(rn, true) + (imm12 << scaleShift);
        if (!isSimd) {
            if (!performSingleLoadStoreGpr(sizeLog2, opc, rt, addr)) {
                return faultRaised;
            }
            if (outDecode != nullptr) {
                if (sizeLog2 == 3U && opc == 2U) {
                    outDecode->kind = FastOpKind::Nop;
                } else {
                    outDecode->kind = FastOpKind::LdrStrImm;
                    outDecode->flags = static_cast<uint8_t>(sizeLog2 | (opc << 2));
                    outDecode->rd = static_cast<uint8_t>(rt);
                    outDecode->rn = static_cast<uint8_t>(rn);
                    outDecode->imm = static_cast<int64_t>(imm12 << scaleShift);
                }
            }
            cpu.pc = nextPc;
            return true;
        } else {
            bool ok = false;
            if (performSingleLoadStoreSimd(sizeLog2, opc, rt, addr, ok)) {
                if (!ok) return faultRaised;
                cpu.pc = nextPc;
                return true;
            }
        }
    }

    // 11b. Load/Store Register Offset (GPR V=0 / SIMD V=1)
    if ((insn & 0x3B200C00U) == 0x38200800U) {
        const bool isSimd = ((insn >> 26) & 1U) != 0U;
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint32_t opc = (insn >> 22) & 0x3U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t option = (insn >> 13) & 0x7U;
        const bool shiftScale = ((insn >> 12) & 1U) != 0U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint32_t scaleShift = (isSimd && opc >= 2U) ? 4U : sizeLog2;
        const uint64_t offset = extendValue(readReg(rm), option, shiftScale ? scaleShift : 0U, true);
        const uint64_t addr = readReg(rn, true) + offset;
        if (!isSimd) {
            if (!performSingleLoadStoreGpr(sizeLog2, opc, rt, addr)) {
                return faultRaised;
            }
            if (outDecode != nullptr) {
                if (sizeLog2 == 3U && opc == 2U) {
                    outDecode->kind = FastOpKind::Nop;
                } else {
                    outDecode->kind = FastOpKind::LdrStrReg;
                    outDecode->flags = static_cast<uint8_t>(sizeLog2 | (opc << 2));
                    outDecode->rd = static_cast<uint8_t>(rt);
                    outDecode->rn = static_cast<uint8_t>(rn);
                    outDecode->rm = static_cast<uint8_t>(rm);
                    outDecode->aux = static_cast<uint8_t>(option | (shiftScale ? 8U : 0U));
                }
            }
            cpu.pc = nextPc;
            return true;
        } else {
            bool ok = false;
            if (performSingleLoadStoreSimd(sizeLog2, opc, rt, addr, ok)) {
                if (!ok) return faultRaised;
                cpu.pc = nextPc;
                return true;
            }
        }
    }

    // 11c. Load/Store Pre-index & Post-index (GPR V=0 / SIMD V=1)
    if ((insn & 0x3B200C00U) == 0x38000400U || (insn & 0x3B200C00U) == 0x38000C00U) {
        const bool isSimd = ((insn >> 26) & 1U) != 0U;
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint32_t opc = (insn >> 22) & 0x3U;
        const bool preIdx = ((insn >> 11) & 1U) != 0U;
        const int64_t simm9 = signExtend((insn >> 12) & 0x1FFU, 9);
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint64_t base = readReg(rn, true);
        const uint64_t eff = preIdx ? static_cast<uint64_t>(static_cast<int64_t>(base) + simm9) : base;
        if (!isSimd) {
            if (!performSingleLoadStoreGpr(sizeLog2, opc, rt, eff)) {
                return faultRaised;
            }
            writeReg(rn, static_cast<uint64_t>(static_cast<int64_t>(base) + simm9), true);
            cpu.pc = nextPc;
            return true;
        } else {
            bool ok = false;
            if (performSingleLoadStoreSimd(sizeLog2, opc, rt, eff, ok)) {
                if (!ok) return faultRaised;
                writeReg(rn, static_cast<uint64_t>(static_cast<int64_t>(base) + simm9), true);
                cpu.pc = nextPc;
                return true;
            }
        }
    }

    // 11d. Unscaled LDUR / STUR / PRFUM & Unprivileged LDTR / STTR (GPR V=0 / SIMD V=1)
    if ((insn & 0x3B200C00U) == 0x38000000U ||
        (((insn >> 26) & 1U) == 0U && (insn & 0x3B200C00U) == 0x38000800U)) {
        const bool isSimd = ((insn >> 26) & 1U) != 0U;
        const uint32_t sizeLog2 = (insn >> 30) & 0x3U;
        const uint32_t opc = (insn >> 22) & 0x3U;
        const int64_t simm9 = signExtend((insn >> 12) & 0x1FFU, 9);
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint64_t addr = static_cast<uint64_t>(static_cast<int64_t>(readReg(rn, true)) + simm9);
        if (!isSimd) {
            if (!performSingleLoadStoreGpr(sizeLog2, opc, rt, addr)) {
                return faultRaised;
            }
            cpu.pc = nextPc;
            return true;
        } else {
            bool ok = false;
            if (performSingleLoadStoreSimd(sizeLog2, opc, rt, addr, ok)) {
                if (!ok) return faultRaised;
                cpu.pc = nextPc;
                return true;
            }
        }
    }

    // 12a. AdvSIMD Modified Immediate: MOVI / MVNI / ORR imm / BIC imm (including MOVI Vd.16B/2D, #0)
    if ((insn & 0x9FF80C00U) == 0x0F000400U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t op = (insn >> 29) & 1U;
        const uint32_t abc = (insn >> 16) & 0x7U;
        const uint32_t cmode = (insn >> 12) & 0xFU;
        const uint32_t defgh = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        const uint64_t pattern = expandAdvSimdModImm64(op, cmode, (abc << 5) | defgh);
        if ((cmode & 0x1U) != 0U && cmode <= 11U) {
            // ORR / BIC immediate
            if (op == 0U) {
                cpu.vLo[rd] |= pattern;
                cpu.vHi[rd] = q ? (cpu.vHi[rd] | pattern) : 0ULL;
            } else {
                cpu.vLo[rd] &= ~pattern;
                cpu.vHi[rd] = q ? (cpu.vHi[rd] & ~pattern) : 0ULL;
            }
        } else {
            cpu.vLo[rd] = pattern;
            cpu.vHi[rd] = q ? pattern : 0ULL;
        }
        cpu.pc = nextPc;
        return true;
    }

    auto readVecElem = [&](uint32_t vreg, uint32_t esizeLog2, uint32_t elemIdx) -> uint64_t {
        const uint32_t ebits = 8U << esizeLog2;
        const uint32_t bitOff = elemIdx * ebits;
        const uint64_t word = (bitOff >= 64U) ? cpu.vHi[vreg] : cpu.vLo[vreg];
        const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
        return (word >> (bitOff & 63U)) & mask;
    };
    auto writeVecElem = [&](uint32_t vreg, uint32_t esizeLog2, uint32_t elemIdx, uint64_t val) {
        const uint32_t ebits = 8U << esizeLog2;
        const uint32_t bitOff = elemIdx * ebits;
        uint64_t& word = (bitOff >= 64U) ? cpu.vHi[vreg] : cpu.vLo[vreg];
        const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
        const uint32_t sh = bitOff & 63U;
        word = (word & ~(mask << sh)) | ((val & mask) << sh);
    };

    auto writeLocalElem = [](uint64_t& lo, uint64_t& hi, uint32_t esizeLog2, uint32_t elemIdx, uint64_t val) {
        const uint32_t ebitsLocal = 8U << esizeLog2;
        const uint32_t bitOff = elemIdx * ebitsLocal;
        uint64_t& word = (bitOff >= 64U) ? hi : lo;
        const uint64_t emask = (ebitsLocal == 64U) ? ~0ULL : ((1ULL << ebitsLocal) - 1ULL);
        const uint32_t sh = bitOff & 63U;
        word = (word & ~(emask << sh)) | ((val & emask) << sh);
    };

    // 12a-2. AdvSIMD Shift by Immediate (immh != 0): SSHR, USHR, SSRA, USRA, SRSHR, URSHR, SRI, SHL, SLI, SHRN/2, RSHRN/2, SSHLL/2, USHLL/2
    if ((insn & 0x9F800400U) == 0x0F000400U && ((insn >> 19) & 0xFU) != 0U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t u = (insn >> 29) & 1U;
        const uint32_t immh = (insn >> 19) & 0xFU;
        const uint32_t immb = (insn >> 16) & 0x7U;
        const uint32_t opcode = (insn >> 11) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;

        const uint32_t topBit = 31U - static_cast<uint32_t>(__builtin_clz(immh));
        const uint32_t imm7 = (immh << 3) | immb;

        if (topBit <= 3U) {
            const uint32_t ebits = 8U << topBit;
            const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
            const uint32_t lanes = (q ? 16U : 8U) >> topBit;
            bool handledShift = true;

            if (u == 0U && (opcode == 0x10U || opcode == 0x11U) && topBit <= 2U) {
                // SHRN{2} (0x10) / RSHRN{2} (0x11): narrow 2*ebits -> ebits (8/4/2 elements into low/high 64 bits)
                // Compute in locals BEFORE modifying rd so in-place rd == rn never clobbers source lanes!
                const uint32_t narrowLanes = 8U >> topBit;
                const uint32_t sh = std::clamp<uint32_t>((2U * ebits) - imm7, 1U, ebits);
                const uint32_t baseIdx = q ? narrowLanes : 0U;
                uint64_t newLo = q ? cpu.vLo[rd] : 0ULL;
                uint64_t newHi = 0ULL;
                for (uint32_t i = 0; i < narrowLanes; ++i) {
                    unsigned __int128 val = static_cast<unsigned __int128>(readVecElem(rn, topBit + 1U, i));
                    if (opcode == 0x11U) {
                        val += (static_cast<unsigned __int128>(1) << (sh - 1U));
                    }
                    writeLocalElem(newLo, newHi, topBit, baseIdx + i, static_cast<uint64_t>(val >> sh) & mask);
                }
                cpu.vLo[rd] = newLo;
                cpu.vHi[rd] = newHi;
            } else if ((opcode == 0x14U) && topBit <= 2U) {
                // SSHLL{2} (u=0) / USHLL{2} (u=1): widen ebits -> 2*ebits (locals prevent rd==rn clobber)
                const uint32_t wideLanes = 8U >> topBit;
                const uint32_t sh = imm7 - ebits;
                const uint32_t srcBase = q ? wideLanes : 0U;
                const uint64_t wmask = (ebits * 2U == 64U) ? ~0ULL : ((1ULL << (ebits * 2U)) - 1ULL);
                uint64_t newLo = 0ULL;
                uint64_t newHi = 0ULL;
                for (uint32_t i = 0; i < wideLanes; ++i) {
                    uint64_t v = readVecElem(rn, topBit, srcBase + i);
                    if (u == 0U) {
                        v = static_cast<uint64_t>(signExtend(v, static_cast<int>(ebits)));
                    }
                    const uint64_t out = (sh >= 64U) ? 0ULL : ((v << sh) & wmask);
                    writeLocalElem(newLo, newHi, topBit + 1U, i, out);
                }
                cpu.vLo[rd] = newLo;
                cpu.vHi[rd] = newHi;
            } else if (opcode == 0x00U || opcode == 0x02U || opcode == 0x04U || opcode == 0x06U ||
                       (opcode == 0x08U && u == 1U) || opcode == 0x0AU) {
                uint64_t newLo = cpu.vLo[rd];
                uint64_t newHi = q ? cpu.vHi[rd] : 0ULL;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint64_t raw = readVecElem(rn, topBit, i);
                    const uint64_t old = readVecElem(rd, topBit, i);
                    uint64_t res = 0ULL;
                    if (opcode == 0x0AU) { // SHL (u=0) / SLI (u=1)
                        const uint32_t sh = imm7 - ebits;
                        const uint64_t shifted = (sh >= ebits) ? 0ULL : ((raw << sh) & mask);
                        if (u == 1U) {
                            const uint64_t keepMask = (sh == 0U) ? 0ULL : ((sh >= 64U) ? ~0ULL : ((1ULL << sh) - 1ULL));
                            res = (old & keepMask) | shifted;
                        } else {
                            res = shifted;
                        }
                    } else { // Right shifts: SSHR/USHR (0x00), SSRA/USRA (0x02), SRSHR/URSHR (0x04), SRSRA/URSRA (0x06), SRI (0x08, u=1)
                        const uint32_t sh = (2U * ebits) - imm7;
                        const bool round = (opcode == 0x04U || opcode == 0x06U);
                        const bool accum = (opcode == 0x02U || opcode == 0x06U);
                        uint64_t shifted = 0ULL;
                        if (u == 0U) {
                            const int64_t sv = signExtend(raw, static_cast<int>(ebits));
                            const __int128 r = (round && sh > 0U && sh <= 64U)
                                ? (static_cast<__int128>(1) << (sh - 1U))
                                : static_cast<__int128>(0);
                            const __int128 sadj = static_cast<__int128>(sv) + r;
                            shifted = (sh > 64U) ? (sv < 0 ? mask : 0ULL) : (static_cast<uint64_t>(sadj >> sh) & mask);
                        } else {
                            const unsigned __int128 base = static_cast<unsigned __int128>(raw) +
                                ((round && sh > 0U && sh <= 64U) ? (static_cast<unsigned __int128>(1) << (sh - 1U)) : static_cast<unsigned __int128>(0));
                            shifted = (sh > 64U) ? 0ULL : (static_cast<uint64_t>(base >> sh) & mask);
                        }
                        if (accum) { // SSRA / USRA / SRSRA / URSRA
                            res = (old + shifted) & mask;
                        } else if (opcode == 0x08U && u == 1U) { // SRI
                            const uint64_t keepHiMask = (sh == 0U) ? 0ULL : (mask & ~((sh >= ebits) ? 0ULL : ((1ULL << (ebits - sh)) - 1ULL)));
                            res = (old & keepHiMask) | shifted;
                        } else {
                            res = shifted;
                        }
                    }
                    writeLocalElem(newLo, newHi, topBit, i, res);
                }
                cpu.vLo[rd] = newLo;
                cpu.vHi[rd] = newHi;
            } else if ((opcode == 0x1CU || opcode == 0x1FU) && (topBit == 2U || (topBit == 3U && q))) {
                // Vector fixed-point SCVTF/UCVTF (0x1C) & FCVTZS/FCVTZU (0x1F)
                const uint32_t fbits = (2U * ebits) - imm7;
                const double scaleMul = std::ldexp(1.0, static_cast<int>(fbits));
                const double scaleDiv = std::ldexp(1.0, -static_cast<int>(fbits));
                uint64_t newLo = 0ULL;
                uint64_t newHi = 0ULL;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint64_t raw = readVecElem(rn, topBit, i);
                    uint64_t outVal = 0ULL;
                    if (opcode == 0x1CU) { // SCVTF / UCVTF fixed-point
                        if (topBit == 2U) {
                            const double dv = (u == 0U)
                                ? static_cast<double>(static_cast<int32_t>(raw))
                                : static_cast<double>(static_cast<uint32_t>(raw));
                            outVal = floatToBits(static_cast<float>(dv * scaleDiv));
                        } else {
                            const double dv = (u == 0U)
                                ? static_cast<double>(static_cast<int64_t>(raw))
                                : static_cast<double>(raw);
                            outVal = doubleToBits(dv * scaleDiv);
                        }
                    } else { // FCVTZS / FCVTZU fixed-point
                        const double dv = (topBit == 2U)
                            ? static_cast<double>(bitsToFloat(static_cast<uint32_t>(raw)))
                            : bitsToDouble(raw);
                        if (!std::isnan(dv)) {
                            const double scaled = dv * scaleMul;
                            if (topBit == 2U) {
                                if (u == 0U) {
                                    int32_t r = (scaled >= 2147483648.0) ? std::numeric_limits<int32_t>::max()
                                              : (scaled < -2147483648.0 ? std::numeric_limits<int32_t>::min()
                                                                         : static_cast<int32_t>(scaled));
                                    outVal = static_cast<uint32_t>(r);
                                } else {
                                    outVal = (scaled < 0.0) ? 0ULL
                                        : (scaled >= 4294967296.0 ? 0xFFFFFFFFULL : static_cast<uint32_t>(scaled));
                                }
                            } else {
                                if (u == 0U) {
                                    outVal = (scaled >= 9223372036854775808.0) ? static_cast<uint64_t>(std::numeric_limits<int64_t>::max())
                                           : (scaled < -9223372036854775808.0 ? static_cast<uint64_t>(std::numeric_limits<int64_t>::min())
                                                                              : static_cast<uint64_t>(static_cast<int64_t>(scaled)));
                                } else {
                                    outVal = (scaled < 0.0) ? 0ULL
                                           : (scaled >= 18446744073709551616.0 ? std::numeric_limits<uint64_t>::max()
                                                                               : static_cast<uint64_t>(scaled));
                                }
                            }
                        }
                    }
                    writeLocalElem(newLo, newHi, topBit, i, outVal);
                }
                cpu.vLo[rd] = newLo;
                cpu.vHi[rd] = q ? newHi : 0ULL;
            } else {
                handledShift = false;
            }
            if (handledShift) {
                cpu.pc = nextPc;
                return true;
            }
        }
    }

    // 12b-1. AdvSIMD Across Lanes: SADDLV, UADDLV, SMAXV, UMAXV, SMINV (0x4E31A800), UMINV (0x6E31A801), ADDV, FMAXV, FMINV, FMAXNMV, FMINNMV
    if ((insn & 0x9F3E0C00U) == 0x0E300800U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t u = (insn >> 29) & 1U;
        const uint32_t size = (insn >> 22) & 0x3U;
        const uint32_t opcode = (insn >> 12) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        bool handledAcross = true;

        if (opcode == 0x03U || opcode == 0x0AU || opcode == 0x1AU || (u == 0U && opcode == 0x1BU)) {
            if (size <= 2U && !(size == 2U && !q)) {
                const uint32_t ebits = 8U << size;
                const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
                const uint32_t lanes = (q ? 16U : 8U) >> size;
                uint64_t outVal = 0ULL;
                if (opcode == 0x03U) { // SADDLV / UADDLV
                    const uint32_t outBits = ebits * 2U;
                    const uint64_t outMask = (outBits == 64U) ? ~0ULL : ((1ULL << outBits) - 1ULL);
                    int64_t ssum = 0;
                    uint64_t usum = 0;
                    for (uint32_t i = 0; i < lanes; ++i) {
                        const uint64_t v = readVecElem(rn, size, i);
                        ssum += signExtend(v, static_cast<int>(ebits));
                        usum += v;
                    }
                    outVal = (u == 0U ? static_cast<uint64_t>(ssum) : usum) & outMask;
                } else if (opcode == 0x1BU) { // ADDV
                    uint64_t sum = 0;
                    for (uint32_t i = 0; i < lanes; ++i) sum += readVecElem(rn, size, i);
                    outVal = sum & mask;
                } else { // SMAXV / UMAXV (0x0A), SMINV / UMINV (0x1A)
                    const bool isMin = (opcode == 0x1AU);
                    if (u == 0U) {
                        int64_t best = signExtend(readVecElem(rn, size, 0U), static_cast<int>(ebits));
                        for (uint32_t i = 1; i < lanes; ++i) {
                            const int64_t cur = signExtend(readVecElem(rn, size, i), static_cast<int>(ebits));
                            best = isMin ? std::min(best, cur) : std::max(best, cur);
                        }
                        outVal = static_cast<uint64_t>(best) & mask;
                    } else {
                        uint64_t best = readVecElem(rn, size, 0U);
                        for (uint32_t i = 1; i < lanes; ++i) {
                            const uint64_t cur = readVecElem(rn, size, i);
                            best = isMin ? std::min(best, cur) : std::max(best, cur);
                        }
                        outVal = best & mask;
                    }
                }
                cpu.vLo[rd] = outVal;
                cpu.vHi[rd] = 0ULL;
            } else {
                handledAcross = false;
            }
        } else if (q && (size == 2U) &&
                   ((u == 1U && opcode == 0x0CU) || (u == 0U && opcode == 0x0FU) ||
                    (u == 1U && opcode == 0x1CU) || (u == 0U && opcode == 0x1FU))) {
            // FMAXNMV (u=1,0x0C), FMAXV (u=0,0x0F), FMINNMV (u=1,0x1C), FMINV (u=0,0x1F) on .4S
            const bool isMin = (opcode == 0x1CU || opcode == 0x1FU);
            const bool isNm = (opcode == 0x0CU || opcode == 0x1CU);
            float best = bitsToFloat(static_cast<uint32_t>(readVecElem(rn, 2U, 0U)));
            for (uint32_t i = 1; i < 4U; ++i) {
                const float cur = bitsToFloat(static_cast<uint32_t>(readVecElem(rn, 2U, i)));
                if (isNm) {
                    best = isMin ? std::fmin(best, cur) : std::fmax(best, cur);
                } else if (std::isnan(best) || std::isnan(cur)) {
                    best = std::numeric_limits<float>::quiet_NaN();
                } else {
                    best = isMin ? ((cur < best) ? cur : best) : ((cur > best) ? cur : best);
                }
            }
            cpu.vLo[rd] = floatToBits(best);
            cpu.vHi[rd] = 0ULL;
        } else {
            handledAcross = false;
        }
        if (handledAcross) {
            cpu.pc = nextPc;
            return true;
        }
    }

    // 12b-2. AdvSIMD Two-Register Miscellaneous: REV64, REV32, REV16, SADDLP, UADDLP, CLS, CLZ, CNT, NOT, RBIT, UADALP, CMGT/GE/EQ/LE/LT #0, ABS, NEG, XTN/2, SHLL/2, FP 2-reg
    if ((insn & 0x9F3E0C00U) == 0x0E200800U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t u = (insn >> 29) & 1U;
        const uint32_t size = (insn >> 22) & 0x3U;
        const uint32_t opcode = (insn >> 12) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        const uint32_t totalBytes = q ? 16U : 8U;
        bool handledMisc = true;

        if (opcode == 0x00U || opcode == 0x01U) {
            // REV64 (u=0,0x00), REV32 (u=1,0x00), REV16 (u=0,0x01)
            const uint32_t containerBytes = (opcode == 0x01U) ? 2U : (u == 0U ? 8U : 4U);
            const uint32_t elemBytes = 1U << size;
            if (elemBytes < containerBytes) {
                const uint32_t elemsPerCont = containerBytes / elemBytes;
                const uint32_t totalConts = totalBytes / containerBytes;
                const uint64_t srcLo = cpu.vLo[rn];
                const uint64_t srcHi = cpu.vHi[rn];
                cpu.vLo[rd] = 0ULL;
                cpu.vHi[rd] = 0ULL;
                auto readSrc = [&](uint32_t idx) -> uint64_t {
                    const uint32_t ebits = elemBytes * 8U;
                    const uint32_t bitOff = idx * ebits;
                    const uint64_t w = (bitOff >= 64U) ? srcHi : srcLo;
                    const uint64_t m = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
                    return (w >> (bitOff & 63U)) & m;
                };
                for (uint32_t c = 0; c < totalConts; ++c) {
                    for (uint32_t e = 0; e < elemsPerCont; ++e) {
                        writeVecElem(rd, size, c * elemsPerCont + e, readSrc(c * elemsPerCont + (elemsPerCont - 1U - e)));
                    }
                }
            } else {
                handledMisc = false;
            }
        } else if (opcode == 0x05U && size == 0U) {
            if (u == 0U) { // CNT
                uint64_t lo = 0ULL, hi = 0ULL;
                for (uint32_t i = 0; i < (q ? 16U : 8U); ++i) {
                    const uint8_t b = static_cast<uint8_t>(readVecElem(rn, 0U, i));
                    const uint64_t c = static_cast<uint64_t>(__builtin_popcount(b));
                    if (i < 8U) lo |= (c << (i * 8U));
                    else hi |= (c << ((i - 8U) * 8U));
                }
                cpu.vLo[rd] = lo;
                cpu.vHi[rd] = hi;
            } else { // NOT (MVN)
                cpu.vLo[rd] = ~cpu.vLo[rn];
                cpu.vHi[rd] = q ? ~cpu.vHi[rn] : 0ULL;
            }
        } else if (opcode == 0x05U && size == 1U && u == 1U) { // RBIT
            uint64_t lo = 0ULL, hi = 0ULL;
            for (uint32_t i = 0; i < (q ? 16U : 8U); ++i) {
                const uint8_t b = static_cast<uint8_t>(readVecElem(rn, 0U, i));
                uint8_t rb = 0U;
                for (uint32_t k = 0; k < 8U; ++k) {
                    if ((b >> k) & 1U) rb |= static_cast<uint8_t>(1U << (7U - k));
                }
                if (i < 8U) lo |= (static_cast<uint64_t>(rb) << (i * 8U));
                else hi |= (static_cast<uint64_t>(rb) << ((i - 8U) * 8U));
            }
            cpu.vLo[rd] = lo;
            cpu.vHi[rd] = hi;
        } else if (opcode == 0x02U || opcode == 0x06U) { // SADDLP / UADDLP (0x02) & SADALP / UADALP (0x06)
            if (size <= 2U) {
                const uint32_t srcLanes = totalBytes >> size;
                const uint32_t outLanes = srcLanes / 2U;
                const uint32_t inBits = 8U << size;
                const uint64_t outMask = (inBits * 2U == 64U) ? ~0ULL : ((1ULL << (inBits * 2U)) - 1ULL);
                const uint64_t srcLo = cpu.vLo[rn], srcHi = cpu.vHi[rn];
                auto rdSrc = [&](uint32_t idx) -> uint64_t {
                    const uint32_t bitOff = idx * inBits;
                    const uint64_t w = (bitOff >= 64U) ? srcHi : srcLo;
                    const uint64_t m = (1ULL << inBits) - 1ULL;
                    return (w >> (bitOff & 63U)) & m;
                };
                uint64_t newLo = 0ULL;
                uint64_t newHi = 0ULL;
                for (uint32_t i = 0; i < outLanes; ++i) {
                    uint64_t sum = 0;
                    if (u == 0U) {
                        sum = static_cast<uint64_t>(signExtend(rdSrc(2U * i), static_cast<int>(inBits)) +
                                                    signExtend(rdSrc(2U * i + 1U), static_cast<int>(inBits)));
                    } else {
                        sum = rdSrc(2U * i) + rdSrc(2U * i + 1U);
                    }
                    if (opcode == 0x06U) sum += readVecElem(rd, size + 1U, i);
                    writeLocalElem(newLo, newHi, size + 1U, i, sum & outMask);
                }
                cpu.vLo[rd] = newLo;
                cpu.vHi[rd] = q ? newHi : 0ULL;
            } else {
                handledMisc = false;
            }
        } else if (opcode == 0x04U && size <= 2U) { // CLS (u=0) / CLZ (u=1)
            const uint32_t lanes = totalBytes >> size;
            const uint32_t ebits = 8U << size;
            const uint64_t mask = (1ULL << ebits) - 1ULL;
            const uint64_t srcLo = cpu.vLo[rn], srcHi = cpu.vHi[rn];
            cpu.vLo[rd] = 0ULL;
            cpu.vHi[rd] = 0ULL;
            for (uint32_t i = 0; i < lanes; ++i) {
                const uint32_t bitOff = i * ebits;
                const uint64_t v = (((bitOff >= 64U) ? srcHi : srcLo) >> (bitOff & 63U)) & mask;
                uint32_t c = 0U;
                if (u == 1U) {
                    c = (v == 0ULL) ? ebits : (static_cast<uint32_t>(__builtin_clzll(v)) - (64U - ebits));
                } else {
                    const bool signBit = ((v >> (ebits - 1U)) & 1ULL) != 0ULL;
                    const uint64_t folded = (signBit ? (~v) : v) & ((1ULL << (ebits - 1U)) - 1ULL);
                    c = (folded == 0ULL) ? (ebits - 1U) : (static_cast<uint32_t>(__builtin_clzll(folded)) - (65U - ebits));
                }
                writeVecElem(rd, size, i, c);
            }
        } else if (opcode == 0x08U || opcode == 0x09U || (u == 0U && opcode == 0x0AU) || opcode == 0x0BU) {
            // CMGT#0(u=0,08), CMGE#0(u=1,08), CMEQ#0(u=0,09), CMLE#0(u=1,09), CMLT#0(u=0,0A), ABS(u=0,0B), NEG(u=1,0B)
            const uint32_t lanes = totalBytes >> size;
            const uint32_t ebits = 8U << size;
            const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
            const uint64_t srcLo = cpu.vLo[rn], srcHi = cpu.vHi[rn];
            cpu.vLo[rd] = 0ULL;
            cpu.vHi[rd] = 0ULL;
            for (uint32_t i = 0; i < lanes; ++i) {
                const uint32_t bitOff = i * ebits;
                const uint64_t raw = (((bitOff >= 64U) ? srcHi : srcLo) >> (bitOff & 63U)) & mask;
                const int64_t sv = signExtend(raw, static_cast<int>(ebits));
                uint64_t out = 0ULL;
                if (opcode == 0x08U) out = ((u == 0U) ? (sv > 0) : (sv >= 0)) ? mask : 0ULL;
                else if (opcode == 0x09U) out = ((u == 0U) ? (sv == 0) : (sv <= 0)) ? mask : 0ULL;
                else if (opcode == 0x0AU) out = (sv < 0) ? mask : 0ULL;
                else out = (u == 0U) ? static_cast<uint64_t>(sv < 0 ? -sv : sv) : static_cast<uint64_t>(-sv);
                writeVecElem(rd, size, i, out & mask);
            }
        } else if ((opcode == 0x12U || opcode == 0x16U) && u == 0U && size <= 2U) {
            if (opcode == 0x12U) { // XTN / XTN2
                const uint32_t ebits = 8U << size;
                const uint64_t mask = (1ULL << ebits) - 1ULL;
                const uint32_t nlanes = 8U >> size;
                const uint32_t dstBase = q ? nlanes : 0U;
                const uint64_t srcLo = cpu.vLo[rn], srcHi = cpu.vHi[rn];
                if (!q) { cpu.vLo[rd] = 0ULL; cpu.vHi[rd] = 0ULL; }
                for (uint32_t i = 0; i < nlanes; ++i) {
                    const uint32_t bitOff = i * (ebits * 2U);
                    const uint64_t w = (bitOff >= 64U) ? srcHi : srcLo;
                    const uint64_t val = (w >> (bitOff & 63U)) & mask;
                    writeVecElem(rd, size, dstBase + i, val);
                }
            } else { // SHLL / SHLL2
                const uint32_t ebits = 8U << size;
                const uint64_t smask = (1ULL << ebits) - 1ULL;
                const uint32_t wlanes = 8U >> size;
                const uint32_t srcBase = q ? wlanes : 0U;
                const uint64_t srcLo = cpu.vLo[rn], srcHi = cpu.vHi[rn];
                cpu.vLo[rd] = 0ULL;
                cpu.vHi[rd] = 0ULL;
                for (uint32_t i = 0; i < wlanes; ++i) {
                    const uint32_t bitOff = (srcBase + i) * ebits;
                    const uint64_t v = (((bitOff >= 64U) ? srcHi : srcLo) >> (bitOff & 63U)) & smask;
                    writeVecElem(rd, size + 1U, i, v << ebits);
                }
            }
        } else if (opcode == 0x07U && !(size == 3U && !q)) { // SQABS (u=0) / SQNEG (u=1) vector
            const uint32_t lanes = totalBytes >> size;
            const uint32_t ebits = 8U << size;
            const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
            const int64_t sMin = (ebits == 64U) ? std::numeric_limits<int64_t>::min() : -(1LL << (ebits - 1U));
            const int64_t sMax = (ebits == 64U) ? std::numeric_limits<int64_t>::max() : ((1LL << (ebits - 1U)) - 1LL);
            const uint64_t sLo = cpu.vLo[rn], sHi = cpu.vHi[rn];
            cpu.vLo[rd] = 0ULL; cpu.vHi[rd] = 0ULL;
            for (uint32_t i = 0; i < lanes; ++i) {
                const uint32_t bitOff = i * ebits;
                const uint64_t raw = (((bitOff >= 64U) ? sHi : sLo) >> (bitOff & 63U)) & mask;
                const int64_t sv = signExtend(raw, static_cast<int>(ebits));
                int64_t out = sMax;
                if (sv != sMin) out = (u == 0U) ? (sv < 0 ? -sv : sv) : -sv;
                writeVecElem(rd, size, i, static_cast<uint64_t>(out) & mask);
            }
        } else if ((opcode == 0x16U || opcode == 0x17U) && u == 0U && size <= 1U) {
            // FCVTN / FCVTN2 (0x16) & FCVTL / FCVTL2 (0x17)
            const uint64_t sLo = cpu.vLo[rn], sHi = cpu.vHi[rn];
            if (opcode == 0x17U) { // FCVTL / FCVTL2
                cpu.vLo[rd] = 0ULL; cpu.vHi[rd] = 0ULL;
                if (size == 0U) { // 4H -> 4S
                    const uint32_t srcBase = q ? 4U : 0U;
                    for (uint32_t i = 0; i < 4U; ++i) {
                        const uint32_t idx = srcBase + i;
                        const uint16_t h = static_cast<uint16_t>((((idx >= 4U) ? sHi : sLo) >> ((idx & 3U) * 16U)) & 0xFFFFULL);
                        writeVecElem(rd, 2U, i, floatToBits(fp16ToFloat(h)));
                    }
                } else { // 2S -> 2D
                    const uint64_t w = q ? sHi : sLo;
                    cpu.vLo[rd] = doubleToBits(static_cast<double>(bitsToFloat(static_cast<uint32_t>(w))));
                    cpu.vHi[rd] = doubleToBits(static_cast<double>(bitsToFloat(static_cast<uint32_t>(w >> 32))));
                }
            } else { // FCVTN / FCVTN2
                uint64_t newLo = q ? cpu.vLo[rd] : 0ULL;
                uint64_t newHi = 0ULL;
                if (size == 0U) { // 4S -> 4H
                    const uint32_t dstBase = q ? 4U : 0U;
                    for (uint32_t i = 0; i < 4U; ++i) {
                        const uint32_t bits = static_cast<uint32_t>(((i >= 2U ? sHi : sLo) >> ((i & 1U) * 32U)) & 0xFFFFFFFFULL);
                        writeLocalElem(newLo, newHi, 1U, dstBase + i, floatToFp16(bitsToFloat(bits)));
                    }
                } else { // 2D -> 2S
                    const uint32_t f0 = floatToBits(static_cast<float>(bitsToDouble(sLo)));
                    const uint32_t f1 = floatToBits(static_cast<float>(bitsToDouble(sHi)));
                    const uint64_t packed = static_cast<uint64_t>(f0) | (static_cast<uint64_t>(f1) << 32);
                    if (q) newHi = packed;
                    else newLo = packed;
                }
                cpu.vLo[rd] = newLo;
                cpu.vHi[rd] = newHi;
            }
        } else if ((opcode == 0x0FU || (opcode == 0x1FU && u == 1U)) && (size & 2U) != 0U) { // FABS / FNEG / FSQRT vector
            const uint32_t sz = size & 1U;
            const bool isSqrt = (opcode == 0x1FU);
            if (sz == 0U) {
                const uint32_t lanes = q ? 4U : 2U;
                const uint64_t sLo = cpu.vLo[rn], sHi = cpu.vHi[rn];
                cpu.vLo[rd] = 0ULL; cpu.vHi[rd] = 0ULL;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint32_t bits = static_cast<uint32_t>(((i >= 2U ? sHi : sLo) >> ((i & 1U) * 32U)) & 0xFFFFFFFFULL);
                    const float f = bitsToFloat(bits);
                    const float outF = isSqrt ? std::sqrt(f) : (u == 0U ? std::fabs(f) : -f);
                    writeVecElem(rd, 2U, i, floatToBits(outF));
                }
            } else if (q) {
                const double d0 = bitsToDouble(cpu.vLo[rn]);
                const double d1 = bitsToDouble(cpu.vHi[rn]);
                cpu.vLo[rd] = doubleToBits(isSqrt ? std::sqrt(d0) : (u == 0U ? std::fabs(d0) : -d0));
                cpu.vHi[rd] = doubleToBits(isSqrt ? std::sqrt(d1) : (u == 0U ? std::fabs(d1) : -d1));
            } else {
                handledMisc = false;
            }
        } else if (opcode == 0x1DU && (size & 2U) == 0U) { // SCVTF (u=0) / UCVTF (u=1) vector
            const uint32_t sz = size & 1U;
            if (sz == 0U) {
                const uint32_t lanes = q ? 4U : 2U;
                const uint64_t sLo = cpu.vLo[rn], sHi = cpu.vHi[rn];
                cpu.vLo[rd] = 0ULL; cpu.vHi[rd] = 0ULL;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint32_t bits = static_cast<uint32_t>(((i >= 2U ? sHi : sLo) >> ((i & 1U) * 32U)) & 0xFFFFFFFFULL);
                    const float f = (u == 0U) ? static_cast<float>(static_cast<int32_t>(bits))
                                              : static_cast<float>(bits);
                    writeVecElem(rd, 2U, i, floatToBits(f));
                }
            } else if (q) {
                const uint64_t u0 = cpu.vLo[rn];
                const uint64_t u1 = cpu.vHi[rn];
                cpu.vLo[rd] = doubleToBits(u == 0U ? static_cast<double>(static_cast<int64_t>(u0)) : static_cast<double>(u0));
                cpu.vHi[rd] = doubleToBits(u == 0U ? static_cast<double>(static_cast<int64_t>(u1)) : static_cast<double>(u1));
            } else {
                handledMisc = false;
            }
        } else if (opcode == 0x1DU && (size & 2U) != 0U) { // FRECPE (u=0) / FRSQRTE (u=1) vector
            const uint32_t sz = size & 1U;
            if (sz == 1U && !q) {
                handledMisc = false;
            } else if (sz == 0U) {
                const uint32_t lanes = q ? 4U : 2U;
                const uint64_t sLo = cpu.vLo[rn], sHi = cpu.vHi[rn];
                cpu.vLo[rd] = 0ULL; cpu.vHi[rd] = 0ULL;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint32_t bits = static_cast<uint32_t>(((i >= 2U ? sHi : sLo) >> ((i & 1U) * 32U)) & 0xFFFFFFFFULL);
                    const float f = bitsToFloat(bits);
                    const float resF = (u == 0U) ? (1.0f / f) : (1.0f / std::sqrt(f));
                    writeVecElem(rd, 2U, i, floatToBits(resF));
                }
            } else {
                const double d0 = bitsToDouble(cpu.vLo[rn]);
                const double d1 = bitsToDouble(cpu.vHi[rn]);
                cpu.vLo[rd] = doubleToBits((u == 0U) ? (1.0 / d0) : (1.0 / std::sqrt(d0)));
                cpu.vHi[rd] = doubleToBits((u == 0U) ? (1.0 / d1) : (1.0 / std::sqrt(d1)));
            }
        } else if ((opcode == 0x1AU || opcode == 0x1BU || (opcode == 0x1CU && (size & 2U) == 0U)) &&
                   !((size & 1U) != 0U && !q)) {
            // FCVTNS/NU (1A,b23=0), FCVTPS/PU (1A,b23=1), FCVTMS/MU (1B,b23=0), FCVTZS/ZU (1B,b23=1), FCVTAS/AU (1C,b23=0) vector
            const uint32_t sz = size & 1U;
            const bool bit23 = (size & 2U) != 0U;
            const bool isUnsigned = (u == 1U);
            auto roundOp = [&](double d) -> double {
                if (opcode == 0x1CU) return std::round(d);
                if (opcode == 0x1AU) return bit23 ? std::ceil(d) : std::nearbyint(d);
                return bit23 ? std::trunc(d) : std::floor(d);
            };
            if (sz == 0U) {
                const uint32_t lanes = q ? 4U : 2U;
                const uint64_t sLo = cpu.vLo[rn], sHi = cpu.vHi[rn];
                cpu.vLo[rd] = 0ULL; cpu.vHi[rd] = 0ULL;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint32_t bits = static_cast<uint32_t>(((i >= 2U ? sHi : sLo) >> ((i & 1U) * 32U)) & 0xFFFFFFFFULL);
                    const double r = roundOp(static_cast<double>(bitsToFloat(bits)));
                    writeVecElem(rd, 2U, i, fcvtToInt64(r, isUnsigned, false));
                }
            } else {
                const double d0 = bitsToDouble(cpu.vLo[rn]);
                const double d1 = bitsToDouble(cpu.vHi[rn]);
                cpu.vLo[rd] = fcvtToInt64(roundOp(d0), isUnsigned, true);
                cpu.vHi[rd] = fcvtToInt64(roundOp(d1), isUnsigned, true);
            }
        } else if ((opcode == 0x0CU || opcode == 0x0DU || (opcode == 0x0EU && u == 0U)) && (size & 2U) != 0U) {
            // Vector FP compare against #0.0: FCMGT (u=0,0C), FCMGE (u=1,0C), FCMEQ (u=0,0D), FCMLE (u=1,0D), FCMLT (u=0,0E)
            const uint32_t sz = size & 1U;
            if (sz == 1U && !q) {
                handledMisc = false;
            } else {
                const uint32_t eLog = (sz == 1U) ? 3U : 2U;
                const uint32_t lanes = (sz == 1U) ? 2U : (q ? 4U : 2U);
                const uint64_t emask = (sz == 1U) ? ~0ULL : 0xFFFFFFFFULL;
                const uint64_t sLo = cpu.vLo[rn], sHi = cpu.vHi[rn];
                cpu.vLo[rd] = 0ULL;
                cpu.vHi[rd] = 0ULL;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint64_t raw = ((i * (8U << eLog) >= 64U) ? sHi : sLo) >> ((i * (8U << eLog)) & 63U);
                    const double a = (sz == 1U) ? bitsToDouble(raw) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(raw)));
                    bool condOk = false;
                    if (opcode == 0x0CU) condOk = (u == 0U) ? (a > 0.0) : (a >= 0.0);
                    else if (opcode == 0x0DU) condOk = (u == 0U) ? (a == 0.0) : (a <= 0.0);
                    else condOk = (a < 0.0);
                    writeVecElem(rd, eLog, i, condOk ? emask : 0ULL);
                }
            }
        } else if ((opcode == 0x18U || opcode == 0x19U) && !( (size & 1U) != 0U && !q )) {
            // Vector FRINTN/M/P/Z/A/X/I
            const uint32_t sz = size & 1U;
            const bool bit23 = (size & 2U) != 0U;
            const uint32_t eLog = (sz == 1U) ? 3U : 2U;
            const uint32_t lanes = (sz == 1U) ? 2U : (q ? 4U : 2U);
            const uint64_t sLo = cpu.vLo[rn], sHi = cpu.vHi[rn];
            if (bit23 && u == 0U && opcode == 0x19U) {
                handledMisc = false;
            } else {
                cpu.vLo[rd] = 0ULL;
                cpu.vHi[rd] = 0ULL;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint64_t raw = ((i * (8U << eLog) >= 64U) ? sHi : sLo) >> ((i * (8U << eLog)) & 63U);
                    const double a = (sz == 1U) ? bitsToDouble(raw) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(raw)));
                    double r = a;
                    if (!bit23) {
                        if (u == 0U && opcode == 0x18U) r = std::nearbyint(a); // FRINTN
                        else if (u == 0U && opcode == 0x19U) r = std::floor(a); // FRINTM
                        else if (u == 1U && opcode == 0x18U) r = std::ceil(a);  // FRINTP
                        else r = std::trunc(a);                                 // FRINTZ
                    } else {
                        if (u == 0U) r = std::round(a);                         // FRINTA
                        else if (opcode == 0x18U) r = std::rint(a);             // FRINTX
                        else r = std::nearbyint(a);                             // FRINTI
                    }
                    writeVecElem(rd, eLog, i, (sz == 1U) ? doubleToBits(r) : floatToBits(static_cast<float>(r)));
                }
            }
        } else if ((opcode == 0x14U || (opcode == 0x12U && u == 1U)) && size <= 2U) {
            // SQXTN/2 (u=0,0x14), UQXTN/2 (u=1,0x14), SQXTUN/2 (u=1,0x12)
            const uint32_t ebits = 8U << size;
            const uint64_t mask = (1ULL << ebits) - 1ULL;
            const uint32_t nlanes = 8U >> size;
            const uint32_t dstBase = q ? nlanes : 0U;
            const uint64_t srcLo = cpu.vLo[rn], srcHi = cpu.vHi[rn];
            uint64_t newLo = q ? cpu.vLo[rd] : 0ULL;
            uint64_t newHi = 0ULL;
            for (uint32_t i = 0; i < nlanes; ++i) {
                const uint32_t bitOff = i * (ebits * 2U);
                const uint64_t raw = (((bitOff >= 64U) ? srcHi : srcLo) >> (bitOff & 63U)) &
                                     ((ebits * 2U == 64U) ? ~0ULL : ((1ULL << (ebits * 2U)) - 1ULL));
                uint64_t outVal = 0ULL;
                if (opcode == 0x12U) { // SQXTUN (signed 2N -> unsigned N)
                    const int64_t sv = signExtend(raw, static_cast<int>(ebits * 2U));
                    outVal = (sv < 0) ? 0ULL : (static_cast<uint64_t>(sv) > mask ? mask : static_cast<uint64_t>(sv));
                } else if (u == 0U) { // SQXTN (signed 2N -> signed N)
                    const int64_t sv = signExtend(raw, static_cast<int>(ebits * 2U));
                    const int64_t lo = -(1LL << (ebits - 1U));
                    const int64_t hi = (1LL << (ebits - 1U)) - 1LL;
                    outVal = static_cast<uint64_t>(std::clamp(sv, lo, hi)) & mask;
                } else { // UQXTN (unsigned 2N -> unsigned N)
                    outVal = (raw > mask) ? mask : raw;
                }
                writeLocalElem(newLo, newHi, size, dstBase + i, outVal);
            }
            cpu.vLo[rd] = newLo;
            cpu.vHi[rd] = newHi;
        } else {
            handledMisc = false;
        }
        if (handledMisc) {
            cpu.pc = nextPc;
            return true;
        }
    }

    // 12b-3. AdvSIMD Three Same: Bitwise (AND/BIC/ORR/ORN/EOR/BSL/BIT/BIF), Integer Arith/Cmp/Pairwise (ADD/SUB/ADDP/CMEQ/CMTST/CMGT/CMHI/CMGE/CMHS/MUL/SMAX/UMAX/SMIN/UMIN/...), & Vector FP
    if ((insn & 0x9F200400U) == 0x0E200400U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t u = (insn >> 29) & 1U;
        const uint32_t size = (insn >> 22) & 0x3U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t opcode = (insn >> 11) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;

        if (opcode == 0x03U) {
            auto bitwiseVec = [&](uint64_t a, uint64_t b, uint64_t d) -> uint64_t {
                if (u == 0U) {
                    if (size == 0U) return a & b;          // AND
                    if (size == 1U) return a & ~b;         // BIC
                    if (size == 2U) return a | b;          // ORR (MOV Vd, Vn)
                    return a | ~b;                         // ORN
                }
                if (size == 0U) return a ^ b;              // EOR
                if (size == 1U) return (a & d) | (b & ~d); // BSL
                if (size == 2U) return d ^ ((a ^ d) & b);  // BIT
                return d ^ ((a ^ d) & ~b);                 // BIF
            };
            cpu.vLo[rd] = bitwiseVec(cpu.vLo[rn], cpu.vLo[rm], cpu.vLo[rd]);
            cpu.vHi[rd] = q ? bitwiseVec(cpu.vHi[rn], cpu.vHi[rm], cpu.vHi[rd]) : 0ULL;
            cpu.pc = nextPc;
            return true;
        }

        if (opcode <= 0x17U) {
            const uint32_t totalBytes = q ? 16U : 8U;
            const uint32_t lanes = totalBytes >> size;
            const uint32_t ebits = 8U << size;
            const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
            const uint64_t aLo = cpu.vLo[rn], aHi = cpu.vHi[rn];
            const uint64_t bLo = cpu.vLo[rm], bHi = cpu.vHi[rm];
            const uint64_t dLo = cpu.vLo[rd], dHi = cpu.vHi[rd];
            auto rdVal = [&](uint64_t lo, uint64_t hi, uint32_t idx) -> uint64_t {
                const uint32_t bitOff = idx * ebits;
                const uint64_t w = (bitOff >= 64U) ? hi : lo;
                return (w >> (bitOff & 63U)) & mask;
            };
            bool handled3 = true;
            cpu.vLo[rd] = 0ULL;
            cpu.vHi[rd] = 0ULL;

            if (opcode == 0x14U || opcode == 0x15U || (opcode == 0x17U && u == 0U)) {
                // Pairwise: SMAXP/UMAXP (0x14), SMINP/UMINP (0x15), ADDP (0x17, u=0)
                const uint32_t half = lanes / 2U;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const bool fromM = (i >= half);
                    const uint32_t pairIdx = fromM ? (i - half) : i;
                    const uint64_t v0 = rdVal(fromM ? bLo : aLo, fromM ? bHi : aHi, 2U * pairIdx);
                    const uint64_t v1 = rdVal(fromM ? bLo : aLo, fromM ? bHi : aHi, 2U * pairIdx + 1U);
                    uint64_t res = 0ULL;
                    if (opcode == 0x17U) {
                        res = (v0 + v1) & mask;
                    } else if (u == 0U) {
                        const int64_t s0 = signExtend(v0, static_cast<int>(ebits));
                        const int64_t s1 = signExtend(v1, static_cast<int>(ebits));
                        res = static_cast<uint64_t>((opcode == 0x14U) ? std::max(s0, s1) : std::min(s0, s1)) & mask;
                    } else {
                        res = (opcode == 0x14U) ? std::max(v0, v1) : std::min(v0, v1);
                    }
                    writeVecElem(rd, size, i, res);
                }
            } else {
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint64_t ua = rdVal(aLo, aHi, i);
                    const uint64_t ub = rdVal(bLo, bHi, i);
                    const uint64_t ud = rdVal(dLo, dHi, i);
                    const int64_t sa = signExtend(ua, static_cast<int>(ebits));
                    const int64_t sb = signExtend(ub, static_cast<int>(ebits));
                    uint64_t res = 0ULL;
                    switch (opcode) {
                        case 0x00U: // SHADD / UHADD
                        case 0x02U: { // SRHADD / URHADD
                            const uint64_t round = (opcode == 0x02U) ? 1ULL : 0ULL;
                            if (u == 0U) res = static_cast<uint64_t>((static_cast<__int128>(sa) + sb + static_cast<int64_t>(round)) >> 1);
                            else res = static_cast<uint64_t>((static_cast<unsigned __int128>(ua) + ub + round) >> 1);
                            break;
                        }
                        case 0x01U: // SQADD / UQADD
                        case 0x05U: { // SQSUB / UQSUB
                            const bool isSub = (opcode == 0x05U);
                            if (u == 0U) {
                                const __int128 loLim = -(static_cast<__int128>(1) << (ebits - 1U));
                                const __int128 hiLim = (static_cast<__int128>(1) << (ebits - 1U)) - 1;
                                const __int128 val = isSub ? (static_cast<__int128>(sa) - sb) : (static_cast<__int128>(sa) + sb);
                                res = static_cast<uint64_t>(std::clamp(val, loLim, hiLim));
                            } else {
                                if (isSub) res = (ua >= ub) ? (ua - ub) : 0ULL;
                                else {
                                    const unsigned __int128 sum = static_cast<unsigned __int128>(ua) + ub;
                                    res = (sum > mask) ? mask : static_cast<uint64_t>(sum);
                                }
                            }
                            break;
                        }
                        case 0x04U: // SHSUB / UHSUB
                            if (u == 0U) res = static_cast<uint64_t>((static_cast<__int128>(sa) - sb) >> 1);
                            else res = static_cast<uint64_t>((static_cast<__int128>(ua) - static_cast<__int128>(ub)) >> 1);
                            break;
                        case 0x06U: // CMGT / CMHI
                            res = ((u == 0U) ? (sa > sb) : (ua > ub)) ? mask : 0ULL;
                            break;
                        case 0x07U: // CMGE / CMHS
                            res = ((u == 0U) ? (sa >= sb) : (ua >= ub)) ? mask : 0ULL;
                            break;
                        case 0x08U: { // SSHL / USHL
                            const int8_t sh = static_cast<int8_t>(ub & 0xFFU);
                            if (sh >= 0) {
                                const uint32_t lsh = static_cast<uint32_t>(sh);
                                res = (lsh >= ebits) ? 0ULL : (ua << lsh);
                            } else {
                                const uint32_t rsh = static_cast<uint32_t>(-sh);
                                if (u == 0U) res = (rsh >= ebits) ? (sa < 0 ? mask : 0ULL) : static_cast<uint64_t>(sa >> rsh);
                                else res = (rsh >= ebits) ? 0ULL : (ua >> rsh);
                            }
                            break;
                        }
                        case 0x0CU: // SMAX / UMAX
                            res = (u == 0U) ? static_cast<uint64_t>(std::max(sa, sb)) : std::max(ua, ub);
                            break;
                        case 0x0DU: // SMIN / UMIN
                            res = (u == 0U) ? static_cast<uint64_t>(std::min(sa, sb)) : std::min(ua, ub);
                            break;
                        case 0x0EU: // SABD / UABD
                            if (u == 0U) res = static_cast<uint64_t>(sa >= sb ? (sa - sb) : (sb - sa));
                            else res = (ua >= ub) ? (ua - ub) : (ub - ua);
                            break;
                        case 0x10U: // ADD / SUB
                            res = (u == 0U) ? (ua + ub) : (ua - ub);
                            break;
                        case 0x11U: // CMTST / CMEQ
                            res = ((u == 0U) ? ((ua & ub) != 0ULL) : (ua == ub)) ? mask : 0ULL;
                            break;
                        case 0x12U: // MLA / MLS
                            res = (u == 0U) ? (ud + ua * ub) : (ud - ua * ub);
                            break;
                        case 0x13U: // MUL / PMUL
                            if (u == 0U) {
                                res = ua * ub;
                            } else if (size == 0U) {
                                uint64_t p = 0ULL;
                                for (uint32_t k = 0; k < 8U; ++k) {
                                    if ((ub >> k) & 1ULL) p ^= (ua << k);
                                }
                                res = p & 0xFFULL;
                            } else {
                                handled3 = false;
                            }
                            break;
                        default:
                            handled3 = false;
                            break;
                    }
                    if (!handled3) break;
                    writeVecElem(rd, size, i, res & mask);
                }
            }
            if (handled3) {
                cpu.pc = nextPc;
                return true;
            }
        } else {
            // Vector Floating-Point 3-Same (.2S, .4S, .2D)
            const uint32_t b23 = (size >> 1) & 1U;
            const uint32_t sz = size & 1U;
            if (!(sz == 1U && !q)) {
                const uint32_t lanes = (sz == 1U) ? 2U : (q ? 4U : 2U);
                const uint64_t aLo = cpu.vLo[rn], aHi = cpu.vHi[rn];
                const uint64_t bLo = cpu.vLo[rm], bHi = cpu.vHi[rm];
                const uint64_t dLo = cpu.vLo[rd], dHi = cpu.vHi[rd];
                bool handledFp3 = true;
                cpu.vLo[rd] = 0ULL;
                cpu.vHi[rd] = 0ULL;
                const uint32_t eLog = (sz == 1U) ? 3U : 2U;
                const uint32_t ebits = 8U << eLog;
                const uint64_t emask = (ebits == 64U) ? ~0ULL : 0xFFFFFFFFULL;
                auto rdLaneFp = [&](uint64_t lo, uint64_t hi, uint32_t idx) -> double {
                    const uint32_t bitOff = idx * ebits;
                    const uint64_t raw = (((bitOff >= 64U) ? hi : lo) >> (bitOff & 63U)) & emask;
                    return (sz == 1U) ? bitsToDouble(raw) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(raw)));
                };
                const bool isPairwise = (u == 1U && (opcode == 0x18U || (opcode == 0x1AU && b23 == 0U) || opcode == 0x1EU));
                if (isPairwise) {
                    const uint32_t half = lanes / 2U;
                    for (uint32_t i = 0; i < lanes; ++i) {
                        const bool fromM = (i >= half);
                        const uint32_t pIdx = fromM ? (i - half) : i;
                        const double a = rdLaneFp(fromM ? bLo : aLo, fromM ? bHi : aHi, 2U * pIdx);
                        const double b = rdLaneFp(fromM ? bLo : aLo, fromM ? bHi : aHi, 2U * pIdx + 1U);
                        double r = 0.0;
                        if (opcode == 0x1AU) r = a + b; // FADDP
                        else if (opcode == 0x18U) r = (b23 == 0U) ? fpMaxNumIeee(a, b) : fpMinNumIeee(a, b); // FMAXNMP / FMINNMP
                        else r = (b23 == 0U) ? fpMaxIeee(a, b) : fpMinIeee(a, b); // FMAXP / FMINP
                        writeVecElem(rd, eLog, i, (sz == 1U) ? doubleToBits(r) : floatToBits(static_cast<float>(r)));
                    }
                } else {
                    for (uint32_t i = 0; i < lanes; ++i) {
                        const double a = rdLaneFp(aLo, aHi, i);
                        const double b = rdLaneFp(bLo, bHi, i);
                        const double d = rdLaneFp(dLo, dHi, i);
                        double r = 0.0;
                        bool cmpMask = false;
                        bool isCmp = false;
                        if (u == 0U && opcode == 0x18U) r = (b23 == 0U) ? fpMaxNumIeee(a, b) : fpMinNumIeee(a, b); // FMAXNM / FMINNM
                        else if (u == 1U && b23 == 1U && opcode == 0x1AU) r = std::fabs(a - b); // FABD
                        else if (u == 0U && b23 == 0U && opcode == 0x1BU) r = a + b;      // FADD
                        else if (u == 0U && b23 == 1U && opcode == 0x1BU) r = a - b; // FSUB
                        else if (u == 1U && b23 == 1U && opcode == 0x1BU) r = a * b; // FMUL
                        else if (u == 1U && b23 == 0U && opcode == 0x1BU) r = fpMulX(a, b); // FMULX
                        else if (u == 1U && b23 == 0U && opcode == 0x1FU) r = a / b; // FDIV
                        else if (u == 0U && b23 == 0U && opcode == 0x1FU) r = 2.0 - fpMulX(a, b); // FRECPS
                        else if (u == 0U && b23 == 1U && opcode == 0x1FU) r = (3.0 - fpMulX(a, b)) * 0.5; // FRSQRTS
                        else if (u == 0U && b23 == 0U && opcode == 0x19U) r = std::fma(a, b, d); // FMLA
                        else if (u == 0U && b23 == 1U && opcode == 0x19U) r = std::fma(-a, b, d); // FMLS
                        else if (u == 0U && b23 == 0U && opcode == 0x1EU) r = fpMaxIeee(a, b); // FMAX
                        else if (u == 0U && b23 == 1U && opcode == 0x1EU) r = fpMinIeee(a, b); // FMIN
                        else if (u == 0U && b23 == 0U && opcode == 0x1DU) { isCmp = true; cmpMask = (a == b); } // FCMEQ
                        else if (u == 1U && b23 == 0U && opcode == 0x1CU) { isCmp = true; cmpMask = (a >= b); } // FCMGE
                        else if (u == 1U && b23 == 1U && opcode == 0x1CU) { isCmp = true; cmpMask = (a > b); }  // FCMGT
                        else if (u == 1U && b23 == 0U && opcode == 0x1DU) { isCmp = true; cmpMask = (std::fabs(a) >= std::fabs(b)); } // FACGE
                        else if (u == 1U && b23 == 1U && opcode == 0x1DU) { isCmp = true; cmpMask = (std::fabs(a) > std::fabs(b)); }  // FACGT
                        else { handledFp3 = false; break; }
                        uint64_t outBits = isCmp ? (cmpMask ? emask : 0ULL)
                            : ((sz == 1U) ? doubleToBits(r) : floatToBits(static_cast<float>(r)));
                        writeVecElem(rd, eLog, i, outBits);
                    }
                }
                if (handledFp3) {
                    cpu.pc = nextPc;
                    return true;
                }
            }
        }
    }

    // 12b-3b. AdvSIMD Three Different: SADDL/UADDL, SADDW/UADDW, SSUBL/USUBL, SSUBW/USUBW, ADDHN/RADDHN, SABAL/UABAL, SUBHN/RSUBHN, SABDL/UABDL, SMLAL/UMLAL, SMLSL/UMLSL, SMULL/UMULL, PMULL{2}
    if ((insn & 0x9F200C00U) == 0x0E200000U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t u = (insn >> 29) & 1U;
        const uint32_t size = (insn >> 22) & 0x3U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t opcode = (insn >> 12) & 0xFU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;

        if (u == 0U && opcode == 0xEU && size == 3U) {
            // PMULL / PMULL2 64x64 -> 128-bit polynomial multiply
            const uint64_t a = readVecElem(rn, 3U, q ? 1U : 0U);
            const uint64_t b = readVecElem(rm, 3U, q ? 1U : 0U);
            unsigned __int128 prod = 0;
            for (uint32_t k = 0; k < 64U; ++k) {
                if ((b >> k) & 1ULL) {
                    prod ^= (static_cast<unsigned __int128>(a) << k);
                }
            }
            cpu.vLo[rd] = static_cast<uint64_t>(prod);
            cpu.vHi[rd] = static_cast<uint64_t>(prod >> 64);
            cpu.pc = nextPc;
            return true;
        } else if (size <= 2U) {
            const bool isNarrow = (opcode == 0x4U || opcode == 0x6U);
            const uint32_t lanes = 8U >> size;
            const uint32_t srcBase = q ? lanes : 0U;
            const uint32_t narrowBits = 8U << size;
            const uint32_t wideBits = 16U << size;
            const uint64_t narrowMask = (1ULL << narrowBits) - 1ULL;
            const uint64_t wideMask = (wideBits == 64U) ? ~0ULL : ((1ULL << wideBits) - 1ULL);
            bool handledDiff = true;

            if (isNarrow) { // ADDHN/RADDHN (0x4), SUBHN/RSUBHN (0x6)
                uint64_t newLo = q ? cpu.vLo[rd] : 0ULL;
                uint64_t newHi = 0ULL;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint64_t va = readVecElem(rn, size + 1U, i);
                    const uint64_t vb = readVecElem(rm, size + 1U, i);
                    const unsigned __int128 round = (u != 0U) ? (static_cast<unsigned __int128>(1) << (narrowBits - 1U)) : 0;
                    const unsigned __int128 sum = (opcode == 0x4U)
                        ? (static_cast<unsigned __int128>(va) + vb + round)
                        : (static_cast<unsigned __int128>(va) - vb + round);
                    const uint64_t outVal = static_cast<uint64_t>(sum >> narrowBits) & narrowMask;
                    writeLocalElem(newLo, newHi, size, srcBase + i, outVal);
                }
                cpu.vLo[rd] = newLo;
                cpu.vHi[rd] = newHi;
            } else {
                uint64_t newLo = 0ULL;
                uint64_t newHi = 0ULL;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint64_t ub = readVecElem(rm, size, srcBase + i);
                    const int64_t sb = signExtend(ub, static_cast<int>(narrowBits));
                    const uint64_t ud = readVecElem(rd, size + 1U, i);
                    const uint64_t ua = (opcode == 0x1U || opcode == 0x3U)
                        ? readVecElem(rn, size + 1U, i)
                        : readVecElem(rn, size, srcBase + i);
                    const int64_t sa = (opcode == 0x1U || opcode == 0x3U)
                        ? signExtend(ua, static_cast<int>(wideBits))
                        : signExtend(ua, static_cast<int>(narrowBits));
                    uint64_t res = 0ULL;
                    switch (opcode) {
                        case 0x0U: // SADDL / UADDL
                        case 0x1U: // SADDW / UADDW
                            res = (u == 0U) ? static_cast<uint64_t>(sa + sb) : (ua + ub);
                            break;
                        case 0x2U: // SSUBL / USUBL
                        case 0x3U: // SSUBW / USUBW
                            res = (u == 0U) ? static_cast<uint64_t>(sa - sb) : (ua - ub);
                            break;
                        case 0x5U: // SABAL / UABAL
                            res = ud + ((u == 0U)
                                ? static_cast<uint64_t>(sa >= sb ? (sa - sb) : (sb - sa))
                                : (ua >= ub ? (ua - ub) : (ub - ua)));
                            break;
                        case 0x7U: // SABDL / UABDL
                            res = (u == 0U)
                                ? static_cast<uint64_t>(sa >= sb ? (sa - sb) : (sb - sa))
                                : (ua >= ub ? (ua - ub) : (ub - ua));
                            break;
                        case 0x8U: // SMLAL / UMLAL
                            res = ud + ((u == 0U) ? static_cast<uint64_t>(sa * sb) : (ua * ub));
                            break;
                        case 0xAU: // SMLSL / UMLSL
                            res = ud - ((u == 0U) ? static_cast<uint64_t>(sa * sb) : (ua * ub));
                            break;
                        case 0xCU: // SMULL / UMULL
                            res = (u == 0U) ? static_cast<uint64_t>(sa * sb) : (ua * ub);
                            break;
                        case 0xEU: // PMULL (8-bit, size == 0, u == 0)
                            if (u == 0U && size == 0U) {
                                uint64_t p = 0ULL;
                                for (uint32_t k = 0; k < 8U; ++k) {
                                    if ((ub >> k) & 1ULL) p ^= (ua << k);
                                }
                                res = p & 0xFFFFULL;
                            } else {
                                handledDiff = false;
                            }
                            break;
                        default:
                            handledDiff = false;
                            break;
                    }
                    if (!handledDiff) break;
                    writeLocalElem(newLo, newHi, size + 1U, i, res & wideMask);
                }
                if (handledDiff) {
                    cpu.vLo[rd] = newLo;
                    cpu.vHi[rd] = newHi;
                }
            }
            if (handledDiff) {
                cpu.pc = nextPc;
                return true;
            }
        }
    }

    // 12b-3c. AdvSIMD Vector By Element: MLA/MLS/MUL, SMLAL/UMLAL/SMLSL/UMLSL/SMULL/UMULL{2}, FMLA/FMLS/FMUL/FMULX
    if ((insn & 0x9F000400U) == 0x0F000000U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t u = (insn >> 29) & 1U;
        const uint32_t size = (insn >> 22) & 0x3U;
        const uint32_t L = (insn >> 21) & 1U;
        const uint32_t M = (insn >> 20) & 1U;
        const uint32_t rmRaw = (insn >> 16) & 0xFU;
        const uint32_t opcode = (insn >> 12) & 0xFU;
        const uint32_t H = (insn >> 11) & 1U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        const uint32_t rmFull = (M << 4) | rmRaw;

        if ((opcode == 0x0U || opcode == 0x4U || opcode == 0x8U) && (size == 1U || size == 2U)) {
            const bool validU = (opcode == 0x8U) ? (u == 0U) : (u == 1U);
            if (validU) {
                const uint32_t vm = (size == 1U) ? rmRaw : rmFull;
                const uint32_t idx = (size == 1U) ? ((H << 2) | (L << 1) | M) : ((H << 1) | L);
                const uint32_t lanes = (q ? 16U : 8U) >> size;
                const uint32_t ebits = 8U << size;
                const uint64_t mask = (1ULL << ebits) - 1ULL;
                const uint64_t eb = readVecElem(vm, size, idx);
                uint64_t newLo = 0ULL;
                uint64_t newHi = 0ULL;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint64_t ea = readVecElem(rn, size, i);
                    const uint64_t ed = readVecElem(rd, size, i);
                    uint64_t r = 0ULL;
                    if (opcode == 0x0U) r = ed + ea * eb;
                    else if (opcode == 0x4U) r = ed - ea * eb;
                    else r = ea * eb;
                    writeLocalElem(newLo, newHi, size, i, r & mask);
                }
                cpu.vLo[rd] = newLo;
                cpu.vHi[rd] = newHi;
                cpu.pc = nextPc;
                return true;
            }
        } else if ((opcode == 0x2U || opcode == 0x6U || opcode == 0xAU) && (size == 1U || size == 2U)) {
            const uint32_t vm = (size == 1U) ? rmRaw : rmFull;
            const uint32_t idx = (size == 1U) ? ((H << 2) | (L << 1) | M) : ((H << 1) | L);
            const uint32_t lanes = 8U >> size;
            const uint32_t srcBase = q ? lanes : 0U;
            const uint32_t narrowBits = 8U << size;
            const uint32_t wideBits = 16U << size;
            const uint64_t wideMask = (wideBits == 64U) ? ~0ULL : ((1ULL << wideBits) - 1ULL);
            const uint64_t ub = readVecElem(vm, size, idx);
            const int64_t sb = signExtend(ub, static_cast<int>(narrowBits));
            uint64_t newLo = 0ULL;
            uint64_t newHi = 0ULL;
            for (uint32_t i = 0; i < lanes; ++i) {
                const uint64_t ua = readVecElem(rn, size, srcBase + i);
                const int64_t sa = signExtend(ua, static_cast<int>(narrowBits));
                const uint64_t ud = readVecElem(rd, size + 1U, i);
                const uint64_t prod = (u == 0U) ? static_cast<uint64_t>(sa * sb) : (ua * ub);
                uint64_t r = prod;
                if (opcode == 0x2U) r = ud + prod;
                else if (opcode == 0x6U) r = ud - prod;
                writeLocalElem(newLo, newHi, size + 1U, i, r & wideMask);
            }
            cpu.vLo[rd] = newLo;
            cpu.vHi[rd] = newHi;
            cpu.pc = nextPc;
            return true;
        } else if ((size >> 1) == 0U && (opcode == 0x1U || opcode == 0x5U || opcode == 0x9U)) {
            const bool validFp = (opcode == 0x9U) || (u == 0U);
            const uint32_t sz = size & 1U;
            if (validFp && !(sz == 1U && (!q || L != 0U))) {
                const uint32_t eLog = (sz == 1U) ? 3U : 2U;
                const uint32_t lanes = (sz == 1U) ? 2U : (q ? 4U : 2U);
                const uint32_t idx = (sz == 1U) ? H : ((H << 1) | L);
                const uint64_t rawB = readVecElem(rmFull, eLog, idx);
                const double b = (sz == 1U) ? bitsToDouble(rawB) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(rawB)));
                uint64_t newLo = 0ULL;
                uint64_t newHi = 0ULL;
                for (uint32_t i = 0; i < lanes; ++i) {
                    const uint64_t rawA = readVecElem(rn, eLog, i);
                    const uint64_t rawD = readVecElem(rd, eLog, i);
                    const double a = (sz == 1U) ? bitsToDouble(rawA) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(rawA)));
                    const double d = (sz == 1U) ? bitsToDouble(rawD) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(rawD)));
                    double r = 0.0;
                    if (opcode == 0x1U) r = d + a * b;
                    else if (opcode == 0x5U) r = d - a * b;
                    else r = a * b;
                    writeLocalElem(newLo, newHi, eLog, i, (sz == 1U) ? doubleToBits(r) : floatToBits(static_cast<float>(r)));
                }
                cpu.vLo[rd] = newLo;
                cpu.vHi[rd] = newHi;
                cpu.pc = nextPc;
                return true;
            }
        }
    }

    // 12b-4. AdvSIMD Permute: UZP1(1), TRN1(2), ZIP1(3), UZP2(5), TRN2(6), ZIP2(7)
    if ((insn & 0xBF208C00U) == 0x0E000800U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t size = (insn >> 22) & 0x3U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t opcode = (insn >> 12) & 0x7U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        const uint32_t lanes = (q ? 16U : 8U) >> size;
        if (opcode >= 1U && opcode <= 7U && opcode != 4U && !(size == 3U && !q)) {
            const uint64_t aLo = cpu.vLo[rn], aHi = cpu.vHi[rn];
            const uint64_t bLo = cpu.vLo[rm], bHi = cpu.vHi[rm];
            const uint32_t ebits = 8U << size;
            const uint64_t emask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
            auto rdIn = [&](bool fromM, uint32_t idx) -> uint64_t {
                const uint32_t bitOff = idx * ebits;
                const uint64_t w = fromM ? ((bitOff >= 64U) ? bHi : bLo) : ((bitOff >= 64U) ? aHi : aLo);
                return (w >> (bitOff & 63U)) & emask;
            };
            cpu.vLo[rd] = 0ULL;
            cpu.vHi[rd] = 0ULL;
            const uint32_t part = (opcode >= 4U) ? 1U : 0U;
            const uint32_t kind = opcode & 3U; // 1=UZP, 2=TRN, 3=ZIP
            for (uint32_t i = 0; i < lanes; ++i) {
                uint64_t val = 0ULL;
                if (kind == 1U) { // UZP1 / UZP2
                    const uint32_t srcIdx = 2U * i + part;
                    val = (srcIdx < lanes) ? rdIn(false, srcIdx) : rdIn(true, srcIdx - lanes);
                } else if (kind == 2U) { // TRN1 / TRN2
                    const uint32_t idx = (i & ~1U) + part;
                    val = rdIn((i & 1U) != 0U, idx);
                } else { // ZIP1 / ZIP2
                    const uint32_t base = part * (lanes / 2U);
                    val = rdIn((i & 1U) != 0U, base + (i >> 1));
                }
                writeVecElem(rd, size, i, val);
            }
            cpu.pc = nextPc;
            return true;
        }
    }

    // 12b-5. AdvSIMD EXT (0x2E000000) & Table Lookup TBL / TBX (0x0E000000)
    if ((insn & 0xBFE08400U) == 0x2E000000U) { // EXT
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t imm4 = (insn >> 11) & 0xFU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        const uint32_t bytes = q ? 16U : 8U;
        const uint32_t shiftByte = q ? imm4 : (imm4 & 7U);
        std::array<uint8_t, 32> concat{};
        for (uint32_t i = 0; i < bytes; ++i) {
            concat[i] = static_cast<uint8_t>(readVecElem(rn, 0U, i));
            concat[bytes + i] = static_cast<uint8_t>(readVecElem(rm, 0U, i));
        }
        cpu.vLo[rd] = 0ULL;
        cpu.vHi[rd] = 0ULL;
        for (uint32_t i = 0; i < bytes; ++i) {
            writeVecElem(rd, 0U, i, concat[shiftByte + i]);
        }
        cpu.pc = nextPc;
        return true;
    }
    if ((insn & 0xBFE08C00U) == 0x0E000000U) { // TBL / TBX
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t len = ((insn >> 13) & 0x3U) + 1U;
        const bool isTbx = ((insn >> 12) & 1U) != 0U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        std::array<uint8_t, 64> table{};
        for (uint32_t t = 0; t < len; ++t) {
            const uint32_t reg = (rn + t) & 31U;
            for (uint32_t b = 0; b < 16U; ++b) {
                table[t * 16U + b] = static_cast<uint8_t>(readVecElem(reg, 0U, b));
            }
        }
        const uint32_t bytes = q ? 16U : 8U;
        std::array<uint8_t, 16> idxBytes{};
        for (uint32_t i = 0; i < bytes; ++i) idxBytes[i] = static_cast<uint8_t>(readVecElem(rm, 0U, i));
        const uint64_t origLo = cpu.vLo[rd], origHi = cpu.vHi[rd];
        cpu.vLo[rd] = 0ULL;
        cpu.vHi[rd] = 0ULL;
        for (uint32_t i = 0; i < bytes; ++i) {
            const uint8_t idx = idxBytes[i];
            uint8_t outByte = 0U;
            if (idx < len * 16U) {
                outByte = table[idx];
            } else if (isTbx) {
                const uint64_t w = (i >= 8U) ? origHi : origLo;
                outByte = static_cast<uint8_t>((w >> ((i & 7U) * 8U)) & 0xFFULL);
            }
            writeVecElem(rd, 0U, i, outByte);
        }
        cpu.pc = nextPc;
        return true;
    }

    // 12b-6. AdvSIMD Load/Store Multiple Structures (LD1..LD4 / ST1..ST4) & LD{1..4}R Replicate
    if ((insn & 0xBFA00000U) == 0x0C000000U || (insn & 0xBF800000U) == 0x0C800000U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const bool postIdx = ((insn >> 23) & 1U) != 0U;
        const bool isLoad = ((insn >> 22) & 1U) != 0U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t opcode = (insn >> 12) & 0xFU;
        const uint32_t size = (insn >> 10) & 0x3U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;

        uint32_t selem = 0U;
        uint32_t rpt = 0U;
        switch (opcode) {
            case 0x7U: selem = 1U; rpt = 1U; break; // LD1/ST1 (1 reg)
            case 0xAU: selem = 1U; rpt = 2U; break; // LD1/ST1 (2 regs)
            case 0x6U: selem = 1U; rpt = 3U; break; // LD1/ST1 (3 regs)
            case 0x2U: selem = 1U; rpt = 4U; break; // LD1/ST1 (4 regs)
            case 0x8U: selem = 2U; rpt = 1U; break; // LD2/ST2
            case 0x4U: selem = 3U; rpt = 1U; break; // LD3/ST3
            case 0x0U: selem = 4U; rpt = 1U; break; // LD4/ST4
            default: break;
        }
        if (selem > 0U) {
            const uint32_t regBytes = q ? 16U : 8U;
            const uint32_t ebytes = 1U << size;
            const uint32_t elems = regBytes / ebytes;
            const uint64_t baseAddr = readReg(rn, true);
            uint64_t offs = 0ULL;
            if (selem == 1U) {
                uint64_t newLo[4]{};
                uint64_t newHi[4]{};
                for (uint32_t r = 0; r < rpt; ++r) {
                    const uint32_t vreg = (rt + r) & 31U;
                    if (isLoad) {
                        if (q) {
                            if (!readPhysical128Checked(baseAddr + offs, newLo[r], newHi[r], cpu, faultRaised, outFatalStop)) {
                                return faultRaised;
                            }
                        } else {
                            if (!readPhysicalChecked(baseAddr + offs, 8U, cpu, newLo[r], false, faultRaised, outFatalStop)) {
                                return faultRaised;
                            }
                            newHi[r] = 0ULL;
                        }
                    } else {
                        if (q) {
                            if (!writePhysical128Checked(baseAddr + offs, cpu.vLo[vreg], cpu.vHi[vreg], cpu, faultRaised, outFatalStop)) {
                                return faultRaised;
                            }
                        } else {
                            if (!writePhysicalChecked(baseAddr + offs, cpu.vLo[vreg], 8U, cpu, faultRaised, outFatalStop)) {
                                return faultRaised;
                            }
                        }
                    }
                    offs += regBytes;
                }
                if (isLoad) {
                    for (uint32_t r = 0; r < rpt; ++r) {
                        const uint32_t vreg = (rt + r) & 31U;
                        cpu.vLo[vreg] = newLo[r];
                        cpu.vHi[vreg] = newHi[r];
                    }
                }
            } else {
                uint64_t newLo[4]{};
                uint64_t newHi[4]{};
                for (uint32_t e = 0; e < elems; ++e) {
                    for (uint32_t s = 0; s < selem; ++s) {
                        const uint32_t vreg = (rt + s) & 31U;
                        if (isLoad) {
                            uint64_t val = 0ULL;
                            if (!readPhysicalChecked(baseAddr + offs, static_cast<uint8_t>(ebytes), cpu, val, false, faultRaised, outFatalStop)) {
                                return faultRaised;
                            }
                            const uint32_t ebitsLocal = 8U << size;
                            const uint32_t bitOff = e * ebitsLocal;
                            uint64_t& word = (bitOff >= 64U) ? newHi[s] : newLo[s];
                            const uint64_t emask = (ebitsLocal == 64U) ? ~0ULL : ((1ULL << ebitsLocal) - 1ULL);
                            const uint32_t sh = bitOff & 63U;
                            word = (word & ~(emask << sh)) | ((val & emask) << sh);
                        } else {
                            if (!writePhysicalChecked(baseAddr + offs, readVecElem(vreg, size, e), static_cast<uint8_t>(ebytes), cpu, faultRaised, outFatalStop)) {
                                return faultRaised;
                            }
                        }
                        offs += ebytes;
                    }
                }
                if (isLoad) {
                    for (uint32_t s = 0; s < selem; ++s) {
                        const uint32_t vreg = (rt + s) & 31U;
                        cpu.vLo[vreg] = newLo[s];
                        cpu.vHi[vreg] = newHi[s];
                    }
                }
            }
            if (postIdx) {
                const uint64_t wbInc = (rm == 31U) ? offs : readReg(rm);
                writeReg(rn, baseAddr + wbInc, true);
            }
            cpu.pc = nextPc;
            return true;
        }
    }
    if ((insn & 0xBFDFD000U) == 0x0D40C000U || (insn & 0xBFC0D000U) == 0x0DC0C000U) { // LD1R..LD4R replicate
        const bool q = ((insn >> 30) & 1U) != 0U;
        const bool postIdx = ((insn >> 23) & 1U) != 0U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t selem = ((((insn >> 13) & 1U) << 1) | ((insn >> 21) & 1U)) + 1U;
        const uint32_t size = (insn >> 10) & 0x3U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;
        const uint32_t ebytes = 1U << size;
        const uint32_t elems = (q ? 16U : 8U) / ebytes;
        const uint64_t baseAddr = readReg(rn, true);
        uint64_t vals[4]{};
        for (uint32_t s = 0; s < selem; ++s) {
            if (!readPhysicalChecked(baseAddr + static_cast<uint64_t>(s) * ebytes, static_cast<uint8_t>(ebytes), cpu, vals[s], false, faultRaised, outFatalStop)) {
                return faultRaised;
            }
        }
        for (uint32_t s = 0; s < selem; ++s) {
            const uint32_t vreg = (rt + s) & 31U;
            cpu.vLo[vreg] = 0ULL;
            cpu.vHi[vreg] = 0ULL;
            for (uint32_t e = 0; e < elems; ++e) writeVecElem(vreg, size, e, vals[s]);
        }
        if (postIdx) {
            const uint64_t wbInc = (rm == 31U) ? (static_cast<uint64_t>(selem) * ebytes) : readReg(rm);
            writeReg(rn, baseAddr + wbInc, true);
        }
        cpu.pc = nextPc;
        return true;
    }

    // 12b-6b. AdvSIMD Load/Store Single Structure (LD1..LD4 / ST1..ST4 {Vt..}[idx])
    if ((insn & 0xBF000000U) == 0x0D000000U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const bool postIdx = ((insn >> 23) & 1U) != 0U;
        const bool isLoad = ((insn >> 22) & 1U) != 0U;
        const uint32_t R = (insn >> 21) & 1U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t opcode = (insn >> 13) & 0x7U;
        const uint32_t S = (insn >> 12) & 1U;
        const uint32_t size = (insn >> 10) & 0x3U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rt = insn & 0x1FU;

        if (!(isLoad && (opcode & 0x6U) == 0x6U)) {
            const uint32_t selem = (((opcode & 1U) << 1) | R) + 1U;
            const uint32_t scaleOp = opcode >> 1;
            int esizeLog2 = -1;
            uint32_t index = 0U;
            if (scaleOp == 0U) {
                esizeLog2 = 0;
                index = ((q ? 1U : 0U) << 3) | (S << 2) | size;
            } else if (scaleOp == 1U && (size & 1U) == 0U) {
                esizeLog2 = 1;
                index = ((q ? 1U : 0U) << 2) | (S << 1) | (size >> 1);
            } else if (scaleOp == 2U && size == 0U) {
                esizeLog2 = 2;
                index = ((q ? 1U : 0U) << 1) | S;
            } else if (scaleOp == 2U && size == 1U && S == 0U) {
                esizeLog2 = 3;
                index = q ? 1U : 0U;
            }
            if (esizeLog2 >= 0) {
                const uint32_t ebytes = 1U << static_cast<uint32_t>(esizeLog2);
                const uint64_t baseAddr = readReg(rn, true);
                uint64_t vals[4]{};
                for (uint32_t s = 0; s < selem; ++s) {
                    const uint32_t vreg = (rt + s) & 31U;
                    const uint64_t addr = baseAddr + static_cast<uint64_t>(s) * ebytes;
                    if (isLoad) {
                        if (!readPhysicalChecked(addr, static_cast<uint8_t>(ebytes), cpu, vals[s], false, faultRaised, outFatalStop)) {
                            return faultRaised;
                        }
                    } else {
                        if (!writePhysicalChecked(addr, readVecElem(vreg, static_cast<uint32_t>(esizeLog2), index),
                                                  static_cast<uint8_t>(ebytes), cpu, faultRaised, outFatalStop)) {
                            return faultRaised;
                        }
                    }
                }
                if (isLoad) {
                    for (uint32_t s = 0; s < selem; ++s) {
                        const uint32_t vreg = (rt + s) & 31U;
                        writeVecElem(vreg, static_cast<uint32_t>(esizeLog2), index, vals[s]);
                    }
                }
                if (postIdx) {
                    const uint64_t wbInc = (rm == 31U) ? (static_cast<uint64_t>(selem) * ebytes) : readReg(rm);
                    writeReg(rn, baseAddr + wbInc, true);
                }
                cpu.pc = nextPc;
                return true;
            }
        }
    }

    // 12b-7. AdvSIMD Scalar-register operations (top byte 0x5E/0x7E/0x5F/0x7F): DUP scalar, ADDP Dd, Vn.2D, Scalar Shift by Imm, Scalar Two-reg & Three-same
    if ((insn & 0xDF800400U) == 0x5F000400U && ((insn >> 19) & 0xFU) != 0U) {
        const uint32_t u = (insn >> 29) & 1U;
        const uint32_t immh = (insn >> 19) & 0xFU;
        const uint32_t immb = (insn >> 16) & 0x7U;
        const uint32_t opcode = (insn >> 11) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        const uint32_t imm7 = (immh << 3) | immb;

        if ((immh & 8U) != 0U && (opcode == 0x00U || opcode == 0x02U || opcode == 0x04U ||
                                   opcode == 0x06U || (opcode == 0x08U && u == 1U) || opcode == 0x0AU)) {
            const uint64_t raw = cpu.vLo[rn];
            const uint64_t old = cpu.vLo[rd];
            uint64_t res = 0ULL;
            if (opcode == 0x0AU) { // SHL (u=0) / SLI (u=1)
                const uint32_t sh = imm7 - 64U;
                const uint64_t shifted = (sh >= 64U) ? 0ULL : (raw << sh);
                if (u == 1U) {
                    const uint64_t loMask = (sh >= 64U) ? ~0ULL : ((1ULL << sh) - 1ULL);
                    res = (old & loMask) | shifted;
                } else {
                    res = shifted;
                }
            } else {
                const uint32_t sh = 128U - imm7;
                const bool round = (opcode == 0x04U || opcode == 0x06U);
                const bool accum = (opcode == 0x02U || opcode == 0x06U);
                uint64_t shifted = 0ULL;
                if (u == 0U) {
                    const int64_t sv = static_cast<int64_t>(raw);
                    const __int128 r = (round && sh > 0U && sh <= 64U) ? (static_cast<__int128>(1) << (sh - 1U)) : 0;
                    const __int128 sadj = static_cast<__int128>(sv) + r;
                    shifted = (sh > 64U) ? (sv < 0 ? ~0ULL : 0ULL) : static_cast<uint64_t>(sadj >> sh);
                } else {
                    const unsigned __int128 r = (round && sh > 0U && sh <= 64U) ? (static_cast<unsigned __int128>(1) << (sh - 1U)) : 0;
                    const unsigned __int128 adj = static_cast<unsigned __int128>(raw) + r;
                    shifted = (sh > 64U) ? 0ULL : static_cast<uint64_t>(adj >> sh);
                }
                if (accum) res = old + shifted;
                else if (opcode == 0x08U) { // SRI
                    const uint64_t keepHiMask = (sh == 0U) ? 0ULL : ~((sh >= 64U) ? 0ULL : ((1ULL << (64U - sh)) - 1ULL));
                    res = (old & keepHiMask) | shifted;
                } else {
                    res = shifted;
                }
            }
            cpu.vLo[rd] = res;
            cpu.vHi[rd] = 0ULL;
            cpu.pc = nextPc;
            return true;
        } else if ((opcode == 0x1CU || opcode == 0x1FU) && ((immh & 8U) != 0U || (immh & 0xCU) == 4U)) {
            const bool isDouble = (immh & 8U) != 0U;
            const uint32_t fbits = (isDouble ? 128U : 64U) - imm7;
            const double scaleMul = std::ldexp(1.0, static_cast<int>(fbits));
            const double scaleDiv = std::ldexp(1.0, -static_cast<int>(fbits));
            const uint64_t raw = cpu.vLo[rn];
            uint64_t outVal = 0ULL;
            if (opcode == 0x1CU) { // Scalar fixed-point SCVTF / UCVTF
                if (isDouble) {
                    const double dv = (u == 0U) ? static_cast<double>(static_cast<int64_t>(raw)) : static_cast<double>(raw);
                    outVal = doubleToBits(dv * scaleDiv);
                } else {
                    const double dv = (u == 0U) ? static_cast<double>(static_cast<int32_t>(raw)) : static_cast<double>(static_cast<uint32_t>(raw));
                    outVal = floatToBits(static_cast<float>(dv * scaleDiv));
                }
            } else { // Scalar fixed-point FCVTZS / FCVTZU
                const double dv = isDouble ? bitsToDouble(raw) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(raw)));
                if (!std::isnan(dv)) {
                    const double scaled = dv * scaleMul;
                    if (isDouble) {
                        if (u == 0U) {
                            outVal = (scaled >= 9223372036854775808.0) ? static_cast<uint64_t>(std::numeric_limits<int64_t>::max())
                                : (scaled < -9223372036854775808.0 ? static_cast<uint64_t>(std::numeric_limits<int64_t>::min())
                                                                   : static_cast<uint64_t>(static_cast<int64_t>(scaled)));
                        } else {
                            outVal = (scaled < 0.0) ? 0ULL : (scaled >= 18446744073709551616.0 ? std::numeric_limits<uint64_t>::max() : static_cast<uint64_t>(scaled));
                        }
                    } else {
                        if (u == 0U) {
                            const int32_t r = (scaled >= 2147483648.0) ? std::numeric_limits<int32_t>::max()
                                : (scaled < -2147483648.0 ? std::numeric_limits<int32_t>::min() : static_cast<int32_t>(scaled));
                            outVal = static_cast<uint32_t>(r);
                        } else {
                            outVal = (scaled < 0.0) ? 0ULL : (scaled >= 4294967296.0 ? 0xFFFFFFFFULL : static_cast<uint32_t>(scaled));
                        }
                    }
                }
            }
            cpu.vLo[rd] = outVal;
            cpu.vHi[rd] = 0ULL;
            cpu.pc = nextPc;
            return true;
        } else if (opcode == 0x0EU || (opcode == 0x0CU && u == 1U)) {
            // Scalar SQSHL (u=0,0E), UQSHL (u=1,0E), SQSHLU (u=1,0C) across 8/16/32/64-bit elements
            const uint32_t eLog = (immh & 8U) ? 3U : ((immh & 4U) ? 2U : ((immh & 2U) ? 1U : 0U));
            const uint32_t ebits = 8U << eLog;
            const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
            const uint32_t sh = imm7 - ebits;
            const uint64_t raw = cpu.vLo[rn] & mask;
            uint64_t res = 0ULL;
            if (opcode == 0x0CU) { // SQSHLU
                const int64_t sv = signExtend(raw, static_cast<int>(ebits));
                if (sv <= 0) res = 0ULL;
                else {
                    const unsigned __int128 wide = static_cast<unsigned __int128>(sv) << sh;
                    res = (wide > mask) ? mask : static_cast<uint64_t>(wide);
                }
            } else if (u == 0U) { // SQSHL
                const __int128 wide = static_cast<__int128>(signExtend(raw, static_cast<int>(ebits))) << sh;
                const __int128 sMin = (ebits == 64U) ? std::numeric_limits<int64_t>::min() : -(static_cast<__int128>(1) << (ebits - 1U));
                const __int128 sMax = (ebits == 64U) ? std::numeric_limits<int64_t>::max() : ((static_cast<__int128>(1) << (ebits - 1U)) - 1);
                res = static_cast<uint64_t>(std::clamp(wide, sMin, sMax)) & mask;
            } else { // UQSHL
                const unsigned __int128 wide = static_cast<unsigned __int128>(raw) << sh;
                res = (wide > mask) ? mask : static_cast<uint64_t>(wide);
            }
            cpu.vLo[rd] = res;
            cpu.vHi[rd] = 0ULL;
            cpu.pc = nextPc;
            return true;
        }
    }
    if ((insn & 0xDF000400U) == 0x5F000000U) { // AdvSIMD Scalar Indexed Element (FMLA/FMLS/FMUL/FMULX/SQDMULL/SQDMULH/SQRDMULH)
        const uint32_t u = (insn >> 29) & 1U;
        const uint32_t size = (insn >> 22) & 0x3U;
        const uint32_t L = (insn >> 21) & 1U;
        const uint32_t M = (insn >> 20) & 1U;
        const uint32_t rmRaw = (insn >> 16) & 0xFU;
        const uint32_t opcode = (insn >> 12) & 0xFU;
        const uint32_t H = (insn >> 11) & 1U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        const uint32_t rmFull = (M << 4) | rmRaw;
        if ((size >> 1) == 0U && (opcode == 0x1U || opcode == 0x5U || opcode == 0x9U)) {
            const bool validFp = (opcode == 0x9U) || (u == 0U);
            const uint32_t sz = size & 1U;
            if (validFp && !(sz == 1U && L != 0U)) {
                const uint32_t eLog = (sz == 1U) ? 3U : 2U;
                const uint32_t idx = (sz == 1U) ? H : ((H << 1) | L);
                const uint64_t rawB = readVecElem(rmFull, eLog, idx);
                const double a = (sz == 1U) ? bitsToDouble(cpu.vLo[rn]) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn])));
                const double b = (sz == 1U) ? bitsToDouble(rawB) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(rawB)));
                const double d = (sz == 1U) ? bitsToDouble(cpu.vLo[rd]) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rd])));
                double r = 0.0;
                if (opcode == 0x1U) r = d + a * b;
                else if (opcode == 0x5U) r = d - a * b;
                else r = (u == 1U) ? fpMulX(a, b) : (a * b);
                cpu.vLo[rd] = (sz == 1U) ? doubleToBits(r) : floatToBits(static_cast<float>(r));
                cpu.vHi[rd] = 0ULL;
                cpu.pc = nextPc;
                return true;
            }
        } else if (u == 0U && (size == 1U || size == 2U) && (opcode == 0xBU || opcode == 0xCU || opcode == 0xDU)) {
            const uint32_t vm = (size == 1U) ? rmRaw : rmFull;
            const uint32_t idx = (size == 1U) ? ((H << 2) | (L << 1) | M) : ((H << 1) | L);
            const uint32_t ebits = 8U << size;
            const int64_t sa = signExtend(cpu.vLo[rn], static_cast<int>(ebits));
            const int64_t sb = signExtend(readVecElem(vm, size, idx), static_cast<int>(ebits));
            const __int128 prod2 = static_cast<__int128>(sa) * sb * 2;
            uint64_t res = 0ULL;
            if (opcode == 0xBU) { // SQDMULL
                const uint32_t wbits = ebits * 2U;
                const uint64_t wmask = (wbits == 64U) ? ~0ULL : ((1ULL << wbits) - 1ULL);
                const __int128 lo = -(static_cast<__int128>(1) << (wbits - 1U));
                const __int128 hi = (static_cast<__int128>(1) << (wbits - 1U)) - 1;
                res = static_cast<uint64_t>(std::clamp(prod2, lo, hi)) & wmask;
            } else { // SQDMULH (0xC) / SQRDMULH (0xD)
                const __int128 rnd = (opcode == 0xDU) ? (static_cast<__int128>(1) << (ebits - 1U)) : 0;
                const __int128 shifted = (prod2 + rnd) >> ebits;
                const __int128 lo = -(static_cast<__int128>(1) << (ebits - 1U));
                const __int128 hi = (static_cast<__int128>(1) << (ebits - 1U)) - 1;
                const uint64_t mask = (1ULL << ebits) - 1ULL;
                res = static_cast<uint64_t>(std::clamp(shifted, lo, hi)) & mask;
            }
            cpu.vLo[rd] = res;
            cpu.vHi[rd] = 0ULL;
            cpu.pc = nextPc;
            return true;
        }
    }
    if ((insn & 0xDF000000U) == 0x5E000000U) {
        const uint32_t u = (insn >> 29) & 1U;
        const uint32_t size = (insn >> 22) & 0x3U;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        if (u == 0U && (insn & 0xFFE0FC00U) == 0x5E000400U) { // DUP scalar Rd, Vn.T[idx]
            const uint32_t imm5 = (insn >> 16) & 0x1FU;
            if (imm5 != 0U) {
                const uint32_t esizeLog2 = static_cast<uint32_t>(__builtin_ctz(imm5));
                if (esizeLog2 <= 3U) {
                    const uint32_t idx = imm5 >> (esizeLog2 + 1U);
                    cpu.vLo[rd] = readVecElem(rn, esizeLog2, idx);
                    cpu.vHi[rd] = 0ULL;
                    cpu.pc = nextPc;
                    return true;
                }
            }
        } else if ((insn & 0xDF3E0C00U) == 0x5E300800U) { // Scalar Pairwise: ADDP, FADDP, FMAXP, FMINP, FMAXNMP, FMINNMP
            const uint32_t opcode = (insn >> 12) & 0x1FU;
            if (u == 0U && size == 3U && opcode == 0x1BU) { // ADDP Dd, Vn.2D
                cpu.vLo[rd] = cpu.vLo[rn] + cpu.vHi[rn];
                cpu.vHi[rd] = 0ULL;
                cpu.pc = nextPc;
                return true;
            }
            if (u == 1U && (opcode == 0x0CU || opcode == 0x0DU || opcode == 0x0FU)) {
                const uint32_t sz = size & 1U;
                const bool bit23 = (size & 2U) != 0U;
                if (!(opcode == 0x0DU && bit23)) {
                    const double a = (sz == 1U) ? bitsToDouble(cpu.vLo[rn]) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn])));
                    const double b = (sz == 1U) ? bitsToDouble(cpu.vHi[rn]) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn] >> 32)));
                    double r = 0.0;
                    if (opcode == 0x0DU) r = a + b; // FADDP
                    else if (opcode == 0x0CU) r = bit23 ? fpMinNumIeee(a, b) : fpMaxNumIeee(a, b); // FMINNMP / FMAXNMP
                    else r = bit23 ? fpMinIeee(a, b) : fpMaxIeee(a, b); // FMINP / FMAXP
                    cpu.vLo[rd] = (sz == 1U) ? doubleToBits(r) : floatToBits(static_cast<float>(r));
                    cpu.vHi[rd] = 0ULL;
                    cpu.pc = nextPc;
                    return true;
                }
            }
        } else if ((insn & 0xDF200400U) == 0x5E200400U) { // Scalar 3-same (64-bit int, saturating int, & scalar FP)
            const uint32_t rm = (insn >> 16) & 0x1FU;
            const uint32_t opcode = (insn >> 11) & 0x1FU;
            bool ok = false;
            uint64_t res = 0ULL;
            if (opcode == 0x01U || opcode == 0x05U) { // SQADD/UQADD (01), SQSUB/UQSUB (05)
                const uint32_t ebits = 8U << size;
                const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
                const uint64_t ua = cpu.vLo[rn] & mask;
                const uint64_t ub = cpu.vLo[rm] & mask;
                const bool isSub = (opcode == 0x05U);
                if (u == 0U) {
                    const int64_t sa = signExtend(ua, static_cast<int>(ebits));
                    const int64_t sb = signExtend(ub, static_cast<int>(ebits));
                    const __int128 lo = -(static_cast<__int128>(1) << (ebits - 1U));
                    const __int128 hi = (static_cast<__int128>(1) << (ebits - 1U)) - 1;
                    const __int128 val = isSub ? (static_cast<__int128>(sa) - sb) : (static_cast<__int128>(sa) + sb);
                    res = static_cast<uint64_t>(std::clamp(val, lo, hi)) & mask;
                } else if (isSub) {
                    res = (ua >= ub) ? (ua - ub) : 0ULL;
                } else {
                    const unsigned __int128 sum = static_cast<unsigned __int128>(ua) + ub;
                    res = (sum > mask) ? mask : static_cast<uint64_t>(sum);
                }
                ok = true;
            } else if (opcode == 0x16U && (size == 1U || size == 2U)) { // SQDMULH (u=0) / SQRDMULH (u=1)
                const uint32_t ebits = 8U << size;
                const int64_t sa = signExtend(cpu.vLo[rn], static_cast<int>(ebits));
                const int64_t sb = signExtend(cpu.vLo[rm], static_cast<int>(ebits));
                const __int128 rnd = (u == 1U) ? (static_cast<__int128>(1) << (ebits - 1U)) : 0;
                const __int128 shifted = (static_cast<__int128>(sa) * sb * 2 + rnd) >> ebits;
                const __int128 lo = -(static_cast<__int128>(1) << (ebits - 1U));
                const __int128 hi = (static_cast<__int128>(1) << (ebits - 1U)) - 1;
                res = static_cast<uint64_t>(std::clamp(shifted, lo, hi)) & ((1ULL << ebits) - 1ULL);
                ok = true;
            } else if (size == 3U && opcode <= 0x13U) { // 64-bit integer scalar 3-same
                const uint64_t a = cpu.vLo[rn], b = cpu.vLo[rm];
                const int64_t sa = static_cast<int64_t>(a), sb = static_cast<int64_t>(b);
                ok = true;
                if (opcode == 0x10U) res = (u == 0U) ? (a + b) : (a - b);
                else if (opcode == 0x11U) res = ((u == 0U) ? ((a & b) != 0ULL) : (a == b)) ? ~0ULL : 0ULL;
                else if (opcode == 0x06U) res = ((u == 0U) ? (sa > sb) : (a > b)) ? ~0ULL : 0ULL;
                else if (opcode == 0x07U) res = ((u == 0U) ? (sa >= sb) : (a >= b)) ? ~0ULL : 0ULL;
                else if (opcode == 0x08U) {
                    const int8_t sh = static_cast<int8_t>(b & 0xFFU);
                    if (sh >= 0) res = (sh >= 64) ? 0ULL : (a << sh);
                    else {
                        const int rsh = -sh;
                        res = (u == 0U) ? ((rsh >= 64) ? (sa < 0 ? ~0ULL : 0ULL) : static_cast<uint64_t>(sa >> rsh))
                                        : ((rsh >= 64) ? 0ULL : (a >> rsh));
                    }
                } else ok = false;
            } else if (opcode >= 0x1AU) { // Scalar FP 3-same: FABD, FMULX, FCMEQ/GE/GT, FACGE/GT, FRECPS, FRSQRTS
                const uint32_t sz = size & 1U;
                const uint32_t b23 = (size >> 1) & 1U;
                const uint64_t emask = (sz == 1U) ? ~0ULL : 0xFFFFFFFFULL;
                const double a = (sz == 1U) ? bitsToDouble(cpu.vLo[rn]) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn])));
                const double b = (sz == 1U) ? bitsToDouble(cpu.vLo[rm]) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rm])));
                double r = 0.0;
                bool isCmp = false;
                bool cmpOk = false;
                ok = true;
                if (u == 1U && b23 == 1U && opcode == 0x1AU) r = std::fabs(a - b);
                else if (u == 1U && b23 == 0U && opcode == 0x1BU) r = fpMulX(a, b);
                else if (u == 1U && b23 == 0U && opcode == 0x1CU) { isCmp = true; cmpOk = (a >= b); }
                else if (u == 1U && b23 == 1U && opcode == 0x1CU) { isCmp = true; cmpOk = (a > b); }
                else if (u == 0U && b23 == 0U && opcode == 0x1DU) { isCmp = true; cmpOk = (a == b); }
                else if (u == 1U && b23 == 0U && opcode == 0x1DU) { isCmp = true; cmpOk = (std::fabs(a) >= std::fabs(b)); }
                else if (u == 1U && b23 == 1U && opcode == 0x1DU) { isCmp = true; cmpOk = (std::fabs(a) > std::fabs(b)); }
                else if (u == 0U && b23 == 0U && opcode == 0x1FU) r = 2.0 - fpMulX(a, b);
                else if (u == 0U && b23 == 1U && opcode == 0x1FU) r = (3.0 - fpMulX(a, b)) * 0.5;
                else ok = false;
                if (ok) {
                    res = isCmp ? (cmpOk ? emask : 0ULL) : ((sz == 1U) ? doubleToBits(r) : floatToBits(static_cast<float>(r)));
                }
            }
            if (ok) {
                cpu.vLo[rd] = res;
                cpu.vHi[rd] = 0ULL;
                cpu.pc = nextPc;
                return true;
            }
        } else if ((insn & 0xDF3E0C00U) == 0x5E200800U) { // Scalar 2-reg misc
            const uint32_t opcode = (insn >> 12) & 0x1FU;
            bool ok = false;
            uint64_t res = 0ULL;
            if (opcode == 0x03U) { // SUQADD (u=0) / USQADD (u=1)
                const uint32_t ebits = 8U << size;
                const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
                const uint64_t a = cpu.vLo[rn] & mask;
                const uint64_t d = cpu.vLo[rd] & mask;
                if (u == 0U) {
                    const __int128 sum = static_cast<__int128>(signExtend(d, static_cast<int>(ebits))) + static_cast<__int128>(a);
                    const __int128 lo = -(static_cast<__int128>(1) << (ebits - 1U));
                    const __int128 hi = (static_cast<__int128>(1) << (ebits - 1U)) - 1;
                    res = static_cast<uint64_t>(std::clamp(sum, lo, hi)) & mask;
                } else {
                    const __int128 sum = static_cast<__int128>(d) + signExtend(a, static_cast<int>(ebits));
                    res = (sum < 0) ? 0ULL : (sum > static_cast<__int128>(mask) ? mask : static_cast<uint64_t>(sum));
                }
                ok = true;
            } else if (opcode == 0x07U) { // SQABS (u=0) / SQNEG (u=1)
                const uint32_t ebits = 8U << size;
                const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);
                const int64_t sv = signExtend(cpu.vLo[rn] & mask, static_cast<int>(ebits));
                const int64_t sMin = (ebits == 64U) ? std::numeric_limits<int64_t>::min() : -(1LL << (ebits - 1U));
                const int64_t sMax = (ebits == 64U) ? std::numeric_limits<int64_t>::max() : ((1LL << (ebits - 1U)) - 1LL);
                const int64_t out = (sv == sMin) ? sMax : ((u == 0U) ? (sv < 0 ? -sv : sv) : -sv);
                res = static_cast<uint64_t>(out) & mask;
                ok = true;
            } else if (size == 3U && (opcode == 0x08U || opcode == 0x09U || (opcode == 0x0AU && u == 0U) || opcode == 0x0BU)) {
                const int64_t sa = static_cast<int64_t>(cpu.vLo[rn]);
                ok = true;
                if (opcode == 0x08U) res = ((u == 0U) ? (sa > 0) : (sa >= 0)) ? ~0ULL : 0ULL;
                else if (opcode == 0x09U) res = ((u == 0U) ? (sa == 0) : (sa <= 0)) ? ~0ULL : 0ULL;
                else if (opcode == 0x0AU) res = (sa < 0) ? ~0ULL : 0ULL;
                else res = static_cast<uint64_t>((u == 0U) ? (sa < 0 ? -sa : sa) : -sa);
            } else if ((size & 2U) != 0U && (opcode == 0x0CU || opcode == 0x0DU || (opcode == 0x0EU && u == 0U))) {
                // Scalar FP compare against #0.0: FCMGT/FCMGE/FCMEQ/FCMLE/FCMLT
                const bool isDouble = (size & 1U) != 0U;
                const double a = isDouble ? bitsToDouble(cpu.vLo[rn]) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn])));
                const uint64_t mask = isDouble ? ~0ULL : 0xFFFFFFFFULL;
                bool condOk = false;
                if (opcode == 0x0CU) condOk = (u == 0U) ? (a > 0.0) : (a >= 0.0);
                else if (opcode == 0x0DU) condOk = (u == 0U) ? (a == 0.0) : (a <= 0.0);
                else condOk = (a < 0.0);
                res = condOk ? mask : 0ULL;
                ok = true;
            } else if ((opcode == 0x14U || (opcode == 0x12U && u == 1U)) && size <= 2U) {
                // Scalar SQXTN (u=0,0x14), UQXTN (u=1,0x14), SQXTUN (u=1,0x12)
                const uint32_t ebits = 8U << size;
                const uint64_t mask = (1ULL << ebits) - 1ULL;
                const uint64_t raw = cpu.vLo[rn] & ((ebits * 2U == 64U) ? ~0ULL : ((1ULL << (ebits * 2U)) - 1ULL));
                if (opcode == 0x12U) {
                    const int64_t sv = signExtend(raw, static_cast<int>(ebits * 2U));
                    res = (sv < 0) ? 0ULL : (static_cast<uint64_t>(sv) > mask ? mask : static_cast<uint64_t>(sv));
                } else if (u == 0U) {
                    const int64_t sv = signExtend(raw, static_cast<int>(ebits * 2U));
                    const int64_t lo = -(1LL << (ebits - 1U));
                    const int64_t hi = (1LL << (ebits - 1U)) - 1LL;
                    res = static_cast<uint64_t>(std::clamp(sv, lo, hi)) & mask;
                } else {
                    res = (raw > mask) ? mask : raw;
                }
                ok = true;
            } else if (opcode == 0x1DU && (size & 2U) == 0U) { // SCVTF (u=0) / UCVTF (u=1) scalar (incl. 0x7e61d800)
                const bool isDouble = (size & 1U) != 0U;
                const uint64_t raw = cpu.vLo[rn];
                if (isDouble) {
                    const double d = (u == 0U) ? static_cast<double>(static_cast<int64_t>(raw)) : static_cast<double>(raw);
                    res = doubleToBits(d);
                } else {
                    const uint32_t r32 = static_cast<uint32_t>(raw);
                    const float f = (u == 0U) ? static_cast<float>(static_cast<int32_t>(r32)) : static_cast<float>(r32);
                    res = floatToBits(f);
                }
                ok = true;
            } else if (opcode == 0x1DU && (size & 2U) != 0U) { // FRECPE (u=0) / FRSQRTE (u=1) scalar
                const bool isDouble = (size & 1U) != 0U;
                if (isDouble) {
                    const double d = bitsToDouble(cpu.vLo[rn]);
                    res = doubleToBits((u == 0U) ? (1.0 / d) : (1.0 / std::sqrt(d)));
                } else {
                    const float f = bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn]));
                    res = floatToBits((u == 0U) ? (1.0f / f) : (1.0f / std::sqrt(f)));
                }
                ok = true;
            } else if (opcode == 0x1FU && u == 0U && (size & 2U) != 0U) { // FRECPX scalar
                res = fpRecipX(cpu.vLo[rn], (size & 1U) != 0U);
                ok = true;
            } else if (opcode == 0x1AU || opcode == 0x1BU || (opcode == 0x1CU && (size & 2U) == 0U)) {
                // FCVTNS/NU (1A,b23=0), FCVTPS/PU (1A,b23=1), FCVTMS/MU (1B,b23=0), FCVTZS/ZU (1B,b23=1), FCVTAS/AU (1C,b23=0)
                const bool isDouble = (size & 1U) != 0U;
                const bool bit23 = (size & 2U) != 0U;
                const double d = isDouble ? bitsToDouble(cpu.vLo[rn]) : static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn])));
                double r = d;
                if (opcode == 0x1CU) r = std::round(d);
                else if (opcode == 0x1AU) r = bit23 ? std::ceil(d) : std::nearbyint(d);
                else r = bit23 ? std::trunc(d) : std::floor(d);
                res = fcvtToInt64(r, u == 1U, isDouble);
                ok = true;
            }
            if (ok) {
                cpu.vLo[rd] = res;
                cpu.vHi[rd] = 0ULL;
                cpu.pc = nextPc;
                return true;
            }
        }
    }

    // 12c. AdvSIMD Copy: DUP (general & element), INS (general & element), UMOV, SMOV
    if ((insn & 0x9FE08400U) == 0x0E000400U) {
        const bool q = ((insn >> 30) & 1U) != 0U;
        const uint32_t op = (insn >> 29) & 1U;
        const uint32_t imm5 = (insn >> 16) & 0x1FU;
        const uint32_t imm4 = (insn >> 11) & 0xFU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;

        if (imm5 != 0U) {
            const uint32_t esizeLog2 = static_cast<uint32_t>(__builtin_ctz(imm5));
            if (esizeLog2 <= 3U) {
                const uint32_t ebytes = 1U << esizeLog2;
                const uint32_t ebits = ebytes * 8U;
                const uint32_t idx = imm5 >> (esizeLog2 + 1U);
                const uint64_t mask = (ebits == 64U) ? ~0ULL : ((1ULL << ebits) - 1ULL);

                if (op == 0U && imm4 == 0U) { // DUP Vd, Vn.T[idx]
                    const uint64_t v = readVecElem(rn, esizeLog2, idx);
                    const uint32_t total = (q ? 16U : 8U) / ebytes;
                    cpu.vLo[rd] = 0ULL;
                    cpu.vHi[rd] = 0ULL;
                    for (uint32_t i = 0; i < total; ++i) writeVecElem(rd, esizeLog2, i, v);
                    cpu.pc = nextPc;
                    return true;
                } else if (op == 0U && imm4 == 1U) { // DUP Vd, Rn
                    const uint64_t v = readReg(rn) & mask;
                    const uint32_t total = (q ? 16U : 8U) / ebytes;
                    cpu.vLo[rd] = 0ULL;
                    cpu.vHi[rd] = 0ULL;
                    for (uint32_t i = 0; i < total; ++i) writeVecElem(rd, esizeLog2, i, v);
                    cpu.pc = nextPc;
                    return true;
                } else if (op == 0U && imm4 == 3U) { // INS Vd.T[idx], Rn
                    writeVecElem(rd, esizeLog2, idx, readReg(rn) & mask);
                    cpu.pc = nextPc;
                    return true;
                } else if (op == 0U && (imm4 == 5U || imm4 == 7U)) { // SMOV / UMOV Rd, Vn.T[idx]
                    uint64_t v = readVecElem(rn, esizeLog2, idx);
                    if (imm4 == 5U) {
                        v = static_cast<uint64_t>(signExtend(v, static_cast<int>(ebits)));
                        if (!q) v &= 0xFFFFFFFFULL;
                    }
                    writeReg(rd, v);
                    cpu.pc = nextPc;
                    return true;
                } else if (op == 1U) { // INS Vd.T[idx], Vn.T[srcIdx]
                    const uint32_t srcIdx = imm4 >> esizeLog2;
                    writeVecElem(rd, esizeLog2, idx, readVecElem(rn, esizeLog2, srcIdx));
                    cpu.pc = nextPc;
                    return true;
                }
            }
        }
    }

    // 12d. Scalar FP conversions/moves/arith: FMOV, FABS, FNEG, FSQRT, FRINT*, FCVT, FCSEL, FCCMP/E, SCVTF/UCVTF, FCVT*S/U, FADD/FSUB/FMUL/FDIV/FMAX/FMIN/FNMUL, FCMP/E
    if ((insn & 0x7F000000U) == 0x1E000000U) {
        const bool sf = ((insn >> 31) & 1U) != 0U;
        const bool bit21 = ((insn >> 21) & 1U) != 0U;
        const uint32_t ptype = (insn >> 22) & 0x3U; // 0=S (32-bit), 1=D (64-bit), 3=H (16-bit)
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;

        auto readScalarFpAsDouble = [&](uint32_t reg, uint32_t pt) -> double {
            if (pt == 0U) return static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[reg])));
            if (pt == 1U) return bitsToDouble(cpu.vLo[reg]);
            return static_cast<double>(fp16ToFloat(static_cast<uint16_t>(cpu.vLo[reg])));
        };

        // Scalar Fixed-Point Conversions (bits [28:24]=11110, bit21=0): SCVTF/UCVTF/FCVTZS/FCVTZU
        if (!bit21 && ptype <= 1U) {
            const uint32_t rmode = (insn >> 19) & 0x3U;
            const uint32_t opcode = (insn >> 16) & 0x7U;
            const uint32_t scale = (insn >> 10) & 0x3FU;
            const uint32_t fbits = 64U - scale;
            const double scaleMul = std::ldexp(1.0, static_cast<int>(fbits));
            const double scaleDiv = std::ldexp(1.0, -static_cast<int>(fbits));
            if (rmode == 0U && (opcode == 2U || opcode == 3U)) { // Fixed-point SCVTF / UCVTF
                const uint64_t src = sf ? readReg(rn) : (readReg(rn) & 0xFFFFFFFFULL);
                const bool isUnsigned = (opcode == 3U);
                const double dv = isUnsigned
                    ? (sf ? static_cast<double>(src) : static_cast<double>(static_cast<uint32_t>(src)))
                    : (sf ? static_cast<double>(static_cast<int64_t>(src)) : static_cast<double>(static_cast<int32_t>(src)));
                cpu.vLo[rd] = (ptype == 0U)
                    ? floatToBits(static_cast<float>(dv * scaleDiv))
                    : doubleToBits(dv * scaleDiv);
                cpu.vHi[rd] = 0ULL;
                cpu.pc = nextPc;
                return true;
            }
            if (rmode == 3U && (opcode == 0U || opcode == 1U)) { // Fixed-point FCVTZS / FCVTZU
                const double d = readScalarFpAsDouble(rn, ptype);
                writeReg(rd, fcvtToInt64(std::trunc(d * scaleMul), opcode == 1U, sf));
                cpu.pc = nextPc;
                return true;
            }
        }

        if (bit21) {
            // 1-source scalar FP: FMOV(0), FABS(1), FNEG(2), FSQRT(3), FCVT(4/5/7), FRINT*(8..12,14..15)
            if ((insn & 0xFF207C00U) == 0x1E204000U) {
                const uint32_t opc1 = (insn >> 15) & 0x3FU;
                bool handled1 = true;
                if (opc1 == 0U && ptype != 2U) { // FMOV Vd, Vn
                    cpu.vLo[rd] = (ptype == 0U) ? (cpu.vLo[rn] & 0xFFFFFFFFULL)
                                : ((ptype == 3U) ? (cpu.vLo[rn] & 0xFFFFULL) : cpu.vLo[rn]);
                } else if (opc1 == 1U && ptype != 2U) { // FABS (preserves NaN payload & clears sign bit)
                    cpu.vLo[rd] = (ptype == 0U) ? (cpu.vLo[rn] & 0x7FFFFFFFULL)
                                : ((ptype == 3U) ? (cpu.vLo[rn] & 0x7FFFULL)
                                                 : (cpu.vLo[rn] & 0x7FFFFFFFFFFFFFFFULL));
                } else if (opc1 == 2U && ptype != 2U) { // FNEG (preserves NaN payload & flips sign bit)
                    cpu.vLo[rd] = (ptype == 0U) ? ((cpu.vLo[rn] ^ 0x80000000ULL) & 0xFFFFFFFFULL)
                                : ((ptype == 3U) ? ((cpu.vLo[rn] ^ 0x8000ULL) & 0xFFFFULL)
                                                 : (cpu.vLo[rn] ^ 0x8000000000000000ULL));
                } else if (opc1 == 3U && ptype != 2U) { // FSQRT
                    cpu.vLo[rd] = (ptype == 0U) ? floatToBits(std::sqrt(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn]))))
                                : ((ptype == 3U) ? floatToFp16(std::sqrt(fp16ToFloat(static_cast<uint16_t>(cpu.vLo[rn]))))
                                                 : doubleToBits(std::sqrt(bitsToDouble(cpu.vLo[rn]))));
                } else if (ptype == 0U && opc1 == 5U) { // FCVT Dd, Sn
                    cpu.vLo[rd] = doubleToBits(static_cast<double>(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn]))));
                } else if (ptype == 1U && opc1 == 4U) { // FCVT Sd, Dn
                    cpu.vLo[rd] = floatToBits(static_cast<float>(bitsToDouble(cpu.vLo[rn])));
                } else if (ptype == 0U && opc1 == 7U) { // FCVT Hd, Sn
                    cpu.vLo[rd] = floatToFp16(bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn])));
                } else if (ptype == 1U && opc1 == 7U) { // FCVT Hd, Dn (direct double -> fp16, no double rounding)
                    cpu.vLo[rd] = doubleToFp16(bitsToDouble(cpu.vLo[rn]));
                } else if (ptype == 3U && opc1 == 4U) { // FCVT Sd, Hn
                    cpu.vLo[rd] = floatToBits(fp16ToFloat(static_cast<uint16_t>(cpu.vLo[rn])));
                } else if (ptype == 3U && opc1 == 5U) { // FCVT Dd, Hn
                    cpu.vLo[rd] = doubleToBits(static_cast<double>(fp16ToFloat(static_cast<uint16_t>(cpu.vLo[rn]))));
                } else if (ptype != 2U && (opc1 == 8U || opc1 == 9U || opc1 == 10U || opc1 == 11U ||
                                           opc1 == 12U || opc1 == 14U || opc1 == 15U)) { // FRINTN/P/M/Z/A/X/I
                    const double d = readScalarFpAsDouble(rn, ptype);
                    double r = d;
                    if (opc1 == 8U) r = std::nearbyint(d);      // FRINTN (ties to even)
                    else if (opc1 == 9U) r = std::ceil(d);      // FRINTP (+inf)
                    else if (opc1 == 10U) r = std::floor(d);    // FRINTM (-inf)
                    else if (opc1 == 11U) r = std::trunc(d);    // FRINTZ (zero)
                    else if (opc1 == 12U) r = std::round(d);    // FRINTA (ties away from zero)
                    else if (opc1 == 14U) r = std::rint(d);     // FRINTX
                    else r = std::nearbyint(d);                 // FRINTI
                    cpu.vLo[rd] = (ptype == 0U) ? floatToBits(static_cast<float>(r))
                                : ((ptype == 3U) ? floatToFp16(static_cast<float>(r))
                                                 : doubleToBits(r));
                } else {
                    handled1 = false;
                }
                if (handled1) {
                    cpu.vHi[rd] = 0ULL;
                    cpu.pc = nextPc;
                    return true;
                }
            }
            if ((insn & 0xFF201FE0U) == 0x1E201000U && ptype != 2U) { // FMOV Vd, #imm
                const uint32_t imm8 = (insn >> 13) & 0xFFU;
                if (ptype == 3U) {
                    cpu.vLo[rd] = floatToFp16(bitsToFloat(static_cast<uint32_t>(decodeFpImm64(imm8, false))));
                } else {
                    cpu.vLo[rd] = decodeFpImm64(imm8, ptype == 1U);
                }
                cpu.vHi[rd] = 0ULL;
                cpu.pc = nextPc;
                return true;
            }
            // GPR <-> FP & int/float conversions (bits [30:29]==00, [28:24]==11110, bit 21==1, [15:10]==000000)
            if ((insn & 0x7F20FC00U) == 0x1E200000U) {
                const uint32_t rmode = (insn >> 19) & 0x3U;
                const uint32_t opcode = (insn >> 16) & 0x7U;
                if (ptype != 2U && rmode == 0U && opcode == 6U) { // FMOV Rd, Vn
                    const uint64_t mask = (ptype == 1U && sf) ? ~0ULL : ((ptype == 3U) ? 0xFFFFULL : 0xFFFFFFFFULL);
                    writeReg(rd, cpu.vLo[rn] & mask);
                    cpu.pc = nextPc;
                    return true;
                }
                if (ptype != 2U && rmode == 0U && opcode == 7U) { // FMOV Vd, Rn
                    const uint64_t mask = (ptype == 1U && sf) ? ~0ULL : ((ptype == 3U) ? 0xFFFFULL : 0xFFFFFFFFULL);
                    cpu.vLo[rd] = readReg(rn) & mask;
                    cpu.vHi[rd] = 0ULL;
                    cpu.pc = nextPc;
                    return true;
                }
                if (ptype == 2U && sf && rmode == 1U && opcode == 6U) { // FMOV Xd, Vn.D[1]
                    writeReg(rd, cpu.vHi[rn]);
                    cpu.pc = nextPc;
                    return true;
                }
                if (ptype == 2U && sf && rmode == 1U && opcode == 7U) { // FMOV Vd.D[1], Xn
                    cpu.vHi[rd] = readReg(rn);
                    cpu.pc = nextPc;
                    return true;
                }
                if (ptype <= 1U && rmode == 0U && (opcode == 2U || opcode == 3U)) { // SCVTF / UCVTF
                    const uint64_t src = sf ? readReg(rn) : (readReg(rn) & 0xFFFFFFFFULL);
                    const bool isUnsigned = (opcode == 3U);
                    if (ptype == 0U) {
                        const float f = isUnsigned
                            ? (sf ? static_cast<float>(src) : static_cast<float>(static_cast<uint32_t>(src)))
                            : (sf ? static_cast<float>(static_cast<int64_t>(src)) : static_cast<float>(static_cast<int32_t>(src)));
                        cpu.vLo[rd] = floatToBits(f);
                    } else {
                        const double d = isUnsigned
                            ? (sf ? static_cast<double>(src) : static_cast<double>(static_cast<uint32_t>(src)))
                            : (sf ? static_cast<double>(static_cast<int64_t>(src)) : static_cast<double>(static_cast<int32_t>(src)));
                        cpu.vLo[rd] = doubleToBits(d);
                    }
                    cpu.vHi[rd] = 0ULL;
                    cpu.pc = nextPc;
                    return true;
                }
                if (ptype <= 1U && ((opcode <= 1U && rmode <= 3U) || (rmode == 0U && (opcode == 4U || opcode == 5U)))) {
                    // FCVTNS/NU (rmode=0), FCVTPS/PU (rmode=1), FCVTMS/MU (rmode=2), FCVTZS/ZU (rmode=3), FCVTAS/AU (rmode=0,op=4/5)
                    const double d = readScalarFpAsDouble(rn, ptype);
                    double r = d;
                    if (opcode >= 4U) r = std::round(d);
                    else if (rmode == 0U) r = std::nearbyint(d);
                    else if (rmode == 1U) r = std::ceil(d);
                    else if (rmode == 2U) r = std::floor(d);
                    else r = std::trunc(d);
                    const bool isUnsigned = ((opcode & 1U) != 0U);
                    writeReg(rd, fcvtToInt64(r, isUnsigned, sf));
                    cpu.pc = nextPc;
                    return true;
                }
            }
            // FCMP / FCMPE: bit[21]=1, [15:10]=001000, bit[4]=E, bit[3]=cmpZero (0=Rm, 1=#0.0), bits[2:0]=000
            if ((insn & 0xFF20FC07U) == 0x1E202000U && ptype != 2U) {
                const bool cmpZero = ((insn >> 3) & 1U) != 0U;
                if (!cmpZero || rm == 0U) {
                    const double a = readScalarFpAsDouble(rn, ptype);
                    const double b = cmpZero ? 0.0 : readScalarFpAsDouble(rm, ptype);
                    cpu.nzcv = fpCompareFlags(a, b);
                    cpu.pc = nextPc;
                    return true;
                }
            }
            // FCCMP / FCCMPE (bits [21]=1, [11:10]=01)
            if ((insn & 0xFF200C00U) == 0x1E200400U && ptype != 2U) {
                const uint32_t cond = (insn >> 12) & 0xFU;
                const uint32_t nzcvImm = insn & 0xFU;
                if (checkCondition(cond, cpu.nzcv)) {
                    const double a = readScalarFpAsDouble(rn, ptype);
                    const double b = readScalarFpAsDouble(rm, ptype);
                    cpu.nzcv = fpCompareFlags(a, b);
                } else {
                    cpu.nzcv = nzcvImm << 28;
                }
                cpu.pc = nextPc;
                return true;
            }
            // FCSEL (bits [21]=1, [11:10]=11)
            if ((insn & 0xFF200C00U) == 0x1E200C00U && ptype != 2U) {
                const uint32_t cond = (insn >> 12) & 0xFU;
                const uint64_t chosen = checkCondition(cond, cpu.nzcv) ? cpu.vLo[rn] : cpu.vLo[rm];
                cpu.vLo[rd] = (ptype == 0U) ? (chosen & 0xFFFFFFFFULL)
                            : ((ptype == 3U) ? (chosen & 0xFFFFULL) : chosen);
                cpu.vHi[rd] = 0ULL;
                cpu.pc = nextPc;
                return true;
            }
            // Scalar FP 2-src: FMUL(0), FDIV(1), FADD(2), FSUB(3), FMAX(4), FMIN(5), FMAXNM(6), FMINNM(7), FNMUL(8)
            if ((insn & 0xFF200C00U) == 0x1E200800U && ptype != 2U) {
                const uint32_t fop = (insn >> 12) & 0xFU;
                if (fop <= 8U) {
                    if (ptype == 0U) {
                        const float a = bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn]));
                        const float b = bitsToFloat(static_cast<uint32_t>(cpu.vLo[rm]));
                        float r = 0.0f;
                        if (fop == 0U) r = a * b;
                        else if (fop == 1U) r = a / b;
                        else if (fop == 2U) r = a + b;
                        else if (fop == 3U) r = a - b;
                        else if (fop == 4U) r = fpMaxIeee(a, b);
                        else if (fop == 5U) r = fpMinIeee(a, b);
                        else if (fop == 6U) r = fpMaxNumIeee(a, b);
                        else if (fop == 7U) r = fpMinNumIeee(a, b);
                        else r = -(a * b);
                        cpu.vLo[rd] = floatToBits(r);
                    } else if (ptype == 1U) {
                        const double a = bitsToDouble(cpu.vLo[rn]);
                        const double b = bitsToDouble(cpu.vLo[rm]);
                        double r = 0.0;
                        if (fop == 0U) r = a * b;
                        else if (fop == 1U) r = a / b;
                        else if (fop == 2U) r = a + b;
                        else if (fop == 3U) r = a - b;
                        else if (fop == 4U) r = fpMaxIeee(a, b);
                        else if (fop == 5U) r = fpMinIeee(a, b);
                        else if (fop == 6U) r = fpMaxNumIeee(a, b);
                        else if (fop == 7U) r = fpMinNumIeee(a, b);
                        else r = -(a * b);
                        cpu.vLo[rd] = doubleToBits(r);
                    } else { // ptype == 3 (FP16)
                        const float a = fp16ToFloat(static_cast<uint16_t>(cpu.vLo[rn]));
                        const float b = fp16ToFloat(static_cast<uint16_t>(cpu.vLo[rm]));
                        float r = 0.0f;
                        if (fop == 0U) r = a * b;
                        else if (fop == 1U) r = a / b;
                        else if (fop == 2U) r = a + b;
                        else if (fop == 3U) r = a - b;
                        else if (fop == 4U) r = fpMaxIeee(a, b);
                        else if (fop == 5U) r = fpMinIeee(a, b);
                        else if (fop == 6U) r = fpMaxNumIeee(a, b);
                        else if (fop == 7U) r = fpMinNumIeee(a, b);
                        else r = -(a * b);
                        cpu.vLo[rd] = floatToFp16(r);
                    }
                    cpu.vHi[rd] = 0ULL;
                    cpu.pc = nextPc;
                    return true;
                }
            }
        }
    }

    // 12e. Scalar FP 3-src: FMADD / FMSUB / FNMADD / FNMSUB (fused multiply-add precision)
    if ((insn & 0xFF000000U) == 0x1F000000U) {
        const uint32_t ptype = (insn >> 22) & 0x3U;
        if (ptype != 2U) {
            const bool o1 = ((insn >> 21) & 1U) != 0U;
            const bool o0 = ((insn >> 15) & 1U) != 0U;
            const uint32_t rm = (insn >> 16) & 0x1FU;
            const uint32_t ra = (insn >> 10) & 0x1FU;
            const uint32_t rn = (insn >> 5) & 0x1FU;
            const uint32_t rd = insn & 0x1FU;
            if (ptype == 0U) {
                const float a = bitsToFloat(static_cast<uint32_t>(cpu.vLo[rn]));
                const float b = bitsToFloat(static_cast<uint32_t>(cpu.vLo[rm]));
                const float c = bitsToFloat(static_cast<uint32_t>(cpu.vLo[ra]));
                const float aEff = (o1 != o0) ? -a : a;
                const float cEff = o1 ? -c : c;
                cpu.vLo[rd] = floatToBits(std::fma(aEff, b, cEff));
            } else if (ptype == 1U) {
                const double a = bitsToDouble(cpu.vLo[rn]);
                const double b = bitsToDouble(cpu.vLo[rm]);
                const double c = bitsToDouble(cpu.vLo[ra]);
                const double aEff = (o1 != o0) ? -a : a;
                const double cEff = o1 ? -c : c;
                cpu.vLo[rd] = doubleToBits(std::fma(aEff, b, cEff));
            } else { // ptype == 3 (FP16)
                const float a = fp16ToFloat(static_cast<uint16_t>(cpu.vLo[rn]));
                const float b = fp16ToFloat(static_cast<uint16_t>(cpu.vLo[rm]));
                const float c = fp16ToFloat(static_cast<uint16_t>(cpu.vLo[ra]));
                const float aEff = (o1 != o0) ? -a : a;
                const float cEff = o1 ? -c : c;
                cpu.vLo[rd] = floatToFp16(std::fma(aEff, b, cEff));
            }
            cpu.vHi[rd] = 0ULL;
            cpu.pc = nextPc;
            return true;
        }
    }

    // 12f. ARMv8.0-A Cryptographic Extensions: AES (AESE/AESD/AESMC/AESIMC), SHA1 (SHA1C/P/M/H/SU0/SU1), SHA256 (SHA256H/H2/SU0/SU1)
    if ((insn & 0xFFFE0C00U) == 0x4E280800U) { // Crypto AES 2-reg (size=00)
        const uint32_t opcode = (insn >> 12) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        if (opcode >= 0x04U && opcode <= 0x07U) {
            auto loadBytes = [&](uint32_t vreg, uint8_t out[16]) {
                const uint64_t lo = cpu.vLo[vreg];
                const uint64_t hi = cpu.vHi[vreg];
                for (int i = 0; i < 8; ++i) {
                    out[i] = static_cast<uint8_t>((lo >> (i * 8)) & 0xFFULL);
                    out[8 + i] = static_cast<uint8_t>((hi >> (i * 8)) & 0xFFULL);
                }
            };
            auto storeBytes = [&](uint32_t vreg, const uint8_t in[16]) {
                uint64_t lo = 0ULL;
                uint64_t hi = 0ULL;
                for (int i = 0; i < 8; ++i) {
                    lo |= (static_cast<uint64_t>(in[i]) << (i * 8));
                    hi |= (static_cast<uint64_t>(in[8 + i]) << (i * 8));
                }
                cpu.vLo[vreg] = lo;
                cpu.vHi[vreg] = hi;
            };
            uint8_t nBytes[16]{};
            uint8_t dBytes[16]{};
            uint8_t out[16]{};
            loadBytes(rn, nBytes);
            if (opcode == 0x04U) { // AESE Vd.16B, Vn.16B
                loadBytes(rd, dBytes);
                uint8_t xored[16]{};
                for (int i = 0; i < 16; ++i) xored[i] = dBytes[i] ^ nBytes[i];
                for (int i = 0; i < 16; ++i) out[i] = kAesSbox[xored[kAesShiftRows[i]]];
            } else if (opcode == 0x05U) { // AESD Vd.16B, Vn.16B
                loadBytes(rd, dBytes);
                uint8_t xored[16]{};
                for (int i = 0; i < 16; ++i) xored[i] = dBytes[i] ^ nBytes[i];
                for (int i = 0; i < 16; ++i) out[i] = kAesInvSbox[xored[kAesInvShiftRows[i]]];
            } else if (opcode == 0x06U) { // AESMC Vd.16B, Vn.16B
                for (int c = 0; c < 4; ++c) {
                    const uint8_t s0 = nBytes[c * 4 + 0];
                    const uint8_t s1 = nBytes[c * 4 + 1];
                    const uint8_t s2 = nBytes[c * 4 + 2];
                    const uint8_t s3 = nBytes[c * 4 + 3];
                    out[c * 4 + 0] = aesXtime(s0) ^ aesXtime(s1) ^ s1 ^ s2 ^ s3;
                    out[c * 4 + 1] = s0 ^ aesXtime(s1) ^ aesXtime(s2) ^ s2 ^ s3;
                    out[c * 4 + 2] = s0 ^ s1 ^ aesXtime(s2) ^ aesXtime(s3) ^ s3;
                    out[c * 4 + 3] = aesXtime(s0) ^ s0 ^ s1 ^ s2 ^ aesXtime(s3);
                }
            } else { // AESIMC Vd.16B, Vn.16B
                for (int c = 0; c < 4; ++c) {
                    const uint8_t s0 = nBytes[c * 4 + 0];
                    const uint8_t s1 = nBytes[c * 4 + 1];
                    const uint8_t s2 = nBytes[c * 4 + 2];
                    const uint8_t s3 = nBytes[c * 4 + 3];
                    out[c * 4 + 0] = aesGfMul(0x0EU, s0) ^ aesGfMul(0x0BU, s1) ^ aesGfMul(0x0DU, s2) ^ aesGfMul(0x09U, s3);
                    out[c * 4 + 1] = aesGfMul(0x09U, s0) ^ aesGfMul(0x0EU, s1) ^ aesGfMul(0x0BU, s2) ^ aesGfMul(0x0DU, s3);
                    out[c * 4 + 2] = aesGfMul(0x0DU, s0) ^ aesGfMul(0x09U, s1) ^ aesGfMul(0x0EU, s2) ^ aesGfMul(0x0BU, s3);
                    out[c * 4 + 3] = aesGfMul(0x0BU, s0) ^ aesGfMul(0x0DU, s1) ^ aesGfMul(0x09U, s2) ^ aesGfMul(0x0EU, s3);
                }
            }
            storeBytes(rd, out);
            cpu.pc = nextPc;
            return true;
        }
    }
    if ((insn & 0xFFFE0C00U) == 0x5E280800U) { // Crypto SHA 2-reg: SHA1H(0), SHA1SU1(1), SHA256SU0(2)
        const uint32_t opcode = (insn >> 12) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        if (opcode == 0x00U) { // SHA1H Sd, Sn
            const uint32_t s = static_cast<uint32_t>(cpu.vLo[rn] & 0xFFFFFFFFULL);
            cpu.vLo[rd] = static_cast<uint64_t>(rotl32(s, 30U));
            cpu.vHi[rd] = 0ULL;
            cpu.pc = nextPc;
            return true;
        } else if (opcode == 0x01U) { // SHA1SU1 Vd.4S, Vn.4S
            const uint32_t d[4] = {
                static_cast<uint32_t>(cpu.vLo[rd]),
                static_cast<uint32_t>(cpu.vLo[rd] >> 32),
                static_cast<uint32_t>(cpu.vHi[rd]),
                static_cast<uint32_t>(cpu.vHi[rd] >> 32)
            };
            const uint32_t n[4] = {
                static_cast<uint32_t>(cpu.vLo[rn]),
                static_cast<uint32_t>(cpu.vLo[rn] >> 32),
                static_cast<uint32_t>(cpu.vHi[rn]),
                static_cast<uint32_t>(cpu.vHi[rn] >> 32)
            };
            const uint32_t t0 = d[0] ^ n[1];
            const uint32_t t1 = d[1] ^ n[2];
            const uint32_t t2 = d[2] ^ n[3];
            const uint32_t t3 = d[3];
            const uint32_t r0 = rotl32(t0, 1U);
            const uint32_t r1 = rotl32(t1, 1U);
            const uint32_t r2 = rotl32(t2, 1U);
            const uint32_t r3 = rotl32(t3 ^ r0, 1U);
            cpu.vLo[rd] = static_cast<uint64_t>(r0) | (static_cast<uint64_t>(r1) << 32);
            cpu.vHi[rd] = static_cast<uint64_t>(r2) | (static_cast<uint64_t>(r3) << 32);
            cpu.pc = nextPc;
            return true;
        } else if (opcode == 0x02U) { // SHA256SU0 Vd.4S, Vn.4S
            const uint32_t d[4] = {
                static_cast<uint32_t>(cpu.vLo[rd]),
                static_cast<uint32_t>(cpu.vLo[rd] >> 32),
                static_cast<uint32_t>(cpu.vHi[rd]),
                static_cast<uint32_t>(cpu.vHi[rd] >> 32)
            };
            const uint32_t n0 = static_cast<uint32_t>(cpu.vLo[rn]);
            const uint32_t t[4] = { d[1], d[2], d[3], n0 };
            uint32_t r[4]{};
            for (int e = 0; e < 4; ++e) {
                const uint32_t sigma0 = rotr32(t[e], 7U) ^ rotr32(t[e], 18U) ^ (t[e] >> 3U);
                r[e] = d[e] + sigma0;
            }
            cpu.vLo[rd] = static_cast<uint64_t>(r[0]) | (static_cast<uint64_t>(r[1]) << 32);
            cpu.vHi[rd] = static_cast<uint64_t>(r[2]) | (static_cast<uint64_t>(r[3]) << 32);
            cpu.pc = nextPc;
            return true;
        }
    }
    if ((insn & 0xFFE08C00U) == 0x5E000000U) { // Crypto SHA 3-reg: SHA1C/P/M/SU0 (0..3), SHA256H/H2/SU1 (4..6)
        const uint32_t opcode = (insn >> 12) & 0x7U;
        const uint32_t rm = (insn >> 16) & 0x1FU;
        const uint32_t rn = (insn >> 5) & 0x1FU;
        const uint32_t rd = insn & 0x1FU;
        if (opcode <= 6U) {
            auto loadW4 = [&](uint32_t vreg, uint32_t out[4]) {
                out[0] = static_cast<uint32_t>(cpu.vLo[vreg]);
                out[1] = static_cast<uint32_t>(cpu.vLo[vreg] >> 32);
                out[2] = static_cast<uint32_t>(cpu.vHi[vreg]);
                out[3] = static_cast<uint32_t>(cpu.vHi[vreg] >> 32);
            };
            auto storeW4 = [&](uint32_t vreg, const uint32_t in[4]) {
                cpu.vLo[vreg] = static_cast<uint64_t>(in[0]) | (static_cast<uint64_t>(in[1]) << 32);
                cpu.vHi[vreg] = static_cast<uint64_t>(in[2]) | (static_cast<uint64_t>(in[3]) << 32);
            };
            uint32_t D[4]{}, N[4]{}, M[4]{};
            loadW4(rd, D);
            loadW4(rn, N);
            loadW4(rm, M);
            if (opcode <= 2U) { // SHA1C (0), SHA1P (1), SHA1M (2)
                uint32_t X[4] = { D[0], D[1], D[2], D[3] };
                uint32_t Y = N[0];
                for (int e = 0; e < 4; ++e) {
                    uint32_t f = 0U;
                    if (opcode == 0U) {
                        f = ((X[2] ^ X[3]) & X[1]) ^ X[3];             // SHAchoose(b, c, d)
                    } else if (opcode == 1U) {
                        f = X[1] ^ X[2] ^ X[3];                          // SHAparity(b, c, d)
                    } else {
                        f = (X[1] & X[2]) | ((X[1] | X[2]) & X[3]);      // SHAmajority(b, c, d)
                    }
                    const uint32_t tmp = Y + rotl32(X[0], 5U) + f + M[e];
                    Y = X[3];
                    X[3] = X[2];
                    X[2] = rotl32(X[1], 30U);
                    X[1] = X[0];
                    X[0] = tmp;
                }
                storeW4(rd, X);
            } else if (opcode == 3U) { // SHA1SU0 Vd.4S, Vn.4S, Vm.4S
                const uint32_t op[4] = { D[2], D[3], N[0], N[1] };
                uint32_t res[4]{};
                for (int e = 0; e < 4; ++e) res[e] = D[e] ^ op[e] ^ M[e];
                storeW4(rd, res);
            } else if (opcode == 4U || opcode == 5U) { // SHA256H (4), SHA256H2 (5)
                const bool isH2 = (opcode == 5U);
                uint32_t X[4] = { isH2 ? N[0] : D[0], isH2 ? N[1] : D[1], isH2 ? N[2] : D[2], isH2 ? N[3] : D[3] };
                uint32_t Y[4] = { isH2 ? D[0] : N[0], isH2 ? D[1] : N[1], isH2 ? D[2] : N[2], isH2 ? D[3] : N[3] };
                for (int e = 0; e < 4; ++e) {
                    const uint32_t ch = ((Y[1] ^ Y[2]) & Y[0]) ^ Y[2];
                    const uint32_t maj = (X[0] & X[1]) | ((X[0] | X[1]) & X[2]);
                    const uint32_t S1 = rotr32(Y[0], 6U) ^ rotr32(Y[0], 11U) ^ rotr32(Y[0], 25U);
                    const uint32_t S0 = rotr32(X[0], 2U) ^ rotr32(X[0], 13U) ^ rotr32(X[0], 22U);
                    const uint32_t t1 = Y[3] + S1 + ch + M[e];
                    const uint32_t t2 = t1 + S0 + maj;
                    Y[3] = Y[2];
                    Y[2] = Y[1];
                    Y[1] = Y[0];
                    Y[0] = X[3] + t1;
                    X[3] = X[2];
                    X[2] = X[1];
                    X[1] = X[0];
                    X[0] = t2;
                }
                storeW4(rd, isH2 ? Y : X);
            } else { // opcode == 6U: SHA256SU1 Vd.4S, Vn.4S, Vm.4S
                auto sigma1 = [](uint32_t x) -> uint32_t {
                    return rotr32(x, 17U) ^ rotr32(x, 19U) ^ (x >> 10U);
                };
                uint32_t res[4]{};
                res[0] = D[0] + N[1] + sigma1(M[2]);
                res[1] = D[1] + N[2] + sigma1(M[3]);
                res[2] = D[2] + N[3] + sigma1(res[0]);
                res[3] = D[3] + M[0] + sigma1(res[1]);
                storeW4(rd, res);
            }
            cpu.pc = nextPc;
            return true;
        }
    }

    // Never silently skip unknown instructions as NOP! Record exact PC + opcode and halt cleanly.
    char buf[160];
    std::snprintf(buf, sizeof(buf),
                  "Unhandled ARM64 opcode 0x%08x at PC=0x%016llx",
                  insn, static_cast<unsigned long long>(cpu.pc));
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        unhandledOpcode_ = insn;
        unhandledOpcodePc_ = cpu.pc;
        haltReason_ = buf;
        lastError_ = buf;
    }
    DualLogger::instance().log(LogStream::UartKernel, std::string("[CPU0 HALT] ") + buf);
    outFatalStop = true;
    return false;
}

} // namespace iosvm
