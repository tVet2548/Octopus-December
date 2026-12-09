#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

namespace iosvm {

struct SlirpStats {
    bool enabled = false;
    uint64_t txFrames = 0;
    uint64_t rxFrames = 0;
    uint64_t arpReplies = 0;
    uint64_t dhcpLeases = 0;
    uint64_t udpNatActive = 0;
    uint64_t tcpNatActive = 0;
    std::string assignedGuestIp = "10.0.2.15";
};

class SlirpEngine {
public:
    SlirpEngine() = default;
    ~SlirpEngine();

    SlirpEngine(const SlirpEngine&) = delete;
    SlirpEngine& operator=(const SlirpEngine&) = delete;

    void setEnabled(bool enabled);
    void reset();

    /// Called by guest VirtIO-Net / SLIRP NIC TX path when iOS 11 transmits an Ethernet frame.
    void inputGuestFrame(const std::vector<uint8_t>& frame);

    /// Polls non-blocking Android POSIX UDP/TCP NAT sockets and enqueues guest RX Ethernet frames.
    void pollHostSockets();

    /// Pops next Ethernet frame ready for guest RX DMA.
    bool popRxFrame(std::vector<uint8_t>& outFrame);

    /// Executes an offline/userspace ARP + DHCP + IPv4 NAT self-test returning JSON status.
    bool runNatLoopbackProbe(std::string& outSummary);

    SlirpStats stats() const;

private:
    struct UdpNatEntry {
        int fd = -1;
        uint16_t guestPort = 0;
        uint32_t remoteIpBe = 0;
        uint16_t remotePort = 0;
        uint32_t queryIpBe = 0; // Original destination (e.g. 10.0.2.3 if DNS redirected)
    };

    struct TcpNatEntry {
        int fd = -1;
        uint16_t guestPort = 0;
        uint32_t remoteIpBe = 0;
        uint16_t remotePort = 0;
        uint32_t guestSeq = 0;
        uint32_t hostSeq = 0;
        bool connected = false;
        bool synAckSent = false;
    };

    void handleArp(const std::vector<uint8_t>& frame);
    void handleIpv4(const std::vector<uint8_t>& frame);
    void handleIcmp(const uint8_t* ipHdr, size_t ipHdrLen, const uint8_t* payload, size_t payloadLen);
    void handleUdp(const uint8_t* ipHdr, size_t ipHdrLen, const uint8_t* payload, size_t payloadLen);
    void handleTcp(const uint8_t* ipHdr, size_t ipHdrLen, const uint8_t* payload, size_t payloadLen);
    void handleDhcpDiscoverOrRequest(const uint8_t* udpPayload, size_t len, uint16_t srcPort);

    void enqueueIpPacketToGuest(uint8_t proto,
                                uint32_t srcIpBe,
                                uint32_t dstIpBe,
                                const std::vector<uint8_t>& l4Payload);
    void enqueueEthernetFrame(std::vector<uint8_t> frame);

    static uint16_t ipChecksum(const uint8_t* data, size_t len);
    static uint16_t l4Checksum(uint32_t srcIpBe,
                               uint32_t dstIpBe,
                               uint8_t proto,
                               const uint8_t* l4,
                               size_t l4Len);

    mutable std::mutex mutex_;
    bool enabled_ = true;
    std::array<uint8_t, 6> guestMac_{0x52, 0x54, 0x00, 0x11, 0x41, 0x01};
    std::array<uint8_t, 6> gatewayMac_{0x52, 0x55, 0x0A, 0x00, 0x02, 0x02};

    std::deque<std::vector<uint8_t>> rxQueue_;
    std::vector<UdpNatEntry> udpSessions_;
    std::vector<TcpNatEntry> tcpSessions_;

    uint64_t txFrames_ = 0;
    uint64_t rxFrames_ = 0;
    uint64_t arpReplies_ = 0;
    uint64_t dhcpLeases_ = 0;
    uint16_t ipIdCounter_ = 1;
};

} // namespace iosvm
