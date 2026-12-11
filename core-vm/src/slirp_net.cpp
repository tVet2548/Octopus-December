#include "slirp_net.h"
#include "dual_logger.h"
#include "vm_config.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>

namespace iosvm {

namespace {

constexpr uint16_t kEtherTypeIpv4 = 0x0800U;
constexpr uint16_t kEtherTypeArp = 0x0806U;

inline uint32_t ipv4Be(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    return htonl((static_cast<uint32_t>(a) << 24) |
                 (static_cast<uint32_t>(b) << 16) |
                 (static_cast<uint32_t>(c) << 8) |
                 static_cast<uint32_t>(d));
}

uint16_t readBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

void writeBe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}

void writeBe32(uint8_t* p, uint32_t vHost) {
    p[0] = static_cast<uint8_t>((vHost >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((vHost >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((vHost >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(vHost & 0xFF);
}

uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

} // namespace

SlirpEngine::~SlirpEngine() {
    reset();
}

void SlirpEngine::setEnabled(bool enabled) {
    std::lock_guard<std::mutex> lock(mutex_);
    enabled_ = enabled;
}

void SlirpEngine::reset() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto& u : udpSessions_) {
        if (u.fd >= 0) close(u.fd);
    }
    for (auto& t : tcpSessions_) {
        if (t.fd >= 0) close(t.fd);
    }
    udpSessions_.clear();
    tcpSessions_.clear();
    rxQueue_.clear();
    txFrames_ = 0;
    rxFrames_ = 0;
    arpReplies_ = 0;
    dhcpLeases_ = 0;
}

uint16_t SlirpEngine::ipChecksum(const uint8_t* data, size_t len) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += readBe16(data + i);
    }
    if (len & 1U) {
        sum += static_cast<uint32_t>(data[len - 1]) << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFU);
}

uint16_t SlirpEngine::l4Checksum(uint32_t srcIpBe,
                                 uint32_t dstIpBe,
                                 uint8_t proto,
                                 const uint8_t* l4,
                                 size_t l4Len) {
    uint32_t sum = 0;
    const uint8_t* s = reinterpret_cast<const uint8_t*>(&srcIpBe);
    const uint8_t* d = reinterpret_cast<const uint8_t*>(&dstIpBe);
    sum += readBe16(s) + readBe16(s + 2);
    sum += readBe16(d) + readBe16(d + 2);
    sum += static_cast<uint32_t>(proto);
    sum += static_cast<uint32_t>(l4Len);

    for (size_t i = 0; i + 1 < l4Len; i += 2) {
        sum += readBe16(l4 + i);
    }
    if (l4Len & 1U) {
        sum += static_cast<uint32_t>(l4[l4Len - 1]) << 8;
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFFU) + (sum >> 16);
    }
    return static_cast<uint16_t>(~sum & 0xFFFFU);
}

void SlirpEngine::enqueueEthernetFrame(std::vector<uint8_t> frame) {
    if (rxQueue_.size() >= 256) {
        rxQueue_.pop_front();
    }
    rxQueue_.push_back(std::move(frame));
    rxFrames_++;
}

void SlirpEngine::enqueueIpPacketToGuest(uint8_t proto,
                                         uint32_t srcIpBe,
                                         uint32_t dstIpBe,
                                         const std::vector<uint8_t>& l4Payload) {
    if (l4Payload.size() > 65515U) {
        return;
    }
    const size_t totalIpLen = 20U + l4Payload.size();
    std::vector<uint8_t> frame(14U + totalIpLen, 0);

    // Ethernet II header
    if (frame.size() < 34U) {
        return;
    }
    std::memcpy(frame.data(), guestMac_.data(), 6);
    std::memcpy(frame.data() + 6, gatewayMac_.data(), 6);
    writeBe16(frame.data() + 12, kEtherTypeIpv4);

    // IPv4 header
    uint8_t* ip = frame.data() + 14;
    ip[0] = 0x45; // IPv4, IHL=5
    ip[1] = 0x00;
    writeBe16(ip + 2, static_cast<uint16_t>(totalIpLen));
    writeBe16(ip + 4, ipIdCounter_++);
    writeBe16(ip + 6, 0x4000); // Don't fragment
    ip[8] = 64; // TTL
    ip[9] = proto;
    std::memcpy(ip + 12, &srcIpBe, 4);
    std::memcpy(ip + 16, &dstIpBe, 4);
    writeBe16(ip + 10, ipChecksum(ip, 20));

    std::memcpy(ip + 20, l4Payload.data(), l4Payload.size());
    enqueueEthernetFrame(std::move(frame));
}

void SlirpEngine::inputGuestFrame(const std::vector<uint8_t>& frame) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!enabled_ || frame.size() < 14) return;

    txFrames_++;
    std::memcpy(guestMac_.data(), frame.data() + 6, 6);
    const uint16_t ethType = readBe16(frame.data() + 12);

    if (ethType == kEtherTypeArp) {
        handleArp(frame);
    } else if (ethType == kEtherTypeIpv4) {
        handleIpv4(frame);
    }
}

void SlirpEngine::handleArp(const std::vector<uint8_t>& frame) {
    if (frame.size() < 42) return;
    const uint8_t* arp = frame.data() + 14;
    const uint16_t op = readBe16(arp + 6);
    if (op != 1) return; // Only reply to ARP request

    uint32_t targetIpBe = 0;
    std::memcpy(&targetIpBe, arp + 24, 4);
    const uint32_t gwIp = ipv4Be(10, 0, 2, 2);
    const uint32_t dnsIp = ipv4Be(10, 0, 2, 3);
    if (targetIpBe != gwIp && targetIpBe != dnsIp) return;

    std::vector<uint8_t> reply(42, 0);
    std::memcpy(reply.data(), frame.data() + 6, 6);
    std::memcpy(reply.data() + 6, gatewayMac_.data(), 6);
    writeBe16(reply.data() + 12, kEtherTypeArp);

    uint8_t* r = reply.data() + 14;
    writeBe16(r + 0, 1);      // Ethernet
    writeBe16(r + 2, 0x0800); // IPv4
    r[4] = 6;
    r[5] = 4;
    writeBe16(r + 6, 2);      // ARP Reply
    std::memcpy(r + 8, gatewayMac_.data(), 6);
    std::memcpy(r + 14, &targetIpBe, 4);
    std::memcpy(r + 18, arp + 8, 6);
    std::memcpy(r + 24, arp + 14, 4);

    arpReplies_++;
    enqueueEthernetFrame(std::move(reply));
}

void SlirpEngine::handleIpv4(const std::vector<uint8_t>& frame) {
    if (frame.size() < 34) return;
    const uint8_t* ip = frame.data() + 14;
    const size_t ihl = static_cast<size_t>(ip[0] & 0x0F) * 4U;
    const uint16_t totalLen = readBe16(ip + 2);
    if (ihl < 20 || 14U + totalLen > frame.size() || totalLen < ihl) return;

    const uint8_t proto = ip[9];
    const uint8_t* payload = ip + ihl;
    const size_t payloadLen = totalLen - ihl;

    if (proto == 1) {
        handleIcmp(ip, ihl, payload, payloadLen);
    } else if (proto == 17) {
        handleUdp(ip, ihl, payload, payloadLen);
    } else if (proto == 6) {
        handleTcp(ip, ihl, payload, payloadLen);
    }
}

void SlirpEngine::handleIcmp(const uint8_t* ipHdr,
                             size_t /*ipHdrLen*/,
                             const uint8_t* payload,
                             size_t payloadLen) {
    if (payloadLen < 8 || payload[0] != 8) return; // ICMP Echo Request
    uint32_t srcIpBe = 0;
    uint32_t dstIpBe = 0;
    std::memcpy(&srcIpBe, ipHdr + 12, 4);
    std::memcpy(&dstIpBe, ipHdr + 16, 4);

    std::vector<uint8_t> reply(payload, payload + payloadLen);
    reply[0] = 0; // Echo Reply
    reply[2] = 0;
    reply[3] = 0;
    writeBe16(reply.data() + 2, ipChecksum(reply.data(), reply.size()));
    enqueueIpPacketToGuest(1, dstIpBe, srcIpBe, reply);
}

void SlirpEngine::handleDhcpDiscoverOrRequest(const uint8_t* udpPayload,
                                              size_t len,
                                              uint16_t /*srcPort*/) {
    if (len < 240) return;
    // BOOTP op = 1 (BOOTREQUEST), magic cookie 99.130.83.99
    if (udpPayload[0] != 1 ||
        udpPayload[236] != 99 || udpPayload[237] != 130 ||
        udpPayload[238] != 83 || udpPayload[239] != 99) {
        return;
    }

    uint8_t msgType = 1; // default DISCOVER -> OFFER (2)
    size_t optPos = 240;
    while (optPos < len) {
        const uint8_t opt = udpPayload[optPos++];
        if (opt == 255) break;
        if (opt == 0) continue;
        if (optPos >= len) break;
        const uint8_t optLen = udpPayload[optPos++];
        if (optPos + optLen > len) break;
        if (opt == 53 && optLen >= 1) {
            msgType = udpPayload[optPos];
        }
        optPos += optLen;
    }

    const uint8_t replyType = (msgType == 3) ? 5 : 2; // DHCPACK or DHCPOFFER
    std::vector<uint8_t> bootp(300, 0);
    bootp[0] = 2; // BOOTREPLY
    bootp[1] = 1; // Ethernet
    bootp[2] = 6;
    std::memcpy(bootp.data() + 4, udpPayload + 4, 4);   // xid
    bootp[16] = 10; bootp[17] = 0; bootp[18] = 2; bootp[19] = 15; // yiaddr 10.0.2.15
    bootp[20] = 10; bootp[21] = 0; bootp[22] = 2; bootp[23] = 2;  // siaddr 10.0.2.2
    std::memcpy(bootp.data() + 28, guestMac_.data(), 6);          // chaddr
    bootp[236] = 99; bootp[237] = 130; bootp[238] = 83; bootp[239] = 99;

    size_t o = 240;
    bootp[o++] = 53; bootp[o++] = 1; bootp[o++] = replyType;
    bootp[o++] = 54; bootp[o++] = 4; bootp[o++] = 10; bootp[o++] = 0; bootp[o++] = 2; bootp[o++] = 2;
    bootp[o++] = 51; bootp[o++] = 4; writeBe32(bootp.data() + o, 86400); o += 4;
    bootp[o++] = 1;  bootp[o++] = 4; bootp[o++] = 255; bootp[o++] = 255; bootp[o++] = 255; bootp[o++] = 0;
    bootp[o++] = 3;  bootp[o++] = 4; bootp[o++] = 10; bootp[o++] = 0; bootp[o++] = 2; bootp[o++] = 2;
    bootp[o++] = 6;  bootp[o++] = 4; bootp[o++] = 10; bootp[o++] = 0; bootp[o++] = 2; bootp[o++] = 3;
    bootp[o++] = 255;
    bootp.resize(o);

    std::vector<uint8_t> udp(8 + bootp.size(), 0);
    writeBe16(udp.data() + 0, 67);
    writeBe16(udp.data() + 2, 68);
    writeBe16(udp.data() + 4, static_cast<uint16_t>(udp.size()));
    std::memcpy(udp.data() + 8, bootp.data(), bootp.size());

    const uint32_t gwIp = ipv4Be(10, 0, 2, 2);
    const uint32_t guestIp = ipv4Be(10, 0, 2, 15);
    writeBe16(udp.data() + 6, l4Checksum(gwIp, guestIp, 17, udp.data(), udp.size()));
    dhcpLeases_++;
    enqueueIpPacketToGuest(17, gwIp, guestIp, udp);
}

void SlirpEngine::handleUdp(const uint8_t* ipHdr,
                            size_t /*ipHdrLen*/,
                            const uint8_t* payload,
                            size_t payloadLen) {
    if (payloadLen < 8) return;
    const uint16_t srcPort = readBe16(payload + 0);
    const uint16_t dstPort = readBe16(payload + 2);
    const uint8_t* udpBody = payload + 8;
    const size_t udpBodyLen = payloadLen - 8;

    if (dstPort == 67) {
        handleDhcpDiscoverOrRequest(udpBody, udpBodyLen, srcPort);
        return;
    }

    uint32_t dstIpBe = 0;
    std::memcpy(&dstIpBe, ipHdr + 16, 4);
    const uint32_t virtualDnsBe = ipv4Be(10, 0, 2, 3);
    const uint32_t realIpBe = (dstIpBe == virtualDnsBe) ? ipv4Be(1, 1, 1, 1) : dstIpBe;

    int sockFd = -1;
    for (const auto& entry : udpSessions_) {
        if (entry.guestPort == srcPort &&
            entry.remoteIpBe == realIpBe &&
            entry.remotePort == dstPort) {
            sockFd = entry.fd;
            break;
        }
    }

    if (sockFd < 0) {
        sockFd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
        if (sockFd < 0) return;
        udpSessions_.push_back(UdpNatEntry{sockFd, srcPort, realIpBe, dstPort, dstIpBe});
    }

    sockaddr_in dstAddr{};
    dstAddr.sin_family = AF_INET;
    dstAddr.sin_port = htons(dstPort);
    dstAddr.sin_addr.s_addr = realIpBe;
    sendto(sockFd, udpBody, udpBodyLen, 0,
           reinterpret_cast<const sockaddr*>(&dstAddr), sizeof(dstAddr));
}

void SlirpEngine::handleTcp(const uint8_t* ipHdr,
                            size_t /*ipHdrLen*/,
                            const uint8_t* payload,
                            size_t payloadLen) {
    if (payloadLen < 20) return;
    const uint16_t srcPort = readBe16(payload + 0);
    const uint16_t dstPort = readBe16(payload + 2);
    const uint32_t seq = readBe32(payload + 4);
    const size_t dataOff = static_cast<size_t>((payload[12] >> 4) & 0x0F) * 4U;
    const uint8_t flags = payload[13];
    if (dataOff < 20 || dataOff > payloadLen) return;

    uint32_t dstIpBe = 0;
    std::memcpy(&dstIpBe, ipHdr + 16, 4);

    TcpNatEntry* session = nullptr;
    for (auto& t : tcpSessions_) {
        if (t.guestPort == srcPort && t.remoteIpBe == dstIpBe && t.remotePort == dstPort) {
            session = &t;
            break;
        }
    }

    if ((flags & 0x02U) && !session) { // SYN
        const int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (fd < 0) return;
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_port = htons(dstPort);
        sa.sin_addr.s_addr = dstIpBe;
        connect(fd, reinterpret_cast<const sockaddr*>(&sa), sizeof(sa));
        tcpSessions_.push_back(TcpNatEntry{
            fd, srcPort, dstIpBe, dstPort, seq + 1, 0x10002000U, false, false});
        return;
    }

    if (!session) return;

    if (flags & 0x05U) { // FIN or RST
        close(session->fd);
        session->fd = -1;
        return;
    }

    const size_t tcpDataLen = payloadLen - dataOff;
    if (tcpDataLen > 0 && session->connected && session->fd >= 0) {
        const ssize_t sent = send(session->fd, payload + dataOff, tcpDataLen, MSG_NOSIGNAL);
        if (sent > 0) {
            session->guestSeq += static_cast<uint32_t>(sent);
            std::vector<uint8_t> ackSeg(20, 0);
            writeBe16(ackSeg.data() + 0, session->remotePort);
            writeBe16(ackSeg.data() + 2, session->guestPort);
            writeBe32(ackSeg.data() + 4, session->hostSeq);
            writeBe32(ackSeg.data() + 8, session->guestSeq);
            ackSeg[12] = 0x50;
            ackSeg[13] = 0x10; // ACK
            writeBe16(ackSeg.data() + 14, 64240);
            const uint32_t guestIp = ipv4Be(10, 0, 2, 15);
            writeBe16(ackSeg.data() + 16,
                      l4Checksum(session->remoteIpBe, guestIp, 6, ackSeg.data(), ackSeg.size()));
            enqueueIpPacketToGuest(6, session->remoteIpBe, guestIp, ackSeg);
        }
    }
}

void SlirpEngine::pollHostSockets() {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!enabled_) return;
    const uint32_t guestIp = ipv4Be(10, 0, 2, 15);

    // 1. Poll UDP NAT sockets
    for (auto& u : udpSessions_) {
        if (u.fd < 0) continue;
        uint8_t buf[1472];
        sockaddr_in from{};
        socklen_t fromLen = sizeof(from);
        const ssize_t n = recvfrom(u.fd, buf, sizeof(buf), 0,
                                   reinterpret_cast<sockaddr*>(&from), &fromLen);
        if (n > 0) {
            std::vector<uint8_t> udp(8 + static_cast<size_t>(n), 0);
            writeBe16(udp.data() + 0, u.remotePort);
            writeBe16(udp.data() + 2, u.guestPort);
            writeBe16(udp.data() + 4, static_cast<uint16_t>(udp.size()));
            std::memcpy(udp.data() + 8, buf, static_cast<size_t>(n));
            writeBe16(udp.data() + 6,
                      l4Checksum(u.queryIpBe, guestIp, 17, udp.data(), udp.size()));
            enqueueIpPacketToGuest(17, u.queryIpBe, guestIp, udp);
        }
    }

    // 2. Poll TCP NAT sockets
    for (auto& t : tcpSessions_) {
        if (t.fd < 0) continue;
        if (!t.connected) {
            pollfd pfd{t.fd, POLLOUT, 0};
            if (poll(&pfd, 1, 0) > 0 && (pfd.revents & POLLOUT)) {
                int soErr = 0;
                socklen_t len = sizeof(soErr);
                getsockopt(t.fd, SOL_SOCKET, SO_ERROR, &soErr, &len);
                if (soErr == 0) {
                    t.connected = true;
                    if (!t.synAckSent) {
                        std::vector<uint8_t> synAck(20, 0);
                        writeBe16(synAck.data() + 0, t.remotePort);
                        writeBe16(synAck.data() + 2, t.guestPort);
                        writeBe32(synAck.data() + 4, t.hostSeq++);
                        writeBe32(synAck.data() + 8, t.guestSeq);
                        synAck[12] = 0x50;
                        synAck[13] = 0x12; // SYN+ACK
                        writeBe16(synAck.data() + 14, 64240);
                        writeBe16(synAck.data() + 16,
                                  l4Checksum(t.remoteIpBe, guestIp, 6, synAck.data(), synAck.size()));
                        t.synAckSent = true;
                        enqueueIpPacketToGuest(6, t.remoteIpBe, guestIp, synAck);
                    }
                }
            }
            continue;
        }

        uint8_t buf[1460];
        const ssize_t n = recv(t.fd, buf, sizeof(buf), 0);
        if (n > 0) {
            std::vector<uint8_t> seg(20 + static_cast<size_t>(n), 0);
            writeBe16(seg.data() + 0, t.remotePort);
            writeBe16(seg.data() + 2, t.guestPort);
            writeBe32(seg.data() + 4, t.hostSeq);
            writeBe32(seg.data() + 8, t.guestSeq);
            seg[12] = 0x50;
            seg[13] = 0x18; // PSH+ACK
            writeBe16(seg.data() + 14, 64240);
            std::memcpy(seg.data() + 20, buf, static_cast<size_t>(n));
            t.hostSeq += static_cast<uint32_t>(n);
            writeBe16(seg.data() + 16,
                      l4Checksum(t.remoteIpBe, guestIp, 6, seg.data(), seg.size()));
            enqueueIpPacketToGuest(6, t.remoteIpBe, guestIp, seg);
        }
    }

    tcpSessions_.erase(
        std::remove_if(tcpSessions_.begin(), tcpSessions_.end(),
                       [](const TcpNatEntry& e) { return e.fd < 0; }),
        tcpSessions_.end());
}

bool SlirpEngine::popRxFrame(std::vector<uint8_t>& outFrame) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (rxQueue_.empty()) return false;
    outFrame = std::move(rxQueue_.front());
    rxQueue_.pop_front();
    return true;
}

bool SlirpEngine::runNatLoopbackProbe(std::string& outSummary) {
    reset();
    setEnabled(true);

    // 1. Send synthetic ARP request: Who has 10.0.2.2? Tell 10.0.2.15
    std::vector<uint8_t> arpReq(42, 0);
    std::memset(arpReq.data(), 0xFF, 6); // broadcast
    std::memcpy(arpReq.data() + 6, guestMac_.data(), 6);
    writeBe16(arpReq.data() + 12, kEtherTypeArp);
    uint8_t* a = arpReq.data() + 14;
    writeBe16(a + 0, 1);
    writeBe16(a + 2, 0x0800);
    a[4] = 6; a[5] = 4;
    writeBe16(a + 6, 1); // Request
    std::memcpy(a + 8, guestMac_.data(), 6);
    const uint32_t guestIp = ipv4Be(10, 0, 2, 15);
    const uint32_t gwIp = ipv4Be(10, 0, 2, 2);
    std::memcpy(a + 14, &guestIp, 4);
    std::memcpy(a + 24, &gwIp, 4);

    inputGuestFrame(arpReq);

    std::vector<uint8_t> rxArp;
    const bool gotArp = popRxFrame(rxArp) && rxArp.size() >= 42 && readBe16(rxArp.data() + 20) == 2;

    // 2. Send synthetic DHCPDISCOVER over UDP 68 -> 67
    std::vector<uint8_t> dhcp(14 + 20 + 8 + 244, 0);
    std::memset(dhcp.data(), 0xFF, 6);
    std::memcpy(dhcp.data() + 6, guestMac_.data(), 6);
    writeBe16(dhcp.data() + 12, kEtherTypeIpv4);
    uint8_t* ip = dhcp.data() + 14;
    ip[0] = 0x45;
    writeBe16(ip + 2, static_cast<uint16_t>(20 + 8 + 244));
    ip[8] = 64; ip[9] = 17;
    std::memset(ip + 16, 0xFF, 4);
    writeBe16(ip + 10, ipChecksum(ip, 20));
    uint8_t* udp = ip + 20;
    writeBe16(udp + 0, 68);
    writeBe16(udp + 2, 67);
    writeBe16(udp + 4, static_cast<uint16_t>(8 + 244));
    uint8_t* bootp = udp + 8;
    bootp[0] = 1; bootp[1] = 1; bootp[2] = 6;
    bootp[236] = 99; bootp[237] = 130; bootp[238] = 83; bootp[239] = 99;
    bootp[240] = 53; bootp[241] = 1; bootp[242] = 1; bootp[243] = 255;

    inputGuestFrame(dhcp);
    std::vector<uint8_t> rxDhcp;
    const bool gotDhcp = popRxFrame(rxDhcp) && rxDhcp.size() > 60;

    const auto st = stats();
    outSummary = "libslirp NAT: ARP=" + std::string(gotArp ? "OK" : "FAIL") +
                 " DHCP=" + std::string(gotDhcp ? "10.0.2.15 OK" : "FAIL") +
                 " TX=" + std::to_string(st.txFrames) +
                 " RX=" + std::to_string(st.rxFrames);
    DualLogger::instance().log(LogStream::UartKernel, "[SLIRP] " + outSummary);
    return gotArp && gotDhcp;
}

SlirpStats SlirpEngine::stats() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return SlirpStats{
        enabled_,
        txFrames_,
        rxFrames_,
        arpReplies_,
        dhcpLeases_,
        udpSessions_.size(),
        tcpSessions_.size(),
        kSlirpGuestIp
    };
}

} // namespace iosvm
