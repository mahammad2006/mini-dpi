#include <iostream>
#include <cstring>
#include <cstdint>
#include "windivert.h"

bool isTargetPacket(const UINT8* payload, UINT payloadLen) {
    if (payloadLen < 6) return false;

    // HTTPS: TLS Handshake (0x16) + TLS versiya (0x03)
    if (payload[0] == 0x16 && payload[1] == 0x03) {
        return true;
    }

    // HTTP: GET, POST, HEAD
    if (std::memcmp(payload, "GET ", 4) == 0 ||
        std::memcmp(payload, "POST ", 5) == 0 ||
        std::memcmp(payload, "HEAD ", 5) == 0) {
        return true;
    }

    return false;
}

int main() {
    const char* filter = "outbound and ip and tcp and (tcp.DstPort == 80 or tcp.DstPort == 443)";

    HANDLE handle = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, 100, 0);
    if (handle == INVALID_HANDLE_VALUE) {
        std::cerr << "Xeta: WinDivert acilmadi! Kodu: " << GetLastError() << std::endl;
        return 1;
    }

    std::cout << "Mini-GoodbyeDPI aktivdir! TCP fraqmentasiyasi isleyir... (Ctrl+C ile dayandir)" << std::endl;

    static UINT8 packet[0xFFFF];
    static UINT8 pkt1[0xFFFF];
    static UINT8 pkt2[0xFFFF];
    UINT packetLen;
    WINDIVERT_ADDRESS addr;

    while (true) {
        if (!WinDivertRecv(handle, packet, sizeof(packet), &packetLen, &addr)) {
            continue;
        }

        PWINDIVERT_IPHDR ipHeader = nullptr;
        PWINDIVERT_TCPHDR tcpHeader = nullptr;
        PVOID payloadPtr = nullptr;
        UINT payloadLen = 0;

        WinDivertHelperParsePacket(
            packet, packetLen,
            &ipHeader, nullptr, nullptr, nullptr, nullptr,
            &tcpHeader, nullptr, &payloadPtr, &payloadLen, nullptr, nullptr
        );

        UINT8* payload = (UINT8*)payloadPtr;

        if (ipHeader && tcpHeader && payload && isTargetPacket(payload, payloadLen)) {
            UINT ipOffset  = (UINT)((UINT8*)ipHeader - packet);
            UINT tcpOffset = (UINT)((UINT8*)tcpHeader - packet);
            UINT headerLen = (UINT)(payload - packet);
            UINT splitPos  = 2; // İlk 2 baytı ayırırıq

            // --- 1-Cİ PAKET (Başlıq + ilk 2 bayt) ---
            UINT pkt1Len = headerLen + splitPos;
            std::memcpy(pkt1, packet, pkt1Len);

            PWINDIVERT_IPHDR ip1 = (PWINDIVERT_IPHDR)(pkt1 + ipOffset);
            ip1->Length = WinDivertHelperHtons((UINT16)pkt1Len);
            WinDivertHelperCalcChecksums(pkt1, pkt1Len, &addr, 0);

            // --- 2-Cİ PAKET (Başlıq + qalan baytlar) ---
            UINT part2Len = payloadLen - splitPos;
            UINT pkt2Len  = headerLen + part2Len;

            std::memcpy(pkt2, packet, headerLen);
            std::memcpy(pkt2 + headerLen, payload + splitPos, part2Len);

            PWINDIVERT_IPHDR ip2   = (PWINDIVERT_IPHDR)(pkt2 + ipOffset);
            PWINDIVERT_TCPHDR tcp2 = (PWINDIVERT_TCPHDR)(pkt2 + tcpOffset);

            ip2->Length = WinDivertHelperHtons((UINT16)pkt2Len);
            ip2->Id     = WinDivertHelperHtons(WinDivertHelperNtohs(ip2->Id) + 1);

            UINT32 origSeq = WinDivertHelperNtohl(tcp2->SeqNum);
            tcp2->SeqNum   = WinDivertHelperHtonl(origSeq + splitPos);
            WinDivertHelperCalcChecksums(pkt2, pkt2Len, &addr, 0);

            // Hər iki paketi göndər
            WinDivertSend(handle, pkt1, pkt1Len, nullptr, &addr);
            WinDivertSend(handle, pkt2, pkt2Len, nullptr, &addr);

            UINT8* dstIp = (UINT8*)&ipHeader->DstAddr;
            std::cout << "[FRAQMENTASIYA] "
                      << (int)dstIp[0] << "." << (int)dstIp[1] << "."
                      << (int)dstIp[2] << "." << (int)dstIp[3]
                      << " | " << payloadLen << " bayt -> "
                      << splitPos << " + " << part2Len << " bayt" << std::endl;
        } else {
            WinDivertSend(handle, packet, packetLen, nullptr, &addr);
        }
    }

    WinDivertClose(handle);
    return 0;
}
