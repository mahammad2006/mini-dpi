#include <iostream>
#include <cstring>
#include <string>
#include "windivert.h"

// Paketin içində konkret domen adının olub-olmadığını axtarır
bool containsDomain(const UINT8* payload, UINT len, const std::string& domain) {
    if (len < domain.size()) return false;
    for (UINT i = 0; i <= len - domain.size(); ++i) {
        if (std::memcmp(payload + i, domain.c_str(), domain.size()) == 0) {
            return true;
        }
    }
    return false;
}

int main() {
    std::string blockedDomain = "wikipedia.org";
    const char* filter = "outbound and ip and tcp and (tcp.DstPort == 80 or tcp.DstPort == 443)";

    // Prioritet -100: mini_dpi.exe-dən SONRA işləsin (provayder kimi)
    HANDLE handle = WinDivertOpen(filter, WINDIVERT_LAYER_NETWORK, -100, 0);
    if (handle == INVALID_HANDLE_VALUE) {
        std::cerr << "Xeta: WinDivert acilmadi! Kodu: " << GetLastError() << std::endl;
        return 1;
    }

    std::cout << "=== LOKAL DPI SIMULYATORU ===" << std::endl;
    std::cout << "Bloklanan domen: " << blockedDomain << std::endl;

    static UINT8 packet[0xFFFF];
    UINT packetLen;
    WINDIVERT_ADDRESS addr;

    while (true) {
        if (!WinDivertRecv(handle, packet, sizeof(packet), &packetLen, &addr)) {
            continue;
        }

        PVOID payloadPtr = nullptr;
        UINT payloadLen = 0;

        WinDivertHelperParsePacket(
            packet, packetLen,
            nullptr, nullptr, nullptr, nullptr, nullptr,
            nullptr, nullptr, &payloadPtr, &payloadLen, nullptr, nullptr
        );

        UINT8* payload = (UINT8*)payloadPtr;
        bool isHandshakeOrHttp = false;

        if (payload && payloadLen >= 6) {
            if ((payload[0] == 0x16 && payload[1] == 0x03) ||
                std::memcmp(payload, "GET ", 4) == 0 ||
                std::memcmp(payload, "POST ", 5) == 0) {
                isHandshakeOrHttp = true;
            }
        }

        // Əgər paket TLS/HTTP başlığı ilə başlayır VƏ içində qadağan olunmuş domen varsa -> BLOKLA
        if (isHandshakeOrHttp && containsDomain(payload, payloadLen, blockedDomain)) {
            std::cout << "[DPI BLOKLADI!] " << blockedDomain << " paketi dayandirildi!" << std::endl;
            // WinDivertSend ÇAĞIRMIRIQ -> paket məhv edilir (drop)
            continue;
        }

        // Digər paketləri burax
        WinDivertSend(handle, packet, packetLen, nullptr, &addr);
    }

    WinDivertClose(handle);
    return 0;
}
