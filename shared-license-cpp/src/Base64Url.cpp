#include "Base64Url.h"

namespace audiohub {
namespace {

int decodeChar(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return (c - 'a') + 26;
    if (c >= '0' && c <= '9') return (c - '0') + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

} // namespace

bool base64UrlDecode(const std::string& input, std::vector<uint8_t>& out) {
    out.clear();
    out.reserve((input.size() * 3) / 4);

    uint32_t buffer = 0;
    int bits = 0;

    for (unsigned char c : input) {
        if (c == '=') {
            break;
        }
        const int val = decodeChar(c);
        if (val < 0) {
            return false;
        }
        buffer = (buffer << 6) | static_cast<uint32_t>(val);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xFFu));
        }
    }

    return true;
}

} // namespace audiohub
