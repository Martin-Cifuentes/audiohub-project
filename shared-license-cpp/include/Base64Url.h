#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace audiohub {

bool base64UrlDecode(const std::string& input, std::vector<uint8_t>& out);

} // namespace audiohub
