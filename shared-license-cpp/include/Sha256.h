#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace audiohub {

// Calcula el hash SHA-256 en hexadecimal minúsculas (64 caracteres).
std::string sha256HexLower(const std::string& input);

} // namespace audiohub
