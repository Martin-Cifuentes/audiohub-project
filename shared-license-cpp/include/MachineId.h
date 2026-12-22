#pragma once

#include <string>

namespace audiohub {

// Normaliza (trim + lowercase) idéntico a user-app/src-tauri/src/hardware_id.rs
std::string normalizeMachineUid(const std::string& rawUid);

// Aplica normalizeMachineUid + SHA-256 hex minúsculas (64 caracteres)
std::string hashMachineUid(const std::string& rawUid);

// Lee MachineGuid (Windows) o IOPlatformUUID (macOS) y retorna su hash SHA-256.
// Retorna string vacío si no se pudo obtener.
std::string getCurrentMachineIdHash();

// Retorna la ruta estándar compartida de license.dat según el SO.
std::string getSharedLicensePath();

} // namespace audiohub
