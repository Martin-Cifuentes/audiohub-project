#include "LicenseValidator.h"
#include "MachineId.h"
#include "Sha256.h"

#include <array>
#include <cassert>
#include <iostream>
#include <string>

namespace {

std::string base64UrlEncode(const std::string& input) {
    static constexpr char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    int val = 0;
    int valb = -6;
    for (unsigned char c : input) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            out.push_back(kTable[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) {
        out.push_back(kTable[((val << 8) >> (valb + 8)) & 0x3F]);
    }
    return out;
}

} // namespace

int main() {
    // 1. Paridad de normalización + SHA-256 con Rust (hardware_id.rs)
    const std::string h1 = audiohub::hashMachineUid("  1234ABCD-5678-EF90\r\n");
    const std::string h2 = audiohub::hashMachineUid("1234abcd-5678-ef90");
    assert(h1 == h2);
    assert(h1.size() == 64);

    // Vector conocido SHA-256("abc")
    assert(audiohub::sha256HexLower("abc") ==
           "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    // 2. Preparar clave XOR-ofuscada y verifier determinista de prueba
    constexpr uint8_t kMask = 0x5Au;
    std::array<uint8_t, 32> obfKey{};
    for (size_t i = 0; i < 32; ++i) {
        obfKey[i] = static_cast<uint8_t>((i + 1) ^ kMask);
    }

    bool forceSigValid = true;
    audiohub::LicenseValidator validator(
        obfKey,
        kMask,
        [&](const uint8_t*, std::size_t, const uint8_t[64], const uint8_t pk[32]) {
            assert(pk[0] == 1 && pk[31] == 32); // Comprueba de-ofuscación XOR
            return forceSigValid;
        }
    );

    const std::string mid = audiohub::hashMachineUid("test-machine-guid");
    const uint64_t now = 1'765'830'000ULL;
    const std::string header = base64UrlEncode(R"({"alg":"EdDSA","typ":"JWT"})");
    const std::string payload = base64UrlEncode(
        std::string(R"({"sub":"u1","mid":")") + mid + R"(","exp":1766434800})"
    );
    const std::string dummySig = base64UrlEncode(std::string(64, 'S'));
    const std::string jwt = header + "." + payload + "." + dummySig;
    const std::string licenseJson =
        std::string(R"({"jwt":")") + jwt + R"(","last_verified_ts":1765830000})";

    // Caso OK
    assert(validator.validateJson(licenseJson, mid, now) == audiohub::LicenseStatus::Ok);
    assert(validator.isAuthorized());

    // Caso máquina distinta
    assert(validator.validateJson(licenseJson, std::string(64, '0'), now) ==
           audiohub::LicenseStatus::MachineMismatch);
    assert(!validator.isAuthorized());

    // Caso expirado
    assert(validator.validateJson(licenseJson, mid, 1'766'434'801ULL) ==
           audiohub::LicenseStatus::Expired);
    assert(!validator.isAuthorized());

    // Caso retroceso de reloj (> 300s)
    assert(validator.validateJson(licenseJson, mid, now - 600ULL) ==
           audiohub::LicenseStatus::ClockTampered);
    assert(!validator.isAuthorized());

    // Caso firma inválida
    forceSigValid = false;
    assert(validator.validateJson(licenseJson, mid, now) ==
           audiohub::LicenseStatus::InvalidSignature);
    assert(!validator.isAuthorized());

    std::cout << "[OK] All shared-license-cpp unit tests passed." << std::endl;
    return 0;
}
