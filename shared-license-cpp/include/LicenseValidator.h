#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>

namespace audiohub {

enum class LicenseStatus {
    Ok,
    FileNotFound,
    InvalidFormat,
    InvalidSignature,
    MachineMismatch,
    Expired,
    ClockTampered,
    VerifierMissing
};

// Firma esperada:
// verify(message, messageLen, signature64, publicKey32) -> true si la firma Ed25519 es válida.
using Ed25519VerifyFn = std::function<bool(
    const uint8_t* message,
    std::size_t messageLen,
    const uint8_t signature[64],
    const uint8_t publicKey[32]
)>;

class LicenseValidator {
public:
    static constexpr uint64_t kClockDriftToleranceSecs = 300; // 5 minutos (§8.2)
    static constexpr uint64_t kAuthorizedFactor = 0xA57C'4E91'3B2D'6F05ULL;

    LicenseValidator(
        const std::array<uint8_t, 32>& obfuscatedPublicKey,
        uint8_t xorMask,
        Ed25519VerifyFn verifyFn = defaultTweetNaClVerifier()
    );

    // Lee license.dat desde la ruta estándar compartida y actualiza el estado atómico.
    LicenseStatus validateFromDisk();

    // Valida un archivo específico (útil para tests unitarios e integración).
    LicenseStatus validateFile(
        const std::string& licensePath,
        const std::string& expectedMachineIdHash,
        uint64_t nowUnixSecs
    );

    // Valida un contenido JSON de license.dat directamente en memoria.
    LicenseStatus validateJson(
        const std::string& licenseDatJson,
        const std::string& expectedMachineIdHash,
        uint64_t nowUnixSecs
    );

    // Lock-free: seguro para llamar desde AudioProcessor::processBlock().
    bool isAuthorized() const noexcept {
        return isLicensed_.load(std::memory_order_acquire) &&
               (authFactor_.load(std::memory_order_acquire) == kAuthorizedFactor);
    }

    LicenseStatus lastStatus() const noexcept {
        return lastStatus_.load(std::memory_order_acquire);
    }

    static Ed25519VerifyFn defaultTweetNaClVerifier();

private:
    void setAuthorized(bool ok, LicenseStatus status) noexcept;
    std::array<uint8_t, 32> deobfuscateKey() const noexcept;

    std::array<uint8_t, 32> obfuscatedPublicKey_;
    uint8_t xorMask_;
    Ed25519VerifyFn verifyFn_;

    std::atomic<bool> isLicensed_{ false };
    std::atomic<uint64_t> authFactor_{ 0 };
    std::atomic<LicenseStatus> lastStatus_{ LicenseStatus::FileNotFound };
};

} // namespace audiohub
