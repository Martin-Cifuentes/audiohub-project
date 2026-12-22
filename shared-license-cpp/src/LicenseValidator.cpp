#include "LicenseValidator.h"
#include "Base64Url.h"
#include "MachineId.h"

#include <cctype>
#include <chrono>
#include <fstream>
#include <sstream>
#include <vector>

#if defined(AUDIOHUB_USE_TWEETNACL)
extern "C" {
  int crypto_sign_open(
      unsigned char* m,
      unsigned long long* mlen,
      const unsigned char* sm,
      unsigned long long smlen,
      const unsigned char* pk
  );
}
#endif

namespace audiohub {
namespace {

uint64_t currentUnixSeconds() {
    const auto now = std::chrono::system_clock::now();
    return static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count()
    );
}

bool extractJsonString(const std::string& json, const std::string& key, std::string& out) {
    const std::string needle = "\"" + key + "\"";
    std::size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (pos >= json.size() || json[pos] != '"') return false;
    ++pos;

    std::string result;
    while (pos < json.size()) {
        const char ch = json[pos++];
        if (ch == '\\' && pos < json.size()) {
            result.push_back(json[pos++]);
        } else if (ch == '"') {
            out = std::move(result);
            return true;
        } else {
            result.push_back(ch);
        }
    }
    return false;
}

bool extractJsonUint64(const std::string& json, const std::string& key, uint64_t& out) {
    const std::string needle = "\"" + key + "\"";
    std::size_t pos = json.find(needle);
    if (pos == std::string::npos) return false;
    pos = json.find(':', pos + needle.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < json.size() && std::isspace(static_cast<unsigned char>(json[pos]))) ++pos;
    if (pos >= json.size() || !std::isdigit(static_cast<unsigned char>(json[pos]))) return false;

    uint64_t value = 0;
    while (pos < json.size() && std::isdigit(static_cast<unsigned char>(json[pos]))) {
        value = value * 10u + static_cast<uint64_t>(json[pos] - '0');
        ++pos;
    }
    out = value;
    return true;
}

} // namespace

LicenseValidator::LicenseValidator(
    const std::array<uint8_t, 32>& obfuscatedPublicKey,
    uint8_t xorMask,
    Ed25519VerifyFn verifyFn
)
    : obfuscatedPublicKey_(obfuscatedPublicKey)
    , xorMask_(xorMask)
    , verifyFn_(std::move(verifyFn)) {}

Ed25519VerifyFn LicenseValidator::defaultTweetNaClVerifier() {
#if defined(AUDIOHUB_USE_TWEETNACL)
    return [](const uint8_t* message,
              std::size_t messageLen,
              const uint8_t signature[64],
              const uint8_t publicKey[32]) -> bool {
        std::vector<uint8_t> signedMsg(64u + messageLen);
        std::copy(signature, signature + 64u, signedMsg.begin());
        std::copy(message, message + messageLen, signedMsg.begin() + 64u);

        std::vector<uint8_t> opened(signedMsg.size());
        unsigned long long openedLen = 0;
        const int rc = crypto_sign_open(
            opened.data(),
            &openedLen,
            signedMsg.data(),
            static_cast<unsigned long long>(signedMsg.size()),
            publicKey
        );
        return rc == 0 && openedLen == messageLen;
    };
#else
    return {};
#endif
}

std::array<uint8_t, 32> LicenseValidator::deobfuscateKey() const noexcept {
    std::array<uint8_t, 32> key{};
    for (std::size_t i = 0; i < 32; ++i) {
        key[i] = static_cast<uint8_t>(obfuscatedPublicKey_[i] ^ xorMask_);
    }
    return key;
}

void LicenseValidator::setAuthorized(bool ok, LicenseStatus status) noexcept {
    authFactor_.store(ok ? kAuthorizedFactor : 0u, std::memory_order_release);
    isLicensed_.store(ok, std::memory_order_release);
    lastStatus_.store(status, std::memory_order_release);
}

LicenseStatus LicenseValidator::validateFromDisk() {
    const std::string path = getSharedLicensePath();
    const std::string machineIdHash = getCurrentMachineIdHash();
    if (path.empty() || machineIdHash.empty()) {
        setAuthorized(false, LicenseStatus::FileNotFound);
        return LicenseStatus::FileNotFound;
    }
    return validateFile(path, machineIdHash, currentUnixSeconds());
}

LicenseStatus LicenseValidator::validateFile(
    const std::string& licensePath,
    const std::string& expectedMachineIdHash,
    uint64_t nowUnixSecs
) {
    std::ifstream file(licensePath);
    if (!file.is_open()) {
        setAuthorized(false, LicenseStatus::FileNotFound);
        return LicenseStatus::FileNotFound;
    }
    std::ostringstream ss;
    ss << file.rdbuf();
    return validateJson(ss.str(), expectedMachineIdHash, nowUnixSecs);
}

LicenseStatus LicenseValidator::validateJson(
    const std::string& licenseDatJson,
    const std::string& expectedMachineIdHash,
    uint64_t nowUnixSecs
) {
    std::string jwt;
    uint64_t lastVerifiedTs = 0;
    if (!extractJsonString(licenseDatJson, "jwt", jwt) ||
        !extractJsonUint64(licenseDatJson, "last_verified_ts", lastVerifiedTs)) {
        setAuthorized(false, LicenseStatus::InvalidFormat);
        return LicenseStatus::InvalidFormat;
    }

    // Separar header.payload.signature
    const std::size_t dot1 = jwt.find('.');
    if (dot1 == std::string::npos) {
        setAuthorized(false, LicenseStatus::InvalidFormat);
        return LicenseStatus::InvalidFormat;
    }
    const std::size_t dot2 = jwt.find('.', dot1 + 1);
    if (dot2 == std::string::npos || jwt.find('.', dot2 + 1) != std::string::npos) {
        setAuthorized(false, LicenseStatus::InvalidFormat);
        return LicenseStatus::InvalidFormat;
    }

    const std::string headerB64 = jwt.substr(0, dot1);
    const std::string payloadB64 = jwt.substr(dot1 + 1, dot2 - dot1 - 1);
    const std::string sigB64 = jwt.substr(dot2 + 1);

    std::vector<uint8_t> headerBytes;
    std::vector<uint8_t> payloadBytes;
    std::vector<uint8_t> sigBytes;
    if (!base64UrlDecode(headerB64, headerBytes) ||
        !base64UrlDecode(payloadB64, payloadBytes) ||
        !base64UrlDecode(sigB64, sigBytes) ||
        sigBytes.size() != 64u) {
        setAuthorized(false, LicenseStatus::InvalidFormat);
        return LicenseStatus::InvalidFormat;
    }

    const std::string headerJson(headerBytes.begin(), headerBytes.end());
    std::string alg;
    if (!extractJsonString(headerJson, "alg", alg) || alg != "EdDSA") {
        setAuthorized(false, LicenseStatus::InvalidSignature);
        return LicenseStatus::InvalidSignature;
    }

    if (!verifyFn_) {
        setAuthorized(false, LicenseStatus::VerifierMissing);
        return LicenseStatus::VerifierMissing;
    }

    const std::string signingInput = headerB64 + "." + payloadB64;
    const auto publicKey = deobfuscateKey();
    const bool sigOk = verifyFn_(
        reinterpret_cast<const uint8_t*>(signingInput.data()),
        signingInput.size(),
        sigBytes.data(),
        publicKey.data()
    );
    if (!sigOk) {
        setAuthorized(false, LicenseStatus::InvalidSignature);
        return LicenseStatus::InvalidSignature;
    }

    const std::string payloadJson(payloadBytes.begin(), payloadBytes.end());
    std::string tokenMid;
    uint64_t expUnix = 0;
    // Alineado con backend/src/security/jwt.ts: el claim del hash de dispositivo es "mid"
    if (!extractJsonString(payloadJson, "mid", tokenMid) ||
        !extractJsonUint64(payloadJson, "exp", expUnix)) {
        setAuthorized(false, LicenseStatus::InvalidFormat);
        return LicenseStatus::InvalidFormat;
    }

    if (tokenMid != expectedMachineIdHash) {
        setAuthorized(false, LicenseStatus::MachineMismatch);
        return LicenseStatus::MachineMismatch;
    }

    if (nowUnixSecs >= expUnix) {
        setAuthorized(false, LicenseStatus::Expired);
        return LicenseStatus::Expired;
    }

    if (lastVerifiedTs > kClockDriftToleranceSecs &&
        nowUnixSecs < (lastVerifiedTs - kClockDriftToleranceSecs)) {
        setAuthorized(false, LicenseStatus::ClockTampered);
        return LicenseStatus::ClockTampered;
    }

    setAuthorized(true, LicenseStatus::Ok);
    return LicenseStatus::Ok;
}

} // namespace audiohub
