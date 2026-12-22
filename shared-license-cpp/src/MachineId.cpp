#include "MachineId.h"
#include "Sha256.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>

#if defined(_WIN32)
  #ifndef NOMINMAX
    #define NOMINMAX
  #endif
  #include <windows.h>
#elif defined(__APPLE__)
  #include <CoreFoundation/CoreFoundation.h>
  #include <IOKit/IOKitLib.h>
#endif

namespace audiohub {

std::string normalizeMachineUid(const std::string& rawUid) {
    auto start = rawUid.begin();
    while (start != rawUid.end() && std::isspace(static_cast<unsigned char>(*start))) {
        ++start;
    }
    auto end = rawUid.end();
    while (end > start && std::isspace(static_cast<unsigned char>(*(end - 1)))) {
        --end;
    }

    std::string out(start, end);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return out;
}

std::string hashMachineUid(const std::string& rawUid) {
    return sha256HexLower(normalizeMachineUid(rawUid));
}

std::string getCurrentMachineIdHash() {
#if defined(_WIN32)
    char buffer[256]{};
    DWORD size = sizeof(buffer);
    const LONG status = RegGetValueA(
        HKEY_LOCAL_MACHINE,
        "SOFTWARE\\Microsoft\\Cryptography",
        "MachineGuid",
        RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
        nullptr,
        buffer,
        &size
    );
    if (status != ERROR_SUCCESS || size == 0) {
        return {};
    }
    return hashMachineUid(std::string(buffer));
#elif defined(__APPLE__)
    io_registry_entry_t platformExpert = IOServiceGetMatchingService(
        kIOMainPortDefault,
        IOServiceMatching("IOPlatformExpertDevice")
    );
    if (!platformExpert) {
        return {};
    }
    CFTypeRef uuidRef = IORegistryEntryCreateCFProperty(
        platformExpert,
        CFSTR(kIOPlatformUUIDKey),
        kCFAllocatorDefault,
        0
    );
    IOObjectRelease(platformExpert);
    if (!uuidRef || CFGetTypeID(uuidRef) != CFStringGetTypeID()) {
        if (uuidRef) CFRelease(uuidRef);
        return {};
    }
    char buffer[256]{};
    const Boolean ok = CFStringGetCString(
        static_cast<CFStringRef>(uuidRef),
        buffer,
        sizeof(buffer),
        kCFStringEncodingUTF8
    );
    CFRelease(uuidRef);
    if (!ok) {
        return {};
    }
    return hashMachineUid(std::string(buffer));
#else
    return {};
#endif
}

std::string getSharedLicensePath() {
#if defined(_WIN32)
    char* localAppData = nullptr;
    size_t len = 0;
    if (_dupenv_s(&localAppData, &len, "LOCALAPPDATA") == 0 && localAppData != nullptr) {
        std::string path(localAppData);
        std::free(localAppData);
        return path + "\\AudioHub\\license.dat";
    }
    return {};
#elif defined(__APPLE__)
    const char* home = std::getenv("HOME");
    if (home && home[0] != '\0') {
        return std::string(home) + "/Library/Application Support/AudioHub/license.dat";
    }
    return {};
#else
    const char* home = std::getenv("HOME");
    if (home && home[0] != '\0') {
        return std::string(home) + "/.local/share/AudioHub/license.dat";
    }
    return {};
#endif
}

} // namespace audiohub
