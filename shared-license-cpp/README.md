# AudioHub Shared License SDK (C++17 / JUCE)

Módulo compartido para validar `license.dat` de forma 100% offline dentro de plugins `.vst3` / `.component`.

## Generación de la llave pública ofuscada (XOR)
Desde `/backend`:
```powershell
npx tsx scripts/export-cpp-pubkey.ts
```
Esto genera `shared-license-cpp/include/AudioHubPublicKey.h` a partir de `user-app/src-tauri/keys/ed25519_public.pem`.

## Habilitar verificación Ed25519 con TweetNaCl
1. Copia `tweetnacl.c` y `tweetnacl.h` en `shared-license-cpp/third_party/`.
2. Compila con `-DAUDIOHUB_USE_TWEETNACL=ON`.

## Notas de alineación con Backend / Rust
- El claim del hash de dispositivo en el JWT Ed25519 es **`mid`** (no `machine_id_hash`).
- Tanto Rust (`user-app/src-tauri/src/hardware_id.rs`) como C++ (`src/MachineId.cpp`) aplican `trim()` + `lowercase()` + SHA-256 hex en minúsculas (64 caracteres).
- Ver [JuceIntegrationExample.h](include/JuceIntegrationExample.h) para el patrón de **Modo Bypass** en `processBlock()` y overlay en `AudioProcessorEditor`.
