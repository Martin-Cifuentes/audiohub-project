import { createPublicKey, randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const pemPath = path.resolve(
  __dirname,
  '../../user-app/src-tauri/keys/ed25519_public.pem'
);
const outPath = path.resolve(
  __dirname,
  '../../shared-license-cpp/include/AudioHubPublicKey.h'
);

const pem = readFileSync(pemPath, 'utf8');
const keyObj = createPublicKey(pem);
const der = keyObj.export({ type: 'spki', format: 'der' });

// Un SPKI Ed25519 DER siempre termina con los 32 bytes crudos de la clave pública
const raw32 = der.subarray(der.length - 32);
if (raw32.length !== 32) {
  throw new Error('No se pudieron extraer los 32 bytes crudos de la clave Ed25519.');
}

const mask = randomBytes(1)[0] || 0x5a;
const obfuscated = Array.from(raw32, (b) => `0x${(b ^ mask).toString(16).padStart(2, '0')}`);

const lines: string[] = [];
for (let i = 0; i < obfuscated.length; i += 8) {
  lines.push('    ' + obfuscated.slice(i, i + 8).join(', ') + (i + 8 < 32 ? ',' : ''));
}

const header = `#pragma once

#include <array>
#include <cstdint>

namespace audiohub {

inline constexpr uint8_t kEd25519XorMask = 0x${mask.toString(16).padStart(2, '0')}u;

inline constexpr std::array<uint8_t, 32> kObfuscatedEd25519PublicKey = {
${lines.join('\n')}
};

} // namespace audiohub
`;

mkdirSync(path.dirname(outPath), { recursive: true });
writeFileSync(outPath, header, 'utf8');
console.log(`Header generado en: ${outPath}`);
