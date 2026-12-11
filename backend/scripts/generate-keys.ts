import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const args = new Set(process.argv.slice(2));
const writePublic = args.has('--write-public');

const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
  publicKeyEncoding: {
    type: 'spki',
    format: 'pem',
  },
  privateKeyEncoding: {
    type: 'pkcs8',
    format: 'pem',
  },
});

const toSingleLineEnv = (pem: string): string =>
  pem.trim().replace(/\r?\n/g, '\\n');

console.log('=== Par de llaves Ed25519 generado ===\n');
console.log('Copia estas líneas en backend/.env (NO subas la llave privada a Git):\n');
console.log(`ED25519_PRIVATE_KEY_PEM="${toSingleLineEnv(privateKey)}"`);
console.log(`ED25519_PUBLIC_KEY_PEM="${toSingleLineEnv(publicKey)}"`);
console.log('');

if (writePublic) {
  const targetPath = path.resolve(
    __dirname,
    '../../user-app/src-tauri/keys/ed25519_public.pem'
  );
  mkdirSync(path.dirname(targetPath), { recursive: true });
  writeFileSync(targetPath, publicKey, { encoding: 'utf8' });
  console.log(`Llave pública escrita en: ${targetPath}`);
} else {
  console.log(
    'Sugerencia: ejecuta con --write-public para guardar la llave pública en user-app/src-tauri/keys/ed25519_public.pem'
  );
}
