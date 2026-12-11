import 'dotenv/config';
import { createCipheriv, randomBytes } from 'node:crypto';
import argon2 from 'argon2';
import * as OTPAuth from 'otpauth';
import pg from 'pg';

function parseArg(flag: string): string | undefined {
  const index = process.argv.indexOf(flag);
  if (index !== -1 && index + 1 < process.argv.length) {
    return process.argv[index + 1];
  }
  return undefined;
}

function encryptTotpSecret(secretBase32: string, keyHex: string): string {
  if (!/^[0-9a-fA-F]{64}$/.test(keyHex)) {
    throw new Error(
      'TOTP_ENCRYPTION_KEY debe ser una cadena hexadecimal de 64 caracteres (32 bytes).'
    );
  }
  const key = Buffer.from(keyHex, 'hex');
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([
    cipher.update(secretBase32, 'utf8'),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return `v1:${iv.toString('hex')}:${tag.toString('hex')}:${encrypted.toString('hex')}`;
}

async function createAdmin(): Promise<void> {
  const email = parseArg('--email')?.trim().toLowerCase();
  const password = parseArg('--password');
  const reset = process.argv.includes('--reset');

  if (!email || !password) {
    console.error(
      'Uso: npm run admin:create -- --email admin@audiohub.local --password "TuPasswordSegura123!" [--reset]'
    );
    process.exit(1);
  }

  if (password.length < 12) {
    throw new Error('La contraseña del administrador debe tener al menos 12 caracteres.');
  }

  const databaseUrl = process.env.DATABASE_URL;
  const totpEncKey = process.env.TOTP_ENCRYPTION_KEY;
  const totpIssuer = process.env.TOTP_ISSUER || 'AudioHub Admin';

  if (!databaseUrl) {
    throw new Error('DATABASE_URL no está definida en el entorno.');
  }
  if (!totpEncKey) {
    throw new Error('TOTP_ENCRYPTION_KEY no está definida en el entorno.');
  }

  const passwordHash = await argon2.hash(password, {
    type: argon2.argon2id,
    memoryCost: 65536,
    timeCost: 3,
    parallelism: 4,
  });

  const secret = new OTPAuth.Secret({ size: 20 });
  const totp = new OTPAuth.TOTP({
    issuer: totpIssuer,
    label: email,
    algorithm: 'SHA1',
    digits: 6,
    period: 30,
    secret,
  });

  const totpSecretEnc = encryptTotpSecret(secret.base32, totpEncKey);

  const useSsl = process.env.DATABASE_SSL === 'true';
  const pool = new pg.Pool({
    connectionString: databaseUrl,
    ssl: useSsl ? { rejectUnauthorized: false } : undefined,
  });

  try {
    const query = reset
      ? `
      INSERT INTO users (
        email,
        password_hash,
        role,
        subscription_status,
        totp_secret_enc,
        totp_enabled
      )
      VALUES ($1, $2, 'admin', 'active', $3, TRUE)
      ON CONFLICT (email) DO UPDATE SET
        password_hash = EXCLUDED.password_hash,
        role = 'admin',
        subscription_status = 'active',
        totp_secret_enc = EXCLUDED.totp_secret_enc,
        totp_enabled = TRUE
      RETURNING id, email, role, created_at
      `
      : `
      INSERT INTO users (
        email,
        password_hash,
        role,
        subscription_status,
        totp_secret_enc,
        totp_enabled
      )
      VALUES ($1, $2, 'admin', 'active', $3, TRUE)
      RETURNING id, email, role, created_at
      `;

    const result = await pool.query(query, [email, passwordHash, totpSecretEnc]);

    const admin = result.rows[0];
    console.log('=== Administrador creado correctamente ===');
    console.log(`ID:    ${admin.id}`);
    console.log(`Email: ${admin.email}`);
    console.log(`Role:  ${admin.role}`);
    console.log('\nConfigura tu app 2FA (Google Authenticator / 1Password / Bitwarden):');
    console.log(`Secreto Base32: ${secret.base32}`);
    console.log(`URI otpauth:    ${totp.toString()}`);
  } finally {
    await pool.end();
  }
}

createAdmin().catch((err) => {
  console.error('Error creando administrador:', err);
  process.exit(1);
});
