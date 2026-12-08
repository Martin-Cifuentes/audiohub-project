import 'dotenv/config';
import { buildApp } from './app.js';
import { loadEnv } from './config/env.js';
import { createPool } from './db/pool.js';

async function start(): Promise<void> {
  const env = loadEnv();
  const pool = createPool(env.DATABASE_URL, env.DATABASE_SSL);

  const app = await buildApp({ env, pool });

  const shutdown = async () => {
    await app.close();
    await pool.end();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  await app.listen({ host: env.HOST, port: env.PORT });
}

start().catch((err) => {
  console.error('Error iniciando el servidor:', err);
  process.exit(1);
});
