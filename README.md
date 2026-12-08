# AudioHub Auth & Subscription Core (MVP)

Monorepo del sistema de autenticación, control estricto de dispositivo único (`max_devices = 1`), gestión de suscripciones con protección anti-manipulación de reloj y panel administrativo local.

## Estructura
- `/backend` — Backend API (Node.js + Fastify + TypeScript + PostgreSQL + Ed25519).
- `/user-app` — User Desktop App (Tauri v2 + Rust + React/TypeScript).
- `/admin-app` — Admin Desktop App local (Tauri v2 + Rust + React/TypeScript).

Ver [PLAN_DE_TRABAJO.md](./PLAN_DE_TRABAJO.md) para el detalle de fases, arquitectura y variables de entorno.
