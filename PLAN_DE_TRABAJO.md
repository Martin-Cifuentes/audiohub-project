# Plan de Trabajo — AudioHub Auth & Subscription Core (MVP)

**Versión:** 1.0.0  
**Referencia:** `requirements.yaml`  
**Objetivo:** Construir un sistema de autenticación segura, control estricto de dispositivo único (`max_devices = 1`), gestión de suscripciones con protección anti-manipulación de reloj (online/offline) y panel administrativo local en escritorio.

---

## 1. Decisiones de Arquitectura y Seguridad

### 1.1 Elección del Stack del Backend: **Node.js (v20+ LTS) + Fastify + TypeScript**
Se selecciona **Node.js + Fastify + TypeScript** sobre Python/FastAPI por las siguientes razones técnicas:
1. **Manejo nativo y limpio de Ed25519:** Node.js soporta `Ed25519` nativamente en `node:crypto` (OpenSSL 3). Combinado con la librería `jose` (cero dependencias, estándar moderno para `EdDSA`), ofrece generación, firma y verificación de JWTs Ed25519 con mínima superficie de ataque.
2. **Cohesión de Monorepo:** El backend y los frontends de ambas apps Tauri comparten TypeScript, convenciones de tipado y contratos de API, reduciendo fricción y errores de serialización.
3. **Control transaccional estricto en PostgreSQL:** Uso directo de `pg` (node-postgres) con consultas parametrizadas, migraciones SQL puras versionadas y bloqueos de fila (`SELECT ... FOR UPDATE`) para garantizar la regla de dispositivo único sin condiciones de carrera (*race conditions*).
4. **Seguridad y rendimiento en Fastify:** Validación estricta de payloads con `zod` + `fastify-type-provider-zod`, rate limiting por IP (`@fastify/rate-limit`), headers de seguridad (`@fastify/helmet`), hashing de contraseñas con `argon2` (Argon2id), 2FA TOTP (RFC 6238) con `otpauth` y tests rápidos de integración vía `vitest` + `fastify.inject()`.

### 1.2 Principios Innegociables de Seguridad
- **Cero lógica de licencias o tiempo en React:** En la **User Desktop App**, React es exclusivamente una capa de presentación. Nunca realiza llamadas HTTP directas al backend, nunca lee `Date.now()` para validar expiración ni decodifica JWTs. Toda la criptografía, almacenamiento seguro, reloj monotónico y comunicación de red vive en **Rust**.
- **Asimetría Ed25519:** La llave privada (`ED25519_PRIVATE_KEY_PEM`) reside exclusivamente en las variables de entorno del Backend. La llave pública (`ED25519_PUBLIC_KEY_PEM`) se embebe en el binario compilado de Rust de la User Desktop App.
- **Anti-Clock Tampering:**
  - *En ejecución (runtime):* Descuento del `ttl_seconds` usando `std::time::Instant` (reloj monotónico del kernel, inmune a cambios de fecha/hora del SO).
  - *En reposo (offline):* Persistencia cifrada autenticada (`ChaCha20-Poly1305` o `AES-256-GCM`) de `last_verified_timestamp` y del último JWT verificado, con clave derivada del `machine_id_hash`. Si `os_utc_time < last_verified_timestamp` al arrancar offline, se bloquea el acceso (`CLOCK_TAMPERED`) hasta reconectar con el servidor y se reporta `CLOCK_TAMPER` al backend.
- **Protección MITM:** HTTPS obligatorio en producción + validación de firma Ed25519 + **Certificate Pinning (SPKI SHA-256)** en el cliente HTTP de Rust (`reqwest` + `rustls`), configurable en tiempo de compilación (y desactivable únicamente en entorno local de desarrollo).
- **Aislamiento del Panel Admin:** Sin despliegue web público. Binario local Tauri con token de sesión mantenido en memoria de Rust, protegido por RBAC (`role === 'admin'`) y 2FA TOTP obligatorio en cada inicio de sesión.

---

## 2. Estructura Exacta del Monorepo

```text
audiohub-project/
├── requirements.yaml
├── PLAN_DE_TRABAJO.md
├── .gitignore
├── README.md
│
├── backend/
│   ├── .env.example
│   ├── package.json
│   ├── tsconfig.json
│   ├── vitest.config.ts
│   ├── migrations/
│   │   └── 001_initial_schema.sql          # ENUMs, users, user_devices, audit_logs, índices y triggers
│   ├── scripts/
│   │   ├── generate-keys.ts                # Generador de par de llaves Ed25519 (privada/pública)
│   │   ├── migrate.ts                      # Ejecutor de migraciones SQL en PostgreSQL
│   │   └── create-admin.ts                 # Bootstrap CLI de admin inicial + generación de secreto TOTP
│   ├── src/
│   │   ├── server.ts                       # Punto de entrada HTTP
│   │   ├── app.ts                          # Construcción de instancia Fastify (plugins, rutas, error handler)
│   │   ├── config/
│   │   │   └── env.ts                      # Validación estricta de variables de entorno con Zod
│   │   ├── db/
│   │   │   └── pool.ts                     # Pool de conexiones PostgreSQL (SSL configurable para Supabase/Neon)
│   │   ├── security/
│   │   │   ├── jwt.ts                      # Firma y verificación Ed25519 + cálculo exp = min(now+7d, sub_exp)
│   │   │   ├── password.ts                 # Hash y verificación con Argon2id
│   │   │   ├── totp.ts                     # Generación, cifrado AES-256-GCM en reposo y verificación TOTP
│   │   │   └── audit.ts                    # Helper transaccional para insertar en audit_logs
│   │   ├── middlewares/
│   │   │   ├── requireAuth.ts              # Valida Bearer JWT Ed25519 y active_session_id en DB
│   │   │   └── requireAdmin.ts             # Valida role === 'admin' y claim mfa === true
│   │   ├── modules/
│   │   │   ├── auth/
│   │   │   │   ├── auth.routes.ts          # /signup, /login, /heartbeat
│   │   │   │   ├── auth.schemas.ts         # Esquemas Zod de entrada/salida
│   │   │   │   └── auth.service.ts         # Lógica de negocio + transacciones single-device
│   │   │   ├── devices/
│   │   │   │   ├── devices.routes.ts       # /api/v1/devices/unlink
│   │   │   │   └── devices.service.ts      # Desvinculación e invalidación de active_session_id
│   │   │   └── admin/
│   │   │       ├── admin.routes.ts         # /admin/login, /admin/users, PATCH subscription, POST revoke-session
│   │   │       ├── admin.schemas.ts        # Esquemas Zod para endpoints de admin
│   │   │       └── admin.service.ts        # Paginación, filtros, actualización de suscripción y revocación
│   │   └── types/
│   │       └── fastify.d.ts                # Augmentation de tipos para request.user / request.admin
│   └── tests/
│       ├── setup.ts                        # Helpers de DB de pruebas y llaves Ed25519 efímeras
│       ├── auth.security.test.ts           # Signup, login, expiración, JWT exp clamping (min 7d / sub)
│       ├── single-device.test.ts           # Límite estricto 1 dispositivo, 403, unlink y race conditions
│       ├── heartbeat-revoke.test.ts        # Heartbeat, renovación de JWT y corte inmediato tras revocación
│       └── admin-rbac-2fa.test.ts          # Bloqueo de usuarios normales, 2FA TOTP obligatorio y audit_logs
│
├── user-app/                               # User Desktop App (Tauri v2 + Rust + React/TS)
│   ├── .env.example
│   ├── package.json
│   ├── tsconfig.json
│   ├── vite.config.ts
│   ├── index.html
│   ├── src/                                # Frontend React (SOLO presentación, cero lógica de licencia/tiempo)
│   │   ├── main.tsx
│   │   ├── App.tsx                         # Enrutador por estado recibido desde Rust (Unauthenticated | Active | Locked)
│   │   ├── types/
│   │   │   └── ipc.ts                      # Contratos de comandos y eventos Tauri
│   │   ├── hooks/
│   │   │   └── useSessionState.ts          # Suscripción a eventos de Rust y llamadas invoke()
│   │   ├── screens/
│   │   │   ├── AuthScreen.tsx              # Login / Signup + Modal de límite de dispositivo alcanzado
│   │   │   ├── MainScreen.tsx              # "Hola mundo" + tiempo restante (desde Rust) + ID recortado + Desvincular
│   │   │   └── LockedScreen.tsx            # Mensaje de suscripción expirada o reloj manipulado + Reintentar
│   │   └── styles/
│   │       └── app.css
│   └── src-tauri/                          # Núcleo de seguridad en Rust
│       ├── Cargo.toml
│       ├── tauri.conf.json
│       ├── build.rs
│       ├── keys/
│       │   └── ed25519_public.pem          # Llave pública embebida en compilación (NO contiene secretos)
│       └── src/
│           ├── main.rs                     # Entrypoint de Tauri
│           ├── lib.rs                      # Registro de estado global, comandos IPC y arranque del watcher
│           ├── config.rs                   # URL de API y huella SHA-256 de Certificate Pinning (compile-time)
│           ├── error.rs                    # Tipos de error serializables hacia la UI
│           ├── hardware_id.rs              # Lectura de machine-uid + SHA-256 (64 hex chars)
│           ├── storage.rs                  # Persistencia local cifrada (JWT + last_verified_timestamp)
│           ├── license_verifier.rs         # Verificación Ed25519, machine_id_hash y marca de agua de reloj
│           ├── api_client.rs               # Cliente reqwest + rustls + Certificate Pinning
│           ├── session_watcher.rs          # Reloj monotónico (std::time::Instant) + tarea heartbeat cada 60s
│           └── commands.rs                 # Comandos Tauri expuestos a React (signup, login, unlink, retry, get_state)
│
└── admin-app/                              # Admin Desktop App local (Tauri v2 + Rust + React/TS)
    ├── .env.example
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts
    ├── index.html
    ├── src/
    │   ├── main.tsx
    │   ├── App.tsx
    │   ├── types/
    │   │   └── admin.ts                    # Tipos de usuarios, filtros y respuestas paginadas
    │   ├── screens/
    │   │   ├── AdminLoginScreen.tsx        # Email + Password + Código 2FA TOTP
    │   │   └── UsersDashboardScreen.tsx    # Buscador, filtro por estado, tabla y acciones rápidas
    │   ├── components/
    │   │   ├── SubscriptionModal.tsx       # Selector de fecha exacta y estado
    │   │   └── StatusBadge.tsx             # Badge visual (Activo / Expirado / Suspendido)
    │   └── styles/
    │       └── admin.css
    └── src-tauri/
        ├── Cargo.toml
        ├── tauri.conf.json
        ├── build.rs
        └── src/
            ├── main.rs
            ├── lib.rs                      # Estado de sesión admin en memoria (token nunca en localStorage)
            ├── config.rs                   # URL de API HTTPS y pinning opcional
            ├── api_client.rs               # Cliente HTTPS reqwest hacia /api/v1/admin/*
            └── commands.rs                 # Comandos IPC: admin_login, admin_logout, list_users, update_subscription, revoke_session
```

---

## 3. Fases de Implementación Incrementales

### Fase 1: Estructura de Monorepo, Migración SQL y Generador de Llaves Ed25519
**Objetivo:** Sentar las bases del repositorio, el esquema PostgreSQL endurecido y la infraestructura criptográfica.

**Entregables concretos:**
1. Inicialización del monorepo con `.gitignore` (excluyendo `.env`, llaves privadas, `node_modules`, `target/`) y esqueletos de `/backend`, `/user-app` y `/admin-app`.
2. **Script SQL de migración (`backend/migrations/001_initial_schema.sql`):**
   - Creación de `pgcrypto` (si aplica) y tipos `ENUM`: `user_role ('user', 'admin')` y `subscription_status ('active', 'expired', 'suspended')`.
   - Tabla `users`: todas las columnas de `requirements.yaml` + columnas de seguridad para 2FA administrativo (`totp_secret_enc TEXT NULL`, `totp_enabled BOOLEAN NOT NULL DEFAULT FALSE`).
   - Tabla `user_devices`: todas las columnas de `requirements.yaml` + índices sobre `(user_id, is_active)` y `(user_id, machine_id_hash)`.
   - Tabla `audit_logs`: trazabilidad inmutable de acciones (`ADMIN_EXTEND_SUB`, `ADMIN_UPDATE_SUB`, `ADMIN_REVOKE_SESSION`, `DEVICE_UNLINK`, `DEVICE_FORCE_UNLINK`, `CLOCK_TAMPER`, `ADMIN_LOGIN_FAILED`).
   - Trigger `set_updated_at` para actualizar `users.updated_at` automáticamente.
3. **Generador de llaves Ed25519 (`backend/scripts/generate-keys.ts`):**
   - Genera un par PKCS#8 (privada) / SPKI (pública) en formato PEM usando `node:crypto`.
   - Imprime la llave privada lista para `.env` del backend (sin escribirla en rutas versionadas) y exporta opcionalmente la llave pública a `user-app/src-tauri/keys/ed25519_public.pem`.
4. **Scripts auxiliares:** `migrate.ts` para aplicar migraciones y `create-admin.ts` para aprovisionar el primer usuario administrador con secreto TOTP cifrado y URI `otpauth://`.

**Criterio de verificación Fase 1:** Migración aplicada limpiamente sobre PostgreSQL, generación exitosa de llaves Ed25519 y verificación de que el esquema cumple 100% con `requirements.yaml`.

---

### Fase 2: Backend API Completo + Tests Automatizados de Seguridad
**Objetivo:** Implementar toda la lógica de negocio, criptografía, RBAC, 2FA y auditoría en `/backend`, verificada por una suite automatizada de seguridad.

**Entregables concretos:**
1. **Seguridad y Middlewares:**
   - Rate limiting estricto en `/api/v1/auth/login` y `/api/v1/admin/login`: **máximo 5 intentos por minuto por IP**.
   - Hashing de contraseñas con **Argon2id** (parámetros recomendados OWASP).
   - Emisión de JWT `EdDSA (Ed25519)` calculando estrictamente:
     `exp = Math.min(now + OFFLINE_GRACE_DAYS * 86400, subscription_expires_at_epoch)`.
   - `requireAuth`: valida firma Ed25519, expiración y comprueba en DB que `users.active_session_id === payload.sid`.
   - `requireAdmin`: exige `role === 'admin'` y `mfa === true`.
2. **Endpoints Públicos y de Usuario:**
   - `POST /api/v1/auth/signup`: crea cuenta con `role='user'` y `subscription_status='expired'` (o trial opcional configurable por env).
   - `POST /api/v1/auth/login`:
     - Valida credenciales, `subscription_status === 'active'` y `subscription_expires_at > NOW()`.
     - Ejecuta transacción con bloqueo de fila (`FOR UPDATE`) sobre `users` para validar `max_devices` (1 por defecto).
     - Si el `machine_id_hash` ya es el dispositivo activo del usuario, renueva `active_session_id` y `last_seen_at`.
     - Si existe otro dispositivo activo y `force_unlink` no está confirmado, retorna `403 Forbidden` con `code: "DEVICE_LIMIT_REACHED"` y datos del dispositivo activo (nombre y `last_seen_at`) para mostrar el modal de desvinculación.
     - Si se envía confirmación explícita (`force_unlink: true`) tras validar credenciales, marca el dispositivo anterior como `is_active = FALSE, unlinked_at = NOW()`, registra `DEVICE_FORCE_UNLINK` en `audit_logs`, vincula el nuevo y emite el JWT.
     - Retorna `{ token, server_time, ttl_seconds, subscription_expires_at, session_id }`.
   - `POST /api/v1/auth/heartbeat` (Bearer JWT):
     - Valida `active_session_id`, dispositivo activo y suscripción vigente (`active` y `> NOW()`).
     - Permite reportar opcionalmente telemetría de `clock_tamper_detected` para registrar `CLOCK_TAMPER` en `audit_logs`.
     - Emite un nuevo JWT refrescado y retorna `{ token, server_time, ttl_seconds, subscription_expires_at }`.
   - `POST /api/v1/devices/unlink` (Bearer JWT):
     - Desvincula el dispositivo actual (`is_active = FALSE, unlinked_at = NOW()`), limpia `users.active_session_id = NULL` y registra `DEVICE_UNLINK` en `audit_logs`.
3. **Endpoints de Administración:**
   - `POST /api/v1/admin/login`: valida email, password, `role === 'admin'` y código TOTP de 6 dígitos (`totp_enabled === true`). Emite JWT admin de corta duración (`mfa: true`).
   - `GET /api/v1/admin/users?search=&status=&page=&limit=`: lista paginada de usuarios con su dispositivo activo actual (si existe).
   - `PATCH /api/v1/admin/users/:id/subscription`: actualiza `subscription_status`, `subscription_expires_at` y/o `max_devices`; registra auditoría (`ADMIN_EXTEND_SUB` / `ADMIN_UPDATE_SUB`). Si el estado pasa a `suspended` o `expired`, invalida `active_session_id`.
   - `POST /api/v1/admin/users/:id/revoke-session`: limpia `active_session_id`, marca dispositivos activos como `is_active = FALSE, unlinked_at = NOW()` y registra `ADMIN_REVOKE_SESSION`.
4. **Suite de Tests Automatizados (`vitest`):**
   - Rechazo de login con suscripción expirada o suspendida.
   - Verificación exacta de `exp = min(now + 7d, subscription_expires_at)` (ej. suscripción con 2 días restantes -> `exp` de 2 días; suscripción con 30 días -> `exp` de 7 días).
   - Enforcement estricto de 1 dispositivo (403 en segundo equipo, éxito tras unlink / force_unlink, y prueba de concurrencia).
   - Revocación de sesión desde admin invalida inmediatamente el siguiente heartbeat (401).
   - RBAC: usuario normal recibe 403 en endpoints `/api/v1/admin/*`; admin sin TOTP válido recibe 401.
   - Rate limiting: 6.º intento de login en < 1 minuto retorna 429.
   - Verificación de inserciones en `audit_logs`.

**Criterio de verificación Fase 2:** Todos los tests automatizados pasan en verde (`npm test`) y el contrato de endpoints coincide con `requirements.yaml`.

---

### Fase 3: User Desktop App en Tauri (Rust Core + React UI)
**Objetivo:** Construir la aplicación de escritorio del usuario con **toda la lógica crítica en Rust** y las 3 pantallas en React culminando en `"Hola mundo"`.

**Entregables concretos:**
1. **Módulos Críticos en Rust (`user-app/src-tauri/src/`):**
   - `hardware_id.rs`: obtiene el identificador único de hardware con `machine-uid` y calcula su hash SHA-256 (64 caracteres hex). Expone una versión recortada segura para mostrar en UI (ej. `a1b2c3d4...9f0e`).
   - `storage.rs`: guarda en el directorio de datos de la app un archivo de estado cifrado y autenticado (`ChaCha20-Poly1305` con clave derivada vía HKDF/SHA-256 desde `machine_id_hash` + salt compilado) conteniendo `jwt` y `last_verified_timestamp`. Si el archivo es corrompido o copiado a otra máquina, falla la autenticación AEAD y exige re-login.
   - `license_verifier.rs`:
     - Embebe `keys/ed25519_public.pem` en compilación (`include_str!`).
     - Verifica criptográficamente la firma Ed25519 del JWT, valida `claims.mid == local_machine_id_hash` y `claims.exp > reference_time`.
     - Verifica la marca de agua de reloj offline: compara `SystemTime::now()` contra `last_verified_timestamp`. Si detecta retroceso del reloj (`os_time < last_verified_timestamp`), retorna `LicenseError::ClockTampered`.
   - `api_client.rs`: cliente HTTP en Rust (`reqwest` + `rustls`), exige HTTPS fuera de modo dev y valida el pin del certificado del servidor (`API_CERT_PIN_SHA256`) si está configurado.
   - `session_watcher.rs`:
     - Mantiene estado protegido en `Arc<RwLock<SessionRuntime>>` con `anchor: std::time::Instant`, `remaining_at_anchor: Duration` y `subscription_expires_at`.
     - Loop de reloj monotónico cada 1s para actualizar/emitir estado a React sin depender del reloj del SO.
     - Loop de **heartbeat cada 60s** hacia `/api/v1/auth/heartbeat`:
       - Online OK: verifica el nuevo JWT con `license_verifier`, reinicia `Instant`, actualiza `last_verified_timestamp` cifrado.
       - Online 401/403: purga almacenamiento local y transiciona a `Locked` (sesión revocada o suscripción expirada).
       - Offline: permite continuar operando mientras el contador monotónico `Instant` sea `> 0` (tope máximo de 7 días o fin de suscripción); al agotarse transiciona a `Locked`.
   - `commands.rs`: comandos IPC `get_initial_state`, `signup`, `login`, `login_force_unlink`, `unlink_and_logout`, `retry_connection`.
2. **Pantallas en React/TypeScript (`user-app/src/screens/`):**
   - **Pantalla 1 — Login / Signup (`AuthScreen.tsx`):** Inputs de email/password, toggle Login/Registro y modal de *"Límite de dispositivo alcanzado"* (muestra el equipo actualmente vinculado y ofrece confirmar desvinculación para ingresar en este equipo).
   - **Pantalla 2 — Main MVP (`MainScreen.tsx`):**
     - Texto principal destacado: **`Hola mundo`**
     - Indicador de tiempo restante de suscripción / sesión (recibido por evento desde Rust).
     - ID de dispositivo actual (recortado, recibido desde Rust).
     - Botón **"Cerrar sesión y desvincular este equipo"** (invoca `unlink_and_logout`).
   - **Pantalla 3 — Locked / Expired (`LockedScreen.tsx`):**
     - Mensaje diferenciado según la causa reportada por Rust (suscripción expirada, sesión revocada o manipulación de reloj detectada).
     - Botón **"Reintentar conexión"** (invoca `retry_connection`).

**Criterio de verificación Fase 3:** `cargo test` en módulos críticos de Rust (verificación Ed25519, detección de clock tampering, cálculo de `Instant`), compilación limpia de Tauri y flujo completo Login -> "Hola mundo" -> Heartbeat -> Desvinculación / Bloqueo verificado contra el backend.

---

### Fase 4: Admin Desktop App Local en Tauri
**Objetivo:** Construir la aplicación de escritorio local exclusiva para el administrador, conectada al Backend API sin despliegue web público.

**Entregables concretos:**
1. **Capa Rust (`admin-app/src-tauri/src/`):**
   - Mantiene el JWT de administrador únicamente en memoria del proceso Rust (`RwLock<Option<String>>`), borrado al cerrar la app o hacer logout.
   - Cliente `reqwest` + `rustls` con HTTPS obligatorio en builds de producción y comandos IPC: `admin_login`, `admin_logout`, `fetch_users`, `update_user_subscription`, `revoke_user_session`.
2. **Pantallas en React/TypeScript (`admin-app/src/screens/`):**
   - **Admin Login (`AdminLoginScreen.tsx`):** Formulario con Email, Password y Código 2FA (TOTP de 6 dígitos).
   - **Users Dashboard (`UsersDashboardScreen.tsx`):**
     - Buscador por correo (con debounce) y filtro por estado (`Todos`, `Activo`, `Expirado`, `Suspendido`).
     - Tabla paginada con columnas: Email, Estado, Fecha de expiración y Dispositivo vinculado (nombre + hash recortado + última conexión).
     - Acciones rápidas por fila:
       - **Activar / Suspender**
       - **+30 días** (calculado sobre `max(now, fecha_actual_expiracion)`)
       - **Selector de fecha exacta** (modal de edición de suscripción y `max_devices`)
       - **Revocar dispositivo / sesión** (con confirmación)

**Criterio de verificación Fase 4:** Login administrativo con TOTP real, gestión de suscripciones reflejada en PostgreSQL y `audit_logs`, y verificación end-to-end donde revocar una sesión desde Admin App bloquea a la User Desktop App en el siguiente heartbeat.

---

## 4. Variables de Entorno Necesarias (`.env.example`)

### 4.1 Backend (`backend/.env.example`)
```dotenv
# Servidor
NODE_ENV=development
HOST=0.0.0.0
PORT=3000
LOG_LEVEL=info

# Base de datos PostgreSQL (Supabase / Neon / Local)
DATABASE_URL=postgresql://postgres:postgres@localhost:5432/audiohub
DATABASE_SSL=false

# Criptografía JWT Ed25519 (generada con scripts/generate-keys.ts)
# Usar \n para saltos de línea en formato PEM de una sola línea
ED25519_PRIVATE_KEY_PEM="-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"
ED25519_PUBLIC_KEY_PEM="-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
JWT_ISSUER=audiohub-auth-core
JWT_AUDIENCE=audiohub-desktop

# Reglas de sesión y suscripción
OFFLINE_GRACE_DAYS=7
ADMIN_TOKEN_TTL_SECONDS=28800
SIGNUP_TRIAL_DAYS=0

# Seguridad 2FA TOTP (clave de 32 bytes en hex para cifrar totp_secret en DB con AES-256-GCM)
TOTP_ENCRYPTION_KEY=0000000000000000000000000000000000000000000000000000000000000000
TOTP_ISSUER=AudioHub Admin

# Rate Limiting
LOGIN_RATE_LIMIT_MAX=5
LOGIN_RATE_LIMIT_WINDOW_MS=60000
```

### 4.2 User Desktop App (`user-app/.env.example`)
> Nota: Las variables usadas por el núcleo de seguridad (`AUDIOHUB_API_URL`, `AUDIOHUB_CERT_PIN_SHA256`, `AUDIOHUB_ALLOW_INSECURE_HTTP`) se leen en tiempo de compilación de Rust (`option_env!` / `build.rs`) para que no puedan ser alteradas fácilmente en tiempo de ejecución mediante archivos `.env` sueltos.

```dotenv
# URL base del Backend API (HTTPS obligatorio en release)
AUDIOHUB_API_URL=https://api.audiohub.example.com

# Certificate Pinning: SHA-256 (Base64 o Hex) de la SPKI del certificado TLS del backend
# Dejar vacío solo en desarrollo local
AUDIOHUB_CERT_PIN_SHA256=

# Solo para desarrollo local (false en producción/release)
AUDIOHUB_ALLOW_INSECURE_HTTP=true

# Margen de tolerancia en segundos ante micro-ajustes NTP al verificar reloj offline (default: 0)
AUDIOHUB_CLOCK_DRIFT_TOLERANCE_SECS=5
```

### 4.3 Admin Desktop App (`admin-app/.env.example`)
```dotenv
# URL base del Backend API en la nube (HTTPS obligatorio en release)
AUDIOHUB_ADMIN_API_URL=https://api.audiohub.example.com

# Certificate Pinning opcional del servidor de API
AUDIOHUB_ADMIN_CERT_PIN_SHA256=

# Solo para desarrollo local (false en producción/release)
AUDIOHUB_ADMIN_ALLOW_INSECURE_HTTP=true
```

---

## 5. Estado y Siguiente Paso
- [ ] Revisión y aprobación de `PLAN_DE_TRABAJO.md` por parte del propietario del proyecto.
- [ ] Inicio de **Fase 1** (una vez aprobado este plan).
