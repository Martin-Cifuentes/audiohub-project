# Especificación Técnica — Fase 2: Distribución de Plugins, Cloudflare R2 y Licenciamiento Offline (Windows & macOS)

## 1. Objetivo de esta Fase
Evolucionar el sistema actual (`AudioHub`) —que ya cuenta con autenticación, `machine_id`, control de suscripciones y panel de administración en **Neon + Render + Tauri**— para:
1. Reemplazar la pantalla de "Hola mundo" en `user-app` por un **catálogo filtrable de plugins** con botones de **Agregar / Quitar** y una vista de **Plugins Activos (lista blanca)**.
2. Distribuir binarios de plugins (`.vst3` para Windows; `.vst3` y `.component` para macOS) almacenados en **Cloudflare R2** mediante **Presigned URLs** generadas por el backend en Render.
3. Establecer un **contrato de licencia offline en disco** entre `user-app` (Rust) y los plugins de audio (C++ / JUCE) para validar suscripciones sin internet dentro del DAW y activar **Modo Bypass** automático cuando la suscripción venza.

---

## 2. Arquitectura y Flujo de Datos

```text
[Admin-App] --(Registra metadata y llaves R2)--> [Backend Render] <--> [Neon PostgreSQL]
                                                        │
                                                        │ (Genera Presigned URL 5 min)
                                                        ▼
[User-App (Tauri)] <====(Descarga .zip directa)==== [Cloudflare R2]
        │
        ├── 1. Descomprime .vst3 / .component en carpeta estándar del DAW
        └── 2. Escribe token firmado Ed25519 en archivo local (license.dat)
                                                        │
                                                        ▼ (Solo lectura offline)
                                         [Plugin C++ / JUCE dentro del DAW]
                                         - Verifica firma Ed25519 + machine_id + fecha
                                         - Si expira -> Modo Bypass (audio limpio + overlay)
```

---

## 3. Configuración de Cloudflare R2

### 3.1 Estructura del Bucket Privado
Crear un bucket privado en Cloudflare R2 (ej. `audiohub-plugins`):
- `images/{plugin_slug}.webp` (o `.png`) — Capturas/renders del plugin para el catálogo (pueden servirse por dominio público R2 o Presigned URL).
- `binaries/{plugin_slug}/{version}/windows/{plugin_slug}_win.zip` — Contiene la carpeta completa `{PluginName}.vst3/`.
- `binaries/{plugin_slug}/{version}/macos/{plugin_slug}_mac.zip` — Contiene `{PluginName}.vst3/` y opcionalmente `{PluginName}.component/`.

### 3.2 Variables de Entorno nuevas en Backend (Render)
```env
R2_ACCOUNT_ID=
R2_ACCESS_KEY_ID=
R2_SECRET_ACCESS_KEY=
R2_BUCKET_NAME=audiohub-plugins
R2_PUBLIC_ASSETS_URL=[https://assets.tudominio.com](https://assets.tudominio.com)   # Opcional para imágenes del catálogo
R2_PRESIGNED_TTL_SECONDS=300
```

---

## 4. Cambios en Base de Datos (Neon / PostgreSQL)

Crear una nueva migración SQL con las siguientes tablas:

```sql
CREATE TABLE plugins (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    slug VARCHAR(100) UNIQUE NOT NULL,
    name VARCHAR(150) NOT NULL,
    category VARCHAR(60) NOT NULL,           -- Ej: 'EQ', 'Compressor', 'Saturation', 'Utility', 'Reverb'
    tags TEXT[] DEFAULT '{}',                -- Ej: {'mixing', 'mastering', 'dynamic'}
    description TEXT NOT NULL,
    version VARCHAR(30) NOT NULL,            -- Ej: '1.0.0'
    image_url TEXT NOT NULL,
    r2_key_windows TEXT,                     -- Ej: 'binaries/mi-eq/1.0.0/windows/mi-eq_win.zip'
    r2_key_macos TEXT,                       -- Ej: 'binaries/mi-eq/1.0.0/macos/mi-eq_mac.zip'
    bundle_name_vst3 VARCHAR(150) NOT NULL,  -- Ej: 'MiEQ.vst3' (nombre exacto de carpeta/archivo a instalar y borrar)
    bundle_name_au VARCHAR(150),             -- Ej: 'MiEQ.component' (solo macOS, nullable)
    file_size_win_bytes BIGINT,
    file_size_mac_bytes BIGINT,
    is_published BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Lista blanca persistente de plugins activos por usuario (sincronizable y auditable)
CREATE TABLE user_active_plugins (
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    plugin_id UUID REFERENCES plugins(id) ON DELETE CASCADE,
    installed_version VARCHAR(30) NOT NULL,
    activated_at TIMESTAMPTZ DEFAULT NOW(),
    PRIMARY KEY (user_id, plugin_id)
);
```

---

## 5. Backend API (Render)

Usar el cliente S3 oficial compatible con Cloudflare R2 (`@aws-sdk/client-s3` + `@aws-sdk/s3-request-presigner` en Node.js, o `boto3` en Python).

### 5.1 Endpoints para `user-app` (Requieren JWT válido)
1. **`GET /api/v1/plugins`**
   - **Query params:** `category`, `search`, `tag`.
   - **Respuesta:** Lista de plugins con `is_published = true`, indicando además si cada plugin está en `user_active_plugins` para el usuario autenticado.
2. **`GET /api/v1/plugins/:id/download?os=windows|macos`**
   - **Validaciones obligatorias:**
     - `subscription_status === 'active'` y `subscription_expires_at > NOW()`.
     - `active_session_id` coincide con el token.
     - **Rate limit dedicado:** Máximo 10 solicitudes de descarga por minuto por usuario (evita abuso de botones Agregar/Quitar).
   - **Comportamiento:** Selecciona `r2_key_windows` o `r2_key_macos`, genera una **Presigned URL** válida por 300 segundos (`R2_PRESIGNED_TTL_SECONDS`) y registra el evento en `audit_logs`.
   - **Respuesta:** `{ download_url, version, bundle_name_vst3, bundle_name_au, sha256_checksum? }`.
3. **`POST /api/v1/plugins/:id/activate`**
   - Registra el plugin en `user_active_plugins` tras una instalación exitosa en disco.
4. **`DELETE /api/v1/plugins/:id/activate`**
   - Elimina el plugin de `user_active_plugins` tras desinstalarlo del disco.

### 5.2 Endpoints para `admin-app` (Requieren `role === 'admin'` + 2FA)
- **`POST /api/v1/admin/plugins`** — Crear registro de plugin en Neon.
- **`PATCH /api/v1/admin/plugins/:id`** — Actualizar versión, descripción, estado `is_published` o llaves de R2.
- **`DELETE /api/v1/admin/plugins/:id`** — Despublicar o eliminar plugin del catálogo.

---

## 6. User-App (Tauri: Rust + React/TypeScript)

### 6.1 Rutas Estándar Multiplataforma (CRÍTICO)
La aplicación debe detectar el SO automáticamente sin pedir carpetas al usuario (opcionalmente mostrar la ruta en Configuración).

| Recurso | Windows | macOS |
| :--- | :--- | :--- |
| **Carpeta VST3** | `C:\Program Files\Common Files\VST3\AudioHub\` | `~/Library/Audio/Plug-Ins/VST3/AudioHub/` |
| **Carpeta AU (Logic)** | N/A | `~/Library/Audio/Plug-Ins/Components/` |
| **Archivo de Licencia** | `%LOCALAPPDATA%\AudioHub\license.dat` | `~/Library/Application Support/AudioHub/license.dat` |
| **Caché de `.zip`** | `%LOCALAPPDATA%\AudioHub\cache\` | `~/Library/Application Support/AudioHub/cache/` |

**Notas clave de permisos por SO:**
- **Windows:** El estándar VST3 escanea subcarpetas dentro de `C:\Program Files\Common Files\VST3\`. Configurar el instalador de Tauri (NSIS/WiX) para crear la subcarpeta `AudioHub` con permisos de escritura para el usuario estándar (`Users`), evitando pop-ups de UAC cada vez que se presiona "Agregar" o "Quitar". Si la carpeta no tiene permisos en desarrollo, manejar elevación controlada o mostrar instrucciones claras.
- **macOS:** Instalar en `~/Library/Audio/Plug-Ins/` (nivel usuario) **no requiere contraseña de administrador** y todos los DAW (Ableton, Logic, Reaper, FL Studio) la escanean automáticamente. Si durante pruebas beta los binarios aún no están notarizados por Apple, ejecutar `xattr -dr com.apple.quarantine <ruta_bundle>` tras descomprimir.

### 6.2 Comandos Rust (`src-tauri/src/`)
Crear módulo `plugin_manager.rs` con los siguientes comandos expuestos a React:
1. **`get_system_os() -> String`**: Retorna `"windows"` o `"macos"`.
2. **`scan_local_plugins(plugins: Vec<PluginBundleInfo>) -> Vec<String>`**: Revisa en disco qué `bundle_name_vst3` (y `bundle_name_au` en macOS) existen realmente en las carpetas del DAW. Esta es la fuente de verdad local.
3. **`install_plugin(plugin_id, version, download_url, bundle_name_vst3, bundle_name_au)`**:
   - Verifica primero si `{plugin_id}_{version}.zip` ya existe en la carpeta `cache/` local (TTL de 10 minutos). Si existe, evita volver a descargar de R2.
   - Si no existe, descarga el `.zip` vía streaming con `reqwest` emitiendo eventos de progreso (`plugin-download-progress`) al frontend.
   - Descomprime en un directorio temporal y mueve atómicamente los bundles `.vst3` (y `.component` en macOS) a las carpetas del sistema.
   - Conserva el `.zip` en caché por 10 minutos para absorber clics repetidos de Quitar/Agregar sin golpear el backend.
4. **`remove_plugin(bundle_name_vst3, bundle_name_au)`**:
   - Elimina recursivamente la carpeta `.vst3` (y `.component` en macOS) de las rutas del DAW.
   - **Manejo de archivo bloqueado (Windows):** Si el DAW está abierto usando el plugin, Windows retornará error de acceso/archivo en uso (`os error 5` / `os error 32`). Capturar específicamente ese error y devolver un código estructurado `ERR_PLUGIN_IN_USE` para que la UI avise: *"Cierra tu DAW antes de quitar este plugin"*.
5. **Sincronización de `license.dat`**:
   - Cada vez que `user-app` hace Login o Heartbeat exitoso, debe escribir atómicamente (escribir archivo temporal + renombrar) el archivo `license.dat` en la ruta compartida con formato JSON:
     ```json
     {
       "jwt": "<token_ed25519_firmado_por_render>",
       "last_verified_ts": 1765830000
     }
     ```
   - Si la suscripción expira o el usuario cierra sesión/desvincula el equipo, sobrescribir o eliminar `license.dat` inmediatamente.

### 6.3 Interfaz de Usuario (React)
Reemplazar la pantalla de "Hola mundo" por:
- **Barra superior:** Estado de suscripción (días restantes), buscador de texto en tiempo real y pestañas: **"Todos los Plugins"** / **"Mis Plugins Activos"** (lista blanca).
- **Barra de filtros:** Chips por `category` (Todos, EQ, Compresor, Saturación, etc.) y tags.
- **Tarjetas de Plugin:**
  - Imagen de vista previa (`image_url`).
  - Nombre, versión y categoría.
  - Descripción corta.
  - Botón único de estado:
    - Estado inactivo: **"Agregar"** (al hacer clic -> barra de progreso -> llama a `install_plugin` -> notifica `POST /activate` -> pasa a **"Quitar"**).
    - Estado activo: **"Quitar"** (al hacer clic -> llama a `remove_plugin` -> notifica `DELETE /activate` -> pasa a **"Agregar"**).
    - **Protección anti-spam en UI:** Deshabilitar el botón durante la operación y aplicar un *cooldown* de 3 segundos al finalizar.
    - Si existe una nueva versión en Neon distinta a la instalada localmente, mostrar botón **"Actualizar"**.

---

## 7. Admin-App (Tauri Local)
Agregar una pestaña **"Catálogo de Plugins"** junto a la tabla de usuarios existente:
- Lista de plugins registrados (Nombre, Categoría, Versión, Publicado Sí/No).
- Formulario para crear/editar un plugin especificando: `name`, `slug`, `category`, `description`, `version`, `image_url`, `r2_key_windows`, `r2_key_macos`, `bundle_name_vst3`, `bundle_name_au`.

---

## 8. Módulo Compartido de Licencia para Plugins (C++ / JUCE)

Crear una carpeta independiente `/shared-license-cpp` en el repositorio para incluirla en todos los proyectos de plugins (C++17 / JUCE).

### 8.1 Regla de Paridad de `machine_id` (Rust ↔ C++)
Ambos lenguajes **deben producir exactamente el mismo hash SHA-256 en minúsculas (64 caracteres hex)**:
- **Windows:** Leer `MachineGuid` desde el registro `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Cryptography` -> `.trim().to_lowercase()` -> SHA-256 hex minúsculas.
- **macOS:** Leer `IOPlatformUUID` vía IOKit (`IOPlatformExpertDevice`) -> `.trim().to_lowercase()` -> SHA-256 hex minúsculas.
- *Nota:* Verificar que el crate usado actualmente en `user-app` (Rust) utilice exactamente esta misma fuente y normalización; de lo contrario, alinear ambos antes de compilar los plugins.

### 8.2 Lógica de `LicenseValidator` (C++)
- **Librería criptográfica:** Usar `TweetNaCl` (2 archivos `.c/.h`, sin dependencias externas) o `libsodium` enlazada estáticamente para verificar firmas **Ed25519**.
- **Clave Pública Ofuscada:** Almacenar los 32 bytes de la clave pública Ed25519 en un arreglo XOR-ofuscado en tiempo de compilación (nunca como string plano).
- **Verificación al instanciar el plugin y cada 5 minutos (en hilo secundario `juce::Timer`, nunca bloqueando el hilo de audio):**
  1. Leer `license.dat` desde la ruta compartida (`%LOCALAPPDATA%\AudioHub\license.dat` en Windows; `~/Library/Application Support/AudioHub/license.dat` en macOS).
  2. Parsear el JWT y verificar la firma matemática Ed25519 con la clave pública embebida.
  3. Comprobar `payload.machine_id_hash == current_machine_id_hash`.
  4. Comprobar `now_unix < payload.exp` y protección anti-reloj (`now_unix >= last_verified_ts - 300`).
  5. Actualizar un `std::atomic<bool> isLicensed` (idealmente combinado con un factor numérico validado para dificultar parches triviales de un solo salto condicional).

### 8.3 Comportamiento de Modo Bypass Elegante
- **En `AudioProcessor::processBlock()`:**
  - Si `!licenseValidator.isAuthorized()`: **no procesar el búfer** (retornar inmediatamente dejando pasar el audio de entrada limpio hacia la salida). No mutear ni generar ruido brusco que dañe los oídos ni borrar los parámetros guardados en la sesión del DAW.
- **En `AudioProcessorEditor` (Interfaz del plugin):**
  - Si `!licenseValidator.isAuthorized()`: renderizar un *overlay* semitransparente bloqueando la interacción con los controles con el mensaje: *"Suscripción expirada o licencia no encontrada. Abre AudioHub para activar este plugin."* y un botón **"Reintentar verificación"** que relea `license.dat` al instante sin tener que cerrar el DAW.

---

## 9. Plan de Ejecución Sugerido para Antigravity

Ejecutar en fases secuenciales, validando cada fase antes de pasar a la siguiente:

1. **Fase 2.1 — DB y Cloudflare R2 (Backend):**
   - Ejecutar migración SQL en Neon (`plugins` y `user_active_plugins`).
   - Configurar cliente S3 para Cloudflare R2 en el backend de Render.
   - Implementar endpoints de catálogo, Presigned URLs (con rate limit), activación y CRUD de admin.
2. **Fase 2.2 — Motor de Instalación y Contrato de Licencia en `user-app` (Rust):**
   - Estandarizar escritura atómica de `license.dat` en las rutas multiplataforma y verificar paridad exacta de `machine_id`.
   - Implementar `plugin_manager.rs` (`scan_local_plugins`, `install_plugin` con caché local y streaming, `remove_plugin` con detección de `ERR_PLUGIN_IN_USE`, soporte Windows y macOS).
3. **Fase 2.3 — UI de Catálogo en `user-app` y Gestión en `admin-app` (React):**
   - Construir vista de catálogo con filtros, buscador, pestaña "Mis Plugins Activos", barras de progreso y *cooldown* anti-spam.
   - Agregar pestaña de gestión de plugins en `admin-app`.
4. **Fase 2.4 — SDK C++ `/shared-license-cpp` y Prueba End-to-End:**
   - Implementar `LicenseValidator` en C++ (Ed25519 + `machine_id` + reloj) con test unitario que valide un archivo `license.dat` generado por `user-app`.
   - Probar ciclo completo con un plugin de prueba: subir `.zip` a R2 -> Agregar desde `user-app` -> abrir en DAW -> expirar suscripción desde `admin-app` -> verificar entrada automática en Modo Bypass sin perder parámetros del proyecto.