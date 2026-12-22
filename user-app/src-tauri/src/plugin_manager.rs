use crate::error::CommandError;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::{AppHandle, Emitter};
use zip::ZipArchive;

pub const DOWNLOAD_PROGRESS_EVENT: &str = "plugin-download-progress";
pub const CACHE_TTL_SECS: u64 = 600; // 10 minutos

#[derive(Debug, Clone)]
pub struct PlatformPaths {
    pub vst3_dir: PathBuf,
    pub au_dir: Option<PathBuf>,
    pub license_file: PathBuf,
    pub cache_dir: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SharedLicenseFile {
    pub jwt: String,
    pub last_verified_ts: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PluginBundleInfo {
    pub id: String,
    pub bundle_name_vst3: String,
    pub bundle_name_au: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DownloadProgressEvent {
    pub plugin_id: String,
    pub phase: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub percent: Option<u8>,
}

pub fn get_system_os() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

pub fn resolve_platform_paths() -> Result<PlatformPaths, String> {
    if cfg!(target_os = "windows") {
        let local_app_data = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| "No se pudo resolver %LOCALAPPDATA%.".to_string())?;
        let base = local_app_data.join("AudioHub");
        Ok(PlatformPaths {
            vst3_dir: PathBuf::from(r"C:\Program Files\Common Files\VST3\AudioHub"),
            au_dir: None,
            license_file: base.join("license.dat"),
            cache_dir: base.join("cache"),
        })
    } else if cfg!(target_os = "macos") {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| "No se pudo resolver $HOME.".to_string())?;
        let base = home.join("Library/Application Support/AudioHub");
        Ok(PlatformPaths {
            vst3_dir: home.join("Library/Audio/Plug-Ins/VST3/AudioHub"),
            au_dir: Some(home.join("Library/Audio/Plug-Ins/Components")),
            license_file: base.join("license.dat"),
            cache_dir: base.join("cache"),
        })
    } else {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        let base = home.join(".local/share/AudioHub");
        Ok(PlatformPaths {
            vst3_dir: home.join(".vst3/AudioHub"),
            au_dir: None,
            license_file: base.join("license.dat"),
            cache_dir: base.join("cache"),
        })
    }
}

pub fn write_shared_license_at(
    path: &Path,
    jwt: &str,
    last_verified_ts: u64,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("No se pudo crear directorio para license.dat: {e}"))?;
    }

    let payload = SharedLicenseFile {
        jwt: jwt.to_string(),
        last_verified_ts,
    };
    let json = serde_json::to_vec_pretty(&payload)
        .map_err(|e| format!("Error serializando license.dat: {e}"))?;

    let tmp_path = path.with_extension("dat.tmp");
    {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("Error creando archivo temporal license.dat.tmp: {e}"))?;
        f.write_all(&json)
            .map_err(|e| format!("Error escribiendo license.dat.tmp: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("Error sincronizando license.dat.tmp: {e}"))?;
    }

    if path.exists() {
        let _ = fs::remove_file(path);
    }
    fs::rename(&tmp_path, path)
        .map_err(|e| format!("Error reemplazando license.dat atómicamente: {e}"))?;

    Ok(())
}

pub fn write_shared_license(jwt: &str, last_verified_ts: u64) -> Result<(), String> {
    let paths = resolve_platform_paths()?;
    write_shared_license_at(&paths.license_file, jwt, last_verified_ts)
}

pub fn remove_shared_license() {
    if let Ok(paths) = resolve_platform_paths() {
        let _ = fs::remove_file(&paths.license_file);
        let _ = fs::remove_file(paths.license_file.with_extension("dat.tmp"));
    }
}

fn validate_bundle_name(name: &str) -> Result<&str, CommandError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
    {
        return Err(CommandError::new(
            "INVALID_BUNDLE_NAME",
            format!("Nombre de bundle inválido: {name}"),
        ));
    }
    Ok(trimmed)
}

pub fn scan_local_plugins_in(paths: &PlatformPaths, plugins: &[PluginBundleInfo]) -> Vec<String> {
    let mut installed = Vec::new();
    for p in plugins {
        let Ok(vst3_name) = validate_bundle_name(&p.bundle_name_vst3) else {
            continue;
        };
        let vst3_exists = paths.vst3_dir.join(vst3_name).exists();
        if !vst3_exists {
            continue;
        }

        if cfg!(target_os = "macos") {
            if let (Some(au_dir), Some(au_name_raw)) = (&paths.au_dir, &p.bundle_name_au) {
                if let Ok(au_name) = validate_bundle_name(au_name_raw) {
                    if !au_dir.join(au_name).exists() {
                        continue;
                    }
                }
            }
        }

        installed.push(p.id.clone());
    }
    installed
}

fn is_cache_fresh(cache_file: &Path, ttl_secs: u64) -> bool {
    let Ok(meta) = fs::metadata(cache_file) else {
        return false;
    };
    if meta.len() == 0 {
        return false;
    }
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .map(|elapsed| elapsed <= Duration::from_secs(ttl_secs))
        .unwrap_or(false)
}

fn verify_file_sha256(path: &Path, expected_hex: &str) -> Result<(), CommandError> {
    let mut file = File::open(path)
        .map_err(|e| CommandError::new("IO_ERROR", format!("No se pudo leer archivo descargado: {e}")))?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher)
        .map_err(|e| CommandError::new("IO_ERROR", format!("Error calculando SHA-256: {e}")))?;
    let actual = hex::encode(hasher.finalize());
    if !actual.eq_ignore_ascii_case(expected_hex.trim()) {
        return Err(CommandError::new(
            "CHECKSUM_MISMATCH",
            "La verificación SHA-256 del paquete descargado falló.",
        ));
    }
    Ok(())
}

fn sanitize_zip_entry_path(dest_root: &Path, entry_name: &str) -> Option<PathBuf> {
    let rel = Path::new(entry_name);
    let mut out = dest_root.to_path_buf();
    for component in rel.components() {
        match component {
            Component::Normal(c) => out.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

fn extract_zip_safe(zip_path: &Path, dest_dir: &Path) -> Result<(), CommandError> {
    let file = File::open(zip_path)
        .map_err(|e| CommandError::new("ZIP_ERROR", format!("No se pudo abrir .zip: {e}")))?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| CommandError::new("ZIP_ERROR", format!("Archivo .zip inválido: {e}")))?;

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| CommandError::new("ZIP_ERROR", format!("Error leyendo entrada zip: {e}")))?;

        let Some(out_path) = sanitize_zip_entry_path(dest_dir, entry.name()) else {
            return Err(CommandError::new(
                "ZIP_PATH_TRAVERSAL",
                "El paquete contiene una ruta no permitida.",
            ));
        };

        if entry.is_dir() {
            fs::create_dir_all(&out_path)
                .map_err(|e| CommandError::new("IO_ERROR", format!("Error creando carpeta: {e}")))?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| CommandError::new("IO_ERROR", format!("Error creando carpeta padre: {e}")))?;
            }
            let mut outfile = File::create(&out_path)
                .map_err(|e| CommandError::new("IO_ERROR", format!("Error extrayendo archivo: {e}")))?;
            io::copy(&mut entry, &mut outfile)
                .map_err(|e| CommandError::new("IO_ERROR", format!("Error escribiendo archivo: {e}")))?;
        }
    }
    Ok(())
}

fn find_bundle_dir(root: &Path, target_name: &str) -> Option<PathBuf> {
    let direct = root.join(target_name);
    if direct.exists() {
        return Some(direct);
    }

    let entries = fs::read_dir(root).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().and_then(|n| n.to_str()) == Some(target_name) {
                return Some(path);
            }
            if let Some(found) = find_bundle_dir(&path, target_name) {
                return Some(found);
            }
        }
    }
    None
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let dest_path = dst.join(entry.file_name());
        if file_type.is_dir() {
            copy_dir_recursive(&entry.path(), &dest_path)?;
        } else {
            fs::copy(entry.path(), dest_path)?;
        }
    }
    Ok(())
}

fn map_fs_error(err: io::Error, context: &str) -> CommandError {
    let raw = err.raw_os_error();
    let is_locked_or_denied =
        matches!(raw, Some(5) | Some(32)) || err.kind() == io::ErrorKind::PermissionDenied;

    if cfg!(target_os = "windows") && is_locked_or_denied && context == "remove" {
        return CommandError::new(
            "ERR_PLUGIN_IN_USE",
            "Cierra tu DAW antes de quitar este plugin.",
        );
    }
    if is_locked_or_denied {
        return CommandError::new(
            "ERR_PERMISSION_DENIED",
            "Sin permisos para escribir en la carpeta de plugins del sistema. Verifica los permisos de AudioHub o ejecuta como administrador.",
        );
    }
    CommandError::new("IO_ERROR", format!("Error de archivo ({context}): {err}"))
}

fn install_bundle_dir(src: &Path, dest_parent: &Path, bundle_name: &str) -> Result<PathBuf, CommandError> {
    fs::create_dir_all(dest_parent).map_err(|e| map_fs_error(e, "install"))?;

    let dest = dest_parent.join(bundle_name);
    if dest.exists() {
        remove_path_recursive(&dest).map_err(|e| map_fs_error(e, "remove"))?;
    }

    if fs::rename(src, &dest).is_err() {
        // Fallback cuando temp y carpeta VST3 están en volúmenes distintos
        if src.is_dir() {
            copy_dir_recursive(src, &dest).map_err(|e| map_fs_error(e, "install"))?;
            let _ = fs::remove_dir_all(src);
        } else {
            fs::copy(src, &dest).map_err(|e| map_fs_error(e, "install"))?;
            let _ = fs::remove_file(src);
        }
    }

    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("xattr")
            .args(["-dr", "com.apple.quarantine"])
            .arg(&dest)
            .output();
    }

    Ok(dest)
}

fn remove_path_recursive(path: &Path) -> io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    if path.is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

pub async fn install_plugin(
    app_handle: &AppHandle,
    plugin_id: &str,
    version: &str,
    download_url: &str,
    bundle_name_vst3: &str,
    bundle_name_au: Option<&str>,
    sha256_checksum: Option<&str>,
) -> Result<(), CommandError> {
    let vst3_name = validate_bundle_name(bundle_name_vst3)?;
    let au_name = match bundle_name_au {
        Some(n) if !n.trim().is_empty() => Some(validate_bundle_name(n)?),
        _ => None,
    };

    let paths = resolve_platform_paths().map_err(|e| CommandError::new("PATH_ERROR", e))?;
    fs::create_dir_all(&paths.cache_dir).map_err(|e| map_fs_error(e, "cache"))?;

    let safe_version = version.replace(['/', '\\', ' '], "_");
    let cache_zip = paths
        .cache_dir
        .join(format!("{plugin_id}_{safe_version}.zip"));

    if !is_cache_fresh(&cache_zip, CACHE_TTL_SECS) {
        let _ = app_handle.emit(
            DOWNLOAD_PROGRESS_EVENT,
            DownloadProgressEvent {
                plugin_id: plugin_id.to_string(),
                phase: "downloading".to_string(),
                downloaded_bytes: 0,
                total_bytes: None,
                percent: Some(0),
            },
        );

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(300))
            .build()
            .map_err(|e| CommandError::new("NETWORK_ERROR", format!("Error cliente HTTP: {e}")))?;

        let resp = client
            .get(download_url)
            .send()
            .await
            .map_err(|e| CommandError::new("NETWORK_ERROR", format!("Error descargando plugin: {e}")))?;

        if !resp.status().is_success() {
            return Err(CommandError::new(
                "DOWNLOAD_FAILED",
                format!("No se pudo descargar el plugin (HTTP {}).", resp.status()),
            ));
        }

        let total = resp.content_length();
        let mut downloaded: u64 = 0;
        let mut last_percent: u8 = 0;

        let tmp_zip = cache_zip.with_extension("zip.part");
        let mut file = File::create(&tmp_zip).map_err(|e| map_fs_error(e, "cache"))?;
        let mut stream = resp.bytes_stream();

        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res
                .map_err(|e| CommandError::new("NETWORK_ERROR", format!("Error leyendo descarga: {e}")))?;
            file.write_all(&chunk).map_err(|e| map_fs_error(e, "cache"))?;
            downloaded += chunk.len() as u64;

            if let Some(total_bytes) = total.filter(|&t| t > 0) {
                let pct = ((downloaded.saturating_mul(100)) / total_bytes).min(100) as u8;
                if pct != last_percent {
                    last_percent = pct;
                    let _ = app_handle.emit(
                        DOWNLOAD_PROGRESS_EVENT,
                        DownloadProgressEvent {
                            plugin_id: plugin_id.to_string(),
                            phase: "downloading".to_string(),
                            downloaded_bytes: downloaded,
                            total_bytes: Some(total_bytes),
                            percent: Some(pct),
                        },
                    );
                }
            }
        }
        file.sync_all().map_err(|e| map_fs_error(e, "cache"))?;
        drop(file);

        if let Some(expected_sha) = sha256_checksum {
            if let Err(err) = verify_file_sha256(&tmp_zip, expected_sha) {
                let _ = fs::remove_file(&tmp_zip);
                return Err(err);
            }
        }

        if cache_zip.exists() {
            let _ = fs::remove_file(&cache_zip);
        }
        fs::rename(&tmp_zip, &cache_zip).map_err(|e| map_fs_error(e, "cache"))?;
    }

    let _ = app_handle.emit(
        DOWNLOAD_PROGRESS_EVENT,
        DownloadProgressEvent {
            plugin_id: plugin_id.to_string(),
            phase: "installing".to_string(),
            downloaded_bytes: 0,
            total_bytes: None,
            percent: Some(100),
        },
    );

    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let extract_dir = paths
        .cache_dir
        .join(format!("extract_{plugin_id}_{stamp}"));
    fs::create_dir_all(&extract_dir).map_err(|e| map_fs_error(e, "extract"))?;

    let install_result = (|| -> Result<(), CommandError> {
        extract_zip_safe(&cache_zip, &extract_dir)?;

        let vst3_src = find_bundle_dir(&extract_dir, vst3_name).ok_or_else(|| {
            CommandError::new(
                "BUNDLE_NOT_FOUND",
                format!("No se encontró {vst3_name} dentro del paquete descargado."),
            )
        })?;
        install_bundle_dir(&vst3_src, &paths.vst3_dir, vst3_name)?;

        if cfg!(target_os = "macos") {
            if let (Some(au_dir), Some(au_bundle)) = (&paths.au_dir, au_name) {
                if let Some(au_src) = find_bundle_dir(&extract_dir, au_bundle) {
                    install_bundle_dir(&au_src, au_dir, au_bundle)?;
                }
            }
        }

        Ok(())
    })();

    let _ = fs::remove_dir_all(&extract_dir);
    install_result
}

pub fn remove_plugin_in(
    paths: &PlatformPaths,
    bundle_name_vst3: &str,
    bundle_name_au: Option<&str>,
) -> Result<(), CommandError> {
    let vst3_name = validate_bundle_name(bundle_name_vst3)?;
    let vst3_path = paths.vst3_dir.join(vst3_name);
    remove_path_recursive(&vst3_path).map_err(|e| map_fs_error(e, "remove"))?;

    if cfg!(target_os = "macos") {
        if let (Some(au_dir), Some(au_raw)) = (&paths.au_dir, bundle_name_au) {
            if !au_raw.trim().is_empty() {
                let au_name = validate_bundle_name(au_raw)?;
                remove_path_recursive(&au_dir.join(au_name))
                    .map_err(|e| map_fs_error(e, "remove"))?;
            }
        }
    }

    Ok(())
}

pub fn remove_plugin(
    bundle_name_vst3: &str,
    bundle_name_au: Option<&str>,
) -> Result<(), CommandError> {
    let paths = resolve_platform_paths().map_err(|e| CommandError::new("PATH_ERROR", e))?;
    remove_plugin_in(&paths, bundle_name_vst3, bundle_name_au)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("audiohub_pm_test_{name}_{nanos}"))
    }

    #[test]
    fn writes_and_reads_atomic_shared_license_dat() {
        let dir = temp_dir("license");
        let file = dir.join("license.dat");

        write_shared_license_at(&file, "hdr.pay.sig", 1_765_830_000).expect("write license.dat");
        let raw = fs::read_to_string(&file).expect("read license.dat");
        let parsed: SharedLicenseFile = serde_json::from_str(&raw).expect("parse json");

        assert_eq!(parsed.jwt, "hdr.pay.sig");
        assert_eq!(parsed.last_verified_ts, 1_765_830_000);
        assert!(!file.with_extension("dat.tmp").exists());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn scans_and_removes_local_vst3_bundles() {
        let dir = temp_dir("scan");
        let paths = PlatformPaths {
            vst3_dir: dir.join("VST3"),
            au_dir: None,
            license_file: dir.join("license.dat"),
            cache_dir: dir.join("cache"),
        };

        let bundle = paths.vst3_dir.join("MiEQ.vst3");
        fs::create_dir_all(&bundle).unwrap();

        let catalog = vec![
            PluginBundleInfo {
                id: "p1".to_string(),
                bundle_name_vst3: "MiEQ.vst3".to_string(),
                bundle_name_au: None,
            },
            PluginBundleInfo {
                id: "p2".to_string(),
                bundle_name_vst3: "Otro.vst3".to_string(),
                bundle_name_au: None,
            },
        ];

        assert_eq!(scan_local_plugins_in(&paths, &catalog), vec!["p1".to_string()]);

        remove_plugin_in(&paths, "MiEQ.vst3", None).expect("remove bundle");
        assert!(scan_local_plugins_in(&paths, &catalog).is_empty());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_path_traversal_bundle_names() {
        assert!(validate_bundle_name("../evil.vst3").is_err());
        assert!(validate_bundle_name("sub/MiEQ.vst3").is_err());
        assert!(validate_bundle_name("MiEQ.vst3").is_ok());
    }
}
