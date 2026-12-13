use crate::auth::Claims;
use crate::error::ApiError;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::process::Command;


pub fn validate_domain(domain: &str) -> Result<(), ApiError> {
    let d = domain.trim();
    if d.is_empty() || d.len() > 253 {
        return Err(ApiError::BadRequest("Invalid domain length".to_string()));
    }
    let stripped = d.strip_prefix("*.").unwrap_or(d);
    let valid = stripped
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
    if !valid || stripped.starts_with('.') || stripped.starts_with('-') || stripped.contains("..") {
        return Err(ApiError::BadRequest("Invalid domain format".to_string()));
    }
    Ok(())
}

pub fn validate_ident(ident: &str, label: &str) -> Result<(), ApiError> {
    let s = ident.trim();
    if s.is_empty() || s.len() > 64 {
        return Err(ApiError::BadRequest(format!("Invalid {} length", label)));
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ApiError::BadRequest(format!(
            "Invalid characters in {}",
            label
        )));
    }
    Ok(())
}

pub fn resolve_safe_path(
    home_base: &Path,
    claims: &Claims,
    raw_path: &str,
) -> Result<PathBuf, ApiError> {
    let jail_root = if claims.is_superadmin() {
        PathBuf::from("/")
    } else {
        home_base.join(&claims.sub)
    };

    let default_dir = home_base.join(&claims.sub);
    let target = if raw_path.trim().is_empty() {
        if default_dir.exists() {
            default_dir
        } else {
            home_base.to_path_buf()
        }
    } else if Path::new(raw_path).is_absolute() {
        PathBuf::from(raw_path)
    } else {
        default_dir.join(raw_path)
    };

    let mut normalized = PathBuf::new();
    for comp in target.components() {
        match comp {
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other),
        }
    }

    if !claims.is_superadmin() {
        if !normalized.starts_with(&jail_root) {
            return Err(ApiError::Forbidden(
                "Access outside user home directory is forbidden".to_string(),
            ));
        }
        if normalized.exists() {
            if let Ok(canonical) = fs::canonicalize(&normalized) {
                if !canonical.starts_with(&jail_root) {
                    return Err(ApiError::Forbidden(
                        "Symlink access outside user home directory is forbidden".to_string(),
                    ));
                }
            }
        } else if let Some(parent) = normalized.parent() {
            if parent.exists() {
                if let Ok(canonical) = fs::canonicalize(parent) {
                    if !canonical.starts_with(&jail_root) {
                        return Err(ApiError::Forbidden(
                            "Target path escapes user home directory".to_string(),
                        ));
                    }
                }
            }
        }
    }

    Ok(normalized)
}

pub fn sanitize_filename(raw: &str) -> Result<String, ApiError> {
    let clean = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .trim();
    if clean.is_empty() || clean.contains('/') || clean.contains('\\') || clean == ".." || clean == "." {
        return Err(ApiError::BadRequest("Invalid filename or path traversal detected".to_string()));
    }
    Ok(clean.to_string())
}

pub fn read_hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "kloxo-server".to_string())
}

pub fn read_os_release() -> String {
    if let Ok(content) = fs::read_to_string("/etc/os-release") {
        for line in content.lines() {
            if let Some(pretty) = line.strip_prefix("PRETTY_NAME=") {
                return pretty.trim_matches('"').to_string();
            }
        }
    }
    "Linux (Mfklixo Rust Core)".to_string()
}

pub fn read_uptime_secs() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|v| v as u64)
        .unwrap_or(0)
}

pub fn read_load_average() -> (f64, f64, f64) {
    if let Ok(content) = fs::read_to_string("/proc/loadavg") {
        let parts: Vec<f64> = content
            .split_whitespace()
            .take(3)
            .filter_map(|s| s.parse().ok())
            .collect();
        if parts.len() == 3 {
            return (parts[0], parts[1], parts[2]);
        }
    }
    (0.0, 0.0, 0.0)
}

pub fn read_cpu_cores() -> usize {
    fs::read_to_string("/proc/cpuinfo")
        .map(|c| c.lines().filter(|l| l.starts_with("processor")).count().max(1))
        .unwrap_or(1)
}

pub async fn read_cpu_percent() -> f64 {
    fn sample() -> Option<(u64, u64)> {
        let content = fs::read_to_string("/proc/stat").ok()?;
        let nums: Vec<u64> = content
            .lines()
            .next()?
            .split_whitespace()
            .skip(1)
            .filter_map(|v| v.parse().ok())
            .collect();
        if nums.len() < 4 {
            return None;
        }
        let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
        let total: u64 = nums.iter().sum();
        Some((idle, total))
    }

    let Some((i1, t1)) = sample() else {
        return 0.0;
    };
    tokio::time::sleep(Duration::from_millis(80)).await;
    let Some((i2, t2)) = sample() else {
        return 0.0;
    };
    let dt = t2.saturating_sub(t1);
    let di = i2.saturating_sub(i1);
    if dt == 0 {
        return 0.0;
    }
    (((1.0 - (di as f64 / dt as f64)) * 1000.0).round()) / 10.0
}

pub fn read_memory_stats() -> (u64, u64, u64, f64) {
    let Ok(content) = fs::read_to_string("/proc/meminfo") else {
        return (0, 0, 0, 0.0);
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    let mut free_kb = 0u64;

    for line in content.lines() {
        if let Some(v) = line.strip_prefix("MemTotal:") {
            total_kb = v.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("MemAvailable:") {
            avail_kb = v.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("MemFree:") {
            free_kb = v.split_whitespace().next().and_then(|s| s.parse().ok()).unwrap_or(0);
        }
    }
    let eff_free_kb = if avail_kb > 0 { avail_kb } else { free_kb };
    let total = total_kb * 1024;
    let free = eff_free_kb * 1024;
    let used = total.saturating_sub(free);
    let pct = if total > 0 {
        ((used as f64 / total as f64) * 1000.0).round() / 10.0
    } else {
        0.0
    };
    (total, used, free, pct)
}

pub fn read_root_disk_stats() -> (u64, u64, u64, f64) {
    unsafe {
        let mut stat: libc::statvfs = std::mem::zeroed();
        let c_path = std::ffi::CString::new("/").unwrap();
        if libc::statvfs(c_path.as_ptr(), &mut stat) == 0 {
            let bsize = stat.f_frsize as u64;
            let total = (stat.f_blocks as u64).saturating_mul(bsize);
            let free = (stat.f_bavail as u64).saturating_mul(bsize);
            let used = total.saturating_sub(free);
            let pct = if total > 0 {
                ((used as f64 / total as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
            return (total, used, free, pct);
        }
    }
    (0, 0, 0, 0.0)
}

pub async fn is_service_active(service: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", service])
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn read_json_store<T: for<'de> Deserialize<'de>>(path: &Path, default_val: T) -> T {
    if let Ok(content) = fs::read_to_string(path) {
        if let Ok(parsed) = serde_json::from_str::<T>(&content) {
            return parsed;
        }
    }
    default_val
}

pub fn write_json_store<T: Serialize>(path: &Path, data: &T) -> Result<(), ApiError> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let serialized = serde_json::to_string_pretty(data)
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    fs::write(path, serialized).map_err(|e| ApiError::SystemExec(e.to_string()))
}

pub fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst.join(entry.file_name()))?;
        } else {
            fs::copy(entry.path(), dst.join(entry.file_name()))?;
        }
    }
    Ok(())
}