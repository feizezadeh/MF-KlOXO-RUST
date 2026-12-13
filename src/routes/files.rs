use crate::auth::*;
use crate::config::*;
use crate::error::*;
use crate::sys;
use axum::{
    body::Body,
    extract::{Multipart, Query, State},
    http::{header, HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    time::UNIX_EPOCH,
};
use tokio::process::Command;

// ============================================================================
// 8. COMPLETE FILE MANAGER (`/api/v1/files*` — 12 Operations)
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct FileQuery {
    pub path: Option<String>,
}

/// `GET /api/v1/files`
pub async fn files_list(
    State(state): State<AppState>,
    claims: Claims,
    Query(query): Query<FileQuery>,
) -> ApiResult<Value> {
    let raw_path = query
        .path
        .unwrap_or_else(|| format!("/home/{}", claims.sub));
    let target = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &raw_path)?;
    let _ = fs::create_dir_all(&target);

    let entries = fs::read_dir(&target)
        .map_err(|e| ApiError::NotFound(format!("Cannot read directory: {}", e)))?;

    let mut files = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let meta = entry.metadata().ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mtime = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let perms = meta
            .as_ref()
            .map(|m| format!("{:o}", m.permissions().mode() & 0o777))
            .unwrap_or_else(|| "0755".to_string());

        let modified_str = chrono::DateTime::from_timestamp(mtime as i64, 0)
            .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_default();

        files.push(json!({
            "name": name,
            "path": entry.path().to_string_lossy(),
            "is_dir": is_dir,
            "is_directory": is_dir,
            "size": size,
            "size_bytes": size,
            "mtime": mtime,
            "modified": modified_str,
            "permissions": perms
        }));
    }

    let parent = if !claims.is_superadmin() && target == state.cfg.home_base_dir.join(&claims.sub) {
        None
    } else {
        target.parent().map(|p| p.to_string_lossy().to_string())
    };

    Ok(Json(json!({
        "success": true,
        "path": target.to_string_lossy(),
        "current_path": target.to_string_lossy(),
        "parent_path": parent,
        "files": files,
        "items": files
    })))
}

#[derive(Debug, Deserialize)]
pub struct FileCreatePayload {
    pub path: String,
    pub name: String,
    #[serde(rename = "type")]
    pub item_type: String,
}

/// `POST /api/v1/files/create`
pub async fn files_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<FileCreatePayload>,
) -> ApiResult<Value> {
    let safe_name = sys::sanitize_filename(&payload.name)?;
    let base = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &payload.path)?;
    let full_path = base.join(&safe_name);

    if payload.item_type == "directory" || payload.item_type == "dir" {
        fs::create_dir_all(&full_path).map_err(|e| ApiError::SystemExec(e.to_string()))?;
    } else {
        if let Some(p) = full_path.parent() {
            let _ = fs::create_dir_all(p);
        }
        fs::write(&full_path, b"").map_err(|e| ApiError::SystemExec(e.to_string()))?;
    }

    Ok(Json(json!({
        "success": true,
        "message": "Created successfully",
        "path": full_path.to_string_lossy()
    })))
}

#[derive(Debug, Deserialize)]
pub struct FileContentPayload {
    pub path: String,
}

/// `POST /api/v1/files/content`
pub async fn files_read_content(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<FileContentPayload>,
) -> ApiResult<Value> {
    let target = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &payload.path)?;
    let meta = fs::metadata(&target)
        .map_err(|e| ApiError::NotFound(format!("Cannot read file: {}", e)))?;
    if meta.len() > 5 * 1024 * 1024 {
        return Err(ApiError::BadRequest(
            "File is larger than 5 MB; use Download instead of the text editor".to_string(),
        ));
    }
    let bytes = fs::read(&target)
        .map_err(|e| ApiError::NotFound(format!("Cannot read file: {}", e)))?;
    if bytes.iter().take(8192).any(|&b| b == 0) {
        return Err(ApiError::BadRequest(
            "Binary file cannot be opened in the text editor — use Download instead".to_string(),
        ));
    }
    let content = String::from_utf8_lossy(&bytes).into_owned();

    Ok(Json(json!({
        "success": true,
        "path": target.to_string_lossy(),
        "size": bytes.len(),
        "content": content
    })))
}

#[derive(Debug, Deserialize)]
pub struct FileSavePayload {
    pub path: String,
    pub content: String,
}

/// `POST /api/v1/files/save`
pub async fn files_save(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<FileSavePayload>,
) -> ApiResult<Value> {
    let target = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &payload.path)?;
    fs::write(&target, payload.content.as_bytes())
        .map_err(|e| ApiError::SystemExec(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "message": "File saved successfully",
        "path": target.to_string_lossy()
    })))
}

/// `POST /api/v1/files/upload`
pub async fn files_upload(
    State(state): State<AppState>,
    claims: Claims,
    mut multipart: Multipart,
) -> ApiResult<Value> {
    let mut target_dir = state.cfg.home_base_dir.join(&claims.sub);
    let mut pending_files: Vec<(String, Vec<u8>)> = Vec::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let field_name = field.name().unwrap_or("").to_string();
        if field_name == "path" || field_name == "target_dir" || field_name == "dir" {
            if let Ok(text) = field.text().await {
                if !text.trim().is_empty() {
                    target_dir = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &text)?;
                }
            }
        } else if let Some(fname) = field.file_name().map(|s| s.to_string()) {
            let safe_name = sys::sanitize_filename(&fname)?;
            if let Ok(bytes) = field.bytes().await {
                pending_files.push((safe_name, bytes.to_vec()));
            }
        }
    }

    let mut saved_path = String::new();
    let mut saved_name = String::new();
    let _ = fs::create_dir_all(&target_dir);

    for (safe_name, bytes) in pending_files {
        let dest = target_dir.join(&safe_name);
        fs::write(&dest, &bytes).map_err(|e| ApiError::SystemExec(e.to_string()))?;
        if !claims.is_superadmin() {
            let owner_spec = format!("{}:{}", claims.sub, claims.sub);
            let _ = Command::new("chown")
                .args([owner_spec.as_str(), dest.to_string_lossy().as_ref()])
                .output()
                .await;
        }
        saved_path = dest.to_string_lossy().to_string();
        saved_name = safe_name;
    }

    Ok(Json(json!({
        "success": true,
        "message": format!("File {} uploaded successfully", saved_name),
        "path": saved_path
    })))
}

/// `GET /api/v1/files/download`
pub async fn files_download(
    State(state): State<AppState>,
    claims: Claims,
    Query(query): Query<FileQuery>,
) -> Result<Response, ApiError> {
    let raw = query
        .path
        .ok_or_else(|| ApiError::BadRequest("File path is required".to_string()))?;
    let target = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &raw)?;
    let bytes = fs::read(&target).map_err(|e| ApiError::NotFound(e.to_string()))?;
    let filename = target
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "download.bin".to_string());

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(disp) = HeaderValue::from_str(&format!("attachment; filename=\"{}\"", filename)) {
        headers.insert(header::CONTENT_DISPOSITION, disp);
    }

    Ok((headers, Body::from(bytes)).into_response())
}

#[derive(Debug, Deserialize)]
pub struct FileExtractPayload {
    pub path: String,
    pub destination: Option<String>,
}

/// `POST /api/v1/files/extract`
pub async fn files_extract(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<FileExtractPayload>,
) -> ApiResult<Value> {
    let archive = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &payload.path)?;
    let dest = if let Some(d) = payload.destination {
        sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &d)?
    } else {
        archive.parent().unwrap_or(Path::new("/tmp")).to_path_buf()
    };
    let _ = fs::create_dir_all(&dest);

    let archive_str = archive.to_string_lossy();
    let dest_str = dest.to_string_lossy();
    let output = if archive_str.ends_with(".zip") {
        Command::new("unzip")
            .args(["-o", &archive_str, "-d", &dest_str])
            .output()
            .await
    } else {
        Command::new("tar")
            .args(["-xf", &archive_str, "-C", &dest_str])
            .output()
            .await
    }
    .map_err(|e| ApiError::SystemExec(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "message": "Archive extracted successfully",
        "output": String::from_utf8_lossy(&output.stdout)
    })))
}

#[derive(Debug, Deserialize)]
pub struct FileCompressPayload {
    pub files: Vec<String>,
    pub archive_name: String,
    pub destination: String,
    pub format: Option<String>,
}

/// `POST /api/v1/files/compress`
pub async fn files_compress(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<FileCompressPayload>,
) -> ApiResult<Value> {
    let safe_archive_name = sys::sanitize_filename(&payload.archive_name)?;
    let dest_dir =
        sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &payload.destination)?;
    let _ = fs::create_dir_all(&dest_dir);
    let fmt = payload.format.unwrap_or_else(|| "zip".to_string());
    let archive_path = dest_dir.join(&safe_archive_name);

    let mut safe_files = Vec::new();
    for f in &payload.files {
        let sf = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, f)?;
        safe_files.push(sf.to_string_lossy().to_string());
    }

    if fmt == "zip" {
        let mut cmd = Command::new("zip");
        cmd.arg("-r").arg(archive_path.to_string_lossy().as_ref());
        for f in &safe_files {
            cmd.arg(f);
        }
        let _ = cmd.output().await;
    } else {
        let flag = if fmt == "tar.gz" { "-czf" } else { "-cf" };
        let mut cmd = Command::new("tar");
        cmd.arg(flag).arg(archive_path.to_string_lossy().as_ref());
        for f in &safe_files {
            cmd.arg(f);
        }
        let _ = cmd.output().await;
    }

    Ok(Json(json!({
        "success": true,
        "message": "Archive created successfully",
        "archive_path": archive_path.to_string_lossy()
    })))
}

#[derive(Debug, Deserialize)]
pub struct FileRenamePayload {
    pub path: String,
    pub new_name: String,
}

/// `POST /api/v1/files/rename`
pub async fn files_rename(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<FileRenamePayload>,
) -> ApiResult<Value> {
    let safe_new_name = sys::sanitize_filename(&payload.new_name)?;
    let src = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &payload.path)?;
    let dst = src
        .parent()
        .unwrap_or(Path::new("/home"))
        .join(&safe_new_name);
    fs::rename(&src, &dst).map_err(|e| ApiError::SystemExec(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "message": "Renamed successfully",
        "new_path": dst.to_string_lossy()
    })))
}

#[derive(Debug, Deserialize)]
pub struct FileChmodPayload {
    pub path: String,
    #[serde(alias = "permissions")]
    pub mode: String,
}

/// `POST /api/v1/files/chmod` & `POST /api/v1/files/permissions`
pub async fn files_chmod(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<FileChmodPayload>,
) -> ApiResult<Value> {
    let target = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &payload.path)?;
    let cleaned = payload.mode.trim();
    let mode_num = u32::from_str_radix(cleaned, 8)
        .map_err(|_| ApiError::BadRequest(format!("Invalid octal permission mode: {}", cleaned)))?;
    fs::set_permissions(&target, fs::Permissions::from_mode(mode_num))
        .map_err(|e| ApiError::SystemExec(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Permissions updated to {:04o}", mode_num)
    })))
}

#[derive(Debug, Deserialize)]
pub struct FileMoveCopyPayload {
    pub source: String,
    pub destination: String,
}

/// `POST /api/v1/files/move`
pub async fn files_move(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<FileMoveCopyPayload>,
) -> ApiResult<Value> {
    let src = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &payload.source)?;
    let dst = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &payload.destination)?;
    fs::rename(&src, &dst).map_err(|e| ApiError::SystemExec(e.to_string()))?;

    Ok(Json(json!({
        "success": true,
        "message": "Item moved successfully",
        "new_path": dst.to_string_lossy()
    })))
}

/// `POST /api/v1/files/copy`
pub async fn files_copy(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<FileMoveCopyPayload>,
) -> ApiResult<Value> {
    let src = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &payload.source)?;
    let dst = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &payload.destination)?;
    if src.is_dir() {
        sys::copy_dir_recursive(&src, &dst).map_err(|e| ApiError::SystemExec(e.to_string()))?;
    } else {
        fs::copy(&src, &dst).map_err(|e| ApiError::SystemExec(e.to_string()))?;
    }

    Ok(Json(json!({
        "success": true,
        "message": "Item copied successfully"
    })))
}

/// `DELETE /api/v1/files`
pub async fn files_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<FileQuery>,
    body: Option<Json<FileContentPayload>>,
) -> ApiResult<Value> {
    let raw = q
        .path
        .or_else(|| body.map(|b| b.0.path))
        .ok_or_else(|| ApiError::BadRequest("Path is required".to_string()))?;
    let target = sys::resolve_safe_path(&state.cfg.home_base_dir, &claims, &raw)?;

    if !claims.is_superadmin() && target == state.cfg.home_base_dir.join(&claims.sub) {
        return Err(ApiError::BadRequest("Cannot delete root user home directory".to_string()));
    }
    if target == Path::new("/") || target == state.cfg.home_base_dir {
        return Err(ApiError::Forbidden("Cannot delete system root or base home directory".to_string()));
    }

    if target.is_dir() {
        fs::remove_dir_all(&target).map_err(|e| ApiError::SystemExec(e.to_string()))?;
    } else {
        fs::remove_file(&target).map_err(|e| ApiError::SystemExec(e.to_string()))?;
    }

    Ok(Json(json!({
        "success": true,
        "message": "Deleted successfully"
    })))
}

