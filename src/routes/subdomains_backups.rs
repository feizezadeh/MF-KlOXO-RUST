use crate::auth::*;
use crate::config::*;
use crate::error::*;
use crate::sys;
use axum::{
    extract::State,
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::{
    fs,
    path::{Path, PathBuf},
};
use tokio::process::Command;

// ============================================================================
// 14. SUBDOMAINS & BACKUPS
// ============================================================================

#[derive(Debug, Deserialize)]
pub struct SubdomainCreatePayload {
    pub prefix: Option<String>,
    pub parent_domain: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SubdomainDeletePayload {
    pub subdomain: Option<String>,
}

/// `GET /api/v1/subdomains`
pub async fn subdomains_list(State(state): State<AppState>, claims: Claims) -> ApiResult<Value> {
    let allowed_parents: Option<std::collections::HashSet<String>> = if !claims.is_superadmin() {
        let rows = sqlx::query("SELECT nname FROM domain WHERE parent_clname = ?")
            .bind(&claims.sub)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
        Some(
            rows.into_iter()
                .filter_map(|r| r.try_get::<String, _>("nname").ok())
                .collect(),
        )
    } else {
        None
    };

    let path = state.cfg.kloxo_etc_dir.join("subdomains.json");
    let stored: Vec<Value> = sys::read_json_store(&path, Vec::new());

    let db_rows = if claims.is_superadmin() {
        sqlx::query("SELECT nname, parent_clname FROM subdomain ORDER BY nname ASC")
            .fetch_all(&state.db)
            .await
            .unwrap_or_default()
    } else {
        sqlx::query("SELECT nname, parent_clname FROM subdomain WHERE parent_clname = ? ORDER BY nname ASC")
            .bind(&claims.sub)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default()
    };

    let mut map = std::collections::HashMap::new();

    for item in stored {
        if let Some(sub) = item.get("subdomain").and_then(|v| v.as_str()) {
            if let Some(ref allowed) = allowed_parents {
                let parent = item.get("parent_domain").and_then(|v| v.as_str()).unwrap_or("");
                if !allowed.contains(parent) {
                    continue;
                }
            }
            map.insert(sub.to_string(), item);
        }
    }

    for r in db_rows {
        let nname: String = r.try_get("nname").unwrap_or_default();
        if !nname.is_empty() && !map.contains_key(&nname) {
            let parts: Vec<&str> = nname.splitn(2, '.').collect();
            let parent = if parts.len() == 2 { parts[1] } else { &nname };
            if let Some(ref allowed) = allowed_parents {
                if !allowed.contains(parent) {
                    continue;
                }
            }
            let prefix = parts[0];
            let docroot = format!("/home/kloxo/client/admin/{}/subdomains/{}", parent, prefix);
            map.insert(
                nname.clone(),
                json!({
                    "subdomain": nname,
                    "parent_domain": parent,
                    "docroot": docroot,
                    "status": true
                }),
            );
        }
    }

    let subdomains: Vec<Value> = map.into_values().collect();

    Ok(Json(json!({
        "success": true,
        "subdomains": subdomains
    })))
}

/// `POST /api/v1/subdomains`
pub async fn subdomains_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<SubdomainCreatePayload>,
) -> ApiResult<Value> {
    let prefix = payload
        .prefix
        .ok_or_else(|| ApiError::BadRequest("Subdomain prefix is required".to_string()))?;
    let parent_domain = payload
        .parent_domain
        .ok_or_else(|| ApiError::BadRequest("Parent domain is required".to_string()))?;

    let prefix_clean: String = prefix
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();

    if prefix_clean.is_empty() {
        return Err(ApiError::BadRequest("Invalid subdomain prefix".to_string()));
    }

    sys::validate_domain(&parent_domain)?;

    if !claims.is_superadmin() {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM domain WHERE nname = ? AND parent_clname = ?",
        )
        .bind(&parent_domain)
        .bind(&claims.sub)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        if count == 0 {
            return Err(ApiError::Forbidden(
                "You do not have permission to create subdomains under this domain".to_string(),
            ));
        }
    }

    let full_subdomain = format!("{}.{}", prefix_clean, parent_domain);

    let docroot = format!(
        "/home/kloxo/client/admin/{}/subdomains/{}",
        parent_domain, prefix_clean
    );

    let _ = tokio::fs::create_dir_all(&docroot).await;
    let index_file = PathBuf::from(&docroot).join("index.html");
    if !index_file.exists() {
        let html = format!(
            "<!DOCTYPE html><html><head><title>{}</title></head><body style=\"font-family:sans-serif;padding:2rem;\"><h1>Welcome to {}</h1><p>Subdomain provisioned by Mfklixo</p></body></html>",
            full_subdomain, full_subdomain
        );
        let _ = tokio::fs::write(&index_file, html).await;
    }

    let _ = sqlx::query("INSERT IGNORE INTO subdomain (nname, parent_clname) VALUES (?, ?)")
        .bind(&full_subdomain)
        .bind(&claims.sub)
        .execute(&state.db)
        .await;

    let path = state.cfg.kloxo_etc_dir.join("subdomains.json");
    let mut stored: Vec<Value> = sys::read_json_store(&path, Vec::new());
    stored.retain(|s| s.get("subdomain").and_then(|v| v.as_str()) != Some(&full_subdomain));
    stored.push(json!({
        "subdomain": full_subdomain,
        "parent_domain": parent_domain,
        "docroot": docroot,
        "status": true
    }));
    sys::write_json_store(&path, &stored)?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Subdomain {} created successfully", full_subdomain)
    })))
}

/// `DELETE /api/v1/subdomains`
pub async fn subdomains_delete(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<SubdomainDeletePayload>,
) -> ApiResult<Value> {
    let subdomain = payload
        .subdomain
        .ok_or_else(|| ApiError::BadRequest("Subdomain name is required".to_string()))?;

    if !claims.is_superadmin() {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM subdomain WHERE nname = ? AND parent_clname = ?",
        )
        .bind(&subdomain)
        .bind(&claims.sub)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        if count == 0 {
            return Err(ApiError::Forbidden(
                "You do not have permission to delete this subdomain".to_string(),
            ));
        }
    }

    let _ = sqlx::query("DELETE FROM subdomain WHERE nname = ?")
        .bind(&subdomain)
        .execute(&state.db)
        .await;

    let path = state.cfg.kloxo_etc_dir.join("subdomains.json");
    let mut stored: Vec<Value> = sys::read_json_store(&path, Vec::new());
    stored.retain(|s| s.get("subdomain").and_then(|v| v.as_str()) != Some(&subdomain));
    sys::write_json_store(&path, &stored)?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Subdomain {} deleted successfully", subdomain)
    })))
}

#[derive(Debug, Deserialize)]
pub struct BackupCreatePayload {
    #[serde(rename = "type")]
    pub backup_type: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct BackupDeletePayload {
    pub filename: Option<String>,
}

pub fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else if bytes < 1024 * 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

/// `GET /api/v1/backups`
pub async fn backups_list(claims: Claims) -> ApiResult<Value> {
    let backup_dir = if claims.is_superadmin() {
        PathBuf::from("/var/backups/kloxo")
    } else {
        PathBuf::from(format!("/home/{}/backups", claims.sub))
    };
    let _ = tokio::fs::create_dir_all(&backup_dir).await;

    let mut backups = Vec::new();

    if let Ok(mut entries) = tokio::fs::read_dir(&backup_dir).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            let path = entry.path();
            if path.is_file() {
                let filename = entry.file_name().to_string_lossy().to_string();
                if filename.ends_with(".tar.gz") || filename.ends_with(".zip") || filename.ends_with(".sql.gz") {
                    let metadata = entry.metadata().await.ok();
                    let size_bytes = metadata.as_ref().map(|m| m.len()).unwrap_or(0);
                    let created_at = metadata
                        .and_then(|m| m.modified().ok())
                        .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())
                        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339());

                    backups.push(json!({
                        "filename": filename,
                        "path": path.to_string_lossy(),
                        "size_bytes": size_bytes,
                        "size_formatted": format_bytes(size_bytes),
                        "created_at": created_at
                    }));
                }
            }
        }
    }

    Ok(Json(json!({
        "success": true,
        "backups": backups
    })))
}

/// `POST /api/v1/backups/create`
pub async fn backups_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<BackupCreatePayload>,
) -> ApiResult<Value> {
    let btype = payload.backup_type.unwrap_or_else(|| "full".to_string());
    let backup_dir = if claims.is_superadmin() {
        PathBuf::from("/var/backups/kloxo")
    } else {
        PathBuf::from(format!("/home/{}/backups", claims.sub))
    };
    let _ = tokio::fs::create_dir_all(&backup_dir).await;

    let ts = chrono::Utc::now().format("%Y%m%d_%H%M%S").to_string();
    let filename = format!("backup-{}-{}.tar.gz", claims.sub, ts);
    let target_file = backup_dir.join(&filename);

    let pass_path = state.cfg.kloxo_root_dir.join("etc/conf/kloxo.pass");
    let db_pass = fs::read_to_string(&pass_path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();

    let status_ok = if claims.is_superadmin() {
        match btype.as_str() {
            "database" => {
                let mut dump_cmd = Command::new("mysqldump");
                dump_cmd.args(["-u", "kloxo", "--all-databases"]);
                if !db_pass.is_empty() {
                    dump_cmd.env("MYSQL_PWD", &db_pass);
                }
                let dump_out = dump_cmd
                    .output()
                    .await
                    .map_err(|e| ApiError::SystemExec(format!("mysqldump failed: {}", e)))?;
                let mut gzip_child = Command::new("gzip")
                    .arg("-c")
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .map_err(|e| ApiError::SystemExec(format!("gzip failed: {}", e)))?;
                if let Some(mut stdin) = gzip_child.stdin.take() {
                    use tokio::io::AsyncWriteExt;
                    let _ = stdin.write_all(&dump_out.stdout).await;
                }
                let gz_out = gzip_child
                    .wait_with_output()
                    .await
                    .map_err(|e| ApiError::SystemExec(format!("gzip wait failed: {}", e)))?;
                tokio::fs::write(&target_file, &gz_out.stdout)
                    .await
                    .map_err(|e| ApiError::SystemExec(e.to_string()))?;
                dump_out.status.success() && gz_out.status.success()
            }
            "config" => {
                let mut args = vec!["-czf".to_string(), target_file.to_string_lossy().to_string(), "-C".to_string(), "/".to_string()];
                for rel in ["etc/nginx", "etc/apache2", "etc/php", "usr/local/lxlabs/kloxo/etc"] {
                    if Path::new("/").join(rel).exists() {
                        args.push(rel.to_string());
                    }
                }
                Command::new("tar")
                    .args(&args)
                    .status()
                    .await
                    .map(|s| s.success())
                    .unwrap_or(false)
            }
            _ => {
                let mut args = vec!["-czf".to_string(), target_file.to_string_lossy().to_string(), "-C".to_string(), "/".to_string()];
                for rel in ["home/kloxo", "etc/nginx", "etc/apache2", "etc/php", "usr/local/lxlabs/kloxo/etc"] {
                    if Path::new("/").join(rel).exists() {
                        args.push(rel.to_string());
                    }
                }
                Command::new("tar")
                    .args(&args)
                    .status()
                    .await
                    .map(|s| s.success())
                    .unwrap_or(false)
            }
        }
    } else {
        sys::validate_ident(&claims.sub, "username")?;
        let user_home_rel = format!("home/{}", claims.sub);
        match btype.as_str() {
            "database" => {
                let user_dbs: Vec<String> = sqlx::query_scalar(
                    "SELECT dbname FROM mysqldb WHERE parent_clname = ?",
                )
                .bind(&claims.sub)
                .fetch_all(&state.db)
                .await
                .unwrap_or_default();

                let raw_sql = if user_dbs.is_empty() {
                    format!("-- No user databases found for {}\n", claims.sub).into_bytes()
                } else {
                    let mut dump_cmd = Command::new("mysqldump");
                    dump_cmd.args(["-u", "kloxo", "--databases"]);
                    for db in &user_dbs {
                        if sys::validate_ident(db, "database").is_ok() {
                            dump_cmd.arg(db);
                        }
                    }
                    if !db_pass.is_empty() {
                        dump_cmd.env("MYSQL_PWD", &db_pass);
                    }
                    dump_cmd
                        .output()
                        .await
                        .map(|o| o.stdout)
                        .unwrap_or_default()
                };

                let mut gzip_child = Command::new("gzip")
                    .arg("-c")
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .spawn()
                    .map_err(|e| ApiError::SystemExec(format!("gzip failed: {}", e)))?;
                if let Some(mut stdin) = gzip_child.stdin.take() {
                    use tokio::io::AsyncWriteExt;
                    let _ = stdin.write_all(&raw_sql).await;
                }
                let gz_out = gzip_child
                    .wait_with_output()
                    .await
                    .map_err(|e| ApiError::SystemExec(format!("gzip wait failed: {}", e)))?;
                tokio::fs::write(&target_file, &gz_out.stdout)
                    .await
                    .map_err(|e| ApiError::SystemExec(e.to_string()))?;
                gz_out.status.success()
            }
            _ => Command::new("tar")
                .args([
                    "-czf",
                    &target_file.to_string_lossy(),
                    "-C",
                    "/",
                    &user_home_rel,
                ])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false),
        }
    };

    let size_bytes = tokio::fs::metadata(&target_file)
        .await
        .map(|m| m.len())
        .unwrap_or(0);
    let size_formatted = format_bytes(size_bytes);

    Ok(Json(json!({
        "success": status_ok || size_bytes > 0,
        "message": format!("{} backup snapshot created successfully", btype),
        "filename": filename,
        "size_formatted": size_formatted
    })))
}

/// `DELETE /api/v1/backups`
pub async fn backups_delete(
    claims: Claims,
    Json(payload): Json<BackupDeletePayload>,
) -> ApiResult<Value> {
    let raw_filename = payload
        .filename
        .ok_or_else(|| ApiError::BadRequest("Filename is required".to_string()))?;

    let filename = sys::sanitize_filename(&raw_filename)?;

    let backup_dir = if claims.is_superadmin() {
        PathBuf::from("/var/backups/kloxo")
    } else {
        PathBuf::from(format!("/home/{}/backups", claims.sub))
    };
    let target_file = backup_dir.join(&filename);
    let _ = tokio::fs::remove_file(target_file).await;

    Ok(Json(json!({
        "success": true,
        "message": format!("Backup {} deleted successfully", filename)
    })))
}

