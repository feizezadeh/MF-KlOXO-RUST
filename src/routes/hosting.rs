use crate::auth::*;
use crate::config::*;
use crate::error::*;
use crate::sys;
use axum::{
    extract::{Query, State},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use std::{
    collections::HashMap,
    fs,
    path::Path,
    time::Duration,
};
use tokio::process::Command;

// ============================================================================
// 7. DOMAINS, DATABASES, MAIL, FTP, CLIENTS, CRON & NETWORK IPs
// ============================================================================

/// `GET /api/v1/domains`
pub async fn domains_list(State(state): State<AppState>, claims: Claims) -> ApiResult<Value> {
    let rows = if claims.is_superadmin() {
        sqlx::query("SELECT nname, parent_clname, status, webpserver, dnspserver, mmailpserver FROM domain ORDER BY nname ASC")
            .fetch_all(&state.db)
            .await?
    } else {
        sqlx::query("SELECT nname, parent_clname, status, webpserver, dnspserver, mmailpserver FROM domain WHERE parent_clname = ? ORDER BY nname ASC")
            .bind(&claims.sub)
            .fetch_all(&state.db)
            .await?
    };

    let domains: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let domain: String = r.try_get("nname").unwrap_or_default();
            let owner: String = r.try_get("parent_clname").unwrap_or_else(|_| "admin".to_string());
            let status_str: String = r.try_get("status").unwrap_or_else(|_| "on".to_string());
            let web_server: String = r.try_get("webpserver").unwrap_or_else(|_| "nginx".to_string());
            let dns_server: String = r.try_get("dnspserver").unwrap_or_else(|_| "bind".to_string());
            let mail_server: String = r.try_get("mmailpserver").unwrap_or_else(|_| "postfix".to_string());
            json!({
                "domain": domain,
                "name": domain,
                "owner": owner,
                "status": status_str == "on" || status_str == "active" || status_str == "1",
                "web_server": web_server,
                "dns_server": dns_server,
                "mail_server": mail_server
            })
        })
        .collect();

    Ok(Json(json!({
        "success": true,
        "domains": domains
    })))
}

#[derive(Debug, Deserialize)]
pub struct DomainPayload {
    pub domain: Option<String>,
}

/// `POST /api/v1/domains`
pub async fn domains_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<DomainPayload>,
) -> ApiResult<Value> {
    let domain = payload
        .domain
        .ok_or_else(|| ApiError::BadRequest("Domain name is required".to_string()))?
        .trim()
        .to_lowercase();
    sys::validate_domain(&domain)?;

    // Use /home/{user}/public_html for a non-admin user's primary (first) domain,
    // and /home/{user}/{domain}/public_html for additional addon domains.
    let existing_count = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM domain WHERE parent_clname = ? AND nname != ?",
    )
    .bind(&claims.sub)
    .bind(&domain)
    .fetch_one(&state.db)
    .await
    .unwrap_or(0);

    let docroot = if !claims.is_superadmin() && existing_count == 0 {
        state.cfg.home_base_dir.join(&claims.sub).join("public_html")
    } else {
        state
            .cfg
            .home_base_dir
            .join(&claims.sub)
            .join(&domain)
            .join("public_html")
    };
    let _ = fs::create_dir_all(&docroot);

    let index_html = docroot.join("index.html");
    let index_php = docroot.join("index.php");
    if !index_html.exists() && !index_php.exists() {
        let _ = fs::write(
            &index_html,
            format!("<html><body><h1>Welcome to {}</h1></body></html>", domain),
        );
    }

    if !claims.is_superadmin() {
        let _ = Command::new("chown")
            .args([
                "-R",
                &format!("{}:{}", claims.sub, claims.sub),
                &docroot.to_string_lossy(),
            ])
            .output()
            .await;
    }

    let docroot_str = docroot.to_string_lossy();
    let ssl_cert = state.cfg.kloxo_ssl_dir.join(format!("{}.crt", domain));
    let ssl_key = state.cfg.kloxo_ssl_dir.join(format!("{}.key", domain));
    let (cert_path, key_path) = if ssl_cert.exists() && ssl_key.exists() {
        (
            ssl_cert.to_string_lossy().to_string(),
            ssl_key.to_string_lossy().to_string(),
        )
    } else {
        let fallback = state
            .cfg
            .kloxo_etc_dir
            .join("program.pem")
            .to_string_lossy()
            .to_string();
        (fallback.clone(), fallback)
    };

    let https_listen = std::env::var("NGINX_HTTPS_LISTEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(|s| format!("listen {};", s.trim().trim_end_matches(';')))
        .unwrap_or_else(|| "listen 443 ssl;\n    listen [::]:443 ssl;".to_string());

    let nginx_conf = format!(
        "server {{\n    listen 80;\n    listen [::]:80;\n    server_name {d} www.{d};\n    root {r};\n    index index.php index.html index.htm;\n\n    location ^~ /.well-known/acme-challenge/ {{\n        root /var/www/html;\n        default_type \"text/plain\";\n        allow all;\n    }}\n\n    location ~* \\.(jpg|jpeg|gif|png|webp|ico|svg|css|js|woff|woff2|ttf|eot|mp4|ogg|mp3|pdf|zip|gz|bz2)$ {{\n        try_files $uri $uri/ /public/$uri @apache;\n        expires 30d;\n        access_log off;\n    }}\n\n    location / {{\n        proxy_pass http://127.0.0.1:8080;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n        proxy_read_timeout 300;\n        proxy_buffer_size 128k;\n        proxy_buffers 4 256k;\n    }}\n\n    location @apache {{\n        proxy_pass http://127.0.0.1:8080;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }}\n\n    location ~ /\\. {{\n        deny all;\n    }}\n}}\n\nserver {{\n    {hl}\n    server_name {d} www.{d};\n    ssl_certificate {cert};\n    ssl_certificate_key {key};\n    root {r};\n    index index.php index.html index.htm;\n\n    location ^~ /.well-known/acme-challenge/ {{\n        root /var/www/html;\n        default_type \"text/plain\";\n        allow all;\n    }}\n\n    location ~* \\.(jpg|jpeg|gif|png|webp|ico|svg|css|js|woff|woff2|ttf|eot|mp4|ogg|mp3|pdf|zip|gz|bz2)$ {{\n        try_files $uri $uri/ /public/$uri @apache;\n        expires 30d;\n        access_log off;\n    }}\n\n    location / {{\n        proxy_pass http://127.0.0.1:8080;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto https;\n        proxy_read_timeout 300;\n        proxy_buffer_size 128k;\n        proxy_buffers 4 256k;\n    }}\n\n    location @apache {{\n        proxy_pass http://127.0.0.1:8080;\n        proxy_set_header Host $host;\n        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto https;\n    }}\n\n    location ~ /\\. {{\n        deny all;\n    }}\n}}\n",
        d = domain,
        r = docroot_str,
        hl = https_listen,
        cert = cert_path,
        key = key_path
    );

    let apache_conf = format!(
        "<VirtualHost 127.0.0.1:8080>\n    ServerName {d}\n    ServerAlias www.{d}\n    DocumentRoot {r}\n    <Directory {r}>\n        Options -Indexes +FollowSymLinks\n        AllowOverride All\n        Require all granted\n    </Directory>\n    <FilesMatch \\.php$>\n        SetHandler \"proxy:unix:/run/php/php-fpm.sock|fcgi://localhost\"\n    </FilesMatch>\n</VirtualHost>\n",
        d = domain,
        r = docroot_str
    );

    let _ = fs::write(
        state.cfg.kloxo_httpd_dir.join(format!("{}.conf", domain)),
        &nginx_conf,
    );
    let _ = fs::write(
        format!("/etc/nginx/conf.d/vhost-{}.conf", domain),
        &nginx_conf,
    );
    let _ = fs::write(
        format!("/etc/apache2/sites-enabled/vhost-{}.conf", domain),
        &apache_conf,
    );

    sqlx::query(
        "REPLACE INTO domain (nname, parent_clname, status, webpserver, dnspserver, mmailpserver)
         VALUES (?, ?, 'on', 'apache_nginx', 'bind', 'postfix')",
    )
    .bind(&domain)
    .bind(&claims.sub)
    .execute(&state.db)
    .await?;

    let _ = Command::new("systemctl").args(["reload", "apache2"]).output().await;
    let _ = Command::new("systemctl").args(["reload", "nginx"]).output().await;

    Ok(Json(json!({
        "success": true,
        "message": format!("Domain {} created successfully", domain),
        "domain": domain,
        "docroot": docroot_str
    })))
}

/// `DELETE /api/v1/domains`
pub async fn domains_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<DomainPayload>,
    body: Option<Json<DomainPayload>>,
) -> ApiResult<Value> {
    let domain = q
        .domain
        .or_else(|| body.and_then(|b| b.0.domain))
        .ok_or_else(|| ApiError::BadRequest("Domain name is required".to_string()))?;
    sys::validate_domain(&domain)?;

    if !claims.is_superadmin() {
        let is_owner = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM domain WHERE nname = ? AND parent_clname = ?",
        )
        .bind(&domain)
        .bind(&claims.sub)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        if is_owner == 0 {
            return Err(ApiError::Forbidden(
                "You do not have permission to delete this domain".to_string(),
            ));
        }
    }

    let _ = fs::remove_file(state.cfg.kloxo_httpd_dir.join(format!("{}.conf", domain)));
    let _ = fs::remove_file(format!("/etc/nginx/conf.d/vhost-{}.conf", domain));
    let _ = fs::remove_file(format!("/etc/apache2/sites-enabled/vhost-{}.conf", domain));
    sqlx::query("DELETE FROM domain WHERE nname = ?")
        .bind(&domain)
        .execute(&state.db)
        .await?;

    let _ = Command::new("systemctl").args(["reload", "apache2"]).output().await;
    let _ = Command::new("systemctl").args(["reload", "nginx"]).output().await;

    Ok(Json(json!({
        "success": true,
        "message": format!("Domain {} deleted successfully", domain)
    })))
}

/// `GET /api/v1/databases`
pub async fn databases_list(State(state): State<AppState>, claims: Claims) -> ApiResult<Value> {
    let rows = if claims.is_superadmin() {
        sqlx::query("SELECT nname, dbname, username, parent_clname, used_q_mysqldb_usage FROM mysqldb ORDER BY nname ASC")
            .fetch_all(&state.db)
            .await?
    } else {
        sqlx::query("SELECT nname, dbname, username, parent_clname, used_q_mysqldb_usage FROM mysqldb WHERE parent_clname = ? ORDER BY nname ASC")
            .bind(&claims.sub)
            .fetch_all(&state.db)
            .await?
    };

    let databases: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let nname: String = r.try_get("nname").unwrap_or_default();
            let dbname: String = r.try_get("dbname").unwrap_or_else(|_| nname.clone());
            let username: String = r.try_get("username").unwrap_or_else(|_| dbname.clone());
            let owner: String = r.try_get("parent_clname").unwrap_or_else(|_| "admin".to_string());
            let usage_str: String = r.try_get("used_q_mysqldb_usage").unwrap_or_else(|_| "0".to_string());
            let usage_mb: f64 = usage_str.parse().unwrap_or(0.0);
            json!({
                "name": if dbname.is_empty() { nname } else { dbname },
                "username": username,
                "owner": owner,
                "usage_mb": usage_mb
            })
        })
        .collect();

    Ok(Json(json!({
        "success": true,
        "databases": databases
    })))
}

#[derive(Debug, Deserialize)]
pub struct CreateDbPayload {
    pub name: Option<String>,
    pub dbname: Option<String>,
    pub username: Option<String>,
    pub dbuser: Option<String>,
    pub password: Option<String>,
    pub dbpass: Option<String>,
}

/// `POST /api/v1/databases`
pub async fn databases_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<CreateDbPayload>,
) -> ApiResult<Value> {
    let dbname = payload
        .name
        .or(payload.dbname)
        .ok_or_else(|| ApiError::BadRequest("Database name is required".to_string()))?;
    let username = payload
        .username
        .or(payload.dbuser)
        .unwrap_or_else(|| dbname.clone());
    let password = payload.password.or(payload.dbpass).unwrap_or_default();

    sys::validate_ident(&dbname, "database name")?;
    sys::validate_ident(&username, "database username")?;

    // Actually create database and user in MariaDB using text protocol (raw_sql)
    // because MariaDB rejects CREATE DATABASE / CREATE USER / GRANT in prepared statements (ER_UNSUPPORTED_PS).
    if state.cfg.database_url.starts_with("mysql://") {
        let create_db_sql = format!(
            "CREATE DATABASE IF NOT EXISTS `{}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci",
            dbname
        );
        sqlx::raw_sql(&create_db_sql).execute(&state.db).await?;

        if !password.is_empty() {
            let clean_pass = password.replace('\'', "''");
            for host in ["localhost", "127.0.0.1"] {
                let create_user_sql = format!(
                    "CREATE USER IF NOT EXISTS '{}'@'{}' IDENTIFIED BY '{}'",
                    username, host, clean_pass
                );
                let alter_user_sql = format!(
                    "ALTER USER '{}'@'{}' IDENTIFIED BY '{}'",
                    username, host, clean_pass
                );
                let grant_sql = format!(
                    "GRANT ALL PRIVILEGES ON `{}`.* TO '{}'@'{}'",
                    dbname, username, host
                );
                sqlx::raw_sql(&create_user_sql).execute(&state.db).await?;
                sqlx::raw_sql(&alter_user_sql).execute(&state.db).await?;
                sqlx::raw_sql(&grant_sql).execute(&state.db).await?;
            }
            let _ = sqlx::raw_sql("FLUSH PRIVILEGES").execute(&state.db).await;
        }
    }

    sqlx::query(
        "REPLACE INTO mysqldb (nname, dbname, username, parent_clname, used_q_mysqldb_usage)
         VALUES (?, ?, ?, ?, '0')",
    )
    .bind(&dbname)
    .bind(&dbname)
    .bind(&username)
    .bind(&claims.sub)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Database {} created successfully", dbname),
        "database": dbname
    })))
}

#[derive(Debug, Deserialize)]
pub struct DeleteDbPayload {
    pub name: Option<String>,
    pub dbname: Option<String>,
}

/// `DELETE /api/v1/databases`
pub async fn databases_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<DeleteDbPayload>,
    body: Option<Json<DeleteDbPayload>>,
) -> ApiResult<Value> {
    let dbname = q
        .name
        .or(q.dbname)
        .or_else(|| body.and_then(|b| b.0.name.or(b.0.dbname)))
        .ok_or_else(|| ApiError::BadRequest("Database name is required".to_string()))?;

    if !claims.is_superadmin() {
        let is_owner = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM mysqldb WHERE (nname = ? OR dbname = ?) AND parent_clname = ?",
        )
        .bind(&dbname)
        .bind(&dbname)
        .bind(&claims.sub)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        if is_owner == 0 {
            return Err(ApiError::Forbidden(
                "You do not have permission to delete this database".to_string(),
            ));
        }
    }

    // Drop database in MariaDB using text protocol (raw_sql)
    sys::validate_ident(&dbname, "database name")?;
    if state.cfg.database_url.starts_with("mysql://") {
        let drop_db_sql = format!("DROP DATABASE IF EXISTS `{}`", dbname);
        let _ = sqlx::raw_sql(&drop_db_sql).execute(&state.db).await;
    }

    sqlx::query("DELETE FROM mysqldb WHERE nname = ? OR dbname = ?")
        .bind(&dbname)
        .bind(&dbname)
        .execute(&state.db)
        .await?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Database {} deleted successfully", dbname)
    })))
}

/// `GET /api/v1/mail/accounts`
pub async fn mail_accounts_list(State(state): State<AppState>, claims: Claims) -> ApiResult<Value> {
    let rows = if claims.is_superadmin() {
        sqlx::query("SELECT nname, parent_clname, status, used_q_maildisk_usage, priv_q_maildisk_usage FROM mailaccount ORDER BY nname ASC")
            .fetch_all(&state.db)
            .await?
    } else {
        sqlx::query("SELECT nname, parent_clname, status, used_q_maildisk_usage, priv_q_maildisk_usage FROM mailaccount WHERE parent_clname = ? ORDER BY nname ASC")
            .bind(&claims.sub)
            .fetch_all(&state.db)
            .await?
    };

    let accounts: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let email: String = r.try_get("nname").unwrap_or_default();
            let owner: String = r.try_get("parent_clname").unwrap_or_else(|_| "admin".to_string());
            let status_str: String = r.try_get("status").unwrap_or_else(|_| "on".to_string());
            let used_mb: f64 = r
                .try_get::<String, _>("used_q_maildisk_usage")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0.0);
            let quota_mb: f64 = r
                .try_get::<String, _>("priv_q_maildisk_usage")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(500.0);
            json!({
                "email": email,
                "owner": owner,
                "status": status_str == "on" || status_str == "active" || status_str == "1",
                "used_mb": used_mb,
                "quota_mb": quota_mb
            })
        })
        .collect();

    Ok(Json(json!({
        "success": true,
        "accounts": accounts
    })))
}

#[derive(Debug, Deserialize)]
pub struct CreateMailPayload {
    pub email: String,
    pub password: String,
    pub quota_mb: Option<f64>,
}

/// `POST /api/v1/mail/accounts`
pub async fn mail_accounts_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<CreateMailPayload>,
) -> ApiResult<Value> {
    if !payload.email.contains('@') {
        return Err(ApiError::BadRequest("Invalid email address".to_string()));
    }
    let quota_str = payload.quota_mb.unwrap_or(500.0).to_string();
    let pass_hash = bcrypt::hash(&payload.password, bcrypt::DEFAULT_COST)
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    sqlx::query(
        "REPLACE INTO mailaccount (nname, parent_clname, password, status, used_q_maildisk_usage, priv_q_maildisk_usage)
         VALUES (?, ?, ?, 'on', '0', ?)",
    )
    .bind(&payload.email)
    .bind(&claims.sub)
    .bind(&pass_hash)
    .bind(&quota_str)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Mail account {} created successfully", payload.email),
        "email": payload.email
    })))
}

#[derive(Debug, Deserialize)]
pub struct DeleteMailPayload {
    pub email: Option<String>,
}

/// `DELETE /api/v1/mail/accounts`
pub async fn mail_accounts_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<DeleteMailPayload>,
    body: Option<Json<DeleteMailPayload>>,
) -> ApiResult<Value> {
    let email = q
        .email
        .or_else(|| body.and_then(|b| b.0.email))
        .ok_or_else(|| ApiError::BadRequest("Email is required".to_string()))?;

    if !claims.is_superadmin() {
        let is_owner = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM mailaccount WHERE nname = ? AND parent_clname = ?",
        )
        .bind(&email)
        .bind(&claims.sub)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        if is_owner == 0 {
            return Err(ApiError::Forbidden(
                "You do not have permission to delete this mailbox".to_string(),
            ));
        }
    }

    sqlx::query("DELETE FROM mailaccount WHERE nname = ?")
        .bind(&email)
        .execute(&state.db)
        .await?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Mailbox {} deleted successfully", email)
    })))
}

/// `GET /api/v1/ftp/users`
pub async fn ftp_users_list(State(state): State<AppState>, claims: Claims) -> ApiResult<Value> {
    let rows = if claims.is_superadmin() {
        sqlx::query("SELECT nname, directory, status, parent_clname FROM ftpuser ORDER BY nname ASC")
            .fetch_all(&state.db)
            .await?
    } else {
        sqlx::query("SELECT nname, directory, status, parent_clname FROM ftpuser WHERE parent_clname = ? ORDER BY nname ASC")
            .bind(&claims.sub)
            .fetch_all(&state.db)
            .await?
    };

    let users: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let username: String = r.try_get("nname").unwrap_or_default();
            let directory: String = r.try_get("directory").unwrap_or_else(|_| "/home/admin".to_string());
            let owner: String = r.try_get("parent_clname").unwrap_or_else(|_| "admin".to_string());
            let status_str: String = r.try_get("status").unwrap_or_else(|_| "on".to_string());
            json!({
                "username": username,
                "directory": directory,
                "owner": owner,
                "status": status_str == "on" || status_str == "active" || status_str == "1"
            })
        })
        .collect();

    Ok(Json(json!({
        "success": true,
        "users": users
    })))
}

#[derive(Debug, Deserialize)]
pub struct CreateFtpPayload {
    pub username: String,
    pub password: String,
    pub directory: Option<String>,
}

/// `POST /api/v1/ftp/users`
pub async fn ftp_users_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<CreateFtpPayload>,
) -> ApiResult<Value> {
    sys::validate_ident(&payload.username, "FTP username")?;
    let directory = payload
        .directory
        .unwrap_or_else(|| format!("/home/{}", claims.sub));
    let pass_hash = bcrypt::hash(&payload.password, bcrypt::DEFAULT_COST)
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    sqlx::query(
        "REPLACE INTO ftpuser (nname, directory, password, status, parent_clname, ftp_disk_usage)
         VALUES (?, ?, ?, 'on', ?, '0')",
    )
    .bind(&payload.username)
    .bind(&directory)
    .bind(&pass_hash)
    .bind(&claims.sub)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({
        "success": true,
        "message": format!("FTP user {} created successfully", payload.username),
        "username": payload.username
    })))
}

#[derive(Debug, Deserialize)]
pub struct DeleteFtpPayload {
    pub username: Option<String>,
}

/// `DELETE /api/v1/ftp/users`
pub async fn ftp_users_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<DeleteFtpPayload>,
    body: Option<Json<DeleteFtpPayload>>,
) -> ApiResult<Value> {
    let username = q
        .username
        .or_else(|| body.and_then(|b| b.0.username))
        .ok_or_else(|| ApiError::BadRequest("Username is required".to_string()))?;

    if !claims.is_superadmin() {
        let is_owner = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM ftpuser WHERE nname = ? AND parent_clname = ?",
        )
        .bind(&username)
        .bind(&claims.sub)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        if is_owner == 0 {
            return Err(ApiError::Forbidden(
                "You do not have permission to delete this FTP user".to_string(),
            ));
        }
    }

    sqlx::query("DELETE FROM ftpuser WHERE nname = ?")
        .bind(&username)
        .execute(&state.db)
        .await?;

    Ok(Json(json!({
        "success": true,
        "message": format!("FTP user {} deleted successfully", username)
    })))
}

/// `GET /api/v1/clients`
pub async fn clients_list(State(state): State<AppState>, claims: Claims) -> ApiResult<Value> {
    if !claims.is_superadmin() && !claims.is_reseller() {
        return Err(ApiError::Forbidden(
            "Privileges required to view clients".to_string(),
        ));
    }
    let rows = if claims.is_superadmin() {
        sqlx::query(
            "SELECT nname, cttype, contactemail, status, used_q_domain_num, priv_q_domain_num, used_q_clientdisk_usage, resourceplan_used FROM client ORDER BY nname ASC",
        )
        .fetch_all(&state.db)
        .await?
    } else {
        sqlx::query(
            "SELECT nname, cttype, contactemail, status, used_q_domain_num, priv_q_domain_num, used_q_clientdisk_usage, resourceplan_used FROM client WHERE parent_clname = ? ORDER BY nname ASC",
        )
        .bind(&claims.sub)
        .fetch_all(&state.db)
        .await?
    };

    let clients: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let username: String = r.try_get("nname").unwrap_or_default();
            let cttype: String = r.try_get("cttype").unwrap_or_else(|_| "customer".to_string());
            let email: String = r.try_get("contactemail").unwrap_or_default();
            let status_str: String = r.try_get("status").unwrap_or_else(|_| "on".to_string());
            let plan: String = r.try_get("resourceplan_used").unwrap_or_else(|_| "Standard Hosting".to_string());
            let domains_used: i64 = r.try_get("used_q_domain_num").unwrap_or(0);
            let domains_quota: i64 = r
                .try_get::<String, _>("priv_q_domain_num")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(10);
            let disk_used_mb: f64 = r
                .try_get::<String, _>("used_q_clientdisk_usage")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0.0);
            json!({
                "username": username,
                "type": cttype,
                "email": email,
                "status": status_str == "on" || status_str == "active" || status_str == "1",
                "domains_used": domains_used,
                "domains_quota": domains_quota,
                "disk_used_mb": disk_used_mb,
                "plan": plan
            })
        })
        .collect();

    Ok(Json(json!({
        "success": true,
        "clients": clients
    })))
}

#[derive(Debug, Deserialize)]
pub struct CreateClientPayload {
    pub username: String,
    pub password: String,
    pub email: Option<String>,
    #[serde(rename = "type")]
    pub client_type: Option<String>,
    pub plan_name: Option<String>,
}

/// `POST /api/v1/clients`
pub async fn clients_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<CreateClientPayload>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() && !claims.is_reseller() {
        return Err(ApiError::Forbidden("Only superadmin or reseller can create clients".to_string()));
    }
    sys::validate_ident(&payload.username, "client username")?;
    let email = payload.email.unwrap_or_else(|| format!("{}@example.com", payload.username));
    
    // Resellers can only create "customer" accounts
    let cttype = if claims.is_reseller() {
        "customer".to_string()
    } else {
        payload.client_type.unwrap_or_else(|| "customer".to_string())
    };
    let pass_hash = bcrypt::hash(&payload.password, bcrypt::DEFAULT_COST)
        .map_err(|e| ApiError::Internal(e.to_string()))?;

    // Determine plan quotas
    let plan_name = payload.plan_name.clone().unwrap_or_else(|| {
        if cttype == "reseller" {
            "Reseller Pro".to_string()
        } else {
            "Standard Hosting".to_string()
        }
    });

    let path = state.cfg.kloxo_etc_dir.join("plans.json");
    let default_plans = vec![
        json!({
            "name": "Standard Hosting",
            "plan_type": "customer",
            "disk_mb": 10240,
            "traffic_mb": 102400,
            "domains": 5,
            "subdomains": 10,
            "mail_accounts": 10,
            "mysql_dbs": 5,
            "ftp_users": 5,
            "is_default": true
        }),
        json!({
            "name": "Unlimited Hosting",
            "plan_type": "customer",
            "disk_mb": 51200,
            "traffic_mb": 512000,
            "domains": 20,
            "subdomains": 50,
            "mail_accounts": 50,
            "mysql_dbs": 20,
            "ftp_users": 20,
            "is_default": false
        }),
        json!({
            "name": "Reseller Bronze",
            "plan_type": "reseller",
            "disk_mb": 51200,
            "traffic_mb": 512000,
            "domains": 25,
            "subdomains": 50,
            "mail_accounts": 50,
            "mysql_dbs": 25,
            "ftp_users": 25,
            "is_default": false
        }),
        json!({
            "name": "Reseller Pro",
            "plan_type": "reseller",
            "disk_mb": 204800,
            "traffic_mb": 2048000,
            "domains": 100,
            "subdomains": 200,
            "mail_accounts": 200,
            "mysql_dbs": 100,
            "ftp_users": 100,
            "is_default": true
        }),
    ];
    let plans: Vec<Value> = sys::read_json_store(&path, default_plans);
    let matched_plan = plans.iter().find(|p| p.get("name").and_then(|v| v.as_str()) == Some(&plan_name));

    let (disk_mb, traffic_mb, domains, subdomains, mail_accounts, mysql_dbs, ftp_users) = if let Some(p) = matched_plan {
        (
            p.get("disk_mb").and_then(|v| v.as_i64()).unwrap_or(10240),
            p.get("traffic_mb").and_then(|v| v.as_i64()).unwrap_or(102400),
            p.get("domains").and_then(|v| v.as_i64()).unwrap_or(5),
            p.get("subdomains").and_then(|v| v.as_i64()).unwrap_or(10),
            p.get("mail_accounts").and_then(|v| v.as_i64()).unwrap_or(10),
            p.get("mysql_dbs").and_then(|v| v.as_i64()).unwrap_or(5),
            p.get("ftp_users").and_then(|v| v.as_i64()).unwrap_or(5),
        )
    } else {
        (10240, 102400, 5, 10, 10, 5, 5)
    };

    // 1. Create Linux system user and home directory in Ubuntu
    let user_exists = Command::new("id")
        .arg(&payload.username)
        .output()
        .await
        .map(|o| o.status.success())
        .unwrap_or(false);

    let home_path = state.cfg.home_base_dir.join(&payload.username);

    if !user_exists {
        let group_exists = Command::new("getent")
            .args(["group", &payload.username])
            .output()
            .await
            .map(|o| o.status.success())
            .unwrap_or(false);

        let mut useradd = Command::new("useradd");
        useradd.args(["-m", "-s", "/bin/bash", "-d", &home_path.to_string_lossy()]);
        if group_exists {
            useradd.args(["-g", &payload.username]);
        } else {
            useradd.arg("-U");
        }
        useradd.arg(&payload.username);
        let _ = useradd.output().await;
    }

    // 2. Set system password for SSH/FTP/SFTP authentication
    if !payload.password.is_empty() {
        if let Ok(mut child) = Command::new("chpasswd").stdin(std::process::Stdio::piped()).spawn() {
            if let Some(mut stdin) = child.stdin.take() {
                use tokio::io::AsyncWriteExt;
                let _ = stdin.write_all(format!("{}:{}\n", payload.username, payload.password).as_bytes()).await;
            }
            let _ = child.wait().await;
        }
    }

    // 3. Ensure home, public_html, and standard directories exist
    let pub_html = home_path.join("public_html");
    let ssl_dir = home_path.join("ssl");
    let logs_dir = home_path.join("logs");
    let _ = fs::create_dir_all(&pub_html);
    let _ = fs::create_dir_all(&ssl_dir);
    let _ = fs::create_dir_all(&logs_dir);

    // 4. Set ownership and permissions for user and webserver
    let _ = Command::new("chown")
        .args(["-R", &format!("{}:{}", payload.username, payload.username), &home_path.to_string_lossy()])
        .output()
        .await;

    let _ = Command::new("chmod").args(["755", &home_path.to_string_lossy()]).output().await;
    let _ = Command::new("chmod").args(["755", &pub_html.to_string_lossy()]).output().await;

    let _ = Command::new("usermod")
        .args(["-aG", "www-data", &payload.username])
        .output()
        .await;

    sqlx::query(
        "REPLACE INTO client (nname, parent_clname, password, realpass, cttype, contactemail, status, resourceplan_used, priv_q_clientdisk_usage, priv_q_traffic_usage, priv_q_domain_num, priv_q_subdomain_num, priv_q_mailaccount_num, priv_q_mysqldb_num, priv_q_ftpuser_num)
         VALUES (?, ?, ?, ?, ?, ?, 'on', ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&payload.username)
    .bind(&claims.sub)
    .bind(&pass_hash)
    .bind(&payload.password)
    .bind(&cttype)
    .bind(&email)
    .bind(&plan_name)
    .bind(disk_mb.to_string())
    .bind(traffic_mb.to_string())
    .bind(domains.to_string())
    .bind(subdomains.to_string())
    .bind(mail_accounts.to_string())
    .bind(mysql_dbs.to_string())
    .bind(ftp_users.to_string())
    .execute(&state.db)
    .await?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Client account {} created successfully with plan {}", payload.username, plan_name),
        "username": payload.username,
        "plan": plan_name
    })))
}

#[derive(Debug, Deserialize)]
pub struct DeleteClientPayload {
    pub username: Option<String>,
}

/// `DELETE /api/v1/clients`
pub async fn clients_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<DeleteClientPayload>,
    body: Option<Json<DeleteClientPayload>>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() && !claims.is_reseller() {
        return Err(ApiError::Forbidden("Only superadmin or reseller can delete clients".to_string()));
    }
    let username = q
        .username
        .or_else(|| body.and_then(|b| b.0.username))
        .ok_or_else(|| ApiError::BadRequest("Username is required".to_string()))?;

    if username == "admin" || username == claims.sub {
        return Err(ApiError::BadRequest(
            "Cannot delete primary admin or own account".to_string(),
        ));
    }

    if claims.is_reseller() {
        let is_owner = sqlx::query("SELECT nname FROM client WHERE nname = ? AND parent_clname = ?")
            .bind(&username)
            .bind(&claims.sub)
            .fetch_optional(&state.db)
            .await?
            .is_some();
        if !is_owner {
            return Err(ApiError::Forbidden("You do not have permission to delete this client".to_string()));
        }
    }

    sqlx::query("DELETE FROM client WHERE nname = ?")
        .bind(&username)
        .execute(&state.db)
        .await?;

    // Delete Linux system user and home directory in Ubuntu
    if username != "admin" && username != "root" && username != "ubuntu" {
        let _ = Command::new("userdel")
            .args(["-r", "-f", &username])
            .output()
            .await;
        let _ = fs::remove_dir_all(state.cfg.home_base_dir.join(&username));
    }

    Ok(Json(json!({
        "success": true,
        "message": format!("Client {} deleted successfully", username)
    })))
}

/// `GET /api/v1/cron/jobs`
pub async fn cron_jobs_list(State(state): State<AppState>, claims: Claims) -> ApiResult<Value> {
    let rows = if claims.is_superadmin() {
        sqlx::query("SELECT nname, parent_clname, command, simple_cron, cron_minute, cron_hour, cron_day, status FROM cron ORDER BY nname ASC")
            .fetch_all(&state.db)
            .await?
    } else {
        sqlx::query("SELECT nname, parent_clname, command, simple_cron, cron_minute, cron_hour, cron_day, status FROM cron WHERE parent_clname = ? ORDER BY nname ASC")
            .bind(&claims.sub)
            .fetch_all(&state.db)
            .await?
    };

    let jobs: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let id: String = r.try_get("nname").unwrap_or_default();
            let owner: String = r.try_get("parent_clname").unwrap_or_else(|_| "admin".to_string());
            let command: String = r.try_get("command").unwrap_or_default();
            let simple: String = r.try_get("simple_cron").unwrap_or_default();
            let schedule = if !simple.is_empty() {
                simple
            } else {
                let m: String = r.try_get("cron_minute").unwrap_or_else(|_| "*".to_string());
                let h: String = r.try_get("cron_hour").unwrap_or_else(|_| "*".to_string());
                let d: String = r.try_get("cron_day").unwrap_or_else(|_| "*".to_string());
                format!("{} {} {} * *", m, h, d)
            };
            let status_str: String = r.try_get("status").unwrap_or_else(|_| "on".to_string());
            json!({
                "id": id,
                "owner": owner,
                "command": command,
                "schedule": schedule,
                "status": status_str == "on" || status_str == "active" || status_str == "1"
            })
        })
        .collect();

    Ok(Json(json!({
        "success": true,
        "jobs": jobs
    })))
}

#[derive(Debug, Deserialize)]
pub struct CreateCronPayload {
    pub command: String,
    pub schedule: Option<String>,
}

/// `POST /api/v1/cron/jobs`
pub async fn cron_jobs_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<CreateCronPayload>,
) -> ApiResult<Value> {
    let id = format!("cron-{}", random_alphanumeric(8));
    let schedule = payload
        .schedule
        .unwrap_or_else(|| "0 * * * *".to_string());

    sqlx::query(
        "REPLACE INTO cron (nname, parent_clname, command, simple_cron, status)
         VALUES (?, ?, ?, ?, 'on')",
    )
    .bind(&id)
    .bind(&claims.sub)
    .bind(&payload.command)
    .bind(&schedule)
    .execute(&state.db)
    .await?;

    Ok(Json(json!({
        "success": true,
        "message": "Cron job created successfully",
        "id": id
    })))
}

#[derive(Debug, Deserialize)]
pub struct DeleteCronPayload {
    pub id: Option<String>,
}

/// `DELETE /api/v1/cron/jobs`
pub async fn cron_jobs_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<DeleteCronPayload>,
    body: Option<Json<DeleteCronPayload>>,
) -> ApiResult<Value> {
    let id = q
        .id
        .or_else(|| body.and_then(|b| b.0.id))
        .ok_or_else(|| ApiError::BadRequest("Cron ID is required".to_string()))?;

    if !claims.is_superadmin() {
        let is_owner = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM cron WHERE nname = ? AND parent_clname = ?",
        )
        .bind(&id)
        .bind(&claims.sub)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        if is_owner == 0 {
            return Err(ApiError::Forbidden(
                "You do not have permission to delete this cron task".to_string(),
            ));
        }
    }

    sqlx::query("DELETE FROM cron WHERE nname = ?")
        .bind(&id)
        .execute(&state.db)
        .await?;

    Ok(Json(json!({
        "success": true,
        "message": "Cron job deleted successfully"
    })))
}

/// `GET /api/v1/network/ips`
pub async fn network_ips_list(State(state): State<AppState>, claims: Claims) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let rows = sqlx::query("SELECT devname, ipaddr, netmask, status FROM ipaddress")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();

    let mut ips: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let interface: String = r.try_get("devname").unwrap_or_else(|_| "eth0".to_string());
            let ip: String = r.try_get("ipaddr").unwrap_or_else(|_| "127.0.0.1".to_string());
            let netmask: String = r.try_get("netmask").unwrap_or_else(|_| "255.255.255.0".to_string());
            let status_str: String = r.try_get("status").unwrap_or_else(|_| "on".to_string());
            json!({
                "interface": interface,
                "ip": ip,
                "netmask": netmask,
                "status": status_str == "on" || status_str == "active" || status_str == "1"
            })
        })
        .collect();

    if ips.is_empty() {
        ips.push(json!({
            "interface": "eth0",
            "ip": "127.0.0.1",
            "netmask": "255.255.255.0",
            "status": true
        }));
    }

    Ok(Json(json!({
        "success": true,
        "ips": ips
    })))
}

#[derive(Debug, Deserialize)]
pub struct DatabaseQueryPayload {
    pub database: String,
    pub query: String,
}

/// `POST /api/v1/databases/query`
pub async fn databases_query(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<DatabaseQueryPayload>,
) -> ApiResult<Value> {
    let db_name = payload.database.trim();
    sys::validate_ident(db_name, "database name")?;
    let query_str = payload.query.trim();
    if query_str.is_empty() {
        return Err(ApiError::BadRequest("SQL query cannot be empty".to_string()));
    }
    if query_str.len() > 32_768 {
        return Err(ApiError::BadRequest("SQL query exceeds maximum allowed size".to_string()));
    }

    // Ownership check for non-superadmin users
    if !claims.is_superadmin() {
        let owned: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM mysqldb WHERE (nname = ? OR dbname = ?) AND parent_clname = ?",
        )
        .bind(db_name)
        .bind(db_name)
        .bind(&claims.sub)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        if owned == 0 {
            return Err(ApiError::Forbidden(
                "You do not have permission to query this database".to_string(),
            ));
        }
    }

    let started = std::time::Instant::now();
    let lower = query_str.to_lowercase();
    let is_select = lower.starts_with("select")
        || lower.starts_with("show")
        || lower.starts_with("describe")
        || lower.starts_with("desc ")
        || lower.starts_with("explain")
        || lower.starts_with("pragma");

    // If running on MariaDB/MySQL, execute via mariadb/mysql CLI using MYSQL_PWD env (never CLI flag!)
    if state.cfg.database_url.starts_with("mysql://") {
        let pass_path = state.cfg.kloxo_etc_dir.join("conf/kloxo.pass");
        let db_pass = fs::read_to_string(&pass_path)
            .map(|s| s.trim().to_string())
            .unwrap_or_default();

        let cli_bin = if Path::new("/usr/bin/mariadb").exists() {
            "mariadb"
        } else {
            "mysql"
        };

        let mut cmd = Command::new(cli_bin);
        cmd.args([
            "-u",
            "kloxo",
            "-h",
            "127.0.0.1",
            "--batch",
            "--raw",
            "--default-character-set=utf8mb4",
            db_name,
            "-e",
            query_str,
        ]);
        if !db_pass.is_empty() {
            cmd.env("MYSQL_PWD", &db_pass);
        }

        let output = tokio::time::timeout(Duration::from_secs(15), cmd.output())
            .await
            .map_err(|_| ApiError::SystemExec("SQL query timed out after 15 seconds".to_string()))?
            .map_err(|e| ApiError::SystemExec(format!("Failed to execute {}: {}", cli_bin, e)))?;

        let duration_ms = started.elapsed().as_millis() as u64;
        if !output.status.success() {
            let err_msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(ApiError::BadRequest(if err_msg.is_empty() {
                "SQL execution failed".to_string()
            } else {
                err_msg
            }));
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let mut lines = stdout.lines();
        if is_select {
            if let Some(header_line) = lines.next() {
                let columns: Vec<String> = header_line.split('\t').map(|s| s.to_string()).collect();
                let mut rows: Vec<Value> = Vec::new();
                for line in lines.take(500) {
                    let vals: Vec<&str> = line.split('\t').collect();
                    let mut obj = serde_json::Map::new();
                    for (idx, col) in columns.iter().enumerate() {
                        let val = vals.get(idx).copied().unwrap_or("");
                        if val == "NULL" {
                            obj.insert(col.clone(), Value::Null);
                        } else {
                            obj.insert(col.clone(), Value::String(val.to_string()));
                        }
                    }
                    rows.push(Value::Object(obj));
                }
                let total_rows = rows.len();
                return Ok(Json(json!({
                    "success": true,
                    "type": "select",
                    "columns": columns,
                    "rows": rows,
                    "total_rows": total_rows,
                    "duration_ms": duration_ms
                })));
            }
            return Ok(Json(json!({
                "success": true,
                "type": "select",
                "columns": [],
                "rows": [],
                "total_rows": 0,
                "duration_ms": duration_ms
            })));
        }

        return Ok(Json(json!({
            "success": true,
            "type": "mutation",
            "affected_rows": 0,
            "duration_ms": duration_ms,
            "message": "Query executed successfully"
        })));
    }

    // Fallback for SQLite (local development / test environments)
    let duration_ms = started.elapsed().as_millis() as u64;
    if is_select {
        let rows = sqlx::query(query_str)
            .fetch_all(&state.db)
            .await
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        let mut columns: Vec<String> = Vec::new();
        let mut out_rows: Vec<Value> = Vec::new();
        for row in rows.iter().take(500) {
            use sqlx::Column;
            if columns.is_empty() {
                columns = row.columns().iter().map(|c| c.name().to_string()).collect();
            }
            let mut obj = serde_json::Map::new();
            for (i, col) in columns.iter().enumerate() {
                let val: Value = row
                    .try_get::<String, _>(i)
                    .map(Value::String)
                    .or_else(|_| row.try_get::<i64, _>(i).map(|n| json!(n)))
                    .or_else(|_| row.try_get::<f64, _>(i).map(|n| json!(n)))
                    .unwrap_or(Value::Null);
                obj.insert(col.clone(), val);
            }
            out_rows.push(Value::Object(obj));
        }
        let total_rows = out_rows.len();
        Ok(Json(json!({
            "success": true,
            "type": "select",
            "columns": columns,
            "rows": out_rows,
            "total_rows": total_rows,
            "duration_ms": duration_ms
        })))
    } else {
        let res = sqlx::query(query_str)
            .execute(&state.db)
            .await
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
        Ok(Json(json!({
            "success": true,
            "type": "mutation",
            "affected_rows": res.rows_affected(),
            "duration_ms": duration_ms,
            "message": format!("Query executed ({} rows affected)", res.rows_affected())
        })))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MailForwarderRecord {
    pub id: String,
    pub source: String,
    pub destination: String,
    #[serde(default = "default_owner")]
    pub owner: String,
}

fn default_owner() -> String {
    "admin".to_string()
}

#[derive(Debug, Deserialize)]
pub struct MailForwarderCreatePayload {
    pub source: String,
    pub destination: String,
}

#[derive(Debug, Deserialize)]
pub struct MailForwarderDeletePayload {
    #[serde(default)]
    pub id: Option<String>,
}

fn validate_email(raw: &str, label: &str) -> Result<String, ApiError> {
    let email = raw.trim().to_lowercase();
    let parts: Vec<&str> = email.split('@').collect();
    if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() || !parts[1].contains('.') {
        return Err(ApiError::BadRequest(format!("Invalid {} email address", label)));
    }
    if email.len() > 254 || email.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ApiError::BadRequest(format!("Invalid {} email characters", label)));
    }
    Ok(email)
}

/// `GET /api/v1/mail/forwarders`
pub async fn mail_forwarders_list(
    State(state): State<AppState>,
    claims: Claims,
) -> ApiResult<Value> {
    let path = state.cfg.kloxo_etc_dir.join("mail_forwarders.json");
    let all: Vec<MailForwarderRecord> = sys::read_json_store(&path, Vec::new());
    let forwarders: Vec<MailForwarderRecord> = if claims.is_superadmin() {
        all
    } else {
        all.into_iter().filter(|f| f.owner == claims.sub).collect()
    };

    Ok(Json(json!({
        "success": true,
        "forwarders": forwarders
    })))
}

/// `POST /api/v1/mail/forwarders`
pub async fn mail_forwarders_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<MailForwarderCreatePayload>,
) -> ApiResult<Value> {
    let source = validate_email(&payload.source, "source")?;
    let destination = validate_email(&payload.destination, "destination")?;
    if source == destination {
        return Err(ApiError::BadRequest(
            "Source and destination cannot be identical".to_string(),
        ));
    }

    let path = state.cfg.kloxo_etc_dir.join("mail_forwarders.json");
    let mut all: Vec<MailForwarderRecord> = sys::read_json_store(&path, Vec::new());
    if all
        .iter()
        .any(|f| f.source == source && f.destination == destination)
    {
        return Err(ApiError::BadRequest("Forwarder rule already exists".to_string()));
    }

    let record = MailForwarderRecord {
        id: format!("fwd_{}", random_alphanumeric(10)),
        source: source.clone(),
        destination: destination.clone(),
        owner: claims.sub.clone(),
    };
    all.push(record.clone());
    sys::write_json_store(&path, &all)?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Mail forwarder {} -> {} created", source, destination),
        "forwarder": record
    })))
}

/// `DELETE /api/v1/mail/forwarders`
pub async fn mail_forwarders_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<HashMap<String, String>>,
    body: Option<Json<MailForwarderDeletePayload>>,
) -> ApiResult<Value> {
    let id = body
        .and_then(|b| b.id.clone())
        .or_else(|| q.get("id").cloned())
        .ok_or_else(|| ApiError::BadRequest("Forwarder id is required".to_string()))?;

    let path = state.cfg.kloxo_etc_dir.join("mail_forwarders.json");
    let mut all: Vec<MailForwarderRecord> = sys::read_json_store(&path, Vec::new());
    let before = all.len();
    all.retain(|f| {
        if f.id != id {
            return true;
        }
        !claims.is_superadmin() && f.owner != claims.sub
    });

    if all.len() == before {
        return Err(ApiError::NotFound("Forwarder not found or access denied".to_string()));
    }

    sys::write_json_store(&path, &all)?;
    Ok(Json(json!({
        "success": true,
        "message": "Mail forwarder deleted successfully"
    })))
}

