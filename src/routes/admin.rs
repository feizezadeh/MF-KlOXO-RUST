use crate::auth::*;
use crate::config::*;
use crate::error::*;
use crate::sys;
use axum::{
    extract::{Query, State},
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sqlx::Row;
use std::{
    collections::HashMap,
    fs,
    path::Path,
};
use tokio::process::Command;

// ============================================================================
// 10. SETTINGS, PLANS, TICKETS, MESSAGES, SSH, WATCHDOG, LXGUARD, SWITCH, TIMEZONE
// ============================================================================

/// `GET /api/v1/system/settings`
pub async fn system_settings_get(State(state): State<AppState>, _claims: Claims) -> ApiResult<Value> {
    let path = state.cfg.kloxo_etc_dir.join("panel_settings.json");
    let defaults = json!({
        "panel_title": "Mfklixo Cloud Control Panel",
        "contact_email": "admin@hostspectra.com",
        "language": "en",
        "scavenge_time": 3600,
        "session_timeout": 7200,
        "download_limit_kb": 0,
        "dir_indexes": "index.php, index.html, index.htm, default.html",
        "default_domain": sys::read_hostname(),
        "custom_logo_url": "",
        "maintenance": false,
        "login_captcha": false,
        "two_factor_auth": false,
        "auto_backup_schedule": "daily",
        "auto_backup_destination": "local"
    });
    let settings = sys::read_json_store(&path, defaults);

    Ok(Json(json!({
        "success": true,
        "settings": settings
    })))
}

/// `POST /api/v1/system/settings`
pub async fn system_settings_save(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let path = state.cfg.kloxo_etc_dir.join("panel_settings.json");
    let mut current: serde_json::Map<String, Value> =
        sys::read_json_store(&path, serde_json::Map::new());

    if let Some(obj) = payload.as_object() {
        for (k, v) in obj {
            current.insert(k.clone(), v.clone());
        }
    }
    sys::write_json_store(&path, &current)?;

    Ok(Json(json!({
        "success": true,
        "message": "Settings saved successfully",
        "settings": current
    })))
}

/// `GET /api/v1/system/plans`
pub async fn system_plans_list(State(state): State<AppState>, _claims: Claims) -> ApiResult<Value> {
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

    Ok(Json(json!({
        "success": true,
        "plans": plans
    })))
}

/// `POST /api/v1/system/plans`
pub async fn system_plans_save(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() && !claims.is_reseller() {
        return Err(ApiError::Forbidden("Superadmin or Reseller role required".to_string()));
    }
    let name = payload
        .get("name")
        .or_else(|| payload.get("plan_name"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError::BadRequest("Plan name is required".to_string()))?
        .trim()
        .to_string();

    if name.is_empty() {
        return Err(ApiError::BadRequest("Plan name cannot be empty".to_string()));
    }

    let plan_type = payload
        .get("plan_type")
        .or_else(|| payload.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("customer")
        .to_string();

    let path = state.cfg.kloxo_etc_dir.join("plans.json");
    let mut plans: Vec<Value> = sys::read_json_store(&path, Vec::new());
    plans.retain(|p| p.get("name").and_then(|v| v.as_str()) != Some(&name));

    let plan_obj = json!({
        "name": name,
        "plan_type": plan_type,
        "disk_mb": payload.get("disk_mb").or_else(|| payload.get("max_quota_mb")).and_then(|v| v.as_i64()).unwrap_or(10240),
        "traffic_mb": payload.get("traffic_mb").or_else(|| payload.get("max_traffic_mb")).and_then(|v| v.as_i64()).unwrap_or(102400),
        "domains": payload.get("domains").or_else(|| payload.get("max_domains")).and_then(|v| v.as_i64()).unwrap_or(5),
        "subdomains": payload.get("subdomains").and_then(|v| v.as_i64()).unwrap_or(10),
        "mail_accounts": payload.get("mail_accounts").and_then(|v| v.as_i64()).unwrap_or(10),
        "mysql_dbs": payload.get("mysql_dbs").and_then(|v| v.as_i64()).unwrap_or(5),
        "ftp_users": payload.get("ftp_users").and_then(|v| v.as_i64()).unwrap_or(5),
        "is_default": payload.get("is_default").and_then(|v| v.as_bool()).unwrap_or(false)
    });
    plans.push(plan_obj);
    sys::write_json_store(&path, &plans)?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Resource plan {} saved successfully", name),
        "plans": plans
    })))
}

/// `DELETE /api/v1/system/plans`
pub async fn system_plans_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<HashMap<String, String>>,
    body: Option<Json<Value>>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let name = q
        .get("name")
        .cloned()
        .or_else(|| {
            body.and_then(|b| {
                b.0.get("name")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
        })
        .ok_or_else(|| ApiError::BadRequest("Plan name is required".to_string()))?;

    let path = state.cfg.kloxo_etc_dir.join("plans.json");
    let mut plans: Vec<Value> = sys::read_json_store(&path, Vec::new());
    plans.retain(|p| p.get("name").and_then(|v| v.as_str()) != Some(&name));
    sys::write_json_store(&path, &plans)?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Resource plan {} deleted", name),
        "plans": plans
    })))
}

/// `GET /api/v1/support/tickets`
pub async fn support_tickets_list(State(state): State<AppState>, _claims: Claims) -> ApiResult<Value> {
    let path = state.cfg.kloxo_etc_dir.join("tickets.json");
    let tickets: Vec<Value> = sys::read_json_store(&path, Vec::new());
    Ok(Json(json!({
        "success": true,
        "tickets": tickets
    })))
}

/// `POST /api/v1/support/tickets`
pub async fn support_tickets_create(
    State(state): State<AppState>,
    _claims: Claims,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    let subject = payload
        .get("subject")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError::BadRequest("Subject is required".to_string()))?;
    let message = payload
        .get("message")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError::BadRequest("Message is required".to_string()))?;

    let path = state.cfg.kloxo_etc_dir.join("tickets.json");
    let mut tickets: Vec<Value> = sys::read_json_store(&path, Vec::new());
    let id = format!("TKT-{}", random_alphanumeric(6).to_uppercase());
    let now = Utc::now().to_rfc3339();

    let ticket = json!({
        "id": id,
        "ticket_id": id,
        "subject": subject,
        "message": message,
        "status": "open",
        "priority": payload.get("priority").and_then(|v| v.as_str()).unwrap_or("medium"),
        "category": payload.get("category").and_then(|v| v.as_str()).unwrap_or("general"),
        "created_at": now,
        "updated_at": now,
        "replies": []
    });
    tickets.insert(0, ticket.clone());
    sys::write_json_store(&path, &tickets)?;

    Ok(Json(json!({
        "success": true,
        "message": "Ticket created successfully",
        "ticket": ticket
    })))
}

/// `GET /api/v1/support/messages`
pub async fn support_messages_list(
    State(state): State<AppState>,
    _claims: Claims,
) -> ApiResult<Value> {
    let path = state.cfg.kloxo_etc_dir.join("messages.json");
    let messages: Vec<Value> = sys::read_json_store(&path, Vec::new());
    Ok(Json(json!({
        "success": true,
        "messages": messages
    })))
}

/// `POST /api/v1/support/messages`
pub async fn support_messages_create(
    State(state): State<AppState>,
    _claims: Claims,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    let title = payload
        .get("title")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError::BadRequest("Title is required".to_string()))?;
    let content = payload
        .get("content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError::BadRequest("Content is required".to_string()))?;

    let path = state.cfg.kloxo_etc_dir.join("messages.json");
    let mut messages: Vec<Value> = sys::read_json_store(&path, Vec::new());
    let item = json!({
        "id": format!("MSG-{}", random_alphanumeric(6)),
        "title": title,
        "content": content,
        "type": payload.get("type").and_then(|v| v.as_str()).unwrap_or("info"),
        "target": payload.get("target").and_then(|v| v.as_str()).unwrap_or("all"),
        "created_at": Utc::now().to_rfc3339()
    });
    messages.insert(0, item.clone());
    sys::write_json_store(&path, &messages)?;

    Ok(Json(json!({
        "success": true,
        "message": "Announcement broadcast successfully",
        "message_item": item
    })))
}

/// `GET /api/v1/security/ssh-config`
pub async fn security_ssh_get(State(state): State<AppState>, claims: Claims) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let path = state.cfg.kloxo_etc_dir.join("ssh_config.json");
    let default_cfg = json!({
        "port": 22,
        "permit_root_login": "yes",
        "password_authentication": "yes",
        "pubkey_authentication": "yes"
    });
    let config = sys::read_json_store(&path, default_cfg);

    Ok(Json(json!({
        "success": true,
        "config": config
    })))
}

/// `POST /api/v1/security/ssh-config`
pub async fn security_ssh_save(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let port = payload.get("port").and_then(|v| v.as_u64()).unwrap_or(22);
    let permit_root = match payload.get("permit_root_login") {
        Some(Value::Bool(b)) => if *b { "yes" } else { "no" }.to_string(),
        Some(Value::String(s)) => s.clone(),
        _ => "yes".to_string(),
    };
    let pass_auth = match payload.get("password_authentication").or_else(|| payload.get("password_auth")) {
        Some(Value::Bool(b)) => if *b { "yes" } else { "no" }.to_string(),
        Some(Value::String(s)) => s.clone(),
        _ => "yes".to_string(),
    };
    let pubkey_auth = payload
        .get("pubkey_authentication")
        .and_then(|v| v.as_str())
        .unwrap_or("yes")
        .to_string();

    let config = json!({
        "port": port,
        "permit_root_login": permit_root,
        "password_authentication": pass_auth,
        "pubkey_authentication": pubkey_auth
    });

    let path = state.cfg.kloxo_etc_dir.join("ssh_config.json");
    sys::write_json_store(&path, &config)?;

    let sshd_dropin = format!(
        "# Managed by Mfklixo Rust Core\nPort {}\nPermitRootLogin {}\nPasswordAuthentication {}\nPubkeyAuthentication {}\n",
        port, permit_root, pass_auth, pubkey_auth
    );
    if Path::new("/etc/ssh/sshd_config.d").exists() {
        let _ = fs::write("/etc/ssh/sshd_config.d/99-kloxo-ssh.conf", sshd_dropin);
        let _ = Command::new("systemctl").args(["reload", "ssh"]).output().await;
    }

    Ok(Json(json!({
        "success": true,
        "message": "SSH configuration updated successfully",
        "config": config
    })))
}

/// `GET /api/v1/security/watchdog`
pub async fn security_watchdog_get(
    State(state): State<AppState>,
    claims: Claims,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let path = state.cfg.kloxo_etc_dir.join("watchdog_config.json");
    let default_cfg = json!({
        "active": true,
        "enabled": true,
        "interval_seconds": 180,
        "auto_recovery": true,
        "monitored_services": [
            { "name": "Web Server (Nginx)", "service": "nginx", "active": true },
            { "name": "PHP FastCGI (kloxo-php)", "service": "php8.5-fpm", "active": true },
            { "name": "MariaDB Database", "service": "mariadb", "active": true },
            { "name": "DNS Server (BIND 9)", "service": "named", "active": true },
            { "name": "FTP Server (Pure-FTPd)", "service": "pure-ftpd", "active": true }
        ]
    });
    let mut cfg = sys::read_json_store(&path, default_cfg);
    let alerts = state.watchdog_alerts.read().await.clone();
    if let Some(obj) = cfg.as_object_mut() {
        obj.insert("alerts".to_string(), json!(alerts));
    }

    Ok(Json(json!({
        "success": true,
        "status": cfg
    })))
}

/// `POST /api/v1/security/watchdog`
pub async fn security_watchdog_post(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let path = state.cfg.kloxo_etc_dir.join("watchdog_config.json");
    let mut current: Value = sys::read_json_store(&path, json!({ "active": true, "enabled": true }));

    let action = payload
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("update");

    if let Some(obj) = current.as_object_mut() {
        match action {
            "enable" => {
                obj.insert("active".to_string(), json!(true));
                obj.insert("enabled".to_string(), json!(true));
            }
            "disable" => {
                obj.insert("active".to_string(), json!(false));
                obj.insert("enabled".to_string(), json!(false));
            }
            _ => {
                if let Some(p_obj) = payload.as_object() {
                    for (k, v) in p_obj {
                        obj.insert(k.clone(), v.clone());
                    }
                }
            }
        }
    }
    sys::write_json_store(&path, &current)?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Watchdog service {} executed successfully", action),
        "status": current
    })))
}

/// `GET /api/v1/security/lxguard`
pub async fn security_lxguard_get(
    State(state): State<AppState>,
    claims: Claims,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let path = state.cfg.kloxo_etc_dir.join("lxguard.json");
    let data: Value = sys::read_json_store(
        &path,
        json!({
            "events": [],
            "whitelisted": ["127.0.0.1"],
            "blacklisted": []
        }),
    );

    Ok(Json(json!({
        "success": true,
        "events": data.get("events").cloned().unwrap_or_else(|| json!([])),
        "whitelisted": data.get("whitelisted").cloned().unwrap_or_else(|| json!([])),
        "blacklisted": data.get("blacklisted").cloned().unwrap_or_else(|| json!([]))
    })))
}

/// `POST /api/v1/security/lxguard`
pub async fn security_lxguard_post(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let action = payload
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("whitelist");
    let ip = payload
        .get("ip")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError::BadRequest("IP address is required".to_string()))?;

    let path = state.cfg.kloxo_etc_dir.join("lxguard.json");
    let mut data: Value = sys::read_json_store(
        &path,
        json!({ "events": [], "whitelisted": ["127.0.0.1"], "blacklisted": [] }),
    );

    let mut wl: Vec<String> = data
        .get("whitelisted")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();
    let mut bl: Vec<String> = data
        .get("blacklisted")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    match action {
        "whitelist" => {
            bl.retain(|x| x != ip);
            if !wl.contains(&ip.to_string()) {
                wl.push(ip.to_string());
            }
        }
        "blacklist" => {
            wl.retain(|x| x != ip);
            if !bl.contains(&ip.to_string()) {
                bl.push(ip.to_string());
            }
        }
        "unblock" => {
            bl.retain(|x| x != ip);
        }
        _ => {}
    }

    data["whitelisted"] = json!(wl);
    data["blacklisted"] = json!(bl);
    sys::write_json_store(&path, &data)?;

    Ok(Json(json!({
        "success": true,
        "message": format!("LxGuard action {} performed on {}", action, ip)
    })))
}

/// `GET /api/v1/server/switch-program`
pub async fn server_switch_program_get(
    State(state): State<AppState>,
    _claims: Claims,
) -> ApiResult<Value> {
    let path = state.cfg.kloxo_etc_dir.join("switch_program.json");
    let current = sys::read_json_store(
        &path,
        json!({
            "web": "apache_nginx",
            "php": "php-fpm",
            "dns": "bind9",
            "ftp": "pure-ftpd"
        }),
    );

    let web = current.get("web").and_then(|v| v.as_str()).unwrap_or("apache_nginx");
    let php = current.get("php").and_then(|v| v.as_str()).unwrap_or("php-fpm");
    let dns = current.get("dns").and_then(|v| v.as_str()).unwrap_or("bind9");
    let ftp = current.get("ftp").and_then(|v| v.as_str()).unwrap_or("pure-ftpd");

    let programs = json!({
        "web_engine": web,
        "available_web_engines": ["apache_nginx", "nginx", "apache2", "lighttpd"],
        "php_engine": php,
        "available_php_engines": ["php-fpm", "fastcgi", "cgi"],
        "dns_engine": dns,
        "available_dns_engines": ["bind9", "nsd"],
        "ftp_engine": ftp,
        "available_ftp_engines": ["pure-ftpd", "vsftpd"]
    });

    Ok(Json(json!({
        "success": true,
        "programs": programs,
        "current": current,
        "available": {
            "web": ["apache_nginx", "nginx", "apache2", "lighttpd"],
            "php": ["php-fpm", "fastcgi", "cgi"],
            "dns": ["bind9", "nsd"],
            "ftp": ["pure-ftpd", "vsftpd"]
        }
    })))
}

/// `POST /api/v1/server/switch-program`
pub async fn server_switch_program_post(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let category = payload
        .get("category")
        .and_then(|v| v.as_str())
        .unwrap_or("web");
    let program = payload
        .get("program")
        .and_then(|v| v.as_str())
        .unwrap_or("nginx");

    let path = state.cfg.kloxo_etc_dir.join("switch_program.json");
    let mut current: Value = sys::read_json_store(
        &path,
        json!({ "web": "nginx", "php": "php-fpm", "dns": "bind" }),
    );
    current[category] = json!(program);
    sys::write_json_store(&path, &current)?;

    Ok(Json(json!({
        "success": true,
        "message": format!("Switched {} server engine to {}", category, program),
        "current": current
    })))
}

/// `GET /api/v1/server/timezone`
pub async fn server_timezone_get(State(state): State<AppState>, _claims: Claims) -> ApiResult<Value> {
    let path = state.cfg.kloxo_etc_dir.join("timezone.json");
    let tz: String = sys::read_json_store(&path, "UTC".to_string());

    Ok(Json(json!({
        "success": true,
        "timezone": tz,
        "available_timezones": [
            "UTC", "Asia/Tehran", "Europe/London", "Europe/Berlin",
            "America/New_York", "America/Chicago", "America/Los_Angeles",
            "Asia/Dubai", "Asia/Tokyo", "Asia/Singapore"
        ]
    })))
}


/// `POST /api/v1/server/timezone`
pub async fn server_timezone_post(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let tz = payload
        .get("timezone")
        .and_then(|v| v.as_str())
        .unwrap_or("UTC");

    let path = state.cfg.kloxo_etc_dir.join("timezone.json");
    sys::write_json_store(&path, &tz)?;
    let _ = Command::new("timedatectl")
        .args(["set-timezone", tz])
        .output()
        .await;

    Ok(Json(json!({
        "success": true,
        "message": format!("Server timezone updated to {}", tz),
        "timezone": tz
    })))
}

/// `GET /api/v1/mail/queue`
pub async fn mail_queue_get(_claims: Claims) -> ApiResult<Value> {
    Ok(Json(json!({
        "success": true,
        "queue": [],
        "total_messages": 0
    })))
}

/// `POST /api/v1/mail/queue`
pub async fn mail_queue_post(_claims: Claims, Json(payload): Json<Value>) -> ApiResult<Value> {
    let action = payload
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("flush");

    Ok(Json(json!({
        "success": true,
        "message": format!("Mail queue action {} completed", action)
    })))
}

/// `GET /api/v1/mail/server-config`
pub async fn mail_server_config_get(
    State(state): State<AppState>,
    _claims: Claims,
) -> ApiResult<Value> {
    let path = state.cfg.kloxo_etc_dir.join("mail_server_config.json");
    let cfg = sys::read_json_store(
        &path,
        json!({
            "max_message_size_mb": 50,
            "smtp_port": 25,
            "enable_spamassassin": true,
            "enable_clamav": true,
            "myhostname": sys::read_hostname()
        }),
    );

    Ok(Json(json!({
        "success": true,
        "config": cfg
    })))
}

/// `POST /api/v1/mail/server-config`
pub async fn mail_server_config_post(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let path = state.cfg.kloxo_etc_dir.join("mail_server_config.json");
    sys::write_json_store(&path, &payload)?;

    Ok(Json(json!({
        "success": true,
        "message": "Mail server configuration updated successfully",
        "config": payload
    })))
}

/// `GET /api/v1/system/skeleton`
pub async fn system_skeleton_get(State(state): State<AppState>, _claims: Claims) -> ApiResult<Value> {
    let path = state.cfg.kloxo_etc_dir.join("skeleton_files.json");
    let files = sys::read_json_store(
        &path,
        json!([
            { "path": "public_html/index.html", "content": "<html><body><h1>Welcome to your new domain on Mfklixo</h1></body></html>" },
            { "path": "public_html/robots.txt", "content": "User-agent: *\nAllow: /\n" }
        ]),
    );

    Ok(Json(json!({
        "success": true,
        "skeleton_files": files
    })))
}

/// `POST /api/v1/system/skeleton`
pub async fn system_skeleton_post(
    State(state): State<AppState>,
    _claims: Claims,
    Json(payload): Json<Value>,
) -> ApiResult<Value> {
    let path = state.cfg.kloxo_etc_dir.join("skeleton_files.json");
    let files = payload.get("files").cloned().unwrap_or_else(|| json!([]));
    sys::write_json_store(&path, &files)?;

    Ok(Json(json!({
        "success": true,
        "message": "Skeleton directory template updated successfully"
    })))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRuleRecord {
    pub id: String,
    pub port: u16,
    pub action: String,
    pub protocol: String,
    pub status: bool,
    pub description: String,
}

#[derive(Debug, Deserialize)]
pub struct FirewallRuleCreatePayload {
    pub port: u16,
    pub protocol: String,
    pub action: String,
    #[serde(default)]
    pub description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct FirewallRuleDeletePayload {
    #[serde(default)]
    pub id: Option<String>,
}

fn default_firewall_rules() -> Vec<FirewallRuleRecord> {
    vec![
        FirewallRuleRecord {
            id: "fw_ssh".to_string(),
            port: 22,
            action: "allow".to_string(),
            protocol: "TCP".to_string(),
            status: true,
            description: "SSH Administration".to_string(),
        },
        FirewallRuleRecord {
            id: "fw_http".to_string(),
            port: 80,
            action: "allow".to_string(),
            protocol: "TCP".to_string(),
            status: true,
            description: "HTTP Web Traffic".to_string(),
        },
        FirewallRuleRecord {
            id: "fw_https".to_string(),
            port: 443,
            action: "allow".to_string(),
            protocol: "TCP".to_string(),
            status: true,
            description: "HTTPS Web Traffic".to_string(),
        },
        FirewallRuleRecord {
            id: "fw_panel_https".to_string(),
            port: 7777,
            action: "allow".to_string(),
            protocol: "TCP".to_string(),
            status: true,
            description: "Mfklixo Control Panel (HTTPS)".to_string(),
        },
    ]
}

/// `GET /api/v1/security/firewall`
pub async fn security_firewall_list(
    State(state): State<AppState>,
    claims: Claims,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let path = state.cfg.kloxo_etc_dir.join("firewall_rules.json");
    let rules: Vec<FirewallRuleRecord> = sys::read_json_store(&path, default_firewall_rules());
    Ok(Json(json!({
        "success": true,
        "rules": rules
    })))
}

/// `POST /api/v1/security/firewall`
pub async fn security_firewall_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<FirewallRuleCreatePayload>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    if payload.port == 0 {
        return Err(ApiError::BadRequest("Port must be between 1 and 65535".to_string()));
    }
    let protocol = payload.protocol.trim().to_uppercase();
    if !matches!(protocol.as_str(), "TCP" | "UDP" | "BOTH") {
        return Err(ApiError::BadRequest(
            "Protocol must be TCP, UDP, or BOTH".to_string(),
        ));
    }
    let action = payload.action.trim().to_lowercase();
    if !matches!(action.as_str(), "allow" | "deny") {
        return Err(ApiError::BadRequest(
            "Action must be allow or deny".to_string(),
        ));
    }

    let description = payload
        .description
        .unwrap_or_else(|| format!("Port {} Traffic", payload.port))
        .trim()
        .to_string();

    let path = state.cfg.kloxo_etc_dir.join("firewall_rules.json");
    let mut rules: Vec<FirewallRuleRecord> = sys::read_json_store(&path, default_firewall_rules());
    let rule = FirewallRuleRecord {
        id: format!("fw_{}", random_alphanumeric(8)),
        port: payload.port,
        action: action.clone(),
        protocol: protocol.clone(),
        status: true,
        description,
    };
    rules.push(rule.clone());
    sys::write_json_store(&path, &rules)?;

    // Apply via UFW if installed
    let ufw_spec = if protocol == "BOTH" {
        payload.port.to_string()
    } else {
        format!("{}/{}", payload.port, protocol.to_lowercase())
    };
    let _ = Command::new("ufw").args([action.as_str(), &ufw_spec]).output().await;

    Ok(Json(json!({
        "success": true,
        "message": format!("Firewall rule {} {} created", action.to_uppercase(), ufw_spec),
        "rule": rule
    })))
}

/// `DELETE /api/v1/security/firewall`
pub async fn security_firewall_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<HashMap<String, String>>,
    body: Option<Json<FirewallRuleDeletePayload>>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let id = body
        .and_then(|b| b.id.clone())
        .or_else(|| q.get("id").cloned())
        .ok_or_else(|| ApiError::BadRequest("Rule id is required".to_string()))?;

    let path = state.cfg.kloxo_etc_dir.join("firewall_rules.json");
    let mut rules: Vec<FirewallRuleRecord> = sys::read_json_store(&path, default_firewall_rules());
    let removed = rules.iter().find(|r| r.id == id).cloned();
    let Some(rule) = removed else {
        return Err(ApiError::NotFound("Firewall rule not found".to_string()));
    };
    rules.retain(|r| r.id != id);
    sys::write_json_store(&path, &rules)?;

    let ufw_spec = if rule.protocol == "BOTH" {
        rule.port.to_string()
    } else {
        format!("{}/{}", rule.port, rule.protocol.to_lowercase())
    };
    let _ = Command::new("ufw")
        .args(["delete", rule.action.as_str(), &ufw_spec])
        .output()
        .await;

    Ok(Json(json!({
        "success": true,
        "message": "Firewall rule removed"
    })))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedIpRecord {
    pub id: String,
    pub ip: String,
}

#[derive(Debug, Deserialize)]
pub struct BlockedIpPayload {
    #[serde(default)]
    pub ip: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
}

/// `GET /api/v1/security/blocked-ips`
pub async fn security_blocked_ips_list(
    State(state): State<AppState>,
    claims: Claims,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let path = state.cfg.kloxo_etc_dir.join("blocked_ips.json");
    let blocked_ips: Vec<BlockedIpRecord> = sys::read_json_store(&path, Vec::new());
    Ok(Json(json!({
        "success": true,
        "blocked_ips": blocked_ips
    })))
}

/// `POST /api/v1/security/blocked-ips`
pub async fn security_blocked_ips_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<BlockedIpPayload>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let raw_ip = payload
        .ip
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_string();
    let parsed_ip: std::net::IpAddr = raw_ip
        .parse()
        .map_err(|_| ApiError::BadRequest("Invalid IPv4 or IPv6 address".to_string()))?;
    if parsed_ip.is_loopback() {
        return Err(ApiError::BadRequest(
            "Refusing to block loopback address".to_string(),
        ));
    }
    let ip_str = parsed_ip.to_string();

    let path = state.cfg.kloxo_etc_dir.join("blocked_ips.json");
    let mut blocked_ips: Vec<BlockedIpRecord> = sys::read_json_store(&path, Vec::new());
    if blocked_ips.iter().any(|b| b.ip == ip_str) {
        return Err(ApiError::BadRequest(format!("IP {} is already blocked", ip_str)));
    }

    let record = BlockedIpRecord {
        id: format!("ip_{}", random_alphanumeric(8)),
        ip: ip_str.clone(),
    };
    blocked_ips.push(record.clone());
    sys::write_json_store(&path, &blocked_ips)?;

    // Apply via ufw / iptables if available
    let _ = Command::new("ufw")
        .args(["insert", "1", "deny", "from", &ip_str, "to", "any"])
        .output()
        .await;

    Ok(Json(json!({
        "success": true,
        "message": format!("IP {} blocked successfully", ip_str),
        "blocked_ip": record
    })))
}

/// `DELETE /api/v1/security/blocked-ips`
pub async fn security_blocked_ips_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<HashMap<String, String>>,
    body: Option<Json<BlockedIpPayload>>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() {
        return Err(ApiError::Forbidden("Superadmin role required".to_string()));
    }
    let target_ip = body
        .as_ref()
        .and_then(|b| b.ip.clone())
        .or_else(|| q.get("ip").cloned());
    let target_id = body
        .as_ref()
        .and_then(|b| b.id.clone())
        .or_else(|| q.get("id").cloned());

    if target_ip.is_none() && target_id.is_none() {
        return Err(ApiError::BadRequest("IP or id is required".to_string()));
    }

    let path = state.cfg.kloxo_etc_dir.join("blocked_ips.json");
    let mut blocked_ips: Vec<BlockedIpRecord> = sys::read_json_store(&path, Vec::new());
    let removed = blocked_ips
        .iter()
        .find(|b| {
            target_ip.as_deref() == Some(b.ip.as_str())
                || target_id.as_deref() == Some(b.id.as_str())
        })
        .cloned();
    let Some(entry) = removed else {
        return Err(ApiError::NotFound("Blocked IP entry not found".to_string()));
    };

    blocked_ips.retain(|b| b.id != entry.id);
    sys::write_json_store(&path, &blocked_ips)?;

    let _ = Command::new("ufw")
        .args(["delete", "deny", "from", &entry.ip, "to", "any"])
        .output()
        .await;

    Ok(Json(json!({
        "success": true,
        "message": format!("IP {} unblocked successfully", entry.ip)
    })))
}

