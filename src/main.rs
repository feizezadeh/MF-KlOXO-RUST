//! # Mfklixo Core v1.2.0 — Unified Rust Backend, System Daemon & Legacy SSO Bridge

pub mod auth;
pub mod config;
pub mod error;
pub mod routes;
pub mod sys;

use crate::config::{ensure_database_schema, load_or_init_jwt_secret, AppConfig, AppState};
use crate::routes::*;
use axum::{
    extract::Request,
    http::{header, HeaderValue, Method},
    middleware::Next,
    response::Response,
    routing::{delete, get, post},
    Router,
};
use chrono::Utc;
use serde_json::{json, Value};
use sqlx::any::AnyPoolOptions;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::Duration,
};
use tokio::{process::Command, sync::RwLock};
use tower_http::{compression::CompressionLayer, cors::CorsLayer, trace::TraceLayer};
use tracing::info;

// ============================================================================
// 11. TOKIO BACKGROUND WATCHDOG WORKER
// ============================================================================

async fn background_watchdog_worker(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    loop {
        interval.tick().await;
        let path = state.cfg.kloxo_etc_dir.join("watchdog_config.json");
        let cfg: Value = sys::read_json_store(&path, json!({ "active": true, "auto_recovery": true }));

        let enabled = cfg
            .get("active")
            .or_else(|| cfg.get("enabled"))
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        if !enabled {
            continue;
        }

        if let Some(services) = cfg.get("monitored_services").and_then(|v| v.as_array()) {
            for item in services {
                let is_monitored = item.get("active").and_then(|v| v.as_bool()).unwrap_or(true);
                let Some(svc_name) = item.get("service").and_then(|v| v.as_str()) else {
                    continue;
                };
                if is_monitored && !sys::is_service_active(svc_name).await {
                    let _ = Command::new("systemctl")
                        .args(["restart", svc_name])
                        .output()
                        .await;
                    let mut alerts = state.watchdog_alerts.write().await;
                    if alerts.len() >= 50 {
                        alerts.pop();
                    }
                    alerts.insert(
                        0,
                        json!({
                            "service": svc_name,
                            "event": "auto_restart",
                            "timestamp": Utc::now().to_rfc3339()
                        }),
                    );
                }
            }
        }
    }
}

// ============================================================================
// 12. ROUTER ASSEMBLY & MAIN ENTRYPOINT
// ============================================================================

fn build_v1_router() -> Router<AppState> {
    Router::new()
        .route("/", get(api_root))
        // Auth & SSO
        .route("/auth/login", post(auth_login))
        .route("/auth/impersonate", post(auth_impersonate))
        .route("/auth/me", get(auth_me))
        .route("/auth/sso", get(legacy_sso_bridge))
        // System Status, Quotas, Processes, Command Center, Components, Services, Logs & PHPInfo
        .route("/system/status", get(system_status))
        .route("/system/quotas", get(system_quotas))
        .route("/system/processes", get(system_processes))
        .route("/system/processes/kill", post(system_processes_kill))
        .route("/system/command-center", post(system_command_center))
        .route("/system/components", get(system_components))
        .route("/system/services", get(system_services))
        .route("/system/services/action", post(system_services_action))
        .route("/system/services/control", post(system_services_action))
        .route("/system/logs", get(system_logs))
        .route("/system/phpinfo", get(system_phpinfo))
        .route("/system/php-config", get(system_php_config_get).post(system_php_config_post))
        .route("/system/action-logs", get(system_action_logs))
        .route("/system/modules", get(system_modules))
        // PHP Version & Module Management
        .route("/php/versions", get(php_versions_list))
        .route("/php/switch-version", post(php_switch_version))
        .route("/php/modules", get(php_modules_list))
        .route("/php/modules/toggle", post(php_modules_toggle))
        .route("/php/modules/batch-install", post(php_modules_batch_install))
        .route("/php/ini", get(php_ini_get).post(php_ini_post))
        // Settings, Plans, Skeleton, Tickets & Messages
        .route("/system/settings", get(system_settings_get).post(system_settings_save))
        .route(
            "/system/plans",
            get(system_plans_list)
                .post(system_plans_save)
                .delete(system_plans_delete),
        )
        .route("/system/skeleton", get(system_skeleton_get).post(system_skeleton_post))
        .route("/system/tickets", get(support_tickets_list).post(support_tickets_create))
        .route("/support/tickets", get(support_tickets_list).post(support_tickets_create))
        .route("/support/messages", get(support_messages_list).post(support_messages_create))
        // Domains, Apps, Databases, Mail, FTP, Clients, Cron & Network IPs
        .route(
            "/apps",
            get(apps_list)
                .post(apps_create)
                .delete(apps_delete),
        )
        .route("/apps/action", post(apps_action))
        .route(
            "/domains",
            get(domains_list)
                .post(domains_create)
                .delete(domains_delete),
        )
        .route(
            "/subdomains",
            get(subdomains_list)
                .post(subdomains_create)
                .delete(subdomains_delete),
        )
        .route(
            "/databases",
            get(databases_list)
                .post(databases_create)
                .delete(databases_delete),
        )
        .route("/databases/query", post(databases_query))
        .route(
            "/mail/accounts",
            get(mail_accounts_list)
                .post(mail_accounts_create)
                .delete(mail_accounts_delete),
        )
        .route(
            "/mail/forwarders",
            get(mail_forwarders_list)
                .post(mail_forwarders_create)
                .delete(mail_forwarders_delete),
        )
        .route("/mail/queue", get(mail_queue_get).post(mail_queue_post))
        .route(
            "/mail/server-config",
            get(mail_server_config_get).post(mail_server_config_post),
        )
        .route(
            "/ftp/users",
            get(ftp_users_list)
                .post(ftp_users_create)
                .delete(ftp_users_delete),
        )
        .route(
            "/clients",
            get(clients_list)
                .post(clients_create)
                .delete(clients_delete),
        )
        .route(
            "/cron/jobs",
            get(cron_jobs_list)
                .post(cron_jobs_create)
                .delete(cron_jobs_delete),
        )
        .route("/network/ips", get(network_ips_list))
        // Complete File Manager (12 Operations)
        .route("/files", get(files_list).delete(files_delete))
        .route("/files/list", get(files_list))
        .route("/files/create", post(files_create))
        .route("/files/content", post(files_read_content).get(files_list))
        .route("/files/save", post(files_save))
        .route("/files/upload", post(files_upload))
        .route("/files/download", get(files_download))
        .route("/files/extract", post(files_extract))
        .route("/files/compress", post(files_compress))
        .route("/files/rename", post(files_rename))
        .route("/files/chmod", post(files_chmod))
        .route("/files/permissions", post(files_chmod))
        .route("/files/move", post(files_move))
        .route("/files/copy", post(files_copy))
        .route("/files/delete", delete(files_delete))
        // DNS Zones & Records
        .route(
            "/dns/zones",
            get(dns_zones_list)
                .post(dns_zones_create)
                .delete(dns_zones_delete),
        )
        .route(
            "/dns/records",
            get(dns_records_list)
                .post(dns_records_create)
                .delete(dns_records_delete),
        )
        // Backups
        .route(
            "/backups",
            get(backups_list).delete(backups_delete),
        )
        .route("/backups/create", post(backups_create))
        // SSL & Let's Encrypt
        .route(
            "/ssl/certificates",
            get(ssl_certificates_list)
                .post(ssl_certificates_create)
                .delete(ssl_certificates_delete),
        )
        .route("/ssl/renew", post(ssl_certificates_renew))
        // CustomBuild (DirectAdmin Style)
        .route("/custombuild/status", get(custombuild_status_get))
        .route(
            "/custombuild/options",
            get(custombuild_options_get).post(custombuild_options_post),
        )
        .route("/custombuild/action", post(custombuild_action_post))
        // Security & Server Actions
        .route(
            "/security/firewall",
            get(security_firewall_list)
                .post(security_firewall_create)
                .delete(security_firewall_delete),
        )
        .route(
            "/security/blocked-ips",
            get(security_blocked_ips_list)
                .post(security_blocked_ips_create)
                .delete(security_blocked_ips_delete),
        )
        .route("/security/ssh-config", get(security_ssh_get).post(security_ssh_save))
        .route("/security/watchdog", get(security_watchdog_get).post(security_watchdog_post))
        .route("/security/lxguard", get(security_lxguard_get).post(security_lxguard_post))
        .route(
            "/server/switch-program",
            get(server_switch_program_get).post(server_switch_program_post),
        )
        .route(
            "/server/timezone",
            get(server_timezone_get).post(server_timezone_post),
        )
        .route("/server/action", post(server_action))
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("SAMEORIGIN"),
    );
    headers.insert(
        header::HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        header::HeaderName::from_static("x-xss-protection"),
        HeaderValue::from_static("1; mode=block"),
    );
    resp
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "mfklixo_core=info,tower_http=info".into()),
        )
        .init();

    sqlx::any::install_default_drivers();

    let cfg = AppConfig::from_env();
    cfg.ensure_directories();
    info!(
        "Starting Mfklixo Rust Core v1.2.0 on {} (DB: {})",
        cfg.bind_addr, cfg.database_url
    );

    let db = AnyPoolOptions::new()
        .max_connections(25)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&cfg.database_url)
        .await?;

    ensure_database_schema(&db).await;

    let jwt_secret = load_or_init_jwt_secret(&cfg.jwt_secret_path);

    let state = AppState {
        db,
        jwt_secret,
        cfg: Arc::new(cfg.clone()),
        watchdog_alerts: Arc::new(RwLock::new(Vec::new())),
        login_attempts: Arc::new(std::sync::Mutex::new(HashMap::new())),
    };

    tokio::spawn(background_watchdog_worker(state.clone()));

    let cors = CorsLayer::new()
        .allow_origin(
            cfg.cors_origin
                .parse::<HeaderValue>()
                .unwrap_or_else(|_| HeaderValue::from_static("http://localhost:3000")),
        )
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
        .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::COOKIE])
        .allow_credentials(true);

    let app = Router::new()
        .route("/legacy-sso.php", get(legacy_sso_bridge))
        .nest("/api/v1", build_v1_router())
        .nest("/api", build_v1_router())
        .merge(build_v1_router())
        .layer(axum::middleware::from_fn(security_headers_middleware))
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .layer(cors)
        .with_state(state);

    let addr: SocketAddr = cfg.bind_addr.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{issue_jwt, verify_jwt_token, Claims};
    use axum::{
        body::Body,
        http::{Request as HttpRequest, StatusCode},
    };
    use tower::ServiceExt;

    async fn build_test_app() -> (Router, AppState, std::path::PathBuf) {
        sqlx::any::install_default_drivers();
        let tmp_dir = std::env::temp_dir().join(format!(
            "mfklixo_test_{}",
            crate::auth::random_alphanumeric(10)
        ));
        std::fs::create_dir_all(tmp_dir.join("etc")).unwrap();
        std::fs::create_dir_all(tmp_dir.join("home/alice")).unwrap();

        let db_url = format!("sqlite://{}/test.db?mode=rwc", tmp_dir.to_string_lossy());
        let db = AnyPoolOptions::new()
            .max_connections(5)
            .connect(&db_url)
            .await
            .unwrap();
        ensure_database_schema(&db).await;

        let cfg = AppConfig {
            database_url: db_url,
            bind_addr: "127.0.0.1:0".to_string(),
            jwt_secret_path: tmp_dir.join("etc/api_secret.key"),
            kloxo_root_dir: tmp_dir.clone(),
            kloxo_etc_dir: tmp_dir.join("etc"),
            kloxo_session_dir: tmp_dir.join("session"),
            kloxo_httpd_dir: tmp_dir.join("httpd"),
            kloxo_dns_dir: tmp_dir.join("dns"),
            kloxo_ssl_dir: tmp_dir.join("ssl"),
            home_base_dir: tmp_dir.join("home"),
            cors_origin: "http://localhost:3000".to_string(),
        };
        cfg.ensure_directories();

        let state = AppState {
            db,
            jwt_secret: b"test_secret_key_32_bytes_minimum!!".to_vec(),
            cfg: Arc::new(cfg),
            watchdog_alerts: Arc::new(RwLock::new(Vec::new())),
            login_attempts: Arc::new(std::sync::Mutex::new(HashMap::new())),
        };

        let app = Router::new()
            .nest("/api/v1", build_v1_router())
            .with_state(state.clone());

        (app, state, tmp_dir)
    }

    async fn body_json(resp: Response) -> Value {
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({}))
    }

    #[test]
    fn test_validators_and_path_traversal() {
        assert!(sys::validate_domain("example.com").is_ok());
        assert!(sys::validate_domain("*.sub.example.com").is_ok());
        assert!(sys::validate_domain("bad;rm -rf /").is_err());
        assert!(sys::validate_domain("../etc/passwd").is_err());

        assert!(sys::validate_ident("valid_user-1", "user").is_ok());
        assert!(sys::validate_ident("bad user!", "user").is_err());

        assert!(sys::sanitize_filename("report.tar.gz").is_ok());
        assert!(sys::sanitize_filename("..").is_err());

        let home_base = std::path::PathBuf::from("/tmp/mfklixo_jail_test");
        let user_claims = Claims {
            iss: "mfklixo".to_string(),
            sub: "alice".to_string(),
            role: "client".to_string(),
            user_type: "client".to_string(),
            iat: 0,
            exp: 9_999_999_999,
        };
        assert!(sys::resolve_safe_path(&home_base, &user_claims, "/etc/passwd").is_err());
        assert!(sys::resolve_safe_path(&home_base, &user_claims, "../../etc/shadow").is_err());
        assert!(sys::resolve_safe_path(&home_base, &user_claims, "public_html/index.html").is_ok());
    }

    #[test]
    fn test_jwt_roundtrip() {
        let secret = b"super_secret_test_key_1234567890";
        let token = issue_jwt("admin", "superadmin", secret).unwrap();
        let claims = verify_jwt_token(&token, secret).unwrap();
        assert_eq!(claims.sub, "admin");
        assert!(claims.is_superadmin());
        assert!(verify_jwt_token(&token, b"wrong_secret").is_err());
    }

    #[tokio::test]
    async fn test_auth_login_and_me() {
        let (app, _state, tmp_dir) = build_test_app().await;

        // 1. Unauthorized without token
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/auth/me")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 2. Login with default admin/admin
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/v1/auth/login")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"username":"admin","password":"admin"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let data = body_json(resp).await;
        let token = data["token"].as_str().unwrap().to_string();

        // 3. Access /auth/me with Bearer token
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/auth/me")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let me = body_json(resp).await;
        assert_eq!(me["user"]["username"], "admin");

        let _ = std::fs::remove_dir_all(tmp_dir);
    }

    #[tokio::test]
    async fn test_command_center_allowlist_and_injection_block() {
        let (app, state, tmp_dir) = build_test_app().await;
        let token = issue_jwt("admin", "superadmin", &state.jwt_secret).unwrap();

        // Safe allowlisted tool succeeds
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/v1/system/command-center")
                    .header("authorization", format!("Bearer {}", token))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"tool":"uptime","target":""}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Shell injection in target is rejected with 400
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/v1/system/command-center")
                    .header("authorization", format!("Bearer {}", token))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"tool":"ping","target":"127.0.0.1; cat /etc/passwd"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let _ = std::fs::remove_dir_all(tmp_dir);
    }

    #[tokio::test]
    async fn test_mail_forwarders_and_security_and_db_query() {
        let (app, state, tmp_dir) = build_test_app().await;
        let token = issue_jwt("admin", "superadmin", &state.jwt_secret).unwrap();

        // Mail forwarders CRUD
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/v1/mail/forwarders")
                    .header("authorization", format!("Bearer {}", token))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"source":"sales@example.com","destination":"team@example.org"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let created = body_json(resp).await;
        let fwd_id = created["forwarder"]["id"].as_str().unwrap().to_string();

        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/mail/forwarders")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let list = body_json(resp).await;
        assert_eq!(list["forwarders"].as_array().unwrap().len(), 1);

        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("DELETE")
                    .uri("/api/v1/mail/forwarders")
                    .header("authorization", format!("Bearer {}", token))
                    .header("content-type", "application/json")
                    .body(Body::from(json!({"id": fwd_id}).to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Firewall & Blocked IPs (loopback rejected)
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .uri("/api/v1/security/firewall")
                    .header("authorization", format!("Bearer {}", token))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/v1/security/blocked-ips")
                    .header("authorization", format!("Bearer {}", token))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"ip":"127.0.0.1"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Database Query endpoint
        let resp = app
            .clone()
            .oneshot(
                HttpRequest::builder()
                    .method("POST")
                    .uri("/api/v1/databases/query")
                    .header("authorization", format!("Bearer {}", token))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"database":"kloxo","query":"SELECT nname FROM client"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let qres = body_json(resp).await;
        assert_eq!(qres["type"], "select");
        assert_eq!(qres["total_rows"], 1);

        let _ = std::fs::remove_dir_all(tmp_dir);
    }
}