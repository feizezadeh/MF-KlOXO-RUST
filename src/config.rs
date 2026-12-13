use rand::RngCore;
use serde_json::Value;
use sqlx::AnyPool;
use std::{
    collections::HashMap,
    env,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::RwLock;

// ============================================================================
// 1. CONFIGURATION & SHARED STATE
// ============================================================================

#[derive(Clone)]
pub struct AppState {
    pub db: AnyPool,
    pub jwt_secret: Vec<u8>,
    pub cfg: Arc<AppConfig>,
    pub watchdog_alerts: Arc<RwLock<Vec<Value>>>,
    pub login_attempts: Arc<std::sync::Mutex<HashMap<String, (u32, std::time::Instant)>>>,
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub database_url: String,
    pub bind_addr: String,
    pub jwt_secret_path: PathBuf,
    pub kloxo_root_dir: PathBuf,
    pub kloxo_etc_dir: PathBuf,
    pub kloxo_session_dir: PathBuf,
    pub kloxo_httpd_dir: PathBuf,
    pub kloxo_dns_dir: PathBuf,
    pub kloxo_ssl_dir: PathBuf,
    pub home_base_dir: PathBuf,
    pub cors_origin: String,
}

impl AppConfig {
    pub fn from_env() -> Self {
        let kloxo_root = PathBuf::from(
            env::var("KLOXO_ROOT_DIR")
                .unwrap_or_else(|_| "/usr/local/lxlabs/kloxo".to_string()),
        );
        let kloxo_home = PathBuf::from(
            env::var("KLOXO_HOME_DIR").unwrap_or_else(|_| "/home/kloxo".to_string()),
        );

        let port = env::var("PORT").unwrap_or_else(|_| "7788".to_string());
        let bind_addr = env::var("BIND_ADDR")
            .unwrap_or_else(|_| format!("127.0.0.1:{}", port));

        Self {
            database_url: env::var("DATABASE_URL").unwrap_or_else(|_| {
                let pass_path = kloxo_root.join("etc/conf/kloxo.pass");
                if pass_path.exists() {
                    if let Ok(pass) = fs::read_to_string(&pass_path) {
                        let pass = pass.trim();
                        if !pass.is_empty() {
                            return format!("mysql://kloxo:{}@127.0.0.1/kloxo", pass);
                        }
                    }
                }
                let sqlite_path = kloxo_root.join("etc/conf/kloxo.db");
                if sqlite_path.exists() {
                    format!("sqlite://{}?mode=rwc", sqlite_path.to_string_lossy())
                } else {
                    "sqlite:///tmp/mfklixo_kloxo.db?mode=rwc".to_string()
                }
            }),
            bind_addr,
            // دقیقاً هم‌مسیر با `kloxo/httpdocs/api/jwt.php` (`ApiToken::getSecret()`)
            jwt_secret_path: PathBuf::from(
                env::var("JWT_SECRET_PATH")
                    .unwrap_or_else(|_| "/usr/local/lxlabs/kloxo/etc/api_secret.key".to_string()),
            ),
            kloxo_etc_dir: kloxo_root.join("etc"),
            kloxo_session_dir: kloxo_root.join("session"),
            kloxo_httpd_dir: kloxo_home.join("httpd"),
            kloxo_dns_dir: kloxo_home.join("dns"),
            kloxo_ssl_dir: kloxo_home.join("ssl"),
            kloxo_root_dir: kloxo_root,
            home_base_dir: PathBuf::from(
                env::var("HOME_BASE_DIR").unwrap_or_else(|_| "/home".to_string()),
            ),
            cors_origin: env::var("CORS_ORIGIN")
                .unwrap_or_else(|_| "http://localhost:3000".to_string()),
        }
    }

    pub fn ensure_directories(&self) {
        for dir in [
            &self.kloxo_etc_dir,
            &self.kloxo_session_dir,
            &self.kloxo_httpd_dir,
            &self.kloxo_dns_dir,
            &self.kloxo_ssl_dir,
            &self.home_base_dir.join("admin"),
            &self.home_base_dir.join("kloxo/skeleton"),
        ] {
            let _ = fs::create_dir_all(dir);
        }
    }
}

/// همگام‌سازی کامل کلید JWT بین Rust و PHP (`/usr/local/lxlabs/kloxo/etc/api_secret.key` و `.jwt_secret`)
pub fn load_or_init_jwt_secret(primary_path: &Path) -> Vec<u8> {
    if let Ok(secret) = env::var("KLOXO_JWT_SECRET") {
        if !secret.trim().is_empty() {
            return secret.trim().as_bytes().to_vec();
        }
    }

    let secondary_path = PathBuf::from("/home/kloxo/httpdocs/api/.jwt_secret");

    for candidate in [primary_path, secondary_path.as_path()] {
        if candidate.exists() {
            if let Ok(bytes) = fs::read(candidate) {
                let trimmed = String::from_utf8_lossy(&bytes).trim().to_string();
                if !trimmed.is_empty() {
                    // کپی در مسیر دوم برای اطمینان از همگام بودن کامل هر دو فایل
                    for target in [primary_path, secondary_path.as_path()] {
                        if !target.exists() {
                            if let Some(p) = target.parent() {
                                let _ = fs::create_dir_all(p);
                            }
                            let _ = fs::write(target, trimmed.as_bytes());
                        }
                    }
                    return trimmed.into_bytes();
                }
            }
        }
    }

    let mut random_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random_bytes);
    let hex_secret = hex::encode(random_bytes);

    for target in [primary_path, secondary_path.as_path()] {
        if let Some(parent) = target.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(target)
        {
            let _ = file.write_all(hex_secret.as_bytes());
            let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o600));
        }
    }
    hex_secret.into_bytes()
}

pub async fn ensure_database_schema(db: &AnyPool) {
    let schemas = [
        "CREATE TABLE IF NOT EXISTS client (
            nname VARCHAR(128) PRIMARY KEY,
            parent_clname VARCHAR(128) DEFAULT 'admin',
            password VARCHAR(255) DEFAULT '',
            realpass VARCHAR(255) DEFAULT '',
            cttype VARCHAR(64) DEFAULT 'admin',
            contactemail VARCHAR(255) DEFAULT 'admin@example.com',
            status VARCHAR(32) DEFAULT 'on',
            used_q_domain_num INTEGER DEFAULT 0,
            priv_q_domain_num VARCHAR(32) DEFAULT 'Unlimited',
            used_q_clientdisk_usage VARCHAR(32) DEFAULT '0',
            resourceplan_used VARCHAR(128) DEFAULT 'Standard Hosting',
            priv_q_clientdisk_usage VARCHAR(32) DEFAULT 'Unlimited',
            priv_q_traffic_usage VARCHAR(32) DEFAULT 'Unlimited',
            priv_q_subdomain_num VARCHAR(32) DEFAULT 'Unlimited',
            priv_q_mailaccount_num VARCHAR(32) DEFAULT 'Unlimited',
            priv_q_mysqldb_num VARCHAR(32) DEFAULT 'Unlimited',
            priv_q_ftpuser_num VARCHAR(32) DEFAULT 'Unlimited'
        )",
        "CREATE TABLE IF NOT EXISTS ssession (
            nname VARCHAR(128) PRIMARY KEY,
            parent_clname VARCHAR(128) DEFAULT '',
            cttype VARCHAR(64) DEFAULT 'admin',
            ip_address VARCHAR(64) DEFAULT '127.0.0.1',
            timeout BIGINT DEFAULT 0,
            last_access BIGINT DEFAULT 0,
            logintime BIGINT DEFAULT 0,
            tsessionid VARCHAR(128) DEFAULT '',
            dbaction VARCHAR(32) DEFAULT 'clean',
            __class VARCHAR(64) DEFAULT 'ssession'
        )",
        "CREATE TABLE IF NOT EXISTS domain (
            nname VARCHAR(255) PRIMARY KEY,
            parent_clname VARCHAR(128) DEFAULT 'admin',
            status VARCHAR(32) DEFAULT 'on',
            webpserver VARCHAR(128) DEFAULT 'localhost',
            dnspserver VARCHAR(128) DEFAULT 'localhost',
            mmailpserver VARCHAR(128) DEFAULT 'localhost'
        )",
        "CREATE TABLE IF NOT EXISTS subdomain (
            nname VARCHAR(255) PRIMARY KEY,
            parent_clname VARCHAR(128) DEFAULT 'admin'
        )",
        "CREATE TABLE IF NOT EXISTS mysqldb (
            nname VARCHAR(128) PRIMARY KEY,
            dbname VARCHAR(128) DEFAULT '',
            username VARCHAR(128) DEFAULT '',
            parent_clname VARCHAR(128) DEFAULT 'admin',
            used_q_mysqldb_usage VARCHAR(32) DEFAULT '0'
        )",
        "CREATE TABLE IF NOT EXISTS mailaccount (
            nname VARCHAR(255) PRIMARY KEY,
            parent_clname VARCHAR(128) DEFAULT 'admin',
            password VARCHAR(255) DEFAULT '',
            status VARCHAR(32) DEFAULT 'on',
            used_q_maildisk_usage VARCHAR(32) DEFAULT '0',
            priv_q_maildisk_usage VARCHAR(32) DEFAULT '100'
        )",
        "CREATE TABLE IF NOT EXISTS ftpuser (
            nname VARCHAR(128) PRIMARY KEY,
            directory VARCHAR(512) DEFAULT '/home/admin',
            password VARCHAR(255) DEFAULT '',
            status VARCHAR(32) DEFAULT 'on',
            parent_clname VARCHAR(128) DEFAULT 'admin',
            ftp_disk_usage VARCHAR(32) DEFAULT '0'
        )",
        "CREATE TABLE IF NOT EXISTS cron (
            nname VARCHAR(128) PRIMARY KEY,
            parent_clname VARCHAR(128) DEFAULT 'admin',
            command TEXT,
            argument TEXT,
            ttype VARCHAR(64) DEFAULT 'complex',
            simple_cron VARCHAR(128) DEFAULT '',
            cron_day VARCHAR(32) DEFAULT '*',
            cron_hour VARCHAR(32) DEFAULT '*',
            cron_minute VARCHAR(32) DEFAULT '*',
            status VARCHAR(32) DEFAULT 'on'
        )",
        "CREATE TABLE IF NOT EXISTS ipaddress (
            nname VARCHAR(128) PRIMARY KEY,
            devname VARCHAR(64) DEFAULT 'eth0',
            ipaddr VARCHAR(64) DEFAULT '127.0.0.1',
            netmask VARCHAR(64) DEFAULT '255.255.255.0',
            status VARCHAR(32) DEFAULT 'on'
        )",
        "CREATE TABLE IF NOT EXISTS dns (
            nname VARCHAR(255) PRIMARY KEY,
            parent_clname VARCHAR(128) DEFAULT 'admin',
            soanameserver VARCHAR(255) DEFAULT '',
            ttl INTEGER DEFAULT 3600,
            zone_type VARCHAR(64) DEFAULT 'master'
        )",
        "CREATE TABLE IF NOT EXISTS dnsrecord (
            nname VARCHAR(255) PRIMARY KEY,
            parent_clname VARCHAR(255) DEFAULT ''
        )",
        "CREATE TABLE IF NOT EXISTS sslcert (
            nname VARCHAR(255) PRIMARY KEY,
            certname VARCHAR(255) DEFAULT '',
            parent_domain VARCHAR(255) DEFAULT '',
            upload_status VARCHAR(64) DEFAULT 'active'
        )",
        "CREATE TABLE IF NOT EXISTS all_sslcert (
            nname VARCHAR(255) PRIMARY KEY
        )",
    ];

    for sql in schemas {
        let _ = sqlx::query(sql).execute(db).await;
    }

    // Idempotent column migrations for existing databases (MariaDB & SQLite)
    let migrations = [
        "ALTER TABLE client ADD COLUMN resourceplan_used VARCHAR(128) DEFAULT 'Standard Hosting'",
        "ALTER TABLE client ADD COLUMN priv_q_clientdisk_usage VARCHAR(32) DEFAULT 'Unlimited'",
        "ALTER TABLE client ADD COLUMN priv_q_traffic_usage VARCHAR(32) DEFAULT 'Unlimited'",
        "ALTER TABLE client ADD COLUMN priv_q_subdomain_num VARCHAR(32) DEFAULT 'Unlimited'",
        "ALTER TABLE client ADD COLUMN priv_q_mailaccount_num VARCHAR(32) DEFAULT 'Unlimited'",
        "ALTER TABLE client ADD COLUMN priv_q_mysqldb_num VARCHAR(32) DEFAULT 'Unlimited'",
        "ALTER TABLE client ADD COLUMN priv_q_ftpuser_num VARCHAR(32) DEFAULT 'Unlimited'",
    ];
    for sql in migrations {
        let _ = sqlx::query(sql).execute(db).await;
    }

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM client WHERE nname = 'admin'")
        .fetch_one(db)
        .await
        .unwrap_or(0);

    if count == 0 {
        let default_hash = bcrypt::hash("admin", bcrypt::DEFAULT_COST).unwrap_or_default();
        let _ = sqlx::query(
            "INSERT INTO client (nname, parent_clname, password, realpass, cttype, contactemail, status)
             VALUES ('admin', 'admin', ?, 'admin', 'admin', 'admin@example.com', 'on')",
        )
        .bind(default_hash)
        .execute(db)
        .await;
    }
}

