use crate::auth::*;
use crate::config::*;
use crate::error::*;
use crate::routes::hosting::DomainPayload;
use crate::sys;
use axum::{
    extract::{Query, State},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
};
use tokio::process::Command;

// ============================================================================
// 9. DNS ZONES & RECORDS, SSL CERTIFICATES
// ============================================================================

/// `GET /api/v1/dns/zones`
pub async fn dns_zones_list(State(state): State<AppState>, claims: Claims) -> ApiResult<Value> {
    let rows = if claims.is_superadmin() {
        sqlx::query("SELECT nname, soanameserver, ttl, zone_type FROM dns ORDER BY nname ASC")
            .fetch_all(&state.db)
            .await?
    } else {
        sqlx::query("SELECT nname, soanameserver, ttl, zone_type FROM dns WHERE parent_clname = ? ORDER BY nname ASC")
            .bind(&claims.sub)
            .fetch_all(&state.db)
            .await?
    };

    let zones: Vec<Value> = rows
        .into_iter()
        .map(|r| {
            let domain: String = r.try_get("nname").unwrap_or_default();
            let soa: String = r
                .try_get("soanameserver")
                .unwrap_or_else(|_| format!("ns1.{}", domain));
            let ttl: i64 = r.try_get("ttl").unwrap_or(3600);
            let zone_type: String = r.try_get("zone_type").unwrap_or_else(|_| "master".to_string());
            json!({
                "domain": domain,
                "soanameserver": soa,
                "ttl": ttl,
                "zone_type": zone_type
            })
        })
        .collect();

    Ok(Json(json!({
        "success": true,
        "zones": zones
    })))
}

#[derive(Debug, Deserialize)]
pub struct CreateDnsZonePayload {
    pub domain: String,
    pub ttl: Option<i64>,
}

/// `POST /api/v1/dns/zones`
pub async fn dns_zones_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<CreateDnsZonePayload>,
) -> ApiResult<Value> {
    sys::validate_domain(&payload.domain)?;
    let ttl = payload.ttl.unwrap_or(3600);
    let soa = format!("ns1.{}", payload.domain);

    sqlx::query(
        "REPLACE INTO dns (nname, parent_clname, soanameserver, ttl, zone_type)
         VALUES (?, ?, ?, ?, 'master')",
    )
    .bind(&payload.domain)
    .bind(&claims.sub)
    .bind(&soa)
    .bind(ttl)
    .execute(&state.db)
    .await?;

    let zone_file = state.cfg.kloxo_dns_dir.join(format!("{}.json", payload.domain));
    if !zone_file.exists() {
        let server_ip: String = sqlx::query_scalar(
            "SELECT ipaddr FROM ipaddress WHERE ipaddr IS NOT NULL AND ipaddr != '' AND ipaddr != '127.0.0.1' LIMIT 1",
        )
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .or_else(|| {
            std::process::Command::new("hostname")
                .arg("-I")
                .output()
                .ok()
                .and_then(|o| {
                    String::from_utf8_lossy(&o.stdout)
                        .split_whitespace()
                        .next()
                        .map(|s| s.to_string())
                })
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());

        let default_records = json!([
            { "id": "rec-1", "type": "A", "hostname": "@", "value": server_ip, "ttl": ttl, "priority": 0, "is_wildcard": false },
            { "id": "rec-2", "type": "CNAME", "hostname": "www", "value": payload.domain, "ttl": ttl, "priority": 0, "is_wildcard": false },
            { "id": "rec-3", "type": "A", "hostname": "*", "value": server_ip, "ttl": ttl, "priority": 0, "is_wildcard": true },
            { "id": "rec-4", "type": "MX", "hostname": "@", "value": format!("mail.{}", payload.domain), "ttl": ttl, "priority": 10, "is_wildcard": false }
        ]);
        let _ = sys::write_json_store(&zone_file, &default_records);
    }

    Ok(Json(json!({
        "success": true,
        "message": format!("DNS zone {} created successfully", payload.domain),
        "domain": payload.domain
    })))
}

/// `DELETE /api/v1/dns/zones`
pub async fn dns_zones_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(q): Query<DomainPayload>,
    body: Option<Json<DomainPayload>>,
) -> ApiResult<Value> {
    let domain = q
        .domain
        .or_else(|| body.and_then(|b| b.0.domain))
        .ok_or_else(|| ApiError::BadRequest("Domain is required".to_string()))?;
    sys::validate_domain(&domain)?;

    if !claims.is_superadmin() {
        let is_owner = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM dns WHERE nname = ? AND parent_clname = ?")
            .bind(&domain)
            .bind(&claims.sub)
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);
        if is_owner == 0 {
            return Err(ApiError::Forbidden("You do not have permission to delete this DNS zone".to_string()));
        }
    }

    sqlx::query("DELETE FROM dns WHERE nname = ?")
        .bind(&domain)
        .execute(&state.db)
        .await?;
    let _ = fs::remove_file(state.cfg.kloxo_dns_dir.join(format!("{}.json", domain)));

    Ok(Json(json!({
        "success": true,
        "message": format!("DNS zone {} deleted successfully", domain)
    })))
}

#[derive(Debug, Deserialize)]
pub struct DnsRecordsQuery {
    pub zone: String,
}

/// `GET /api/v1/dns/records`
pub async fn dns_records_list(
    State(state): State<AppState>,
    claims: Claims,
    Query(query): Query<DnsRecordsQuery>,
) -> ApiResult<Value> {
    sys::validate_domain(&query.zone)?;
    if !claims.is_superadmin() {
        let is_owner = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM dns WHERE nname = ? AND parent_clname = ?")
            .bind(&query.zone)
            .bind(&claims.sub)
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);
        if is_owner == 0 {
            return Err(ApiError::Forbidden("You do not have permission to access this DNS zone".to_string()));
        }
    }
    let zone_file = state.cfg.kloxo_dns_dir.join(format!("{}.json", query.zone));
    let raw_records: Vec<Value> = sys::read_json_store(&zone_file, Vec::new());
    let records: Vec<Value> = raw_records
        .into_iter()
        .map(|mut r| {
            let host = r.get("hostname").and_then(|v| v.as_str()).unwrap_or("");
            let is_wc = host == "*" || host.starts_with("*.");
            if let Some(obj) = r.as_object_mut() {
                obj.insert("is_wildcard".to_string(), json!(is_wc));
            }
            r
        })
        .collect();

    Ok(Json(json!({
        "success": true,
        "zone": query.zone,
        "records": records
    })))
}

#[derive(Debug, Deserialize)]
pub struct AddDnsRecordPayload {
    pub zone: String,
    #[serde(rename = "type")]
    pub rec_type: String,
    pub hostname: String,
    pub value: String,
    pub priority: Option<i64>,
    pub ttl: Option<i64>,
}

/// `POST /api/v1/dns/records`
pub async fn dns_records_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<AddDnsRecordPayload>,
) -> ApiResult<Value> {
    sys::validate_domain(&payload.zone)?;
    if !claims.is_superadmin() {
        let is_owner = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM dns WHERE nname = ? AND parent_clname = ?")
            .bind(&payload.zone)
            .bind(&claims.sub)
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);
        if is_owner == 0 {
            return Err(ApiError::Forbidden("You do not have permission to edit this DNS zone".to_string()));
        }
    }
    let zone_file = state.cfg.kloxo_dns_dir.join(format!("{}.json", payload.zone));
    let mut records: Vec<Value> = sys::read_json_store(&zone_file, Vec::new());

    let host = payload.hostname.trim();
    let is_wc = host == "*" || host.starts_with("*.");
    let new_rec = json!({
        "id": format!("rec-{}", random_alphanumeric(8)),
        "type": payload.rec_type.to_uppercase(),
        "hostname": host,
        "value": payload.value.trim(),
        "priority": payload.priority.unwrap_or(10),
        "ttl": payload.ttl.unwrap_or(3600),
        "is_wildcard": is_wc
    });
    records.push(new_rec.clone());
    sys::write_json_store(&zone_file, &records)?;

    Ok(Json(json!({
        "success": true,
        "message": "Record added successfully",
        "record": new_rec
    })))
}

#[derive(Debug, Deserialize)]
pub struct DeleteDnsRecordPayload {
    pub zone: String,
    pub id: String,
}

/// `DELETE /api/v1/dns/records`
pub async fn dns_records_delete(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<DeleteDnsRecordPayload>,
) -> ApiResult<Value> {
    sys::validate_domain(&payload.zone)?;
    if !claims.is_superadmin() {
        let is_owner = sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM dns WHERE nname = ? AND parent_clname = ?")
            .bind(&payload.zone)
            .bind(&claims.sub)
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);
        if is_owner == 0 {
            return Err(ApiError::Forbidden("You do not have permission to edit this DNS zone".to_string()));
        }
    }
    let zone_file = state.cfg.kloxo_dns_dir.join(format!("{}.json", payload.zone));
    let records: Vec<Value> = sys::read_json_store(&zone_file, Vec::new());
    let filtered: Vec<Value> = records
        .into_iter()
        .filter(|r| r.get("id").and_then(|v| v.as_str()) != Some(&payload.id))
        .collect();
    sys::write_json_store(&zone_file, &filtered)?;

    Ok(Json(json!({
        "success": true,
        "message": "Record deleted successfully"
    })))
}

pub async fn get_cert_details(crt_path: &Path, domain: &str) -> (String, String, i64, bool, bool) {
    let mut issuer = "Self-Signed".to_string();
    let mut expires_at = "Active (365 days)".to_string();
    let days_left = 365;
    let mut is_letsencrypt = false;
    let mut is_wildcard = domain.starts_with("*.");

    let clean_domain = domain.trim_start_matches("*.");
    let le_live = Path::new("/etc/letsencrypt/live").join(clean_domain);
    if le_live.join("fullchain.pem").exists() {
        is_letsencrypt = true;
        issuer = "Let's Encrypt Authority".to_string();
    }

    if crt_path.exists() {
        if let Ok(out) = Command::new("openssl")
            .args(["x509", "-in", crt_path.to_str().unwrap_or(""), "-noout", "-issuer", "-enddate", "-subject"])
            .output()
            .await
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if line.starts_with("issuer=") {
                    let iss = line.trim_start_matches("issuer=").trim();
                    if iss.contains("Let's Encrypt") || iss.contains("R3") || iss.contains("E1") || iss.contains("YE1") {
                        is_letsencrypt = true;
                        issuer = "Let's Encrypt Authority".to_string();
                    } else if !is_letsencrypt {
                        issuer = iss.to_string();
                    }
                } else if line.starts_with("notAfter=") {
                    expires_at = line.trim_start_matches("notAfter=").trim().to_string();
                } else if line.contains("CN = *.") || line.contains("CN=*.") {
                    is_wildcard = true;
                }
            }
        }
    }

    (issuer, expires_at, days_left, is_letsencrypt, is_wildcard)
}

#[derive(Deserialize)]
pub struct SslCertificateCreatePayload {
    mode: Option<String>,
    domain: String,
    certname: Option<String>,
    include_www: Option<bool>,
    is_wildcard: Option<bool>,
    contact_email: Option<String>,
    #[allow(dead_code)]
    force_https: Option<bool>,
    crt: Option<String>,
    key: Option<String>,
}

#[derive(Deserialize)]
pub struct SslRenewPayload {
    domain: String,
}

#[derive(Deserialize, Default)]
pub struct SslDeleteQuery {
    id: Option<String>,
    domain: Option<String>,
}

/// `GET /api/v1/ssl/certificates`
pub async fn ssl_certificates_list(
    State(state): State<AppState>,
    claims: Claims,
) -> ApiResult<Value> {
    let allowed_domains: Option<std::collections::HashSet<String>> = if !claims.is_superadmin() {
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

    let rows = sqlx::query("SELECT nname, certname, parent_domain, upload_status FROM sslcert ORDER BY nname ASC")
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();

    let mut certificates: Vec<Value> = Vec::new();
    let mut seen_domains = std::collections::HashSet::new();

    for r in rows {
        let id: String = r.try_get("nname").unwrap_or_default();
        let certname: String = r.try_get("certname").unwrap_or_else(|_| id.clone());
        let domain: String = r.try_get("parent_domain").unwrap_or_else(|_| id.clone());
        let upload_status: String = r.try_get("upload_status").unwrap_or_else(|_| "active".to_string());

        if let Some(ref allowed) = allowed_domains {
            let bare_dom = domain.trim_start_matches("*.");
            if !allowed.contains(&domain) && !allowed.contains(bare_dom) {
                continue;
            }
        }

        let crt_path = state.cfg.kloxo_ssl_dir.join(format!("{}.crt", domain));
        let has_crt = crt_path.exists();
        let has_key = state.cfg.kloxo_ssl_dir.join(format!("{}.key", domain)).exists();
        let (issuer, expires_at, days_left, is_letsencrypt, is_wildcard) = get_cert_details(&crt_path, &domain).await;

        seen_domains.insert(domain.clone());
        certificates.push(json!({
            "id": id,
            "certname": certname,
            "domain": domain,
            "upload_status": upload_status,
            "has_crt": has_crt,
            "has_key": has_key,
            "issuer": issuer,
            "expires_at": expires_at,
            "days_left": days_left,
            "is_letsencrypt": is_letsencrypt,
            "is_wildcard": is_wildcard,
        }));
    }

    let dom_query = if claims.is_superadmin() {
        sqlx::query("SELECT nname FROM domain")
    } else {
        sqlx::query("SELECT nname FROM domain WHERE parent_clname = ?").bind(&claims.sub)
    };

    if let Ok(dom_rows) = dom_query.fetch_all(&state.db).await {
        for dr in dom_rows {
            let dom: String = dr.try_get("nname").unwrap_or_default();
            if !dom.is_empty() && !seen_domains.contains(&dom) {
                let crt_path = state.cfg.kloxo_ssl_dir.join(format!("{}.crt", dom));
                let has_crt = crt_path.exists();
                let has_key = state.cfg.kloxo_ssl_dir.join(format!("{}.key", dom)).exists();
                if has_crt || has_key {
                    let (issuer, expires_at, days_left, is_letsencrypt, is_wildcard) = get_cert_details(&crt_path, &dom).await;
                    certificates.push(json!({
                        "id": format!("cert_{}", dom),
                        "certname": format!("cert_{}", dom),
                        "domain": dom,
                        "upload_status": "active",
                        "has_crt": has_crt,
                        "has_key": has_key,
                        "issuer": issuer,
                        "expires_at": expires_at,
                        "days_left": days_left,
                        "is_letsencrypt": is_letsencrypt,
                        "is_wildcard": is_wildcard,
                    }));
                }
            }
        }
    }

    Ok(Json(json!({
        "success": true,
        "certificates": certificates
    })))
}

pub async fn ssl_certificates_create(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<SslCertificateCreatePayload>,
) -> ApiResult<Value> {
    let domain = payload.domain.trim().to_lowercase();
    if domain.is_empty() {
        return Err(ApiError::BadRequest("Domain name is required".to_string()));
    }
    let certname = payload.certname.as_deref().filter(|s| !s.is_empty()).unwrap_or(&domain);
    let mode = payload.mode.as_deref().unwrap_or("letsencrypt");
    let is_wc = payload.is_wildcard.unwrap_or(false) || domain.starts_with("*.");
    let clean_domain = domain.trim_start_matches("*.").to_string();

    if !claims.is_superadmin() {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM domain WHERE (nname = ? OR nname = ?) AND parent_clname = ?",
        )
        .bind(&clean_domain)
        .bind(&domain)
        .bind(&claims.sub)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        if count == 0 {
            return Err(ApiError::Forbidden(
                "You do not have permission to manage SSL certificates for this domain".to_string(),
            ));
        }
    }

    let _ = fs::create_dir_all(&state.cfg.kloxo_ssl_dir);
    let cert_file = state.cfg.kloxo_ssl_dir.join(format!("{}.crt", clean_domain));
    let key_file = state.cfg.kloxo_ssl_dir.join(format!("{}.key", clean_domain));

    match mode {
        "letsencrypt" => {
            if is_wc {
                let auth_hook = "/usr/local/lxlabs/kloxo/bin/certbot-dns-auth.sh";
                let clean_hook = "/usr/local/lxlabs/kloxo/bin/certbot-dns-cleanup.sh";

                let mut args = vec![
                    "certonly".to_string(),
                    "--manual".to_string(),
                    "--preferred-challenges".to_string(),
                    "dns".to_string(),
                    "-d".to_string(),
                    clean_domain.clone(),
                    "-d".to_string(),
                    format!("*.{}", clean_domain),
                    "--agree-tos".to_string(),
                    "--non-interactive".to_string(),
                ];
                if Path::new(auth_hook).exists() {
                    args.push("--manual-auth-hook".to_string());
                    args.push(auth_hook.to_string());
                }
                if Path::new(clean_hook).exists() {
                    args.push("--manual-cleanup-hook".to_string());
                    args.push(clean_hook.to_string());
                }
                if let Some(email) = payload.contact_email.as_deref().filter(|e| !e.trim().is_empty()) {
                    args.push("--email".to_string());
                    args.push(email.trim().to_string());
                } else {
                    args.push("--register-unsafely-without-email".to_string());
                }

                let output = Command::new("certbot")
                    .args(&args)
                    .output()
                    .await
                    .map_err(|e| ApiError::BadRequest(format!("Failed to execute certbot: {}", e)))?;

                let le_live = Path::new("/etc/letsencrypt/live").join(&clean_domain);
                if le_live.join("fullchain.pem").exists() && le_live.join("privkey.pem").exists() {
                    let _ = tokio::fs::copy(le_live.join("fullchain.pem"), &cert_file).await;
                    let _ = tokio::fs::copy(le_live.join("privkey.pem"), &key_file).await;
                } else {
                    let err_msg = String::from_utf8_lossy(&output.stderr);
                    let out_msg = String::from_utf8_lossy(&output.stdout);
                    let combined = format!("{}\n{}", out_msg.trim(), err_msg.trim());
                    let first_err = combined
                        .lines()
                        .find(|l| l.contains("Error") || l.contains("error") || l.contains("Detail:") || l.contains("failed"))
                        .unwrap_or("DNS TXT challenge failed. Note that Let's Encrypt Wildcard requires DNS-01 delegation.");

                    return Err(ApiError::BadRequest(format!(
                        "Let's Encrypt Wildcard issuance failed: {}. (Wildcard certificates require DNS-01 TXT record validation)",
                        first_err.trim()
                    )));
                }
            } else {
                let webroot = "/var/www/html";
                let acme_dir = Path::new(webroot).join(".well-known/acme-challenge");
                let _ = tokio::fs::create_dir_all(&acme_dir).await;
                let _ = Command::new("chmod").args(["-R", "755", webroot]).output().await;

                let build_args = |include_w: bool| {
                    let mut args = vec![
                        "certonly".to_string(),
                        "--webroot".to_string(),
                        "-w".to_string(),
                        webroot.to_string(),
                        "-d".to_string(),
                        clean_domain.clone(),
                        "--agree-tos".to_string(),
                        "--non-interactive".to_string(),
                    ];
                    if include_w && !clean_domain.starts_with("www.") {
                        args.push("-d".to_string());
                        args.push(format!("www.{}", clean_domain));
                    }
                    if let Some(email) = payload.contact_email.as_deref().filter(|e| !e.trim().is_empty()) {
                        args.push("--email".to_string());
                        args.push(email.trim().to_string());
                    } else {
                        args.push("--register-unsafely-without-email".to_string());
                    }
                    args
                };

                let try_with_www = payload.include_www.unwrap_or(false);
                let mut output = Command::new("certbot")
                    .args(&build_args(try_with_www))
                    .output()
                    .await
                    .map_err(|e| ApiError::BadRequest(format!("Failed to execute certbot: {}", e)))?;

                let le_live = Path::new("/etc/letsencrypt/live").join(&clean_domain);
                if !le_live.join("fullchain.pem").exists() && try_with_www {
                    // Retry without www in case www doesn't have a DNS record
                    output = Command::new("certbot")
                        .args(&build_args(false))
                        .output()
                        .await
                        .map_err(|e| ApiError::BadRequest(format!("Failed to execute certbot: {}", e)))?;
                }

                if le_live.join("fullchain.pem").exists() && le_live.join("privkey.pem").exists() {
                    let _ = tokio::fs::copy(le_live.join("fullchain.pem"), &cert_file).await;
                    let _ = tokio::fs::copy(le_live.join("privkey.pem"), &key_file).await;
                } else {
                    let err_msg = String::from_utf8_lossy(&output.stderr);
                    let out_msg = String::from_utf8_lossy(&output.stdout);
                    let combined = format!("{}\n{}", out_msg.trim(), err_msg.trim());
                    let first_err = combined
                        .lines()
                        .find(|l| l.contains("Error") || l.contains("error") || l.contains("Detail:") || l.contains("failed"))
                        .unwrap_or("DNS A record does not match server IP or challenge failed");

                    return Err(ApiError::BadRequest(format!(
                        "Let's Encrypt validation failed: {}. (Ensure domain's DNS A record points to this server IP)",
                        first_err.trim()
                    )));
                }
            }
        }
        "self_signed" => {
            let subj = if is_wc {
                format!("/C=IR/ST=Tehran/L=Tehran/O=Mfklixo Cloud/OU=Hosting/CN=*.{}", clean_domain)
            } else {
                format!("/C=IR/ST=Tehran/L=Tehran/O=Mfklixo Cloud/OU=Hosting/CN={}", clean_domain)
            };

            let mut cmd = Command::new("openssl");
            cmd.args([
                "req", "-x509", "-nodes", "-days", "365",
                "-newkey", "rsa:2048",
                "-keyout", key_file.to_str().unwrap_or(""),
                "-out", cert_file.to_str().unwrap_or(""),
                "-subj", &subj,
            ]);
            if is_wc {
                cmd.args(["-addext", &format!("subjectAltName=DNS:*.{},DNS:{}", clean_domain, clean_domain)]);
            }

            let status = cmd
                .status()
                .await
                .map_err(|e| ApiError::SystemExec(e.to_string()))?;

            if !status.success() {
                return Err(ApiError::SystemExec("OpenSSL failed to generate certificate".to_string()));
            }
        }
        "custom" => {
            let crt = payload.crt.unwrap_or_default();
            let key = payload.key.unwrap_or_default();
            if crt.trim().is_empty() || key.trim().is_empty() {
                return Err(ApiError::BadRequest("Both CRT and KEY are required for custom certificate".to_string()));
            }
            tokio::fs::write(&cert_file, crt).await.map_err(|e| ApiError::SystemExec(e.to_string()))?;
            tokio::fs::write(&key_file, key).await.map_err(|e| ApiError::SystemExec(e.to_string()))?;
        }
        _ => return Err(ApiError::BadRequest(format!("Unsupported SSL mode: {}", mode))),
    }

    let _ = sqlx::query("REPLACE INTO sslcert (nname, certname, parent_domain, upload_status) VALUES (?, ?, ?, 'active')")
        .bind(&clean_domain)
        .bind(certname)
        .bind(&clean_domain)
        .execute(&state.db)
        .await;

    // Point existing Nginx vhost configs for this domain to the newly installed certificate
    let cert_str = cert_file.to_string_lossy().to_string();
    let key_str = key_file.to_string_lossy().to_string();
    for vhost_path in [
        std::path::PathBuf::from(format!("/etc/nginx/conf.d/vhost-{}.conf", clean_domain)),
        state.cfg.kloxo_httpd_dir.join(format!("{}.conf", clean_domain)),
    ] {
        if let Ok(conf) = fs::read_to_string(&vhost_path) {
            let updated: String = conf
                .lines()
                .map(|line| {
                    let trimmed = line.trim_start();
                    if trimmed.starts_with("ssl_certificate ") {
                        format!("    ssl_certificate {};", cert_str)
                    } else if trimmed.starts_with("ssl_certificate_key ") {
                        format!("    ssl_certificate_key {};", key_str)
                    } else {
                        line.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
                + "\n";
            let _ = fs::write(&vhost_path, updated);
        }
    }

    // Also expose panel port 7777 over this domain's valid SSL certificate (SNI)
    let panel_ssl_conf = format!(
        "server {{\n    listen 7777 ssl;\n    listen [::]:7777 ssl;\n    server_name {d} www.{d};\n    ssl_certificate {cert};\n    ssl_certificate_key {key};\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ciphers HIGH:!aNULL:!MD5;\n    error_page 497 https://$http_host$request_uri;\n    location ~ /\\. {{ deny all; }}\n    location /api/ {{ proxy_pass http://127.0.0.1:7788; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $connection_upgrade; proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }}\n    location /phpmyadmin/ {{ proxy_pass http://127.0.0.1:8080/phpmyadmin/; proxy_http_version 1.1; proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; proxy_read_timeout 300; }}\n    location /webmail/ {{ proxy_pass http://127.0.0.1:8080/webmail/; proxy_http_version 1.1; proxy_set_header Host $host; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; proxy_read_timeout 300; }}\n    location /_next/static/ {{ alias /usr/local/lxlabs/kloxo/frontend/.next/static/; expires 365d; access_log off; }}\n    location / {{ proxy_pass http://127.0.0.1:3000; proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection $connection_upgrade; proxy_set_header Host $host; proxy_cache_bypass $http_upgrade; proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; proxy_set_header X-Forwarded-Proto $scheme; }}\n}}\n",
        d = clean_domain,
        cert = cert_str,
        key = key_str
    );
    let _ = fs::write(
        state.cfg.kloxo_etc_dir.join(format!("panel-ssl-{}.conf", clean_domain)),
        panel_ssl_conf,
    );

    let _ = Command::new("systemctl").args(["reload", "nginx"]).output().await;
    let _ = Command::new("systemctl").args(["reload", "kloxo-web"]).output().await;
    let _ = Command::new("systemctl").args(["reload", "apache2"]).output().await;

    Ok(Json(json!({
        "success": true,
        "message": format!("SSL certificate for {} configured and active{}", clean_domain, if is_wc { " (Wildcard: *.)" } else { "" })
    })))
}

pub async fn ssl_certificates_renew(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<SslRenewPayload>,
) -> ApiResult<Value> {
    let domain = payload.domain.trim().to_lowercase();
    if domain.is_empty() {
        return Err(ApiError::BadRequest("Domain name is required".to_string()));
    }
    let clean_domain = domain.trim_start_matches("*.").to_string();

    if !claims.is_superadmin() {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM domain WHERE (nname = ? OR nname = ?) AND parent_clname = ?",
        )
        .bind(&clean_domain)
        .bind(&domain)
        .bind(&claims.sub)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        if count == 0 {
            return Err(ApiError::Forbidden(
                "You do not have permission to renew SSL for this domain".to_string(),
            ));
        }
    }

    let le_live = Path::new("/etc/letsencrypt/live").join(&domain);
    let output = if le_live.exists() {
        Command::new("certbot")
            .args(["renew", "--cert-name", &domain, "--non-interactive"])
            .output()
            .await
            .map_err(|e| ApiError::SystemExec(format!("Certbot renew failed: {}", e)))?
    } else {
        let cert_file = state.cfg.kloxo_ssl_dir.join(format!("{}.crt", domain));
        let key_file = state.cfg.kloxo_ssl_dir.join(format!("{}.key", domain));
        Command::new("openssl")
            .args([
                "req", "-x509", "-nodes", "-days", "365",
                "-newkey", "rsa:2048",
                "-keyout", key_file.to_str().unwrap_or(""),
                "-out", cert_file.to_str().unwrap_or(""),
                "-subj", &format!("/C=IR/ST=Tehran/L=Tehran/O=Mfklixo Cloud/OU=Hosting/CN={}", domain)
            ])
            .output()
            .await
            .map_err(|e| ApiError::SystemExec(e.to_string()))?
    };

    if le_live.join("fullchain.pem").exists() {
        let _ = tokio::fs::copy(le_live.join("fullchain.pem"), state.cfg.kloxo_ssl_dir.join(format!("{}.crt", domain))).await;
        let _ = tokio::fs::copy(le_live.join("privkey.pem"), state.cfg.kloxo_ssl_dir.join(format!("{}.key", domain))).await;
    }

    let _ = Command::new("systemctl").args(["reload", "nginx"]).output().await;
    let _ = Command::new("systemctl").args(["reload", "apache2"]).output().await;

    let out_str = String::from_utf8_lossy(&output.stdout);
    Ok(Json(json!({
        "success": true,
        "message": format!("SSL renewal finished for {}: {}", domain, out_str.lines().next().unwrap_or("Success"))
    })))
}

pub async fn ssl_certificates_delete(
    State(state): State<AppState>,
    claims: Claims,
    Query(params): Query<SslDeleteQuery>,
    body: Option<Json<SslDeleteQuery>>,
) -> ApiResult<Value> {
    let body_params = body.map(|Json(b)| b).unwrap_or_default();
    let target = params
        .id
        .or(params.domain)
        .or(body_params.id)
        .or(body_params.domain)
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if target.is_empty() {
        return Err(ApiError::BadRequest("id or domain parameter is required".to_string()));
    }
    let clean_target = target.trim_start_matches("*.").to_string();

    if !claims.is_superadmin() {
        let count = sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM domain WHERE (nname = ? OR nname = ?) AND parent_clname = ?",
        )
        .bind(&clean_target)
        .bind(&target)
        .bind(&claims.sub)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        if count == 0 {
            return Err(ApiError::Forbidden(
                "You do not have permission to delete SSL for this domain".to_string(),
            ));
        }
    }

    let _ = sqlx::query("DELETE FROM sslcert WHERE nname = ? OR parent_domain = ?")
        .bind(&target)
        .bind(&target)
        .execute(&state.db)
        .await;

    let cert_file = state.cfg.kloxo_ssl_dir.join(format!("{}.crt", target));
    let key_file = state.cfg.kloxo_ssl_dir.join(format!("{}.key", target));
    let _ = tokio::fs::remove_file(cert_file).await;
    let _ = tokio::fs::remove_file(key_file).await;

    let _ = Command::new("systemctl").args(["reload", "nginx"]).output().await;
    let _ = Command::new("systemctl").args(["reload", "apache2"]).output().await;

    Ok(Json(json!({
        "success": true,
        "message": format!("SSL certificate {} removed successfully", target)
    })))
}

