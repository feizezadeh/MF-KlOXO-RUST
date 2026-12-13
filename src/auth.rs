use crate::config::AppState;
use crate::error::ApiError;
use axum::{
    extract::FromRequestParts,
    http::{header, request::Parts, HeaderMap, HeaderValue},
};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use rand::{distributions::Alphanumeric, Rng};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    time::{SystemTime, UNIX_EPOCH},
};

// ============================================================================
// 3. JWT & LEGACY SSO BRIDGE (`jwt.php` & `legacy-sso.php`)
// ============================================================================

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Claims {
    pub iss: String,
    pub iat: u64,
    pub exp: u64,
    pub sub: String,
    #[serde(default = "default_role")]
    pub role: String,
    #[serde(rename = "type", default = "default_role")]
    pub user_type: String,
}

pub fn default_role() -> String {
    "superadmin".to_string()
}

impl Claims {
    pub fn is_superadmin(&self) -> bool {
        self.role == "superadmin"
            || self.role == "admin"
            || self.user_type == "admin"
            || self.user_type == "superadmin"
            || self.sub == "admin"
    }

    pub fn is_reseller(&self) -> bool {
        self.role == "reseller" || self.user_type == "reseller"
    }

    pub fn normalized_role(&self) -> &'static str {
        if self.is_superadmin() {
            "superadmin"
        } else if self.is_reseller() {
            "reseller"
        } else {
            "client"
        }
    }
}

pub fn issue_jwt(username: &str, role: &str, secret: &[u8]) -> Result<String, ApiError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| ApiError::Internal(e.to_string()))?
        .as_secs();

    let (normalized_role, user_type) = if role == "admin" || role == "superadmin" || username == "admin" {
        ("superadmin", "admin")
    } else if role == "reseller" {
        ("reseller", "reseller")
    } else {
        ("client", "client")
    };

    let claims = Claims {
        iss: "kloxo-api".to_string(),
        iat: now,
        exp: now + 86_400,
        sub: username.to_string(),
        role: normalized_role.to_string(),
        user_type: user_type.to_string(),
    };

    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret),
    )
    .map_err(|e| ApiError::Internal(format!("JWT encode failed: {}", e)))
}

pub fn verify_jwt_token(token: &str, secret: &[u8]) -> Result<Claims, ApiError> {
    let mut validation = Validation::default();
    validation.validate_exp = true;
    validation.required_spec_claims.remove("iss");

    decode::<Claims>(token, &DecodingKey::from_secret(secret), &validation)
        .map(|data| data.claims)
        .map_err(|_| ApiError::Unauthorized("Invalid or expired authentication token".to_string()))
}

pub fn extract_cookie_value(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    let cookie_header = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == cookie_name {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

#[axum::async_trait]
impl FromRequestParts<AppState> for Claims {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(auth_header) = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            if let Some(token) = auth_header.strip_prefix("Bearer ") {
                return verify_jwt_token(token.trim(), &state.jwt_secret);
            }
        }

        if let Some(cookie_token) = extract_cookie_value(&parts.headers, "kloxo_token") {
            return verify_jwt_token(&cookie_token, &state.jwt_secret);
        }

        Err(ApiError::Unauthorized(
            "Missing or invalid Authorization Bearer token".to_string(),
        ))
    }
}

pub fn random_alphanumeric(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

pub async fn create_legacy_sso_session(
    state: &AppState,
    username: &str,
    role: &str,
    jwt_token: &str,
    client_ip: &str,
) -> (String, HeaderMap) {
    let sess_id = random_alphanumeric(50);
    let tsess = random_alphanumeric(30);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let timeout_val = now + 86_400 * 30;
    let cttype = if role == "superadmin" || role == "admin" || username == "admin" {
        "admin"
    } else {
        "client"
    };
    let parent_clname = format!("client-{}", username);

    let session_json = json!({
        "nname": sess_id,
        "parent_clname": parent_clname,
        "cttype": cttype,
        "ip_address": client_ip,
        "timeout": timeout_val,
        "last_access": now,
        "logintime": now,
        "tsessionid": tsess,
        "dbaction": "clean",
        "__class": "ssession"
    });

    let _ = fs::create_dir_all(&state.cfg.kloxo_session_dir);
    let sess_file_path = state.cfg.kloxo_session_dir.join(&sess_id);
    if let Ok(serialized) = serde_json::to_string_pretty(&session_json) {
        let _ = fs::write(&sess_file_path, serialized);
        let _ = fs::set_permissions(&sess_file_path, fs::Permissions::from_mode(0o660));
    }

    let _ = sqlx::query(
        "REPLACE INTO ssession (nname, parent_clname, cttype, ip_address, timeout, last_access, logintime, tsessionid, dbaction, __class)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'clean', 'ssession')",
    )
    .bind(&sess_id)
    .bind(&parent_clname)
    .bind(cttype)
    .bind(client_ip)
    .bind(timeout_val)
    .bind(now)
    .bind(now)
    .bind(&tsess)
    .execute(&state.db)
    .await;

    let max_age = 86_400 * 30;
    let mut headers = HeaderMap::new();
    let cookies = [
        format!(
            "kloxo-clientname={}; Path=/; Max-Age={}; SameSite=Lax",
            username, max_age
        ),
        format!(
            "kloxo-classname=client; Path=/; Max-Age={}; SameSite=Lax",
            max_age
        ),
        format!(
            "kloxo-session-id={}; Path=/; Max-Age={}; SameSite=Lax",
            sess_id, max_age
        ),
        format!(
            "kloxo_token={}; Path=/; Max-Age={}; SameSite=Lax",
            jwt_token, max_age
        ),
    ];

    for c in cookies {
        if let Ok(val) = HeaderValue::from_str(&c) {
            headers.append(header::SET_COOKIE, val);
        }
    }

    (sess_id, headers)
}

