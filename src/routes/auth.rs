use crate::auth::*;
use crate::config::*;
use crate::error::*;
use axum::{
    extract::{Query, State},
    http::HeaderMap,
    response::{IntoResponse, Redirect, Response},
    Json,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::Row;
use std::time::Duration;

// ============================================================================
// 5. ROUTE HANDLERS — BASE, AUTH & LEGACY SSO
// ============================================================================

/// `GET /` & `GET /api/v1`
pub async fn api_root() -> ApiResult<Value> {
    Ok(Json(json!({
        "success": true,
        "name": "Mfklixo REST API",
        "version": "1.1.0",
        "engine": "rust-axum",
        "status": "operational"
    })))
}

#[derive(Debug, Deserialize)]
pub struct LoginPayload {
    pub username: String,
    pub password: String,
}

pub fn check_kloxo_password(plain: &str, stored_hash: &str, realpass: &str) -> bool {
    if !realpass.is_empty() {
        if plain == realpass {
            return true;
        }
        if let Some(b64) = realpass.strip_prefix("__lxen:") {
            use base64::Engine;
            if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                if let Ok(s) = String::from_utf8(decoded) {
                    if s == plain {
                        return true;
                    }
                }
            }
        }
    }
    if stored_hash.starts_with("$2y$")
        || stored_hash.starts_with("$2b$")
        || stored_hash.starts_with("$2a$")
    {
        return bcrypt::verify(plain, stored_hash).unwrap_or(false);
    }
    if stored_hash.len() == 32 && stored_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        use md5::Digest;
        let digest = md5::Md5::digest(plain.as_bytes());
        return hex::encode(digest).eq_ignore_ascii_case(stored_hash);
    }
    !stored_hash.is_empty() && plain == stored_hash
}

/// `POST /api/v1/auth/login`
pub async fn auth_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<LoginPayload>,
) -> Result<Response, ApiError> {
    let client_ip = headers
        .get("x-forwarded-for")
        .or_else(|| headers.get("x-real-ip"))
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(',').next())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string());

    let now = std::time::Instant::now();
    {
        if let Ok(mut attempts) = state.login_attempts.lock() {
            attempts.retain(|_, (_, time)| now.duration_since(*time) < Duration::from_secs(60));
            if let Some((count, _)) = attempts.get(&client_ip) {
                if *count >= 10 {
                    return Err(ApiError::BadRequest(
                        "Too many failed login attempts. Please wait 1 minute.".to_string(),
                    ));
                }
            }
        }
    }

    let row = sqlx::query(
        "SELECT nname, password, realpass, cttype FROM client WHERE nname = ? LIMIT 1",
    )
    .bind(&payload.username)
    .fetch_optional(&state.db)
    .await?;

    let Some(row) = row else {
        if let Ok(mut attempts) = state.login_attempts.lock() {
            let entry = attempts.entry(client_ip).or_insert((0, now));
            entry.0 += 1;
            entry.1 = now;
        }
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_string(),
        ));
    };

    let stored_pass: String = row.try_get("password").unwrap_or_default();
    let realpass: String = row.try_get("realpass").unwrap_or_default();

    if !check_kloxo_password(&payload.password, &stored_pass, &realpass) {
        if let Ok(mut attempts) = state.login_attempts.lock() {
            let entry = attempts.entry(client_ip).or_insert((0, now));
            entry.0 += 1;
            entry.1 = now;
        }
        return Err(ApiError::Unauthorized(
            "Invalid username or password".to_string(),
        ));
    }

    if let Ok(mut attempts) = state.login_attempts.lock() {
        attempts.remove(&client_ip);
    }

    let username: String = row
        .try_get("nname")
        .unwrap_or_else(|_| payload.username.clone());

    // Transparently upgrade legacy MD5 / plaintext passwords to bcrypt on login
    let is_bcrypt = stored_pass.starts_with("$2y$")
        || stored_pass.starts_with("$2b$")
        || stored_pass.starts_with("$2a$");
    if !is_bcrypt || !realpass.is_empty() {
        if let Ok(upgraded_hash) = bcrypt::hash(&payload.password, bcrypt::DEFAULT_COST) {
            let _ = sqlx::query("UPDATE client SET password = ?, realpass = '' WHERE nname = ?")
                .bind(upgraded_hash)
                .bind(&username)
                .execute(&state.db)
                .await;
        }
    }
    let cttype: String = row
        .try_get("cttype")
        .unwrap_or_else(|_| "admin".to_string());
    let role = if cttype == "admin" || cttype == "superadmin" || username == "admin" {
        "superadmin"
    } else if cttype == "reseller" {
        "reseller"
    } else {
        "client"
    };

    let token = issue_jwt(&username, role, &state.jwt_secret)?;
    let (_, cookie_headers) =
        create_legacy_sso_session(&state, &username, role, &token, "127.0.0.1").await;

    let body = Json(json!({
        "success": true,
        "status": "success",
        "token": token,
        "user": {
            "username": username,
            "name": username,
            "role": role,
            "type": cttype
        }
    }));

    Ok((cookie_headers, body).into_response())
}

/// `GET /api/v1/auth/me`
pub async fn auth_me(claims: Claims) -> ApiResult<Value> {
    Ok(Json(json!({
        "success": true,
        "status": "success",
        "user": {
            "username": claims.sub,
            "name": claims.sub,
            "role": claims.normalized_role(),
            "type": claims.user_type
        }
    })))
}

#[derive(Debug, Deserialize)]
pub struct ImpersonatePayload {
    pub username: String,
}

/// `POST /api/v1/auth/impersonate`
pub async fn auth_impersonate(
    State(state): State<AppState>,
    claims: Claims,
    Json(payload): Json<ImpersonatePayload>,
) -> ApiResult<Value> {
    if !claims.is_superadmin() && !claims.is_reseller() {
        return Err(ApiError::Forbidden("Only administrators and resellers can impersonate clients".to_string()));
    }

    let target_user = payload.username.trim();

    if claims.is_reseller() {
        let owner_check = sqlx::query("SELECT nname FROM client WHERE nname = ? AND parent_clname = ? LIMIT 1")
            .bind(target_user)
            .bind(&claims.sub)
            .fetch_optional(&state.db)
            .await?;
        if owner_check.is_none() {
            return Err(ApiError::Forbidden("You can only login as your own customer accounts".to_string()));
        }
    }

    let row = sqlx::query("SELECT nname, cttype FROM client WHERE nname = ? LIMIT 1")
        .bind(target_user)
        .fetch_optional(&state.db)
        .await?;

    let Some(row) = row else {
        return Err(ApiError::NotFound(format!("User {} not found", target_user)));
    };

    let cttype: String = row.try_get("cttype").unwrap_or_else(|_| "customer".to_string());
    let role = if cttype == "admin" || cttype == "superadmin" || target_user == "admin" {
        "superadmin"
    } else if cttype == "reseller" {
        "reseller"
    } else {
        "client"
    };

    let token = issue_jwt(target_user, role, &state.jwt_secret)?;

    Ok(Json(json!({
        "success": true,
        "status": "success",
        "token": token,
        "user": {
            "username": target_user,
            "name": target_user,
            "role": role,
            "type": cttype,
            "impersonated": true,
            "impersonator": claims.sub
        }
    })))
}

#[derive(Debug, Deserialize)]
pub struct SsoQuery {
    pub token: Option<String>,
}

/// `GET /legacy-sso.php` & `GET /api/v1/auth/sso`
pub async fn legacy_sso_bridge(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<SsoQuery>,
) -> Response {
    if query.token.is_none() {
        if let Some(existing_sess) = extract_cookie_value(&headers, "kloxo-session-id") {
            let clean_sess: String = existing_sess
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect();
            if !clean_sess.is_empty()
                && state.cfg.kloxo_session_dir.join(&clean_sess).exists()
            {
                return Redirect::to("/display.php?frm_action=show").into_response();
            }
        }
    }

    let token_candidate = query
        .token
        .or_else(|| extract_cookie_value(&headers, "kloxo_token"));

    if let Some(token) = token_candidate {
        if let Ok(claims) = verify_jwt_token(&token, &state.jwt_secret) {
            let (_, cookie_headers) = create_legacy_sso_session(
                &state,
                &claims.sub,
                claims.normalized_role(),
                &token,
                "127.0.0.1",
            )
            .await;

            return (
                cookie_headers,
                Redirect::to("/display.php?frm_action=show"),
            )
                .into_response();
        }
    }

    Redirect::to("/login/").into_response()
}

