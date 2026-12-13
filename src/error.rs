use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;
use tracing::error;

// ============================================================================
// 2. ERROR HANDLING
// ============================================================================

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("{0}")]
    Unauthorized(String),
    #[error("{0}")]
    Forbidden(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    NotFound(String),
    #[error("Database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error("{0}")]
    SystemExec(String),
    #[error("{0}")]
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, error_type, message) = match &self {
            ApiError::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, "Unauthorized", msg.clone()),
            ApiError::Forbidden(msg) => (StatusCode::FORBIDDEN, "Forbidden", msg.clone()),
            ApiError::BadRequest(msg) => (StatusCode::BAD_REQUEST, "BadRequest", msg.clone()),
            // نکته مهم: بازگرداندن 400 به‌جای 404 برای خطاهای منطقی تا Nginx به اشتباه درخواست را به @api_php_fallback نفرستد
            ApiError::NotFound(msg) => (StatusCode::BAD_REQUEST, "NotFound", msg.clone()),
            ApiError::Database(err) => {
                error!("Database error: {:?}", err);
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "DatabaseError",
                    err.to_string(),
                )
            }
            ApiError::SystemExec(msg) => (StatusCode::INTERNAL_SERVER_ERROR, "SystemError", msg.clone()),
            ApiError::Internal(msg) => (StatusCode::INTERNAL_SERVER_ERROR, "InternalError", msg.clone()),
        };

        let body = Json(json!({
            "success": false,
            "error": error_type,
            "message": message
        }));

        (status, body).into_response()
    }
}

pub type ApiResult<T> = Result<Json<T>, ApiError>;

