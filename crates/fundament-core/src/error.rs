//! The error a handler returns, rendered as JSON.
//!
//! Body: `{"error": message}`, plus `"code"` when the error carries a stable machine-readable code.
//! Internal errors are logged with their cause; the client only sees the generic message set with
//! [`set_internal_message`] (default `internal server error`), so causes never leak.

use std::sync::OnceLock;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

static INTERNAL_MESSAGE: OnceLock<String> = OnceLock::new();

/// Set the message clients see for internal errors (for example in the product's language). First call wins.
pub fn set_internal_message(message: impl Into<String>) {
    let _ = INTERNAL_MESSAGE.set(message.into());
}

fn internal_message() -> &'static str {
    INTERNAL_MESSAGE.get().map(String::as_str).unwrap_or("internal server error")
}

/// An error with an HTTP status, a message for the client and an optional stable code.
#[derive(Debug)]
pub struct ApiError {
    status: StatusCode,
    message: String,
    code: Option<String>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

/// Result of a handler.
pub type ApiResult<T> = Result<T, ApiError>;

impl ApiError {
    /// An error with any status. Statuses that aren't valid become 500.
    pub fn new(status: u16, message: impl Into<String>) -> Self {
        let status = Some(status)
            .filter(|s| (100..600).contains(s))
            .and_then(|s| StatusCode::from_u16(s).ok())
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        Self { status, message: message.into(), code: None, source: None }
    }

    /// 400
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, message)
    }

    /// 401: no or no valid authentication
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(401, message)
    }

    /// 403: authenticated, but not allowed
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(403, message)
    }

    /// 404
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, message)
    }

    /// 409: the record changed since the caller read it, or already exists
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(409, message)
    }

    /// 429
    pub fn too_many_requests(message: impl Into<String>) -> Self {
        Self::new(429, message)
    }

    /// 500 with a cause that is logged but never sent.
    pub fn internal(cause: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self { status: StatusCode::INTERNAL_SERVER_ERROR, message: internal_message().to_string(), code: None, source: Some(cause.into()) }
    }

    /// Add a stable machine-readable code (kebab-case by convention).
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    /// The HTTP status.
    pub fn status(&self) -> StatusCode {
        self.status
    }

    /// The message the client sees.
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The stable code, if any.
    pub fn code(&self) -> Option<&str> {
        self.code.as_deref()
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.source {
            Some(source) => write!(f, "{}: {source}", self.message),
            None => f.write_str(&self.message),
        }
    }
}

impl std::error::Error for ApiError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|e| e as &(dyn std::error::Error + 'static))
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        if let Some(source) = &self.source {
            tracing::error!(error = %source, "internal error");
        }
        let body = match &self.code {
            Some(code) => json!({ "error": self.message, "code": code }),
            None => json!({ "error": self.message }),
        };
        (self.status, Json(body)).into_response()
    }
}

#[cfg(feature = "sqlx")]
impl From<sqlx::Error> for ApiError {
    fn from(e: sqlx::Error) -> Self {
        ApiError::internal(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn body(e: ApiError) -> (u16, serde_json::Value) {
        let res = e.into_response();
        let status = res.status().as_u16();
        let bytes = axum::body::to_bytes(res.into_body(), 1 << 16).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn renders_message_and_code() {
        assert_eq!(body(ApiError::forbidden("no")).await, (403, json!({ "error": "no" })));
        assert_eq!(body(ApiError::bad_request("bad").with_code("too-long")).await, (400, json!({ "error": "bad", "code": "too-long" })));
        assert_eq!(body(ApiError::new(999, "x")).await.0, 500);
    }

    #[tokio::test]
    async fn internal_hides_the_cause() {
        let (status, json) = body(ApiError::internal("disk on fire at /secret/path")).await;
        assert_eq!(status, 500);
        assert!(!json.to_string().contains("secret"));
    }
}
