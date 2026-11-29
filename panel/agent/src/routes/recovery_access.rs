//! Agent endpoints for the "Accès de récupération" (pull access for an
//! external NAS). Thin: the logic lives in `services::recovery_access`.
//!
//! Refusals carry a French sentence in `{"error": …}`: 400 invalid value,
//! 409 state conflict (hand-made setup not adopted, account not managed),
//! 422 configuration refused by sshd/visudo (previous files restored).

use axum::{
    extract::Query,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;

use super::AppState;
use crate::services::recovery_access::{self as ra, ApplyRequest, RaError};

type ApiErr = (StatusCode, Json<serde_json::Value>);

fn to_api(e: RaError) -> ApiErr {
    let status = match &e {
        RaError::Invalid(_) => StatusCode::BAD_REQUEST,
        RaError::Conflict(_) => StatusCode::CONFLICT,
        RaError::Rejected(_) => StatusCode::UNPROCESSABLE_ENTITY,
        RaError::Failed(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (status, Json(serde_json::json!({ "error": e.message() })))
}

/// Run to completion even if the caller gives up: a transaction cancelled
/// half-way would skip its own rollback.
async fn detached<F>(f: F) -> Result<Json<serde_json::Value>, ApiErr>
where
    F: std::future::Future<Output = Result<serde_json::Value, RaError>> + Send + 'static,
{
    tokio::spawn(f)
        .await
        .map_err(|e| to_api(RaError::Failed(format!("tâche interrompue : {e}"))))?
        .map(Json)
        .map_err(to_api)
}

#[derive(Deserialize)]
struct StatusQuery {
    username: Option<String>,
    /// Also answer `probe_exists`: does an account of that name exist?
    probe: Option<String>,
}

/// GET /recovery-access/status[?username=]
async fn status(Query(q): Query<StatusQuery>) -> Json<serde_json::Value> {
    let mut v = ra::status(q.username.as_deref()).await;
    if let Some(p) = q.probe.as_deref() {
        v["probe_exists"] = serde_json::json!(ra::account_exists(p).await);
    }
    Json(v)
}

/// POST /recovery-access/apply
async fn apply(Json(body): Json<ApplyRequest>) -> Result<Json<serde_json::Value>, ApiErr> {
    detached(ra::apply(body, false)).await
}

#[derive(Deserialize, Default)]
struct AdoptRequest {
    #[serde(default)]
    allowed_ips: Vec<String>,
    #[serde(default)]
    ssh_public_keys: Vec<String>,
}

/// POST /recovery-access/adopt-legacy - takes over the hand-made `nas-pull`
/// files (same account, same binds, same journal tag) in one transaction.
async fn adopt(Json(b): Json<AdoptRequest>) -> Result<Json<serde_json::Value>, ApiErr> {
    let req = ApplyRequest {
        username: String::new(),
        paths: Vec::new(),
        allowed_ips: b.allowed_ips,
        ssh_public_keys: b.ssh_public_keys,
    };
    detached(ra::apply(req, true)).await
}

#[derive(Deserialize, Default)]
struct UserBody {
    #[serde(default)]
    username: Option<String>,
}

/// POST /recovery-access/disable
async fn disable(Json(b): Json<UserBody>) -> Result<Json<serde_json::Value>, ApiErr> {
    let user = b.username;
    detached(async move { ra::disable(user.as_deref()).await }).await
}

/// Deliberately no `Debug`: the password must never reach a log line.
#[derive(Deserialize)]
struct PasswordBody {
    username: String,
    password: String,
}

/// POST /recovery-access/password
async fn set_password(Json(body): Json<PasswordBody>) -> Result<Json<serde_json::Value>, ApiErr> {
    detached(async move {
        ra::set_password(&body.username, &body.password).await?;
        Ok(serde_json::json!({ "ok": true }))
    })
    .await
}

#[derive(Deserialize)]
struct LockBody {
    username: String,
}

/// POST /recovery-access/password/lock
async fn lock(Json(body): Json<LockBody>) -> Result<Json<serde_json::Value>, ApiErr> {
    detached(async move {
        ra::lock(&body.username).await?;
        Ok(serde_json::json!({ "ok": true }))
    })
    .await
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/recovery-access/status", get(status))
        .route("/recovery-access/apply", post(apply))
        .route("/recovery-access/adopt-legacy", post(adopt))
        .route("/recovery-access/disable", post(disable))
        .route("/recovery-access/password", post(set_password))
        .route("/recovery-access/password/lock", post(lock))
}
