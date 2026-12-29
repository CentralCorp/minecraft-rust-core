//! CentralCorp Auth-Guard v1 (`cc-ag-v1`) client primitives.
//!
//! Provides ticket request/response models, cross-language `ccag1` payload parsing,
//! key-id (`kid`) and challenge proof (`sha256(nonce + ":" + ticket)`) computation,
//! streaming launcher binary SHA-256 hashing, JWKS fetching, and secure ephemeral
//! `0600` handoff ticket file management (`ccag-handoff-v1`).

use std::fmt;
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::utils::hash::{sha256_bytes, sha256_file};

/// Prefix identifying signed CentralCorp Auth-Guard v1 tickets.
pub const TICKET_PREFIX: &str = "ccag1.";

/// Filename prefix for ephemeral handoff ticket files inside an instance directory.
pub const TICKET_FILE_PREFIX: &str = ".cc_auth_ticket_";

/// Filename suffix for ephemeral handoff ticket files inside an instance directory.
pub const TICKET_FILE_SUFFIX: &str = ".tmp";

/// Current handoff file schema version (`ccag-handoff-v1`).
pub const HANDOFF_SCHEMA_VERSION: u32 = 1;

/// Environment variable passing the ephemeral handoff ticket file path to the JVM.
pub const ENV_TICKET_FILE: &str = "CENTRALCORP_AUTH_TICKET_FILE";

/// Environment variable passing the non-secret JWKS endpoint URL to the JVM.
pub const ENV_JWKS_URL: &str = "CENTRALCORP_AUTH_JWKS_URL";

/// Environment variable passing the launcher loopback IPC ticket-refresh URL to the JVM.
pub const ENV_IPC_URL: &str = "CENTRALCORP_AUTH_IPC_URL";

/// Environment variable passing the ephemeral Bearer token for the loopback IPC server.
pub const ENV_IPC_TOKEN: &str = "CENTRALCORP_AUTH_IPC_TOKEN";

fn default_mode() -> String {
    "permissive".to_string()
}

fn default_handoff_version() -> u32 {
    HANDOFF_SCHEMA_VERSION
}

/// Errors returned by Auth-Guard v1 operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthGuardError {
    #[error("Auth-Guard error ({code}): {message}")]
    Api {
        status: u16,
        code: String,
        message: String,
    },

    #[error("Auth-Guard network error: {0}")]
    Network(String),

    #[error("Auth-Guard invalid ticket: {0}")]
    InvalidTicket(String),

    #[error("Auth-Guard I/O error: {0}")]
    Io(String),
}

impl AuthGuardError {
    /// Machine-readable error code (e.g. `outdated_launcher`, `invalid_build_hash`,
    /// `maintenance`, `account_banned`, `not_whitelisted`, `network_error`).
    pub fn code(&self) -> &str {
        match self {
            AuthGuardError::Api { code, .. } => code.as_str(),
            AuthGuardError::Network(_) => "network_error",
            AuthGuardError::InvalidTicket(_) => "invalid_ticket",
            AuthGuardError::Io(_) => "io_error",
        }
    }

    /// Machine-readable code prefixed with `auth_guard_` for launcher/UI error routing.
    pub fn prefixed_code(&self) -> String {
        let raw = self.code();
        if raw.starts_with("auth_guard_") {
            raw.to_string()
        } else {
            format!("auth_guard_{raw}")
        }
    }

    /// HTTP status code if this error came from an API response.
    pub fn status(&self) -> Option<u16> {
        match self {
            AuthGuardError::Api { status, .. } => Some(*status),
            _ => None,
        }
    }
}

/// Remote Auth-Guard configuration returned per-instance or globally by Panel/Plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthGuardConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_launcher_version: Option<String>,
    #[serde(default)]
    pub enforce_build_manifest: bool,
}

impl Default for AuthGuardConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "off".to_string(),
            ticket_url: None,
            jwks_url: None,
            min_launcher_version: None,
            enforce_build_manifest: false,
        }
    }
}

impl AuthGuardConfig {
    /// Returns `true` when Auth-Guard should request a ticket at launch time.
    ///
    /// Active when `mode != "off"` and either `enabled == true` or a non-empty `ticket_url`
    /// is explicitly configured.
    pub fn is_active(&self) -> bool {
        let mode = self.mode.trim();
        if mode.eq_ignore_ascii_case("off") {
            return false;
        }
        if self.enabled {
            return true;
        }
        self.ticket_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some()
    }

    /// Returns `true` when ticket failures must abort game launch.
    pub fn is_strict(&self) -> bool {
        self.mode.trim().eq_ignore_ascii_case("strict")
    }
}

/// JSON request body posted to `/utils/auth-guard/ticket` or `/api/centralcorp/auth-guard/ticket`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthGuardTicketRequest {
    pub provider: String,
    pub access_token: String,
    pub instance: String,
    pub launcher_version: String,
    #[serde(default)]
    pub binary_hash: String,
}

impl fmt::Debug for AuthGuardTicketRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthGuardTicketRequest")
            .field("provider", &self.provider)
            .field("access_token", &"[REDACTED]")
            .field("instance", &self.instance)
            .field("launcher_version", &self.launcher_version)
            .field("binary_hash", &self.binary_hash)
            .finish()
    }
}

/// JSON response returned on successful ticket issuance.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthGuardTicketResponse {
    #[serde(default)]
    pub ok: bool,
    pub ticket: String,
    pub jti: String,
    pub kid: String,
    pub uuid: String,
    pub username: String,
    pub provider: String,
    pub instance: String,
    pub expires_at: i64,
}

impl fmt::Debug for AuthGuardTicketResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthGuardTicketResponse")
            .field("ok", &self.ok)
            .field("ticket", &"[REDACTED]")
            .field("jti", &self.jti)
            .field("kid", &self.kid)
            .field("uuid", &self.uuid)
            .field("username", &self.username)
            .field("provider", &self.provider)
            .field("instance", &self.instance)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Decoded payload of a `ccag1.<payload>.<sig>` Auth-Guard ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthGuardTicketPayload {
    pub v: u32,
    pub kid: String,
    pub jti: String,
    pub sub: String,
    pub name: String,
    pub provider: String,
    pub instance: String,
    #[serde(default)]
    pub lver: String,
    #[serde(default)]
    pub bhash: String,
    pub iat: i64,
    pub exp: i64,
}

/// Single Ed25519 JWK entry returned by the Auth-Guard JWKS endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthGuardJwkKey {
    pub kid: String,
    #[serde(default)]
    pub kty: String,
    #[serde(default)]
    pub crv: String,
    #[serde(default)]
    pub x: String,
    #[serde(default, rename = "use", skip_serializing_if = "Option::is_none")]
    pub key_use: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
}

/// JWKS document returned by `/utils/auth-guard/jwks` or `/api/centralcorp/auth-guard/jwks`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthGuardJwks {
    #[serde(default)]
    pub keys: Vec<AuthGuardJwkKey>,
}

/// Ephemeral handoff JSON written to `.cc_auth_ticket_<uuid>.tmp` and returned by the
/// launcher loopback IPC server (`ccag-handoff-v1`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffTicketFile {
    #[serde(default = "default_handoff_version")]
    pub version: u32,
    pub ticket: String,
    pub jti: String,
    pub expires_at: i64,
    pub instance: String,
    pub launcher_version: String,
    #[serde(default)]
    pub binary_hash: String,
}

impl HandoffTicketFile {
    /// Builds a `ccag-handoff-v1` payload from a freshly issued [`AuthGuardTicketResponse`].
    pub fn from_response(
        response: &AuthGuardTicketResponse,
        launcher_version: impl Into<String>,
        binary_hash: impl Into<String>,
    ) -> Self {
        Self {
            version: HANDOFF_SCHEMA_VERSION,
            ticket: response.ticket.clone(),
            jti: response.jti.clone(),
            expires_at: response.expires_at,
            instance: response.instance.clone(),
            launcher_version: launcher_version.into(),
            binary_hash: binary_hash.into(),
        }
    }
}

impl fmt::Debug for HandoffTicketFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandoffTicketFile")
            .field("version", &self.version)
            .field("ticket", &"[REDACTED]")
            .field("jti", &self.jti)
            .field("expires_at", &self.expires_at)
            .field("instance", &self.instance)
            .field("launcher_version", &self.launcher_version)
            .field("binary_hash", &self.binary_hash)
            .finish()
    }
}

/// Computes the 16-character lowercase hex Auth-Guard key identifier (`kid`) from raw
/// Ed25519 public key bytes: `hex(sha256(pub_bytes))[..16]`.
pub fn compute_kid(pub_bytes: &[u8]) -> String {
    let digest = sha256_bytes(pub_bytes);
    digest[..16].to_string()
}

/// Computes the lowercase hex challenge proof matching the Panel/Plugin contract:
/// `sha256(format!("{nonce}:{ticket}"))`.
pub fn compute_proof(nonce: &str, ticket: &str) -> String {
    let input = format!("{nonce}:{ticket}");
    sha256_bytes(input.as_bytes())
}

/// Parses and structurally validates a `ccag1.<payload_b64u>.<sig_b64u>` ticket without
/// performing signature verification (verification is performed server-side or via JWKS).
pub fn parse_ticket_payload(ticket: &str) -> Result<AuthGuardTicketPayload, AuthGuardError> {
    let trimmed = ticket.trim();
    let mut parts = trimmed.split('.');
    let prefix = parts
        .next()
        .ok_or_else(|| AuthGuardError::InvalidTicket("Missing ticket prefix".to_string()))?;
    let payload_b64u = parts
        .next()
        .ok_or_else(|| AuthGuardError::InvalidTicket("Missing ticket payload".to_string()))?;
    let sig_b64u = parts
        .next()
        .ok_or_else(|| AuthGuardError::InvalidTicket("Missing ticket signature".to_string()))?;

    if parts.next().is_some() {
        return Err(AuthGuardError::InvalidTicket(
            "Ticket contains too many segments".to_string(),
        ));
    }
    if prefix != "ccag1" {
        return Err(AuthGuardError::InvalidTicket(format!(
            "Unsupported ticket prefix '{prefix}'"
        )));
    }
    if payload_b64u.is_empty() {
        return Err(AuthGuardError::InvalidTicket(
            "Empty ticket payload segment".to_string(),
        ));
    }
    if sig_b64u.is_empty() {
        return Err(AuthGuardError::InvalidTicket(
            "Empty ticket signature segment".to_string(),
        ));
    }

    // Validate signature segment is well-formed base64url (no padding)
    URL_SAFE_NO_PAD
        .decode(sig_b64u)
        .map_err(|e| AuthGuardError::InvalidTicket(format!("Invalid signature encoding: {e}")))?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(payload_b64u)
        .map_err(|e| AuthGuardError::InvalidTicket(format!("Invalid payload encoding: {e}")))?;

    let payload: AuthGuardTicketPayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| AuthGuardError::InvalidTicket(format!("Invalid payload JSON: {e}")))?;

    if payload.v != 1 {
        return Err(AuthGuardError::InvalidTicket(format!(
            "Unsupported ticket version {}",
            payload.v
        )));
    }
    if payload.kid.trim().is_empty()
        || payload.jti.trim().is_empty()
        || payload.sub.trim().is_empty()
        || payload.name.trim().is_empty()
    {
        return Err(AuthGuardError::InvalidTicket(
            "Ticket payload missing required claims".to_string(),
        ));
    }

    Ok(payload)
}

/// Computes the lowercase hex SHA-256 hash of a binary file using streaming reads.
pub async fn compute_binary_sha256(path: &Path) -> Result<String, AuthGuardError> {
    sha256_file(path)
        .await
        .map_err(|e| AuthGuardError::Io(format!("Failed to hash '{}': {e}", path.display())))
}

/// Maps a launcher `account.meta.type` value to the Auth-Guard v1 `provider` string.
/// Returns `None` for offline / legacy Mojang crack accounts.
pub fn resolve_provider_name(account_type: &str) -> Option<&'static str> {
    match account_type.trim().to_ascii_lowercase().as_str() {
        "azauth" | "azuriom" => Some("azuriom"),
        "microsoft" | "xbox" | "msa" => Some("microsoft"),
        _ => None,
    }
}

/// Derives the default Auth-Guard ticket issuance URL matching Panel vs Azuriom Plugin routes.
pub fn derive_ticket_url(base_url: &str, is_azuriom_env: bool) -> String {
    let base = base_url.trim().trim_end_matches('/');
    if is_azuriom_env {
        format!("{base}/api/centralcorp/auth-guard/ticket")
    } else {
        format!("{base}/utils/auth-guard/ticket")
    }
}

/// Derives the default Auth-Guard JWKS URL matching Panel vs Azuriom Plugin routes.
pub fn derive_jwks_url(base_url: &str, is_azuriom_env: bool) -> String {
    let base = base_url.trim().trim_end_matches('/');
    if is_azuriom_env {
        format!("{base}/api/centralcorp/auth-guard/jwks")
    } else {
        format!("{base}/utils/auth-guard/jwks")
    }
}

/// Generates a fresh random UUID v4 Bearer token for the loopback IPC server.
pub fn generate_ipc_token() -> String {
    Uuid::new_v4().to_string()
}

/// Requests a freshly signed Auth-Guard v1 ticket from the Panel or Azuriom Plugin.
pub async fn request_ticket(
    http: &reqwest::Client,
    ticket_url: &str,
    req: &AuthGuardTicketRequest,
) -> Result<AuthGuardTicketResponse, AuthGuardError> {
    let resp = http
        .post(ticket_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .json(req)
        .send()
        .await
        .map_err(|e| AuthGuardError::Network(format!("Ticket request failed: {e}")))?;

    let status = resp.status();
    let body_text = resp
        .text()
        .await
        .map_err(|e| AuthGuardError::Network(format!("Failed reading ticket response: {e}")))?;

    let parsed_val: Option<serde_json::Value> = serde_json::from_str(&body_text).ok();

    if !status.is_success() {
        let code = parsed_val
            .as_ref()
            .and_then(|v| {
                v.get("code")
                    .or_else(|| v.get("error"))
                    .or_else(|| v.get("reason"))
                    .and_then(|s| s.as_str())
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("http_{}", status.as_u16()));

        let message = parsed_val
            .as_ref()
            .and_then(|v| {
                v.get("message")
                    .or_else(|| v.get("error_description"))
                    .or_else(|| v.get("error"))
                    .and_then(|s| s.as_str())
            })
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                let snippet = crate::auth::summarize_non_json_body(&body_text);
                if snippet.is_empty() {
                    format!(
                        "HTTP {} {}",
                        status.as_u16(),
                        status.canonical_reason().unwrap_or("Error")
                    )
                } else {
                    format!("HTTP {}: {snippet}", status.as_u16())
                }
            });

        return Err(AuthGuardError::Api {
            status: status.as_u16(),
            code,
            message,
        });
    }

    let val = parsed_val.ok_or_else(|| {
        let snippet = crate::auth::summarize_non_json_body(&body_text);
        let msg = if snippet.is_empty() {
            "Empty or invalid JSON response from ticket endpoint".to_string()
        } else {
            format!("Invalid JSON response from ticket endpoint: {snippet}")
        };
        AuthGuardError::InvalidTicket(msg)
    })?;

    if val.get("ok").and_then(|v| v.as_bool()) == Some(false) {
        let code = val
            .get("code")
            .or_else(|| val.get("error"))
            .or_else(|| val.get("reason"))
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("rejected")
            .to_string();
        let message = val
            .get("message")
            .or_else(|| val.get("error_description"))
            .and_then(|s| s.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Auth-Guard rejected ticket request")
            .to_string();
        return Err(AuthGuardError::Api {
            status: status.as_u16(),
            code,
            message,
        });
    }

    let ticket = val
        .get("ticket")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            AuthGuardError::InvalidTicket("Malformed ticket response: missing field `ticket`".to_string())
        })?
        .to_string();

    if !ticket.starts_with(TICKET_PREFIX) {
        return Err(AuthGuardError::InvalidTicket(
            "Returned ticket does not start with 'ccag1.'".to_string(),
        ));
    }

    let payload = parse_ticket_payload(&ticket)?;

    let ok = val
        .get("ok")
        .and_then(|v| v.as_bool())
        .unwrap_or_else(|| val.get("status").and_then(|v| v.as_str()) != Some("error"));

    let pick_str = |keys: &[&str], fallback: &str| -> String {
        for key in keys {
            if let Some(s) = val.get(*key).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) {
                return s.to_string();
            }
        }
        fallback.to_string()
    };

    let expires_at = val
        .get("expires_at")
        .or_else(|| val.get("exp"))
        .and_then(|v| v.as_i64())
        .unwrap_or(payload.exp);

    let ticket_resp = AuthGuardTicketResponse {
        ok,
        jti: pick_str(&["jti"], &payload.jti),
        kid: pick_str(&["kid"], &payload.kid),
        uuid: pick_str(&["uuid", "sub"], &payload.sub),
        username: pick_str(&["username", "name"], &payload.name),
        provider: pick_str(&["provider"], &payload.provider),
        instance: pick_str(&["instance"], &payload.instance),
        expires_at,
        ticket,
    };

    Ok(ticket_resp)
}

/// Fetches the Auth-Guard JWKS public key set from the Panel or Azuriom Plugin.
pub async fn fetch_jwks(
    http: &reqwest::Client,
    jwks_url: &str,
) -> Result<AuthGuardJwks, AuthGuardError> {
    let resp = http
        .get(jwks_url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| AuthGuardError::Network(format!("JWKS request failed: {e}")))?;

    let status = resp.status();
    let body_text = resp
        .text()
        .await
        .map_err(|e| AuthGuardError::Network(format!("Failed reading JWKS response: {e}")))?;

    if !status.is_success() {
        return Err(AuthGuardError::Api {
            status: status.as_u16(),
            code: format!("http_{}", status.as_u16()),
            message: format!("JWKS endpoint returned HTTP {}", status.as_u16()),
        });
    }

    serde_json::from_str(&body_text)
        .map_err(|e| AuthGuardError::InvalidTicket(format!("Malformed JWKS JSON: {e}")))
}

/// Writes an ephemeral `ccag-handoff-v1` JSON file named `.cc_auth_ticket_<uuid>.tmp` inside
/// `instance_dir`, restricting permissions to `0o600` on Unix.
pub async fn write_ephemeral_ticket_file(
    instance_dir: &Path,
    payload: &HandoffTicketFile,
) -> Result<PathBuf, AuthGuardError> {
    tokio::fs::create_dir_all(instance_dir).await.map_err(|e| {
        AuthGuardError::Io(format!(
            "Failed to create instance directory '{}': {e}",
            instance_dir.display()
        ))
    })?;

    let filename = format!("{TICKET_FILE_PREFIX}{}{TICKET_FILE_SUFFIX}", Uuid::new_v4());
    let file_path = instance_dir.join(filename);
    let bytes = serde_json::to_vec(payload)
        .map_err(|e| AuthGuardError::Io(format!("Failed to serialize handoff ticket: {e}")))?;

    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
    }

    let mut file = opts.open(&file_path).await.map_err(|e| {
        AuthGuardError::Io(format!(
            "Failed to create ephemeral ticket file '{}': {e}",
            file_path.display()
        ))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::Permissions::from_mode(0o600);
        if let Err(e) = tokio::fs::set_permissions(&file_path, perms).await {
            let _ = tokio::fs::remove_file(&file_path).await;
            return Err(AuthGuardError::Io(format!(
                "Failed to set 0600 permissions on '{}': {e}",
                file_path.display()
            )));
        }
    }

    if let Err(e) = file.write_all(&bytes).await {
        let _ = tokio::fs::remove_file(&file_path).await;
        return Err(AuthGuardError::Io(format!(
            "Failed to write ephemeral ticket file '{}': {e}",
            file_path.display()
        )));
    }

    if let Err(e) = file.flush().await {
        let _ = tokio::fs::remove_file(&file_path).await;
        return Err(AuthGuardError::Io(format!(
            "Failed to flush ephemeral ticket file '{}': {e}",
            file_path.display()
        )));
    }

    Ok(file_path)
}

/// Removes any leftover `.cc_auth_ticket_*.tmp` files from `instance_dir`.
/// Returns the number of files deleted.
pub fn cleanup_stale_ticket_files(instance_dir: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(instance_dir) else {
        return 0;
    };

    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(TICKET_FILE_PREFIX) && name_str.ends_with(TICKET_FILE_SUFFIX) {
            if std::fs::remove_file(entry.path()).is_ok() {
                removed += 1;
            }
        }
    }
    removed
}

/// Best-effort deletion of a single ephemeral ticket file.
pub fn remove_ticket_file_best_effort(path: &Path) {
    let _ = std::fs::remove_file(path);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // Cross-language test vector generated by PHP `ext-sodium`
    const VECTOR_PUBLIC_KEY_B64U: &str = "E9u3c3vm4Mdu7nPuuEalcT2CedXS11TrysxmxhL3mpg";
    const VECTOR_KID: &str = "165d9bf28c2c941a";
    const VECTOR_TICKET: &str = "ccag1.eyJ2IjoxLCJraWQiOiIxNjVkOWJmMjhjMmM5NDFhIiwianRpIjoiMTExMTExMTEtMjIyMi00MzMzLTg0NDQtNTU1NTU1NTU1NTU1Iiwic3ViIjoiNTUwZTg0MDAtZTI5Yi00MWQ0LWE3MTYtNDQ2NjU1NDQwMDAwIiwibmFtZSI6IlJpcHRpYXoiLCJwcm92aWRlciI6Im1pY3Jvc29mdCIsImluc3RhbmNlIjoic3Vydml2YWwiLCJsdmVyIjoiMi41LjAiLCJiaGFzaCI6IiIsImlhdCI6MTc5ODQ5ODAwMCwiZXhwIjoxNzk4NDk4MDYwfQ.A_m_nxUz2ptbX79rRoaw0Ss7039idaQfXV7SxLWIPiqXDRTuepyhhPOKZ3foNHrMtB6GhsShzXieLB8QKsjQCA";
    const VECTOR_NONCE: &str = "cc-vector-nonce-01";
    const VECTOR_PROOF: &str = "f28764335d40298c6f8f0171737af5bcf58893ba6411bb5a68f14a3428214907";
    const VECTOR_SUB: &str = "550e8400-e29b-41d4-a716-446655440000";
    const VECTOR_NAME: &str = "Riptiaz";
    const VECTOR_INSTANCE: &str = "survival";
    const VECTOR_IAT: i64 = 1798498000;
    const VECTOR_EXP: i64 = 1798498060;

    async fn spawn_one_shot_http_server(
        status_line: &'static str,
        body: String,
    ) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();

            let response = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            req_text
        });
        (format!("http://{addr}"), handle)
    }

    #[test]
    fn test_cross_language_vector_kid_ticket_and_proof() {
        let pub_bytes = URL_SAFE_NO_PAD.decode(VECTOR_PUBLIC_KEY_B64U).unwrap();
        assert_eq!(compute_kid(&pub_bytes), VECTOR_KID);

        let payload = parse_ticket_payload(VECTOR_TICKET).unwrap();
        assert_eq!(payload.v, 1);
        assert_eq!(payload.kid, VECTOR_KID);
        assert_eq!(payload.jti, "11111111-2222-4333-8444-555555555555");
        assert_eq!(payload.sub, VECTOR_SUB);
        assert_eq!(payload.name, VECTOR_NAME);
        assert_eq!(payload.provider, "microsoft");
        assert_eq!(payload.instance, VECTOR_INSTANCE);
        assert_eq!(payload.lver, "2.5.0");
        assert_eq!(payload.bhash, "");
        assert_eq!(payload.iat, VECTOR_IAT);
        assert_eq!(payload.exp, VECTOR_EXP);

        assert_eq!(compute_proof(VECTOR_NONCE, VECTOR_TICKET), VECTOR_PROOF);
    }

    #[test]
    fn test_parse_ticket_rejects_malformed() {
        assert!(parse_ticket_payload("not-a-ticket").is_err());
        assert!(parse_ticket_payload("ccag2.abc.def").is_err());
        assert!(parse_ticket_payload("ccag1.abc.").is_err());
        assert!(parse_ticket_payload("ccag1.abc.def.ghi").is_err());
    }

    #[test]
    fn test_auth_guard_config_and_helpers() {
        let off = AuthGuardConfig {
            enabled: true,
            mode: "off".to_string(),
            ticket_url: Some("https://panel.example.com/utils/auth-guard/ticket".to_string()),
            ..Default::default()
        };
        assert!(!off.is_active());
        assert!(!off.is_strict());

        let permissive = AuthGuardConfig {
            enabled: true,
            mode: "permissive".to_string(),
            ..Default::default()
        };
        assert!(permissive.is_active());
        assert!(!permissive.is_strict());

        let strict_url_only = AuthGuardConfig {
            enabled: false,
            mode: "strict".to_string(),
            ticket_url: Some("https://panel.example.com/custom/ticket".to_string()),
            ..Default::default()
        };
        assert!(strict_url_only.is_active());
        assert!(strict_url_only.is_strict());

        assert_eq!(resolve_provider_name("AZauth"), Some("azuriom"));
        assert_eq!(resolve_provider_name("azuriom"), Some("azuriom"));
        assert_eq!(resolve_provider_name("Microsoft"), Some("microsoft"));
        assert_eq!(resolve_provider_name("msa"), Some("microsoft"));
        assert_eq!(resolve_provider_name("Offline"), None);
        assert_eq!(resolve_provider_name("Mojang"), None);

        assert_eq!(
            derive_ticket_url("https://panel.example.com/", false),
            "https://panel.example.com/utils/auth-guard/ticket"
        );
        assert_eq!(
            derive_ticket_url("https://az.example.com/", true),
            "https://az.example.com/api/centralcorp/auth-guard/ticket"
        );
        assert_eq!(
            derive_jwks_url("https://panel.example.com/", false),
            "https://panel.example.com/utils/auth-guard/jwks"
        );
        assert_eq!(
            derive_jwks_url("https://az.example.com/", true),
            "https://az.example.com/api/centralcorp/auth-guard/jwks"
        );
    }

    #[test]
    fn test_debug_redacts_secrets() {
        let req = AuthGuardTicketRequest {
            provider: "microsoft".to_string(),
            access_token: "super-secret-access-token".to_string(),
            instance: "survival".to_string(),
            launcher_version: "5.0.0".to_string(),
            binary_hash: "abc".to_string(),
        };
        let req_dbg = format!("{req:?}");
        assert!(!req_dbg.contains("super-secret-access-token"));
        assert!(req_dbg.contains("[REDACTED]"));

        let resp = AuthGuardTicketResponse {
            ok: true,
            ticket: VECTOR_TICKET.to_string(),
            jti: "1111".to_string(),
            kid: VECTOR_KID.to_string(),
            uuid: VECTOR_SUB.to_string(),
            username: VECTOR_NAME.to_string(),
            provider: "microsoft".to_string(),
            instance: VECTOR_INSTANCE.to_string(),
            expires_at: VECTOR_EXP,
        };
        let resp_dbg = format!("{resp:?}");
        assert!(!resp_dbg.contains(VECTOR_TICKET));
        assert!(resp_dbg.contains("[REDACTED]"));

        let handoff = HandoffTicketFile::from_response(&resp, "5.0.0-preview.21", "deadbeef");
        let handoff_dbg = format!("{handoff:?}");
        assert!(!handoff_dbg.contains(VECTOR_TICKET));
        assert!(handoff_dbg.contains("[REDACTED]"));
    }

    #[tokio::test]
    async fn test_compute_binary_sha256_matches_known_digest() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("sample.bin");
        tokio::fs::write(&path, b"centralcorp-auth-guard").await.unwrap();

        let expected = sha256_bytes(b"centralcorp-auth-guard");
        let actual = compute_binary_sha256(&path).await.unwrap();
        assert_eq!(actual, expected);
    }

    #[tokio::test]
    async fn test_ephemeral_ticket_file_permissions_schema_and_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let instance_dir = tmp.path().join("instances").join("survival");

        let handoff = HandoffTicketFile {
            version: 1,
            ticket: VECTOR_TICKET.to_string(),
            jti: "11111111-2222-4333-8444-555555555555".to_string(),
            expires_at: VECTOR_EXP,
            instance: "survival".to_string(),
            launcher_version: "5.0.0-preview.21".to_string(),
            binary_hash: "0123456789abcdef".to_string(),
        };

        let path = write_ephemeral_ticket_file(&instance_dir, &handoff)
            .await
            .unwrap();
        let fname = path.file_name().unwrap().to_string_lossy();
        assert!(fname.starts_with(TICKET_FILE_PREFIX));
        assert!(fname.ends_with(TICKET_FILE_SUFFIX));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "ticket file must have 0600 permissions");
        }

        let raw_json = std::fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["ticket"], VECTOR_TICKET);
        assert_eq!(parsed["jti"], "11111111-2222-4333-8444-555555555555");
        assert_eq!(parsed["expires_at"], VECTOR_EXP);
        assert_eq!(parsed["instance"], "survival");
        assert_eq!(parsed["launcher_version"], "5.0.0-preview.21");
        assert_eq!(parsed["binary_hash"], "0123456789abcdef");

        // Unrelated file must NOT be deleted by cleanup
        let keep_path = instance_dir.join("options.txt");
        std::fs::write(&keep_path, "lang:en_us").unwrap();

        let removed = cleanup_stale_ticket_files(&instance_dir);
        assert_eq!(removed, 1);
        assert!(!path.exists());
        assert!(keep_path.exists());
    }

    #[tokio::test]
    async fn test_request_ticket_success_and_4xx_error() {
        let ok_body = serde_json::json!({
            "ok": true,
            "ticket": VECTOR_TICKET,
            "jti": "11111111-2222-4333-8444-555555555555",
            "kid": VECTOR_KID,
            "uuid": VECTOR_SUB,
            "username": VECTOR_NAME,
            "provider": "microsoft",
            "instance": VECTOR_INSTANCE,
            "expires_at": VECTOR_EXP,
        })
        .to_string();

        let (base_url, handle) = spawn_one_shot_http_server("200 OK", ok_body).await;
        let http = reqwest::Client::new();
        let req = AuthGuardTicketRequest {
            provider: "microsoft".to_string(),
            access_token: "tok-123".to_string(),
            instance: "survival".to_string(),
            launcher_version: "5.0.0-preview.21".to_string(),
            binary_hash: "deadbeef".to_string(),
        };

        let resp = request_ticket(&http, &format!("{base_url}/utils/auth-guard/ticket"), &req)
            .await
            .unwrap();
        assert!(resp.ok);
        assert_eq!(resp.ticket, VECTOR_TICKET);
        assert_eq!(resp.kid, VECTOR_KID);
        let raw_req = handle.await.unwrap();
        assert!(raw_req.starts_with("POST /utils/auth-guard/ticket "));
        assert!(raw_req.contains("\"access_token\":\"tok-123\""));

        let err_body = serde_json::json!({
            "ok": false,
            "code": "outdated_launcher",
            "message": "Please update your launcher to 5.1.0"
        })
        .to_string();
        let (err_url, _err_handle) = spawn_one_shot_http_server("426 Upgrade Required", err_body).await;
        let err = request_ticket(&http, &format!("{err_url}/utils/auth-guard/ticket"), &req)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "outdated_launcher");
        assert_eq!(err.prefixed_code(), "auth_guard_outdated_launcher");
        assert_eq!(err.status(), Some(426));
    }

    #[tokio::test]
    async fn test_fetch_jwks() {
        let jwks_body = serde_json::json!({
            "keys": [{
                "kid": VECTOR_KID,
                "kty": "OKP",
                "crv": "Ed25519",
                "x": VECTOR_PUBLIC_KEY_B64U,
                "use": "sig",
                "alg": "EdDSA"
            }]
        })
        .to_string();
        let (base_url, _handle) = spawn_one_shot_http_server("200 OK", jwks_body).await;
        let jwks = fetch_jwks(&reqwest::Client::new(), &format!("{base_url}/jwks"))
            .await
            .unwrap();
        assert_eq!(jwks.keys.len(), 1);
        assert_eq!(jwks.keys[0].kid, VECTOR_KID);
        assert_eq!(jwks.keys[0].x, VECTOR_PUBLIC_KEY_B64U);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn test_extra_env_passed_via_env_not_argv() {
        use crate::auth::{AccountMeta, AuthAccount};
        use crate::config::{JavaOptions, LaunchOptions, LoaderOptions, MemoryOptions, ScreenOptions};
        use crate::events::LaunchEvent;
        use crate::launch::{Launcher, PreparedLaunch};
        use std::sync::{Arc, Mutex};

        let tmp = tempfile::tempdir().unwrap();
        let mut extra_env = HashMap::new();
        extra_env.insert(
            ENV_TICKET_FILE.to_string(),
            "/tmp/secret_ticket_path.tmp".to_string(),
        );
        extra_env.insert(
            ENV_IPC_TOKEN.to_string(),
            "ephemeral-ipc-secret-xyz".to_string(),
        );

        let options = LaunchOptions {
            url: None,
            authenticator: AuthAccount {
                access_token: "0".to_string(),
                client_token: "0".to_string(),
                refresh_token: None,
                expires_at: None,
                uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                name: "Tester".to_string(),
                user_properties: "{}".to_string(),
                meta: AccountMeta {
                    online: false,
                    account_type: "Offline".to_string(),
                    offline: Some(true),
                    access_token_expires_in: None,
                    demo: None,
                },
                user_info: None,
                profile: None,
                xbox: None,
            },
            timeout_ms: 5000,
            path: tmp.path().to_path_buf(),
            version: "1.20.1".to_string(),
            instance: Some("test".to_string()),
            detached: false,
            intel_enabled_mac: false,
            concurrent_downloads: 1,
            bypass_offline: false,
            loader: LoaderOptions::default(),
            mcp: None,
            verify: false,
            ignored: Vec::new(),
            jvm_args: Vec::new(),
            game_args: Vec::new(),
            auto_connect: None,
            java: JavaOptions::default(),
            screen: ScreenOptions::default(),
            memory: MemoryOptions::default(),
            extra_env,
        };

        let prepared = PreparedLaunch {
            java_path: PathBuf::from("/bin/sh"),
            jvm_args: vec!["-c".to_string()],
            main_class: format!(
                "echo ARGV:$0:$@; echo ENV_FILE:${ENV_TICKET_FILE}; echo ENV_TOK:${ENV_IPC_TOKEN}"
            ),
            game_args: vec!["sentinel-arg".to_string()],
            cwd: tmp.path().to_path_buf(),
            extra_env: HashMap::new(),
        };

        assert!(
            !prepared
                .full_args()
                .iter()
                .any(|a| a.contains("ephemeral-ipc-secret-xyz") || a.contains("secret_ticket_path")),
            "secrets must never appear in argv"
        );

        let launcher = Launcher::new(options);
        let lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<i32>();
        let done_tx = Arc::new(Mutex::new(Some(done_tx)));
        let lines_cb = Arc::clone(&lines);

        let cb = Arc::new(move |ev: LaunchEvent| match ev {
            LaunchEvent::Data { line } => lines_cb.lock().unwrap().push(line),
            LaunchEvent::Close { exit_code } => {
                if let Some(tx) = done_tx.lock().unwrap().take() {
                    let _ = tx.send(exit_code);
                }
            }
            _ => {}
        });

        let _pid = launcher.spawn_prepared(&prepared, cb).await.unwrap();
        let exit_code = done_rx.await.unwrap();
        assert_eq!(exit_code, 0);

        let captured = lines.lock().unwrap().join("\n");
        assert!(captured.contains("ENV_FILE:/tmp/secret_ticket_path.tmp"));
        assert!(captured.contains("ENV_TOK:ephemeral-ipc-secret-xyz"));
        // Redacted launch command line must NOT contain extra_env values
        let launch_line = lines
            .lock()
            .unwrap()
            .iter()
            .find(|l| l.contains("Launching:"))
            .cloned()
            .unwrap();
        assert!(!launch_line.contains("ephemeral-ipc-secret-xyz"));
        assert!(!launch_line.contains("secret_ticket_path"));
    }
}
