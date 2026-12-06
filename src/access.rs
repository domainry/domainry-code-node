use anyhow::Result;
use base64::Engine;
use domainry_code_protocol::{RuntimeAccess, UnixMillis};
use hmac::{Hmac, Mac};
use sha2::Sha256;

const TOKEN_VERSION: &str = "v1";
const TOKEN_CONTEXT: &str = "domainry-runtime-access";
const CONTROL_TOKEN_CONTEXT: &str = "domainry-runtime-control";
const ACTIVITY_TOKEN_CONTEXT: &str = "domainry-runtime-activity";
const TOKEN_TTL_MILLIS: i64 = 60_000;
const ACTIVITY_TOKEN_TTL_MILLIS: i64 = 15_000;

pub fn issue(secret_key: &str, now: UnixMillis) -> Result<RuntimeAccess> {
    let expires_at = UnixMillis(now.0 + TOKEN_TTL_MILLIS);
    Ok(RuntimeAccess {
        token: issue_token(secret_key, TOKEN_CONTEXT, expires_at)?,
        expires_at,
    })
}

pub fn issue_control(secret_key: &str, now: UnixMillis) -> Result<RuntimeAccess> {
    let expires_at = UnixMillis(now.0 + TOKEN_TTL_MILLIS);
    Ok(RuntimeAccess {
        token: issue_token(secret_key, CONTROL_TOKEN_CONTEXT, expires_at)?,
        expires_at,
    })
}

pub fn issue_activity(secret_key: &str, now: UnixMillis) -> Result<String> {
    issue_token(
        secret_key,
        ACTIVITY_TOKEN_CONTEXT,
        UnixMillis(now.0 + ACTIVITY_TOKEN_TTL_MILLIS),
    )
}

fn issue_token(secret_key: &str, context: &str, expires_at: UnixMillis) -> Result<String> {
    let message = format!("{context}:{TOKEN_VERSION}:{}", expires_at.0);
    let mut mac = Hmac::<Sha256>::new_from_slice(secret_key.as_bytes())?;
    mac.update(message.as_bytes());
    let signature =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{TOKEN_VERSION}.{}.{signature}", expires_at.0))
}
