use anyhow::{Result, ensure};
use base64::Engine;
use hmac::{Hmac, Mac};
use praxis_protocol::{RuntimeAccess, UnixMillis};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

const TOKEN_VERSION: &str = "v1";
const TOKEN_CONTEXT: &str = "praxis-runtime-access-v1";
const CONTROL_TOKEN_CONTEXT: &str = "praxis-runtime-control-v1";
const ACTIVITY_TOKEN_CONTEXT: &str = "praxis-runtime-activity-v1";
const TOKEN_TTL_MILLIS: i64 = 60_000;
const ACTIVITY_TOKEN_TTL_MILLIS: i64 = 15_000;

#[derive(Clone)]
pub struct RuntimeAccessSecret(Zeroizing<String>);

impl RuntimeAccessSecret {
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut bytes[..])?;
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes[..]);
        bytes.zeroize();
        Ok(Self(Zeroizing::new(encoded)))
    }

    pub fn from_encoded(encoded: String) -> Result<Self> {
        let mut decoded = Zeroizing::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded.as_bytes())?,
        );
        ensure!(
            decoded.len() == 32
                && base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&decoded[..]) == encoded,
            "Runtime access secret is invalid"
        );
        decoded.zeroize();
        Ok(Self(Zeroizing::new(encoded)))
    }

    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl std::fmt::Debug for RuntimeAccessSecret {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RuntimeAccessSecret([REDACTED])")
    }
}

pub fn issue(secret_key: &RuntimeAccessSecret, now: UnixMillis) -> Result<RuntimeAccess> {
    let expires_at = UnixMillis(now.0 + TOKEN_TTL_MILLIS);
    Ok(RuntimeAccess {
        token: issue_token(secret_key, TOKEN_CONTEXT, expires_at)?,
        expires_at,
    })
}

pub fn issue_control(secret_key: &RuntimeAccessSecret, now: UnixMillis) -> Result<RuntimeAccess> {
    let expires_at = UnixMillis(now.0 + TOKEN_TTL_MILLIS);
    Ok(RuntimeAccess {
        token: issue_token(secret_key, CONTROL_TOKEN_CONTEXT, expires_at)?,
        expires_at,
    })
}

pub fn issue_activity(secret_key: &RuntimeAccessSecret, now: UnixMillis) -> Result<String> {
    issue_token(
        secret_key,
        ACTIVITY_TOKEN_CONTEXT,
        UnixMillis(now.0 + ACTIVITY_TOKEN_TTL_MILLIS),
    )
}

fn issue_token(
    secret_key: &RuntimeAccessSecret,
    context: &str,
    expires_at: UnixMillis,
) -> Result<String> {
    let message = format!("{context}:{TOKEN_VERSION}:{}", expires_at.0);
    let mut mac = Hmac::<Sha256>::new_from_slice(secret_key.expose().as_bytes())?;
    mac.update(message.as_bytes());
    let signature =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    Ok(format!("{TOKEN_VERSION}.{}.{signature}", expires_at.0))
}

#[cfg(test)]
mod tests {
    use super::RuntimeAccessSecret;
    use base64::Engine;

    #[test]
    fn generated_secret_has_full_entropy_width_and_redacted_debug() {
        let secret = RuntimeAccessSecret::generate().unwrap();
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(secret.expose())
            .unwrap();
        assert_eq!(decoded.len(), 32);
        assert_eq!(format!("{secret:?}"), "RuntimeAccessSecret([REDACTED])");
        assert!(!format!("{secret:?}").contains(secret.expose()));
    }

    #[test]
    fn persisted_secret_must_be_canonical_base64url() {
        assert!(RuntimeAccessSecret::from_encoded("runtime_secret_legacy".into()).is_err());
        assert!(
            RuntimeAccessSecret::from_encoded(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into()
            )
            .is_err()
        );
    }
}
