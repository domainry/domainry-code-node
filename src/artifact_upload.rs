use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use futures_util::StreamExt;
use praxis_protocol::{ArtifactUploadCapability, ArtifactUploadPurpose, ArtifactUploadReceipt};
use std::path::Path;
use std::time::Duration;
use tokio_util::io::ReaderStream;
use zeroize::Zeroizing;

const SNAPSHOT_CONTENT_TYPE: &str = "application/vnd.praxis.runtime-snapshot+tar";
const MAXIMUM_RECEIPT_BYTES: usize = 16 << 10;

#[async_trait]
pub trait ArtifactUploader: Send + Sync {
    async fn upload(
        &self,
        capability: ArtifactUploadCapability,
        path: &Path,
        content_digest: &str,
        size_bytes: u64,
    ) -> Result<ArtifactUploadReceipt>;
}

pub struct ControlArtifactUploader {
    base: reqwest::Url,
    client: reqwest::Client,
}

impl ControlArtifactUploader {
    pub fn new(
        control_url: &str,
        development: bool,
        root_certificates: &[reqwest::Certificate],
    ) -> Result<Self> {
        let base = validate_control_origin(control_url, development)?;
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(5 * 60))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(base.scheme() == "https");
        for certificate in root_certificates {
            builder = builder.add_root_certificate(certificate.clone());
        }
        let client = builder.build()?;
        Ok(Self { base, client })
    }
}

pub fn validate_control_origin(control_url: &str, development: bool) -> Result<reqwest::Url> {
    let mut base = reqwest::Url::parse(control_url).context("Control URL is invalid")?;
    ensure!(
        (base.scheme() == "https" || development && base.scheme() == "http")
            && base.host().is_some()
            && base.username().is_empty()
            && base.password().is_none()
            && base.query().is_none()
            && base.fragment().is_none()
            && matches!(base.path(), "" | "/"),
        "Control URL must be an exact HTTPS origin; HTTP is development-only"
    );
    base.set_path("/");
    Ok(base)
}

#[async_trait]
impl ArtifactUploader for ControlArtifactUploader {
    async fn upload(
        &self,
        mut capability: ArtifactUploadCapability,
        path: &Path,
        content_digest: &str,
        size_bytes: u64,
    ) -> Result<ArtifactUploadReceipt> {
        ensure!(
            capability.purpose == ArtifactUploadPurpose::RuntimeSnapshot
                && safe_component(&capability.upload_id)
                && !capability.bearer_token.is_empty()
                && size_bytes > 0
                && size_bytes <= capability.max_bytes
                && capability.expires_at.0 > now_millis(),
            "Artifact upload capability is invalid"
        );
        let metadata = tokio::fs::symlink_metadata(path).await?;
        ensure!(
            metadata.is_file()
                && !metadata.file_type().is_symlink()
                && metadata.len() == size_bytes,
            "Snapshot archive is unsafe"
        );
        let endpoint = self.base.join(&format!(
            "internal/artifacts/v1/uploads/{}",
            capability.upload_id
        ))?;
        ensure!(
            endpoint.origin() == self.base.origin()
                && endpoint.username().is_empty()
                && endpoint.password().is_none(),
            "Artifact upload endpoint escaped the Control origin"
        );
        let token = Zeroizing::new(std::mem::take(&mut capability.bearer_token));
        let file = tokio::fs::File::open(path).await?;
        let response = self
            .client
            .put(endpoint)
            .bearer_auth(token.as_str())
            .header(reqwest::header::CONTENT_TYPE, SNAPSHOT_CONTENT_TYPE)
            .header(reqwest::header::CONTENT_LENGTH, size_bytes)
            .body(reqwest::Body::wrap_stream(ReaderStream::new(file)))
            .send()
            .await?;
        ensure!(
            response.status() == reqwest::StatusCode::CREATED,
            "Control rejected the Artifact upload"
        );
        ensure!(
            response
                .headers()
                .get_all(reqwest::header::CONTENT_TYPE)
                .iter()
                .count()
                == 1
                && response
                    .headers()
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    == Some("application/json")
                && response
                    .headers()
                    .get(reqwest::header::CONTENT_ENCODING)
                    .is_none(),
            "Artifact upload receipt content type is invalid"
        );
        let mut stream = response.bytes_stream();
        let mut payload = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            ensure!(
                payload.len().saturating_add(chunk.len()) <= MAXIMUM_RECEIPT_BYTES,
                "Artifact upload receipt is too large"
            );
            payload.extend_from_slice(&chunk);
        }
        let receipt: ArtifactUploadReceipt = serde_json::from_slice(&payload)?;
        ensure!(
            receipt.upload_id == capability.upload_id
                && receipt.content_digest == content_digest
                && receipt.size_bytes == size_bytes
                && receipt.completed_at.0 > 0
                && receipt.completed_at.0 <= now_millis().saturating_add(5 * 60 * 1000),
            "Artifact upload receipt does not match the Snapshot"
        );
        Ok(receipt)
    }
}

fn safe_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 191
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::validate_control_origin;

    #[test]
    fn production_control_origin_requires_https() {
        assert!(validate_control_origin("https://control.example.com:31900", false).is_ok());
        assert!(validate_control_origin("http://control.example.com:31900", false).is_err());
        assert!(validate_control_origin("http://control:31900", true).is_ok());
    }

    #[test]
    fn control_origin_rejects_injected_url_components() {
        for value in [
            "https://user:secret@control.example.com",
            "https://control.example.com/attacker",
            "https://control.example.com?token=secret",
            "https://control.example.com#fragment",
        ] {
            assert!(validate_control_origin(value, false).is_err(), "{value}");
        }
    }
}
