use anyhow::{Context, Result, ensure};
use domainry_code_protocol::{RuntimeCodeEventBootstrap, RuntimeLaunchPolicy};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuntimeNotificationConfig {
    identity_endpoint: String,
    event_endpoint: String,
    application_key: String,
    audience: String,
    service_credential_file: PathBuf,
}

#[derive(Clone)]
pub struct RuntimeNotification {
    identity_endpoint: String,
    event_endpoint: String,
    application_key: String,
    audience: String,
    service_credential: String,
}

impl RuntimeNotification {
    pub fn bind(&self, launch: &RuntimeLaunchPolicy) -> RuntimeCodeEventBootstrap {
        RuntimeCodeEventBootstrap {
            identity_endpoint: self.identity_endpoint.clone(),
            event_endpoint: self.event_endpoint.clone(),
            application_key: self.application_key.clone(),
            audience: self.audience.clone(),
            service_credential: self.service_credential.clone(),
            tenant_id: launch.usage.tenant_id.clone(),
            organization_id: launch.usage.organization_id.clone(),
            recipient_user_id: launch.usage.user_id.clone(),
            recipient_role: launch.usage.role.clone(),
            workspace_id: launch.usage.workspace_id.clone(),
        }
    }
}

pub fn load(path: &Path) -> Result<RuntimeNotification> {
    validate_private_file(path, "Runtime notification file")?;
    let config: RuntimeNotificationConfig = serde_json::from_slice(&std::fs::read(path)?)
        .context("Runtime notification file must be valid JSON")?;
    let identity_endpoint = validate_endpoint(&config.identity_endpoint, "Identity endpoint")?;
    let event_endpoint = validate_endpoint(&config.event_endpoint, "Code event endpoint")?;
    let application_key = config.application_key.trim().to_string();
    let audience = config.audience.trim().to_string();
    ensure!(!application_key.is_empty(), "Application key is required");
    ensure!(!audience.is_empty(), "Application audience is required");
    let credential_file = if config.service_credential_file.is_absolute() {
        config.service_credential_file
    } else {
        path.parent()
            .unwrap_or_else(|| Path::new("."))
            .join(config.service_credential_file)
    };
    validate_private_file(&credential_file, "Runtime notification service credential")?;
    let service_credential = std::fs::read_to_string(credential_file)?.trim().to_string();
    ensure!(
        service_credential.len() >= 32,
        "Runtime notification service credential must be at least 32 characters"
    );
    Ok(RuntimeNotification {
        identity_endpoint,
        event_endpoint,
        application_key,
        audience,
        service_credential,
    })
}

fn validate_endpoint(value: &str, label: &str) -> Result<String> {
    let endpoint = reqwest::Url::parse(value.trim())
        .with_context(|| format!("{label} must be an absolute URL"))?;
    ensure!(
        matches!(endpoint.scheme(), "http" | "https") && endpoint.host().is_some(),
        "{label} must use http or https and include a host"
    );
    Ok(endpoint.as_str().trim_end_matches('/').to_string())
}

fn validate_private_file(path: &Path, label: &str) -> Result<()> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("{label} {} is unavailable", path.display()))?;
    ensure!(metadata.is_file(), "{label} path must be a file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "{label} must not be readable or writable by group or others"
        );
    }
    Ok(())
}
