use anyhow::{Context, Result, ensure};
use domainry_code_protocol::RuntimeGuardBootstrap;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RuntimeGuardConfig {
    endpoint: String,
    service_token_file: PathBuf,
    conversation_context_public_key_file: PathBuf,
}

pub fn load(path: &Path) -> Result<RuntimeGuardBootstrap> {
    let metadata = std::fs::metadata(path)
        .with_context(|| format!("Runtime Guard file {} is unavailable", path.display()))?;
    ensure!(metadata.is_file(), "Runtime Guard path must be a file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "Runtime Guard file must not be readable or writable by group or others"
        );
    }

    let guard: RuntimeGuardConfig = serde_json::from_slice(&std::fs::read(path)?)
        .context("Runtime Guard file must be valid JSON")?;
    let endpoint = reqwest::Url::parse(guard.endpoint.trim())
        .context("Runtime Guard endpoint must be an absolute URL")?;
    ensure!(
        matches!(endpoint.scheme(), "http" | "https") && endpoint.host().is_some(),
        "Runtime Guard endpoint must use http or https and include a host"
    );
    let service_token_file = if guard.service_token_file.is_absolute() {
        guard.service_token_file
    } else {
        path.parent()
            .unwrap_or_else(|| Path::new("."))
            .join(guard.service_token_file)
    };
    let token_metadata = std::fs::metadata(&service_token_file).with_context(|| {
        format!(
            "Runtime Guard service token {} is unavailable",
            service_token_file.display()
        )
    })?;
    ensure!(
        token_metadata.is_file(),
        "Runtime Guard service token path must be a file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            token_metadata.permissions().mode() & 0o077 == 0,
            "Runtime Guard service token must not be readable or writable by group or others"
        );
    }
    let service_token = std::fs::read_to_string(&service_token_file)?;
    ensure!(
        !service_token.trim().is_empty(),
        "Runtime Guard service token cannot be empty"
    );
    let conversation_context_public_key_file =
        if guard.conversation_context_public_key_file.is_absolute() {
            guard.conversation_context_public_key_file
        } else {
            path.parent()
                .unwrap_or_else(|| Path::new("."))
                .join(guard.conversation_context_public_key_file)
        };
    let public_key_metadata = std::fs::metadata(&conversation_context_public_key_file)
        .with_context(|| {
            format!(
                "Runtime Conversation public key {} is unavailable",
                conversation_context_public_key_file.display()
            )
        })?;
    ensure!(
        public_key_metadata.is_file(),
        "Runtime Conversation public key path must be a file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            public_key_metadata.permissions().mode() & 0o022 == 0,
            "Runtime Conversation public key must not be writable by group or others"
        );
    }
    let conversation_context_public_key =
        std::fs::read_to_string(&conversation_context_public_key_file)?;
    ensure!(
        !conversation_context_public_key.trim().is_empty(),
        "Runtime Conversation public key cannot be empty"
    );
    Ok(RuntimeGuardBootstrap {
        endpoint: endpoint.as_str().trim_end_matches('/').to_string(),
        service_token: service_token.trim().to_string(),
        conversation_context_public_key: conversation_context_public_key.trim().to_string(),
    })
}
