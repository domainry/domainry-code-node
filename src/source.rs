use anyhow::{Context, Result, ensure};
use domainry_code_protocol::{
    RuntimeCodingAgentBootstrap, RuntimeGitCredential, RuntimeLaunchPolicy, RuntimeModelBootstrap,
    RuntimeRepositoryBootstrap, RuntimeUsageBootstrap,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub struct RuntimeSources {
    secret_endpoint: String,
    secret_token_file: PathBuf,
    usage_endpoint: String,
    usage_token_file: PathBuf,
    caller_id: String,
    http: reqwest::Client,
}

impl RuntimeSources {
    pub fn new(
        secret_endpoint: String,
        secret_token_file: PathBuf,
        usage_endpoint: String,
        usage_token_file: PathBuf,
        caller_id: String,
    ) -> Result<Self> {
        let secret_endpoint = validate_endpoint(secret_endpoint, "Secret")?;
        let usage_endpoint = validate_endpoint(usage_endpoint, "Usage")?;
        validate_token_file(&secret_token_file, "Secret")?;
        validate_token_file(&usage_token_file, "Usage")?;
        let caller_id = caller_id.trim().to_string();
        ensure!(
            !caller_id.is_empty(),
            "Source service caller ID is required"
        );
        Ok(Self {
            secret_endpoint,
            secret_token_file,
            usage_endpoint,
            usage_token_file,
            caller_id,
            http: reqwest::Client::builder()
                .connect_timeout(std::time::Duration::from_secs(5))
                .timeout(std::time::Duration::from_secs(15))
                .build()?,
        })
    }

    pub async fn resolve(
        &self,
        launch: &RuntimeLaunchPolicy,
        runtime_id: &str,
        repository_requires_credential: bool,
    ) -> Result<(
        RuntimeCodingAgentBootstrap,
        RuntimeModelBootstrap,
        RuntimeUsageBootstrap,
        Option<RuntimeRepositoryBootstrap>,
    )> {
        let secrets = match launch.model.credential_secret_id.as_deref() {
            Some(secret_id) => {
                self.resolve_model_secret(launch, runtime_id, secret_id)
                    .await?
            }
            None => {
                ensure!(
                    launch.coding_agent.provider == "codex-acp",
                    "Coding Agent {} requires a model credential",
                    launch.coding_agent.provider
                );
                BTreeMap::new()
            }
        };
        let grant = self.issue_usage_grant(launch, runtime_id).await?;
        let repository = self
            .resolve_repository(launch, runtime_id, repository_requires_credential)
            .await?;
        Ok((
            RuntimeCodingAgentBootstrap {
                provider: launch.coding_agent.provider.clone(),
                mode: launch.coding_agent.mode,
            },
            RuntimeModelBootstrap {
                provider: launch.model.provider.clone(),
                model: launch.model.provider_model.clone(),
                secrets,
            },
            RuntimeUsageBootstrap {
                endpoint: self.usage_endpoint.clone(),
                grant_token: grant.token,
                input_micros_per_million: launch.model.input_micros_per_million,
                output_micros_per_million: launch.model.output_micros_per_million,
                max_output_tokens: launch.model.max_output_tokens,
            },
            repository,
        ))
    }

    async fn resolve_model_secret(
        &self,
        launch: &RuntimeLaunchPolicy,
        runtime_id: &str,
        secret_id: &str,
    ) -> Result<BTreeMap<String, Value>> {
        let redeemed = self
            .redeem_secret(
                &launch.usage.tenant_id,
                secret_id,
                format!("runtime_bootstrap:{runtime_id}"),
                runtime_id,
            )
            .await?;
        let secrets: BTreeMap<String, Value> = serde_json::from_str(&redeemed.value)
            .context("Provider credential Secret must be a JSON object")?;
        ensure!(!secrets.is_empty(), "Provider credential Secret is empty");
        ensure!(
            secrets.iter().all(|(key, value)| {
                !key.trim().is_empty() && value.as_str().is_some_and(|value| !value.is_empty())
            }),
            "Provider credential Secret must contain non-empty string values"
        );
        Ok(secrets)
    }

    async fn resolve_repository(
        &self,
        launch: &RuntimeLaunchPolicy,
        runtime_id: &str,
        repository_requires_credential: bool,
    ) -> Result<Option<RuntimeRepositoryBootstrap>> {
        let Some(repository) = launch.repository.as_ref() else {
            return Ok(None);
        };
        let credential = match (
            repository.credential_secret_id.as_deref(),
            repository_requires_credential,
        ) {
            (Some(secret_id), true) => Some(
                self.resolve_git_credential(
                    &launch.usage.tenant_id,
                    secret_id,
                    &repository.clone_url,
                    runtime_id,
                )
                .await?,
            ),
            _ => None,
        };
        Ok(Some(RuntimeRepositoryBootstrap {
            clone_url: repository.clone_url.clone(),
            revision: repository.revision.clone(),
            credential,
        }))
    }

    async fn resolve_git_credential(
        &self,
        tenant_id: &str,
        secret_id: &str,
        clone_url: &str,
        runtime_id: &str,
    ) -> Result<RuntimeGitCredential> {
        let clone_url =
            reqwest::Url::parse(clone_url).context("Repository clone URL is invalid")?;
        ensure!(
            clone_url.scheme() == "https"
                && clone_url.host_str().is_some()
                && clone_url.username().is_empty()
                && clone_url.password().is_none()
                && clone_url.query().is_none()
                && clone_url.fragment().is_none(),
            "Private repository must use a credential-free HTTPS clone URL"
        );
        let host = clone_url
            .host_str()
            .context("Private repository clone URL has no host")?
            .to_ascii_lowercase();
        let repository_path = clone_url.path().trim_matches('/');
        ensure!(
            !repository_path.is_empty(),
            "Private repository clone URL has no repository path"
        );
        let redeemed = self
            .redeem_secret(
                tenant_id,
                secret_id,
                format!("git_clone:{runtime_id}:{host}:{repository_path}"),
                runtime_id,
            )
            .await?;
        ensure!(
            redeemed.kind == "git_https_basic",
            "Git credential Secret kind must be git_https_basic"
        );
        let scoped_host = redeemed
            .scope
            .get("git_host")
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .context("Git credential Secret must declare scope.git_host")?;
        ensure!(
            scoped_host == host,
            "Git credential Secret is bound to another host"
        );
        if let Some(scoped_path) = redeemed
            .scope
            .get("repository_path")
            .map(|value| value.trim().trim_matches('/'))
            .filter(|value| !value.is_empty())
        {
            ensure!(
                scoped_path == repository_path,
                "Git credential Secret is bound to another repository"
            );
        }
        let credential: GitHttpsBasicSecret = serde_json::from_str(&redeemed.value)
            .context("Git credential Secret must be a username/password JSON object")?;
        validate_git_credential_component(&credential.username, "username")?;
        validate_git_credential_component(&credential.password, "password")?;
        Ok(RuntimeGitCredential {
            username: credential.username,
            password: credential.password,
        })
    }

    async fn redeem_secret(
        &self,
        tenant_id: &str,
        secret_id: &str,
        purpose: String,
        runtime_id: &str,
    ) -> Result<RedeemedSecret> {
        let token = read_token(&self.secret_token_file, "Secret")?;
        let lease_response = self
            .http
            .post(format!("{}/v1/secret-leases", self.secret_endpoint))
            .bearer_auth(&token)
            .header(
                "Idempotency-Key",
                format!("runtime-secret-{}-{}", runtime_id, uuid::Uuid::now_v7()),
            )
            .json(&SecretLeaseRequest {
                tenant_id: tenant_id.to_string(),
                secret_id: secret_id.to_string(),
                audience: self.caller_id.clone(),
                purpose,
                ttl_seconds: 120,
            })
            .send()
            .await?;
        let lease: SecretLease = decode_response(lease_response, "Secret lease").await?;
        let redeem_response = self
            .http
            .post(format!("{}/v1/secret-leases/redeem", self.secret_endpoint))
            .bearer_auth(token)
            .json(&SecretRedeemRequest { token: lease.token })
            .send()
            .await?;
        let redeemed: RedeemedSecret =
            decode_response(redeem_response, "Secret redemption").await?;
        ensure!(
            redeemed.secret_id == secret_id,
            "Secret service redeemed a different credential"
        );
        Ok(redeemed)
    }

    async fn issue_usage_grant(
        &self,
        launch: &RuntimeLaunchPolicy,
        runtime_id: &str,
    ) -> Result<UsageGrant> {
        let token = read_token(&self.usage_token_file, "Usage")?;
        let response = self
            .http
            .post(format!("{}/v1/runtime-grants", self.usage_endpoint))
            .bearer_auth(token)
            .header(
                "Idempotency-Key",
                format!("runtime-usage-{}-{}", runtime_id, uuid::Uuid::now_v7()),
            )
            .json(&UsageGrantRequest {
                tenant_id: launch.usage.tenant_id.clone(),
                scope: UsageScope {
                    organization_id: launch.usage.organization_id.clone(),
                    user_id: launch.usage.user_id.clone(),
                    role: launch.usage.role.clone(),
                    workspace_id: launch.usage.workspace_id.0.clone(),
                    model_id: launch.usage.model_id.clone(),
                },
                audience: runtime_id.to_string(),
                ttl_seconds: 24 * 60 * 60,
            })
            .send()
            .await?;
        decode_response(response, "Usage runtime grant").await
    }
}

fn validate_endpoint(value: String, service: &str) -> Result<String> {
    let value = value.trim().trim_end_matches('/').to_string();
    ensure!(
        value.starts_with("http://") || value.starts_with("https://"),
        "{service} endpoint must use http or https"
    );
    Ok(value)
}

fn validate_token_file(path: &Path, service: &str) -> Result<()> {
    let information = std::fs::metadata(path)
        .with_context(|| format!("Cannot stat {service} token file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            information.permissions().mode() & 0o077 == 0,
            "{service} token file must not be accessible by group or others"
        );
    }
    Ok(())
}

fn read_token(path: &Path, service: &str) -> Result<String> {
    validate_token_file(path, service)?;
    let token = std::fs::read_to_string(path)?.trim().to_string();
    ensure!(
        token.len() >= 32,
        "{service} token must be at least 32 characters"
    );
    Ok(token)
}

fn validate_git_credential_component(value: &str, name: &str) -> Result<()> {
    ensure!(
        !value.is_empty()
            && value.len() <= 4096
            && !value
                .bytes()
                .any(|byte| matches!(byte, b'\0' | b'\r' | b'\n')),
        "Git credential {name} is invalid"
    );
    Ok(())
}

async fn decode_response<T: for<'de> Deserialize<'de>>(
    response: reqwest::Response,
    operation: &str,
) -> Result<T> {
    let status = response.status();
    ensure!(status.is_success(), "{operation} failed with {status}");
    let body = response.bytes().await?;
    Ok(serde_json::from_slice(&body)?)
}

#[derive(Serialize)]
struct SecretLeaseRequest {
    tenant_id: String,
    secret_id: String,
    audience: String,
    purpose: String,
    ttl_seconds: i64,
}

#[derive(Deserialize)]
struct SecretLease {
    token: String,
}

#[derive(Serialize)]
struct SecretRedeemRequest {
    token: String,
}

#[derive(Deserialize)]
struct RedeemedSecret {
    secret_id: String,
    kind: String,
    #[serde(default)]
    scope: BTreeMap<String, String>,
    value: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitHttpsBasicSecret {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct UsageGrantRequest {
    tenant_id: String,
    scope: UsageScope,
    audience: String,
    ttl_seconds: i64,
}

#[derive(Serialize)]
struct UsageScope {
    organization_id: String,
    user_id: String,
    role: String,
    workspace_id: String,
    model_id: String,
}

#[derive(Deserialize)]
struct UsageGrant {
    token: String,
}
