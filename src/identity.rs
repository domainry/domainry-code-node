use anyhow::{Context, Result, ensure};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use rand_core::OsRng;
use sha2::Sha256;
use std::io::Write;
use std::path::Path;

pub struct NodeSigningIdentity {
    signing_key: SigningKey,
}

pub struct NodeEnrollmentIdentity {
    key: [u8; 32],
}

impl NodeEnrollmentIdentity {
    pub fn load(path: &Path) -> Result<Self> {
        let encoded = std::fs::read_to_string(path)
            .with_context(|| format!("read Node enrollment key {}", path.display()))?;
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .context("Node enrollment key must be base64url without padding")?;
        let key = key
            .try_into()
            .map_err(|_| anyhow::anyhow!("Node enrollment key must contain 32 bytes"))?;
        Ok(Self { key })
    }

    pub fn authenticate(&self, payload: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key)
            .expect("Node enrollment key length was validated");
        mac.update(payload);
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }
}

impl NodeSigningIdentity {
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join("node-signing-key");
        let signing_key = if path.exists() {
            let encoded = std::fs::read_to_string(&path)?;
            let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(encoded.trim())
                .context("Node signing key is not valid base64url")?;
            let bytes: [u8; 32] = bytes
                .try_into()
                .map_err(|_| anyhow::anyhow!("Node signing key must contain 32 bytes"))?;
            SigningKey::from_bytes(&bytes)
        } else {
            let signing_key = SigningKey::generate(&mut OsRng);
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let encoded =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signing_key.to_bytes());
            writeln!(options.open(path)?, "{encoded}")?;
            signing_key
        };
        ensure!(
            signing_key.verifying_key().to_bytes() != [0; 32],
            "Node signing public key is invalid"
        );
        Ok(Self { signing_key })
    }

    pub fn public_key(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn sign(&self, payload: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(self.signing_key.sign(payload).to_bytes())
    }
}
