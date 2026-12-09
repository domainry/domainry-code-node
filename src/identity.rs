use anyhow::{Context, Result, ensure};
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

pub struct NodeSigningIdentity {
    signing_key: SigningKey,
}

pub struct NodeEnrollmentIdentity {
    key: Zeroizing<[u8; 32]>,
}

impl NodeEnrollmentIdentity {
    pub fn load(path: &Path) -> Result<Self> {
        let encoded = crate::secure_file::read_private_string(
            path,
            "Node enrollment key",
            crate::secure_file::MAX_CREDENTIAL_BYTES,
        )?;
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded.trim())
            .context("Node enrollment key must be base64url without padding")?;
        let decoded = Zeroizing::new(decoded);
        ensure!(
            decoded.len() == 32,
            "Node enrollment key must contain 32 bytes"
        );
        let mut key = [0_u8; 32];
        key.copy_from_slice(&decoded);
        Ok(Self {
            key: Zeroizing::new(key),
        })
    }

    pub fn authenticate(&self, payload: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key[..])
            .expect("Node enrollment key length was validated");
        mac.update(payload);
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }
}

impl NodeSigningIdentity {
    pub fn load(data_dir: &Path) -> Result<Self> {
        let path = data_dir.join("node-signing-key");
        let signing_key = match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                let encoded = crate::secure_file::read_private_string(
                    &path,
                    "Node signing key",
                    crate::secure_file::MAX_CREDENTIAL_BYTES,
                )?;
                let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(encoded.trim())
                    .context("Node signing key is not valid base64url")?;
                let bytes = Zeroizing::new(bytes);
                ensure!(bytes.len() == 32, "Node signing key must contain 32 bytes");
                let mut secret = [0_u8; 32];
                secret.copy_from_slice(&bytes);
                let signing_key = SigningKey::from_bytes(&secret);
                secret.zeroize();
                signing_key
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut secret = [0_u8; 32];
                getrandom::fill(&mut secret).context("secure randomness unavailable")?;
                let signing_key = SigningKey::from_bytes(&secret);
                secret.zeroize();
                let encoded = Zeroizing::new(format!(
                    "{}\n",
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signing_key.to_bytes())
                ));
                crate::secure_file::write_private_new(
                    &path,
                    "Node signing key",
                    encoded.as_bytes(),
                    crate::secure_file::MAX_CREDENTIAL_BYTES,
                )?;
                signing_key
            }
            Err(error) => return Err(error).context("inspect Node signing key"),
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

    pub fn connection_proof(
        &self,
        connection_ticket: &str,
        method: &str,
        target_uri: &str,
        issued_at_seconds: i64,
    ) -> Result<String> {
        ensure!(
            !connection_ticket.is_empty()
                && connection_ticket.len() <= 16 * 1024
                && connection_ticket == connection_ticket.trim()
                && !connection_ticket
                    .bytes()
                    .any(|byte| byte.is_ascii_whitespace()),
            "Connection Ticket is invalid"
        );
        ensure!(
            matches!(method, "GET" | "POST")
                && target_uri.starts_with("https://")
                && !target_uri.contains('?')
                && !target_uri.contains('#')
                && issued_at_seconds > 0,
            "Connection proof target is invalid"
        );
        let public_key = self.public_key();
        let header = json!({
            "alg": "EdDSA",
            "typ": "dpop+jwt",
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": public_key}
        });
        let mut token_id = Zeroizing::new([0_u8; 18]);
        getrandom::fill(&mut token_id[..]).context("secure randomness unavailable")?;
        let payload = json!({
            "htm": method,
            "htu": target_uri,
            "iat": issued_at_seconds,
            "jti": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&token_id[..]),
            "ath": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(connection_ticket.as_bytes()))
        });
        let encoded_header =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let encoded_payload =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload)?);
        let signing_input = format!("{encoded_header}.{encoded_payload}");
        Ok(format!(
            "{signing_input}.{}",
            self.sign(&signing_input.as_bytes())
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier};
    use serde_json::Value;

    #[test]
    fn connection_proof_binds_ticket_method_target_and_public_key() {
        let identity = NodeSigningIdentity {
            signing_key: SigningKey::from_bytes(&[11_u8; 32]),
        };
        let ticket = "ticket.header.signature";
        let target =
            "https://relay.example.test/v1/nodes/node-a/runtimes/runtime-a/routes/route-a/tunnel";
        let proof = identity
            .connection_proof(ticket, "GET", target, 1_800_000_000)
            .unwrap();
        assert!(!proof.contains(ticket));
        let parts = proof.split('.').collect::<Vec<_>>();
        assert_eq!(parts.len(), 3);
        let header: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[0])
                .unwrap(),
        )
        .unwrap();
        let payload: Value = serde_json::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[1])
                .unwrap(),
        )
        .unwrap();
        assert_eq!(header["typ"], "dpop+jwt");
        assert_eq!(payload["htm"], "GET");
        assert_eq!(payload["htu"], target);
        assert_eq!(
            payload["ath"],
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(Sha256::digest(ticket.as_bytes()))
        );
        let signature = Signature::from_slice(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[2])
                .unwrap(),
        )
        .unwrap();
        identity
            .signing_key
            .verifying_key()
            .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
            .unwrap();
    }
}
