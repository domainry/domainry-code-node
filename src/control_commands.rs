use anyhow::{Context, Result, ensure};
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use praxis_protocol::{
    CONTROL_COMMAND_AUDIENCE, CONTROL_COMMAND_ISSUER, CONTROL_COMMAND_TRUST_BUNDLE_VERSION,
    ControlCommandTrustBundle, NodeHeartbeatResponse, NodeId, UnixMillis,
    node_heartbeat_response_signing_payload,
};
use std::collections::BTreeMap;
use std::path::Path;

const MAXIMUM_TRUST_BUNDLE_BYTES: usize = 1 << 20;
const MAXIMUM_TRUST_KEYS: usize = 32;
const MAXIMUM_COMMANDS: usize = 4096;
const MAXIMUM_COMMAND_LIFETIME_MILLIS: i64 = 30_000;
const MAXIMUM_CLOCK_SKEW_MILLIS: i64 = 5_000;

pub struct ControlCommandVerifier {
    keys: BTreeMap<String, VerifyingKey>,
}

impl ControlCommandVerifier {
    pub fn load(path: &Path) -> Result<Self> {
        let payload = crate::secure_file::read_public_bytes(
            path,
            "Control command trust bundle",
            MAXIMUM_TRUST_BUNDLE_BYTES,
        )?;
        let bundle: ControlCommandTrustBundle = serde_json::from_slice(&payload)
            .context("Control command trust bundle must be strict JSON")?;
        ensure!(
            bundle.contract_version == CONTROL_COMMAND_TRUST_BUNDLE_VERSION
                && bundle.issuer == CONTROL_COMMAND_ISSUER
                && bundle.audience == CONTROL_COMMAND_AUDIENCE
                && !bundle.keys.is_empty()
                && bundle.keys.len() <= MAXIMUM_TRUST_KEYS,
            "Control command trust bundle has an invalid trust domain"
        );
        let mut keys = BTreeMap::new();
        for key in bundle.keys {
            ensure!(
                valid_key_id(&key.key_id) && key.algorithm == "Ed25519",
                "Control command trust key is invalid"
            );
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(&key.public_key)
                .context("Control command public key must be canonical base64url")?;
            ensure!(
                decoded.len() == 32
                    && base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&decoded)
                        == key.public_key,
                "Control command public key is invalid"
            );
            let bytes: [u8; 32] = decoded
                .as_slice()
                .try_into()
                .expect("Control command public key length was validated");
            let verifying_key = VerifyingKey::from_bytes(&bytes)
                .context("Control command public key is invalid")?;
            ensure!(
                keys.insert(key.key_id, verifying_key).is_none(),
                "Control command trust bundle contains a duplicate key"
            );
        }
        Ok(Self { keys })
    }

    pub fn verify(
        &self,
        node_id: &NodeId,
        expected_sequence: u64,
        response: &NodeHeartbeatResponse,
        now: UnixMillis,
    ) -> Result<()> {
        ensure!(
            !node_id.0.is_empty()
                && expected_sequence > 0
                && response.acknowledged_sequence == expected_sequence
                && response.commands.len() <= MAXIMUM_COMMANDS,
            "Control command response does not match this heartbeat"
        );
        let authentication = &response.authentication;
        let issued_at = authentication.issued_at.0;
        let expires_at = authentication.expires_at.0;
        ensure!(
            valid_key_id(&authentication.key_id)
                && issued_at > 0
                && response.acknowledged_at.0 == issued_at
                && expires_at > issued_at
                && expires_at - issued_at <= MAXIMUM_COMMAND_LIFETIME_MILLIS
                && issued_at <= now.0.saturating_add(MAXIMUM_CLOCK_SKEW_MILLIS)
                && expires_at > now.0,
            "Control command response lifetime is invalid"
        );
        let verifying_key = self
            .keys
            .get(&authentication.key_id)
            .context("Control command signing key is not trusted")?;
        let signature_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&authentication.signature)
            .context("Control command signature must be canonical base64url")?;
        ensure!(
            signature_bytes.len() == 64
                && base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&signature_bytes)
                    == authentication.signature,
            "Control command signature is invalid"
        );
        let signature = Signature::from_slice(&signature_bytes)
            .context("Control command signature is invalid")?;
        let payload = node_heartbeat_response_signing_payload(node_id, response)
            .context("Control command signing payload is invalid")?;
        verifying_key
            .verify(&payload, &signature)
            .context("Control command signature is invalid")
    }
}

fn valid_key_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use praxis_protocol::{ControlCommandAuthentication, NodeCommand};

    fn verifier(signing_key: &SigningKey) -> ControlCommandVerifier {
        ControlCommandVerifier {
            keys: BTreeMap::from([("control-key-1".to_string(), signing_key.verifying_key())]),
        }
    }

    fn signed_response(signing_key: &SigningKey, node_id: &NodeId) -> NodeHeartbeatResponse {
        let mut response = NodeHeartbeatResponse {
            acknowledged_sequence: 7,
            acknowledged_at: UnixMillis(1_700_000_000_000),
            commands: Vec::<NodeCommand>::new(),
            authentication: ControlCommandAuthentication {
                key_id: "control-key-1".to_string(),
                issued_at: UnixMillis(1_700_000_000_000),
                expires_at: UnixMillis(1_700_000_030_000),
                signature: String::new(),
            },
        };
        let payload = node_heartbeat_response_signing_payload(node_id, &response).unwrap();
        response.authentication.signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(signing_key.sign(&payload).to_bytes());
        response
    }

    #[test]
    fn rejects_wrong_node_sequence_expiry_and_tampering() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let verifier = verifier(&signing_key);
        let node_id = NodeId("node-a".to_string());
        let response = signed_response(&signing_key, &node_id);
        verifier
            .verify(&node_id, 7, &response, UnixMillis(1_700_000_001_000))
            .unwrap();
        assert!(
            verifier
                .verify(
                    &NodeId("node-b".to_string()),
                    7,
                    &response,
                    UnixMillis(1_700_000_001_000)
                )
                .is_err()
        );
        assert!(
            verifier
                .verify(&node_id, 8, &response, UnixMillis(1_700_000_001_000))
                .is_err()
        );
        assert!(
            verifier
                .verify(&node_id, 7, &response, UnixMillis(1_700_000_030_000))
                .is_err()
        );
        let mut tampered = response;
        tampered.acknowledged_at = UnixMillis(1_700_000_000_001);
        assert!(
            verifier
                .verify(&node_id, 7, &tampered, UnixMillis(1_700_000_001_000))
                .is_err()
        );
    }
}
