// windows-agent/src/crypto.rs
use std::time::{SystemTime, UNIX_EPOCH};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub aegis_enc: String,
    pub alg: String,
    pub nonce: String,
    pub ciphertext: String,
    pub mac: String,
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(input);
    let result = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

fn generate_nonce_hex(key: &str) -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("nonce:{}:{}:{}", key, nanos, std::process::id());
    let digest = sha256_bytes(seed.as_bytes());
    bytes_to_hex(&digest[..16])
}

fn xor_keystream(data: &[u8], key: &str, nonce_hex: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for (block_idx, chunk) in data.chunks(32).enumerate() {
        let seed = format!("{}:enc:{}:{}", key, nonce_hex, block_idx);
        let ks = sha256_bytes(seed.as_bytes());
        for (i, &byte) in chunk.iter().enumerate() {
            out.push(byte ^ ks[i]);
        }
    }
    out
}

pub fn encrypt_json_payload(payload: &Value, key: &str) -> EncryptedEnvelope {
    let nonce_hex = generate_nonce_hex(key);
    let plain_bytes = serde_json::to_vec(payload).unwrap_or_default();
    let cipher_bytes = xor_keystream(&plain_bytes, key, &nonce_hex);
    let ciphertext = bytes_to_hex(&cipher_bytes);
    let mac_input = format!("{}:mac:{}:{}", key, nonce_hex, ciphertext);
    let mac = bytes_to_hex(&sha256_bytes(mac_input.as_bytes()));

    // Campos fijos por compatibilidad con el servidor AWS xotla-server
    EncryptedEnvelope {
        aegis_enc: "v1".to_string(),
        alg: "AEGIS-SHA256-CTR-HMAC".to_string(),
        nonce: nonce_hex,
        ciphertext,
        mac,
    }
}
