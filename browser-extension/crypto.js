// browser-extension/crypto.js
function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

async function sha256RawBytes(text) {
  const encoded = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return new Uint8Array(digest);
}

function generateNonceHex() {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  return bytesToHex(buf);
}

async function encryptTelemetryEnvelope(payloadObj, sharedKey) {
  const nonce = generateNonceHex();
  const plainBytes = new TextEncoder().encode(JSON.stringify(payloadObj));
  const cipherBytes = new Uint8Array(plainBytes.length);

  const totalBlocks = Math.ceil(plainBytes.length / 32);
  for (let blockIdx = 0; blockIdx < totalBlocks; blockIdx++) {
    const ks = await sha256RawBytes(`${sharedKey}:enc:${nonce}:${blockIdx}`);
    const start = blockIdx * 32;
    const end = Math.min(start + 32, plainBytes.length);
    for (let i = start; i < end; i++) {
      cipherBytes[i] = plainBytes[i] ^ ks[i - start];
    }
  }

  const ciphertext = bytesToHex(cipherBytes);
  const macBytes = await sha256RawBytes(`${sharedKey}:mac:${nonce}:${ciphertext}`);
  const mac = bytesToHex(macBytes);

  // Campos fijos por compatibilidad con el servidor AWS xotla-server
  return {
    aegis_enc: "v1",
    alg: "AEGIS-SHA256-CTR-HMAC",
    nonce,
    ciphertext,
    mac
  };
}
