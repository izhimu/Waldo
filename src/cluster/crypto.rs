//! End-to-end cryptographic primitives for Waldo distributed worker node tunnels:
//! - Permanent `Ed25519` device static identity keys & `ed25519:xxxx:xxxx:xxxx:xxxx` fingerprints
//! - Mutually-signed ephemeral `X25519` (ECDHE) handshake with full length-prefixed metadata binding
//!   and strict Gateway public key pinning
//! - `HKDF-SHA256` directional key derivation + 6-digit SAS verification code (`XXX · XXX`)
//! - `ChaCha20-Poly1305` AEAD frame cipher with monotonic 64-bit sequence numbers, periodic rekeying,
//!   and explicit symmetric key memory zeroization on rotation and drop

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::agreement::{EphemeralPrivateKey, UnparsedPublicKey as AgreementPublicKey, X25519};
use ring::hkdf::{HKDF_SHA256, KeyType, Salt};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sha2::{Digest, Sha256};

const HANDSHAKE_MAX_SKEW_SECS: i64 = 300;
const REKEY_FRAME_INTERVAL: u64 = 10_000;
const AEAD_TAG_LEN: usize = 16;

struct HkdfLen(usize);

impl KeyType for HkdfLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Zeroize a 32-byte secret buffer in safe Rust using `std::hint::black_box` as a compiler
/// optimization barrier so dead-store elimination cannot strip the wipe.
#[inline]
pub fn zeroize_key_32(buf: &mut [u8; 32]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

/// Append a length-prefixed UTF-8 string (`u32` big-endian byte length || raw bytes) so adjacent
/// variable-length fields in signed transcripts can never collide across boundaries.
#[inline]
pub fn push_length_prefixed_str(buf: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&bytes[..len as usize]);
}

/// Constant-time byte slice equality check preventing timing side-channels on public key pinning & tokens.
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Format an `Ed25519` 32-byte public key into a human-verifiable short fingerprint
/// (`ed25519:xxxx:xxxx:xxxx:xxxx` derived from the leading 64 bits of `SHA-256(pubkey)`).
pub fn compute_pubkey_fingerprint(pubkey: &[u8]) -> String {
    let digest = Sha256::digest(pubkey);
    format!(
        "ed25519:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]
    )
}

pub fn decode_fixed_32_b64(encoded: &str, label: &str) -> Result<[u8; 32]> {
    let raw = URL_SAFE_NO_PAD
        .decode(encoded.trim())
        .with_context(|| format!("Invalid base64url encoding for {label}"))?;
    raw.try_into()
        .map_err(|_| anyhow!("Expected 32-byte {label}"))
}

/// Derive a deterministic 256-bit local IPC administration token from the `0600`-protected
/// `Ed25519` PKCS#8 secret document so same-user CLI commands (`waldo node invite/approve`)
/// authenticate to the local daemon without introducing extra secrets in `secrets.json`.
pub fn derive_local_admin_token_from_pkcs8(pkcs8_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"waldo-local-admin-ipc-v1\0");
    hasher.update((pkcs8_bytes.len() as u32).to_be_bytes());
    hasher.update(pkcs8_bytes);
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

/// Permanent `Ed25519` static identity of a Waldo node.
pub struct NodeIdentity {
    keypair: Ed25519KeyPair,
    pubkey_bytes: [u8; 32],
    pubkey_b64: String,
    fingerprint: String,
    local_admin_token: String,
}

impl NodeIdentity {
    /// Load an existing `Ed25519` PKCS#8 identity from base64url, or generate a new one.
    /// Returns `(NodeIdentity, canonical_pkcs8_b64)`.
    pub fn from_pkcs8_b64_or_generate(existing_b64: Option<&str>) -> Result<(Self, String)> {
        if let Some(raw_b64) = existing_b64.map(str::trim).filter(|s| !s.is_empty())
            && let Ok(pkcs8_bytes) = URL_SAFE_NO_PAD.decode(raw_b64)
            && let Ok(kp) = Ed25519KeyPair::from_pkcs8(&pkcs8_bytes)
        {
            let admin_tok = derive_local_admin_token_from_pkcs8(&pkcs8_bytes);
            let id = Self::from_keypair(kp, admin_tok)?;
            return Ok((id, raw_b64.to_string()));
        }

        let rng = SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng)
            .map_err(|_| anyhow!("Failed to generate Ed25519 node identity keypair"))?;
        let encoded = URL_SAFE_NO_PAD.encode(doc.as_ref());
        let admin_tok = derive_local_admin_token_from_pkcs8(doc.as_ref());
        let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref())
            .map_err(|_| anyhow!("Failed to parse newly generated Ed25519 PKCS#8 document"))?;
        Ok((Self::from_keypair(kp, admin_tok)?, encoded))
    }

    fn from_keypair(keypair: Ed25519KeyPair, local_admin_token: String) -> Result<Self> {
        let pub_slice = keypair.public_key().as_ref();
        let pubkey_bytes: [u8; 32] = pub_slice
            .try_into()
            .map_err(|_| anyhow!("Unexpected Ed25519 public key length"))?;
        let pubkey_b64 = URL_SAFE_NO_PAD.encode(pubkey_bytes);
        let fingerprint = compute_pubkey_fingerprint(&pubkey_bytes);
        Ok(Self {
            keypair,
            pubkey_bytes,
            pubkey_b64,
            fingerprint,
            local_admin_token,
        })
    }

    #[inline]
    pub fn pubkey_bytes(&self) -> &[u8; 32] {
        &self.pubkey_bytes
    }

    #[inline]
    pub fn pubkey_b64(&self) -> &str {
        &self.pubkey_b64
    }

    #[inline]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    #[inline]
    pub fn local_admin_token(&self) -> &str {
        &self.local_admin_token
    }

    pub fn sign_b64(&self, message: &[u8]) -> String {
        let sig = self.keypair.sign(message);
        URL_SAFE_NO_PAD.encode(sig.as_ref())
    }
}

pub fn verify_ed25519_b64(pubkey_b64: &str, message: &[u8], sig_b64: &str) -> Result<[u8; 32]> {
    let pubkey = decode_fixed_32_b64(pubkey_b64, "Ed25519 public key")?;
    let sig = URL_SAFE_NO_PAD
        .decode(sig_b64.trim())
        .context("Invalid base64url Ed25519 signature")?;
    UnparsedPublicKey::new(&ED25519, &pubkey)
        .verify(message, &sig)
        .map_err(|_| anyhow!("Ed25519 signature verification failed"))?;
    Ok(pubkey)
}

/// Generate a fresh ephemeral `X25519` keypair and 32-byte cryptographic nonce for one tunnel handshake.
pub fn generate_ephemeral_x25519() -> Result<(EphemeralPrivateKey, [u8; 32], [u8; 32])> {
    let rng = SystemRandom::new();
    let eph_sk = EphemeralPrivateKey::generate(&X25519, &rng)
        .map_err(|_| anyhow!("Failed to generate ephemeral X25519 key"))?;
    let eph_pk_doc = eph_sk
        .compute_public_key()
        .map_err(|_| anyhow!("Failed to compute ephemeral X25519 public key"))?;
    let eph_pk: [u8; 32] = eph_pk_doc
        .as_ref()
        .try_into()
        .map_err(|_| anyhow!("Invalid X25519 public key length"))?;
    let mut nonce = [0u8; 32];
    rng.fill(&mut nonce)
        .map_err(|_| anyhow!("Failed to generate handshake nonce"))?;
    Ok((eph_sk, eph_pk, nonce))
}

/// Cleartext metadata fields of `WorkerHelloWire` bound cryptographically under `Ed25519` signature
/// and the mutual handshake transcript hash.
#[derive(Debug, Clone, Copy)]
pub struct WorkerInitMeta<'a> {
    pub protocol: &'a str,
    pub node_id: &'a str,
    pub alias: &'a str,
    pub os: &'a str,
    pub arch: &'a str,
    pub version: &'a str,
    pub auth_binding: &'a str,
}

pub fn build_worker_init_signing_payload(
    meta: &WorkerInitMeta<'_>,
    worker_pub: &[u8; 32],
    worker_eph: &[u8; 32],
    worker_nonce: &[u8; 32],
    timestamp_unix: i64,
) -> Vec<u8> {
    let mut buf =
        Vec::with_capacity(256 + meta.node_id.len() + meta.alias.len() + meta.auth_binding.len());
    buf.extend_from_slice(b"waldo-cluster-init-v2\0");
    push_length_prefixed_str(&mut buf, meta.protocol);
    push_length_prefixed_str(&mut buf, meta.node_id);
    push_length_prefixed_str(&mut buf, meta.alias);
    push_length_prefixed_str(&mut buf, meta.os);
    push_length_prefixed_str(&mut buf, meta.arch);
    push_length_prefixed_str(&mut buf, meta.version);
    push_length_prefixed_str(&mut buf, meta.auth_binding);
    buf.extend_from_slice(worker_pub);
    buf.extend_from_slice(worker_eph);
    buf.extend_from_slice(worker_nonce);
    buf.extend_from_slice(&timestamp_unix.to_be_bytes());
    buf
}

pub fn sign_worker_init(
    identity: &NodeIdentity,
    meta: &WorkerInitMeta<'_>,
    worker_eph: &[u8; 32],
    worker_nonce: &[u8; 32],
    timestamp_unix: i64,
) -> (String, Vec<u8>) {
    let payload = build_worker_init_signing_payload(
        meta,
        identity.pubkey_bytes(),
        worker_eph,
        worker_nonce,
        timestamp_unix,
    );
    let sig = identity.sign_b64(&payload);
    (sig, payload)
}

pub struct VerifiedWorkerInit {
    pub worker_pub: [u8; 32],
    pub worker_eph: [u8; 32],
    pub worker_nonce: [u8; 32],
    pub init_payload: Vec<u8>,
}

pub fn verify_worker_init(
    meta: &WorkerInitMeta<'_>,
    worker_pubkey_b64: &str,
    worker_eph_b64: &str,
    worker_nonce_b64: &str,
    timestamp_unix: i64,
    signature_b64: &str,
) -> Result<VerifiedWorkerInit> {
    let now = Utc::now().timestamp();
    if (now - timestamp_unix).abs() > HANDSHAKE_MAX_SKEW_SECS {
        bail!(
            "Handshake timestamp outside allowed ±{HANDSHAKE_MAX_SKEW_SECS}s replay window (check system clock)"
        );
    }
    let worker_pub = decode_fixed_32_b64(worker_pubkey_b64, "worker Ed25519 public key")?;
    let worker_eph = decode_fixed_32_b64(worker_eph_b64, "worker X25519 ephemeral key")?;
    let worker_nonce = decode_fixed_32_b64(worker_nonce_b64, "worker handshake nonce")?;
    let init_payload = build_worker_init_signing_payload(
        meta,
        &worker_pub,
        &worker_eph,
        &worker_nonce,
        timestamp_unix,
    );
    verify_ed25519_b64(worker_pubkey_b64, &init_payload, signature_b64)?;
    Ok(VerifiedWorkerInit {
        worker_pub,
        worker_eph,
        worker_nonce,
        init_payload,
    })
}

pub fn compute_transcript_hash(
    worker_init_payload: &[u8],
    gateway_alias: &str,
    gw_pub: &[u8; 32],
    gw_eph: &[u8; 32],
    gw_nonce: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"waldo-cluster-transcript-v2\0");
    hasher.update((worker_init_payload.len() as u32).to_be_bytes());
    hasher.update(worker_init_payload);
    let alias_bytes = gateway_alias.as_bytes();
    hasher.update((alias_bytes.len() as u32).to_be_bytes());
    hasher.update(alias_bytes);
    hasher.update(gw_pub);
    hasher.update(gw_eph);
    hasher.update(gw_nonce);
    hasher.finalize().into()
}

pub fn sign_gateway_resp(identity: &NodeIdentity, transcript_hash: &[u8; 32]) -> String {
    let mut payload = Vec::with_capacity(64);
    payload.extend_from_slice(b"waldo-cluster-resp-v2\0");
    payload.extend_from_slice(transcript_hash);
    identity.sign_b64(&payload)
}

/// Verify the Gateway's handshake response, enforcing strict constant-time public key pinning
/// against the expected Gateway key before verifying the signed handshake transcript.
pub fn verify_gateway_resp(
    expected_gw_pubkey_b64: &str,
    actual_gw_pubkey_b64: &str,
    gateway_alias: &str,
    gw_eph_b64: &str,
    gw_nonce_b64: &str,
    worker_init_payload: &[u8],
    signature_b64: &str,
) -> Result<([u8; 32], [u8; 32])> {
    let expected_gw_pub =
        decode_fixed_32_b64(expected_gw_pubkey_b64, "pinned Gateway Ed25519 public key")?;
    let actual_gw_pub =
        decode_fixed_32_b64(actual_gw_pubkey_b64, "remote Gateway Ed25519 public key")?;

    if !constant_time_eq_bytes(&expected_gw_pub, &actual_gw_pub) {
        bail!(
            "Gateway public key pinning mismatch (expected {}, got {}) — possible MITM interception!",
            compute_pubkey_fingerprint(&expected_gw_pub),
            compute_pubkey_fingerprint(&actual_gw_pub),
        );
    }

    let gw_eph = decode_fixed_32_b64(gw_eph_b64, "Gateway X25519 ephemeral key")?;
    let gw_nonce = decode_fixed_32_b64(gw_nonce_b64, "Gateway handshake nonce")?;
    let transcript_hash = compute_transcript_hash(
        worker_init_payload,
        gateway_alias,
        &actual_gw_pub,
        &gw_eph,
        &gw_nonce,
    );

    let mut payload = Vec::with_capacity(64);
    payload.extend_from_slice(b"waldo-cluster-resp-v2\0");
    payload.extend_from_slice(&transcript_hash);
    verify_ed25519_b64(actual_gw_pubkey_b64, &payload, signature_b64)?;

    Ok((gw_eph, transcript_hash))
}

/// Directional `ChaCha20-Poly1305` authenticated frame cipher with monotonic sequence checks,
/// periodic HKDF forward-secrecy rekeying, and explicit key zeroization on rotation and drop.
pub struct AeadHalf {
    raw_key: [u8; 32],
    aead: LessSafeKey,
    seq: u64,
}

impl Drop for AeadHalf {
    fn drop(&mut self) {
        zeroize_key_32(&mut self.raw_key);
    }
}

impl AeadHalf {
    fn from_raw_key(mut raw_key: [u8; 32]) -> Result<Self> {
        let unbound = match UnboundKey::new(&CHACHA20_POLY1305, &raw_key) {
            Ok(k) => k,
            Err(_) => {
                zeroize_key_32(&mut raw_key);
                bail!("Failed to initialize ChaCha20-Poly1305 key");
            }
        };
        Ok(Self {
            raw_key,
            aead: LessSafeKey::new(unbound),
            seq: 0,
        })
    }

    fn nonce_for_seq(seq: u64) -> Nonce {
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[4..12].copy_from_slice(&seq.to_be_bytes());
        Nonce::assume_unique_for_key(nonce_bytes)
    }

    fn maybe_rekey(&mut self) -> Result<()> {
        if self.seq > 0 && self.seq.is_multiple_of(REKEY_FRAME_INTERVAL) {
            let salt = Salt::new(HKDF_SHA256, &self.seq.to_be_bytes());
            let prk = salt.extract(&self.raw_key);
            let mut next_key = [0u8; 32];
            prk.expand(&[b"waldo-cluster-rekey-v1"], HkdfLen(32))
                .map_err(|_| anyhow!("HKDF rekey expand failed"))?
                .fill(&mut next_key)
                .map_err(|_| anyhow!("HKDF rekey fill failed"))?;
            let unbound = match UnboundKey::new(&CHACHA20_POLY1305, &next_key) {
                Ok(k) => k,
                Err(_) => {
                    zeroize_key_32(&mut next_key);
                    bail!("Rekey ChaCha20-Poly1305 init failed");
                }
            };
            zeroize_key_32(&mut self.raw_key);
            self.raw_key = next_key;
            zeroize_key_32(&mut next_key);
            self.aead = LessSafeKey::new(unbound);
        }
        Ok(())
    }

    /// Encrypt and authenticate a frame: `[seq_u64_be (8B)] || ciphertext || poly1305_tag (16B)`.
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let seq = self.seq;
        let seq_bytes = seq.to_be_bytes();
        let mut body = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
        body.extend_from_slice(plaintext);

        self.aead
            .seal_in_place_append_tag(Self::nonce_for_seq(seq), Aad::from(&seq_bytes), &mut body)
            .map_err(|_| anyhow!("ChaCha20-Poly1305 seal failed"))?;

        let mut frame = Vec::with_capacity(8 + body.len());
        frame.extend_from_slice(&seq_bytes);
        frame.extend_from_slice(&body);

        self.seq = self.seq.checked_add(1).context("AEAD sequence overflow")?;
        self.maybe_rekey()?;
        Ok(frame)
    }

    /// Authenticate and decrypt an incoming frame, strictly rejecting replayed or out-of-order sequences.
    pub fn open(&mut self, frame: &[u8]) -> Result<Vec<u8>> {
        if frame.len() < 8 + AEAD_TAG_LEN {
            bail!("Encrypted tunnel frame too short ({} bytes)", frame.len());
        }
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&frame[..8]);
        let wire_seq = u64::from_be_bytes(seq_bytes);
        if wire_seq != self.seq {
            bail!(
                "Tunnel frame sequence mismatch (expected {}, got {}) — possible replay or tampering",
                self.seq,
                wire_seq
            );
        }

        let mut body = frame[8..].to_vec();
        let plain_len = self
            .aead
            .open_in_place(
                Self::nonce_for_seq(wire_seq),
                Aad::from(&seq_bytes),
                &mut body,
            )
            .map_err(|_| anyhow!("ChaCha20-Poly1305 authentication tag verification failed"))?
            .len();
        body.truncate(plain_len);

        self.seq = self.seq.checked_add(1).context("AEAD sequence overflow")?;
        self.maybe_rekey()?;
        Ok(body)
    }
}

/// Complete `X25519` ECDHE agreement and derive directional `ChaCha20-Poly1305` ciphers plus the
/// human-verifiable 6-digit SAS code (`"XXX · XXX"`) bound to the signed handshake transcript.
pub fn derive_tunnel_ciphers(
    my_eph_sk: EphemeralPrivateKey,
    peer_eph_pub: &[u8; 32],
    transcript_hash: &[u8; 32],
    is_worker: bool,
) -> Result<(AeadHalf, AeadHalf, String)> {
    let peer_key = AgreementPublicKey::new(&X25519, peer_eph_pub);
    let (mut w2g_raw, mut g2w_raw, sas_code) =
        ring::agreement::agree_ephemeral(my_eph_sk, &peer_key, |shared_secret| {
            let salt = Salt::new(HKDF_SHA256, transcript_hash);
            let prk = salt.extract(shared_secret);

            let mut w2g = [0u8; 32];
            if prk
                .expand(&[b"waldo-cluster-w2g-aead-v1"], HkdfLen(32))
                .and_then(|okm| okm.fill(&mut w2g))
                .is_err()
            {
                zeroize_key_32(&mut w2g);
                return None;
            }

            let mut g2w = [0u8; 32];
            if prk
                .expand(&[b"waldo-cluster-g2w-aead-v1"], HkdfLen(32))
                .and_then(|okm| okm.fill(&mut g2w))
                .is_err()
            {
                zeroize_key_32(&mut w2g);
                zeroize_key_32(&mut g2w);
                return None;
            }

            let mut sas_bytes = [0u8; 4];
            if prk
                .expand(&[b"waldo-cluster-sas-6digit-v1"], HkdfLen(4))
                .and_then(|okm| okm.fill(&mut sas_bytes))
                .is_err()
            {
                zeroize_key_32(&mut w2g);
                zeroize_key_32(&mut g2w);
                return None;
            }
            let sas_num = u32::from_be_bytes(sas_bytes) % 1_000_000;
            let sas = format!("{:03} · {:03}", sas_num / 1000, sas_num % 1000);
            Some((w2g, g2w, sas))
        })
        .map_err(|_| anyhow!("X25519 ECDHE key agreement failed"))?
        .ok_or_else(|| anyhow!("HKDF tunnel key derivation failed"))?;

    let (send_raw, recv_raw) = if is_worker {
        (w2g_raw, g2w_raw)
    } else {
        (g2w_raw, w2g_raw)
    };
    zeroize_key_32(&mut w2g_raw);
    zeroize_key_32(&mut g2w_raw);
    let send_half = AeadHalf::from_raw_key(send_raw)?;
    let recv_half = AeadHalf::from_raw_key(recv_raw)?;
    Ok((send_half, recv_half, sas_code))
}

const ADMIN_CMD_MAX_SKEW_SECS: i64 = 120;

fn build_remote_admin_signing_payload(
    hub_pubkey: &[u8; 32],
    request_id: &str,
    timestamp_unix: i64,
    action_json: &str,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + action_json.len());
    buf.extend_from_slice(b"WALDO-REMOTE-ADMIN-CMD-v1\0");
    buf.extend_from_slice(hub_pubkey);
    push_length_prefixed_str(&mut buf, request_id);
    buf.extend_from_slice(&timestamp_unix.to_be_bytes());
    push_length_prefixed_str(&mut buf, action_json);
    buf
}

/// Sign a delegated remote management decision (`ApproveNodeAirlock`, `ApproveOAuthConsent`, etc.)
/// binding the target Hub's static `Ed25519` public key, unique `request_id`, timestamp, and action payload.
pub fn sign_remote_admin_cmd(
    manager_identity: &NodeIdentity,
    hub_pubkey: &[u8; 32],
    request_id: &str,
    timestamp_unix: i64,
    action_json: &str,
) -> String {
    let payload =
        build_remote_admin_signing_payload(hub_pubkey, request_id, timestamp_unix, action_json);
    manager_identity.sign_b64(&payload)
}

/// Verify a delegated remote management decision against a pinned trusted Manager `Ed25519` public key.
pub fn verify_remote_admin_cmd(
    manager_pubkey_b64: &str,
    hub_pubkey: &[u8; 32],
    request_id: &str,
    timestamp_unix: i64,
    action_json: &str,
    signature_b64: &str,
) -> Result<()> {
    let now = Utc::now().timestamp();
    if (now - timestamp_unix).abs() > ADMIN_CMD_MAX_SKEW_SECS {
        bail!("Remote management command timestamp skewed by more than {ADMIN_CMD_MAX_SKEW_SECS}s");
    }
    let payload =
        build_remote_admin_signing_payload(hub_pubkey, request_id, timestamp_unix, action_json);
    verify_ed25519_b64(manager_pubkey_b64, &payload, signature_b64)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutual_e2ee_handshake_metadata_tamper_sas_and_anti_replay_roundtrip() {
        let (gw_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
        let (wk_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();

        let (wk_eph_sk, wk_eph_pk, wk_nonce) = generate_ephemeral_x25519().unwrap();
        let ts = Utc::now().timestamp();
        let meta = WorkerInitMeta {
            protocol: "waldo-cluster-v2",
            node_id: "macbook",
            alias: "MacBook-Pro",
            os: "macos",
            arch: "aarch64",
            version: "0.1.5",
            auth_binding: "enroll:tok1",
        };
        let (init_sig, wk_init_payload) =
            sign_worker_init(&wk_id, &meta, &wk_eph_pk, &wk_nonce, ts);

        // Tampering with display `alias` or `os` in cleartext hello MUST invalidate signature!
        let mut tampered_meta = meta;
        tampered_meta.alias = "Spoofed-Trusted-Host";
        assert!(
            verify_worker_init(
                &tampered_meta,
                wk_id.pubkey_b64(),
                &URL_SAFE_NO_PAD.encode(wk_eph_pk),
                &URL_SAFE_NO_PAD.encode(wk_nonce),
                ts,
                &init_sig,
            )
            .is_err()
        );

        let verified_wk = verify_worker_init(
            &meta,
            wk_id.pubkey_b64(),
            &URL_SAFE_NO_PAD.encode(wk_eph_pk),
            &URL_SAFE_NO_PAD.encode(wk_nonce),
            ts,
            &init_sig,
        )
        .unwrap();

        let (gw_eph_sk, gw_eph_pk, gw_nonce) = generate_ephemeral_x25519().unwrap();
        let gw_transcript = compute_transcript_hash(
            &verified_wk.init_payload,
            "Gateway-Main",
            gw_id.pubkey_bytes(),
            &gw_eph_pk,
            &gw_nonce,
        );
        let resp_sig = sign_gateway_resp(&gw_id, &gw_transcript);

        // MITM pinning check AND gateway_alias tamper check must both reject!
        let (mitm_id, _) = NodeIdentity::from_pkcs8_b64_or_generate(None).unwrap();
        assert!(
            verify_gateway_resp(
                mitm_id.pubkey_b64(),
                gw_id.pubkey_b64(),
                "Gateway-Main",
                &URL_SAFE_NO_PAD.encode(gw_eph_pk),
                &URL_SAFE_NO_PAD.encode(gw_nonce),
                &wk_init_payload,
                &resp_sig,
            )
            .is_err()
        );
        assert!(
            verify_gateway_resp(
                gw_id.pubkey_b64(),
                gw_id.pubkey_b64(),
                "Tampered-GW-Alias",
                &URL_SAFE_NO_PAD.encode(gw_eph_pk),
                &URL_SAFE_NO_PAD.encode(gw_nonce),
                &wk_init_payload,
                &resp_sig,
            )
            .is_err()
        );

        let (v_gw_eph, wk_transcript) = verify_gateway_resp(
            gw_id.pubkey_b64(),
            gw_id.pubkey_b64(),
            "Gateway-Main",
            &URL_SAFE_NO_PAD.encode(gw_eph_pk),
            &URL_SAFE_NO_PAD.encode(gw_nonce),
            &wk_init_payload,
            &resp_sig,
        )
        .unwrap();

        let (mut wk_tx, mut wk_rx, wk_sas) =
            derive_tunnel_ciphers(wk_eph_sk, &v_gw_eph, &wk_transcript, true).unwrap();
        let (mut gw_tx, mut gw_rx, gw_sas) =
            derive_tunnel_ciphers(gw_eph_sk, &verified_wk.worker_eph, &gw_transcript, false)
                .unwrap();

        assert_eq!(wk_sas, gw_sas);
        assert_eq!(wk_sas.chars().count(), 9); // "XXX · XXX"

        let ct1 = wk_tx.seal(b"rpc:read Cargo.toml").unwrap();
        assert_eq!(gw_rx.open(&ct1).unwrap(), b"rpc:read Cargo.toml");
        // Replay of ct1 must be rejected!
        assert!(gw_rx.open(&ct1).is_err());

        let ct2 = gw_tx.seal(b"result:ok").unwrap();
        assert_eq!(wk_rx.open(&ct2).unwrap(), b"result:ok");
    }
}
