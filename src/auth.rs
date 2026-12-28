use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub const AUDIENCE: &str = "kalvium.safeagent";
pub const CAPABILITIES: [&str; 3] = ["processes", "displays", "overlays"];
const MAX_TTL_MS: u64 = 900_000;
/// The server stamps issued_at on its own clock; a student's clock is routinely behind it by
/// milliseconds to seconds (Dev VM, 26 Nov: grant issued 16 ms "in the future" -> AUTH_EXPIRED).
/// Accept that much skew. Signature, single-use challenge, TTL caps and expiry stay strict.
pub const CLOCK_SKEW_MS: u64 = 30_000;
const CHALLENGE_TTL: Duration = Duration::from_secs(60);

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Authorization {
    pub key_id: String,
    pub payload: String,
    pub signature: String,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Payload {
    pub v: u32,
    pub audience: String,
    pub session_id: String,
    pub agent_instance_id: String,
    pub challenge: String,
    pub capabilities: Vec<String>,
    pub issued_at: u64,
    pub expires_at: u64,
}

pub const PREFLIGHT_PURPOSE: &str = "assessment-preflight";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PreflightPayload {
    pub v: u32,
    pub purpose: String,
    pub audience: String,
    pub preflight_id: String,
    pub assessment_slug: String,
    pub agent_instance_id: String,
    pub challenge: String,
    pub capabilities: Vec<String>,
    pub issued_at: u64,
    pub expires_at: u64,
}

pub const POLICY_PURPOSE: &str = "safeagent-policy";
pub const MAX_POLICY_APPS: usize = 200;

/// Server-signed extra blocklist. It can only add blocked apps; it never removes built-in
/// entries or disables a check, so a configuration mistake cannot weaken enforcement.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyPayload {
    pub v: u32,
    pub purpose: String,
    pub audience: String,
    pub policy_version: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub blocked_apps: Vec<BlockedApp>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BlockedApp {
    pub id: String,
    pub category: String,
    pub label: String,
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub publishers: Vec<String>,
}

pub const CLOSE_PURPOSE: &str = "assessment-close";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClosePayload {
    pub v: u32,
    pub purpose: String,
    pub audience: String,
    pub preflight_id: String,
    pub assessment_slug: String,
    pub agent_instance_id: String,
    pub challenge: String,
    pub labels: Vec<String>,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Debug)]
pub struct PreflightGrant {
    pub payload: PreflightPayload,
    deadline: Instant,
}

impl PreflightGrant {
    pub fn current(&self, wall: u64, now: Instant) -> bool {
        wall.saturating_add(CLOCK_SKEW_MS) >= self.payload.issued_at
            && wall < self.payload.expires_at
            && now < self.deadline
    }
}

type Keys = BTreeMap<String, VerifyingKey>;

fn parse_keys(config: &str) -> Result<Keys, &'static str> {
    let mut keys = Keys::new();
    for entry in config.split(',') {
        let (id, encoded) = entry.split_once(':').ok_or("AUTH_CONFIG_INVALID")?;
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("AUTH_CONFIG_INVALID");
        }
        let bytes: [u8; 32] = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| "AUTH_CONFIG_INVALID")?
            .try_into()
            .map_err(|_| "AUTH_CONFIG_INVALID")?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| "AUTH_CONFIG_INVALID")?;
        if key.is_weak() || keys.insert(id.to_owned(), key).is_some() {
            return Err("AUTH_CONFIG_INVALID");
        }
    }
    Ok(keys)
}

pub fn validate_key_config(config: &str) -> Result<(), &'static str> {
    parse_keys(config).map(|_| ())
}

pub struct AuthContext {
    pub instance_id: String,
    pub challenge: String,
    keys: Result<Keys, &'static str>,
    challenge_deadline: Instant,
    consumed: bool,
    grant: Option<(Payload, Instant)>,
}

impl AuthContext {
    pub fn new() -> Result<Self, &'static str> {
        Self::with_config(option_env!("SAFEAGENT_AUTH_PUBLIC_KEYS").unwrap_or(""))
    }

    fn with_config(config: &str) -> Result<Self, &'static str> {
        let mut random = [0u8; 48];
        OsRng
            .try_fill_bytes(&mut random)
            .map_err(|_| "RANDOM_UNAVAILABLE")?;
        Ok(Self {
            instance_id: URL_SAFE_NO_PAD.encode(&random[..16]),
            challenge: URL_SAFE_NO_PAD.encode(&random[16..]),
            keys: parse_keys(config),
            challenge_deadline: Instant::now() + CHALLENGE_TTL,
            consumed: false,
            grant: None,
        })
    }

    pub fn readiness(&self) -> &'static str {
        match &self.keys {
            Ok(_) => "ready",
            Err(code) => code,
        }
    }

    pub fn authorize(
        &mut self,
        auth: &Authorization,
        wall: u64,
        now: Instant,
    ) -> Result<(), &'static str> {
        if self.consumed {
            return Err("CHALLENGE_REUSED");
        }
        if now >= self.challenge_deadline {
            return Err("CHALLENGE_EXPIRED");
        }
        let bytes = self.verify(auth)?;
        let payload: Payload =
            serde_json::from_slice(&bytes).map_err(|_| "INVALID_AUTHORIZATION")?;
        self.accept_monitoring(payload, wall, now)
    }

    fn verify(&self, auth: &Authorization) -> Result<Vec<u8>, &'static str> {
        let keys = self.keys.as_ref().map_err(|code| *code)?;
        let key = keys.get(&auth.key_id).ok_or("INVALID_SIGNATURE")?;
        let bytes = URL_SAFE_NO_PAD
            .decode(&auth.payload)
            .map_err(|_| "INVALID_SIGNATURE")?;
        let signature = URL_SAFE_NO_PAD
            .decode(&auth.signature)
            .map_err(|_| "INVALID_SIGNATURE")?;
        let signature = Signature::from_slice(&signature).map_err(|_| "INVALID_SIGNATURE")?;
        key.verify_strict(&bytes, &signature)
            .map_err(|_| "INVALID_SIGNATURE")?;
        Ok(bytes)
    }

    fn accept_monitoring(
        &mut self,
        payload: Payload,
        wall: u64,
        now: Instant,
    ) -> Result<(), &'static str> {
        if payload.v != 2
            || payload.audience != AUDIENCE
            || !crate::valid_request_id(&payload.session_id)
        {
            return Err("INVALID_AUTHORIZATION");
        }
        if payload.agent_instance_id != self.instance_id || payload.challenge != self.challenge {
            return Err("CHALLENGE_MISMATCH");
        }
        if payload.capabilities.len() != CAPABILITIES.len()
            || !CAPABILITIES.iter().all(|c| {
                payload
                    .capabilities
                    .iter()
                    .filter(|p| p.as_str() == *c)
                    .count()
                    == 1
            })
        {
            return Err("UNSUPPORTED_CAPABILITY");
        }
        if payload.issued_at > wall.saturating_add(CLOCK_SKEW_MS)
            || payload.expires_at <= wall
            || payload.expires_at <= payload.issued_at
            || payload.expires_at - payload.issued_at > MAX_TTL_MS
        {
            return Err("AUTH_EXPIRED");
        }
        let deadline = now + Duration::from_millis(payload.expires_at - wall);
        self.grant = Some((payload, deadline));
        self.consumed = true;
        Ok(())
    }

    pub fn preflight(
        &mut self,
        auth: &Authorization,
        wall: u64,
        now: Instant,
    ) -> Result<PreflightGrant, &'static str> {
        if self.consumed {
            return Err("CHALLENGE_REUSED");
        }
        if now >= self.challenge_deadline {
            return Err("CHALLENGE_EXPIRED");
        }
        let bytes = self.verify(auth)?;
        let payload: PreflightPayload =
            serde_json::from_slice(&bytes).map_err(|_| "INVALID_AUTHORIZATION")?;
        if payload.v != 3
            || payload.purpose != PREFLIGHT_PURPOSE
            || payload.audience != AUDIENCE
            || !crate::valid_request_id(&payload.preflight_id)
            || payload.assessment_slug.trim().is_empty()
            || payload.assessment_slug.len() > 200
        {
            return Err("INVALID_AUTHORIZATION");
        }
        // Exact comparison to generated canonical base64url also rejects alternate encodings.
        if payload.agent_instance_id != self.instance_id || payload.challenge != self.challenge {
            return Err("CHALLENGE_MISMATCH");
        }
        if payload.capabilities.len() != CAPABILITIES.len()
            || !CAPABILITIES.iter().all(|c| {
                payload
                    .capabilities
                    .iter()
                    .filter(|p| p.as_str() == *c)
                    .count()
                    == 1
            })
        {
            return Err("UNSUPPORTED_CAPABILITY");
        }
        if payload.issued_at > wall.saturating_add(CLOCK_SKEW_MS)
            || payload.expires_at <= wall
            || payload.expires_at <= payload.issued_at
            || payload.expires_at - payload.issued_at > 60_000
        {
            return Err("AUTH_EXPIRED");
        }
        let deadline = now + Duration::from_millis(payload.expires_at - wall);
        // Never store this grant: a failed probe must not enable another snapshot.
        self.consumed = true;
        Ok(PreflightGrant { payload, deadline })
    }

    /// One-shot like preflight; never stored, never authorizes monitoring or preflight.
    pub fn close(
        &mut self,
        auth: &Authorization,
        wall: u64,
        now: Instant,
    ) -> Result<ClosePayload, &'static str> {
        if self.consumed {
            return Err("CHALLENGE_REUSED");
        }
        if now >= self.challenge_deadline {
            return Err("CHALLENGE_EXPIRED");
        }
        let bytes = self.verify(auth)?;
        let payload: ClosePayload =
            serde_json::from_slice(&bytes).map_err(|_| "INVALID_AUTHORIZATION")?;
        if payload.v != 3
            || payload.purpose != CLOSE_PURPOSE
            || payload.audience != AUDIENCE
            || !crate::valid_request_id(&payload.preflight_id)
            || payload.assessment_slug.trim().is_empty()
            || payload.assessment_slug.len() > 200
            || !(1..=32).contains(&payload.labels.len())
            || payload
                .labels
                .iter()
                .any(|l| !(1..=64).contains(&l.chars().count()))
        {
            return Err("INVALID_AUTHORIZATION");
        }
        if payload.agent_instance_id != self.instance_id || payload.challenge != self.challenge {
            return Err("CHALLENGE_MISMATCH");
        }
        if payload.issued_at > wall.saturating_add(CLOCK_SKEW_MS)
            || payload.expires_at <= wall
            || payload.expires_at <= payload.issued_at
            || payload.expires_at - payload.issued_at > 60_000
        {
            return Err("AUTH_EXPIRED");
        }
        self.consumed = true;
        Ok(payload)
    }

    /// Verifies a signed policy with the same key ring as grants. Not one-shot: it carries no
    /// authority to observe, only extra names to look for during an authorized observation.
    pub fn policy(&self, auth: &Authorization, wall: u64) -> Result<PolicyPayload, &'static str> {
        let bytes = self.verify(auth)?;
        let policy: PolicyPayload = serde_json::from_slice(&bytes).map_err(|_| "INVALID_POLICY")?;
        let text = |value: &str, max: usize| (1..=max).contains(&value.chars().count());
        if policy.v != 1
            || policy.purpose != POLICY_PURPOSE
            || policy.audience != AUDIENCE
            || !text(&policy.policy_version, 64)
            || policy.blocked_apps.len() > MAX_POLICY_APPS
            || !policy.blocked_apps.iter().all(|app| {
                text(&app.id, 64)
                    && text(&app.label, 64)
                    && crate::close::CLOSEABLE.contains(&app.category.as_str())
                    && !(app.names.is_empty() && app.publishers.is_empty())
                    && app.names.len() <= 16
                    && app.publishers.len() <= 8
                    && app
                        .names
                        .iter()
                        .chain(&app.publishers)
                        .all(|v| text(v, 128))
            })
        {
            return Err("INVALID_POLICY");
        }
        if policy.issued_at > wall.saturating_add(CLOCK_SKEW_MS) || policy.expires_at <= wall {
            return Err("POLICY_EXPIRED");
        }
        Ok(policy)
    }

    pub fn authorized(&self, wall: u64, now: Instant) -> Option<&Payload> {
        self.grant
            .as_ref()
            .filter(|(p, deadline)| {
                wall.saturating_add(CLOCK_SKEW_MS) >= p.issued_at
                    && wall < p.expires_at
                    && now < *deadline
            })
            .map(|(p, _)| p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{json, Value};

    fn fixture() -> (AuthContext, SigningKey, Value) {
        let mut seed = [0u8; 32];
        OsRng.try_fill_bytes(&mut seed).unwrap();
        let key = SigningKey::from_bytes(&seed);
        let ctx = AuthContext::with_config(&format!(
            "test:{}",
            URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())
        ))
        .unwrap();
        let payload = json!({"v":2,"audience":AUDIENCE,"sessionId":"12345678-1234-4234-8234-123456789abc",
            "agentInstanceId":ctx.instance_id,"challenge":ctx.challenge,"capabilities":CAPABILITIES,
            "issuedAt":1000,"expiresAt":901000});
        (ctx, key, payload)
    }

    fn sign(key: &SigningKey, bytes: &[u8]) -> Authorization {
        Authorization {
            key_id: "test".into(),
            payload: URL_SAFE_NO_PAD.encode(bytes),
            signature: URL_SAFE_NO_PAD.encode(key.sign(bytes).to_bytes()),
        }
    }

    fn preflight_fixture() -> (AuthContext, SigningKey, Value) {
        let (ctx, key, mut payload) = fixture();
        payload.as_object_mut().unwrap().remove("sessionId");
        payload["v"] = json!(3);
        payload["purpose"] = json!(PREFLIGHT_PURPOSE);
        payload["preflightId"] = json!("12345678-1234-4234-8234-123456789abc");
        payload["assessmentSlug"] = json!("assessment");
        payload["expiresAt"] = json!(61000);
        (ctx, key, payload)
    }

    fn preflight_request(key: &SigningKey, payload: &Value) -> Value {
        json!({"protocolVersion":2,"requestId":"12345678-1234-4234-8234-123456789abc",
            "challenge":"correlation-only","command":"preflight",
            "authorization":sign(key, &serde_json::to_vec_pretty(payload).unwrap())})
    }

    fn close_fixture() -> (AuthContext, SigningKey, Value) {
        let (ctx, key, mut payload) = preflight_fixture();
        payload.as_object_mut().unwrap().remove("capabilities");
        payload["purpose"] = json!(CLOSE_PURPOSE);
        payload["labels"] = json!(["ChatGPT", "Discord"]);
        (ctx, key, payload)
    }

    #[test]
    fn close_grant_purpose_isolation_both_ways() {
        let (mut ctx, key, payload) = close_fixture();
        let close = sign(&key, &serde_json::to_vec(&payload).unwrap());
        let now = Instant::now();
        assert_eq!(
            ctx.preflight(&close, 1000, now).unwrap_err(),
            "INVALID_AUTHORIZATION"
        );
        assert_eq!(
            ctx.authorize(&close, 1000, now),
            Err("INVALID_AUTHORIZATION")
        );
        let (_, _, mut preflight) = preflight_fixture();
        preflight["agentInstanceId"] = json!(ctx.instance_id);
        preflight["challenge"] = json!(ctx.challenge);
        let preflight_auth = sign(&key, &serde_json::to_vec(&preflight).unwrap());
        assert_eq!(
            ctx.close(&preflight_auth, 1000, now).unwrap_err(),
            "INVALID_AUTHORIZATION"
        );
        // Same fields as a close grant but preflight purpose.
        let mut relabelled = payload.clone();
        relabelled["purpose"] = json!(PREFLIGHT_PURPOSE);
        let relabelled = sign(&key, &serde_json::to_vec(&relabelled).unwrap());
        assert_eq!(
            ctx.close(&relabelled, 1000, now).unwrap_err(),
            "INVALID_AUTHORIZATION"
        );
        assert!(!ctx.consumed);
        ctx.close(&close, 1000, now).unwrap();
        assert!(ctx.authorized(1000, now).is_none());
    }

    #[test]
    fn close_rejects_bad_labels_binding_and_time() {
        for (field, value, code) in [
            ("labels", json!([]), "INVALID_AUTHORIZATION"),
            ("labels", json!([""]), "INVALID_AUTHORIZATION"),
            ("labels", json!(["x".repeat(65)]), "INVALID_AUTHORIZATION"),
            ("labels", json!(vec!["a"; 33]), "INVALID_AUTHORIZATION"),
            ("capabilities", json!(CAPABILITIES), "INVALID_AUTHORIZATION"),
            ("v", json!(2), "INVALID_AUTHORIZATION"),
            ("audience", json!("other"), "INVALID_AUTHORIZATION"),
            ("assessmentSlug", json!(" "), "INVALID_AUTHORIZATION"),
            ("agentInstanceId", json!("other"), "CHALLENGE_MISMATCH"),
            ("challenge", json!("other"), "CHALLENGE_MISMATCH"),
            ("issuedAt", json!(31001), "AUTH_EXPIRED"),
            ("expiresAt", json!(61001), "AUTH_EXPIRED"),
        ] {
            let (mut ctx, key, mut payload) = close_fixture();
            payload[field] = value;
            let auth = sign(&key, &serde_json::to_vec(&payload).unwrap());
            assert_eq!(
                ctx.close(&auth, 1000, Instant::now()).unwrap_err(),
                code,
                "{field}"
            );
            assert!(!ctx.consumed);
        }
        let (ctx, key, payload) = close_fixture();
        let auth = sign(&key, &serde_json::to_vec(&payload).unwrap());
        let (mut other, _, _) = close_fixture();
        other.keys = ctx.keys.clone();
        assert_eq!(
            other.close(&auth, 1000, Instant::now()).unwrap_err(),
            "CHALLENGE_MISMATCH"
        );
    }

    #[test]
    fn close_is_one_shot_signed_and_free_of_pids() {
        let (ctx, key, payload) = close_fixture();
        let now = Instant::now();
        let mut connection = crate::Connection {
            auth: Ok(ctx),
            attest: crate::tests_support::trusted(),
        };
        let mut request = preflight_request(&key, &payload);
        request["command"] = json!("close");
        let bytes = serde_json::to_vec(&request).unwrap();
        let reply =
            connection.handle_with_clock(&bytes, |_, _| panic!("close scanned"), || (1000, now));
        assert!(reply.ok, "{:?}", reply.error);
        assert_eq!(reply.purpose, Some(CLOSE_PURPOSE));
        assert_eq!(
            reply.close_result.as_ref().unwrap().not_found,
            ["ChatGPT", "Discord"]
        );
        let signed: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(reply.signed_result.as_ref().unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(signed["purpose"], CLOSE_PURPOSE);
        assert_eq!(signed["domain"], "kalvium.safeagent.result.v1");
        assert_eq!(
            signed["closeResult"],
            json!({"closed":[],"stillRunning":[],"notFound":["ChatGPT","Discord"]})
        );
        let text = serde_json::to_string(&reply).unwrap();
        assert!(!text.contains("pid") && !text.contains("\"processId"));
        for command in ["close", "preflight", "authorize"] {
            request["command"] = json!(command);
            let reply = connection.handle_with_clock(
                &serde_json::to_vec(&request).unwrap(),
                |_, _| panic!("reused"),
                || (1000, now),
            );
            assert_eq!(reply.error.unwrap().code, "CHALLENGE_REUSED");
        }
    }

    #[test]
    fn untrusted_parent_refuses_before_grant_and_keeps_challenge() {
        let (ctx, key, payload) = preflight_fixture();
        let now = Instant::now();
        let mut connection = crate::Connection {
            auth: Ok(ctx),
            attest: crate::tests_support::untrusted(),
        };
        let request = serde_json::to_vec(&preflight_request(&key, &payload)).unwrap();
        let reply = connection.handle_with_clock(
            &request,
            |_, _| panic!("untrusted parent scanned"),
            || (1000, now),
        );
        assert_eq!(reply.error.as_ref().unwrap().code, "UNTRUSTED_PARENT");
        assert!(reply.findings.is_empty() && reply.signed_result.is_none());
        assert_eq!(
            reply.attestation.as_ref().unwrap().parent,
            crate::attestation::Parent::Untrusted
        );
        // Refusal happened before grant verification: the same grant still works once trusted.
        connection.attest = crate::tests_support::trusted();
        let reply = connection.handle_with_clock(
            &request,
            |_, _| (crate::probes::capabilities(), vec![]),
            || (1000, now),
        );
        assert_eq!(reply.error.as_ref().map(|e| e.code), None);
    }

    #[test]
    fn untrusted_parent_refuses_monitoring_authorize() {
        let (ctx, key, payload) = fixture();
        let mut connection = crate::Connection {
            auth: Ok(ctx),
            attest: crate::tests_support::untrusted(),
        };
        let request = json!({"protocolVersion":2,"requestId":"12345678-1234-4234-8234-123456789abc",
            "challenge":"correlation-only","command":"authorize",
            "authorization":sign(&key, &serde_json::to_vec(&payload).unwrap())});
        let reply = connection.handle_with_clock(
            &serde_json::to_vec(&request).unwrap(),
            |_, _| panic!("scanned"),
            || (1000, Instant::now()),
        );
        assert_eq!(reply.error.as_ref().unwrap().code, "UNTRUSTED_PARENT");
        assert_eq!(reply.auth_state.as_deref(), Some("unauthorized"));
    }

    #[test]
    fn preflight_result_is_signed_over_exact_bound_bytes() {
        let (ctx, key, payload) = preflight_fixture();
        let challenge = ctx.challenge.clone();
        let instance = ctx.instance_id.clone();
        let mut connection = crate::Connection {
            auth: Ok(ctx),
            attest: crate::tests_support::trusted(),
        };
        let request = serde_json::to_vec(&preflight_request(&key, &payload)).unwrap();
        let reply = connection.handle_with_clock(
            &request,
            |_, preflight| {
                // Preflight is the only command that reads autostart locations.
                assert!(preflight);
                let mut caps = crate::probes::capabilities();
                for cap in [&mut caps.processes, &mut caps.displays, &mut caps.overlays] {
                    cap.status = crate::probes::Status::Available;
                }
                (
                    caps,
                    crate::probes::group_applications(["Discord.exe", "Discord Helper"]),
                )
            },
            || (1000, Instant::now()),
        );
        assert!(reply.ok);
        let bytes = URL_SAFE_NO_PAD
            .decode(reply.signed_result.as_ref().unwrap())
            .unwrap();
        let signature = URL_SAFE_NO_PAD
            .decode(reply.result_signature.as_ref().unwrap())
            .unwrap();
        use sha2::Digest;
        assert_eq!(
            signature,
            sha2::Sha256::digest(&bytes).to_vec(),
            "test key signs exact bytes"
        );
        let signed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(signed["v"], 1);
        assert_eq!(signed["purpose"], "assessment-preflight");
        assert_eq!(
            signed["preflightId"],
            "12345678-1234-4234-8234-123456789abc"
        );
        assert_eq!(signed["challenge"], json!(challenge));
        assert_eq!(signed["agentInstanceId"], json!(instance));
        assert_eq!(signed["observedAt"], json!(reply.observed_at));
        assert_eq!(signed["capabilities"]["overlays"], "available");
        assert_eq!(
            signed["findings"],
            json!([{"id":"application:discord","category":"communication","count":2}])
        );
        assert_eq!(signed["attestation"]["parent"], "trusted");
        assert_eq!(signed["attestation"]["keyProtection"], "software");
    }

    #[test]
    fn probe_failure_outcome_is_inside_the_signature() {
        let (ctx, key, payload) = preflight_fixture();
        let mut connection = crate::Connection {
            auth: Ok(ctx),
            attest: crate::tests_support::trusted(),
        };
        let request = serde_json::to_vec(&preflight_request(&key, &payload)).unwrap();
        let reply = connection.handle_with_clock(
            &request,
            |_, _| {
                let mut caps = crate::probes::capabilities();
                caps.displays.status = crate::probes::Status::Error;
                (caps, vec![])
            },
            || (1000, Instant::now()),
        );
        assert_eq!(reply.error.as_ref().unwrap().code, "PROBE_FAILED");
        let signed: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(reply.signed_result.unwrap())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(signed["domain"], "kalvium.safeagent.result.v1");
        assert_eq!(signed["ok"], false);
        assert_eq!(signed["errorCode"], "PROBE_FAILED");
        assert_eq!(signed["authState"], "unauthorized");
        assert_eq!(signed["capabilities"]["displays"], "error");
    }

    #[test]
    fn signed_results_are_bound_to_their_own_connection() {
        let sign_once = || {
            let (ctx, key, payload) = preflight_fixture();
            let mut connection = crate::Connection {
                auth: Ok(ctx),
                attest: crate::tests_support::trusted(),
            };
            let request = serde_json::to_vec(&preflight_request(&key, &payload)).unwrap();
            let reply = connection.handle_with_clock(
                &request,
                |_, _| (crate::probes::capabilities(), vec![]),
                || (1000, Instant::now()),
            );
            let bytes = URL_SAFE_NO_PAD
                .decode(reply.signed_result.unwrap())
                .unwrap();
            serde_json::from_slice::<Value>(&bytes).unwrap()
        };
        let (a, b) = (sign_once(), sign_once());
        // Same preflight id, fresh connection: challenge and instance differ, so a captured
        // result from one connection cannot be presented for another.
        assert_eq!(a["preflightId"], b["preflightId"]);
        assert_ne!(a["challenge"], b["challenge"]);
        assert_ne!(a["agentInstanceId"], b["agentInstanceId"]);
    }

    #[test]
    fn monitoring_checks_are_signed_with_session_and_distinct_timestamps() {
        let (ctx, key, payload) = fixture();
        let mut connection = crate::Connection {
            auth: Ok(ctx),
            attest: crate::tests_support::trusted(),
        };
        let authorize = json!({"protocolVersion":2,"requestId":"12345678-1234-4234-8234-123456789abc",
            "challenge":"correlation-only","command":"authorize",
            "authorization":sign(&key, &serde_json::to_vec(&payload).unwrap())});
        let now = Instant::now();
        assert!(
            connection
                .handle_with_clock(
                    &serde_json::to_vec(&authorize).unwrap(),
                    |_, _| panic!("scanned"),
                    || (1000, now)
                )
                .ok
        );
        let check = serde_json::to_vec(&json!({"protocolVersion":2,
            "requestId":"12345678-1234-4234-8234-123456789abc",
            "challenge":"correlation-only","command":"check"}))
        .unwrap();
        let signed_at = |connection: &mut crate::Connection, wall: u64| {
            let reply = connection.handle_with_clock(
                &check,
                |_, preflight| {
                    // Checks never read autostart locations.
                    assert!(!preflight);
                    (crate::probes::capabilities(), vec![])
                },
                || (wall, now),
            );
            let bytes = URL_SAFE_NO_PAD
                .decode(reply.signed_result.unwrap())
                .unwrap();
            serde_json::from_slice::<Value>(&bytes).unwrap()
        };
        let (first, second) = (
            signed_at(&mut connection, 2000),
            signed_at(&mut connection, 3000),
        );
        assert_eq!(first["purpose"], "monitoring");
        assert_eq!(first["sessionId"], "12345678-1234-4234-8234-123456789abc");
        assert_eq!(first["authState"], "authorized");
        // Repeated checks share the challenge; observedAt orders them. Rejecting a re-presented
        // check is the server's job (monotonic observedAt per session) until per-check nonces.
        assert_eq!(first["challenge"], second["challenge"]);
        assert!(second["observedAt"].as_u64() > first["observedAt"].as_u64());
    }

    #[test]
    fn keyless_device_returns_unsigned_result_not_an_error() {
        let (ctx, key, payload) = preflight_fixture();
        let mut connection = crate::Connection {
            auth: Ok(ctx),
            attest: crate::tests_support::keyless(),
        };
        let request = serde_json::to_vec(&preflight_request(&key, &payload)).unwrap();
        let reply = connection.handle_with_clock(
            &request,
            |_, _| (crate::probes::capabilities(), vec![]),
            || (1000, Instant::now()),
        );
        assert!(reply.signed_result.is_none() && reply.result_signature.is_none());
        assert_eq!(
            reply.attestation.as_ref().unwrap().key_protection,
            crate::attestation::KeyProtection::Unavailable
        );
    }

    #[test]
    fn hello_reports_attestation_without_scanning() {
        let (ctx, _, _) = fixture();
        let mut connection = crate::Connection {
            auth: Ok(ctx),
            attest: crate::tests_support::untrusted(),
        };
        let request = serde_json::to_vec(&json!({"protocolVersion":2,
            "requestId":"12345678-1234-4234-8234-123456789abc",
            "challenge":"correlation-only","command":"hello"}))
        .unwrap();
        let reply = connection.handle_with_probe(&request, |_, _| panic!("hello scanned"));
        assert!(
            reply.ok,
            "hello stays metadata-only even with an untrusted parent"
        );
        let attestation = reply.attestation.unwrap();
        assert!(attestation.install_public_key.is_some());
        assert!(reply.signed_result.is_none());
    }

    #[test]
    fn preflight_is_one_shot_even_on_probe_failure_and_never_authorizes_monitoring() {
        for failed in [false, true] {
            let (ctx, key, payload) = preflight_fixture();
            let now = Instant::now();
            let mut connection = crate::Connection {
                auth: Ok(ctx),
                attest: crate::tests_support::trusted(),
            };
            let mut request = preflight_request(&key, &payload);
            let reply = connection.handle_with_clock(
                &serde_json::to_vec(&request).unwrap(),
                |_, _| {
                    let mut caps = crate::probes::capabilities();
                    if failed {
                        caps.displays.status = crate::probes::Status::Error;
                    }
                    (caps, crate::probes::group_applications(["Discord.exe"]))
                },
                || (1000, now),
            );
            assert_eq!(reply.ok, !failed);
            if failed {
                assert_eq!(reply.error.as_ref().unwrap().code, "PROBE_FAILED");
            }
            assert_eq!(reply.purpose, Some(PREFLIGHT_PURPOSE));
            assert_eq!(
                reply.preflight_id.as_deref(),
                payload["preflightId"].as_str()
            );
            assert_eq!(reply.assessment_slug.as_deref(), Some("assessment"));
            assert!(reply.session_id.is_none());
            assert_eq!(reply.auth_state.as_deref(), Some("unauthorized"));
            for command in ["preflight", "authorize", "check"] {
                request["command"] = json!(command);
                if command == "check" {
                    request.as_object_mut().unwrap().remove("authorization");
                }
                let reply = connection.handle_with_clock(
                    &serde_json::to_vec(&request).unwrap(),
                    |_, _| panic!("reused preflight scanned"),
                    || (1000, now),
                );
                assert_eq!(
                    reply.error.unwrap().code,
                    if command == "check" {
                        "UNAUTHORIZED"
                    } else {
                        "CHALLENGE_REUSED"
                    }
                );
            }
        }
    }

    #[test]
    fn preflight_rejects_malformed_scope_binding_time_and_missing_config() {
        for (field, value, code) in [
            ("v", json!(2), "INVALID_AUTHORIZATION"),
            ("purpose", json!("monitoring"), "INVALID_AUTHORIZATION"),
            ("audience", json!("other"), "INVALID_AUTHORIZATION"),
            (
                "preflightId",
                json!("12345678-1234-4234-8234-123456789ABC"),
                "INVALID_AUTHORIZATION",
            ),
            ("assessmentSlug", json!(" "), "INVALID_AUTHORIZATION"),
            (
                "assessmentSlug",
                json!("x".repeat(201)),
                "INVALID_AUTHORIZATION",
            ),
            ("sub", json!("student"), "INVALID_AUTHORIZATION"),
            (
                "sessionId",
                json!("12345678-1234-4234-8234-123456789abc"),
                "INVALID_AUTHORIZATION",
            ),
            ("agentInstanceId", json!("other"), "CHALLENGE_MISMATCH"),
            ("challenge", json!("other"), "CHALLENGE_MISMATCH"),
            (
                "capabilities",
                json!(["processes", "processes", "overlays"]),
                "UNSUPPORTED_CAPABILITY",
            ),
            // Beyond the allowed clock skew (1000 + CLOCK_SKEW_MS + 1).
            ("issuedAt", json!(31001), "AUTH_EXPIRED"),
            ("expiresAt", json!(1000), "AUTH_EXPIRED"),
            ("expiresAt", json!(61001), "AUTH_EXPIRED"),
        ] {
            let (mut ctx, key, mut payload) = preflight_fixture();
            payload[field] = value;
            assert_eq!(
                ctx.preflight(
                    &sign(&key, &serde_json::to_vec(&payload).unwrap()),
                    1000,
                    Instant::now()
                )
                .unwrap_err(),
                code,
                "{field}"
            );
            assert!(!ctx.consumed);
        }
        let (mut ctx, key, payload) = preflight_fixture();
        let auth = sign(&key, &serde_json::to_vec(&payload).unwrap());
        assert_eq!(
            ctx.preflight(&auth, 1000, ctx.challenge_deadline)
                .unwrap_err(),
            "CHALLENGE_EXPIRED"
        );
        ctx.keys = parse_keys("");
        assert_eq!(
            ctx.preflight(&auth, 1000, Instant::now()).unwrap_err(),
            "AUTH_CONFIG_INVALID"
        );
    }

    #[test]
    fn preflight_accepts_grant_issued_slightly_ahead_of_agent_clock() {
        // Server clock 16 ms ahead (measured on the Dev VM) and at the 30 s limit are both accepted.
        for issued_at in [1016u64, 1000 + CLOCK_SKEW_MS] {
            let (mut ctx, key, mut payload) = preflight_fixture();
            payload["issuedAt"] = json!(issued_at);
            payload["expiresAt"] = json!(issued_at + 60_000);
            let auth = sign(&key, &serde_json::to_vec(&payload).unwrap());
            let grant = ctx
                .preflight(&auth, 1000, Instant::now())
                .expect("skewed grant accepted");
            assert!(
                grant.current(1000, Instant::now()),
                "grant usable at agent wall clock"
            );
        }
    }

    #[test]
    fn preflight_cross_purpose_and_connection_isolation() {
        let (mut ctx, key, payload) = preflight_fixture();
        let auth = sign(&key, &serde_json::to_vec(&payload).unwrap());
        let now = Instant::now();
        assert_eq!(
            ctx.authorize(&auth, 1000, now),
            Err("INVALID_AUTHORIZATION")
        );
        let (mut other, _, _) = preflight_fixture();
        other.keys = ctx.keys.clone();
        assert_eq!(
            other.preflight(&auth, 1000, now).unwrap_err(),
            "CHALLENGE_MISMATCH"
        );
        let (_, _, mut monitoring) = fixture();
        monitoring["agentInstanceId"] = json!(ctx.instance_id);
        monitoring["challenge"] = json!(ctx.challenge);
        let monitoring = sign(&key, &serde_json::to_vec(&monitoring).unwrap());
        assert_eq!(
            ctx.preflight(&monitoring, 1000, now).unwrap_err(),
            "INVALID_AUTHORIZATION"
        );
        ctx.authorize(&monitoring, 1000, now).unwrap();
        assert_eq!(
            ctx.preflight(&auth, 1000, now).unwrap_err(),
            "CHALLENGE_REUSED"
        );
        assert!(ctx.authorized(1000, now).is_some());
    }

    #[test]
    fn preflight_expiry_during_probe_discards_and_consumes() {
        for expired in [0, 1, 2] {
            let (ctx, key, mut payload) = preflight_fixture();
            // Case 2 needs room to roll back further than the skew allowance before issuedAt.
            let issued: u64 = if expired == 2 { 100_000 } else { 1000 };
            payload["issuedAt"] = json!(issued);
            payload["expiresAt"] = json!(issued + 60_000);
            let now = Instant::now();
            let mut connection = crate::Connection {
                auth: Ok(ctx),
                attest: crate::tests_support::trusted(),
            };
            let bytes = serde_json::to_vec(&preflight_request(&key, &payload)).unwrap();
            let end = match expired {
                0 => (61000, now),
                1 => (1000, now + Duration::from_secs(60)),
                // Rollback beyond the allowed skew before issuedAt.
                _ => (issued - CLOCK_SKEW_MS - 1, now),
            };
            let mut times = [(issued, now), end].into_iter();
            let reply = connection.handle_with_clock(
                &bytes,
                |_, _| {
                    (
                        crate::probes::capabilities(),
                        crate::probes::group_applications(["Discord.exe"]),
                    )
                },
                || times.next().unwrap(),
            );
            assert_eq!(reply.error.unwrap().code, "AUTH_EXPIRED");
            assert!(reply.findings.is_empty());
            assert!(reply.preflight_id.is_some());
            assert!(reply.expires_at.is_none());
            assert_eq!(
                connection
                    .handle_with_clock(
                        &bytes,
                        |_, _| panic!("expired preflight rescanned"),
                        || (1000, now)
                    )
                    .error
                    .unwrap()
                    .code,
                "CHALLENGE_REUSED"
            );
        }
    }

    #[test]
    fn valid_signature_consumes_challenge_not_grant_and_replay_fails() {
        let (mut ctx, key, payload) = fixture();
        let auth = sign(&key, &serde_json::to_vec_pretty(&payload).unwrap());
        let now = Instant::now();
        ctx.authorize(&auth, 1000, now).unwrap();
        assert!(ctx.authorized(1001, now).is_some());
        assert_eq!(ctx.authorize(&auth, 1001, now), Err("CHALLENGE_REUSED"));
        assert!(ctx.authorized(1001, now).is_some());
        let (mut other, _, _) = fixture();
        other.keys = ctx.keys.clone();
        assert_eq!(other.authorize(&auth, 1001, now), Err("CHALLENGE_MISMATCH"));
    }

    #[test]
    fn signed_invalid_bindings_structure_scope_and_times_are_rejected() {
        for (field, value, code) in [
            ("v", json!(1), "INVALID_AUTHORIZATION"),
            ("audience", json!("other"), "INVALID_AUTHORIZATION"),
            ("sessionId", json!(""), "INVALID_AUTHORIZATION"),
            ("sessionId", json!("not-a-session"), "INVALID_AUTHORIZATION"),
            ("agentInstanceId", json!("other"), "CHALLENGE_MISMATCH"),
            ("challenge", json!("other"), "CHALLENGE_MISMATCH"),
            (
                "capabilities",
                json!(["processes"]),
                "UNSUPPORTED_CAPABILITY",
            ),
            (
                "capabilities",
                json!(["processes", "processes", "overlays"]),
                "UNSUPPORTED_CAPABILITY",
            ),
            (
                "capabilities",
                json!(["processes", "displays", "overlays", "unknown"]),
                "UNSUPPORTED_CAPABILITY",
            ),
            // Beyond the allowed clock skew (1000 + CLOCK_SKEW_MS + 1).
            ("issuedAt", json!(31001), "AUTH_EXPIRED"),
            ("expiresAt", json!(1000), "AUTH_EXPIRED"),
            ("expiresAt", json!(901001), "AUTH_EXPIRED"),
            ("expiresAt", json!(u64::MAX), "AUTH_EXPIRED"),
            ("extra", json!(true), "INVALID_AUTHORIZATION"),
        ] {
            let (mut ctx, key, mut payload) = fixture();
            payload[field] = value;
            let auth = sign(&key, &serde_json::to_vec(&payload).unwrap());
            assert_eq!(
                ctx.authorize(&auth, 1000, Instant::now()),
                Err(code),
                "{field}"
            );
            assert!(ctx.grant.is_none());
        }
        let (mut ctx, key, payload) = fixture();
        let bytes = serde_json::to_string(&payload)
            .unwrap()
            .replacen('{', "{\"v\":2,", 1);
        assert_eq!(
            ctx.authorize(&sign(&key, bytes.as_bytes()), 1000, Instant::now()),
            Err("INVALID_AUTHORIZATION")
        );
    }

    #[test]
    fn exact_bytes_detached_signature_and_key_id_are_verified() {
        let (mut ctx, key, payload) = fixture();
        let bytes = serde_json::to_vec(&payload).unwrap();
        for variant in 0..5 {
            let mut auth = sign(&key, &bytes);
            match variant {
                0 => {
                    auth.payload =
                        URL_SAFE_NO_PAD.encode(serde_json::to_vec_pretty(&payload).unwrap())
                }
                1 => auth.signature = auth.payload.clone(),
                2 => auth.key_id = "unknown".into(),
                3 => {
                    let (_, other_key, _) = fixture();
                    auth = sign(&other_key, &bytes);
                }
                _ => auth.payload = "!invalid".into(),
            }
            assert_eq!(
                ctx.authorize(&auth, 1000, Instant::now()),
                Err("INVALID_SIGNATURE")
            );
        }
    }

    #[test]
    fn rotation_ring_accepts_current_and_next_and_rejects_dropped_keys() {
        let keys: Vec<_> = (0..3u8)
            .map(|i| SigningKey::from_bytes(&[i + 7; 32]))
            .collect();
        let entry = |id: &str, key: &SigningKey| {
            format!(
                "{id}:{}",
                URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())
            )
        };
        let ring = format!("{},{}", entry("current", &keys[0]), entry("next", &keys[1]));
        for (id, key, expected) in [
            ("current", &keys[0], Ok(())),
            ("next", &keys[1], Ok(())),
            // Revoked = removed from the ring: an unknown key ID never authorizes a scan.
            ("revoked", &keys[2], Err("INVALID_SIGNATURE")),
            // A known ID with the wrong key also fails.
            ("current", &keys[1], Err("INVALID_SIGNATURE")),
        ] {
            let mut ctx = AuthContext::with_config(&ring).unwrap();
            let payload = json!({"v":2,"audience":AUDIENCE,"sessionId":"12345678-1234-4234-8234-123456789abc",
                "agentInstanceId":ctx.instance_id,"challenge":ctx.challenge,"capabilities":CAPABILITIES,
                "issuedAt":1000,"expiresAt":901000});
            let bytes = serde_json::to_vec(&payload).unwrap();
            let mut auth = sign(key, &bytes);
            auth.key_id = id.into();
            assert_eq!(ctx.authorize(&auth, 1000, Instant::now()), expected, "{id}");
            if expected.is_err() {
                assert!(ctx.authorized(1000, Instant::now()).is_none());
            }
        }
    }

    #[test]
    fn missing_malformed_duplicate_and_weak_key_config_fail_closed() {
        let (ctx, key, payload) = fixture();
        let good = format!(
            "test:{}",
            URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())
        );
        for config in [
            "".to_owned(),
            "bad".into(),
            "test:bad".into(),
            format!("{good},broken"),
            format!("{good},{good}"),
            format!("weak:{}", URL_SAFE_NO_PAD.encode([0u8; 32])),
        ] {
            assert!(parse_keys(&config).is_err());
        }
        let mut missing = ctx;
        missing.keys = parse_keys("");
        assert_eq!(
            missing.authorize(
                &sign(&key, &serde_json::to_vec(&payload).unwrap()),
                1000,
                Instant::now()
            ),
            Err("AUTH_CONFIG_INVALID")
        );
    }

    #[test]
    fn rollback_beyond_skew_before_issued_at_denies_authorized_checks() {
        let issued = 100_000;
        let (mut ctx, key, mut payload) = fixture();
        payload["issuedAt"] = json!(issued);
        payload["expiresAt"] = json!(issued + 60_000);
        let auth = sign(&key, &serde_json::to_vec(&payload).unwrap());
        let now = Instant::now();
        ctx.authorize(&auth, issued, now).unwrap();
        assert!(ctx.authorized(issued - CLOCK_SKEW_MS, now).is_some());
        assert!(ctx.authorized(issued - CLOCK_SKEW_MS - 1, now).is_none());
    }

    #[test]
    fn wall_and_monotonic_expiry_and_short_challenge_lifetime() {
        let (mut ctx, key, payload) = fixture();
        let auth = sign(&key, &serde_json::to_vec(&payload).unwrap());
        assert_eq!(
            ctx.authorize(&auth, 1000, ctx.challenge_deadline),
            Err("CHALLENGE_EXPIRED")
        );
        let now = Instant::now();
        ctx.authorize(&auth, 2000, now).unwrap();
        assert!(ctx.authorized(2001, now).is_some());
        assert!(ctx.authorized(901000, now).is_none());
        // Rollback to issuedAt (fixture 1000) stays within the skew allowance.
        assert!(ctx.authorized(999, now).is_some());
        assert!(ctx
            .authorized(2000, now + Duration::from_millis(899000))
            .is_none());
    }

    #[test]
    fn hello_reports_only_non_sensitive_config_readiness() {
        for config in ["", "malformed"] {
            let mut connection = crate::Connection {
                auth: Ok(AuthContext::with_config(config).unwrap()),
                attest: crate::tests_support::trusted(),
            };
            let request = serde_json::to_vec(&json!({"protocolVersion":2,
                "requestId":"12345678-1234-4234-8234-123456789abc",
                "challenge":"correlation-only","command":"hello"}))
            .unwrap();
            let reply = connection.handle_with_probe(&request, |_, _| panic!("hello scanned"));
            assert!(reply.ok);
            assert_eq!(reply.auth_readiness, Some("AUTH_CONFIG_INVALID"));
            assert!(reply.findings.is_empty());
            assert_eq!(reply.auth_state.as_deref(), Some("unauthorized"));
        }
        assert_eq!(fixture().0.readiness(), "ready");
    }

    #[test]
    fn expiry_during_probe_discards_findings_and_expired_grants_never_scan() {
        for monotonic in [false, true] {
            let (mut ctx, key, payload) = fixture();
            let now = Instant::now();
            ctx.authorize(
                &sign(&key, &serde_json::to_vec(&payload).unwrap()),
                1000,
                now,
            )
            .unwrap();
            let mut connection = crate::Connection {
                auth: Ok(ctx),
                attest: crate::tests_support::trusted(),
            };
            let request = serde_json::to_vec(&json!({"protocolVersion":2,
                "requestId":"12345678-1234-4234-8234-123456789abc",
                "challenge":"correlation-only","command":"check"}))
            .unwrap();
            let expired = if monotonic {
                (1001, now + Duration::from_millis(900000))
            } else {
                (901000, now)
            };
            let mut times = [(1000, now), expired].into_iter();
            let reply = connection.handle_with_clock(
                &request,
                |_, _| {
                    let findings = crate::probes::group_applications(["Discord.exe"]);
                    assert!(!findings.is_empty());
                    (crate::probes::capabilities(), findings)
                },
                || times.next().unwrap(),
            );
            assert_eq!(reply.error.unwrap().code, "AUTH_EXPIRED");
            assert!(reply.findings.is_empty());
            assert_eq!(reply.auth_state.as_deref(), Some("unauthorized"));
            assert!(reply.session_id.is_none());
            assert!(reply.expires_at.is_none());
            let reply = connection.handle_with_clock(
                &request,
                |_, _| panic!("expired grant scanned"),
                || expired,
            );
            assert_eq!(reply.error.unwrap().code, "UNAUTHORIZED");
        }
    }

    #[test]
    fn expiry_at_check_response_assembly_discards_observations() {
        for monotonic in [false, true] {
            let (mut ctx, key, payload) = fixture();
            let now = Instant::now();
            ctx.authorize(
                &sign(&key, &serde_json::to_vec(&payload).unwrap()),
                1000,
                now,
            )
            .unwrap();
            let mut connection = crate::Connection {
                auth: Ok(ctx),
                attest: crate::tests_support::trusted(),
            };
            let request = serde_json::to_vec(&json!({"protocolVersion":2,
                "requestId":"12345678-1234-4234-8234-123456789abc",
                "challenge":"correlation-only","command":"check"}))
            .unwrap();
            let expired = if monotonic {
                (1001, now + Duration::from_millis(900000))
            } else {
                (901000, now)
            };
            let mut times = [(1000, now), (1001, now), expired].into_iter();
            let reply = connection.handle_with_clock(
                &request,
                |_, _| {
                    let mut capabilities = crate::probes::capabilities();
                    capabilities.processes.status = crate::probes::Status::Available;
                    capabilities.displays.status = crate::probes::Status::Available;
                    capabilities.overlays.status = crate::probes::Status::Available;
                    let findings = crate::probes::group_applications(["Discord.exe"]);
                    assert!(!findings.is_empty());
                    (capabilities, findings)
                },
                || times.next().unwrap(),
            );
            assert!(times.next().is_none());
            assert!(!reply.ok);
            assert_eq!(reply.error.as_ref().unwrap().code, "AUTH_EXPIRED");
            assert!(reply.findings.is_empty());
            assert_eq!(
                serde_json::to_value(&reply.capabilities).unwrap(),
                serde_json::to_value(crate::probes::capabilities()).unwrap()
            );
            assert_eq!(reply.auth_state.as_deref(), Some("unauthorized"));
            assert_eq!(reply.authorized_capabilities, Some(vec![]));
            assert!(reply.session_id.is_none());
            assert!(reply.expires_at.is_none());
        }
    }

    #[test]
    fn authorized_connections_are_isolated_and_reconnect_requires_fresh_grant() {
        let (mut ctx, key, payload) = fixture();
        let config = format!(
            "test:{}",
            URL_SAFE_NO_PAD.encode(key.verifying_key().as_bytes())
        );
        let now = Instant::now();
        let auth = sign(&key, &serde_json::to_vec(&payload).unwrap());
        ctx.authorize(&auth, 1000, now).unwrap();
        let mut first = crate::Connection {
            auth: Ok(ctx),
            attest: crate::tests_support::trusted(),
        };
        let request = serde_json::to_vec(&json!({"protocolVersion":2,
            "requestId":"12345678-1234-4234-8234-123456789abc",
            "challenge":"correlation-only","command":"check"}))
        .unwrap();
        for _ in 0..2 {
            let mut other = crate::Connection {
                auth: Ok(AuthContext::with_config(&config).unwrap()),
                attest: crate::tests_support::trusted(),
            };
            assert_eq!(
                other
                    .handle_with_clock(
                        &request,
                        |_, _| panic!("isolated connection scanned"),
                        || (1000, now)
                    )
                    .error
                    .unwrap()
                    .code,
                "UNAUTHORIZED"
            );
            assert_eq!(
                other.auth.as_mut().unwrap().authorize(&auth, 1000, now),
                Err("CHALLENGE_MISMATCH")
            );
            assert!(
                first
                    .handle_with_clock(
                        &request,
                        |_, _| (crate::probes::capabilities(), vec![]),
                        || (1000, now)
                    )
                    .ok
            );
        }
        drop(first);
        let mut reconnected = AuthContext::with_config(&config).unwrap();
        assert_eq!(
            reconnected.authorize(&auth, 1000, now),
            Err("CHALLENGE_MISMATCH")
        );
        let mut fresh = payload;
        fresh["agentInstanceId"] = json!(reconnected.instance_id);
        fresh["challenge"] = json!(reconnected.challenge);
        reconnected
            .authorize(&sign(&key, &serde_json::to_vec(&fresh).unwrap()), 1000, now)
            .unwrap();
        assert!(reconnected.authorized(1000, now).is_some());
    }

    #[test]
    fn hello_does_not_refresh_challenge_or_grant_and_preflight_v3_is_rejected() {
        let (ctx, key, mut payload) = fixture();
        let deadline = ctx.challenge_deadline;
        let mut connection = crate::Connection {
            auth: Ok(ctx),
            attest: crate::tests_support::trusted(),
        };
        let request = serde_json::to_vec(&json!({"protocolVersion":2,
            "requestId":"12345678-1234-4234-8234-123456789abc",
            "challenge":"correlation-only","command":"hello"}))
        .unwrap();
        let now = Instant::now();
        for _ in 0..2 {
            let reply = connection.handle_with_clock(
                &request,
                |_, _| panic!("hello scanned"),
                || (1000, now),
            );
            assert_eq!(
                reply.agent_instance_id.as_deref(),
                payload["agentInstanceId"].as_str()
            );
            assert_eq!(
                reply.auth_challenge.as_deref(),
                payload["challenge"].as_str()
            );
            assert_eq!(
                connection.auth.as_ref().unwrap().challenge_deadline,
                deadline
            );
        }
        payload["v"] = json!(3);
        payload.as_object_mut().unwrap().remove("sessionId");
        payload["purpose"] = json!("assessment-preflight");
        payload["preflightId"] = json!("12345678-1234-4234-8234-123456789abc");
        payload["assessmentSlug"] = json!("test-assessment");
        payload["sub"] = json!("test-student");
        let ctx = connection.auth.as_mut().unwrap();
        assert_eq!(
            ctx.authorize(
                &sign(&key, &serde_json::to_vec(&payload).unwrap()),
                1000,
                now
            ),
            Err("INVALID_AUTHORIZATION")
        );
        assert!(ctx.grant.is_none());
        assert!(!ctx.consumed);
        let (_, _, mut valid) = fixture();
        valid["agentInstanceId"] = json!(ctx.instance_id);
        valid["challenge"] = json!(ctx.challenge);
        ctx.authorize(&sign(&key, &serde_json::to_vec(&valid).unwrap()), 1000, now)
            .unwrap();
        let grant_deadline = ctx.grant.as_ref().unwrap().1;
        let reply = connection.handle_with_clock(
            &request,
            |_, _| panic!("authorized hello scanned"),
            || (1001, now),
        );
        assert_eq!(reply.auth_state.as_deref(), Some("authorized"));
        assert!(reply.findings.is_empty());
        let ctx = connection.auth.as_ref().unwrap();
        assert!(ctx.consumed);
        assert_eq!(ctx.grant.as_ref().unwrap().1, grant_deadline);
        assert!(ctx.authorized(901000, now).is_none());
    }

    #[test]
    fn connection_gate_calls_no_probe_before_auth_and_allows_valid_grant() {
        let (ctx, key, mut payload) = fixture();
        payload["issuedAt"] = json!(crate::timestamp());
        payload["expiresAt"] = json!(crate::timestamp() + 60000);
        let mut connection = crate::Connection {
            auth: Ok(ctx),
            attest: crate::tests_support::trusted(),
        };
        let mut request = json!({"protocolVersion":2,"requestId":"12345678-1234-4234-8234-123456789abc","challenge":"correlation-only","command":"check"});
        let reply = connection.handle_with_probe(&serde_json::to_vec(&request).unwrap(), |_, _| {
            panic!("unauthorized probe")
        });
        assert_eq!(reply.error.unwrap().code, "UNAUTHORIZED");
        request["command"] = json!("authorize");
        request["authorization"] =
            serde_json::to_value(sign(&key, &serde_json::to_vec(&payload).unwrap())).unwrap();
        assert!(
            connection
                .handle_request(&serde_json::to_vec(&request).unwrap())
                .ok
        );
        request["command"] = json!("check");
        request.as_object_mut().unwrap().remove("authorization");
        let reply = connection.handle_with_probe(&serde_json::to_vec(&request).unwrap(), |_, _| {
            (crate::probes::capabilities(), vec![])
        });
        assert!(reply.ok);
        assert_eq!(reply.auth_state.as_deref(), Some("authorized"));
        assert_eq!(reply.session_id.as_deref(), payload["sessionId"].as_str());
        assert!(!crate::check().ok);
    }

    fn policy_payload() -> Value {
        json!({"v":1,"purpose":POLICY_PURPOSE,"audience":AUDIENCE,"policyVersion":"2026-12-21.1",
            "issuedAt":1000,"expiresAt":901000,
            "blockedApps":[{"id":"cluely","category":"ai-assistant","label":"Cluely","names":["cluely"]}]})
    }

    #[test]
    fn signed_policy_is_accepted_and_carries_its_version() {
        let (ctx, key, _) = fixture();
        let policy = ctx
            .policy(
                &sign(&key, &serde_json::to_vec(&policy_payload()).unwrap()),
                2000,
            )
            .unwrap();
        assert_eq!(policy.policy_version, "2026-12-21.1");
        assert_eq!(policy.blocked_apps[0].label, "Cluely");
    }

    #[test]
    fn policy_rejects_tampering_bad_shape_unsafe_categories_and_expiry() {
        let (ctx, key, _) = fixture();
        let other = SigningKey::from_bytes(&[7u8; 32]);
        let bytes = serde_json::to_vec(&policy_payload()).unwrap();
        assert_eq!(
            ctx.policy(&sign(&other, &bytes), 2000).unwrap_err(),
            "INVALID_SIGNATURE"
        );
        let mut tampered = sign(&key, &bytes);
        tampered.payload = URL_SAFE_NO_PAD.encode(br#"{"v":1}"#);
        assert_eq!(
            ctx.policy(&tampered, 2000).unwrap_err(),
            "INVALID_SIGNATURE"
        );
        let check = |mutate: &dyn Fn(&mut Value)| {
            let mut payload = policy_payload();
            mutate(&mut payload);
            ctx.policy(&sign(&key, &serde_json::to_vec(&payload).unwrap()), 2000)
                .unwrap_err()
        };
        // A policy can only add blockable apps; it cannot reuse other purposes or grant scope.
        assert_eq!(
            check(&|p| p["purpose"] = json!(PREFLIGHT_PURPOSE)),
            "INVALID_POLICY"
        );
        assert_eq!(
            check(&|p| p["blockedApps"][0]["category"] = json!("overlay")),
            "INVALID_POLICY"
        );
        assert_eq!(
            check(&|p| p["blockedApps"][0]["names"] = json!([])),
            "INVALID_POLICY"
        );
        assert_eq!(check(&|p| p["allow"] = json!(true)), "INVALID_POLICY");
        assert_eq!(check(&|p| p["expiresAt"] = json!(1500)), "POLICY_EXPIRED");
    }

    #[test]
    fn hello_advertises_policy_and_policy_is_rejected_on_other_commands() {
        let (ctx, key, _) = fixture();
        let mut connection = crate::Connection {
            auth: Ok(ctx),
            attest: crate::tests_support::trusted(),
        };
        let challenge = "c".repeat(32);
        let hello = json!({"protocolVersion":2,"requestId":"12345678-1234-4234-8234-123456789abc",
            "command":"hello","challenge":challenge});
        let reply = connection.handle_with_clock(
            &serde_json::to_vec(&hello).unwrap(),
            |_, _| panic!("hello scanned"),
            || (2000, Instant::now()),
        );
        assert!(reply.policy_support.is_some());
        let policy = sign(&key, &serde_json::to_vec(&policy_payload()).unwrap());
        let mut close = hello.clone();
        close["command"] = json!("close");
        close["policy"] = serde_json::to_value(&policy).unwrap();
        let reply = connection.handle_with_clock(
            &serde_json::to_vec(&close).unwrap(),
            |_, _| panic!("close scanned"),
            || (2000, Instant::now()),
        );
        assert_eq!(reply.error.unwrap().code, "INVALID_REQUEST");
    }
}
