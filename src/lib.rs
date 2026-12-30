pub mod attestation;
pub mod auth;
pub mod autostart;
pub mod close;
#[cfg(target_os = "linux")]
mod device_key_linux;
#[cfg(target_os = "macos")]
mod device_key_macos;
#[cfg(target_os = "windows")]
mod device_key_windows;
pub mod environment;
#[cfg(any(target_os = "linux", test))]
mod linux_background;
pub mod macos_apps;
#[cfg(any(target_os = "macos", test))]
mod macos_background;
pub mod overlays;
pub mod probes;
pub mod remote;
pub mod signing;
#[cfg(any(windows, test))]
mod windows_background;

use attestation::Parent;
use auth::{AuthContext, Authorization};
use probes::{Capabilities, Finding, Status};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, Read, Write};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const MAX_REQUEST_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024;
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Request {
    protocol_version: u32,
    request_id: String,
    command: String,
    challenge: String,
    #[serde(default)]
    authorization: Option<Authorization>,
    /// Optional server-signed extra blocklist; sent only after `hello` advertised policySupport.
    #[serde(default)]
    policy: Option<Authorization>,
}

#[derive(Debug, Serialize)]
pub struct ProtocolError {
    pub code: &'static str,
    pub message: &'static str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreflightSupport {
    pub contract_version: u32,
    pub grant_version: u32,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    pub protocol_version: u32,
    pub request_id: Option<String>,
    pub challenge: Option<String>,
    pub agent_instance_id: Option<String>,
    pub auth_challenge: Option<String>,
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preflight_support: Option<PreflightSupport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_support: Option<PreflightSupport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_support: Option<PreflightSupport>,
    /// Version of the signed policy applied to this observation, so it can be audited.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preflight_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assessment_slug: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub close_result: Option<close::CloseResult>,
    pub ok: bool,
    pub agent_version: &'static str,
    pub auth_state: Option<String>,
    pub auth_readiness: Option<&'static str>,
    pub authorized_capabilities: Option<Vec<String>>,
    pub expires_at: Option<u64>,
    pub capabilities: Capabilities,
    /// Linux desktop session (x11/wayland/unknown) for scans; omitted elsewhere. Not signed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_type: Option<probes::LinuxSession>,
    pub findings: Vec<Finding>,
    pub observed_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ProtocolError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<attestation::Attestation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_result: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_signature: Option<String>,
}

fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn base_reply() -> Reply {
    Reply {
        protocol_version: 2,
        request_id: None,
        challenge: None,
        agent_instance_id: None,
        auth_challenge: None,
        session_id: None,
        preflight_support: None,
        close_support: None,
        policy_support: None,
        policy_version: None,
        purpose: None,
        preflight_id: None,
        assessment_slug: None,
        close_result: None,
        ok: true,
        agent_version: VERSION,
        auth_state: Some("unauthorized".to_owned()),
        auth_readiness: None,
        authorized_capabilities: Some(Vec::new()),
        expires_at: None,
        capabilities: probes::capabilities(),
        session_type: None,
        findings: Vec::new(),
        observed_at: timestamp(),
        error: None,
        attestation: None,
        signed_result: None,
        result_signature: None,
    }
}

fn fail(mut reply: Reply, code: &'static str, message: &'static str) -> Reply {
    reply.ok = false;
    reply.error = Some(ProtocolError { code, message });
    reply
}

pub fn valid_request_id(id: &str) -> bool {
    id.len() == 36
        && uuid::Uuid::parse_str(id).is_ok_and(|uuid| uuid.hyphenated().to_string() == id)
}

pub fn valid_challenge(challenge: &str) -> bool {
    (16..=128).contains(&challenge.len())
        && challenge.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// Diagnostic metadata only; this entry point never performs observations.
pub fn check() -> Reply {
    fail(
        base_reply(),
        "UNAUTHORIZED",
        "Observations require an authorized native messaging connection.",
    )
}

pub struct Connection {
    auth: Result<AuthContext, &'static str>,
    attest: Attest,
}

/// Per-connection attestation: built lazily on first use so `hello`-only connections stay cheap.
pub struct Attest {
    key: Option<Box<dyn attestation::DeviceKey>>,
    meta: Option<attestation::Attestation>,
    open_key: fn() -> Box<dyn attestation::DeviceKey>,
    parent: fn() -> attestation::Parent,
}

impl Attest {
    /// Test seam: injected key and parent verdict, no OS key store or process lookups.
    #[cfg(test)]
    pub(crate) fn fixed(
        open_key: fn() -> Box<dyn attestation::DeviceKey>,
        parent: fn() -> attestation::Parent,
    ) -> Self {
        Self {
            key: None,
            meta: None,
            open_key,
            parent,
        }
    }

    pub fn system() -> Self {
        Self {
            key: None,
            meta: None,
            open_key: attestation::open_device_key,
            parent: parent_verdict,
        }
    }

    /// Parent identity is evaluated once per connection, then cached. A native-messaging
    /// connection is one process launched by its parent; the parent cannot change underneath it.
    fn ensure(&mut self) -> &attestation::Attestation {
        let (open_key, parent, key_slot) = (self.open_key, self.parent, &mut self.key);
        self.meta.get_or_insert_with(|| {
            let key = open_key();
            let exe = std::env::current_exe().ok();
            let meta = attestation::Attestation {
                key_protection: key.protection(),
                install_public_key: key.public_key_spki().map(|spki| {
                    base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, spki)
                }),
                self_hash: exe.as_deref().and_then(attestation::file_sha256),
                self_signer: exe.as_ref().and_then(|_| self_signer()),
                parent: parent(),
            };
            *key_slot = Some(key);
            meta
        })
    }

    fn parent_trusted(&mut self) -> bool {
        self.ensure().parent == Parent::Trusted
    }
}

fn self_signer() -> Option<String> {
    let mut identifier = signing::Identifier::default();
    match identifier.identify(std::process::id())?.signature.clone() {
        signing::Signature::Signed(signer) => Some(signer),
        _ => None,
    }
}

/// Parent then grandparent, identified with the same signer code used for findings.
fn parent_verdict() -> attestation::Parent {
    if attestation::any_parent_allowed() {
        return attestation::Parent::Trusted;
    }
    #[cfg(target_os = "linux")]
    {
        linux_parent_verdict()
    }
    #[cfg(not(target_os = "linux"))]
    chain_parent_verdict()
}

#[cfg(not(target_os = "linux"))]
fn chain_parent_verdict() -> attestation::Parent {
    let mut identifier = signing::Identifier::default();
    let mut chain = Vec::new();
    let mut pid = std::process::id();
    for _ in 0..2 {
        let Some((parent, image)) = parent_of(pid) else {
            break;
        };
        let identity = identifier.identify(parent).map(|e| (*e).clone());
        chain.push((image, identity));
        pid = parent;
    }
    let verdict = attestation::classify_parent(&chain);
    // macOS findings use structure-only signature checks for speed; a trust decision re-checks
    // the parent's executable hash and Team ID requirement.
    #[cfg(target_os = "macos")]
    if verdict == attestation::Parent::Trusted
        && !chain
            .first()
            .is_some_and(|(image, _)| signing::satisfies_team(image, attestation::GOOGLE_TEAM_ID))
    {
        return attestation::Parent::Untrusted;
    }
    verdict
}

#[cfg(target_os = "linux")]
fn linux_parent_verdict() -> attestation::Parent {
    use std::os::unix::fs::MetadataExt;
    let ppid = unsafe { libc::getppid() } as u32;
    let exe = std::fs::read_link(format!("/proc/{ppid}/exe"))
        .ok()
        .and_then(|p| p.into_os_string().into_string().ok());
    // The parent may have exited (and its PID been reused) while the link was read.
    if unsafe { libc::getppid() } as u32 != ppid {
        return attestation::Parent::Untrusted;
    }
    attestation::linux_parent(ppid, exe.as_deref(), |path| {
        std::fs::symlink_metadata(path)
            .ok()
            .map(|m| attestation::Owner {
                uid: m.uid(),
                mode: m.mode(),
            })
    })
}

#[cfg(not(target_os = "linux"))]
fn parent_of(pid: u32) -> Option<(u32, String)> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::Always),
    );
    let parent = system.process(Pid::from_u32(pid))?.parent()?;
    let image = system
        .process(parent)?
        .exe()?
        .to_string_lossy()
        .into_owned();
    Some((parent.as_u32(), image))
}

impl Default for Connection {
    fn default() -> Self {
        Self {
            auth: AuthContext::new(),
            attest: Attest::system(),
        }
    }
}

impl Connection {
    pub fn handle_request(&mut self, bytes: &[u8]) -> Reply {
        self.handle_with_probe(bytes, |blocked, preflight| {
            if preflight {
                probes::scan_preflight(blocked)
            } else {
                probes::scan(blocked)
            }
        })
    }

    fn handle_with_probe(
        &mut self,
        bytes: &[u8],
        // `true` for preflight, the only reply that keeps PIDs and autostart sources.
        scan: impl FnOnce(&[auth::BlockedApp], bool) -> (Capabilities, Vec<Finding>),
    ) -> Reply {
        self.handle_with_clock(bytes, scan, || (timestamp(), Instant::now()))
    }

    fn handle_with_clock(
        &mut self,
        bytes: &[u8],
        // `true` for preflight, the only reply that keeps PIDs and autostart sources.
        scan: impl FnOnce(&[auth::BlockedApp], bool) -> (Capabilities, Vec<Finding>),
        mut clock: impl FnMut() -> (u64, Instant),
    ) -> Reply {
        let mut reply = base_reply();
        if bytes.len() > MAX_REQUEST_BYTES {
            return fail(reply, "FRAME_TOO_LARGE", "Request exceeds 65536 bytes.");
        }
        let value: Value = match serde_json::from_slice(bytes) {
            Ok(value) => value,
            Err(_) => return fail(reply, "INVALID_JSON", "Request must be valid UTF-8 JSON."),
        };
        reply.request_id = value
            .get("requestId")
            .and_then(Value::as_str)
            .filter(|id| valid_request_id(id))
            .map(str::to_owned);
        reply.challenge = value
            .get("challenge")
            .and_then(Value::as_str)
            .filter(|c| valid_challenge(c))
            .map(str::to_owned);
        let request: Request = match serde_json::from_slice(bytes) {
            Ok(request) => request,
            Err(_) => return fail(reply, "INVALID_REQUEST", "Invalid request fields or types."),
        };
        if request.protocol_version != 2 {
            return fail(
                reply,
                "UNSUPPORTED_VERSION",
                "Only protocol version 2 is supported.",
            );
        }
        if !valid_request_id(&request.request_id)
            || !valid_challenge(&request.challenge)
            || (!matches!(
                request.command.as_str(),
                "authorize" | "preflight" | "close"
            ) && request.authorization.is_some())
            || (!matches!(request.command.as_str(), "preflight" | "check" | "close")
                && request.policy.is_some())
        {
            return fail(
                reply,
                "INVALID_REQUEST",
                "Invalid correlation or authorization fields.",
            );
        }
        let ctx = match &mut self.auth {
            Ok(ctx) => ctx,
            Err(code) => return fail(reply, code, "Secure randomness unavailable; reconnect."),
        };
        // A bad policy fails the request rather than silently scanning without it.
        let policy = match &request.policy {
            None => None,
            Some(auth) => match ctx.policy(auth, clock().0) {
                Ok(policy) => Some(policy),
                Err(code) => return fail(reply, code, "The signed policy was rejected."),
            },
        };
        reply.policy_version = policy.as_ref().map(|p| p.policy_version.clone());
        let blocked = policy.map(|p| p.blocked_apps).unwrap_or_default();
        match request.command.as_str() {
            "hello" => {
                reply.policy_support = Some(PreflightSupport {
                    contract_version: 1,
                    grant_version: 1,
                });
                reply.preflight_support = Some(PreflightSupport {
                    contract_version: 1,
                    grant_version: 3,
                });
                reply.close_support = Some(PreflightSupport {
                    contract_version: 1,
                    grant_version: 3,
                });
                reply.auth_readiness = Some(ctx.readiness());
                reply.agent_instance_id = Some(ctx.instance_id.clone());
                reply.auth_challenge = Some(ctx.challenge.clone());
                reply.attestation = Some(self.attest.ensure().clone());
            }
            "authorize" => {
                let Some(auth) = request.authorization else {
                    return fail(
                        reply,
                        "INVALID_REQUEST",
                        "Detached authorization is required.",
                    );
                };
                if !self.attest.parent_trusted() {
                    reply.attestation = self.attest.meta.clone();
                    return fail(
                        reply,
                        "UNTRUSTED_PARENT",
                        "SafeAgent must be launched by Google Chrome.",
                    );
                }
                let (wall, now) = clock();
                if let Err(code) = ctx.authorize(&auth, wall, now) {
                    return fail(reply, code, "Authorization rejected; reconnect for a fresh challenge if expired or consumed.");
                }
            }
            "preflight" => {
                let Some(auth) = request.authorization else {
                    return fail(
                        reply,
                        "INVALID_REQUEST",
                        "Detached authorization is required.",
                    );
                };
                // Refused before the grant is verified, so the challenge stays unconsumed.
                if !self.attest.parent_trusted() {
                    reply.attestation = self.attest.meta.clone();
                    return fail(
                        reply,
                        "UNTRUSTED_PARENT",
                        "SafeAgent must be launched by Google Chrome.",
                    );
                }
                let (wall, now) = clock();
                let grant = match ctx.preflight(&auth, wall, now) {
                    Ok(grant) => grant,
                    Err(code) => return fail(reply, code, "Preflight rejected; reconnect for a fresh challenge if expired or consumed."),
                };
                reply.purpose = Some(auth::PREFLIGHT_PURPOSE);
                reply.preflight_id = Some(grant.payload.preflight_id.clone());
                reply.assessment_slug = Some(grant.payload.assessment_slug.clone());
                (reply.capabilities, reply.findings) = scan(&blocked, true);
                reply.session_type = probes::session_type();
                let (wall, now) = clock();
                reply.observed_at = wall;
                if !grant.current(wall, now) {
                    reply.capabilities = probes::capabilities();
                    reply.findings.clear();
                    return fail(
                        reply,
                        "AUTH_EXPIRED",
                        "Preflight expired during observation.",
                    );
                }
                reply.authorized_capabilities = Some(grant.payload.capabilities);
                reply.expires_at = Some(grant.payload.expires_at);
            }
            "close" => {
                let Some(auth) = request.authorization else {
                    return fail(
                        reply,
                        "INVALID_REQUEST",
                        "Detached authorization is required.",
                    );
                };
                if !self.attest.parent_trusted() {
                    reply.attestation = self.attest.meta.clone();
                    return fail(
                        reply,
                        "UNTRUSTED_PARENT",
                        "SafeAgent must be launched by Google Chrome.",
                    );
                }
                let (wall, now) = clock();
                let grant = match ctx.close(&auth, wall, now) {
                    Ok(grant) => grant,
                    Err(code) => return fail(
                        reply,
                        code,
                        "Close rejected; reconnect for a fresh challenge if expired or consumed.",
                    ),
                };
                reply.purpose = Some(auth::CLOSE_PURPOSE);
                reply.preflight_id = Some(grant.preflight_id);
                reply.assessment_slug = Some(grant.assessment_slug);
                reply.close_result = Some(close_apps(&grant.labels, &blocked));
                reply.observed_at = clock().0;
            }
            "check" => {
                let (wall, now) = clock();
                if ctx.authorized(wall, now).is_none() {
                    return fail(
                        reply,
                        "UNAUTHORIZED",
                        "A current authorization is required.",
                    );
                }
                if !self.attest.parent_trusted() {
                    reply.attestation = self.attest.meta.clone();
                    return fail(
                        reply,
                        "UNTRUSTED_PARENT",
                        "SafeAgent must be launched by Google Chrome.",
                    );
                }
                (reply.capabilities, reply.findings) = scan(&blocked, false);
                reply.session_type = probes::session_type();
                let (wall, now) = clock();
                reply.observed_at = wall;
                // Do not release observations if the grant expired during a probe.
                if ctx.authorized(wall, now).is_none() {
                    reply.capabilities = probes::capabilities();
                    reply.findings.clear();
                    return fail(
                        reply,
                        "AUTH_EXPIRED",
                        "Authorization expired during observation.",
                    );
                }
            }
            _ => {
                return fail(
                    reply,
                    "UNKNOWN_COMMAND",
                    "Supported commands are hello, authorize, check, preflight, close.",
                )
            }
        }
        let (wall, now) = clock();
        if let Some(grant) = ctx.authorized(wall, now) {
            reply.auth_state = Some("authorized".to_owned());
            reply.authorized_capabilities = Some(grant.capabilities.clone());
            reply.expires_at = Some(grant.expires_at);
            reply.session_id = Some(grant.session_id.clone());
        } else if request.command == "check" {
            reply.capabilities = probes::capabilities();
            reply.findings.clear();
            return fail(
                reply,
                "AUTH_EXPIRED",
                "Authorization expired during observation.",
            );
        }
        let observed = matches!(request.command.as_str(), "preflight" | "check" | "close");
        if request.command != "preflight" {
            for finding in &mut reply.findings {
                finding.display_names.clear();
                finding.processes.clear();
            }
        }
        let (challenge, instance) = (ctx.challenge.clone(), ctx.instance_id.clone());
        if [
            &reply.capabilities.processes,
            &reply.capabilities.displays,
            &reply.capabilities.overlays,
        ]
        .iter()
        .any(|c| c.status == Status::Error)
        {
            reply = fail(
                reply,
                "PROBE_FAILED",
                "At least one probe failed; inspect capability status and limitations.",
            );
        }
        // Signed last, over the final outcome, so no unsigned field can contradict it.
        if observed {
            self.sign(&mut reply, &challenge, &instance);
        }
        reply
    }
}

#[cfg(not(test))]
fn close_apps(labels: &[String], blocked: &[auth::BlockedApp]) -> close::CloseResult {
    close::run(labels, blocked)
}

/// Unit tests never signal real processes.
#[cfg(test)]
fn close_apps(labels: &[String], _blocked: &[auth::BlockedApp]) -> close::CloseResult {
    close::CloseResult {
        not_found: labels.to_vec(),
        ..Default::default()
    }
}

impl Connection {
    /// Signs the observation in `reply`. A missing key leaves both fields null: an unsigned
    /// result the server must treat as untrusted, never as clean.
    fn sign(&mut self, reply: &mut Reply, challenge: &str, instance: &str) {
        let meta = self.attest.ensure().clone();
        let purpose = if let Some(purpose) = reply.purpose {
            purpose
        } else if reply.preflight_id.is_some() {
            auth::PREFLIGHT_PURPOSE
        } else {
            "monitoring"
        };
        let Some(bytes) = attestation::result_bytes(&attestation::ResultInput {
            purpose,
            ok: reply.ok,
            error_code: reply.error.as_ref().map(|e| e.code),
            auth_state: reply.auth_state.as_deref().unwrap_or("unauthorized"),
            preflight_id: reply.preflight_id.as_deref(),
            session_id: reply.session_id.as_deref(),
            challenge,
            agent_instance_id: instance,
            observed_at: reply.observed_at,
            capabilities: &reply.capabilities,
            findings: &reply.findings,
            close_result: reply.close_result.as_ref(),
            attestation: &meta,
        }) else {
            return;
        };
        let signature = self.attest.key.as_ref().and_then(|key| key.sign(&bytes));
        reply.attestation = Some(meta);
        if let Some(signature) = signature {
            use base64::Engine;
            let encode = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
            reply.signed_result = Some(encode(&bytes));
            reply.result_signature = Some(encode(&signature));
        }
    }
}

pub fn valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|byte| (b'a'..=b'p').contains(&byte))
}

pub fn origin_allowed(origin: &str, configured_ids: &str) -> bool {
    let ids: Vec<_> = configured_ids.split(',').collect();
    if ids.is_empty() || ids.iter().any(|id| !valid_extension_id(id)) {
        return false;
    }
    let Some(id) = origin
        .strip_prefix("chrome-extension://")
        .and_then(|value| value.strip_suffix('/'))
    else {
        return false;
    };
    valid_extension_id(id) && ids.contains(&id)
}

pub fn approved_origin(origin: &str) -> bool {
    origin_allowed(
        origin,
        option_env!("SAFEAGENT_ALLOWED_EXTENSION_IDS").unwrap_or(""),
    )
}

fn write_reply(writer: &mut impl Write, reply: &Reply) -> io::Result<()> {
    let payload = serde_json::to_vec(reply)?;
    if payload.len() > MAX_RESPONSE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Response exceeds native messaging limit",
        ));
    }
    writer.write_all(&(payload.len() as u32).to_ne_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()
}

// EOF between frames is a normal lifecycle event. Truncated/oversized frames
// receive one explicit error and end the stream; no untrusted length allocation.
/// Support trace for `safeagent.log`: each command's name, duration and error code only. Never
/// request/reply content, findings, IDs, keys or paths. Lets support tell a slow first `hello`
/// (key/self-hash) from a crash or a refusal when the browser reports only "timeout".
#[derive(Default)]
pub struct Trace {
    started: Option<Instant>,
    steps: Vec<String>,
}

impl Trace {
    const MAX_STEPS: usize = 12;

    fn record(&mut self, command: &str, elapsed: std::time::Duration, error: Option<&str>) {
        if self.steps.len() >= Self::MAX_STEPS {
            return;
        }
        let command = match command {
            "hello" | "authorize" | "check" | "preflight" | "close" => command,
            _ => "other",
        };
        let ms = elapsed.as_millis();
        self.steps.push(match error {
            Some(code) => format!("{command}:{ms}ms:{code}"),
            None => format!("{command}:{ms}ms"),
        });
    }

    /// e.g. `total=842ms steps=hello:810ms,preflight:30ms:UNTRUSTED_PARENT`
    pub fn summary(&self) -> String {
        let total = self.started.map_or(0, |start| start.elapsed().as_millis());
        let steps = if self.steps.is_empty() {
            "none".to_owned()
        } else {
            self.steps.join(",")
        };
        format!("total={total}ms steps={steps}")
    }
}

pub fn messaging(reader: &mut impl Read, writer: &mut impl Write) -> io::Result<()> {
    messaging_traced(reader, writer, &mut Trace::default())
}

pub fn messaging_traced(
    reader: &mut impl Read,
    writer: &mut impl Write,
    trace: &mut Trace,
) -> io::Result<()> {
    trace.started.get_or_insert_with(Instant::now);
    let mut connection = Connection::default();
    loop {
        let mut header = [0u8; 4];
        loop {
            match reader.read(&mut header[..1]) {
                Ok(0) => return Ok(()),
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
        if let Err(error) = reader.read_exact(&mut header[1..]) {
            write_reply(
                writer,
                &fail(
                    base_reply(),
                    "MALFORMED_FRAME",
                    "Incomplete native message header.",
                ),
            )?;
            return Err(error);
        }
        let length = u32::from_ne_bytes(header) as usize;
        if length == 0 || length > MAX_REQUEST_BYTES {
            write_reply(
                writer,
                &fail(
                    base_reply(),
                    if length == 0 {
                        "MALFORMED_FRAME"
                    } else {
                        "FRAME_TOO_LARGE"
                    },
                    "Native message length must be 1..65536 bytes.",
                ),
            )?;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid native message length",
            ));
        }
        let mut payload = vec![0; length];
        if let Err(error) = reader.read_exact(&mut payload) {
            write_reply(
                writer,
                &fail(
                    base_reply(),
                    "MALFORMED_FRAME",
                    "Incomplete native message payload.",
                ),
            )?;
            return Err(error);
        }
        let command = serde_json::from_slice::<Value>(&payload)
            .ok()
            .and_then(|value| value.get("command")?.as_str().map(str::to_owned))
            .unwrap_or_default();
        let step = Instant::now();
        let reply = connection.handle_request(&payload);
        trace.record(
            &command,
            step.elapsed(),
            reply.error.as_ref().map(|e| e.code),
        );
        write_reply(writer, &reply)?;
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use crate::attestation::{DeviceKey, Parent};
    use p256_test::TestKey;

    mod p256_test {
        /// Deterministic fake key for protocol tests: "signature" = SHA-256 of the message, so
        /// tests can check the exact signed bytes without a real P-256 implementation.
        pub struct TestKey;
        impl super::DeviceKey for TestKey {
            fn protection(&self) -> crate::attestation::KeyProtection {
                crate::attestation::KeyProtection::Software
            }
            fn public_key_spki(&self) -> Option<Vec<u8>> {
                crate::attestation::p256_spki(&[7u8; 64])
            }
            fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
                use sha2::Digest;
                Some(sha2::Sha256::digest(message).to_vec())
            }
        }
    }

    pub fn trusted() -> crate::Attest {
        crate::Attest::fixed(|| Box::new(TestKey), || Parent::Trusted)
    }
    #[allow(dead_code)]
    pub fn untrusted() -> crate::Attest {
        crate::Attest::fixed(|| Box::new(TestKey), || Parent::Untrusted)
    }
    #[allow(dead_code)]
    pub fn keyless() -> crate::Attest {
        crate::Attest::fixed(|| Box::new(crate::attestation::NoKey), || Parent::Trusted)
    }
}
