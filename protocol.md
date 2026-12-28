# SafeAgent protocol v2

Host: `com.kalvium.safeagent`. Read-only local signals, **not trusted attestation**.
This runtime is incompatible with HIBU protocol v1. HIBU/backend signing and
handshake integration are NOT implemented here. Keep integration rollout
**default OFF** until both support v2 and an approved compatibility record exists.
Never fall back to legacy unauthenticated scanning.

## Cross-PR compatibility checkpoint

HIBU draft #22 at `5f679162381e37bc75bcd3b57dcdf1348b70e539` implements
v2 active-session integration, including same-port binding, full capabilities,
expiry and approved-version checks. This is source verification, not deployed
compatibility approval. Its unauthenticated Layer 3 check is refused; hello is
metadata only. Normal browser enrollment must not initiate either operation.

Native now implements a separate one-shot `preflight` command with the strict v3
payload below. Monitoring wire v2/payload v2 remains unchanged and permits repeated
checks until expiry. The earlier backend draft containing `sub` is incompatible.
Backend/HIBU owners must coordinate this exact new response before implementation;
durable consent/create/issue/complete remains a proposed target, not end-to-end
functionality. See [design.md](design.md#consented-advisory-preflight-native-implemented-integration-proposed).

## Build configuration

See `.env.example`. `SAFEAGENT_ALLOWED_EXTENSION_IDS` and
`SAFEAGENT_AUTH_PUBLIC_KEYS` are embedded at Cargo compile time (`option_env!`),
not read from the runtime environment. Cargo does not load dotenv files.
Export reviewed values before building; rebuild for key rotation. No private
keys belong in the repository, extension, binary, or native release environment.

Public key ring format: comma-separated `keyId:base64urlPublicKey` entries,
without whitespace. Key IDs are 1..64 ASCII alphanumeric, underscore or hyphen.
Keys are unpadded base64url encodings of 32-byte Ed25519 public keys. Empty,
malformed, duplicate-ID or weak-key configuration rejects ALL authorizations
(`AUTH_CONFIG_INVALID`); no placeholder/default key or runtime override exists.
Multiple keys allow deliberate rotation; retired keys require a new binary.

## Invocation and transport

- `safeagent --version`: version only.
- `safeagent check`: diagnostic metadata only, empty findings, `UNAUTHORIZED`,
  nonzero exit. This is NOT an observation or exam-readiness check.
- `safeagent messaging chrome-extension://ID/` or Chrome's direct origin argument:
  framed stdio. Windows also accepts `--parent-window=DECIMAL`.

Compiled extension IDs must each contain exactly 32 lowercase `a`..`p`
characters. Missing/malformed configuration denies all messaging. Manifest
origins must match the compiled allowlist. An origin argument is defense in
 depth, not authentication against a device owner who can forge arguments.

Frames are native-endian u32 byte length followed by UTF-8 JSON (little-endian
on supported targets). Requests: 1..65536 bytes; replies: at most 1048576 bytes.
Bounds are enforced before allocation. Partial reads are supported. Replies
flush individually; stdout is frames only. EOF between frames exits normally.
Truncated, zero-length or oversized frames emit one error and close the stream.
Invalid complete JSON/request frames permit the next frame. Each `messaging`
invocation owns a new connection context; no global authorization or unsafe
state. OS randomness failure returns `RANDOM_UNAVAILABLE` and never scans.

## Requests and correlation

```json
{"protocolVersion":2,"requestId":"12345678-1234-4234-8234-123456789abc","command":"hello","challenge":"client-correlation-123"}
```

Exactly `protocolVersion`, `requestId`, `command`, `challenge`, plus optional
`authorization` (absent/null except authorize or preflight). Unknown/duplicate fields fail.
`requestId` must be a canonical lowercase hyphenated UUID. Every command uses
16..128 printable non-space ASCII bytes for the client `challenge`. These two
fields are echoed solely for request correlation: **neither is the authorization
challenge**. Clients must match both and enforce response timeouts.

Commands are only `hello`, `authorize`, `check`, `preflight`, `close` (0.3.0+). No streaming/observe command.

### hello

Metadata only; never probes. Includes `preflightSupport: {contractVersion: 1, grantVersion: 3}` and, from 0.3.0,
`closeSupport: {contractVersion: 1, grantVersion: 3}` (both omitted on other replies;
absence of `closeSupport` means the agent cannot close apps). `authReadiness` is `ready` when the embedded key
ring is valid, or the stable code `AUTH_CONFIG_INVALID` when absent/malformed.
Hello remains `ok: true` in either case: transport success is not authorization
readiness. No key IDs, key material or parser details are returned. Other commands
return `authReadiness: null`. Clients must require `ready` before requesting a
grant; missing/malformed config still rejects authorize and unauthenticated check.
Returns `agentInstanceId` (16 random bytes,
base64url) and `authChallenge` (32 independently random bytes, base64url).
Both are generated once per connection. Repeated hello neither rotates them,
refreshes the challenge TTL, nor revokes/extends a grant. The challenge expires
60 seconds after connection-context creation using `Instant`. Reconnect to get
a fresh challenge after expiry or consumption.

### authorize

The `authorization` object has exactly these fields:

```text
{"keyId":"<configured ID>","payload":"<unpadded base64url JSON bytes>","signature":"<unpadded base64url detached 64-byte Ed25519 signature>"}
```

Decoded payload schema (example values are illustrative, not a valid grant):

```json
{"v":2,"audience":"kalvium.safeagent","sessionId":"12345678-1234-4234-8234-123456789abc","agentInstanceId":"<hello agentInstanceId>","challenge":"<hello authChallenge>","capabilities":["processes","displays","overlays"],"issuedAt":1700000000000,"expiresAt":1700000900000}
```

The backend signs the **exact decoded payload bytes**, not its base64 text or a
re-serialized JSON representation. No canonicalization is required. The native
agent selects the configured key by ID and uses Ed25519 `verify_strict` before
parsing the signed JSON, rejecting unknown/duplicate payload fields and wrong
types. Envelope and payload are separate from the detached signature.

Bindings: `v` exactly 2; audience exactly `kalvium.safeagent`; `sessionId` a
canonical lowercase hyphenated UUID; instance and challenge exact matches to
this connection. Backend integration must authenticate the user, establish
session entitlement/consent, and sign the intended session; the native agent
cannot query that entitlement. Replies bind observations to the accepted
session ID; callers must check it against their intended session.

**Full-set only:** capabilities must contain exactly processes, displays and
overlays, each once (order irrelevant). Subsets, duplicates and unknown names
are rejected because the current scan is not selectively scoped. No capability
is scanned before successful authorization. Unsupported OS capabilities remain
unsupported, not a clean pass.

Times are unsigned Unix epoch milliseconds: `issuedAt <= now < expiresAt`,
`issuedAt < expiresAt`, and `expiresAt - issuedAt <= 900000` (15 minutes).
`issuedAt` may be up to 30 s (`CLOCK_SKEW_MS`) ahead of the agent's wall clock, because the server stamps it on its own clock and student clocks routinely lag by milliseconds to seconds. Checks also allow rollback to `issuedAt - CLOCK_SKEW_MS`; expiry, TTL caps, signature and single-use challenge are unchanged. At acceptance, an `Instant` deadline
is set to the remaining wall-clock lifetime. Each check must pass BOTH wall
and monotonic deadlines. Clock rollback cannot extend the accepted grant;
rollback before issuedAt also denies checks. Expiry during a probe discards its
findings. This is not a trusted clock on a hostile/modified device.

Successful authorization consumes the challenge once but leaves the grant
valid until expiry/disconnect. Invalid attempts grant nothing and do not consume
the challenge. Re-authorizing a consumed challenge fails (including replay).
There is no refresh command, durable token, global state or immediate backend
revocation. Reconnect and repeat the handshake for renewal.

### check

Requires a current grant; performs one full snapshot. Missing/expired grants
return `UNAUTHORIZED` without calling probes. Expiry during a probe returns
`AUTH_EXPIRED` with no findings. `PROBE_FAILED` retains authorized partial
observations with explicit per-capability errors. Findings never automatically
mean cheating. Connection close/process exit discards the grant.

### preflight (native implemented; advisory integration not implemented)

Uses the same detached envelope, embedded keys and exact-byte Ed25519 verification
as authorize, but accepts only this strict payload (no `sub` or `sessionId`):

```json
{"v":3,"purpose":"assessment-preflight","audience":"kalvium.safeagent","preflightId":"12345678-1234-4234-8234-123456789abc","assessmentSlug":"example-assessment","agentInstanceId":"<hello agentInstanceId>","challenge":"<hello authChallenge>","capabilities":["processes","displays","overlays"],"issuedAt":1700000000000,"expiresAt":1700000060000}
```

`preflightId` is a canonical lowercase hyphenated UUID. `assessmentSlug` is nonblank
and at most 200 UTF-8 bytes. Random instance/challenge must exactly match native's
canonical unpadded base64url values. Full-set capability validation is unchanged.
Grant lifetime is at most 60000 ms; the existing 60-second monotonic challenge
lifetime also applies. Wall and monotonic grant deadlines are checked before and
after observation, including rollback before issuedAt. Unknown/duplicate fields
are rejected. `authorize` rejects v3; `preflight` rejects v2.

An accepted preflight consumes the challenge BEFORE scanning, including probe
failure or expiry during observation. It stores no reusable authorization.
Subsequent authorize/preflight return CHALLENGE_REUSED; check returns UNAUTHORIZED.
Monitoring-authorized connections reject preflight with CHALLENGE_REUSED without
altering the existing monitoring grant. Invalid grants do not consume a challenge.
Reconnect for a separately consented retry; hello does not reset consumption.

Exact response is the existing `Reply` below plus these optional fields:
- `preflightSupport` and `closeSupport` only on hello, as above.
- `purpose: "assessment-preflight"`, `preflightId`, `assessmentSlug` only after
  successful preflight grant verification (including subsequent probe failure or
  expiry). Unverified/rejected requests omit all three; never echo untrusted binding.
- `sessionId: null`, `authState: "unauthorized"` always for preflight: no reusable
  monitoring authority. `agentInstanceId`, `authChallenge`, `authReadiness` are null.
- On valid in-time observation, `authorizedCapabilities` is the signed full set,
  `expiresAt` is the signed epoch-ms expiry, and `observedAt` is the post-probe time.
  `ok: true` unless a capability is error: then `ok: false`, `error.code: PROBE_FAILED`
  with partial findings preserved. Unsupported capabilities are not clean passes.
- On expiry during observation: `ok: false`, `error.code: AUTH_EXPIRED`, findings [],
  metadata-only capabilities, authorizedCapabilities [], expiresAt null; verified
  purpose/id/slug remain present. Pre-verification errors use ordinary base replies.
- No additional count/result summary fields. Findings retain the existing schema;
  an empty finding list does NOT supply a numeric display count. Unknown/zero
  counts must remain explicitly unavailable in any minimized HIBU/backend mapping,
  never synthesized as 0 or 1 from absence of findings.
- Successful preflight findings may include `displayNames`: up to five short process or
  window-owner names for on-device display, without paths, window titles or PIDs.
  Display names are not covered by result attestation and must not select close targets or
  be persisted by the assessment server. Monitoring replies omit them.

Backend/HIBU must agree on this exact response and category-to-minimized-result
mapping before implementing their integration. Consent must be durably recorded
before native access; authenticated owning Student JWT (never HIBU) owns proposed
create/issue/complete operations. No active monitoring session is required.
Unavailable results must be visible and never block admission; local/dev is
advisory only, with no enforcement in this implementation.

## Result attestation (0.2.5, additive)

Added fields only. Existing v2 fields, codes and grant payloads are unchanged, so HIBu and the
backend keep working until they adopt these fields.

### Device key

- ECDSA P-256 / SHA-256. TPM and Secure Enclave keys are P-256 only.
- Windows: CNG key `Kalvium SafeAgent Result Key`, per user, non-exportable. `Microsoft Platform
  Crypto Provider` (TPM) first; the software KSP is used only when no acceptable TPM key exists.
  The curve is checked from the exported public blob (P-256 magic, 32-byte coordinates), not the
  provider-specific algorithm name (the TPM provider reports `ECDSA`, the KSP `ECDSA_P256`).
- macOS: Secure Enclave key tagged `com.kalvium.safeagent.result-key` in the data-protection
  keychain, this device only. Needs a Developer ID signed build; unsigned builds report
  `unavailable` (no login-keychain fallback, which would prompt the student for a password).
- Linux and others: no key (`keyProtection: "unavailable"`).
- Created on first use, reused afterwards. The private key never leaves the OS key store and is
  never written to disk by SafeAgent.

### hello additions

`hello` adds `attestation`:

```json
{"keyProtection":"tpm|secure-enclave|software|unavailable","installPublicKey":"<SPKI DER base64url or null>",
 "selfHash":"<sha256 hex of the running image or null>","selfSigner":"<Authenticode subject / Team ID or null>",
 "parent":"trusted|untrusted|unknown"}
```

The server registers `installPublicKey` against student + device and checks `selfHash` against the
release hashes. Metadata only: `hello` still never probes.

### Parent check

Before `authorize`, `preflight` or `check` does anything, SafeAgent resolves the image of the
process that launched it and verifies its signature:

- Windows: signer subject `Google LLC` and image name `chrome.exe`. If the parent is `cmd.exe`
  (Chrome may launch hosts through `cmd.exe`, controlled by the Chrome policy
  `NativeHostsExecutablesLaunchDirectly`), its own parent must be signed Chrome.
- macOS: Team ID `EQHXZ8M8AV` (Google), Chrome main or helper binary.
- Anything else: `ok: false`, `error.code: UNTRUSTED_PARENT`, findings `[]`, nothing scanned.
- Parent identity that cannot be read is `unknown`, which is treated as untrusted.
- Dev builds may disable the check with the compile-time variable
  `SAFEAGENT_ALLOW_ANY_PARENT=true` for local smoke tests. Release builds reject that variable.

### Signed results

Every `preflight` and `check` reply that ran an observation (success or `PROBE_FAILED`) adds:

- `signedResult`: base64url of the exact UTF-8 bytes that were signed.
- `resultSignature`: base64url DER ECDSA P-256 / SHA-256 signature over those bytes.

The signed object is produced once, after the final outcome is known. Consumers verify these
bytes, parse **only** the decoded bytes for every decision, and never re-serialise. Outer reply
fields (`ok`, `error`, `findings`, `capabilities`, `authState`) are for display only.

```json
{"v":1,"domain":"kalvium.safeagent.result.v1","purpose":"assessment-preflight|monitoring",
 "ok":true,"errorCode":null,"authState":"unauthorized|authorized",
 "preflightId":"<or null>","sessionId":"<or null>",
 "challenge":"<authChallenge>","agentInstanceId":"...","agentVersion":"0.2.6","observedAt":0,
 "capabilities":{"displays":"available","overlays":"available","processes":"available"},
 "findings":[{"id":"...","category":"...","count":1}],
 "attestation":{"keyProtection":"tpm","selfHash":"...","selfSigner":null,"parent":"trusted"}}
```

- `domain` separates these bytes from any other signature the key might make.
- Binding: `challenge` and `agentInstanceId` are fresh per connection, so a result from one
  connection cannot be presented for another. `preflightId` / `sessionId` bind the grant.
- **Repeated monitoring checks** on one connection share `challenge`; the server must require
  strictly increasing `observedAt` per session. A server-issued per-check nonce is a later,
  separately negotiated grant version (hardening plan item 6).
- When the key is unavailable both fields are absent: an unsigned result the server must treat as
  untrusted, never as clean.
- `AUTH_EXPIRED`, `UNTRUSTED_PARENT` and pre-authorization errors are never signed.
- Grant payloads are unchanged in 0.2.5.

### Key and integrity caveats

- Windows reuses an existing key only if its public blob is P-256, length 256, with no export policy bits;
  otherwise nothing is signed with it. macOS reuses only a Secure Enclave key under its tag.
- Non-exportable means the key cannot be copied off the device; any process running as the same
  user can still ask the OS to sign with it.
- `selfHash`, `selfSigner` and `parent` are **self-reported** by the agent. They are evidence for
  the server's allowlist and review, not independent runtime attestation.
- Parent identity is evaluated once per connection (one host process per Chrome connection) and
  cached. On macOS the trust decision re-checks Chrome's executable against
  `anchor apple generic and certificate leaf[subject.OU] = "EQHXZ8M8AV"`. On Windows the parent is
  verified with `WinVerifyTrust` (offline, no revocation fetch); the `cmd.exe` intermediary is
  accepted only from `System32`/`SysWOW64`, signed `Microsoft Windows`, under signed Chrome.
- The test-only compile-time `SAFEAGENT_ALLOW_ANY_PARENT` is rejected by `validate-auth-config`,
  by `smoke-native.py` and by Internal Dev provenance, which run `safeagent --build-info` on the
  actual release binary (`parentCheck=enforced`).

New error code: `UNTRUSTED_PARENT`.

## Replies

All replies contain:

- `protocolVersion: 2`, `agentVersion`, `ok`.
- `requestId`, `challenge`: valid client correlation echoed, otherwise null.
- `agentInstanceId`, `authChallenge`: hello only, otherwise null.
- `authState`: `unauthorized` or `authorized`; errors report unauthorized metadata
  for that response, without silently granting or extending access.
- `authorizedCapabilities`: full set for current successful grant, otherwise [].
- `sessionId`, `expiresAt`: accepted session and absolute expiry, otherwise null.
- `capabilities`: processes/displays/overlays, each with `status` and `limitation`.
- `sessionType` (Linux scans only, optional, unsigned): `x11`, `wayland` or `unknown`, from `XDG_SESSION_TYPE` then `WAYLAND_DISPLAY` (`DISPLAY` is ignored because XWayland sets it). Omitted on Windows/macOS; consumers must treat absence as not reported.
  Status: available / unsupported / error / notChecked.
- `findings`: [] before authorization; authorized grouped findings contain id,
  category, label and optional processCount/displayCount/windowCount.
- `observedAt`: local epoch ms; metadata timestamp alone does NOT mean a scan.
- `error` only on failure: `{code, message}`.

Codes: INVALID_JSON, INVALID_REQUEST, UNSUPPORTED_VERSION, UNKNOWN_COMMAND,
MALFORMED_FRAME, FRAME_TOO_LARGE, PROBE_FAILED, UNAUTHORIZED, AUTH_EXPIRED,
INVALID_AUTHORIZATION, CHALLENGE_MISMATCH, CHALLENGE_REUSED, CHALLENGE_EXPIRED,
INVALID_SIGNATURE, UNSUPPORTED_CAPABILITY, AUTH_CONFIG_INVALID,
RANDOM_UNAVAILABLE, UNTRUSTED_PARENT.

## Observation scope and limitations

- Processes: sysinfo 0.33 enumerates visible names with optional CPU/memory/user/path/argument refresh disabled. Missing self-process or an empty snapshot is an error. sysinfo does not expose a comprehensive enumeration error: partial/inaccessible results can still be reported available. OS permissions, transient processes and non-UTF-8 names limit coverage.
- Processes: only exact case-insensitive matches in the compiled app catalog emit findings. No raw process inventory or termination command is returned. Matching names are unverified identities; renamed/new apps and browser-hosted assistance can be missed, and benign apps can share names. Findings neither prove active assistance nor assign automatic blocking severity.
- Displays: macOS uses CoreGraphics `CGGetActiveDisplayList`; Windows uses `EnumDisplayMonitors`. An API failure or zero displays is an error. More than one active logical display emits `display:multiple-active` with `displayCount`. One display emits no finding but does not prove absence of physical mirrors, external capture, virtual displays or secondary devices.
- Overlays: read-only visible window metadata enumeration. macOS uses `CGWindowListCopyWindowInfo` on-screen windows, reporting positive window layers and sharing-state zero. Windows uses `EnumWindows`, `IsWindowVisible` and `GetWindowLongW` extended styles, reporting topmost windows that are also layered or transparent. Findings are grouped as `overlay:elevated-window` and `overlay:sharing-restricted` with `windowCount`; the same macOS window may contribute to both groups. Bounded process-name hints may be returned for on-device display; window titles, PIDs, paths and screenshots are not returned. Verified system UI and genuine Chrome windows are scanned without overlay findings; other or unverifiable owners remain observable. These are potential overlay properties, not evidence of cheating, actual visibility to a person, or capture exclusion. macOS sharing state does not guarantee modern ScreenCaptureKit behavior; Windows capture affinity is not inspected. API failure, zero visible windows or missing required metadata marks the probe `error`, preserving partial observations. Permissions, other desktops/sessions, hidden windows and transient windows limit coverage; the probe never requests screen-recording permission or captures pixels.
- Processes (0.2.2, Windows): each visible process image is opened with `PROCESS_QUERY_LIMITED_INFORMATION`; its Authenticode signature is verified offline with `WinVerifyTrust` (embedded, then system catalog; no revocation fetch, no UI), and version-info `CompanyName`/`OriginalFilename` are read. A process matches the catalog by exact name, by original filename, or by exact signer/company in a fixed publisher list, so renamed binaries are still grouped under the catalog id. Processes that cannot be opened or verified are unknown, never unsigned or clean. Signer, company, filename and path values never leave the agent.
- Processes (0.2.2, always on): adds category `unverified` findings `executable:unsigned` (unsigned processes other than SafeAgent itself) and `executable:user-writable-path` (images under the user's Downloads, Desktop, Documents, Temp or profile root), each with `processCount` only. These are review signals for server policy, not local blocking. HIBu must accept category `unverified` (hibu#33); older HIBu rejects the whole observation when this finding is present.
- Remote access (0.2.2): Windows reports `remote:session` (`SM_REMOTESESSION`) and `remote:controlled` (`SM_REMOTECONTROL`); fixed-name service lookups report `remote:service-running:<id>` / `remote:service-installed:<id>` (Windows SCM) or `remote:service-installed:<id>` (macOS launchd plist presence). Category `remote-desktop`. No service inventory is read or returned; unqueryable services are not reported. macOS remote/screen-sharing session state is not observed.
- Automation runtimes (0.2.2): `python`/`pythonw`/`py` and `node` processes match catalog ids `application:python` and `application:nodejs` (category `editor`, the only existing HIBu-accepted non-remote bucket). Presence is not evidence of automation.
- Processes (0.2.2, macOS): `proc_pidpath` image path; `SecStaticCodeCheckValidity` (basic structure only, no full page hashing) and `SecCodeCopySigningInformation` give the Developer Team ID (or "Apple" for platform binaries) and signing identifier (bundle ID). Team IDs join the same publisher list; ad-hoc signatures count as unsigned. User-writable: `~/Downloads`, `~/Desktop`, `~/Documents`, `/private/var/folders`, `/tmp`.
- Environment (0.2.2): `environment:virtual-machine` (category `unverified`) from SMBIOS manufacturer/product (Windows registry `HARDWARE\DESCRIPTION\System\BIOS`) or a non-Microsoft CPUID hypervisor vendor; macOS `kern.hv_vmm_present`. The CPUID hypervisor bit alone is not used, because Hyper-V/VBS sets it on physical laptops. Vendor strings are not returned.
- Linux (experimental, not a supported distribution): processes by name plus dpkg package
  ownership, systemd unit names for remote-access services, SSH/xrdp session, VM via DMI vendor,
  displays via `/sys/class/drm`; overlays `unsupported`. No device key (`keyProtection:
  unavailable`) and the parent check always fails closed (`UNTRUSTED_PARENT`), so Linux never
  produces trusted or signed evidence.
- Other operating systems: process/display/overlay capabilities are unsupported, not a fake clean scan.

No raw process inventory, PIDs, paths, command lines, window titles, browser content, keystrokes or memory contents are returned. No processes are killed or altered. No privilege elevation, shell probes, remediation or network telemetry are performed. Findings are observations for policy review; callers must require their necessary capabilities and communicate remaining gaps.

## Security boundary

Chrome launches the host and owns its stdio connection; the manifest restricts which extensions Chrome permits to connect. SafeAgent also checks the supplied origin. **An origin argument is not proof of the caller:** a terminal process can launch the binary with an approved origin and its own pipes. Browser-owned pipes do not prevent this separate invocation.

The authorization handshake authorizes an assessment session, not an untampered machine. The backend retains the private signing key; the agent contains only verifying keys. Do not embed a shared private key or secret in the extension or binary. Authorization must be bound to an agent-generated challenge and the intended session. A student controlling the device can still patch the agent, steal local authorization material, terminate it or fabricate observations; signatures do not make these observations trusted attestation.

Keep least privilege and informed consent: no process killing, remediation, screenshots, raw process inventory or unrelated file access. Never collect or return file contents, keystrokes, browser content, window titles, command lines or memory contents.

## Migration attribution

This implementation was informed by the process-category/catalog and window-metadata concepts in `safeassess/prototypes/native-agent` (`src/process.rs`, `src/overlay.rs` and `signatures.json`), read from the existing sibling repository. It is a narrowed implementation inside the nucleus monorepo, not a wholesale import. Prototype path-substring signatures, blanket owner exclusions, capture-exclusion certainty claims, executable signer shell commands, broad raw diagnostics, networking, memory/input probes, HMAC attestation and remediation are intentionally not carried over. This monorepo's source/protocol and independent Cargo lockfile are authoritative.

## Verification and release gaps

`src/auth.rs` tests use ephemeral test signing keys, never committed private
keys. They cover success, exact-byte signatures, binding/schema/scope failures,
key configuration, replay, wall/monotonic expiry and pre-auth probe gating.
`tests/protocol.rs` covers framing, correlation, strict parsing and origin
handling; `tests/overlays.rs` covers metadata classification.
`packaging/smoke-native.py` verifies actual binary metadata and unauthorized
check rejection, NOT authorized platform probes. Run `cargo test --locked` and
`cargo clippy --locked --all-targets -- -D warnings`.

Still required before enablement: integrated runtime validation of backend
signing/entitlement and HIBU v2, controlled authorized OS probe tests on Windows x64/macOS arm64/x64,
real key provisioning/rotation, compatibility and consent UX, packaging/signing
verification and post-deploy rejection/expiry metrics. Do not claim these are
implemented or validated by native unit tests.

### close (0.3.0)

Same envelope as preflight, sent after `hello` on the same connection:
`{protocolVersion:2, requestId, challenge, command:"close", authorization:{keyId,payload,signature}}`.
The Ed25519 grant (same key ring) is exactly
`{v:3, purpose:"assessment-close", audience:"kalvium.safeagent", preflightId, assessmentSlug,
agentInstanceId, challenge, labels[1..32 × 1..64 chars], issuedAt, expiresAt}`; TTL ≤60 s with the
preflight clock-skew allowance; unknown fields (including `capabilities`) are rejected; one-shot per
connection, never stored. Preflight and close grants are rejected cross-purpose in both directions.
The parent check runs before grant verification.

Only labels named in the grant, in categories ai-assistant, remote-desktop, screen-recorder,
communication or editor, are closed by catalog match. The grouped HIBu label `Screen overlay window`
and native overlay labels select only eligible third-party owners flagged by a fresh overlay scan.
Never closed: own pid and the whole parent chain, other users' processes, OS locations,
Apple-signed processes, SafeAgent, Chrome/Chromium/Edge (incl. helpers).
macOS/Linux: SIGTERM, wait ≤5 s, SIGKILL, wait ≤2.5 s. Windows: `WM_CLOSE` to top-level windows,
then `TerminateProcess`. A process is still running only if pid and start time both match.

The signed reply carries `purpose:"assessment-close"`, `preflightId`, `assessmentSlug` and
`closeResult:{closed[],stillRunning[],notFound[]}` (labels only; no PIDs or paths); `closeResult` is
covered by the `kalvium.safeagent.result.v1` signature. Non-closeable labels and labels with no
eligible process are returned in `notFound`.

## 0.3.4 additions (backward compatible)

All additions are optional. Older HIBu and backends keep working unchanged.

**Overlay owners (same rule on every OS).** Each flagged window's owning process is
identified with the same signer checks as findings. Windows owned by genuine Google
Chrome (Windows: `Google LLC` + `chrome.exe`; macOS: Team ID `EQHXZ8M8AV`) or by a
signed image in an OS location are scanned but never flagged; these include Chrome's
screen-sharing bar and Meet picture-in-picture, which Layer 1 capture requires. Any other
owner still produces the existing overlay findings, now with the owner's executable name in
`displayNames`. An owner whose identity cannot be verified is never allowed. Linux overlays
remain `unsupported`.

**High-risk unsigned programs.** New finding `executable:unsigned-user-folder`
(category `unverified`, label `Unsigned programs from Downloads, Desktop,
Documents or Temp`, `processCount`, `displayNames`): unsigned (never `Unknown`) main
programs running from a user folder. This exact label is accepted by `close`, after the
existing same-user, protected, browser, self and ancestor checks. The broad
`executable:unsigned` and `executable:user-writable-path` findings are unchanged and remain
review signals for server policy.

**Signed policy (extra blocklist).** `hello` now returns
`policySupport: {contractVersion: 1, grantVersion: 1}`. Only then may HIBu add an optional
`policy` field (same `{keyId, payload, signature}` envelope, verified with the same key ring)
to `preflight`, `check` or `close`; on any other command it is `INVALID_REQUEST`. Payload:

```json
{"v":1,"purpose":"safeagent-policy","audience":"kalvium.safeagent","policyVersion":"...",
 "issuedAt":0,"expiresAt":0,
 "blockedApps":[{"id":"...","category":"ai-assistant","label":"...","names":["..."],"publishers":["..."]}]}
```

A policy can only add apps in closeable categories; it cannot remove built-in entries,
allow anything or disable checks. Matching uses the catalog rules (basename, original
filename, product name, signer/company). Matches produce `policy:<id>` findings and are
closeable by label. A rejected policy fails the request (`INVALID_POLICY`,
`POLICY_EXPIRED`) instead of scanning without it. The reply echoes `policyVersion` for audit.

## 0.3.5 finding guidance (backward compatible)

The `executable:user-writable-path` ID remains unchanged. Its existing `displayNames`
field now carries bounded process-name hints. HIBu forwards this exact ID alongside
the unsigned/high-risk IDs, with at most five short, deduplicated names and no paths.
Student UI should repeat the hints in the close confirmation and explain manual
identification; the server still receives only
categories/labels. Display names never authorize a close target.

On macOS, overlay exemptions use the owning image and its verified Apple identity
in an OS location, independent of localized names such as Control Centre. Names
alone never exempt a window; missing identity remains untrusted. Chrome retains
its existing verified-browser exemption. No signature, authorization, consent or
window-metadata coverage checks are bypassed. See [finding guidance](docs/finding-guidance.md).

## 0.3.8 macOS app findings (receiver update required)

Off unless the binary is built with `SAFEAGENT_MACOS_SYSTEM_APPS=true`.

Consented observations include canonical Apple Music and Terminal processes for
the current user and ordinary visible Finder windows. Finder's background shell,
desktop/icon windows and other Apple components retain their exclusions.

These findings introduce category `system-app`: `application:apple-music` /
`Apple Music` with `processCount`, `application:terminal` / `Terminal` with
`processCount`, and `application:finder` / `Finder windows` with `windowCount`.
They are signed observations requiring manual remediation, never new automatic
close targets. No paths, titles, PIDs, contents or new permissions are exposed.
Unavailable identity/ownership or required window metadata remains an error,
preserving partial findings rather than returning clean.

**Compatibility:** older HIBu validators reject this category. Receivers must
accept/preserve it, show exact labels and manual instructions, and exclude it
from automatic close grants before packaging/rollout. See the
[integration gate and verification](docs/macos-system-apps.md).

## Unreleased: flagged process list and autostart source (receiver update optional)

Preflight replies (only) add an optional `processes` array to the unverified findings only
(`executable:unsigned`, `executable:user-writable-path`, `executable:unsigned-user-folder`);
signed catalog apps are already named and never carry PIDs. Up to 10 entries of
`{ name, pid, autostart? }`. `name` is the same sanitized short name as `displayNames`;
`pid` lets the student end the process in Task Manager / Activity Monitor or with
`taskkill /PID` / `kill`; `autostart` is a fixed label for where the same executable path is
registered to start again (Windows: HKCU/HKLM `Run`/`RunOnce`, Startup folders; macOS:
LaunchAgents/LaunchDaemons; Linux: XDG autostart, systemd unit files). Entry text and paths
never leave the agent. `autostart` absent means no entry was found in the locations listed
above. It does not mean the program cannot start again: Task Scheduler, Windows services,
macOS Login Items / SMAppService, cron and systemd `*.wants` links are not read, so receivers
must not show an absent value as "does not restart". Autostart locations are read only for
preflight, and only once an unverified program is found (at most 200 files of up to 64 KB per
directory). The field is cleared from `check`/`close` replies and is not part of the
signed result, so the signed bytes and HIBu validation are unchanged; older receivers ignore it.

Windows signature classification now matches `Get-AuthenticodeSignature`: a present but
untrusted signature (bad digest, untrusted root, expired, revoked, explicitly distrusted) is
`Unsigned`; I/O, access-denied and other verifier failures are `Unknown` (never counted).
Verifier codes outside the untrusted list are `Unknown`, which is fail-open for malformed
signatures: an unlisted code is never counted as unsigned.
Catalog lookups try SHA-256 then SHA-1 catalogs so inbox OS binaries are not miscounted.
