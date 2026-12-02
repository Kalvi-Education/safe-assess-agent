# SafeAgent developer and distribution guide

Audience: Kalvium engineers and the business owner. Status as of `main` @ `db2870d`
(SafeAgent 0.3.0, 2 Dec 2026).

How to read this document:

- `path:line` citations refer to this repository on `main` unless another repo is named.
- URLs are official vendor docs that were fetched while writing this guide.
- **UNVERIFIED** marks anything not proven by code or a real test. Do not treat it as fact.

The release mechanics are in [release.md](../release.md). The gate definitions are in
[readiness-gates.md](readiness-gates.md). This guide connects those documents and states what
we can and cannot support today.

---

## 1. Architecture in one page

```
Assessment page ──► HIBu (Chrome extension, Chrome Web Store)
                        │  chrome.runtime.connectNative("com.kalvium.safeagent")
                        ▼
                 Chrome Native Messaging (stdin/stdout, length-prefixed JSON)
                        ▼
                 SafeAgent (Rust binary; launched per connection by Chrome)
                        ▲
   Ed25519 grants ──────┘  signed by the Assessment API, relayed by HIBu
```

- **No daemon, no networking, no updater.** Chrome starts SafeAgent when HIBu connects, and
  SafeAgent exits when the port closes. It talks only over stdio. See [release.md](../release.md)
  ("Signed artifacts versus authenticated updates").
- **Commands:** `hello`, `authorize`, `check`, `preflight`, `close` ([protocol.md](../protocol.md)).
- **Grants:** the server signs grants with Ed25519, using the v3 payload. Each grant is bound to
  the `agentInstanceId` and challenge from `hello`, can be used once per connection, and has a
  TTL of ≤60 s.
- **Trusted keys and extension IDs are fixed at compile time:**
  - The approved signing keys come from `SAFEAGENT_AUTH_PUBLIC_KEYS` (`src/auth.rs:130`).
  - The allowed extension IDs come from `SAFEAGENT_ALLOWED_EXTENSION_IDS` (`src/lib.rs:604`).
- **Result signing:** SafeAgent signs results with a per-user P-256 device key.
  - **Windows:** CNG key `Kalvium SafeAgent Result Key` (`src/device_key_windows.rs:21`). It
    uses the TPM provider first and falls back to the software provider.
  - **macOS:** Secure Enclave only (`src/device_key_macos.rs:119`). Unsigned builds report
    `unavailable` (`src/device_key_macos.rs:3`).
  - **Linux:** no key at all (`src/attestation.rs:297-298`).
  - **Server side:** the server still stores results as `client_reported`. Server-side
    verification of signed results is not built yet ([release-0.3.0.md](release-0.3.0.md):41).

### Where the host manifest is installed

| OS | Location | Scope | Source |
| --- | --- | --- | --- |
| Windows | `HKCU\Software\Google\Chrome\NativeMessagingHosts\com.kalvium.safeagent` | Per user, no admin rights (`PrivilegesRequired=lowest`) | `packaging/windows.iss:8,32` |
| macOS | `/Library/Google/Chrome/NativeMessagingHosts`; binary in `/Library/Application Support/Kalvium/SafeAgent/` | System-wide, needs the admin password | `packaging/build-macos.sh:29-30` |
| Linux (experimental) | `/etc/opt/chrome/native-messaging-hosts` and `/etc/chromium/native-messaging-hosts` | System-wide `.deb` | `packaging/build-linux.sh:48,69` |

Chrome documents these locations and the manifest's `allowed_origins` field (no wildcards):
<https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging>.

---

## 2. Developer workflow

### 2.1 Branch → merge gate (`.github/workflows/safeagent-ci.yml`)

CI runs on every pull request and on every push to `main` (lines 2-6).

**Native matrix.** The matrix covers `windows-2022` with target `x86_64-pc-windows-msvc`,
`macos-15` with target `aarch64-apple-darwin`, and `macos-15-intel` with target
`x86_64-apple-darwin` (lines 15-23). Each target runs these steps:

| Step | Command | Line |
| --- | --- | --- |
| Unit and integration tests | `cargo test --locked --target <t>` | 35 |
| Auth-config gate | `cargo test --locked --example validate-auth-config` | 37 |
| Packaging tool tests (no cloud) | `python -B packaging/test-internal-dev-{provenance,catalog}.py`, `test-windows-installer.py` | 40-42 |
| Real binary authorization with ephemeral keys | `cargo test --locked --test binary-authorization -- --ignored` | 44 |
| Release build and smoke test | `cargo build --locked --release`, then `python packaging/smoke-native.py` | 46, 54 |

**Linux job.** A separate `linux-experimental` job runs `cargo test --locked`, runs
`cargo clippy --locked --all-targets -- -D warnings`, and installs and removes the `.deb`
(lines 67-91). This job never gates distribution (lines 65-66).

**CI limitations:**

- `cargo fmt --check` is not run in CI. Run it locally before you open a PR.
- Clippy for Windows (`cargo clippy --all-targets --target x86_64-pc-windows-msvc -- -D warnings`)
  is also a local step only.
- **Known issue:** the branch-protection required check still names `macos-14`. It must be
  updated to the `macos-15` check name ([readiness-gates.md](readiness-gates.md) "Merge protection").

**Local pre-PR checklist:**

```bash
cargo fmt --check
cargo test --locked
cargo test --locked --test binary-authorization -- --ignored
cargo run --locked --example validate-auth-config   # prints AUTH_CONFIG_INVALID without approved keys
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --target x86_64-pc-windows-msvc -- -D warnings
python3 -B packaging/test-internal-dev-catalog.py && python3 -B packaging/test-internal-dev-provenance.py
```

`main` needs one review.

### 2.2 Packaging (`.github/workflows/safeagent-internal-dev.yml`, unsigned)

**Dispatch:** `gh workflow run safeagent-internal-dev.yml --ref main -f source_sha=<40-char sha> -f publish_to_dev_gcs=true|false`.
The inputs are defined at lines 5 and 9.

**Job `package`** (environment `safeagent-internal-dev`, line 18):

- It must be dispatched from `refs/heads/main` (line 44).
- `source_sha` must be an ancestor of `main` (line 60).
- It validates the auth config.
- It builds the Windows Inno Setup installer and the macOS `.pkg` (arm64 and x64).
- It runs a smoke test and writes `provenance.json`, which includes `binarySha256`.
- It uploads the artifact `safeagent-UNSIGNED-DEV-<sha>-<target>` (line 81).

**Job `publish-dev`** (environment `safeagent-internal-dev-publishing`, line 93) runs only when
`publish_to_dev_gcs` is true and the variable `SAFEAGENT_DEV_GCS_PUBLICATION_ENABLED` is
`'true'` (line 92). It:

- revalidates all three installers and generates the catalog (line 148);
- logs in to GCP through Workload Identity Federation (line 157);
- creates objects under `internal-dev/<version>/<sha>/` (`packaging/internal-dev-catalog.py:90`).

Uploads are immutable: an existing object stops the run (`internal-dev-catalog.py:4`). The
catalog is uploaded last (line 182).

**Catalog contract:** the catalog contains only the server's keys (`CATALOG_KEYS` and
`PACKAGE_KEYS`). Adding a field broke Dev downloads on 28 Nov
([release.md](../release.md) "Incident 28 Nov 2026").

**Known issue:** the Windows binary was not byte-reproducible between the 0.2.6 test run and
the 0.2.6 publish run. Always publish exactly the run you tested.

### 2.3 Verify, then switch Dev

1. Run `NUCLEUS_APPS_DIR=<nucleus-apps checkout> packaging/verify-dev-catalog.sh <version> <sha>`.
   It must print `VALID`. The version and sha regex is at `packaging/verify-dev-catalog.sh:7`.
2. Switch Dev. **Both** of these are required:
   - Add a new version of the Secret Manager secret `dev_quad_assessments`. This version
     survives redeploys.
   - On Cloud Run service `assessment-dev`, set `ASSESSMENT_V2_SAFEAGENT_VERSION` and
     `ASSESSMENT_V2_SAFEAGENT_SOURCE_COMMIT`.
3. Download the installer once through the real page. It must return HTTP 200.
4. Pilot gate: `safeagent-pilot.yml` with the `safeagent-pilot` environment. **That
   environment does not exist yet** ([readiness-gates.md](readiness-gates.md) "Pilot approval setup").

Dev currently serves 0.2.7. 0.2.8 and 0.3.0 have not been packaged yet.

### 2.4 Local end-to-end build (never ship this build)

```bash
SAFEAGENT_AUTH_PUBLIC_KEYS="<dev-preflight-20261016 key from env safeagent-internal-dev>,<local key>" \
SAFEAGENT_ALLOWED_EXTENSION_IDS=<local unpacked HIBu id> \
cargo build --release --locked
```

- Point the Chrome profile's `NativeMessagingHosts/com.kalvium.safeagent.json` at
  `target/release/safeagent`.
- **Gotcha:** `cargo test --release` rebuilds the binary without the allowlist. HIBu then gets
  `origin_rejected`.
- **HIBu local build:** needs `REALM=local`, `HIBU_LOCAL_TEST=true`, `SAFEAGENT_ENABLED=true`,
  `SAFEAGENT_PREFLIGHT_ENABLED=true`, and `HIBU_SAFEAGENT_COMPATIBILITY_JSON`. If any one is
  missing, the page shows a silent 5 s timeout.
- **Never set `SAFEAGENT_ALLOW_ANY_PARENT`.** It is test-only (`src/attestation.rs:101`).
  `validate-auth-config` refuses it (`examples/validate-auth-config.rs:42-43`).
- `safeagent --build-info` must print `parentCheck=enforced`.

### 2.5 Version policy

All of these must accept a version before it can ship:

| Where | Rule | Citation |
| --- | --- | --- |
| Catalog generator | `0\.[23]\.[0-9]+` | `packaging/internal-dev-catalog.py:14` |
| Provenance | `0\.[23]\.[0-9]+` | `packaging/internal-dev-provenance.py:33` |
| Catalog verifier | `^0\.[23]\.[0-9]+$` | `packaging/verify-dev-catalog.sh:7` |
| Assessment API (nucleus-apps) | `^0\.[23]\.\d{1,4}$` | `apps/assessment/src/modules/v2/safeagent/distribution.policy.js:11` |
| HIBu | `approvedAgentVersions` `["0.2.x","0.3.x"]` | HIBu `build/internal-dev-compatibility.json` (other repo; not re-read here) |

A 0.4.x release must update all five rows together. HIBu relays `close` only when `hello`
advertises `closeSupport`.

---

## 3. References we follow

| Topic | Official source | What we rely on |
| --- | --- | --- |
| Native messaging hosts and manifest format | <https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging> | HKCU and HKLM registry keys, `/Library/Google/Chrome/NativeMessagingHosts`, `/etc/opt/chrome/native-messaging-hosts`, `/etc/chromium/native-messaging-hosts`, `allowed_origins` without wildcards |
| Chrome policy `NativeMessagingUserLevelHosts` | <https://chromeenterprise.google/policies/native-messaging-user-level-hosts/> | On managed Chrome, admins can disallow per-user hosts. Our Windows install is per-user, so this policy would block it. |
| Chrome policy `NativeMessagingAllowlist` | <https://chromeenterprise.google/policies/native-messaging-allowlist/> | Admins can allowlist `com.kalvium.safeagent` on managed Chrome. |
| Apple notarization | <https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution> | Developer ID signing plus notarization removes the Gatekeeper block. We already sign with hardened runtime when an identity is set (`packaging/build-macos.sh:43`). |
| macOS Sequoia Gatekeeper | <https://developer.apple.com/news/?id=saqachfa> (6 Aug 2024) | Control-click no longer overrides Gatekeeper. Users must go to System Settings → Privacy & Security → Open Anyway. |
| `pkgbuild` / `productbuild` | Apple man pages | Used at `packaging/build-macos.sh:46-60` |
| SmartScreen | <https://learn.microsoft.com/en-us/windows/security/operating-system-security/virus-and-threat-protection/microsoft-defender-smartscreen/> | Files and certificates without established reputation get a warning |
| Smart App Control (SAC) | <https://support.microsoft.com/en-us/topic/what-is-smart-app-control-285ea03d-fa88-4d56-882e-6698afdb7003> | Unsigned or invalidly signed apps are blocked, with no per-app override. SAC can be turned off in Windows Security and is off on enterprise-managed devices. |
| Inno Setup | <https://jrsoftware.org/isinfo.php> | Confirmed as our installer builder: `ISCC.exe`, Inno Setup 6 (`packaging/build-windows.ps1:41-43`) |
| Azure Trusted Signing (now "Artifact Signing") | <https://learn.microsoft.com/en-us/azure/artifact-signing/overview> | Planned Windows code signing. **UNVERIFIED:** eligibility for an India-registered organization. |
| Debian packaging | <https://www.debian.org/doc/manuals/maint-guide/> | Experimental `.deb` built with `dpkg-deb` (`packaging/build-linux.sh:32-38,77`) |

---

## 4. Support and confidence matrix

| Platform | Installs | Chrome launches host | Authorize / grant | Device key | Close | Tested where | Confidence |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Windows 11, SAC off | Yes. SmartScreen warns; "More info → Run anyway". | Yes. Parent chain `chrome.exe → cmd.exe → safeagent.exe` (`src/attestation.rs:69`). | Yes | TPM-first CNG key. **KEY-01 BLOCKED:** the GCE vTPM cannot export a key (`0x80290407`); NOT_RUN on hardware ([pilot-release-validation.md](pilot-release-validation.md):70). | **UNVERIFIED.** WM_CLOSE path exists (`src/close.rs:227`); never run on any device. | GCE VM `layer3-win-test`: silent upgrade passed; 0.2.7 caught a renamed Getscreen app | Medium |
| Windows 11, SAC on | **Blocked.** SAC blocks unsigned apps with no override (Microsoft doc above). The 1 Dec report matched this: install, then failure to run, with SAC pop-ups. | — | — | — | — | Field report only | Blocked until signed |
| Windows 10 | **UNVERIFIED** | **UNVERIFIED** | **UNVERIFIED** | **UNVERIFIED** | **UNVERIFIED** | Not tested | Low |
| macOS 15+ arm64 | Yes. "Open Anyway" under Privacy & Security. | Yes (Team ID check) | Yes | Secure Enclave on signed builds; `unavailable` on unsigned builds | Yes. ChatGPT closed in 253 ms on 0.3.0. | Real M-series Mac: full local E2E (Device Check, close, heartbeats, pause/resume/submit); 0.2.5→0.2.7 upgrade with no keychain prompt | High (unsigned caveats apply) |
| macOS x64 | **UNVERIFIED** on a device | **UNVERIFIED** | **UNVERIFIED** | Secure Enclave only on T2 Macs (**UNVERIFIED**) | **UNVERIFIED** | CI only (`safeagent-ci.yml:21-23`) | Low |
| Linux (experimental) | `.deb` installs (CI, `safeagent-ci.yml:84-91`) | Launches, but the parent is never trusted (`src/attestation.rs:366` test `linux_parent_never_trusted`) | `auth_unavailable` by design | None (`NoKey`, `src/attestation.rs:297-298`) | No | CI; one Linux Chrome tester on 28 Nov | **Blocked** |

Linux is also left out of the download catalog. The server's distribution policy accepts only
`macos` and `windows` (`distribution.policy.js:21-23,32` in nucleus-apps).

---

## 5. Browser gates (critical)

There are three independent gates. All three must pass:

1. **HIBu must be present.** HIBu is distributed only through the Chrome Web Store, and
   SafeAgent accepts only the extension IDs compiled into its allowlist (`src/lib.rs:604`).
   Firefox and Safari cannot install it.
2. **The host manifest must be in Chrome's location.** We register the host only under Google
   Chrome's paths (`packaging/windows.iss:32`, `packaging/build-macos.sh:30`). Other browsers
   read their own paths, so they never find SafeAgent. Linux is the exception: the `.deb` also
   writes to `/etc/chromium` (`packaging/build-linux.sh:48`).
3. **The parent process must be Google Chrome.** `is_chrome` (`src/attestation.rs:57-67`) checks:
   - **Windows:** signer `Google LLC` and image `chrome.exe` (lines 9, 63).
   - **macOS:** Team ID `EQHXZ8M8AV` and an app name starting with `google chrome` (lines 8, 65).
   - **Linux:** never trusted.

| Browser | Expected result | Basis |
| --- | --- | --- |
| Google Chrome stable (Win/macOS) | Works | Tested (section 4) |
| Chrome Beta, Dev or Canary | macOS: probably passes, because the name starts with "google chrome" and the Team ID is Google's. Windows: probably passes for `chrome.exe` signed by Google LLC. However, Beta/Canary read their own manifest locations, so the host may never be found. | **UNVERIFIED** |
| Microsoft Edge | Fails: manifest not found, and the parent is not Chrome | Code (gates 2 and 3); **UNVERIFIED** live |
| Brave, Arc, Opera, Vivaldi | Fails: the parent is not Google-signed Chrome | Code (gate 3); **UNVERIFIED** live |
| Chromium (Linux) | Launches, then fails closed | `src/attestation.rs:366`; `docs/evidence/linux-chromium-*` |
| Firefox, Safari | HIBu is absent | Gate 1 |

**What a student sees today on a non-Chrome browser:**

- HIBu (Layer 2) is missing, so the browser compatibility check fails.
- SafeAgent is never reached.
- The install page does not block the download first. A student can download the installer
  and still fail.

**Existing page-side detection:**

- `next-apps/student-next/src/components/kalvium-support/utils/device-info.ts:13-22` (nucleus-apps)
  parses the user agent and excludes `Edg`. It is used for support only.
- `packages/ui/.../layer3-readiness-controls.tsx:19-22` uses `userAgentData` only to preselect
  the OS.

**Recommendation:** the install page should hard-gate. It should allow only desktop Chrome on
Windows or macOS, and show "Use Google Chrome on Windows or Mac" before offering the download.
`userAgentData.brands` includes "Google Chrome" only on real Chrome, but brands can be spoofed.
Treat the check as a UX gate, not a security control; gate 3 remains the security control.

---

## 6. Distribution for pilots on personal laptops (no MDM)

| | macOS (unsigned) | Windows (unsigned) | Linux |
| --- | --- | --- | --- |
| First run | Gatekeeper block, then System Settings → Privacy & Security → **Open Anyway** (Control-click no longer works on Sequoia) | SmartScreen "Windows protected your PC" → **More info → Run anyway** | Not offered |
| Hard blocker | None known | **SAC on:** blocked, with no per-app override | Parent check fails closed |
| After signing | Developer ID plus notarization removes the Gatekeeper block | A signed binary still needs SmartScreen reputation (**UNVERIFIED** how fast with Trusted Signing). SAC accepts signed, reputable apps. | Separate project |

- **Do not tell students to turn off Smart App Control.** Turning SAC off lowers the security
  of the student's own machine. Microsoft lets users re-enable SAC on recent builds, but older
  builds required a reinstall. Instead, students with SAC on should use another device or
  wait for the signed build. The page also cannot detect whether SAC is on.
- **Force-installs:** Chrome can force-install HIBu only on managed Chrome, through the
  `ExtensionInstallForcelist` policy (**UNVERIFIED** in this repo). No Chrome policy can
  force-install a native host. The student must run our installer.
- **Planned flow (decided 1 Dec):**
  1. Add an install page in Student app → Assessment Corner, gated by the squad metadata key
     `SAFEAGENT_INSTALL_PILOT_ENABLED`.
  2. Add a download route without a slug. The current route requires a slug (nucleus-apps
     `distribution.service.js`).
  3. Add a **Check my device** button that runs HIBu `PREPARE`/`hello`.
  4. Store results in `boa.safeagent_install_checks` (client-reported), with a Redash view.
  5. Linux students see "not supported yet".

**Growth-hour pilot checklist:**

1. [ ] Dev serves a version that passed `verify-dev-catalog.sh` → `VALID`, plus one real
   download returning 200.
2. [ ] The squad flag is on for exactly one squad. Students use Chrome stable and HIBu is
   installed.
3. [ ] A support call is open. The facilitator has this guide's section 4 and the log paths:
   - Windows: `%LOCALAPPDATA%\Kalvium\SafeAgent\safeagent.log`
   - macOS: `~/Library/Logs/Kalvium/safeagent.log`
4. [ ] Every student installs, then clicks **Check my device**. Record OS, Chrome version, SAC
   state (asked verbally) and result.
5. [ ] Treat failures as data, not as student blockers. Watch the 60 preflights/hour rate limit
   when students retry.
6. [ ] Afterwards, review the Redash results and update section 4.

---

## 7. Open items and decisions

| Item | Owner | Notes |
| --- | --- | --- |
| Code-signing enrolment | Business owner | D-U-N-S number; Apple Developer Program USD 99/yr (~1–2 weeks); Azure Trusted Signing Basic USD 9.99/mo (**UNVERIFIED:** India eligibility) |
| Windows TPM verification (KEY-01/KEY-03) on a physical laptop | Engineering | Blocked on GCE vTPM |
| Windows `close` on real hardware; Windows 10 pass; macOS x64 device pass | Engineering | Section 4 gaps |
| Server-side verification of signed results (B13) | Engineering | Results are still `client_reported` |
| Linux plan (size L) | Engineering and owner | Two pieces: a parent check (`/proc/<ppid>/exe` → `/opt/google/chrome/chrome`) and a file-based device key with mode 0600 |
| Graceful close on macOS | Engineering | Today `close` sends SIGTERM, so unsaved work can be lost. The consent dialog warns the student. |
| Hardening decisions | Engineering | Use an admin (machine-wide) installer; recommend Chrome policy `NativeMessagingUserLevelHosts=false` for managed fleets; keep the Chrome-only parent check |
| Repo admin | Repo admin | Fix the stale `macos-14` required check; create the `safeagent-pilot` environment |
| Packaging 0.3.0 to Dev | Engineering | Not packaged yet; follow section 2.3 |
