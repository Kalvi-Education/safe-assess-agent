# Design: Device Check UX release (SafeAgent 0.3.0 + HIBu + Assessment API)

Status: **historical design record** — implemented in SafeAgent 0.3.0 (#17), HIBu #33/#34, nucleus-apps #9115; see `docs/release-0.3.0.md` for what actually shipped. One integrated release, tested end to end on Dev before any part
goes further. Owner: Ayush.

## Why

Dev internal pilot 28 Nov 2026 (7 testers, HIBu 1.7.14, Chrome 158): 2 of 7 reached a ready
check. Causes: broken installer downloads (fixed), `hello` timeouts we could not explain (0.2.8
adds a trace), and a manual "close every app yourself" step. Students lose exam time hunting for
processes, and unnamed findings ("Unsigned programs running") give them nothing to act on.
Reference: HackerRank Desktop App offers **"Force Close All Apps"** with a data-loss warning.

## Goals

1. One button closes the apps the check found, with explicit consent.
2. Findings the student cannot act on do not dead-end them.
3. Every failed check shows a support code and records why it failed.
4. Install happens before exam day; updates are prompted, not discovered at Begin.

Non-goals: lockdown/kiosk mode, closing arbitrary or system processes, kernel-level controls.

## 1. Student flow

```
Device Check result
 ├─ Must close (named apps: remote access, AI assistants, recorders, overlays, communication)
 │     [Close these apps and continue]  → consent dialog → close → automatic re-check
 ├─ Acknowledge (unnamed/environmental: unsigned count, user-folder programs, VM, multi-display*)
 │     [I understand, continue]          → recorded with the attempt
 └─ All clear → Begin enabled
```
*Multiple displays stay per-paper policy (existing External Hardware Check).

Consent dialog (exact text to be reviewed by Ayush):

> SafeAgent will close these apps on this device: **AnyDesk, ChatGPT, Discord** (3).
> Unsaved work in these apps may be lost. This action is recorded for this assessment.
> **[Close apps]** [Cancel]

After closing: automatic re-check. Anything still running is listed as "Could not close: close it
manually, then check again".

## 2. SafeAgent 0.3.0: `close` command

- **Scope:** closes only processes whose identity matches a **catalog entry that the same
  connection reported in its last signed observation** and that the signed close grant names.
  Never: SafeAgent, its parent Chrome, HIBu, OS processes (Windows dirs; Apple platform binaries),
  or anything matched only by the unsigned/user-folder counts.
- **Authorization:** new grant purpose `assessment-close` (Ed25519, same key ring, ≤60 s, one use,
  bound to `agentInstanceId`, challenge, `preflightId`, and the exact list of finding ids to close).
  Without it the command returns `UNAUTHORIZED`. Parent check (`UNTRUSTED_PARENT`) still applies.
- **Order:** polite close, wait up to 5 s, then force:
  - Windows: `PostMessageW(WM_CLOSE)` to the app's top-level windows (`EnumWindows` +
    `GetWindowThreadProcessId`), then `TerminateProcess`, then `WaitForSingleObject`.
  - macOS: `NSRunningApplication terminate`, then `forceTerminate`; non-GUI helpers get `SIGTERM`
    then `SIGKILL`.
  - Linux: unsupported (experimental; never trusted).
- **Reply (signed, same format as results):** per finding id: `closed | still_running |
  not_found | refused(protected)`, then a fresh observation. The audit record is the signed reply.
- **Safety:** per-process access errors are reported, never escalated. No elevation.
  Same-user processes only.
- **Protocol:** additive command on wire protocol 2. `hello.preflightSupport` gains
  `closeSupport: {contractVersion: 1}` so HIBu and the page only offer the button when supported.

## 3. HIBu (hibu#33)

- Relay `CLOSE_ASSESSMENT_APPS` page → native `close`, same port and timeouts (15 s).
- **Failure details on every unavailable result:** `step` (`connect|hello|grant|observe|close|
  complete`), Chrome `lastError` text bucketed into a fixed enum (`host_not_found|start_failed|
  host_exited|forbidden|comm_error|other`), agent version, HIBu version, OS, elapsed ms.
- Forward the server's 429 message instead of mapping it to `auth_unavailable`.
- Approved family must accept `0.3.x` (currently `0.2.x` only): **requires a HIBu release**.

## 4. Assessment API + page (nucleus-apps)

- `POST …/preflights/:id/close`: issues the signed `assessment-close` grant for the finding ids
  the student consented to. Rate-limited like preflights.
- Store the close audit: finding ids, per-id outcome, timestamp. Visible in ACC/BOA.
- **Acknowledge-and-continue:** per finding class, configurable per paper. Default: named apps =
  must close; unsigned/user-folder/VM = acknowledge. `requiredCheckOutcome` accepts a ready check
  whose remaining findings are all acknowledged. The acknowledgement is stored with the attempt.
- **Failure record:** extend the preflight result with the HIBu failure details and a support code
  shown to the student (`SA-` + 6 chars of the preflight id). ACC search by support code.
- Feature setting per paper, **default off** in Prod; on for Dev pilot papers.

## 5. Distribution and updates

- Pre-install before exam day via campus channels + the HIBu setup page (already detects
  missing/outdated and prompts).
- Updates: raising `ASSESSMENT_V2_SAFEAGENT_VERSION` triggers "out of date, download the latest"
  at Check (verified in installed HIBu 1.7.14). In-place upgrade; no uninstall.
- Release gate: `packaging/verify-dev-catalog.sh` VALID + one real page download (HTTP 200)
  before switching Dev.
- Signing (parallel, business): Apple Developer Program, Microsoft Trusted Signing or OV/EV.
  Windows 11 Smart App Control blocks unsigned code outright.

## 6. Dev test plan (one pass, real devices)

| ID | Case | Expect |
|---|---|---|
| U1 | Fresh install from page download (Mac arm64, Mac x64, Win x64) | Installs; Check runs |
| U2 | 0.2.8 installed, Dev requires 0.3.0 | "Out of date" + download; in-place upgrade |
| U3 | AnyDesk + ChatGPT running → Close button | Both closed, re-check clear, Begin enabled |
| U4 | App with unsaved document | Polite close shows the app's own save prompt; force after 5 s |
| U5 | Protected/other-user process found | `refused`, listed for manual close; nothing escalated |
| U6 | Only "unsigned programs" finding | Acknowledge button; Begin enabled; recorded |
| U7 | Close without consent / replayed close grant | `UNAUTHORIZED` / `CHALLENGE_REUSED`; nothing closed |
| U8 | Kill SafeAgent mid-close | Unavailable; nothing reported as clean |
| U9 | Any failure | Support code shown; ACC shows step + reason |
| U10 | 25 rapid checks | No 429 dead-end (#9101) |

## 7. Effort and order (estimate)

| Step | Repo | Estimate |
|---|---|---|
| SafeAgent `close` (Win + Mac) + tests | safe-assess-agent | 1 day |
| API close grant, audit, acknowledge, failure record | nucleus-apps | 1 day |
| Page dialog + acknowledge UI + support code | nucleus-apps | 0.5 day |
| HIBu relay, failure details, 0.3.x family, release | hibu | 0.5 day + store review for Prod |
| Dev end-to-end pass (section 6) | all | 0.5 day |

## Decisions needed

1. Consent dialog wording (section 1).
2. Default classes: named apps must close; unsigned/user-folder/VM acknowledge. Agree?
3. Version: **0.3.0** (new behaviour) with HIBu accepting `0.3.x`. Agree?
4. Polite-close wait: 5 s?
