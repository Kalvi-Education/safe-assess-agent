# SafeAgent 0.3.0 — what shipped

## Grant-authorized close
- New `close` command (see [protocol.md](../protocol.md#close-030)); hello advertises
  `closeSupport: {contractVersion: 1, grantVersion: 3}` so HIBu/pages can detect it.
- Grant purpose `assessment-close`, TTL ≤60 s, one-shot, labels-only scope; cross-purpose with
  preflight rejected both ways.
- Polite then forced: SIGTERM → ≤5 s → SIGKILL → ≤2.5 s (≤7.5 s, within the 8 s budget) on
  macOS/Linux; `WM_CLOSE` then `TerminateProcess` on Windows.
- Exclusions: own pid and parent chain (incl. `cmd.exe` on Windows), other users, OS locations,
  Apple-signed processes, SafeAgent, Chrome/Chromium/Edge and helpers; overlay/display/unverified
  labels are never closed (`notFound`).
- Signed reply `closeResult:{closed,stillRunning,notFound}`; no PIDs or paths. Trace line
  `exit ok total=..ms steps=hello:..ms,close:..ms` in `safeagent.log`.

## Detection fixes
- macOS catalog matches only `X.app/Contents/MacOS/<exe>`; rejects `Application Support`, `.appex`,
  `/Helpers/` and bundles nested in another bundle's Contents. Fixed live false positives (WhatsApp
  ServiceExtension, Grammarly helper/update service — launchd-respawned, so closing would loop).
- Processes in OS locations or Apple-signed are never catalog-matched (Apple `CoreParsec.framework/…/parsecd`
  matched the Parsec entry; real `/Applications/Parsec.app` still matches).
- Overlay probe skips system owners (Window Server, Dock, Control Center, Notification Center,
  SystemUIServer, Spotlight, loginwindow, TextInputMenuAgent, Wallpaper) by owner name only; the
  menu bar (Window Server, layer 24) flagged on every Mac before.
- Capture-exclusion is skipped without Screen Recording permission (`CGPreflightScreenCaptureAccess`,
  never requested): without permission CGWindowList reports other apps' windows as `sharing=none`
  (verified: same program, 0 hidden with permission vs 6 hidden as a launchd job without it).
  The capability reports `LIMITATION_NO_CAPTURE_PERMISSION`; the layer-based check still runs.

## Validation
- Live Mac E2E: closed 7 apps (ChatGPT, Cursor, Grammarly, Perplexity, Comet, WhatsApp, Windsurf)
  in ~900 ms; Device Check showed only real findings; close from the in-test pause screen worked.

## Residual risks
- No NSRunningApplication: macOS apps receive SIGTERM, not a native quit, so apps do not show their own "save changes?" prompt and unsaved work in them may be lost. Integrators must ask for consent first (the Student app's confirm dialog says "Unsaved work in these apps may be lost"). Windows sends `WM_CLOSE` to top-level windows only; windowless processes are force-closed after the 5 s polite wait.
- Windows close untested on real hardware/VM.
- Builds are unsigned and un-notarized (Gatekeeper / Smart App Control).
- Without Screen Recording permission, capture-exclusion is reported as unchecked.
- In-test heartbeats carry categories only, not labels.
- Cross-repo dependency: ship together with HIBu Kalvi-Education/hibu#34 (accepts 0.3.x, requires `closeSupport` before relaying close) and Kalvi-Education/nucleus-apps#9115 (backend accepts 0.3.x, issues `assessment-close` grants). Dev stays on 0.2.7 until all three merge and `verify-dev-catalog.sh` passes.
- KEY-01 (TPM) unverified; signed results not yet verified server-side (`client_reported`).
