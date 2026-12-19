# Consented executable close — SafeAgent 0.3.4

The existing signed close command can now close eligible user programs behind the two
executable findings, even when the programs are absent from the named application catalog.
This uses shared close-selection logic on Windows, macOS and experimental Linux. It does
not terminate every background process or establish which processes an assessment requires.

## Selection and protections

The exact grant labels are:

- Unsigned programs running
- Programs running from Downloads, Desktop, Documents or Temp

A process must match the requested finding, belong to the agent's user, have a known
executable identity, and pass existing app eligibility and protection rules. An unsigned
program can be closed even when its name is not in the catalog. A signed program in a
flagged user folder can match the second label. An inaccessible/unknown signature does
not authorize executable-scope termination.

SafeAgent, ancestors, Chrome/Chromium/Edge and helpers, OS-location images, verified Apple
code, other users, and ineligible background helpers remain protected. There is no page-
supplied PID, wildcard close command, privilege elevation, or file deletion. One PID that
matches several labels is signaled once. Start time and executable path are checked again
before polite close and while waiting before force close. OS APIs still impose a residual
race; these observations do not provide atomic process-instance ownership.

The existing consented SIGTERM/WM_CLOSE and force-close deadlines remain. macOS/Linux
SIGTERM is not a GUI save prompt: unsaved work can be lost. Failed or protected matches
can remain in a fresh observation; closed labels describe eligible targets, not a clean
machine. The Student UI must rescan and explain notFound/stillRunning outcomes.

## Platform identity

Windows uses the existing offline Authenticode/catalog checks. macOS uses Security.framework
and now recognizes Apple-signed components without a Team ID using the Apple signing
requirement. Genuine Google Chrome code-sign clones are exempted from the folder heuristic
only after verifying the Google Team requirement against the complete clone bundle. A
clone-like name/path or signer metadata alone does not qualify.

Linux has no equivalent publisher code signature in this implementation: the existing
classifier uses Debian package ownership, reporting unmanaged executables as unsigned when
the package database is available and unknown otherwise. Linux remains experimental; this
change does not change its parent authorization, device-key, or overlay support boundaries.
Do not promote Linux results to equivalent trusted Windows/macOS evidence.

## Companion changes and rollout

1. Review native, HIBU, Assessment API and Student compatibility together. Keep existing
   production enablement unchanged. HIBU must already relay signed close grants and accept
   category unverified; no new message/grant fields are introduced here.
2. Require SafeAgent 0.3.4 or later for the expanded executable close scope. Older versions
   can return notFound. Deploy the API's exact-label authorization and the shared Student
   UI changes together; the button's existence alone does not authorize these labels.
3. In Required mode, include these executable findings in the existing confirmation and
   honor proctor waivers. Other unverified findings must not inherit close permission.
   Keep app names as bounded on-device display hints rather than persisted server data.
4. Validate on disposable, consenting Windows/macOS devices and an explicitly experimental
   Linux device. Packaging, install, production enablement and real process termination
   are separate steps; unit tests must not terminate the developer's running applications.

Read-only identity checks should confirm the demonstrated Apple updater and Chrome clone
no longer produce their previous false positives. Test camera, microphone, fullscreen,
browser helpers, accessibility accommodations, and SafeAgent continuity during the real
device pilot. Passing process-selection tests does not certify every hardware dependency.

## Verification and operations

Automated coverage includes requested-scope matching, unknown signatures, overlapping
catalog/executable labels, browsers, self/ancestors, OS locations, other users, and background
helpers. Native tests preserve grant binding, expiry, replay and purpose isolation. UI/API
tests cover explicit consent, exact labels, proctor waivers, protected/no-target outcomes,
and a fresh post-close observation.

Monitor existing close latency/outcome, preflight success and error rates, repeated findings,
API traffic, and device-probe saturation by OS/agent/bridge version. Alert on sustained fleet
failures or protected-process regressions, not each student's unknown program. Do not log
names, PIDs, paths, arguments, tokens or process inventories. No per-process backend requests
or new server storage are introduced. Signature lookups remain cached per scan by image path;
the additional strict macOS checks are restricted to relevant candidates.

Rollback the API/UI executable-label permission and return to catalog-only close. Preserve
the existing native safety and grant checks, retain accurate unresolved findings, and use
the proctor support flow. Do not silently label an unavailable scan as clean.
