# macOS student-facing system apps (0.3.8)

**Off by default.** Findings are reported only by builds compiled with
`SAFEAGENT_MACOS_SYSTEM_APPS=true`. Packaging workflows do not set it.

## Behavior

Device Check reports Music and Terminal running as the current user. Finder
normally runs continuously as the macOS desktop shell, so process presence is
not a useful restriction. Only its ordinary visible windows are reported.
Closing those windows clears the finding without quitting or relaunching Finder.

Identification requires an exact canonical executable path, Apple signing
identity and the corresponding signing identifier. Names and translations never
authorize a match. Other Apple apps, background helpers and system daemons retain
their existing exclusions. The new findings use `system-app`:

| ID | Label | Count |
| --- | --- | --- |
| `application:apple-music` | `Apple Music` | `processCount` |
| `application:terminal` | `Terminal` | `processCount` |
| `application:finder` | `Finder windows` | `windowCount` |

Finder reuses the existing CoreGraphics snapshot and per-owner identity cache.
Only layer-zero Finder windows count; the desktop and icon layers do not. This
inherits the existing visible/current-session limitations: hidden/minimized
windows and other desktops may be missed. No titles, file names, window contents
or screenshots are read, and no permissions are requested. Missing owner PID/image
or Finder layer metadata keeps the window capability in error. An unverifiable
target app identity/ownership keeps process coverage in error, preserving partial
findings rather than claiming the device is clear.

## Manual remediation and integration gate

Students save their work and quit Music or Terminal normally. For Finder they
close its open windows, then run Device Check again. These observations never
authorize terminating an Apple process; native close protections remain intact.

The new category requires coordinated receiver updates before release:

1. HIBu accepts and preserves `system-app` findings, including their exact labels.
2. Assessment UI/API accept the category as a finding subject to existing paper
   policy and waivers, display manual instructions, and never offer an automatic
   close or issue close grants for it. Existing advisory/required modes remain
   controlled by the paper's settings.
3. Package the reviewed agent only after receiver tests and a consented Dev
   acceptance test on an authorized Mac pass. Do not update an active assessment.

An older HIBu rejects this category, so a source merge alone is not rollout
approval. No installer is built/installed or deployment flag changed by this PR.
Rollback uses the prior approved agent package outside an assessment, while
retaining additive receiver support for old and new findings.

## Validation and operational behavior

Fixture tests cover exact identity/path matching, localization independence,
unavailable identities, other users' processes, Finder's background shell,
ordinary Finder windows, desktop exclusion, partial metadata and unchanged
termination protections. The normal test suite, formatter and Clippy remain required.

Before release, run a consented Device Check with each app open, then after
quitting Music/Terminal and closing Finder windows. Finder's remaining background
process must not prevent a clear result. Repeat without Screen Recording
permission; layer-zero detection must work without prompting. Check that an
incomplete snapshot stays visibly unavailable rather than clean.

Existing signed findings carry only stable labels and counts. Existing probe
status and support traces expose errors; do not log user paths, window titles or
process inventory. Processing remains linear in the existing process/window
snapshots with three fixed app rules, no additional scan, dependency, network,
database or storage workload.
