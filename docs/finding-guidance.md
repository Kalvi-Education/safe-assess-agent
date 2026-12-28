# Executable and overlay finding guidance (0.3.5)

The student needs to identify a flagged app and understand how to close it. A
folder location alone does not prove malicious behavior, and genuine macOS system
panels must not block an assessment because their display names are localized.

## Executables in user folders

The existing `executable:user-writable-path` finding retains its exact label,
process count and `displayNames` contract. The native agent now emits at most five
deduplicated, sanitized short process names. No absolute paths, command lines,
PIDs, file contents or additional process inventory are exposed. Names can be
shortened and are a sample when more processes match.

The HIBu relay must include this exact finding ID alongside the unsigned and
high-risk executable IDs when forwarding display details. It trims and
deduplicates names, rejects paths/control characters, and preserves an unresolved
finding if names are unavailable. Old agents that omit names remain supported.

Student UI should show the names and manual instructions: save work, quit the app
normally, or search the helper name in Activity Monitor on Mac / Task Manager on
Windows. The close confirmation should repeat the bounded names and explain that other
eligible matching programs may also close. Close grants continue
to select only the existing observed labels, never names, arbitrary paths or PIDs.
The existing native close eligibility and same-user, identity, browser, system,
self and ancestor protections remain unchanged. A fresh authorized scan decides
readiness after a close attempt.

Names remain only in the consented browser UI. The API still receives minimized
categories and labels; no new stored fields, logging of names, network calls or
database migrations are required.

## Chrome for Testing

The main Google Chrome for Testing executable has a separate restricted finding
(`application:chrome-for-testing`, category `editor`). The student sees the full
product name under Browser automation. A shortened name in an unsigned-program
hint cannot identify the browser or authorize a close. Background Crashpad and
testing browser helpers are omitted from the unsigned and user-folder groups
when the native process check identifies them as background components. Ordinary
Chrome and the assessment browser's process tree keep their close protections.

## macOS system overlays

CoreGraphics supplies the owning PID, layer and sharing metadata. Ownership is
classified once per PID per scan using the native executable path and signature.
Apple-verified images in OS locations are system UI; genuine Google Chrome keeps
the existing browser exemption. Their windows count as scanned without producing
overlay findings. Control Center / Control Centre and other translations therefore
have the same result.

Display names never authorize an exemption. Other or unverifiable elevated
windows remain findings, with bounded names where available. Missing window
metadata still reports incomplete coverage. The probe does not request Screen
Recording permission, capture pixels or read window titles.

## Verification and rollout

Native regression tests cover folder names/counts/privacy, localized Apple UI,
unverified/non-system images, unknown owners, ordinary elevated windows and partial
metadata. Relay tests cover the exact folder ID, absent names, bounded names and privacy filtering. UI tests
cover the guidance, consent dialog and unchanged label-based close requests.

Build the agent and HIBu, then reload the local extension. In signed Google Chrome,
run a consented Device Check with Control Centre open and closed; verified system
UI should not appear as an overlay. Test a benign app started from Downloads or
another supported user folder: its name should be visible before any close is
confirmed. Confirm only after saving work. Protected processes may remain, so
recheck rather than treating a close result as a clean scan.

No installer, rollout flag or production configuration is enabled by this change.
Rollback replaces the agent with the prior approved package and reverts the HIBu
and UI guidance patches together; signed authorization is unchanged.
