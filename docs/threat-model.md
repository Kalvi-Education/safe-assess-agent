# SafeAgent threat model

Public document. No incident details, student data or tool-specific evasion notes belong
here; record incidents in the private Kalvium incident store and link only the technique
class below.

## Assumption

The student owns the device and may have administrator rights. Anything on the device
(binary, files, memory, local keys) can be read or modified. Security therefore comes from
the **server verifying signed, bound results**, not from hiding the local channel.

## Technique classes

| Class | Examples | SafeAgent signal | Status |
|---|---|---|---|
| Remote control | AnyDesk, TeamViewer, RDP | Process name/signer, remote session flags, installed services | 0.2.1 name; 0.2.2 signer, session, services |
| Renamed binary | Signed remote tool renamed to a benign name | Authenticode signer, version-info company/original filename | 0.2.2 (Windows); macOS Team ID planned |
| Self-built / unsigned tool | Script or packed executable | Unsigned and user-writable-path counts | 0.2.2, needs HIBu category |
| Automation runtime | Python/Node-driven screen reading and input injection | Runtime process catalog; signer match | 0.2.2 |
| Local AI model | Ollama, LM Studio | Catalog name + signer | 0.2.1 name; 0.2.2 signer where listed |
| Hidden overlay | Capture-excluded or non-activating topmost windows | Window affinity and extended styles | 0.2.1 |
| Synthetic input | Injected mouse/keyboard | Injected-input flag counting | Proposed; consent text needed |
| Screen capture by another app | DXGI / Graphics Capture | None reliable in user mode | Research |
| Hardware input emulation | USB HID device | None locally | Server-side behavioural signals only |
| Agent tampering | Patched or replaced SafeAgent | Signed results, self-reported hash, server build allowlist | 0.2.5 agent side; server verification pending |
| Fake page result | Page posts "ready" without SafeAgent | Server verifies agent signature | 0.2.5 agent side; server verification pending |
| Launch outside Chrome | Terminal or wrapper invokes the host | Parent check: signed Chrome required (`UNTRUSTED_PARENT`) | 0.2.5 |

## What a valid signature does and does not prove

- It proves the result came from the process holding that install's device key, unmodified in
  transit, bound to this preflight/session, challenge and connection.
- It does **not** prove the agent is untampered. `selfHash` and `parent` are self-reported by the
  same process; a patched agent can report the expected values and still sign.
- Non-exportable keys stop copying the key off the device. They do not stop another process
  running as the same user from asking the OS to sign with it.
- Unsigned macOS builds have no key at all: every macOS pilot result is unsigned.

## Linux (experimental)

Linux has no publisher code signatures or user-mode key store comparable to CNG/Secure Enclave,
so both checks are deliberately weaker than on Windows/macOS:

- **Parent check:** the direct parent's `/proc/<ppid>/exe` must be exactly
  `/opt/google/chrome/chrome` (Google Chrome stable package), and that file and every directory up
  to `/` must be owned by root and not group/other-writable. Chromium, Beta/Dev/Canary, snap,
  flatpak, deleted binaries and orphaned hosts (ppid 1) are refused. This proves a path and owner,
  not a signature: root (an admin student) can replace that binary or spoof the check, the same
  class as an admin bypass elsewhere. Chrome launches hosts directly via fork/exec, so no
  intermediate process is walked.
- **Device key:** software ECDSA P-256 in `$XDG_DATA_HOME/kalvium/safeagent/device-key` (fallback
  `~/.local/share/...`), dir `0700`, file `0600`, owned by the user. Wrong owner/mode/symlinks
  fail closed (unsigned result); the key is never repaired or regenerated. Any process running as
  that user, or root, can read and copy it. Results report `keyProtection: "software"`, the same
  value as the Windows software-KSP fallback, so the server can flag them.

## Residual risk

A patched agent on the student's own machine can still use that install's key to sign false
results. Remaining controls: periodic in-attempt checks, server-side consistency with Layer
1/2 signals, build allowlists, per-install revocation and human review. Findings are review
signals, never automatic penalties.
