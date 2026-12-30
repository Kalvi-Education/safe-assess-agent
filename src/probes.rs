use crate::signing::{Executable, Signature};
use serde::Serialize;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    Available,
    Unsupported,
    Error,
    NotChecked,
}

#[derive(Debug, Serialize)]
pub struct Capability {
    pub status: Status,
    pub limitation: &'static str,
}

#[derive(Debug, Serialize)]
pub struct Capabilities {
    pub processes: Capability,
    pub displays: Capability,
    pub overlays: Capability,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    pub category: &'static str,
    pub label: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub display_names: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_count: Option<usize>,
    /// Preflight-only, on-device display: matching processes with PID and autostart source so
    /// the student can end them in Task Manager / Activity Monitor / `kill`. Not signed, and
    /// cleared from every non-preflight reply like `display_names`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub processes: Vec<ProcessRef>,
}

/// One running process behind a finding. No path, arguments or user data.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ProcessRef {
    pub name: String,
    pub pid: u32,
    /// Where the program is registered to start automatically (e.g. "Registry Run key (HKCU)").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autostart: Option<String>,
}

/// Per-finding cap on listed processes.
pub const MAX_PROCESSES: usize = 10;

pub(crate) fn add_display_name(names: &mut Vec<String>, name: &str) {
    if names.len() >= 5 {
        return;
    }
    if let Some(name) = clean_name(name) {
        if !names.contains(&name) {
            names.push(name);
        }
    }
}

/// Short, path-free, control-free process name; `None` when nothing displayable remains.
pub(crate) fn clean_name(name: &str) -> Option<String> {
    if name.contains(['/', '\\']) {
        return None;
    }
    let name: String = name
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(24)
        .collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_owned())
}

const PROCESS_LIMITATION: &str = "Visible process names plus fixed-name remote-access service lookups and the Windows remote-session flag; exact catalog matches are not verified identities or evidence of active use. Hidden, renamed, inaccessible and browser-hosted applications may be missed; services that cannot be queried are not reported. Preflight replies list flagged processes by short name, PID and autostart location for on-device display; no executable paths, arguments, service inventory or full process inventory are returned.";
const DISPLAY_LIMITATION: &str = "Active logical displays only; mirrors, virtual displays and physical monitors cannot be reliably distinguished. A single display does not exclude external capture.";

pub fn capabilities() -> Capabilities {
    let supported = cfg!(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux"
    ));
    Capabilities {
        processes: Capability {
            status: if supported {
                Status::NotChecked
            } else {
                Status::Unsupported
            },
            limitation: PROCESS_LIMITATION,
        },
        displays: Capability {
            status: if supported {
                Status::NotChecked
            } else {
                Status::Unsupported
            },
            limitation: DISPLAY_LIMITATION,
        },
        overlays: Capability {
            status: if cfg!(any(target_os = "macos", target_os = "windows")) {
                Status::NotChecked
            } else {
                Status::Unsupported
            },
            limitation: crate::overlays::LIMITATION,
        },
    }
}

pub(crate) const CHROME_FOR_TESTING: &str = "Google Chrome for Testing";

// Exact executable basenames, not substring matches against private paths.
const APPLICATIONS: &[(&str, &str, &str, &[&str])] = &[
    ("anydesk", "remote-desktop", "AnyDesk", &["anydesk"]),
    (
        "teamviewer",
        "remote-desktop",
        "TeamViewer",
        &["teamviewer", "teamviewer_service", "teamviewer_desktop"],
    ),
    ("rustdesk", "remote-desktop", "RustDesk", &["rustdesk"]),
    // Names from the vendor installers (Nov 2026): Windows getscreen.exe, macOS Getscreen.me.app,
    // Linux /opt/getscreen.me/getscreen.me.
    (
        "getscreen",
        "remote-desktop",
        "Getscreen.me",
        &["getscreen", "getscreen.me"],
    ),
    (
        "chrome-remote-desktop",
        "remote-desktop",
        "Chrome Remote Desktop",
        &["remoting_host", "remotedesktophost"],
    ),
    (
        "vnc",
        "remote-desktop",
        "VNC",
        &["vncserver", "tvnserver", "winvnc"],
    ),
    (
        "rdp",
        "remote-desktop",
        "Remote Desktop client",
        &["mstsc", "msrdc"],
    ),
    (
        "cluely",
        "ai-assistant",
        "Cluely",
        &["cluely", "cluely helper", "cluely helper (renderer)"],
    ),
    (
        "interview-coder",
        "ai-assistant",
        "Interview Coder",
        &["interview-coder", "interviewcoder"],
    ),
    ("chatgpt", "ai-assistant", "ChatGPT", &["chatgpt"]),
    (
        "claude",
        "ai-assistant",
        "Claude",
        &["claude", "claude helper", "claude helper (renderer)"],
    ),
    ("ollama", "ai-assistant", "Ollama", &["ollama"]),
    (
        "final-round-ai",
        "ai-assistant",
        "Final Round AI",
        &["final round ai", "finalroundai"],
    ),
    (
        "lockedin-ai",
        "ai-assistant",
        "LockedIn AI",
        &["lockedin ai", "lockedinai"],
    ),
    (
        "perplexity",
        "ai-assistant",
        "Perplexity",
        &["perplexity", "perplexity helper"],
    ),
    ("copilot", "ai-assistant", "Microsoft Copilot", &["copilot"]),
    (
        "lm-studio",
        "ai-assistant",
        "LM Studio",
        &["lm studio", "lmstudio"],
    ),
    (
        "obs",
        "screen-recorder",
        "OBS Studio",
        &["obs", "obs64", "obs32", "obs-studio"],
    ),
    ("sharex", "screen-recorder", "ShareX", &["sharex"]),
    ("loom", "screen-recorder", "Loom", &["loom", "loom helper"]),
    ("zoom", "communication", "Zoom", &["zoom", "zoom.us"]),
    (
        "discord",
        "communication",
        "Discord",
        &["discord", "discord helper", "discord helper (renderer)"],
    ),
    (
        "teams",
        "communication",
        "Microsoft Teams",
        &["teams", "ms-teams", "msteams"],
    ),
    (
        "slack",
        "communication",
        "Slack",
        &["slack", "slack helper", "slack helper (renderer)"],
    ),
    (
        "vscode",
        "editor",
        "Visual Studio Code",
        &["code", "code helper", "code helper (renderer)"],
    ),
    ("sublime", "editor", "Sublime Text", &["sublime_text"]),
    // Assistive tools that register global hotkeys or keep clipboard history.
    // Reported as "editor" so existing HIBU/backend category contracts accept them.
    ("raycast", "editor", "Raycast", &["raycast"]),
    ("alfred", "editor", "Alfred", &["alfred"]),
    (
        "keyboard-maestro",
        "editor",
        "Keyboard Maestro",
        &["keyboard maestro", "keyboard maestro engine"],
    ),
    (
        "bettertouchtool",
        "editor",
        "BetterTouchTool",
        &["bettertouchtool"],
    ),
    (
        "autohotkey",
        "editor",
        "AutoHotkey",
        &["autohotkey", "autohotkey64", "autohotkeyu64"],
    ),
    (
        "powertoys",
        "editor",
        "PowerToys",
        &["powertoys", "powertoys.run"],
    ),
    ("maccy", "editor", "Maccy", &["maccy"]),
    ("paste", "editor", "Paste", &["paste"]),
    ("ditto", "editor", "Ditto", &["ditto"]),
    ("copyq", "editor", "CopyQ", &["copyq"]),
    // Automation runtimes: script-driven screen reading and input injection run on these.
    (
        "python",
        "editor",
        "Python runtime",
        &["python", "pythonw", "python3", "py"],
    ),
    ("nodejs", "editor", "Node.js runtime", &["node"]),
    // 0.2.4 catalog expansion (26 Nov 2026): student-facing apps that must not run during an assessment.
    ("parsec", "remote-desktop", "Parsec", &["parsecd", "parsec"]),
    (
        "splashtop",
        "remote-desktop",
        "Splashtop",
        &[
            "srstreamer",
            "strwinclt",
            "splashtop business",
            "splashtop streamer",
        ],
    ),
    (
        "ultraviewer",
        "remote-desktop",
        "UltraViewer",
        &["ultraviewer_desktop", "ultraviewer_service"],
    ),
    (
        "zoho-assist",
        "remote-desktop",
        "Zoho Assist",
        &["zohoassist", "zaservice", "zoho assist"],
    ),
    (
        "supremo",
        "remote-desktop",
        "Supremo",
        &["supremo", "supremoservice"],
    ),
    (
        "getscreen",
        "remote-desktop",
        "Getscreen.me",
        &["getscreen"],
    ),
    (
        "quick-assist",
        "remote-desktop",
        "Quick Assist",
        &["quickassist"],
    ),
    (
        "remote-utilities",
        "remote-desktop",
        "Remote Utilities",
        &["rutserv", "rfusclient"],
    ),
    (
        "dwservice",
        "remote-desktop",
        "DWService",
        &["dwagent", "dwagsvc"],
    ),
    (
        "nomachine",
        "remote-desktop",
        "NoMachine",
        &["nxserver", "nxplayer", "nxnode"],
    ),
    (
        "jump-desktop",
        "remote-desktop",
        "Jump Desktop",
        &["jump desktop", "jumpclient", "jump desktop connect"],
    ),
    (
        "screens",
        "remote-desktop",
        "Screens",
        &["screens 5", "screens for mac"],
    ),
    (
        "windows-app",
        "remote-desktop",
        "Windows App (Remote Desktop)",
        &["windows app", "microsoft remote desktop"],
    ),
    ("gemini", "ai-assistant", "Google Gemini", &["gemini"]),
    ("grok", "ai-assistant", "Grok", &["grok"]),
    ("deepseek", "ai-assistant", "DeepSeek", &["deepseek"]),
    ("poe", "ai-assistant", "Poe", &["poe.com", "poe-desktop"]),
    ("jan", "ai-assistant", "Jan", &["jan.ai", "jan-app"]),
    ("gpt4all", "ai-assistant", "GPT4All", &["gpt4all"]),
    ("msty", "ai-assistant", "Msty", &["msty"]),
    ("comet", "ai-assistant", "Perplexity Comet", &["comet"]),
    (
        "parakeet-ai",
        "ai-assistant",
        "Parakeet AI",
        &["parakeet ai", "parakeetai"],
    ),
    (
        "sensei-ai",
        "ai-assistant",
        "Sensei AI",
        &["sensei ai", "senseiai"],
    ),
    (
        "aiapply",
        "ai-assistant",
        "AIApply Interview Buddy",
        &["interview buddy", "aiapply"],
    ),
    (
        "grammarly",
        "ai-assistant",
        "Grammarly",
        &["grammarly", "grammarly desktop", "grammarlyforwindows"],
    ),
    ("notion-ai", "ai-assistant", "Notion", &["notion"]),
    ("cursor", "editor", "Cursor", &["cursor"]),
    (
        "windsurf",
        "editor",
        "Windsurf / Devin",
        &["windsurf", "devin"],
    ),
    ("zed", "editor", "Zed", &["zed"]),
    (
        "antigravity",
        "editor",
        "Google Antigravity",
        &["antigravity"],
    ),
    (
        "jetbrains",
        "editor",
        "JetBrains IDE",
        &[
            "idea64",
            "idea",
            "pycharm64",
            "pycharm",
            "webstorm64",
            "webstorm",
            "clion64",
            "goland64",
            "rider64",
            "datagrip64",
            "fleet",
        ],
    ),
    ("notepadpp", "editor", "Notepad++", &["notepad++"]),
    (
        "whatsapp",
        "communication",
        "WhatsApp",
        &["whatsapp", "whatsapp.root"],
    ),
    ("telegram", "communication", "Telegram", &["telegram"]),
    ("signal", "communication", "Signal", &["signal"]),
    ("messenger", "communication", "Messenger", &["messenger"]),
    ("skype", "communication", "Skype", &["skype"]),
    (
        "google-meet",
        "communication",
        "Google Meet",
        &["google meet"],
    ),
    (
        "webex",
        "communication",
        "Webex",
        &["webex", "ciscocollabhost", "atmgr"],
    ),
    ("element", "communication", "Element", &["element-desktop"]),
    ("viber", "communication", "Viber", &["viber"]),
    (
        "line",
        "communication",
        "LINE",
        &["line launcher", "lineapp"],
    ),
    ("wechat", "communication", "WeChat", &["wechat", "weixin"]),
    (
        "snagit",
        "screen-recorder",
        "Snagit",
        &["snagit32", "snagiteditor", "snagit"],
    ),
    (
        "camtasia",
        "screen-recorder",
        "Camtasia",
        &["camtasiastudio", "camtasia", "camrecorder"],
    ),
    ("bandicam", "screen-recorder", "Bandicam", &["bandicam"]),
    (
        "screenpal",
        "screen-recorder",
        "ScreenPal",
        &["screenpal", "screencast-o-matic"],
    ),
    (
        "cleanshot",
        "screen-recorder",
        "CleanShot X",
        &["cleanshot x"],
    ),
    ("greenshot", "screen-recorder", "Greenshot", &["greenshot"]),
    ("lightshot", "screen-recorder", "Lightshot", &["lightshot"]),
    (
        "xsplit",
        "screen-recorder",
        "XSplit",
        &["xsplit.core", "xsplitbroadcaster"],
    ),
    (
        "streamlabs",
        "screen-recorder",
        "Streamlabs",
        &["streamlabs obs", "streamlabs desktop"],
    ),
    (
        "manycam",
        "screen-recorder",
        "ManyCam (virtual camera)",
        &["manycam"],
    ),
    (
        "snap-camera",
        "screen-recorder",
        "Snap Camera (virtual camera)",
        &["snap camera"],
    ),
    ("autoit", "editor", "AutoIt", &["autoit3", "autoit3_x64"]),
    (
        "pulover",
        "editor",
        "Pulover's Macro Creator",
        &["macrocreator"],
    ),
    ("tinytask", "editor", "TinyTask", &["tinytask"]),
    (
        "power-automate",
        "editor",
        "Power Automate Desktop",
        &["pad.console.host", "pad.designer"],
    ),
    ("hammerspoon", "editor", "Hammerspoon", &["hammerspoon"]),
    ("espanso", "editor", "Espanso", &["espanso"]),
    ("textexpander", "editor", "TextExpander", &["textexpander"]),
    ("clipy", "editor", "Clipy", &["clipy"]),
    ("java", "editor", "Java runtime", &["java", "javaw"]),
    ("ruby", "editor", "Ruby runtime", &["ruby", "rubyw"]),
    ("deno", "editor", "Deno runtime", &["deno"]),
    ("bun", "editor", "Bun runtime", &["bun"]),
    (
        "powershell-ise",
        "editor",
        "PowerShell ISE",
        &["powershell_ise"],
    ),
    (
        "selenium",
        "editor",
        "Browser automation driver",
        &["chromedriver", "geckodriver", "msedgedriver"],
    ),
    (
        "chrome-for-testing",
        "editor",
        CHROME_FOR_TESTING,
        &["google chrome for testing", "com.google.chrome.for.testing"],
    ),
];

// Windows Authenticode signer / CompanyName, or macOS Developer Team ID, exact and
// case-insensitive. Catches renamed binaries (VM case 2). Microsoft- and Apple-signed tools
// cannot be told apart this way. Confirm values against real binaries before enforcement.
const PUBLISHERS: &[(&str, &[&str])] = &[
    (
        "anydesk",
        &["AnyDesk Software GmbH", "philandro Software GmbH"],
    ),
    (
        "teamviewer",
        &["TeamViewer Germany GmbH", "TeamViewer GmbH"],
    ),
    ("zoom", &["Zoom Video Communications, Inc."]),
    // macOS Team IDs below were read with `codesign -dv` from installed apps (26 Nov 2026).
    ("discord", &["Discord Inc.", "53Q6R32WPB"]),
    ("chatgpt", &["2DC432GLL2"]),
    ("lm-studio", &["D65G88RHWN"]),
    ("perplexity", &["7S8W4W365S"]),
    ("python", &["Python Software Foundation"]),
    ("nodejs", &["OpenJS Foundation"]),
    // macOS Team IDs from `codesign -dv` on installed apps (26 Nov 2026, Ayush's Mac).
    ("whatsapp", &["WhatsApp LLC", "WhatsApp Inc.", "57T9237FN3"]),
    (
        "telegram",
        &["Telegram FZ-LLC", "Telegram Messenger Inc", "6N38VWS5BX"],
    ),
    ("cursor", &["Anysphere Inc.", "VDXQ22DGB9"]),
    ("windsurf", &["Exafunction, Inc.", "83Z2LHX6XW"]),
    ("zed", &["Zed Industries, Inc.", "MQ55VZLNZQ"]),
    ("grammarly", &["Grammarly, Inc.", "W8F64X92K3"]),
    ("windows-app", &["UBF8T346G9"]),
    ("parsec", &["Parsec Cloud, Inc."]),
    ("splashtop", &["Splashtop Inc."]),
    // Verified from the vendor installers: Authenticode subjects (osslsigncode), macOS Team IDs
    // (codesign -dv). A renamed copy keeps its signature, so these catch renames.
    (
        "rustdesk",
        &["PURSLANE", "Purslane Tech Pte. Ltd.", "HZF9JMC8YN"],
    ),
    ("getscreen", &["POINT B LTD", "Point B Ltd", "C27DXG66ZZ"]),
    ("ultraviewer", &["DucFabulous Co.,ltd"]),
    ("signal", &["Signal Messenger, LLC"]),
    ("webex", &["Cisco Systems, Inc."]),
    ("snagit", &["TechSmith Corporation"]),
    ("bandicam", &["Bandicam Company"]),
];

pub const HIGH_RISK_ID: &str = "executable:unsigned-user-folder";
pub const HIGH_RISK_LABEL: &str = "Unsigned programs from Downloads, Desktop, Documents or Temp";

/// Unsigned (never Unknown) and run from a user folder; not SafeAgent itself.
pub fn high_risk_executable(executable: &Executable) -> bool {
    executable.unverified() && executable.user_writable
}

fn alias_index(name: &str) -> Option<usize> {
    let normalized = name.to_ascii_lowercase();
    let basename = normalized.strip_suffix(".exe").unwrap_or(&normalized);
    APPLICATIONS
        .iter()
        .position(|(_, _, _, aliases)| aliases.contains(&basename))
}

fn catalog_index(name: &str, executable: Option<&Executable>) -> Option<usize> {
    alias_index(name).or_else(|| {
        let executable = executable?;
        if let Some(index) = executable
            .original_filename
            .as_deref()
            .and_then(alias_index)
        {
            return Some(index);
        }
        if let Some(index) = executable.product_name.as_deref().and_then(alias_index) {
            return Some(index);
        }
        let signer = match &executable.signature {
            Signature::Signed(signer) => Some(signer.as_str()),
            _ => None,
        };
        [signer, executable.company.as_deref()]
            .into_iter()
            .flatten()
            .find_map(|publisher| {
                let (id, _) = PUBLISHERS.iter().find(|(_, names)| {
                    names
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(publisher))
                })?;
                APPLICATIONS.iter().position(|(app, ..)| app == id)
            })
    })
}

/// Category and label for a process, using the same identity rules as findings.
pub fn catalog_entry(
    name: &str,
    executable: Option<&Executable>,
) -> Option<(&'static str, &'static str)> {
    catalog_index(name, executable).map(|i| (APPLICATIONS[i].1, APPLICATIONS[i].2))
}

/// macOS: whether an executable path may count as a catalog app. Only a top-level bundle's
/// `X.app/Contents/MacOS/<exe>` counts; plug-ins, launch-agent helpers, frameworks, XPC
/// services and per-user Application Support daemons are launchd-kept-alive pieces that
/// relaunch after close, so matching them would make a close loop forever.
/// Paths outside any `.app` bundle (e.g. `/opt/homebrew/bin/node`, a renamed CLI tool) stay
/// eligible on purpose: they have no bundle to anchor to and must still match by name.
pub fn main_app_executable(path: &str, home: Option<&str>) -> bool {
    if let Some(home) = home.filter(|h| !h.is_empty()) {
        let support = format!(
            "{}/Library/Application Support/",
            home.trim_end_matches('/')
        );
        if path.starts_with(&support) {
            return false;
        }
    }
    if path.contains(".appex/") || path.contains("/Helpers/") {
        return false;
    }
    match path.find(".app/Contents/") {
        Some(at) => {
            let rest = &path[at + ".app/Contents/".len()..];
            rest.strip_prefix("MacOS/")
                .is_some_and(|exe| !exe.is_empty() && !exe.contains('/'))
        }
        None => true,
    }
}

/// Platform rule for a live process path; unknown paths stay eligible (name-only matching).
/// OS-owned binaries (e.g. Apple's CoreParsec `parsecd`) never count, even when a catalog
/// alias matches their name.
pub fn catalog_eligible(exe: Option<&std::path::Path>) -> bool {
    if exe.is_some_and(os_location) {
        return false;
    }
    if !cfg!(target_os = "macos") {
        return true;
    }
    let Some(path) = exe.and_then(std::path::Path::to_str) else {
        return true;
    };
    main_app_executable(path, std::env::var("HOME").ok().as_deref())
}

#[cfg(windows)]
pub fn os_location(path: &std::path::Path) -> bool {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let path = path.to_string_lossy().to_ascii_lowercase();
    path.starts_with(&format!(
        "{}\\",
        root.to_ascii_lowercase().trim_end_matches('\\')
    ))
}

#[cfg(not(windows))]
pub fn os_location(path: &std::path::Path) -> bool {
    ["/System/", "/usr/", "/bin/", "/sbin/", "/Library/Apple/"]
        .iter()
        .any(|p| path.starts_with(p))
}

/// Apple platform binary ("Apple" signer); never a third-party catalog app.
pub fn apple_platform(executable: Option<&Executable>) -> bool {
    executable.is_some_and(|e| e.signature == Signature::Signed("Apple".into()))
}

/// Genuine Google Chrome by signing identity only — never by process name. The
/// assessment itself runs in Chrome (Layer 1 lockdown, Layer 2 capture), so no
/// copy of it is ever listed as a finding, whatever folder it was launched
/// from. A renamed unsigned binary calling itself Chrome fails both anchors
/// and is still reported.
pub fn verified_chrome(executable: &Executable) -> bool {
    let Signature::Signed(signer) = &executable.signature else {
        return false;
    };
    #[cfg(target_os = "windows")]
    return signer == crate::attestation::GOOGLE_SIGNER
        && executable.original_filename.as_deref() == Some("chrome.exe");
    #[cfg(not(target_os = "windows"))]
    return signer == crate::attestation::GOOGLE_TEAM_ID
        && executable.product_name.as_deref() == Some("com.google.Chrome");
}

pub fn group_applications<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<Finding> {
    group_processes(names.into_iter().map(|name| (name, None)))
}

/// Catalog matches by name, original filename or publisher, plus counts of unsigned
/// (other than SafeAgent itself) and user-writable-path processes for server-side
/// review; signature `Unknown` is never counted as unsigned.
pub fn group_processes<'a>(
    processes: impl IntoIterator<Item = (&'a str, Option<&'a Executable>)>,
) -> Vec<Finding> {
    group_eligible(processes.into_iter().map(|(n, e)| (n, e, true)))
}

/// As `group_processes`, but ineligible processes (background components) only feed the
/// unsigned/user-writable counts, never catalog matches.
pub fn group_eligible<'a>(
    processes: impl IntoIterator<Item = (&'a str, Option<&'a Executable>, bool)>,
) -> Vec<Finding> {
    group_detailed(
        processes
            .into_iter()
            .map(|(name, executable, eligible)| Observed {
                pid: None,
                name,
                executable,
                eligible,
                verified_background_package: false,
                autostart: None,
            }),
    )
}

/// One live process as seen by `scan`, with the optional PID and autostart source that let the
/// student end it manually and stop it coming back after a restart.
#[derive(Clone, Copy)]
pub struct Observed<'a> {
    pub pid: Option<u32>,
    pub name: &'a str,
    pub executable: Option<&'a Executable>,
    pub eligible: bool,
    /// A verified background package exception applies only to the generic unsigned finding.
    pub verified_background_package: bool,
    pub autostart: Option<&'a str>,
}

fn add_process(list: &mut Vec<ProcessRef>, process: &Observed) {
    let Some(pid) = process.pid.filter(|pid| *pid != 0) else {
        return;
    };
    if list.len() >= MAX_PROCESSES || list.iter().any(|p| p.pid == pid) {
        return;
    }
    if let Some(name) = clean_name(process.name) {
        list.push(ProcessRef {
            name,
            pid,
            autostart: process.autostart.map(str::to_owned),
        });
    }
}

/// As `group_eligible`, also listing each flagged process (name, PID, autostart source).
pub fn group_detailed<'a>(processes: impl IntoIterator<Item = Observed<'a>>) -> Vec<Finding> {
    let mut counts = [0usize; APPLICATIONS.len()];
    let (mut unsigned, mut user_writable, mut high_risk) = (0usize, 0usize, 0usize);
    let (mut unsigned_names, mut high_risk_names) = (Vec::new(), Vec::new());
    let mut user_writable_names = Vec::new();
    // PIDs are listed only for unverified findings: signed catalog apps are already named.
    let (mut unsigned_list, mut high_risk_list) = (Vec::new(), Vec::new());
    let mut user_writable_list = Vec::new();
    for process in processes {
        let Observed {
            name,
            executable,
            eligible,
            ..
        } = process;
        let eligible = eligible && !apple_platform(executable);
        if let Some(index) = eligible.then(|| catalog_index(name, executable)).flatten() {
            counts[index] += 1;
            // The testing browser has its own actionable finding. Its short unsigned
            // hint would otherwise be indistinguishable from its helper processes.
            if APPLICATIONS[index].2 == CHROME_FOR_TESTING {
                continue;
            }
        }
        // Only skip background components. A standalone executable with the same
        // name still goes through the unsigned and user-folder checks.
        if !eligible
            && (name.eq_ignore_ascii_case("chrome_crashpad_handler")
                || name == "Google Chrome for Testing Helper"
                || name.starts_with("Google Chrome for Testing Helper ("))
        {
            continue;
        }
        if let Some(executable) = executable.filter(|executable| !executable.is_self) {
            if executable.unverified()
                && (!process.verified_background_package || executable.user_writable)
                && !apple_platform(Some(executable))
            {
                unsigned += 1;
                add_display_name(&mut unsigned_names, name);
                add_process(&mut unsigned_list, &process);
            }
            if executable.user_writable && !verified_chrome(executable) {
                user_writable += 1;
                add_display_name(&mut user_writable_names, name);
                add_process(&mut user_writable_list, &process);
            }
            // Same rule on every OS: an unsigned main program the student started from their own
            // Downloads/Desktop/Documents/Temp. Rare on honest machines, and always closeable.
            if eligible && high_risk_executable(executable) {
                high_risk += 1;
                add_display_name(&mut high_risk_names, name);
                add_process(&mut high_risk_list, &process);
            }
        }
    }
    let mut findings: Vec<Finding> = APPLICATIONS
        .iter()
        .zip(counts)
        .filter(|(_, count)| *count > 0)
        .map(|((id, category, label, _), count)| Finding {
            id: format!("application:{id}"),
            category,
            label: (*label).to_string(),
            display_names: Vec::new(),
            process_count: Some(count),
            display_count: None,
            window_count: None,
            processes: Vec::new(),
        })
        .collect();
    {
        for (id, label, count, display_names, processes) in [
            (
                "executable:unsigned",
                "Unsigned programs running",
                unsigned,
                unsigned_names,
                unsigned_list,
            ),
            (
                "executable:user-writable-path",
                "Programs running from Downloads, Desktop, Documents or Temp",
                user_writable,
                user_writable_names,
                user_writable_list,
            ),
            (
                HIGH_RISK_ID,
                HIGH_RISK_LABEL,
                high_risk,
                high_risk_names,
                high_risk_list,
            ),
        ] {
            if count > 0 {
                findings.push(Finding {
                    id: id.into(),
                    category: "unverified",
                    label: label.into(),
                    display_names,
                    process_count: Some(count),
                    display_count: None,
                    window_count: None,
                    processes,
                });
            }
        }
    }
    findings
}

pub fn apply_display_result(
    capability: &mut Capability,
    result: Result<u32, &'static str>,
    findings: &mut Vec<Finding>,
) {
    match result {
        Ok(count) if count > 0 => {
            capability.status = Status::Available;
            capability.limitation = DISPLAY_LIMITATION;
            if count > 1 {
                findings.push(Finding {
                    id: "display:multiple-active".into(),
                    category: "display",
                    label: "Multiple active logical displays".to_string(),
                    display_names: Vec::new(),
                    process_count: None,
                    display_count: Some(count),
                    window_count: None,
                    processes: Vec::new(),
                });
            }
        }
        Ok(_) => {
            capability.status = Status::Error;
            capability.limitation =
                "Display enumeration returned no active displays; display state is unknown.";
        }
        Err(message) => {
            capability.status = Status::Error;
            capability.limitation = message;
        }
    }
}

/// Server-signed extra blocklist entries matched by executable basename, original filename,
/// product name or publisher, exactly like built-in catalog entries.
pub fn policy_findings<'a>(
    blocked: &[crate::auth::BlockedApp],
    processes: impl IntoIterator<Item = (&'a str, Option<&'a Executable>, bool)>,
) -> Vec<Finding> {
    let basename = |value: &str| {
        let value = value.to_ascii_lowercase();
        value.strip_suffix(".exe").unwrap_or(&value).to_owned()
    };
    let mut counts = vec![0usize; blocked.len()];
    for (name, executable, eligible) in processes {
        if !eligible || apple_platform(executable) || executable.is_some_and(|e| e.is_self) {
            continue;
        }
        let names: Vec<String> = std::iter::once(name)
            .chain(executable.and_then(|e| e.original_filename.as_deref()))
            .chain(executable.and_then(|e| e.product_name.as_deref()))
            .map(basename)
            .collect();
        let publishers: Vec<&str> = executable
            .into_iter()
            .flat_map(|e| {
                let signer = match &e.signature {
                    Signature::Signed(signer) => Some(signer.as_str()),
                    _ => None,
                };
                [signer, e.company.as_deref()]
            })
            .flatten()
            .collect();
        for (index, app) in blocked.iter().enumerate() {
            let by_name = app.names.iter().any(|n| names.contains(&basename(n)));
            let by_publisher = app
                .publishers
                .iter()
                .any(|p| publishers.iter().any(|q| q.eq_ignore_ascii_case(p)));
            if by_name || by_publisher {
                counts[index] += 1;
            }
        }
    }
    blocked
        .iter()
        .zip(counts)
        .filter(|(_, count)| *count > 0)
        .filter_map(|(app, count)| {
            let category = crate::close::CLOSEABLE
                .iter()
                .find(|c| **c == app.category)?;
            Some(Finding {
                id: format!("policy:{}", app.id),
                category,
                label: app.label.clone(),
                display_names: Vec::new(),
                process_count: Some(count),
                display_count: None,
                window_count: None,
                processes: Vec::new(),
            })
        })
        .collect()
}

/// Check/close scan: no PIDs or autostart sources (they are cleared from those replies anyway).
pub fn scan(blocked: &[crate::auth::BlockedApp]) -> (Capabilities, Vec<Finding>) {
    scan_with(blocked, false)
}

/// Preflight scan: also reads autostart locations so unverified programs carry their source.
pub fn scan_preflight(blocked: &[crate::auth::BlockedApp]) -> (Capabilities, Vec<Finding>) {
    scan_with(blocked, true)
}

fn scan_with(
    blocked: &[crate::auth::BlockedApp],
    want_processes: bool,
) -> (Capabilities, Vec<Finding>) {
    #[allow(unused_mut)]
    let mut caps = capabilities();
    #[allow(unused_mut)]
    let mut findings = Vec::new();
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
        let mut system = System::new();
        let refresh = ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::OnlyIfNotSet);
        #[cfg(target_os = "macos")]
        let refresh = refresh.with_user(sysinfo::UpdateKind::OnlyIfNotSet);
        system.refresh_processes_specifics(ProcessesToUpdate::All, true, refresh);
        // sysinfo has no enumeration error result. An empty snapshot or absence of
        // our own process is treated as a failed probe, never a clean machine.
        let self_visible = system
            .processes()
            .contains_key(&sysinfo::Pid::from_u32(std::process::id()));
        if !self_visible || system.processes().is_empty() {
            caps.processes.status = Status::Error;
            caps.processes.limitation =
                "Process enumeration did not include this agent; process state is unknown.";
        } else {
            caps.processes.status = Status::Available;
            let mut identifier = crate::signing::Identifier::default();
            #[cfg(target_os = "macos")]
            let mut system_apps = crate::macos_apps::Running::default();
            #[cfg(target_os = "macos")]
            let my_user = system
                .process(sysinfo::Pid::from_u32(std::process::id()))
                .and_then(|process| process.user_id())
                .cloned();
            // Built lazily on the first unverified program, and only for preflight: a clean
            // machine and every Check skip the autostart reads entirely.
            let mut autostart: Option<crate::autostart::Index> = None;
            let identities: Vec<_> = system
                .processes()
                .iter()
                .filter_map(|(pid, process)| {
                    let name = process.name().to_str()?;
                    let eligible = catalog_eligible(process.exe());
                    #[cfg(any(windows, target_os = "linux"))]
                    let (executable, verified_background_package) =
                        identifier.identify_for_scan(pid.as_u32());
                    #[cfg(not(any(windows, target_os = "linux")))]
                    let (executable, verified_background_package) =
                        (identifier.identify(pid.as_u32()), false);
                    // Only unverified programs (unsigned or run from a user folder) carry an
                    // autostart source, so only they pay for the full-path lookup.
                    // `process.exe()` can be argv-relative on macOS.
                    let started_by = executable
                        .as_deref()
                        .filter(|e| {
                            want_processes
                                && ((e.unverified() && !verified_background_package)
                                    || e.user_writable)
                        })
                        .and_then(|_| crate::signing::full_image_path(pid.as_u32()))
                        .and_then(|exe| {
                            autostart
                                .get_or_insert_with(crate::autostart::Index::scan)
                                .source_for(&exe)
                        });
                    #[cfg(target_os = "macos")]
                    system_apps.observe(
                        process.exe().and_then(std::path::Path::to_str),
                        executable.as_deref(),
                        my_user
                            .as_ref()
                            .zip(process.user_id())
                            .map(|(me, user)| me == user),
                    );
                    Some((
                        pid.as_u32(),
                        name,
                        executable,
                        eligible,
                        verified_background_package,
                        started_by,
                    ))
                })
                .collect();
            let observed = identities.iter().map(
                |(pid, name, executable, eligible, verified_background_package, autostart)| {
                    Observed {
                        pid: Some(*pid),
                        name,
                        executable: executable.as_deref(),
                        eligible: *eligible,
                        verified_background_package: *verified_background_package,
                        autostart: *autostart,
                    }
                },
            );
            findings = group_detailed(observed.clone());
            findings.extend(policy_findings(
                blocked,
                observed.map(|p| (p.name, p.executable, p.eligible)),
            ));
            #[cfg(target_os = "macos")]
            if crate::macos_apps::ENABLED {
                system_apps.apply(&mut caps.processes, &mut findings);
            }
            // Unqueryable services stay unreported rather than failing the probe:
            // per-service ACLs vary and must not turn honest machines into PROBE_FAILED.
            findings.extend(crate::remote::scan().findings());
            findings.extend(crate::environment::finding(crate::environment::scan()));
        }
        apply_display_result(&mut caps.displays, display_count(), &mut findings);
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        crate::overlays::apply(crate::overlays::scan(), &mut caps.overlays, &mut findings);
        // Linux: Wayland does not let ordinary clients list other apps' windows and X11 window
        // metadata is not read yet, so overlays stay explicitly unsupported (never clean, never
        // PROBE_FAILED).
        #[cfg(target_os = "linux")]
        {
            caps.overlays.status = Status::Unsupported;
            caps.overlays.limitation = linux_overlay_limitation(linux_session_type(
                std::env::var("XDG_SESSION_TYPE").ok().as_deref(),
                std::env::var_os("WAYLAND_DISPLAY").is_some(),
            ));
        }
    }
    (caps, findings)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LinuxSession {
    X11,
    Wayland,
    Unknown,
}

/// Classifies the desktop session. `DISPLAY` is deliberately ignored: Wayland sessions also set
/// it for XWayland, so it cannot identify X11.
pub fn linux_session_type(
    xdg_session_type: Option<&str>,
    wayland_display_set: bool,
) -> LinuxSession {
    match xdg_session_type
        .map(|value| value.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("wayland") => LinuxSession::Wayland,
        Some("x11") => LinuxSession::X11,
        _ if wayland_display_set => LinuxSession::Wayland,
        _ => LinuxSession::Unknown,
    }
}

pub fn linux_overlay_limitation(session: LinuxSession) -> &'static str {
    match session {
        LinuxSession::Wayland => "Overlay windows are not observable in a Linux Wayland session; this is not a clean result.",
        LinuxSession::X11 => "Overlay windows are not read yet in a Linux X11 session; this is not a clean result.",
        LinuxSession::Unknown => "Overlay windows are not observable on Linux (desktop session type unknown); this is not a clean result.",
    }
}

/// Desktop session type for the preflight reply; `None` off Linux so other platforms omit it.
pub fn session_type() -> Option<LinuxSession> {
    #[cfg(target_os = "linux")]
    {
        Some(linux_session_type(
            std::env::var("XDG_SESSION_TYPE").ok().as_deref(),
            std::env::var_os("WAYLAND_DISPLAY").is_some(),
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Connected DRM connectors (`status` file = "connected"). Works on X11 and Wayland.
#[cfg(target_os = "linux")]
fn display_count() -> Result<u32, &'static str> {
    let entries = std::fs::read_dir("/sys/class/drm")
        .map_err(|_| "Linux display enumeration failed; /sys/class/drm unavailable.")?;
    let mut count = 0u32;
    for entry in entries.flatten() {
        let name = entry.file_name();
        // Connector directories look like card0-HDMI-A-1; skip card0 and renderD*.
        if !name.to_string_lossy().contains('-') {
            continue;
        }
        if let Ok(status) = std::fs::read_to_string(entry.path().join("status")) {
            count += u32::from(status.trim() == "connected");
        }
    }
    Ok(count)
}

#[cfg(target_os = "macos")]
fn display_count() -> Result<u32, &'static str> {
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGGetActiveDisplayList(max_displays: u32, displays: *mut u32, count: *mut u32) -> i32;
    }
    let mut count = 0;
    // CoreGraphics permits a null display array to query the active count.
    let result = unsafe { CGGetActiveDisplayList(0, std::ptr::null_mut(), &mut count) };
    if result == 0 {
        Ok(count)
    } else {
        Err("CoreGraphics display enumeration failed; display state is unknown.")
    }
}

#[cfg(target_os = "windows")]
fn display_count() -> Result<u32, &'static str> {
    use std::ffi::c_void;
    #[link(name = "user32")]
    extern "system" {
        fn EnumDisplayMonitors(
            hdc: *mut c_void,
            clip: *const c_void,
            callback: unsafe extern "system" fn(
                *mut c_void,
                *mut c_void,
                *mut c_void,
                isize,
            ) -> i32,
            data: isize,
        ) -> i32;
    }
    unsafe extern "system" fn count_monitor(
        _: *mut c_void,
        _: *mut c_void,
        _: *mut c_void,
        data: isize,
    ) -> i32 {
        // EnumDisplayMonitors invokes the callback synchronously with our pointer.
        unsafe {
            *(data as *mut u32) += 1;
        }
        1
    }
    let mut count = 0u32;
    let result = unsafe {
        EnumDisplayMonitors(
            std::ptr::null_mut(),
            std::ptr::null(),
            count_monitor,
            (&mut count as *mut u32) as isize,
        )
    };
    if result != 0 {
        Ok(count)
    } else {
        Err("Windows display enumeration failed; display state is unknown.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_session_type_uses_session_variables_and_ignores_display() {
        assert_eq!(
            linux_session_type(Some("wayland"), false),
            LinuxSession::Wayland
        );
        assert_eq!(linux_session_type(Some("X11"), true), LinuxSession::X11);
        assert_eq!(linux_session_type(None, true), LinuxSession::Wayland);
        assert_eq!(
            linux_session_type(Some("tty"), false),
            LinuxSession::Unknown
        );
        assert_eq!(linux_session_type(None, false), LinuxSession::Unknown);
    }

    #[test]
    fn linux_session_serializes_as_lowercase_enum() {
        assert_eq!(
            serde_json::to_string(&LinuxSession::X11).unwrap(),
            "\"x11\""
        );
        assert_eq!(
            serde_json::to_string(&LinuxSession::Wayland).unwrap(),
            "\"wayland\""
        );
        assert_eq!(
            serde_json::to_string(&LinuxSession::Unknown).unwrap(),
            "\"unknown\""
        );
    }

    #[test]
    fn linux_overlay_limitation_names_the_session_and_never_claims_clean() {
        for session in [
            LinuxSession::X11,
            LinuxSession::Wayland,
            LinuxSession::Unknown,
        ] {
            assert!(linux_overlay_limitation(session).contains("not a clean result"));
        }
        assert!(linux_overlay_limitation(LinuxSession::Wayland).contains("Wayland"));
        assert!(linux_overlay_limitation(LinuxSession::X11).contains("X11"));
    }

    fn executable(signature: Signature) -> Executable {
        Executable {
            signature,
            company: None,
            original_filename: None,
            product_name: None,
            user_writable: false,
            is_self: false,
        }
    }

    #[test]
    fn chrome_for_testing_is_one_restricted_app_without_its_helpers() {
        let unsigned = executable(Signature::Unsigned);
        let findings = group_eligible([
            ("Google Chrome for Testing", Some(&unsigned), true),
            ("Google Chrome for Testing Helper", Some(&unsigned), false),
            (
                "Google Chrome for Testing Helper (GPU)",
                Some(&unsigned),
                false,
            ),
            ("chrome_crashpad_handler", Some(&unsigned), false),
            ("Google Chrome", None, true),
        ]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "application:chrome-for-testing");
        assert_eq!(findings[0].label, "Google Chrome for Testing");
        assert_eq!(findings[0].category, "editor");
        assert_eq!(findings[0].process_count, Some(1));
        assert!(findings[0].display_names.is_empty());
    }

    #[test]
    fn testing_product_matches_without_treating_regular_chrome_as_testing() {
        let mut testing = executable(Signature::Unknown);
        testing.product_name = Some("Google Chrome for Testing".into());
        assert_eq!(
            catalog_entry("chrome.exe", Some(&testing)),
            Some(("editor", "Google Chrome for Testing"))
        );
        assert_eq!(catalog_entry("chrome.exe", None), None);
        assert_eq!(catalog_entry("Google Chrome for Testin", None), None);
        assert_eq!(
            catalog_entry("Google Chrome for Testing Helper", None),
            None
        );
    }

    #[test]
    fn crashpad_helper_does_not_hide_unrelated_or_high_risk_findings() {
        let mut unsigned = executable(Signature::Unsigned);
        let findings = group_eligible([
            ("chrome_crashpad_handler", Some(&unsigned), false),
            ("OtherHelper", Some(&unsigned), false),
        ]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].display_names, ["OtherHelper"]);
        assert_eq!(findings[0].process_count, Some(1));
        unsigned.user_writable = true;
        let spoof = group_eligible([("chrome_crashpad_handler", Some(&unsigned), true)]);
        assert!(spoof.iter().any(|f| f.id == HIGH_RISK_ID));
    }

    #[test]
    fn apple_platform_daemons_are_never_counted_unsigned() {
        // MobileDeviceUpdater & friends: valid Apple platform signatures must not
        // surface as "Unsigned programs running".
        let apple = executable(Signature::Signed("Apple".into()));
        let findings = group_eligible([("MobileDeviceUpdater", Some(&apple), true)]);
        assert!(findings.iter().all(|f| f.id != "executable:unsigned"));

        let unsigned = executable(Signature::Unsigned);
        let findings = group_eligible([("SomeAgent", Some(&unsigned), true)]);
        assert!(findings.iter().any(|f| f.id == "executable:unsigned"));
    }

    #[cfg(not(target_os = "windows"))]
    fn chrome_identity() -> Executable {
        Executable {
            signature: Signature::Signed(crate::attestation::GOOGLE_TEAM_ID.into()),
            company: None,
            original_filename: None,
            product_name: Some("com.google.Chrome".into()),
            user_writable: true,
            is_self: false,
        }
    }

    #[cfg(target_os = "windows")]
    fn chrome_identity() -> Executable {
        Executable {
            signature: Signature::Signed(crate::attestation::GOOGLE_SIGNER.into()),
            company: None,
            original_filename: Some("chrome.exe".into()),
            product_name: None,
            user_writable: true,
            is_self: false,
        }
    }

    #[test]
    fn verified_chrome_is_never_listed_from_user_folders() {
        // Genuine Chrome launched from Downloads: identity-verified, so the
        // user-writable aggregate must not list it — the assessment runs in it.
        let chrome = chrome_identity();
        assert!(verified_chrome(&chrome));
        let findings = group_eligible([("Google Chrome", Some(&chrome), true)]);
        assert!(findings
            .iter()
            .all(|f| f.id != "executable:user-writable-path"));

        // Name-only spoof: an unsigned binary calling itself Chrome still counts.
        let mut spoof = chrome_identity();
        spoof.signature = Signature::Unsigned;
        assert!(!verified_chrome(&spoof));
        let findings = group_eligible([("Google Chrome", Some(&spoof), true)]);
        assert!(findings
            .iter()
            .any(|f| f.id == "executable:user-writable-path"));
    }

    fn observed<'a>(
        pid: u32,
        name: &'a str,
        executable: &'a Executable,
        autostart: Option<&'a str>,
    ) -> Observed<'a> {
        Observed {
            pid: Some(pid),
            name,
            executable: Some(executable),
            eligible: true,
            verified_background_package: false,
            autostart,
        }
    }

    #[test]
    fn background_package_exception_only_removes_the_verified_process_from_unsigned() {
        let unsigned = executable(Signature::Unsigned);
        let mut protected = observed(123, "WidgetService.exe", &unsigned, None);
        protected.verified_background_package = true;
        let copy = observed(234, "WidgetService.exe", &unsigned, None);
        let findings = group_detailed([protected, copy]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "executable:unsigned");
        assert_eq!(findings[0].process_count, Some(1));
        assert_eq!(findings[0].processes[0].pid, 234);

        let policy = [crate::auth::BlockedApp {
            id: "widget".into(),
            label: "Widgets".into(),
            category: "communication".into(),
            names: vec!["WidgetService.exe".into()],
            publishers: vec![],
        }];
        let findings = policy_findings(
            &policy,
            [(protected.name, protected.executable, protected.eligible)],
        );
        assert_eq!(findings[0].id, "policy:widget");
    }

    #[test]
    fn unsigned_findings_list_name_pid_and_autostart() {
        let mut unsigned = executable(Signature::Unsigned);
        unsigned.user_writable = true;
        let signed = executable(Signature::Signed("Contoso Ltd".into()));
        let findings = group_detailed([
            observed(
                4120,
                "helper.exe",
                &unsigned,
                Some("Registry Run key (current user)"),
            ),
            observed(4188, "helper.exe", &unsigned, None),
            observed(900, "Spotify.exe", &signed, None),
        ]);
        let find = |id: &str| findings.iter().find(|f| f.id == id).unwrap();
        for id in ["executable:unsigned", HIGH_RISK_ID] {
            let finding = find(id);
            assert_eq!(finding.process_count, Some(2));
            assert_eq!(
                finding.processes,
                [
                    ProcessRef {
                        name: "helper.exe".into(),
                        pid: 4120,
                        autostart: Some("Registry Run key (current user)".into()),
                    },
                    ProcessRef {
                        name: "helper.exe".into(),
                        pid: 4188,
                        autostart: None,
                    },
                ]
            );
            // Display names stay deduplicated.
            assert_eq!(finding.display_names, ["helper.exe"]);
        }
        assert!(findings
            .iter()
            .all(|f| f.processes.iter().all(|p| p.pid != 900)));
        // Signed program in a user folder: an unverified finding, so it lists its PID too.
        let mut signed_download = executable(Signature::Signed("Contoso Ltd".into()));
        signed_download.user_writable = true;
        let findings = group_detailed([observed(
            31,
            "setup.exe",
            &signed_download,
            Some("Startup folder (current user)"),
        )]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "executable:user-writable-path");
        assert_eq!(
            findings[0].processes,
            [ProcessRef {
                name: "setup.exe".into(),
                pid: 31,
                autostart: Some("Startup folder (current user)".into()),
            }]
        );
    }

    #[test]
    fn only_unsigned_findings_list_pids_and_lists_are_bounded() {
        let unsigned = executable(Signature::Unsigned);
        let names: Vec<String> = (0..15).map(|i| format!("tool{i}.exe")).collect();
        let mut rows: Vec<_> = names
            .iter()
            .enumerate()
            .map(|(i, name)| observed(100 + i as u32, name, &unsigned, None))
            .collect();
        rows.push(observed(77, "AnyDesk.exe", &unsigned, None));
        let findings = group_detailed(rows);
        let anydesk = findings
            .iter()
            .find(|f| f.id == "application:anydesk")
            .unwrap();
        assert!(anydesk.processes.is_empty());
        let unsigned = findings
            .iter()
            .find(|f| f.id == "executable:unsigned")
            .unwrap();
        assert_eq!(unsigned.process_count, Some(16));
        assert_eq!(unsigned.processes.len(), MAX_PROCESSES);
    }

    #[test]
    fn pidless_rows_and_path_names_are_not_listed() {
        let unsigned = executable(Signature::Unsigned);
        let findings = group_eligible([("a.exe", Some(&unsigned), true)]);
        assert!(findings[0].processes.is_empty());
        let findings = group_detailed([observed(5, "C:\\x\\a.exe", &unsigned, None)]);
        assert!(findings[0].processes.is_empty());
        let json =
            serde_json::to_value(group_eligible([("a.exe", Some(&unsigned), true)])).unwrap();
        assert!(json[0].get("processes").is_none());
    }
}
