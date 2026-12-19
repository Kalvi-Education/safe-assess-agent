//! Consented close of catalog apps and eligible unverified user programs named by a grant.
use crate::{
    probes::{UNSIGNED_LABEL, USER_FOLDER_LABEL},
    signing::{Executable, Signature},
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub const CLOSEABLE: [&str; 5] = [
    "ai-assistant",
    "remote-desktop",
    "screen-recorder",
    "communication",
    "editor",
];
const POLITE_WAIT: Duration = Duration::from_secs(5);
const FORCE_WAIT: Duration = Duration::from_millis(2500);

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloseResult {
    pub closed: Vec<String>,
    pub still_running: Vec<String>,
    pub not_found: Vec<String>,
}

pub struct Candidate<'a> {
    pub pid: u32,
    pub name: &'a str,
    pub executable: Option<&'a Executable>,
    pub same_user: bool,
    /// Main app executable, not a background helper (see `probes::catalog_eligible`).
    pub eligible: bool,
    /// Own pid, ancestors, or an OS-location image.
    pub protected: bool,
}

const BROWSERS: [&str; 6] = [
    "chrome",
    "google chrome",
    "chromium",
    "msedge",
    "microsoft edge",
    "chrome_crashpad_handler",
];

fn browser(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let name = name.strip_suffix(".exe").unwrap_or(&name);
    BROWSERS
        .iter()
        .any(|b| name == *b || name.starts_with(&format!("{b} helper")))
}

/// Label -> pids to close. Requested labels with no eligible process map to an empty list.
pub fn plan<'a>(
    candidates: impl IntoIterator<Item = Candidate<'a>>,
    labels: &[String],
) -> BTreeMap<String, Vec<u32>> {
    let mut plan: BTreeMap<String, Vec<u32>> =
        labels.iter().map(|l| (l.clone(), Vec::new())).collect();
    for c in candidates {
        if c.protected || !c.same_user || !c.eligible || browser(c.name) {
            continue;
        }
        if let Some(e) = c.executable {
            // Verified Apple components remain protected even when a catalog alias matches.
            if e.is_self || crate::probes::apple_platform(Some(e)) {
                continue;
            }
            // These labels authorize only processes actually matching the corresponding
            // probe, after the same-user, main-app and protection checks above. Unknown
            // signatures never qualify as unsigned. No arbitrary PID comes from the page.
            for (label, matches) in [
                (UNSIGNED_LABEL, e.unverified()),
                (
                    USER_FOLDER_LABEL,
                    e.user_writable && e.signature != Signature::Unknown,
                ),
            ] {
                if matches {
                    if let Some(pids) = plan.get_mut(label) {
                        pids.push(c.pid);
                    }
                }
            }
        }
        let Some((category, label)) = crate::probes::catalog_entry(c.name, c.executable) else {
            continue;
        };
        if !CLOSEABLE.contains(&category) {
            continue;
        }
        if let Some(pids) = plan.get_mut(label) {
            pids.push(c.pid);
        }
    }
    plan
}

pub fn outcome(plan: &BTreeMap<String, Vec<u32>>, alive: impl Fn(u32) -> bool) -> CloseResult {
    let mut result = CloseResult::default();
    for (label, pids) in plan {
        let bucket = if pids.is_empty() {
            &mut result.not_found
        } else if pids.iter().any(|pid| alive(*pid)) {
            &mut result.still_running
        } else {
            &mut result.closed
        };
        bucket.push(label.clone());
    }
    result
}

pub fn run(labels: &[String]) -> CloseResult {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind};
    let mut system = System::new();
    system.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::Always)
            .with_user(UpdateKind::Always),
    );
    let me = Pid::from_u32(std::process::id());
    let my_user = system.process(me).and_then(|p| p.user_id()).cloned();
    let mut protected = vec![me];
    let mut cursor = me;
    // Includes Windows' cmd.exe between Chrome and SafeAgent.
    while let Some(parent) = system.process(cursor).and_then(|p| p.parent()) {
        if protected.contains(&parent) || protected.len() > 32 {
            break;
        }
        protected.push(parent);
        cursor = parent;
    }
    let mut identifier = crate::signing::Identifier::default();
    let rows: Vec<_> = system
        .processes()
        .iter()
        .filter_map(|(pid, p)| {
            let name = p.name().to_str()?;
            let same_user = my_user.is_some() && p.user_id() == my_user.as_ref();
            let protected =
                protected.contains(pid) || p.exe().is_some_and(crate::probes::os_location);
            let exe = (same_user && !protected)
                .then(|| identifier.identify(pid.as_u32()))
                .flatten();
            let eligible = crate::probes::catalog_eligible(p.exe());
            Some((pid.as_u32(), name, exe, same_user, eligible, protected))
        })
        .collect();
    let plan = plan(
        rows.iter().map(
            |(pid, name, exe, same_user, eligible, protected)| Candidate {
                pid: *pid,
                name,
                executable: exe.as_deref(),
                same_user: *same_user,
                eligible: *eligible,
                protected: *protected,
            },
        ),
        labels,
    );
    // One process can match a catalog label and both executable findings. Signal it once.
    let unique: std::collections::BTreeSet<_> = plan.values().flatten().copied().collect();
    let targets: Vec<_> = unique
        .into_iter()
        .filter_map(|pid| {
            let pid = Pid::from_u32(pid);
            let process = system.process(pid)?;
            Some((
                pid,
                process.start_time(),
                process.exe().map(std::path::Path::to_path_buf),
            ))
        })
        .collect();
    let pids: Vec<Pid> = targets.iter().map(|(pid, ..)| *pid).collect();
    // Exclude observed PID reuse or executable changes from subsequent close phases.
    let alive = |system: &System, pid: Pid| {
        targets.iter().any(|(p, start, image)| {
            *p == pid
                && system.process(pid).is_some_and(|q| {
                    q.start_time() == *start
                        && q.exe() == image.as_deref()
                        && q.status() != ProcessStatus::Zombie
                })
        })
    };
    let wait = |system: &mut System, limit: Duration| {
        let deadline = Instant::now() + limit;
        loop {
            system.refresh_processes_specifics(
                ProcessesToUpdate::Some(&pids),
                true,
                ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
            );
            if !pids.iter().any(|pid| alive(system, *pid)) || Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    };
    if !pids.is_empty() {
        system.refresh_processes_specifics(
            ProcessesToUpdate::Some(&pids),
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
        );
        let current: Vec<Pid> = pids
            .iter()
            .copied()
            .filter(|p| alive(&system, *p))
            .collect();
        polite(&system, &current);
        wait(&mut system, POLITE_WAIT);
        let remaining: Vec<Pid> = pids
            .iter()
            .copied()
            .filter(|p| alive(&system, *p))
            .collect();
        if !remaining.is_empty() {
            force(&system, &remaining);
            wait(&mut system, FORCE_WAIT);
        }
    }
    outcome(&plan, |pid| alive(&system, Pid::from_u32(pid)))
}

#[cfg(not(windows))]
fn polite(system: &sysinfo::System, pids: &[sysinfo::Pid]) {
    for pid in pids {
        if let Some(p) = system.process(*pid) {
            p.kill_with(sysinfo::Signal::Term);
        }
    }
}

#[cfg(not(windows))]
fn force(system: &sysinfo::System, pids: &[sysinfo::Pid]) {
    for pid in pids {
        if let Some(p) = system.process(*pid) {
            p.kill_with(sysinfo::Signal::Kill);
        }
    }
}

#[cfg(windows)]
fn polite(_: &sysinfo::System, pids: &[sysinfo::Pid]) {
    use windows::Win32::Foundation::{BOOL, HWND, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
    };
    unsafe extern "system" fn each(window: HWND, data: LPARAM) -> BOOL {
        // EnumWindows calls back synchronously; `data` points at the caller's pid list.
        let pids = unsafe { &*(data.0 as *const Vec<u32>) };
        let mut owner = 0u32;
        unsafe { GetWindowThreadProcessId(window, Some(&mut owner)) };
        if pids.contains(&owner) {
            let _ = unsafe { PostMessageW(window, WM_CLOSE, WPARAM(0), LPARAM(0)) };
        }
        BOOL(1)
    }
    let pids: Vec<u32> = pids.iter().map(|p| p.as_u32()).collect();
    let _ = unsafe { EnumWindows(Some(each), LPARAM(&pids as *const Vec<u32> as isize)) };
}

#[cfg(windows)]
fn force(_: &sysinfo::System, pids: &[sysinfo::Pid]) {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    for pid in pids {
        if let Ok(handle) = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid.as_u32()) } {
            let _ = unsafe { TerminateProcess(handle, 1) };
            let _ = unsafe { CloseHandle(handle) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exe(signature: Signature, is_self: bool) -> Executable {
        Executable {
            signature,
            company: None,
            original_filename: None,
            product_name: None,
            user_writable: false,
            is_self,
        }
    }

    fn cand<'a>(pid: u32, name: &'a str, executable: Option<&'a Executable>) -> Candidate<'a> {
        Candidate {
            pid,
            name,
            executable,
            same_user: true,
            eligible: true,
            protected: false,
        }
    }

    #[test]
    fn plan_skips_background_helpers() {
        let mut helper = cand(1, "ServiceExtension", None);
        helper.eligible = false;
        let mut grammarly = cand(2, "Grammarly Desktop", None);
        grammarly.eligible = false;
        let plan = plan(
            [helper, grammarly, cand(3, "WhatsApp", None)],
            &labels(&["WhatsApp", "Grammarly"]),
        );
        assert_eq!(plan["WhatsApp"], vec![3]);
        assert!(plan["Grammarly"].is_empty());
    }

    fn labels(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn plan_selects_only_requested_closeable_catalog_labels() {
        let signed = exe(Signature::Signed("2DC432GLL2".into()), false);
        let plan = plan(
            [
                cand(1, "ChatGPT", Some(&signed)),
                cand(2, "Discord Helper", None),
                cand(3, "node", None),
                cand(4, "Slack", None),
            ],
            &labels(&[
                "ChatGPT",
                "Discord",
                "Unsigned programs running",
                "Screen overlay window",
            ]),
        );
        assert_eq!(plan["ChatGPT"], vec![1]);
        assert_eq!(plan["Discord"], vec![2]);
        assert!(plan["Unsigned programs running"].is_empty());
        assert!(plan["Screen overlay window"].is_empty());
        assert!(!plan.contains_key("Node.js runtime") && !plan.contains_key("Slack"));
    }

    #[test]
    fn executable_labels_select_only_the_requested_matching_processes() {
        let unsigned = exe(Signature::Unsigned, false);
        let mut downloaded = exe(Signature::Signed("Vendor".into()), false);
        downloaded.user_writable = true;
        let mut unknown = exe(Signature::Unknown, false);
        unknown.user_writable = true;
        let candidates = || {
            [
                cand(1, "custom-tool", Some(&unsigned)),
                cand(2, "downloaded-tool", Some(&downloaded)),
                cand(3, "unreadable-tool", Some(&unknown)),
            ]
        };
        let unsigned_plan = plan(candidates(), &labels(&[UNSIGNED_LABEL]));
        assert_eq!(unsigned_plan[UNSIGNED_LABEL], [1]);
        let folder_plan = plan(candidates(), &labels(&[USER_FOLDER_LABEL]));
        assert_eq!(folder_plan[USER_FOLDER_LABEL], [2]);
        let unrelated = plan(candidates(), &labels(&["Running inside a virtual machine"]));
        assert!(unrelated.values().all(Vec::is_empty));
    }

    #[test]
    fn executable_labels_never_override_process_protections() {
        let mut unsigned = exe(Signature::Unsigned, false);
        unsigned.user_writable = true;
        let mut me = unsigned.clone();
        me.is_self = true;
        let mut apple = unsigned.clone();
        apple.signature = Signature::Signed("Apple".into());
        let mut system = cand(1, "system-service", Some(&unsigned));
        system.protected = true;
        let mut other = cand(2, "other-user", Some(&unsigned));
        other.same_user = false;
        let mut helper = cand(3, "background-helper", Some(&unsigned));
        helper.eligible = false;
        let result = plan(
            [
                system,
                other,
                helper,
                cand(4, "safeagent", Some(&me)),
                cand(5, "Apple service", Some(&apple)),
                cand(6, "Google Chrome", Some(&unsigned)),
                cand(7, "Google Chrome Helper (Renderer)", Some(&unsigned)),
                cand(8, "msedge.exe", Some(&unsigned)),
                cand(9, "Chromium", Some(&unsigned)),
            ],
            &labels(&[UNSIGNED_LABEL, USER_FOLDER_LABEL]),
        );
        assert!(result.values().all(Vec::is_empty), "{result:?}");
    }

    #[test]
    fn a_process_can_match_multiple_requested_labels() {
        let mut node = exe(Signature::Unsigned, false);
        node.user_writable = true;
        let result = plan(
            [cand(1, "node", Some(&node))],
            &labels(&["Node.js runtime", UNSIGNED_LABEL, USER_FOLDER_LABEL]),
        );
        assert!(result.values().all(|pids| pids == &[1]));
    }

    #[test]
    fn plan_never_selects_browsers_self_ancestors_os_or_other_users() {
        let me = exe(Signature::Unsigned, true);
        let apple = exe(Signature::Signed("Apple".into()), false);
        let mut other_user = cand(5, "Zoom", None);
        other_user.same_user = false;
        let mut ancestor = cand(6, "cmd.exe", None);
        ancestor.protected = true;
        let mut protected_app = cand(7, "Discord", None);
        protected_app.protected = true;
        let plan = plan(
            [
                cand(1, "Google Chrome Helper (Renderer)", None),
                cand(2, "chrome.exe", None),
                cand(3, "msedge.exe", None),
                cand(4, "ChatGPT", Some(&me)),
                cand(8, "python3", Some(&apple)),
                other_user,
                ancestor,
                protected_app,
            ],
            &labels(&["ChatGPT", "Zoom", "Discord", "Python runtime"]),
        );
        assert!(plan.values().all(Vec::is_empty), "{plan:?}");
    }

    #[test]
    fn outcome_buckets_labels_without_pids() {
        let mut plan = BTreeMap::new();
        plan.insert("A".to_string(), vec![1, 2]);
        plan.insert("B".to_string(), vec![3]);
        plan.insert("C".to_string(), vec![]);
        let result = outcome(&plan, |pid| pid == 2);
        assert_eq!(result.still_running, ["A"]);
        assert_eq!(result.closed, ["B"]);
        assert_eq!(result.not_found, ["C"]);
    }

    #[test]
    fn closeable_set_excludes_non_app_categories() {
        for category in [
            "unverified",
            "overlay",
            "display",
            "environment",
            "remote-access",
        ] {
            assert!(!CLOSEABLE.contains(&category));
        }
    }
}
