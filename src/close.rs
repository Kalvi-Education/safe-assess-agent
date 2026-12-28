//! Consented close of catalog apps and high-risk unsigned user-folder programs named by an
//! `assessment-close` grant.
use crate::signing::Executable;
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
// HIBu groups the native overlay findings under this label in signed Close grants.
const GROUPED_OVERLAY_LABEL: &str = "Screen overlay window";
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
    plan_with_policy(candidates, labels, &[], &[])
}

/// As `plan`, plus server-signed blocklist entries closeable by their exact label,
/// plus third-party processes owning flagged overlay windows (`overlay_pids`,
/// intersected with the overlay finding labels present in `labels`).
pub fn plan_with_policy<'a>(
    candidates: impl IntoIterator<Item = Candidate<'a>>,
    labels: &[String],
    blocked: &[crate::auth::BlockedApp],
    overlay_pids: &[u32],
) -> BTreeMap<String, Vec<u32>> {
    let mut plan: BTreeMap<String, Vec<u32>> =
        labels.iter().map(|l| (l.clone(), Vec::new())).collect();
    for c in candidates {
        if c.protected || !c.same_user || !c.eligible || browser(c.name) {
            continue;
        }
        if let Some(e) = c.executable {
            // Apple platform binaries are OS processes even when a catalog alias matches.
            if e.is_self || crate::probes::apple_platform(Some(e)) {
                continue;
            }
        }
        let catalog = crate::probes::catalog_entry(c.name, c.executable);
        // The testing browser is reported under its own label, never the unsigned group.
        if let Some(pids) = c
            .executable
            .filter(|_| !matches!(catalog, Some((_, crate::probes::CHROME_FOR_TESTING))))
            .filter(|e| crate::probes::high_risk_executable(e))
            .and_then(|_| plan.get_mut(crate::probes::HIGH_RISK_LABEL))
        {
            pids.push(c.pid);
        }
        // Flagged overlay owners are third-party apps the student asked to close,
        // under exactly the protections above (never browsers, Self, Apple
        // platform, protected ancestors, other users, or background helpers —
        // and never the Chrome hosting the assessment, whose windows the
        // overlay probe classifies as an allowed owner and never flags).
        if overlay_pids.contains(&c.pid) {
            for label in labels.iter().filter(|label| {
                label.as_str() == GROUPED_OVERLAY_LABEL
                    || crate::overlays::OVERLAY_LABELS.contains(&label.as_str())
            }) {
                if let Some(pids) = plan.get_mut(label) {
                    if !pids.contains(&c.pid) {
                        pids.push(c.pid);
                    }
                }
            }
        }
        for app in blocked {
            let matched = !crate::probes::policy_findings(
                std::slice::from_ref(app),
                [(c.name, c.executable, true)],
            )
            .is_empty();
            if matched {
                if let Some(pids) = plan.get_mut(&app.label) {
                    if !pids.contains(&c.pid) {
                        pids.push(c.pid);
                    }
                }
            }
        }
        let Some((category, label)) = catalog else {
            continue;
        };
        if !CLOSEABLE.contains(&category) {
            continue;
        }
        if let Some(pids) = plan.get_mut(label) {
            if !pids.contains(&c.pid) {
                pids.push(c.pid);
            }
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

pub fn run(labels: &[String], blocked: &[crate::auth::BlockedApp]) -> CloseResult {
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
    // Fresh overlay scan at close time: only currently flagged third-party
    // owners are eligible, and their PIDs never leave the agent. Linux has no
    // overlay observability, so nothing is ever eligible there.
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    let overlay_pids = crate::overlays::scan()
        .map(|observations| observations.flagged_pids().to_vec())
        .unwrap_or_default();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let overlay_pids: Vec<u32> = Vec::new();
    let plan = plan_with_policy(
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
        blocked,
        &overlay_pids,
    );
    let unique: std::collections::BTreeSet<u32> = plan.values().flatten().copied().collect();
    let targets: Vec<(Pid, u64)> = unique
        .iter()
        .filter_map(|pid| {
            let pid = Pid::from_u32(*pid);
            Some((pid, system.process(pid)?.start_time()))
        })
        .collect();
    let pids: Vec<Pid> = targets.iter().map(|(pid, _)| *pid).collect();
    // A pid reused by another process after exit counts as closed and is never signalled.
    let alive = |system: &System, pid: Pid| {
        targets.iter().any(|(p, start)| {
            *p == pid
                && system.process(pid).is_some_and(|q| {
                    q.start_time() == *start && q.status() != ProcessStatus::Zombie
                })
        })
    };
    let wait = |system: &mut System, limit: Duration| {
        let deadline = Instant::now() + limit;
        loop {
            system.refresh_processes_specifics(
                ProcessesToUpdate::Some(&pids),
                true,
                ProcessRefreshKind::nothing(),
            );
            if !pids.iter().any(|pid| alive(system, *pid)) || Instant::now() >= deadline {
                return;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    };
    if !pids.is_empty() {
        polite(&system, &pids);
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
    use crate::signing::Signature;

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
    fn chrome_for_testing_close_is_scoped_to_the_requested_app() {
        let mut downloaded = exe(Signature::Unsigned, false);
        downloaded.user_writable = true;
        let mut ancestor = cand(5, "Google Chrome for Testing", None);
        ancestor.protected = true;
        let mut other_user = cand(6, "Google Chrome for Testing", None);
        other_user.same_user = false;
        let selected = plan(
            [
                cand(1, "Google Chrome for Testing", Some(&downloaded)),
                cand(2, "Google Chrome", None),
                cand(3, "Google Chrome for Testing Helper", None),
                cand(4, "chrome_crashpad_handler", None),
                ancestor,
                other_user,
            ],
            &labels(&["Google Chrome for Testing", crate::probes::HIGH_RISK_LABEL]),
        );
        assert_eq!(selected["Google Chrome for Testing"], [1]);
        assert!(selected[crate::probes::HIGH_RISK_LABEL].is_empty());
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
            "system-app",
            "unverified",
            "overlay",
            "display",
            "environment",
            "remote-access",
        ] {
            assert!(!CLOSEABLE.contains(&category));
        }
    }

    #[test]
    fn macos_system_app_findings_never_select_processes_for_termination() {
        let apple = exe(Signature::Signed("Apple".into()), false);
        let selected = plan_with_policy(
            [
                cand(1, "Music", Some(&apple)),
                cand(2, "Finder", Some(&apple)),
                cand(3, "Terminal", Some(&apple)),
            ],
            &labels(&["Apple Music", "Finder windows", "Terminal"]),
            &[],
            &[1, 2, 3],
        );
        assert!(selected.values().all(Vec::is_empty));
    }

    #[test]
    fn high_risk_label_closes_only_unsigned_user_folder_programs_behind_protections() {
        let mut downloaded = exe(Signature::Unsigned, false);
        downloaded.user_writable = true;
        let installed = exe(Signature::Unsigned, false);
        let mut unknown = exe(Signature::Unknown, false);
        unknown.user_writable = true;
        let mut protected = cand(4, "service.exe", Some(&downloaded));
        protected.protected = true;
        let mut other_user = cand(5, "other.exe", Some(&downloaded));
        other_user.same_user = false;
        let result = plan(
            [
                cand(1, "cheat.exe", Some(&downloaded)),
                cand(2, "vendor-helper.exe", Some(&installed)),
                cand(3, "locked.exe", Some(&unknown)),
                protected,
                other_user,
                cand(6, "chrome.exe", Some(&downloaded)),
            ],
            &labels(&[crate::probes::HIGH_RISK_LABEL]),
        );
        assert_eq!(result[crate::probes::HIGH_RISK_LABEL], [1]);
    }

    #[test]
    fn signed_policy_label_closes_matches_but_never_protected_processes() {
        let target = exe(Signature::Signed("Cluely Inc.".into()), false);
        let app = crate::auth::BlockedApp {
            id: "cluely".into(),
            category: "ai-assistant".into(),
            label: "Cluely".into(),
            names: vec!["cluely".into()],
            publishers: vec![],
        };
        let mut protected = cand(2, "cluely.exe", Some(&target));
        protected.protected = true;
        let result = plan_with_policy(
            [cand(1, "cluely.exe", Some(&target)), protected],
            &labels(&["Cluely"]),
            &[app],
            &[],
        );
        assert_eq!(result["Cluely"], [1]);
    }

    #[test]
    fn flagged_overlay_owners_close_under_same_protections() {
        let third_party = exe(Signature::Signed("Other Inc.".into()), false);
        for label in [
            "Screen overlay window",
            crate::overlays::OVERLAY_ELEVATED_LABEL,
        ] {
            let mut protected = cand(8, "Kivi", Some(&third_party));
            protected.protected = true;
            let mut other_user = cand(11, "Other app", Some(&third_party));
            other_user.same_user = false;
            let mut helper = cand(12, "Background helper", Some(&third_party));
            helper.eligible = false;
            let result = plan_with_policy(
                [
                    cand(7, "Kivi", Some(&third_party)),
                    cand(9, "Google Chrome", Some(&third_party)),
                    cand(10, "Dia", Some(&third_party)),
                    other_user,
                    helper,
                    cand(13, "Ordinary app", Some(&third_party)),
                    protected,
                ],
                &labels(&[label]),
                &[],
                &[7, 8, 9, 10, 11, 12],
            );
            assert_eq!(result[label], [7, 10], "{label}");
        }

        // Without the overlay label in the grant, owners are untouched.
        let result = plan_with_policy(
            [cand(7, "Kivi", Some(&third_party))],
            &labels(&["Unrelated app"]),
            &[],
            &[7],
        );
        assert!(result["Unrelated app"].is_empty());
    }
}
