use safeagent::{
    macos_apps::App,
    overlays::{apply, Observations, Owner},
    probes::{capabilities, Status},
};

#[test]
fn finder_regular_windows_are_reported_without_flagging_its_desktop_or_terminating_owner() {
    let mut observations = Observations::new(false);
    // Desktop/icon windows and the Finder process alone must not block an assessment.
    observations.mac_system_app_window(Ok(Some(App::Finder)), Some(-2147483623));
    observations.mac_system_app_window(Ok(Some(App::Finder)), Some(20));
    observations.mac_owned_window(&Owner::System, Some(42), Some(-2147483623), None);
    observations.mac_system_app_window(Ok(Some(App::Finder)), Some(0));
    observations.mac_owned_window(&Owner::System, Some(42), Some(0), None);
    observations.mac_system_app_window(Ok(Some(App::Finder)), Some(0));
    observations.mac_owned_window(&Owner::System, Some(42), Some(0), None);
    assert!(observations.flagged_pids().is_empty());

    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Available);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].id, "application:finder");
    assert_eq!(findings[0].category, "system-app");
    assert_eq!(findings[0].label, "Finder windows");
    assert_eq!(findings[0].window_count, Some(2));
    assert_eq!(findings[0].process_count, None);
}

#[test]
fn finder_background_shell_and_unmatched_owner_names_stay_clear() {
    let mut observations = Observations::new(false);
    observations.mac_system_app_window(Ok(Some(App::Finder)), Some(-1));
    observations.mac_owned_window(&Owner::System, Some(42), Some(-1), None);
    observations.mac_system_app_window(Ok(None), Some(0));
    observations.mac_owned_window(&Owner::Other("Finder".into()), Some(43), Some(0), None);

    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Available);
    assert!(findings.is_empty());
}

#[test]
fn unreadable_finder_layers_preserve_findings_and_incomplete_coverage() {
    let mut observations = Observations::new(false);
    observations.mac_system_app_window(Ok(Some(App::Finder)), Some(0));
    observations.mac_owned_window(&Owner::System, Some(42), Some(0), None);
    observations.mac_system_app_window(Ok(Some(App::Finder)), None);
    observations.mac_owned_window(&Owner::System, Some(42), None, None);

    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Error);
    assert_eq!(findings[0].id, "application:finder");
}

#[test]
fn missing_window_owner_pid_or_image_does_not_report_clean() {
    for message in [
        "Window owner PID unavailable",
        "Window owner image unavailable",
    ] {
        let mut observations = Observations::new(false);
        observations.mac_system_app_window(Err(message), Some(0));
        observations.mac_owned_window(&Owner::Unknown, None, Some(0), None);
        let mut caps = capabilities();
        let mut findings = Vec::new();
        apply(Ok(observations), &mut caps.overlays, &mut findings);
        assert_eq!(caps.overlays.status, Status::Error);
        assert!(findings.is_empty());
    }
}

#[test]
fn mac_metadata_groups_properties_without_suppressing_system_windows() {
    let mut observations = Observations::default();
    observations.mac_window(Some(0), Some(1));
    observations.mac_window(Some(25), Some(0));
    observations.mac_window(Some(3), Some(0));
    observations.mac_window(Some(-1), Some(2));
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Available);
    assert_eq!(findings.len(), 2);
    assert!(findings
        .iter()
        .all(|finding| finding.window_count == Some(2)));
    assert!(findings
        .iter()
        .all(|finding| finding.category == "overlay" && finding.process_count.is_none()));
}

#[test]
fn windows_requires_visible_topmost_and_layered_or_transparent() {
    let mut observations = Observations::default();
    observations.windows_window(false, Some(0x80008), Some(0));
    observations.windows_window(true, Some(0x8), Some(0));
    observations.windows_window(true, Some(0x80000), Some(0));
    observations.windows_window(true, Some(0), Some(0));
    observations.windows_window(true, Some(0x80008), Some(0));
    observations.windows_window(true, Some(0x28), Some(0));
    assert_eq!(observations.scanned, 5);
    assert_eq!(observations.elevated, 2);
    assert!(!observations.incomplete);
}

#[test]
fn missing_metadata_preserves_observations_but_never_reports_clean() {
    let mut observations = Observations::default();
    observations.mac_window(Some(3), None);
    observations.windows_window(true, None, Some(0));
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Error);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].window_count, Some(1));
}

#[test]
fn unavailable_session_and_empty_enumeration_are_errors() {
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Err("API unavailable"), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Error);
    assert_eq!(caps.overlays.limitation, "API unavailable");
    apply(
        Ok(Observations::default()),
        &mut caps.overlays,
        &mut findings,
    );
    assert_eq!(caps.overlays.status, Status::Error);
    assert!(findings.is_empty());
}

#[test]
fn windows_flags_capture_excluded_and_non_activating_topmost_windows() {
    let mut observations = Observations::default();
    // WDA_EXCLUDEFROMCAPTURE and WDA_MONITOR are both hidden from capture.
    observations.windows_window(true, Some(0), Some(0x11));
    observations.windows_window(true, Some(0), Some(0x1));
    // Topmost + WS_EX_NOACTIVATE; NOACTIVATE alone (not topmost) is ordinary.
    observations.windows_window(true, Some(0x0800_0008), Some(0));
    observations.windows_window(true, Some(0x0800_0000), Some(0));
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Available);
    let count = |id: &str| {
        findings
            .iter()
            .find(|f| f.id == id)
            .and_then(|f| f.window_count)
    };
    assert_eq!(count("overlay:sharing-restricted"), Some(2));
    assert_eq!(count("overlay:no-activate"), Some(1));
    assert_eq!(count("overlay:elevated-window"), None);
}

#[test]
fn windows_unreadable_affinity_is_incomplete_not_clean() {
    let mut observations = Observations::default();
    observations.windows_window(true, Some(0), None);
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Error);
}

#[test]
fn mac_system_owners_are_scanned_but_never_flagged() {
    let mut observations = Observations::default();
    // The menu bar on every Mac.
    observations.mac_owned_window(&Owner::System, None, Some(24), Some(1));
    observations.mac_owned_window(&Owner::System, None, Some(20), Some(1));
    observations.mac_owned_window(&Owner::System, None, Some(25), Some(0));
    observations.mac_owned_window(&Owner::Other("Finder".into()), None, Some(0), Some(1));
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Available);
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn mac_non_system_or_unknown_owner_still_flagged() {
    let mut observations = Observations::default();
    observations.mac_owned_window(&Owner::Other("Cluely".into()), Some(4242), Some(3), Some(0));
    observations.mac_owned_window(&Owner::Unknown, None, Some(3), Some(1));
    observations.mac_owned_window(
        &Owner::Other("window server".into()),
        None,
        Some(24),
        Some(1),
    );
    assert_eq!(observations.flagged_pids(), [4242]);
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    let elevated = findings
        .iter()
        .find(|f| f.id == "overlay:elevated-window")
        .unwrap();
    assert_eq!(elevated.window_count, Some(3));
    assert_eq!(elevated.display_names, ["Cluely", "window server"]);
    assert!(findings.iter().all(|f| !f.label.contains("Cluely")));
}

#[test]
fn live_mac_snapshot_with_only_menu_bar_elevated_is_clean() {
    let mut observations = Observations::default();
    // Live M4 Pro listing: 13 normal windows plus the menu bar (Window Server, layer 24, sharing 1).
    for _ in 0..13 {
        observations.mac_owned_window(&Owner::Other("Finder".into()), None, Some(0), Some(1));
    }
    observations.mac_owned_window(&Owner::System, None, Some(24), Some(1));
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Available);
    assert!(findings.is_empty(), "{findings:?}");
}

fn live_mac_snapshot_without_permission(observations: &mut Observations) {
    // Same Mac queried without Screen Recording permission: sharing reads 0 for other apps.
    for _ in 0..4 {
        observations.mac_owned_window(&Owner::Chrome, None, Some(0), Some(0));
    }
    observations.mac_owned_window(&Owner::System, None, Some(-2147483624), Some(0));
    observations.mac_owned_window(&Owner::System, None, Some(-2147483626), Some(0));
    observations.mac_owned_window(&Owner::System, None, Some(24), Some(1));
}

#[test]
fn mac_without_capture_permission_never_reports_sharing_restricted() {
    let mut observations = Observations::new(false);
    live_mac_snapshot_without_permission(&mut observations);
    observations.mac_owned_window(&Owner::Other("Cluely".into()), None, Some(0), None);
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Available);
    assert!(caps
        .overlays
        .limitation
        .contains("Screen Recording permission"));
    assert!(findings.is_empty(), "{findings:?}");
}

#[test]
fn mac_without_capture_permission_still_flags_elevated_windows() {
    let mut observations = Observations::new(false);
    observations.mac_owned_window(&Owner::Other("Cluely".into()), None, Some(3), Some(0));
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].id, "overlay:elevated-window");
}

#[test]
fn mac_with_capture_permission_flags_genuine_capture_excluded_window() {
    let mut observations = Observations::new(true);
    for _ in 0..4 {
        observations.mac_owned_window(&Owner::Chrome, None, Some(0), Some(1));
    }
    observations.mac_owned_window(&Owner::System, None, Some(24), Some(1));
    observations.mac_owned_window(&Owner::Other("Cluely".into()), None, Some(0), Some(0));
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Available);
    assert_eq!(caps.overlays.limitation, safeagent::overlays::LIMITATION);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].id, "overlay:sharing-restricted");
    assert_eq!(findings[0].window_count, Some(1));
}

#[test]
fn windows_chrome_and_system_overlays_are_allowed_but_other_owners_are_named() {
    let mut observations = Observations::default();
    let topmost_layered = Some(0x80008);
    // Chrome's sharing bar and Meet picture-in-picture; the Windows taskbar.
    observations.windows_owned_window(&Owner::Chrome, 0, true, topmost_layered, Some(0));
    observations.windows_owned_window(&Owner::System, 0, true, topmost_layered, Some(0x11));
    observations.windows_owned_window(
        &Owner::Other("cluely.exe".into()),
        0,
        true,
        topmost_layered,
        Some(0),
    );
    observations.windows_owned_window(
        &Owner::Other("ghost.exe".into()),
        0,
        true,
        Some(0),
        Some(0x11),
    );
    observations.windows_owned_window(&Owner::Unknown, 0, true, topmost_layered, Some(0));
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Available);
    let find = |id: &str| findings.iter().find(|f| f.id == id).unwrap();
    assert_eq!(find("overlay:elevated-window").window_count, Some(2));
    assert_eq!(
        find("overlay:elevated-window").display_names,
        ["cluely.exe"]
    );
    assert_eq!(find("overlay:sharing-restricted").window_count, Some(1));
    assert_eq!(
        find("overlay:sharing-restricted").display_names,
        ["ghost.exe"]
    );
}

#[test]
fn only_a_verified_identity_can_be_chrome_or_system() {
    use safeagent::signing::{Executable, Signature};
    let unsigned = Executable {
        signature: Signature::Unsigned,
        company: None,
        original_filename: None,
        product_name: None,
        user_writable: true,
        is_self: false,
    };
    // A renamed unsigned copy named like Chrome is still another program.
    assert_eq!(
        Owner::classify(Some("chrome.exe"), Some(&unsigned), "chrome.exe"),
        Owner::Other("chrome.exe".into())
    );
    assert_eq!(
        Owner::classify(Some("x"), None, "x"),
        Owner::Other("x".into())
    );
    assert_eq!(
        Owner::classify(None, Some(&unsigned), "x"),
        Owner::Other("x".into())
    );
}

#[cfg(target_os = "macos")]
#[test]
fn mac_system_ui_is_identified_by_verified_apple_image_not_localized_name() {
    use safeagent::signing::{Executable, Signature};
    let apple = Executable {
        signature: Signature::Signed("Apple".into()),
        company: None,
        original_filename: None,
        product_name: Some("com.apple.controlcenter".into()),
        user_writable: false,
        is_self: false,
    };
    let image = "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter";
    let mut observations = Observations::new(true);
    for name in [
        "Control Center",
        "Control Centre",
        "Kontrollzentrum",
        "Centre de contrôle",
    ] {
        let owner = Owner::classify(Some(image), Some(&apple), name);
        assert_eq!(owner, Owner::System);
        observations.mac_owned_window(&owner, None, Some(25), Some(0));
    }
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(caps.overlays.status, Status::Available);
    assert!(findings.is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn mac_system_names_never_exempt_an_unverified_or_non_system_image() {
    use safeagent::signing::{Executable, Signature};
    let image = "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter";
    let identity = |signature| Executable {
        signature,
        company: None,
        original_filename: None,
        product_name: None,
        user_writable: false,
        is_self: false,
    };
    let mut observations = Observations::new(false);
    for signature in [
        Signature::Unknown,
        Signature::Unsigned,
        Signature::Signed("Vendor".into()),
    ] {
        let owner = Owner::classify(Some(image), Some(&identity(signature)), "Control Centre");
        assert_eq!(owner, Owner::Other("Control Centre".into()));
        observations.mac_owned_window(&owner, None, Some(25), Some(0));
    }
    let outside = Owner::classify(
        Some("/Users/student/Downloads/ControlCenter"),
        Some(&identity(Signature::Signed("Apple".into()))),
        "Control Centre",
    );
    assert_eq!(outside, Owner::Other("Control Centre".into()));
    observations.mac_owned_window(&outside, None, Some(25), Some(0));
    let unavailable = Owner::classify(None, None, "Control Centre");
    observations.mac_owned_window(&unavailable, None, Some(25), Some(0));
    let mut caps = capabilities();
    let mut findings = Vec::new();
    apply(Ok(observations), &mut caps.overlays, &mut findings);
    assert_eq!(findings[0].window_count, Some(5));
    assert_eq!(findings[0].display_names, ["Control Centre"]);
}
