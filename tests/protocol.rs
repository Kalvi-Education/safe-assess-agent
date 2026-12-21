use safeagent::{messaging, origin_allowed, probes, Connection, MAX_REQUEST_BYTES};
use serde_json::{json, Value};
use std::io::Cursor;

fn handle_request(bytes: &[u8]) -> safeagent::Reply {
    Connection::default().handle_request(bytes)
}

fn request(command: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "protocolVersion": 2,
        "requestId": "12345678-1234-4234-8234-123456789abc",
        "command": command,
        "challenge": "0123456789abcdef"
    }))
    .unwrap()
}

fn framed(payload: &[u8]) -> Vec<u8> {
    let mut bytes = (payload.len() as u32).to_ne_bytes().to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

fn decode(bytes: &[u8]) -> Value {
    let length = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as usize;
    serde_json::from_slice(&bytes[4..4 + length]).unwrap()
}

#[test]
fn replies_preserve_correlation_and_do_not_claim_hello_scanned() {
    let reply = handle_request(&request("hello"));
    assert!(reply.ok);
    assert_eq!(
        reply.request_id.as_deref(),
        Some("12345678-1234-4234-8234-123456789abc")
    );
    assert_eq!(reply.challenge.as_deref(), Some("0123456789abcdef"));
    assert!(reply.observed_at > 0);
    assert!(reply.findings.is_empty());
    let json = serde_json::to_value(&reply).unwrap();
    assert_eq!(
        json["closeSupport"],
        serde_json::json!({"contractVersion":1,"grantVersion":3})
    );
    assert_eq!(json["preflightSupport"], json["closeSupport"]);
    assert_ne!(
        reply.capabilities.processes.status,
        probes::Status::Available
    );
    assert_eq!(
        reply.capabilities.overlays.status,
        if cfg!(any(target_os = "macos", target_os = "windows")) {
            probes::Status::NotChecked
        } else {
            probes::Status::Unsupported
        }
    );
    let check = handle_request(&request("check"));
    assert!(!check.ok);
    assert!(check.findings.is_empty());
    assert_eq!(check.error.as_ref().unwrap().code, "UNAUTHORIZED");
    assert!(serde_json::to_value(&check)
        .unwrap()
        .get("closeSupport")
        .is_none());
    assert_eq!(check.request_id, reply.request_id);
    assert_eq!(check.challenge, reply.challenge);
    assert!(check.observed_at >= reply.observed_at);
}

#[test]
fn hello_keeps_auth_binding_separate_from_correlation_and_connection_local() {
    let mut first = Connection::default();
    let hello = first.handle_request(&request("hello"));
    let repeated = first.handle_request(&request("hello"));
    let other = Connection::default().handle_request(&request("hello"));
    assert_eq!(hello.agent_instance_id, repeated.agent_instance_id);
    assert_eq!(hello.auth_challenge, repeated.auth_challenge);
    assert_ne!(hello.auth_challenge, hello.challenge);
    assert_ne!(hello.agent_instance_id, other.agent_instance_id);
    assert_ne!(hello.auth_challenge, other.auth_challenge);
    assert_eq!(hello.auth_challenge.unwrap().len(), 43);
    assert_eq!(hello.agent_instance_id.unwrap().len(), 22);
    assert_eq!(
        first
            .handle_request(&request("observe"))
            .error
            .unwrap()
            .code,
        "UNKNOWN_COMMAND"
    );
}

#[test]
fn frames_support_byte_at_a_time_reads() {
    struct SplitRead(Cursor<Vec<u8>>);
    impl std::io::Read for SplitRead {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let length = buffer.len().min(1);
            std::io::Read::read(&mut self.0, &mut buffer[..length])
        }
    }
    let mut input = SplitRead(Cursor::new(framed(&request("hello"))));
    let mut output = Vec::new();
    messaging(&mut input, &mut output).unwrap();
    assert_eq!(decode(&output)["ok"], true);
}

#[test]
fn unknown_command_is_an_explicit_correlated_error() {
    let reply = handle_request(&request("kill"));
    assert!(!reply.ok);
    assert_eq!(reply.error.unwrap().code, "UNKNOWN_COMMAND");
    assert!(reply.request_id.is_some());
}

#[test]
fn invalid_json_version_fields_and_bounds_are_rejected() {
    assert_eq!(handle_request(b"{").error.unwrap().code, "INVALID_JSON");
    for (key, value, code) in [
        ("protocolVersion", json!(1), "UNSUPPORTED_VERSION"),
        ("requestId", json!("not-a-uuid"), "INVALID_REQUEST"),
        ("challenge", json!("short"), "INVALID_REQUEST"),
        ("challenge", json!("a".repeat(129)), "INVALID_REQUEST"),
        ("challenge", json!("a b c d e f g h i"), "INVALID_REQUEST"),
        ("extra", json!(true), "INVALID_REQUEST"),
    ] {
        let mut input: Value = serde_json::from_slice(&request("hello")).unwrap();
        input[key] = value;
        assert_eq!(
            handle_request(&serde_json::to_vec(&input).unwrap())
                .error
                .unwrap()
                .code,
            code
        );
    }
    let duplicate = br#"{"protocolVersion":1,"protocolVersion":1,"requestId":"12345678-1234-4234-8234-123456789abc","challenge":"0123456789abcdef","command":"hello"}"#;
    assert_eq!(
        handle_request(duplicate).error.unwrap().code,
        "INVALID_REQUEST"
    );
}

#[test]
fn malformed_frames_fail_explicitly_and_end_stream() {
    for bytes in [vec![1, 0], framed(b"hello")[..6].to_vec(), vec![0, 0, 0, 0]] {
        let mut output = Vec::new();
        assert!(messaging(&mut Cursor::new(bytes), &mut output).is_err());
        assert_eq!(decode(&output)["error"]["code"], "MALFORMED_FRAME");
    }
}

#[test]
fn oversized_frame_is_rejected_before_reading_or_allocating_payload() {
    let mut output = Vec::new();
    let header = ((MAX_REQUEST_BYTES + 1) as u32).to_ne_bytes();
    assert!(messaging(&mut Cursor::new(header), &mut output).is_err());
    assert_eq!(decode(&output)["error"]["code"], "FRAME_TOO_LARGE");
    assert_eq!(
        handle_request(&vec![b' '; MAX_REQUEST_BYTES + 1])
            .error
            .unwrap()
            .code,
        "FRAME_TOO_LARGE"
    );
}

#[test]
fn eof_exits_and_invalid_json_does_not_desynchronize_next_frame() {
    let mut input = framed(b"{");
    input.extend(framed(&request("hello")));
    let mut output = Vec::new();
    messaging(&mut Cursor::new(input), &mut output).unwrap();
    assert_eq!(decode(&output)["error"]["code"], "INVALID_JSON");
    let offset = 4 + u32::from_ne_bytes(output[..4].try_into().unwrap()) as usize;
    assert_eq!(decode(&output[offset..])["ok"], true);
    let mut empty = Vec::new();
    messaging(&mut Cursor::new([]), &mut empty).unwrap();
    assert!(empty.is_empty());
}

#[test]
fn unsupported_and_probe_failure_are_distinct() {
    let mut capabilities = probes::capabilities();
    capabilities.overlays.status = probes::Status::Unsupported;
    let mut findings = Vec::new();
    probes::apply_display_result(&mut capabilities.displays, Err("OS failure"), &mut findings);
    assert_eq!(capabilities.displays.status, probes::Status::Error);
    assert_eq!(capabilities.overlays.status, probes::Status::Unsupported);
    assert!(findings.is_empty());
    probes::apply_display_result(&mut capabilities.displays, Ok(0), &mut findings);
    assert_eq!(capabilities.displays.status, probes::Status::Error);
    probes::apply_display_result(&mut capabilities.displays, Ok(2), &mut findings);
    assert_eq!(capabilities.displays.status, probes::Status::Available);
    assert_eq!(findings[0].display_count, Some(2));
}

#[test]
fn matching_groups_helpers_and_avoids_substring_false_positives() {
    let findings = probes::group_applications([
        "Discord.exe",
        "Discord Helper",
        "Discord Helper (Renderer)",
        "notdiscord",
        "coreparsecd",
        "OBS64.EXE",
    ]);
    assert_eq!(findings.len(), 2);
    let discord = findings
        .iter()
        .find(|finding| finding.id == "application:discord")
        .unwrap();
    assert_eq!(discord.process_count, Some(3));
    assert_eq!(discord.category, "communication");
}

#[test]
fn reports_hotkey_clipboard_and_ai_overlay_tools_by_exact_name() {
    let findings = probes::group_applications([
        "Raycast",
        "Maccy",
        "AutoHotkey64.exe",
        "Final Round AI",
        "Perplexity Helper",
        "raycastnotes",
        "pastebin",
    ]);
    let ids: Vec<&str> = findings.iter().map(|finding| finding.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "application:final-round-ai",
            "application:perplexity",
            "application:raycast",
            "application:autohotkey",
            "application:maccy",
        ]
    );
    let raycast = findings
        .iter()
        .find(|f| f.id == "application:raycast")
        .unwrap();
    assert_eq!(raycast.category, "editor");
    assert_eq!(raycast.label, "Raycast");
}

#[test]
fn origin_allowlist_is_strict_and_fail_closed() {
    let id = "abcdefghijklmnopabcdefghijklmnop";
    let origin = format!("chrome-extension://{id}/");
    assert!(origin_allowed(&origin, id));
    for config in [
        "",
        "*",
        "abcdefghijklmnopabcdefghijklmnop,",
        " abcdefghijklmnopabcdefghijklmnop",
    ] {
        assert!(!origin_allowed(&origin, config));
    }
    for origin in [
        format!("chrome-extension://{id}"),
        format!("chrome-extension://{id}/evil"),
        format!("https://{id}/"),
        "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".to_owned(),
    ] {
        assert!(!origin_allowed(&origin, id));
    }
}

#[test]
fn remote_observations_report_session_and_catalog_services_only() {
    use safeagent::remote::{strongest, Observations, ServiceState, CATEGORY, SERVICES};
    let mut services = vec![ServiceState::Absent; SERVICES.len()];
    services[0] = ServiceState::Running;
    services[1] = ServiceState::Installed;
    services[2] = ServiceState::Unknown;
    let observations = Observations {
        remote_session: Some(true),
        remote_control: Some(false),
        services,
    };
    let ids: Vec<_> = observations
        .findings()
        .into_iter()
        .map(|f| {
            assert_eq!(f.category, CATEGORY);
            assert!(f.process_count.is_none() && f.window_count.is_none());
            f.id
        })
        .collect();
    assert_eq!(
        ids,
        [
            "remote:session",
            "remote:service-running:anydesk",
            "remote:service-installed:teamviewer",
        ]
    );
    assert!(observations.incomplete());
    assert!(Observations::default().findings().is_empty());
    assert_eq!(
        strongest(ServiceState::Unknown, ServiceState::Installed),
        ServiceState::Installed
    );
    assert_eq!(
        strongest(ServiceState::Absent, ServiceState::Unknown),
        ServiceState::Unknown
    );
}

#[test]
fn renamed_binaries_match_by_original_filename_or_publisher() {
    use safeagent::signing::{Executable, Signature};
    let identity = |signature, company: Option<&str>, original: Option<&str>| Executable {
        signature,
        company: company.map(str::to_owned),
        original_filename: original.map(str::to_owned),
        product_name: None,
        user_writable: false,
        is_self: false,
    };
    let signed_anydesk = identity(
        Signature::Signed("AnyDesk Software GmbH".into()),
        None,
        None,
    );
    let stripped_anydesk = identity(Signature::Unsigned, Some("AnyDesk Software GmbH"), None);
    let renamed_obs = identity(Signature::Unknown, None, Some("obs64.exe"));
    let benign = identity(
        Signature::Signed("Spotify AB".into()),
        Some("Spotify AB"),
        None,
    );
    let findings = probes::group_processes([
        ("notes.exe", Some(&signed_anydesk)),
        ("helper.exe", Some(&stripped_anydesk)),
        ("video.exe", Some(&renamed_obs)),
        ("Spotify.exe", Some(&benign)),
        ("pythonw.exe", None),
    ]);
    let ids: Vec<_> = findings.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "application:anydesk",
            "application:obs",
            "application:python",
            "executable:unsigned",
        ]
    );
    assert_eq!(findings[0].process_count, Some(2));
}

#[test]
fn unverified_executables_are_counted_but_never_from_unknown_or_self() {
    use safeagent::signing::{Executable, Signature};
    let identity = |signature, user_writable, is_self| Executable {
        signature,
        company: None,
        original_filename: None,
        product_name: None,
        user_writable,
        is_self,
    };
    let unsigned = identity(Signature::Unsigned, true, false);
    let unknown = identity(Signature::Unknown, false, false);
    let agent = identity(Signature::Unsigned, true, true);
    let processes = [
        ("tool.exe", Some(&unsigned)),
        ("protected.exe", Some(&unknown)),
        ("safeagent.exe", Some(&agent)),
    ];
    let findings = probes::group_processes(processes);
    let summary: Vec<_> = findings
        .iter()
        .map(|f| (f.id.as_str(), f.category, f.process_count))
        .collect();
    assert_eq!(
        summary,
        [
            ("executable:unsigned", "unverified", Some(1)),
            ("executable:user-writable-path", "unverified", Some(1)),
            ("executable:unsigned-user-folder", "unverified", Some(1)),
        ]
    );
}

#[test]
fn user_folder_names_include_signed_and_background_apps_without_changing_counts() {
    use safeagent::signing::{Executable, Signature};
    let downloaded = Executable {
        signature: Signature::Signed("Vendor".into()),
        company: None,
        original_filename: None,
        product_name: None,
        user_writable: true,
        is_self: false,
    };
    let helper = Executable {
        signature: Signature::Unknown,
        ..downloaded.clone()
    };
    let installed = Executable {
        user_writable: false,
        ..downloaded.clone()
    };
    let agent = Executable {
        is_self: true,
        ..downloaded.clone()
    };
    let findings = probes::group_eligible([
        ("ExampleApp", Some(&downloaded), true),
        ("ExampleHelper", Some(&helper), false),
        ("ExampleApp", Some(&downloaded), true),
        ("InstalledApp", Some(&installed), true),
        ("safeagent", Some(&agent), true),
    ]);
    let folder = findings
        .iter()
        .find(|f| f.id == "executable:user-writable-path")
        .expect("user-folder finding");
    assert_eq!(folder.process_count, Some(3));
    assert_eq!(folder.display_names, ["ExampleApp", "ExampleHelper"]);
    assert_eq!(folder.category, "unverified");
}

#[test]
fn user_folder_names_are_bounded_and_missing_names_do_not_remove_the_finding() {
    use safeagent::signing::{Executable, Signature};
    let executable = Executable {
        signature: Signature::Signed("Vendor".into()),
        company: None,
        original_filename: None,
        product_name: None,
        user_writable: true,
        is_self: false,
    };
    let names = [
        "/Users/student/Documents/private",
        r"C:\Users\student\private.exe",
        "AppOne",
        " AppOne ",
        "AppTwo",
        "AppThree",
        "AppFour",
        "AppFive",
        "AppSix",
    ];
    let findings = probes::group_processes(names.map(|name| (name, Some(&executable))));
    let folder = findings
        .iter()
        .find(|f| f.id == "executable:user-writable-path")
        .expect("user-folder finding");
    assert_eq!(folder.process_count, Some(names.len()));
    assert_eq!(
        folder.display_names,
        ["AppOne", "AppTwo", "AppThree", "AppFour", "AppFive"]
    );
    let serialized = serde_json::to_string(folder).expect("serializable finding");
    assert!(!serialized.contains("private"));
    let unnamed = probes::group_processes([(names[0], Some(&executable))]);
    let folder = unnamed
        .iter()
        .find(|f| f.id == "executable:user-writable-path")
        .expect("names must not determine whether a finding is emitted");
    assert_eq!(folder.process_count, Some(1));
    assert!(folder.display_names.is_empty());
}

#[test]
fn high_risk_group_is_only_unsigned_programs_from_user_folders() {
    use safeagent::signing::{Executable, Signature};
    let identity = |signature, user_writable| Executable {
        signature,
        company: None,
        original_filename: None,
        product_name: None,
        user_writable,
        is_self: false,
    };
    let downloaded = identity(Signature::Unsigned, true);
    let installed_unsigned = identity(Signature::Unsigned, false);
    let signed_download = identity(Signature::Signed("Vendor".into()), true);
    let unreadable = identity(Signature::Unknown, true);
    let findings = probes::group_eligible([
        ("cheat.exe", Some(&downloaded), true),
        ("vendor-helper.exe", Some(&installed_unsigned), true),
        ("setup.exe", Some(&signed_download), true),
        ("locked.exe", Some(&unreadable), true),
        ("background.exe", Some(&downloaded), false),
    ]);
    let high = findings
        .iter()
        .find(|f| f.id == probes::HIGH_RISK_ID)
        .expect("high-risk finding");
    assert_eq!(high.process_count, Some(1));
    assert_eq!(high.display_names, ["cheat.exe"]);
    assert_eq!(high.category, "unverified");
}

#[test]
fn signed_policy_blocks_extra_apps_by_name_or_publisher_like_the_catalog() {
    use safeagent::auth::BlockedApp;
    use safeagent::signing::{Executable, Signature};
    let app = |names: &[&str], publishers: &[&str]| BlockedApp {
        id: "cluely".into(),
        category: "ai-assistant".into(),
        label: "Cluely".into(),
        names: names.iter().map(|s| s.to_string()).collect(),
        publishers: publishers.iter().map(|s| s.to_string()).collect(),
    };
    let renamed = Executable {
        signature: Signature::Signed("Cluely Inc.".into()),
        company: None,
        original_filename: Some("Cluely.exe".into()),
        product_name: None,
        user_writable: false,
        is_self: false,
    };
    let by_name = probes::policy_findings(
        &[app(&["cluely"], &[])],
        [("notes.exe", Some(&renamed), true)],
    );
    assert_eq!(by_name[0].id, "policy:cluely");
    assert_eq!(by_name[0].category, "ai-assistant");
    let by_publisher = probes::policy_findings(
        &[app(&[], &["cluely inc."])],
        [("x.exe", Some(&renamed), true)],
    );
    assert_eq!(by_publisher.len(), 1);
    let ineligible = probes::policy_findings(
        &[app(&["cluely"], &[])],
        [("cluely.exe", Some(&renamed), false)],
    );
    assert!(ineligible.is_empty());
}

#[test]
fn user_writable_heuristic_covers_download_desktop_documents_temp_and_profile_root() {
    use safeagent::signing::user_writable;
    let profile = Some(r"C:\Users\student");
    let temp = Some(r"C:\Users\student\AppData\Local\Temp");
    for path in [
        r"C:\Users\student\Downloads\notes.exe",
        r"c:\users\STUDENT\desktop\x\y.exe",
        r"C:\Users\student\Documents\tool.exe",
        r"C:\Users\student\AppData\Local\Temp\a.exe",
        r"C:\Users\student\run.exe",
    ] {
        assert!(user_writable(path, profile, temp), "{path}");
    }
    for path in [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Users\student\AppData\Local\Programs\Microsoft VS Code\Code.exe",
        r"C:\Users\student\AppData\Local\Kalvium\SafeAgent\safeagent.exe",
        r"C:\Users\studentx\Downloads\a.exe",
    ] {
        assert!(!user_writable(path, profile, temp), "{path}");
    }
}

#[test]
fn virtual_machine_detection_ignores_plain_hyper_v_hosts() {
    use safeagent::environment::{finding, is_virtual_machine};
    assert!(is_virtual_machine(
        &["Google", "Google Compute Engine"],
        None
    ));
    assert!(is_virtual_machine(&["innotek GmbH", "VirtualBox"], None));
    assert!(is_virtual_machine(
        &["Microsoft Corporation", "Virtual Machine"],
        None
    ));
    assert!(is_virtual_machine(
        &["Dell Inc.", "XPS 13"],
        Some("VMwareVMware")
    ));
    // Hyper-V / VBS on a physical laptop reports "Microsoft Hv": not a VM by itself.
    assert!(!is_virtual_machine(
        &["Dell Inc.", "XPS 13"],
        Some("Microsoft Hv")
    ));
    assert!(!is_virtual_machine(&["LENOVO", "ThinkPad"], None));
    assert_eq!(finding(true).unwrap().id, "environment:virtual-machine");
    assert!(finding(false).is_none());
}

#[cfg(target_os = "macos")]
#[test]
fn mac_team_id_matches_renamed_app_and_user_writable_paths() {
    use safeagent::signing::{user_writable_mac, Executable, Signature};
    let renamed_discord = Executable {
        signature: Signature::Signed("53Q6R32WPB".into()),
        company: None,
        original_filename: None,
        product_name: None,
        user_writable: false,
        is_self: false,
    };
    let findings = probes::group_processes([("Notes Helper", Some(&renamed_discord))]);
    assert_eq!(findings[0].id, "application:discord");
    let home = Some("/Users/student");
    assert!(user_writable_mac("/Users/student/Downloads/tool", home));
    assert!(user_writable_mac("/private/var/folders/ab/T/x", home));
    assert!(!user_writable_mac(
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        home
    ));
    assert!(!user_writable_mac(
        "/Users/student/Library/Application Support/x",
        home
    ));
}

#[test]
fn catalog_0_2_4_detects_student_facing_apps_by_process_name() {
    for (process, id, category) in [
        ("WhatsApp.exe", "application:whatsapp", "communication"),
        ("Telegram.exe", "application:telegram", "communication"),
        ("Signal.exe", "application:signal", "communication"),
        ("parsecd.exe", "application:parsec", "remote-desktop"),
        (
            "QuickAssist.exe",
            "application:quick-assist",
            "remote-desktop",
        ),
        ("Cursor.exe", "application:cursor", "editor"),
        ("chromedriver.exe", "application:selenium", "editor"),
        ("autoit3.exe", "application:autoit", "editor"),
        ("Gemini", "application:gemini", "ai-assistant"),
        ("bandicam.exe", "application:bandicam", "screen-recorder"),
        ("ManyCam.exe", "application:manycam", "screen-recorder"),
    ] {
        let findings = probes::group_applications([process]);
        let hit = findings.iter().find(|f| f.id == id);
        assert!(hit.is_some(), "{process} should be detected as {id}");
        assert_eq!(hit.unwrap().category, category, "{process}");
    }
}

#[test]
fn catalog_0_2_4_does_not_flag_ordinary_apps_or_generic_names() {
    let ordinary = [
        "chrome.exe",
        "explorer.exe",
        "svchost.exe",
        "msedge.exe",
        "Spotify.exe",
        "chat.exe",
        "line.exe",
        "element.exe",
        "jan.exe",
        "poe.exe",
        "Finder",
        "Google Chrome",
    ];
    let findings = probes::group_applications(ordinary);
    assert!(
        findings.iter().all(|f| !f.id.starts_with("application:")),
        "unexpected app findings: {:?}",
        findings.iter().map(|f| &f.id).collect::<Vec<_>>()
    );
}

#[test]
fn catalog_0_2_4_publisher_match_catches_renamed_messengers() {
    use safeagent::signing::{Executable, Signature};
    for (signer, id) in [
        ("WhatsApp LLC", "application:whatsapp"),
        ("57T9237FN3", "application:whatsapp"),
        ("6N38VWS5BX", "application:telegram"),
        ("VDXQ22DGB9", "application:cursor"),
    ] {
        let renamed = Executable {
            signature: Signature::Signed(signer.into()),
            company: None,
            original_filename: None,
            product_name: None,
            user_writable: false,
            is_self: false,
        };
        let findings = probes::group_processes([("notes.exe", Some(&renamed))]);
        assert!(findings.iter().any(|f| f.id == id), "{signer} -> {id}");
    }
}

#[cfg(target_os = "linux")]
#[test]
fn linux_helpers_classify_units_sessions_and_paths() {
    use safeagent::{
        remote::{linux_remote_session, linux_unit_installed, ServiceState},
        signing::user_writable_linux,
    };
    let dir = std::env::temp_dir().join(format!("safeagent-units-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("anydesk.service"), "").unwrap();
    assert_eq!(
        linux_unit_installed(&[dir.as_path()], "anydesk"),
        ServiceState::Installed
    );
    assert_eq!(
        linux_unit_installed(&[dir.as_path()], "teamviewerd"),
        ServiceState::Absent
    );
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(linux_remote_session(true, false));
    assert!(linux_remote_session(false, true));
    assert!(!linux_remote_session(false, false));
    let home = Some("/home/student");
    assert!(user_writable_linux("/home/student/Downloads/tool", home));
    assert!(user_writable_linux("/tmp/x", home));
    assert!(!user_writable_linux("/usr/bin/python3", home));
    assert!(!user_writable_linux("/opt/google/chrome/chrome", home));
}

#[test]
fn renamed_rustdesk_and_getscreen_are_caught_by_identity_not_filename() {
    use safeagent::signing::{Executable, Signature};
    let exe = |signature, company: Option<&str>, original: Option<&str>, product: Option<&str>| {
        Executable {
            signature,
            company: company.map(str::to_owned),
            original_filename: original.map(str::to_owned),
            product_name: product.map(str::to_owned),
            user_writable: false,
            is_self: false,
        }
    };
    // Real identities read from the vendor installers (Nov 2026).
    let rustdesk_signed = exe(Signature::Signed("PURSLANE".into()), None, None, None);
    let rustdesk_stripped = exe(
        Signature::Unsigned,
        None,
        Some("rustdesk.exe"),
        Some("RustDesk"),
    );
    let rustdesk_product_only = exe(Signature::Unknown, None, None, Some("RustDesk"));
    let rustdesk_mac = exe(
        Signature::Signed("HZF9JMC8YN".into()),
        None,
        None,
        Some("com.carriez.rustdesk"),
    );
    let getscreen_signed = exe(
        Signature::Signed("POINT B LTD".into()),
        Some("Point B Ltd"),
        None,
        None,
    );
    let getscreen_company = exe(
        Signature::Unsigned,
        Some("Point B Ltd"),
        None,
        Some("Getscreen.me"),
    );
    let getscreen_mac = exe(
        Signature::Signed("C27DXG66ZZ".into()),
        None,
        None,
        Some("com.getscreen.me"),
    );
    let innocent = exe(
        Signature::Signed("Spotify AB".into()),
        Some("Spotify AB"),
        None,
        Some("Spotify"),
    );
    let ids = |list: Vec<(&str, &Executable)>| -> Vec<String> {
        probes::group_processes(list.into_iter().map(|(n, e)| (n, Some(e))))
            .into_iter()
            .filter(|f| f.id.starts_with("application:"))
            .map(|f| f.id)
            .collect()
    };
    for (name, identity, want) in [
        ("notes.exe", &rustdesk_signed, "application:rustdesk"),
        ("svc.exe", &rustdesk_stripped, "application:rustdesk"),
        ("helper.exe", &rustdesk_product_only, "application:rustdesk"),
        ("Notes", &rustdesk_mac, "application:rustdesk"),
        ("calc.exe", &getscreen_signed, "application:getscreen"),
        ("updater.exe", &getscreen_company, "application:getscreen"),
        ("Helper", &getscreen_mac, "application:getscreen"),
    ] {
        assert_eq!(ids(vec![(name, identity)]), [want], "{name}");
    }
    // Plain names still work, and an innocent signed app is never matched.
    assert_eq!(
        ids(vec![("rustdesk.exe", &innocent)]),
        ["application:rustdesk"]
    );
    assert_eq!(
        ids(vec![("getscreen.exe", &innocent)]),
        ["application:getscreen"]
    );
    assert_eq!(ids(vec![("Spotify.exe", &innocent)]), Vec::<String>::new());
}

#[test]
fn support_trace_records_command_timing_and_error_without_content() {
    use safeagent::{messaging_traced, Trace};
    let challenge = "SECRET-CORRELATION-VALUE-12345";
    let frame = |command: &str| {
        let body = serde_json::json!({"protocolVersion":2,
            "requestId":"12345678-1234-4234-8234-123456789abc",
            "command":command,"challenge":challenge});
        let bytes = serde_json::to_vec(&body).unwrap();
        let mut framed = (bytes.len() as u32).to_ne_bytes().to_vec();
        framed.extend(bytes);
        framed
    };
    let mut input = frame("hello");
    input.extend(frame("check"));
    input.extend(frame("unknown-thing"));
    let mut trace = Trace::default();
    messaging_traced(
        &mut std::io::Cursor::new(input),
        &mut Vec::new(),
        &mut trace,
    )
    .unwrap();
    let summary = trace.summary();
    assert!(summary.starts_with("total="), "{summary}");
    assert!(summary.contains("hello:"), "{summary}");
    assert!(
        summary.contains("check:") && summary.contains(":UNAUTHORIZED"),
        "{summary}"
    );
    // Unknown commands are bucketed, never echoed; request content never reaches the log.
    assert!(
        summary.contains("other:") && !summary.contains("unknown-thing"),
        "{summary}"
    );
    assert!(
        !summary.contains(challenge) && !summary.contains("12345678-1234"),
        "{summary}"
    );
}

#[test]
fn only_top_level_mac_app_main_executables_count_for_catalog() {
    let home = Some("/Users/zigyasu");
    for path in [
        "/Applications/ChatGPT.app/Contents/MacOS/ChatGPT",
        "/Applications/WhatsApp.app/Contents/MacOS/WhatsApp",
        "/Applications/Grammarly Desktop.app/Contents/MacOS/Grammarly Desktop",
        "/Users/zigyasu/Applications/Comet.app/Contents/MacOS/Comet",
        "/opt/homebrew/bin/node",
    ] {
        assert!(probes::main_app_executable(path, home), "{path}");
    }
    for path in [
        "/Applications/WhatsApp.app/Contents/PlugIns/ServiceExtension.appex/Contents/MacOS/ServiceExtension",
        "/Applications/Grammarly Desktop.app/Contents/Library/LaunchAgents/Grammarly Desktop Helper.app/Contents/MacOS/Grammarly Desktop Helper",
        "/Users/zigyasu/Library/Application Support/com.grammarly.ProjectLlama/Grammarly Desktop Update Service",
        "/Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Versions/A/Helpers/browser_crashpad_handler",
        "/Applications/Perplexity.app/Contents/Frameworks/Perplexity Helper.app/Contents/MacOS/Perplexity Helper",
        "/Applications/Slack.app/Contents/XPCServices/Updater.xpc/Contents/MacOS/Updater",
        "/Applications/ChatGPT.app/Contents/Resources/helper",
    ] {
        assert!(!probes::main_app_executable(path, home), "{path}");
    }
}

#[test]
fn ineligible_background_processes_never_produce_catalog_findings() {
    let findings = probes::group_eligible([
        ("ServiceExtension", None, false),
        ("Grammarly Desktop Helper", None, false),
        ("Grammarly Desktop", None, false),
        ("WhatsApp", None, true),
    ]);
    let ids: Vec<_> = findings.iter().map(|f| f.id.as_str()).collect();
    assert_eq!(ids, ["application:whatsapp"]);
}

#[cfg(not(windows))]
#[test]
fn os_owned_parsecd_never_matches_but_real_parsec_does() {
    use safeagent::signing::{Executable, Signature};
    use std::path::Path;
    let apple =
        Path::new("/System/Library/PrivateFrameworks/CoreParsec.framework/Versions/A/parsecd");
    assert!(!probes::catalog_eligible(Some(apple)));
    let real = Path::new("/Applications/Parsec.app/Contents/MacOS/parsecd");
    assert!(probes::catalog_eligible(Some(real)));
    let signed = |signer: &str| Executable {
        signature: Signature::Signed(signer.into()),
        company: None,
        original_filename: None,
        product_name: None,
        user_writable: false,
        is_self: false,
    };
    let (apple_exe, parsec_exe) = (signed("Apple"), signed("Parsec Cloud, Inc."));
    let ids = |rows: Vec<(&'static str, Option<&Executable>, bool)>| {
        probes::group_eligible(rows)
            .into_iter()
            .map(|f| f.id)
            .collect::<Vec<_>>()
    };
    assert!(ids(vec![("parsecd", Some(&apple_exe), true)]).is_empty());
    assert!(ids(vec![(
        "parsecd",
        None,
        probes::catalog_eligible(Some(apple))
    )])
    .is_empty());
    assert_eq!(
        ids(vec![(
            "parsecd",
            Some(&parsec_exe),
            probes::catalog_eligible(Some(real))
        )]),
        ["application:parsec"]
    );
}
