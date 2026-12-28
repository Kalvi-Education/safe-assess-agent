//! Explicit observations of student-facing macOS apps that otherwise remain protected OS
//! processes. These findings require manual remediation; they never authorize termination.

use crate::probes::{Capability, Finding, Status};
use crate::signing::{Executable, Signature};

const MUSIC_IMAGE: &str = "/System/Applications/Music.app/Contents/MacOS/Music";
const FINDER_IMAGE: &str = "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder";
const TERMINAL_IMAGE: &str = "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal";
const COVERAGE_UNAVAILABLE: &str = "Music, Finder or Terminal identity or ownership could not be verified; macOS app state is unknown.";

/// Off unless the build sets `SAFEAGENT_MACOS_SYSTEM_APPS=true`. HIBu releases that predate the
/// `system-app` category reject the whole observation, so enable only after receivers ship it.
pub const ENABLED: bool = match option_env!("SAFEAGENT_MACOS_SYSTEM_APPS") {
    Some(value) => matches!(value.as_bytes(), b"true"),
    None => false,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum App {
    Music,
    Finder,
    Terminal,
}

impl App {
    fn from_image(image: Option<&str>) -> Option<Self> {
        match image {
            Some(MUSIC_IMAGE) => Some(Self::Music),
            Some(FINDER_IMAGE) => Some(Self::Finder),
            Some(TERMINAL_IMAGE) => Some(Self::Terminal),
            _ => None,
        }
    }

    fn from_identity(executable: Option<&Executable>) -> Option<Self> {
        match executable.and_then(|executable| executable.product_name.as_deref()) {
            Some("com.apple.Music") => Some(Self::Music),
            Some("com.apple.finder") => Some(Self::Finder),
            Some("com.apple.Terminal") => Some(Self::Terminal),
            _ => None,
        }
    }

    fn bundle_id(self) -> &'static str {
        match self {
            Self::Music => "com.apple.Music",
            Self::Finder => "com.apple.finder",
            Self::Terminal => "com.apple.Terminal",
        }
    }

    /// Stable wire labels remain independent of localized process/window-owner names.
    pub fn finding(self, process_count: Option<usize>, window_count: Option<usize>) -> Finding {
        let (id, label) = match self {
            Self::Music => ("application:apple-music", "Apple Music"),
            Self::Finder => ("application:finder", "Finder windows"),
            Self::Terminal => ("application:terminal", "Terminal"),
        };
        Finding {
            id: id.into(),
            category: "system-app",
            label: label.into(),
            display_names: Vec::new(),
            process_count,
            display_count: None,
            window_count,
            processes: Vec::new(),
        }
    }
}

/// Only the three canonical app images qualify. An exact path without its matching Apple
/// identity, or a recognized bundle without its image path, is incomplete coverage rather
/// than a clean result or a name-based exemption.
pub fn identify(
    image: Option<&str>,
    executable: Option<&Executable>,
) -> Result<Option<App>, &'static str> {
    let Some(app) = App::from_image(image) else {
        return if image.is_none() && App::from_identity(executable).is_some() {
            Err(COVERAGE_UNAVAILABLE)
        } else {
            Ok(None)
        };
    };
    match executable {
        Some(executable)
            if matches!(&executable.signature, Signature::Signed(signer) if signer == "Apple")
                && executable.product_name.as_deref() == Some(app.bundle_id()) =>
        {
            Ok(Some(app))
        }
        _ => Err(COVERAGE_UNAVAILABLE),
    }
}

/// Process observations count Music and Terminal. Finder's background shell is intentionally
/// absent: only its regular visible windows, observed separately, produce a finding.
#[derive(Default)]
pub struct Running {
    music: usize,
    terminal: usize,
    coverage_unavailable: bool,
}

impl Running {
    /// Only the browser user's apps contribute findings. Unknown ownership degrades coverage
    /// for these targets; unrelated inaccessible processes do not introduce broad errors.
    pub fn observe(
        &mut self,
        image: Option<&str>,
        executable: Option<&Executable>,
        same_user: Option<bool>,
    ) {
        match same_user {
            Some(false) => return,
            None => {
                self.coverage_unavailable |=
                    App::from_image(image).is_some() || App::from_identity(executable).is_some();
                return;
            }
            Some(true) => {}
        }
        match identify(image, executable) {
            Ok(Some(App::Music)) => self.music = self.music.saturating_add(1),
            Ok(Some(App::Terminal)) => self.terminal = self.terminal.saturating_add(1),
            Ok(Some(App::Finder) | None) => {}
            Err(_) => self.coverage_unavailable = true,
        }
    }

    pub fn apply(self, capability: &mut Capability, findings: &mut Vec<Finding>) {
        if self.coverage_unavailable {
            capability.status = Status::Error;
            capability.limitation = COVERAGE_UNAVAILABLE;
        }
        for (app, count) in [(App::Music, self.music), (App::Terminal, self.terminal)] {
            if count > 0 {
                findings.push(app.finding(Some(count), None));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apple(app: App) -> Executable {
        Executable {
            signature: Signature::Signed("Apple".into()),
            company: None,
            original_filename: None,
            product_name: Some(app.bundle_id().into()),
            user_writable: false,
            is_self: false,
        }
    }

    fn available() -> Capability {
        Capability {
            status: Status::Available,
            limitation: "Visible processes only.",
        }
    }

    #[test]
    fn canonical_apps_require_their_exact_signed_identity() {
        for (app, image) in [
            (App::Music, MUSIC_IMAGE),
            (App::Finder, FINDER_IMAGE),
            (App::Terminal, TERMINAL_IMAGE),
        ] {
            let executable = apple(app);
            assert_eq!(identify(Some(image), Some(&executable)), Ok(Some(app)));
            assert!(identify(Some(image), None).is_err());

            for signature in [
                Signature::Unknown,
                Signature::Unsigned,
                Signature::Signed("Not Apple".into()),
            ] {
                let mut executable = apple(app);
                executable.signature = signature;
                assert!(identify(Some(image), Some(&executable)).is_err());
            }
            for bundle_id in [None, Some("com.apple.Other"), Some("com.evil.Music")] {
                let mut executable = apple(app);
                executable.product_name = bundle_id.map(str::to_owned);
                assert!(identify(Some(image), Some(&executable)).is_err());
            }
        }
    }

    #[test]
    fn display_metadata_does_not_change_identity_or_labels() {
        let mut executable = apple(App::Music);
        executable.company = Some("Musique".into());
        executable.original_filename = Some("Música".into());
        let app = identify(Some(MUSIC_IMAGE), Some(&executable))
            .unwrap()
            .unwrap();
        assert_eq!(app, App::Music);
        assert_eq!(app.finding(Some(1), None).label, "Apple Music");
    }

    #[test]
    fn names_helpers_and_other_apple_images_do_not_match() {
        let executable = apple(App::Music);
        for image in [
            Some("Music"),
            Some("/Users/student/Downloads/Music.app/Contents/MacOS/Music"),
            Some("/System/Applications/Music.app/Contents/MacOS/Music Helper"),
            Some("/System/Applications/Notes.app/Contents/MacOS/Notes"),
            Some("/usr/libexec/Music"),
            Some("/System/Applications/Music.app/Contents/MacOS/Music/extra"),
        ] {
            assert_eq!(identify(image, Some(&executable)), Ok(None), "{image:?}");
            assert_eq!(identify(image, None), Ok(None), "{image:?}");
        }
    }

    #[test]
    fn missing_path_for_a_known_bundle_is_incomplete_coverage() {
        for app in [App::Music, App::Finder, App::Terminal] {
            let mut executable = apple(app);
            assert!(identify(None, Some(&executable)).is_err());
            executable.signature = Signature::Unknown;
            assert!(identify(None, Some(&executable)).is_err());
        }
        let mut unrelated = apple(App::Music);
        unrelated.product_name = Some("com.apple.Notes".into());
        assert_eq!(identify(None, Some(&unrelated)), Ok(None));
        assert_eq!(identify(None, None), Ok(None));

        let mut running = Running::default();
        running.observe(None, Some(&apple(App::Terminal)), Some(true));
        let mut capability = available();
        let mut findings = Vec::new();
        running.apply(&mut capability, &mut findings);
        assert_eq!(capability.status, Status::Error);
        assert!(findings.is_empty());
    }

    #[test]
    fn other_users_apps_do_not_produce_findings_or_coverage_errors() {
        let mut running = Running::default();
        for (app, image) in [
            (App::Music, MUSIC_IMAGE),
            (App::Finder, FINDER_IMAGE),
            (App::Terminal, TERMINAL_IMAGE),
        ] {
            running.observe(Some(image), Some(&apple(app)), Some(false));
            running.observe(Some(image), None, Some(false));
            running.observe(None, Some(&apple(app)), Some(false));
        }
        let mut capability = available();
        let mut findings = Vec::new();
        running.apply(&mut capability, &mut findings);
        assert_eq!(capability.status, Status::Available);
        assert!(findings.is_empty());
    }

    #[test]
    fn unknown_ownership_for_a_target_is_incomplete_without_app_findings() {
        for (app, image) in [
            (App::Music, MUSIC_IMAGE),
            (App::Finder, FINDER_IMAGE),
            (App::Terminal, TERMINAL_IMAGE),
        ] {
            let executable = apple(app);
            for (image, identity) in [
                (Some(image), None),
                (Some(image), Some(&executable)),
                (None, Some(&executable)),
                (Some("/unknown/location"), Some(&executable)),
            ] {
                let mut running = Running::default();
                running.observe(image, identity, None);
                let mut capability = available();
                let mut findings = Vec::new();
                running.apply(&mut capability, &mut findings);
                assert_eq!(capability.status, Status::Error, "{app:?}: {image:?}");
                assert_eq!(capability.limitation, COVERAGE_UNAVAILABLE);
                assert!(findings.is_empty());
            }
        }
    }

    #[test]
    fn unrelated_unknown_ownership_does_not_degrade_coverage() {
        let mut running = Running::default();
        let mut unrelated = apple(App::Music);
        unrelated.product_name = Some("com.apple.Notes".into());
        running.observe(None, None, None);
        running.observe(None, Some(&unrelated), None);
        running.observe(
            Some("/System/Applications/Notes.app/Contents/MacOS/Notes"),
            None,
            None,
        );
        let mut capability = available();
        let mut findings = Vec::new();
        running.apply(&mut capability, &mut findings);
        assert_eq!(capability.status, Status::Available);
        assert!(findings.is_empty());
    }

    #[test]
    fn unknown_ownership_preserves_findings_from_the_current_user() {
        let mut running = Running::default();
        running.observe(Some(MUSIC_IMAGE), Some(&apple(App::Music)), Some(true));
        running.observe(Some(TERMINAL_IMAGE), Some(&apple(App::Terminal)), None);
        let mut capability = available();
        let mut findings = Vec::new();
        running.apply(&mut capability, &mut findings);
        assert_eq!(capability.status, Status::Error);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "application:apple-music");
        assert_eq!(findings[0].process_count, Some(1));
    }

    #[test]
    fn running_apps_count_music_and_terminal_but_not_finder_background_shell() {
        let mut running = Running::default();
        let music = apple(App::Music);
        running.observe(Some(MUSIC_IMAGE), Some(&music), Some(true));
        running.observe(Some(MUSIC_IMAGE), Some(&music), Some(true));
        running.observe(
            Some(TERMINAL_IMAGE),
            Some(&apple(App::Terminal)),
            Some(true),
        );
        running.observe(Some(FINDER_IMAGE), Some(&apple(App::Finder)), Some(true));
        let mut capability = available();
        let mut findings = Vec::new();
        running.apply(&mut capability, &mut findings);
        assert_eq!(capability.status, Status::Available);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].id, "application:apple-music");
        assert_eq!(findings[0].process_count, Some(2));
        assert_eq!(findings[1].id, "application:terminal");
        assert_eq!(findings[1].process_count, Some(1));
        assert!(findings
            .iter()
            .all(|finding| finding.category == "system-app"
                && finding.window_count.is_none()
                && finding.display_names.is_empty()));
    }

    #[test]
    fn finder_background_shell_alone_has_no_process_finding() {
        let mut running = Running::default();
        running.observe(Some(FINDER_IMAGE), Some(&apple(App::Finder)), Some(true));
        let mut capability = available();
        let mut findings = Vec::new();
        running.apply(&mut capability, &mut findings);
        assert_eq!(capability.status, Status::Available);
        assert!(findings.is_empty());
    }

    #[test]
    fn identity_errors_preserve_observations_without_claiming_a_clean_scan() {
        let mut running = Running::default();
        running.observe(Some(MUSIC_IMAGE), Some(&apple(App::Music)), Some(true));
        running.observe(Some(TERMINAL_IMAGE), None, Some(true));
        running.observe(Some(FINDER_IMAGE), Some(&apple(App::Music)), Some(true));
        let mut capability = available();
        let mut findings = vec![App::Finder.finding(None, Some(2))];
        running.apply(&mut capability, &mut findings);
        assert_eq!(capability.status, Status::Error);
        assert_eq!(capability.limitation, COVERAGE_UNAVAILABLE);
        assert_eq!(findings.len(), 2);
        assert_eq!(findings[0].id, "application:finder");
        assert_eq!(findings[1].id, "application:apple-music");
    }

    #[test]
    fn absent_apps_preserve_capability_status_and_existing_findings() {
        let running = Running::default();
        let mut capability = available();
        capability.status = Status::Error;
        capability.limitation = "Existing enumeration failure.";
        let mut findings = vec![App::Finder.finding(None, Some(1))];
        running.apply(&mut capability, &mut findings);
        assert_eq!(capability.status, Status::Error);
        assert_eq!(capability.limitation, "Existing enumeration failure.");
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn finder_window_finding_contains_only_the_count_and_stable_label() {
        let finding = App::Finder.finding(None, Some(3));
        assert_eq!(finding.id, "application:finder");
        assert_eq!(finding.category, "system-app");
        assert_eq!(finding.label, "Finder windows");
        assert_eq!(finding.window_count, Some(3));
        assert_eq!(finding.process_count, None);
        assert_eq!(finding.display_count, None);
        assert!(finding.display_names.is_empty());
    }
}
