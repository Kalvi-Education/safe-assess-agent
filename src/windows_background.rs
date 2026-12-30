//! Package-backed exceptions for the generic unsigned-process finding only.
//! This does not mark a process as a trusted window owner or bypass named app policy.

// Exact (package family, executable path relative to the installed package) pairs.
// Some inbox components moved between packages across Windows releases.
const ALLOWED_IMAGES: &[(&str, &str)] = &[
    (
        "microsoft.windows.startmenuexperiencehost_cw5n1h2txyewy",
        "startmenuexperiencehost.exe",
    ),
    (
        "microsoft.windows.shellexperiencehost_cw5n1h2txyewy",
        "shellexperiencehost.exe",
    ),
    (
        "microsoftwindows.client.cbs_cw5n1h2txyewy",
        "searchhost.exe",
    ),
    ("microsoft.windows.search_cw5n1h2txyewy", "searchhost.exe"),
    ("microsoft.lockapp_cw5n1h2txyewy", "lockapp.exe"),
    (
        "microsoftwindows.client.cbs_cw5n1h2txyewy",
        "textinputhost.exe",
    ),
    (
        "microsoftwindows.client.cbs_cw5n1h2txyewy",
        r"inputapp\textinputhost.exe",
    ),
    (
        "microsoft.windows.sechealthui_cw5n1h2txyewy",
        "sechealthui.exe",
    ),
    ("microsoft.sechealthui_8wekyb3d8bbwe", "sechealthui.exe"),
    (
        "microsoftwindows.client.webexperience_cw5n1h2txyewy",
        r"widgetservice\widgetservice.exe",
    ),
];

fn listed_image(family: &str, installed: &str, image: &str) -> bool {
    let installed = installed.trim_end_matches('\\');
    let image = image.to_ascii_lowercase();
    let Some(relative) = image.strip_prefix(&format!("{}\\", installed.to_ascii_lowercase()))
    else {
        return false;
    };
    ALLOWED_IMAGES
        .iter()
        .any(|(expected_family, expected_image)| {
            family.eq_ignore_ascii_case(expected_family) && relative == *expected_image
        })
}

#[cfg(windows)]
pub(super) fn verified_package(process: windows::Win32::Foundation::HANDLE, image: &str) -> bool {
    use windows::{
        core::{HSTRING, PWSTR},
        ApplicationModel::PackageSignatureKind,
        Management::Deployment::PackageManager,
        Win32::{
            Foundation::{ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS},
            Storage::Packaging::Appx::GetPackageFullName,
            System::WinRT::{RoInitialize, RoUninitialize, RO_INIT_MULTITHREADED},
        },
    };

    struct WinRt;
    impl Drop for WinRt {
        fn drop(&mut self) {
            unsafe { RoUninitialize() };
        }
    }

    let verify = || -> Option<()> {
        // `image` was read from this same live process handle, never from argv.
        let basename = image.rsplit('\\').next()?;
        if !ALLOWED_IMAGES.iter().any(|(_, relative)| {
            relative
                .rsplit('\\')
                .next()
                .is_some_and(|name| basename.eq_ignore_ascii_case(name))
        }) {
            return None;
        }
        let mut length = 0;
        if unsafe { GetPackageFullName(process, &mut length, PWSTR::null()) }
            != ERROR_INSUFFICIENT_BUFFER
            || !(2..=256).contains(&length)
        {
            return None;
        }
        let mut full_name = vec![0; length as usize];
        if unsafe { GetPackageFullName(process, &mut length, PWSTR(full_name.as_mut_ptr())) }
            != ERROR_SUCCESS
        {
            return None;
        }
        let full_name =
            HSTRING::from_wide(full_name.get(..length.checked_sub(1)? as usize)?).ok()?;

        unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.ok()?;
        let _runtime = WinRt;
        // An empty SID selects the current user; no elevation or machine-wide inventory.
        let package = PackageManager::new()
            .ok()?
            .FindPackageByUserSecurityIdPackageFullName(&HSTRING::new(), &full_name)
            .ok()?;
        if !matches!(
            package.SignatureKind().ok()?,
            PackageSignatureKind::System | PackageSignatureKind::Store
        ) || package.IsDevelopmentMode().ok()?
            || !package.Status().ok()?.VerifyIsOK().ok()?
        {
            return None;
        }
        let family = package.Id().ok()?.FamilyName().ok()?.to_string_lossy();
        let installed = package.InstalledPath().ok()?.to_string_lossy();
        if !listed_image(&family, &installed, image) {
            return None;
        }
        // Both paths must still match after resolving any filesystem redirects.
        let installed = std::fs::canonicalize(installed).ok()?;
        let image = std::fs::canonicalize(image).ok()?;
        listed_image(&family, installed.to_str()?, image.to_str()?).then_some(())
    };
    verify().is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_seven_executables_have_exact_package_paths() {
        let root = r"C:\Installed\Package_1.2.3";
        let names: std::collections::BTreeSet<_> = ALLOWED_IMAGES
            .iter()
            .map(|(family, relative)| {
                assert!(listed_image(
                    &family.to_ascii_uppercase(),
                    root,
                    &format!(r"{root}\{relative}")
                ));
                relative.rsplit('\\').next().unwrap()
            })
            .collect();
        assert_eq!(
            names,
            [
                "lockapp.exe",
                "searchhost.exe",
                "sechealthui.exe",
                "shellexperiencehost.exe",
                "startmenuexperiencehost.exe",
                "textinputhost.exe",
                "widgetservice.exe"
            ]
            .into_iter()
            .collect()
        );
    }

    #[test]
    fn rejects_foreign_packages_copies_and_unlisted_package_images() {
        let root = r"C:\Program Files\WindowsApps\WebExperience";
        let family = "microsoftwindows.client.webexperience_cw5n1h2txyewy";
        let good = format!(r"{root}\WidgetService\WidgetService.exe");
        assert!(listed_image(family, root, &good));
        assert!(!listed_image(
            "microsoftwindows.client.webexperience_other",
            root,
            &good
        ));
        for image in [
            r"C:\Users\Student\Downloads\WidgetService.exe".into(),
            format!(r"{root}-copy\WidgetService\WidgetService.exe"),
            format!(r"{root}\Other\WidgetService.exe"),
            format!(r"{root}\WidgetService\..\WidgetService\WidgetService.exe"),
            format!(r"{root}\WidgetService\MicrosoftStartFeedProvider.exe"),
            format!(r"{root}\SearchHost.exe"),
        ] {
            assert!(!listed_image(family, root, &image), "{image}");
        }
    }
}
