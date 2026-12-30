//! Exact Debian/Ubuntu background executable and owning package pairs. Package ownership
//! is an installation signal, not a cryptographic integrity check.

const BACKGROUND_IMAGES: &[(&str, &[&str])] = &[
    ("gnome-shell", &["gnome-shell"]),
    ("tracker-miner-fs", &["tracker-miner-fs"]),
    ("tracker-miner-fs-3", &["tracker-miner-fs"]),
    ("wireplumber", &["wireplumber"]),
    ("packagekitd", &["packagekit"]),
    ("snapd", &["snapd"]),
    ("flatpak-system-helper", &["flatpak"]),
    ("fwupd", &["fwupd"]),
    ("avahi-daemon", &["avahi-daemon"]),
    ("cups-browsed", &["cups-browsed", "cups-filters"]),
    ("polkitd", &["polkitd", "policykit-1"]),
    ("udisksd", &["udisks2"]),
];

// Enumerate shipped GNOME Settings Daemon helpers rather than trusting a gsd-* wildcard.
const GNOME_SETTINGS_IMAGES: &[&str] = &[
    "gsd-a11y-settings",
    "gsd-automount",
    "gsd-clipboard",
    "gsd-color",
    "gsd-datetime",
    "gsd-disk-utility-notify",
    "gsd-housekeeping",
    "gsd-keyboard",
    "gsd-media-keys",
    "gsd-mouse",
    "gsd-power",
    "gsd-print-notifications",
    "gsd-printer",
    "gsd-rfkill",
    "gsd-screensaver-proxy",
    "gsd-sharing",
    "gsd-smartcard",
    "gsd-sound",
    "gsd-usb-protection",
    "gsd-wacom",
    "gsd-wwan",
    "gsd-xsettings",
];

fn expected_packages(image: &str) -> &'static [&'static str] {
    if GNOME_SETTINGS_IMAGES.contains(&image) {
        return &["gnome-settings-daemon"];
    }
    BACKGROUND_IMAGES
        .iter()
        .find(|(name, _)| *name == image)
        .map_or(&[], |(_, packages)| *packages)
}

fn manifest_matches(name: &str, packages: &[&str]) -> bool {
    let Some(stem) = name.strip_suffix(".list") else {
        return false;
    };
    let package = match stem.split_once(':') {
        Some((package, arch))
            if !arch.is_empty()
                && arch
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') =>
        {
            package
        }
        Some(_) => return false,
        None => stem,
    };
    packages.contains(&package)
}

#[cfg(target_os = "linux")]
pub(super) fn verified_package(pid: u32, image: &std::path::Path) -> bool {
    use std::{fs, os::unix::fs::MetadataExt, path::Path};

    let Some(name) = image.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let packages = expected_packages(name);
    if packages.is_empty() {
        return false;
    }
    // Restrict the fallback to the running inode at its trusted system path. In particular,
    // deleted images, copies and bind mounts from a different mount namespace don't qualify.
    let Ok(canonical) = fs::canonicalize(image) else {
        return false;
    };
    if !(canonical.starts_with("/usr/bin")
        || canonical.starts_with("/usr/sbin")
        || canonical.starts_with("/usr/lib")
        || canonical.starts_with("/usr/libexec"))
    {
        return false;
    }
    let root_owned = |path: &Path| {
        fs::symlink_metadata(path).is_ok_and(|metadata| {
            !metadata.file_type().is_symlink()
                && metadata.uid() == 0
                && metadata.mode() & 0o022 == 0
        })
    };
    let same_inode = |left: &fs::Metadata, right: &fs::Metadata| {
        left.dev() == right.dev() && left.ino() == right.ino()
    };
    let Ok(installed) = fs::metadata(&canonical) else {
        return false;
    };
    if !installed.is_file()
        || !canonical.ancestors().all(root_owned)
        || !fs::metadata(format!("/proc/{pid}/exe"))
            .is_ok_and(|running| same_inode(&installed, &running))
    {
        return false;
    }
    let info = Path::new("/var/lib/dpkg/info");
    if !info.ancestors().all(root_owned) {
        return false;
    }
    fs::read_dir(info).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| manifest_matches(name, packages))
                && root_owned(&entry.path())
                && entry.file_type().is_ok_and(|kind| kind.is_file())
                && fs::read_to_string(entry.path()).is_ok_and(|manifest| {
                    manifest.lines().map(Path::new).any(|path| {
                        path.is_absolute()
                            && path.file_name() == image.file_name()
                            && fs::canonicalize(path).is_ok_and(|path| path == canonical)
                    })
                })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_background_executables_and_expected_packages_match() {
        for (image, packages) in BACKGROUND_IMAGES {
            for package in *packages {
                assert!(manifest_matches(
                    &format!("{package}:amd64.list"),
                    expected_packages(image)
                ));
            }
        }
        assert!(manifest_matches(
            "gnome-settings-daemon.list",
            expected_packages("gsd-power")
        ));
        assert!(!manifest_matches(
            "gnome-settings-daemon.list",
            expected_packages("gsd-unlisted")
        ));
        assert!(!manifest_matches(
            "other.list",
            expected_packages("gnome-shell")
        ));
        assert!(!manifest_matches(
            "snapd-extra.list",
            expected_packages("snapd")
        ));
        assert!(!manifest_matches("snapd:.list", expected_packages("snapd")));
        for image in [
            "gnome-software",
            "xdg-desktop-portal",
            "pipewire",
            "evolution-alarm-notify",
        ] {
            assert!(expected_packages(image).is_empty());
        }
    }
}
