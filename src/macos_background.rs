//! Exact Apple system image paths eligible for the unsigned-process fallback.
//! `kernel_task` is not a userspace executable; there is no image to allowlist.

const BACKGROUND_IMAGES: &[&str] = &[
    "/sbin/launchd",
    "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer",
    "/System/Library/PrivateFrameworks/SkyLight.framework/Versions/A/Resources/WindowServer",
    "/usr/libexec/runningboardd",
    "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow",
    "/System/Library/CoreServices/Dock.app/Contents/MacOS/Dock",
    "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mds",
    "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared",
    "/usr/libexec/trustd",
    "/usr/sbin/securityd",
    "/usr/libexec/syspolicyd",
    "/usr/sbin/coreaudiod",
    "/usr/sbin/bluetoothd",
    "/usr/sbin/wifid",
    "/usr/libexec/wifid",
    "/usr/libexec/locationd",
    "/usr/sbin/cfprefsd",
    "/usr/sbin/distnoted",
    "/usr/libexec/nsurlsessiond",
    "/System/Library/CoreServices/powerd.bundle/powerd",
    "/usr/libexec/containermanagerd",
    "/System/Library/CoreServices/TimeMachine/backupd",
    "/System/Library/CoreServices/Software Update.app/Contents/Resources/softwareupdated",
];

pub(super) fn listed_image(path: &str) -> bool {
    BACKGROUND_IMAGES.contains(&path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_exact_system_image_paths_match() {
        assert!(listed_image("/sbin/launchd"));
        assert!(listed_image("/usr/libexec/runningboardd"));
        assert!(listed_image("/usr/sbin/cfprefsd"));
        for path in [
            "/Users/student/Downloads/launchd",
            "/usr/local/sbin/launchd",
            "/usr/sbin/notifyd",
            "/usr/libexec/sharingd",
            "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            "/System/Library/CoreServices/Spotlight.app/Contents/MacOS/Spotlight",
        ] {
            assert!(!listed_image(path), "{path}");
        }
    }
}
