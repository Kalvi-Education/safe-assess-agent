use crate::probes::{Capability, Finding, Status};

pub const LIMITATION: &str = "Visible window metadata only, not proof of assistance or capture exclusion. System UI and legitimate utilities can match; hidden windows, other desktops and inaccessible metadata may be missed. No titles, owners, PIDs or images are returned. macOS sharing state does not establish modern capture behavior. Windows capture affinity and non-activating style are read from window metadata only; hooks and hidden or other-desktop windows are not inspected.";

pub const LIMITATION_NO_CAPTURE_PERMISSION: &str = "Visible window metadata only, not proof of assistance. Capture exclusion could not be checked without Screen Recording permission, because macOS then reports other apps' windows as not shareable. System UI and legitimate utilities can match; hidden windows, other desktops and inaccessible metadata may be missed. No titles, owners, PIDs or images are returned.";

const WS_EX_TOPMOST: u32 = 0x8;
const WS_EX_TRANSPARENT: u32 = 0x20;
const WS_EX_LAYERED: u32 = 0x80000;
const WS_EX_NOACTIVATE: u32 = 0x0800_0000;

#[derive(Default)]
pub struct Observations {
    pub scanned: usize,
    pub elevated: usize,
    pub restricted: usize,
    pub no_activate: usize,
    pub incomplete: bool,
    /// macOS sharing state is not counted: without Screen Recording permission it reads 0
    /// for every other app's window.
    pub sharing_unchecked: bool,
    elevated_owners: Vec<String>,
    restricted_owners: Vec<String>,
}

/// macOS system UI owners (menu bar is "Window Server" at layer 24). Owner names only; never
/// titles, and never returned in findings.
const MAC_SYSTEM_OWNERS: [&str; 9] = [
    "Window Server",
    "Dock",
    "Control Center",
    "Notification Center",
    "SystemUIServer",
    "Spotlight",
    "loginwindow",
    "TextInputMenuAgent",
    "Wallpaper",
];

/// Who drew a window. Allowed owners are the same on every OS: the operating system's own UI and
/// genuine Google Chrome, whose screen-sharing bar and Meet picture-in-picture windows the
/// assessment itself needs. Chrome's contents stay visible to Layer 1 screen capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    System,
    Chrome,
    Other(String),
    Unknown,
}

impl Owner {
    fn allowed(&self) -> bool {
        matches!(self, Owner::System | Owner::Chrome)
    }

    /// One rule for every OS. `image` is the owning process's executable path and `executable`
    /// its verified identity. A missing identity is Unknown, never allowed.
    pub fn classify(
        image: Option<&str>,
        executable: Option<&crate::signing::Executable>,
        display_name: &str,
    ) -> Self {
        let (Some(image), Some(executable)) = (image, executable) else {
            return Owner::Unknown;
        };
        if crate::attestation::is_chrome(image, executable) {
            return Owner::Chrome;
        }
        if crate::probes::os_location(std::path::Path::new(image))
            && matches!(executable.signature, crate::signing::Signature::Signed(_))
        {
            return Owner::System;
        }
        Owner::Other(display_name.to_owned())
    }
}

impl Observations {
    pub fn new(capture_permission: bool) -> Self {
        Self {
            sharing_unchecked: !capture_permission,
            ..Self::default()
        }
    }

    /// Like `mac_window`, but system UI owners are scanned without counting as overlays.
    pub fn mac_owned_window(
        &mut self,
        owner: Option<&str>,
        layer: Option<i64>,
        sharing: Option<i64>,
    ) {
        if owner.is_some_and(|owner| MAC_SYSTEM_OWNERS.contains(&owner)) {
            self.scanned += 1;
            return;
        }
        let elevated = self.elevated;
        let restricted = self.restricted;
        self.mac_window(layer, sharing);
        if let Some(owner) = owner {
            if self.elevated > elevated {
                crate::probes::add_display_name(&mut self.elevated_owners, owner);
            }
            if self.restricted > restricted {
                crate::probes::add_display_name(&mut self.restricted_owners, owner);
            }
        }
    }

    pub fn mac_window(&mut self, layer: Option<i64>, sharing: Option<i64>) {
        self.scanned += 1;
        match layer {
            Some(layer) if layer > 0 => self.elevated += 1,
            Some(_) => {}
            None => self.incomplete = true,
        }
        if self.sharing_unchecked {
            return;
        }
        match sharing {
            Some(0) => self.restricted += 1,
            Some(1 | 2) => {}
            _ => self.incomplete = true,
        }
    }

    /// Like `windows_window`, but allowed owners are scanned without counting as overlays and
    /// other owners are named in the finding (display name only, never a path or title).
    pub fn windows_owned_window(
        &mut self,
        owner: &Owner,
        visible: bool,
        style: Option<u32>,
        affinity: Option<u32>,
    ) {
        if visible && owner.allowed() {
            self.scanned += 1;
            return;
        }
        let (elevated, restricted, no_activate) =
            (self.elevated, self.restricted, self.no_activate);
        self.windows_window(visible, style, affinity);
        if let Owner::Other(name) = owner {
            if self.elevated > elevated || self.no_activate > no_activate {
                crate::probes::add_display_name(&mut self.elevated_owners, name);
            }
            if self.restricted > restricted {
                crate::probes::add_display_name(&mut self.restricted_owners, name);
            }
        }
    }

    pub fn windows_window(&mut self, visible: bool, style: Option<u32>, affinity: Option<u32>) {
        if !visible {
            return;
        }
        self.scanned += 1;
        match style {
            Some(style) => {
                let topmost = style & WS_EX_TOPMOST != 0;
                if topmost && style & (WS_EX_LAYERED | WS_EX_TRANSPARENT) != 0 {
                    self.elevated += 1;
                }
                // Typing into such a window never takes focus from the browser, so page
                // blur/fullscreen events cannot see it.
                if topmost && style & WS_EX_NOACTIVATE != 0 {
                    self.no_activate += 1;
                }
            }
            None => self.incomplete = true,
        }
        match affinity {
            // WDA_MONITOR (1) or WDA_EXCLUDEFROMCAPTURE (0x11): hidden from screen capture/share.
            Some(value) if value != 0 => self.restricted += 1,
            Some(_) => {}
            None => self.incomplete = true,
        }
    }
}

pub fn apply(
    result: Result<Observations, &'static str>,
    capability: &mut Capability,
    findings: &mut Vec<Finding>,
) {
    let observations = match result {
        Ok(observations) => observations,
        Err(message) => {
            capability.status = Status::Error;
            capability.limitation = message;
            return;
        }
    };
    capability.status = if observations.incomplete || observations.scanned == 0 {
        Status::Error
    } else {
        Status::Available
    };
    capability.limitation = if capability.status == Status::Error {
        "Window metadata was incomplete or no visible windows were enumerated; overlay state is unknown. Permissions, window lifecycle and desktop/session access can limit coverage. Partial observations are not proof of assistance or capture exclusion."
    } else if observations.sharing_unchecked {
        LIMITATION_NO_CAPTURE_PERMISSION
    } else {
        LIMITATION
    };
    for (id, label, count, display_names) in [
        (
            "overlay:elevated-window",
            "Potential overlay window properties",
            observations.elevated,
            observations.elevated_owners,
        ),
        (
            "overlay:sharing-restricted",
            "Windows hidden from screen capture",
            observations.restricted,
            observations.restricted_owners,
        ),
        (
            "overlay:no-activate",
            "Always-on-top windows that do not take focus",
            observations.no_activate,
            Vec::new(),
        ),
    ] {
        if count > 0 {
            findings.push(Finding {
                id: id.into(),
                category: "overlay",
                label: label.to_string(),
                display_names,
                process_count: None,
                display_count: None,
                window_count: Some(count),
            });
        }
    }
}

#[cfg(target_os = "macos")]
pub fn scan() -> Result<Observations, &'static str> {
    use std::ffi::c_void;
    type Ref = *const c_void;
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGWindowListCopyWindowInfo(options: u32, relative: u32) -> Ref;
        static kCGWindowLayer: Ref;
        static kCGWindowSharingState: Ref;
        static kCGWindowOwnerName: Ref;
        static kCGWindowOwnerPID: Ref;
        fn CGPreflightScreenCaptureAccess() -> bool;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(value: Ref);
        fn CFArrayGetCount(array: Ref) -> isize;
        fn CFArrayGetValueAtIndex(array: Ref, index: isize) -> Ref;
        fn CFDictionaryGetValue(dictionary: Ref, key: Ref) -> Ref;
        fn CFGetTypeID(value: Ref) -> usize;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFNumberGetValue(number: Ref, kind: isize, output: *mut c_void) -> bool;
        fn CFStringGetTypeID() -> usize;
        fn CFStringGetCString(string: Ref, buffer: *mut u8, size: isize, encoding: u32) -> bool;
    }
    unsafe fn owner(dictionary: Ref) -> Option<String> {
        let value = unsafe { CFDictionaryGetValue(dictionary, kCGWindowOwnerName) };
        if value.is_null() || unsafe { CFGetTypeID(value) != CFStringGetTypeID() } {
            return None;
        }
        let mut buffer = [0u8; 128];
        // kCFStringEncodingUTF8; longer names fail and are treated as non-system.
        if !unsafe {
            CFStringGetCString(
                value,
                buffer.as_mut_ptr(),
                buffer.len() as isize,
                0x0800_0100,
            )
        } {
            return None;
        }
        let end = buffer.iter().position(|b| *b == 0)?;
        String::from_utf8(buffer[..end].to_vec()).ok()
    }
    unsafe fn number(dictionary: Ref, key: Ref) -> Option<i64> {
        let value = unsafe { CFDictionaryGetValue(dictionary, key) };
        if value.is_null() || unsafe { CFGetTypeID(value) != CFNumberGetTypeID() } {
            return None;
        }
        let mut result = 0i64;
        // kCFNumberSInt64Type = 4. Never read title fields.
        if unsafe { CFNumberGetValue(value, 4, (&mut result as *mut i64).cast()) } {
            Some(result)
        } else {
            None
        }
    }
    // On-screen only. Owner names are read solely to skip system UI; titles are never read.
    // Metadata retrieval never requests screen capture.
    let list = unsafe { CGWindowListCopyWindowInfo(1, 0) };
    if list.is_null() {
        return Err("CoreGraphics window enumeration failed; session or permission access may be unavailable.");
    }
    // Preflight only; never CGRequestScreenCaptureAccess, which would prompt.
    let mut observations = Observations::new(unsafe { CGPreflightScreenCaptureAccess() });
    let mut identifier = crate::signing::Identifier::default();
    let mut chrome_pids = std::collections::HashMap::<u32, bool>::new();
    for index in 0..unsafe { CFArrayGetCount(list) } {
        let dictionary = unsafe { CFArrayGetValueAtIndex(list, index) };
        if dictionary.is_null() || unsafe { CFGetTypeID(dictionary) != CFDictionaryGetTypeID() } {
            observations.incomplete = true;
            continue;
        }
        let name = unsafe { owner(dictionary) };
        let pid = unsafe { number(dictionary, kCGWindowOwnerPID) }
            .and_then(|pid| u32::try_from(pid).ok());
        // Same rule as Windows: genuine (Team-ID-verified) Chrome is allowed; system UI by name.
        let chrome = pid.is_some_and(|pid| {
            *chrome_pids.entry(pid).or_insert_with(|| {
                let image = crate::signing::image_path(pid);
                let executable = identifier.identify(pid);
                matches!(
                    Owner::classify(image.as_deref(), executable.as_deref(), ""),
                    Owner::Chrome
                )
            })
        });
        if chrome {
            observations.scanned += 1;
            continue;
        }
        observations.mac_owned_window(
            name.as_deref(),
            unsafe { number(dictionary, kCGWindowLayer) },
            unsafe { number(dictionary, kCGWindowSharingState) },
        );
    }
    unsafe {
        CFRelease(list);
    }
    Ok(observations)
}

#[cfg(target_os = "windows")]
pub fn scan() -> Result<Observations, &'static str> {
    use std::ffi::c_void;
    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(
            callback: unsafe extern "system" fn(*mut c_void, isize) -> i32,
            data: isize,
        ) -> i32;
        fn IsWindowVisible(window: *mut c_void) -> i32;
        fn GetWindowLongW(window: *mut c_void, index: i32) -> i32;
        fn GetWindowDisplayAffinity(window: *mut c_void, affinity: *mut u32) -> i32;
        fn GetWindowThreadProcessId(window: *mut c_void, pid: *mut u32) -> u32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn SetLastError(error: u32);
        fn GetLastError() -> u32;
    }
    unsafe extern "system" fn observe(window: *mut c_void, data: isize) -> i32 {
        if unsafe { IsWindowVisible(window) } == 0 {
            return 1;
        }
        let context = unsafe { &mut *(data as *mut Context) };
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(window, &mut pid) };
        unsafe {
            SetLastError(0);
        }
        // GWL_EXSTYLE is a 32-bit value on both x86 and x64.
        let style = unsafe { GetWindowLongW(window, -20) };
        let style = if style == 0 && unsafe { GetLastError() } != 0 {
            None
        } else {
            Some(style as u32)
        };
        let mut affinity = 0u32;
        let affinity = if unsafe { GetWindowDisplayAffinity(window, &mut affinity) } != 0 {
            Some(affinity)
        } else {
            None
        };
        let owner = context
            .owners
            .entry(pid)
            .or_insert_with(|| {
                let image = crate::signing::image_path(pid);
                let executable = (pid != 0)
                    .then(|| context.identifier.identify(pid))
                    .flatten();
                let name = image
                    .as_deref()
                    .and_then(|path| path.rsplit(['\\', '/']).next())
                    .unwrap_or("unknown")
                    .to_owned();
                Owner::classify(image.as_deref(), executable.as_deref(), &name)
            })
            .clone();
        context
            .observations
            .windows_owned_window(&owner, true, style, affinity);
        1
    }
    struct Context {
        observations: Observations,
        identifier: crate::signing::Identifier,
        owners: std::collections::HashMap<u32, Owner>,
    }
    let mut context = Context {
        observations: Observations::default(),
        identifier: crate::signing::Identifier::default(),
        owners: std::collections::HashMap::new(),
    };
    // EnumWindows invokes callbacks synchronously; the context outlives the call.
    let result = unsafe { EnumWindows(observe, (&mut context as *mut Context) as isize) };
    if result == 0 {
        Err("Windows top-level window enumeration failed; desktop/session access may be unavailable.")
    } else {
        Ok(context.observations)
    }
}
