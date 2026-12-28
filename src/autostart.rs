//! Where a flagged program is registered to start again after a restart.
//! Read-only: fixed, well-known autostart locations only; entries are matched against the live
//! executable path and only a short source label (never the entry text or path) leaves this module.

/// One autostart entry: a short human label for the location plus the lowercased entry text
/// (registry command line, shortcut bytes, plist or unit file) used for matching.
#[derive(Debug, Clone)]
pub struct Entry {
    pub source: &'static str,
    pub text: String,
}

/// Autostart entries collected once per scan.
#[derive(Debug, Default)]
pub struct Index {
    entries: Vec<Entry>,
}

impl Index {
    pub fn new(entries: Vec<Entry>) -> Self {
        Self { entries }
    }

    /// Collect the platform's autostart entries. Unreadable locations are skipped.
    pub fn scan() -> Self {
        Self::new(platform::entries())
    }

    /// The first autostart location whose entry names this executable path. Matching is by the
    /// full path (case-insensitive, `/` and `\` equivalent), so a same-named program elsewhere
    /// does not match.
    pub fn source_for(&self, exe: &str) -> Option<&'static str> {
        let exe = normalize(exe);
        if exe.len() < 4 {
            return None;
        }
        self.entries
            .iter()
            .find(|entry| names_path(&entry.text, &exe))
            .map(|entry| entry.source)
    }
}

/// `path` occurs in `text` and is not just the prefix of a longer path or name.
fn names_path(text: &str, path: &str) -> bool {
    text.match_indices(path).any(|(at, _)| {
        !matches!(
            text[at + path.len()..].chars().next(),
            Some(next) if next.is_alphanumeric() || "._-/".contains(next)
        )
    })
}

pub fn normalize(text: &str) -> String {
    text.to_lowercase().replace('\\', "/")
}

/// Text from a file that may be UTF-8, ANSI or UTF-16LE (Windows .lnk shortcuts store the
/// target both ways): ASCII view plus a UTF-16LE view, so either encoding of a path matches.
pub fn file_text(bytes: &[u8]) -> String {
    let ascii: String = bytes
        .iter()
        .map(|b| if b.is_ascii() { *b as char } else { '\u{0}' })
        .collect();
    normalize(&format!(
        "{ascii}\n{}",
        String::from_utf16_lossy(&utf16le(bytes))
    ))
}

/// Little-endian UTF-16 code units; a trailing odd byte is ignored.
pub fn utf16le(bytes: &[u8]) -> Vec<u16> {
    (0..bytes.len() / 2)
        .map(|i| u16::from_le_bytes([bytes[2 * i], bytes[2 * i + 1]]))
        .collect()
}

/// Per-directory and per-file read caps: autostart folders are small on honest machines.
pub const MAX_FILES_PER_DIR: usize = 200;
pub const MAX_FILE_BYTES: u64 = 64 * 1024;

/// Entries from every regular file in `dir` (non-recursive), up to a bounded size each.
#[allow(dead_code)]
fn files_in(dir: &std::path::Path, source: &'static str, entries: &mut Vec<Entry>) {
    let Ok(listing) = std::fs::read_dir(dir) else {
        return;
    };
    for item in listing.flatten().take(MAX_FILES_PER_DIR) {
        let path = item.path();
        if !path.is_file() || item.metadata().map_or(true, |m| m.len() > MAX_FILE_BYTES) {
            continue;
        }
        if let Ok(bytes) = std::fs::read(&path) {
            entries.push(Entry {
                source,
                text: file_text(&bytes),
            });
        }
    }
}

#[cfg(target_os = "windows")]
mod platform {
    use super::{files_in, normalize, Entry};
    use std::path::PathBuf;
    use windows::{
        core::{PCWSTR, PWSTR},
        Win32::System::Registry::{
            RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
            KEY_READ, REG_EXPAND_SZ, REG_SZ,
        },
    };

    const RUN_KEYS: &[(bool, &str, &str)] = &[
        (
            false,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "Registry Run key (current user)",
        ),
        (
            false,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "Registry RunOnce key (current user)",
        ),
        (
            true,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            "Registry Run key (all users)",
        ),
        (
            true,
            r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
            "Registry RunOnce key (all users)",
        ),
        (
            true,
            r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            "Registry Run key (all users, 32-bit)",
        ),
    ];

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    fn run_key(root: HKEY, path: &str, source: &'static str, entries: &mut Vec<Entry>) {
        let mut key = HKEY::default();
        let path = wide(path);
        if unsafe { RegOpenKeyExW(root, PCWSTR(path.as_ptr()), 0, KEY_READ, &mut key) }.is_err() {
            return;
        }
        for index in 0..256u32 {
            let mut name = [0u16; 512];
            let mut name_len = name.len() as u32;
            let mut data = vec![0u8; 8192];
            let mut data_len = data.len() as u32;
            let mut kind = 0u32;
            let status = unsafe {
                RegEnumValueW(
                    key,
                    index,
                    PWSTR(name.as_mut_ptr()),
                    &mut name_len,
                    None,
                    Some(&mut kind as *mut u32),
                    Some(data.as_mut_ptr()),
                    Some(&mut data_len),
                )
            };
            // ERROR_NO_MORE_ITEMS ends the list; ERROR_MORE_DATA (oversized value) is skipped.
            if status.0 == 259 {
                break;
            }
            if status.is_err() || (kind != REG_SZ.0 && kind != REG_EXPAND_SZ.0) {
                continue;
            }
            let units = super::utf16le(&data[..data_len as usize]);
            let command = expand(String::from_utf16_lossy(&units).trim_end_matches('\0'));
            entries.push(Entry {
                source,
                text: normalize(&command),
            });
        }
        unsafe {
            let _ = RegCloseKey(key);
        }
    }

    /// Expands `%VAR%` references (REG_EXPAND_SZ commands like `%LOCALAPPDATA%\x\x.exe`).
    fn expand(text: &str) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some(start) = rest.find('%') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            match after.find('%') {
                Some(end) => {
                    let name = &after[..end];
                    match std::env::var(name) {
                        Ok(value) if !name.is_empty() => out.push_str(&value),
                        _ => {
                            out.push('%');
                            out.push_str(name);
                            out.push('%');
                        }
                    }
                    rest = &after[end + 1..];
                }
                None => {
                    out.push_str(&rest[start..]);
                    rest = "";
                }
            }
        }
        out.push_str(rest);
        out
    }

    pub fn entries() -> Vec<Entry> {
        let mut entries = Vec::new();
        for (machine, path, source) in RUN_KEYS {
            let root = if *machine {
                HKEY_LOCAL_MACHINE
            } else {
                HKEY_CURRENT_USER
            };
            run_key(root, path, source, &mut entries);
        }
        let startup = r"Microsoft\Windows\Start Menu\Programs\Startup";
        if let Some(appdata) = std::env::var_os("APPDATA") {
            files_in(
                &PathBuf::from(appdata).join(startup),
                "Startup folder (current user)",
                &mut entries,
            );
        }
        if let Some(data) = std::env::var_os("ProgramData") {
            files_in(
                &PathBuf::from(data).join(startup),
                "Startup folder (all users)",
                &mut entries,
            );
        }
        entries
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::{files_in, Entry};
    use std::path::PathBuf;

    pub fn entries() -> Vec<Entry> {
        let mut entries = Vec::new();
        if let Some(home) = std::env::var_os("HOME") {
            files_in(
                &PathBuf::from(home).join("Library/LaunchAgents"),
                "LaunchAgent (current user)",
                &mut entries,
            );
        }
        files_in(
            std::path::Path::new("/Library/LaunchAgents"),
            "LaunchAgent (all users)",
            &mut entries,
        );
        files_in(
            std::path::Path::new("/Library/LaunchDaemons"),
            "LaunchDaemon (system)",
            &mut entries,
        );
        entries
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{files_in, Entry};
    use std::path::PathBuf;

    pub fn entries() -> Vec<Entry> {
        let mut entries = Vec::new();
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")));
        if let Some(config) = config {
            files_in(
                &config.join("autostart"),
                "Desktop autostart (current user)",
                &mut entries,
            );
            files_in(
                &config.join("systemd/user"),
                "systemd user service",
                &mut entries,
            );
        }
        files_in(
            std::path::Path::new("/etc/xdg/autostart"),
            "Desktop autostart (all users)",
            &mut entries,
        );
        files_in(
            std::path::Path::new("/etc/systemd/system"),
            "systemd system service",
            &mut entries,
        );
        entries
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
mod platform {
    pub fn entries() -> Vec<super::Entry> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_at_most_the_capped_files_and_skips_large_ones() {
        let dir =
            std::env::temp_dir().join(format!("safeagent-autostart-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..MAX_FILES_PER_DIR + 25 {
            std::fs::write(dir.join(format!("entry-{i}.desktop")), "Exec=/opt/tool").unwrap();
        }
        std::fs::write(
            dir.join("big.desktop"),
            vec![b'a'; MAX_FILE_BYTES as usize + 1],
        )
        .unwrap();
        let mut entries = Vec::new();
        files_in(&dir, "test", &mut entries);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(entries.len() <= MAX_FILES_PER_DIR);
        assert!(entries
            .iter()
            .all(|entry| entry.text.len() <= 2 * MAX_FILE_BYTES as usize + 1));
    }

    #[test]
    fn matches_full_path_case_and_separator_insensitively() {
        let index = Index::new(vec![Entry {
            source: "Registry Run key (current user)",
            text: normalize(r#""C:\Users\Asha\Downloads\Helper.exe" --hidden"#),
        }]);
        assert_eq!(
            index.source_for(r"c:\users\asha\downloads\helper.exe"),
            Some("Registry Run key (current user)")
        );
        // Same name elsewhere is a different program.
        assert_eq!(index.source_for(r"C:\Tools\Helper.exe"), None);
    }

    #[test]
    fn reads_utf16_shortcut_targets() {
        let target = r"C:\Users\Asha\Desktop\cheat.exe";
        let mut bytes = b"L\0\0\0junk".to_vec();
        bytes.extend(target.encode_utf16().flat_map(u16::to_le_bytes));
        let index = Index::new(vec![Entry {
            source: "Startup folder (current user)",
            text: file_text(&bytes),
        }]);
        assert_eq!(
            index.source_for(target),
            Some("Startup folder (current user)")
        );
    }

    #[test]
    fn plist_and_desktop_files_match() {
        let plist = br#"<key>ProgramArguments</key><array><string>/Users/a/Downloads/agent</string></array>"#;
        let index = Index::new(vec![Entry {
            source: "LaunchAgent (current user)",
            text: file_text(plist),
        }]);
        assert_eq!(
            index.source_for("/Users/a/Downloads/agent"),
            Some("LaunchAgent (current user)")
        );
        // A path that is only a prefix of the registered one is a different program.
        assert_eq!(index.source_for("/Users/a/Downloads/age"), None);
    }
}
