//! Executable identity for running processes (D2 signer, D3 version info, D4 unverified).
//! Values stay in-process for catalog matching; only grouped findings leave the agent.

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
use std::rc::Rc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signature {
    /// Valid signature. Windows: Authenticode (embedded or catalog) signer display name.
    /// macOS: Developer Team ID, or "Apple" for platform binaries.
    Signed(String),
    /// Absent, broken or untrusted signature.
    Unsigned,
    /// Windows found neither an embedded signature nor a catalog entry. Still unverified
    /// unless the process scan separately verifies its installed Windows package.
    #[cfg(windows)]
    NoFileSignature,
    /// The image could not be opened or verified; never treated as clean or unsigned.
    Unknown,
}

#[derive(Debug, Clone)]
pub struct Executable {
    pub signature: Signature,
    pub company: Option<String>,
    pub original_filename: Option<String>,
    /// Version-info ProductName (Windows). Used as another rename-proof signal.
    pub product_name: Option<String>,
    pub user_writable: bool,
    pub is_self: bool,
}

impl Executable {
    pub fn unverified(&self) -> bool {
        if self.is_self {
            return false;
        }
        match self.signature {
            Signature::Unsigned => true,
            #[cfg(windows)]
            Signature::NoFileSignature => true,
            _ => false,
        }
    }
}

/// Heuristic, not an ACL check: user-profile download/desktop/document/temp folders and
/// the profile root. Per-user installs under AppData\Local\Programs are not flagged.
pub fn user_writable(path: &str, profile: Option<&str>, temp: Option<&str>) -> bool {
    let path = path.to_ascii_lowercase().replace('/', "\\");
    let under = |dir: &str| {
        let dir = dir.to_ascii_lowercase().replace('/', "\\");
        let dir = dir.trim_end_matches('\\');
        !dir.is_empty() && path.starts_with(&format!("{dir}\\"))
    };
    if temp.is_some_and(under) || path.contains("\\appdata\\local\\temp\\") {
        return true;
    }
    let Some(profile) = profile else { return false };
    let profile = profile.trim_end_matches(['\\', '/']);
    if ["downloads", "desktop", "documents"]
        .iter()
        .any(|folder| under(&format!("{profile}\\{folder}")))
    {
        return true;
    }
    under(profile) && !path[profile.len() + 1..].contains('\\')
}

#[cfg(target_os = "windows")]
pub use windows_impl::{image_path, Identifier};

/// Absolute image path of a live process from the OS (never argv), for autostart matching.
pub fn full_image_path(pid: u32) -> Option<String> {
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    return image_path(pid);
    #[cfg(target_os = "linux")]
    return std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|path| {
            path.to_string_lossy()
                .trim_end_matches(" (deleted)")
                .to_owned()
        });
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        let _ = pid;
        None
    }
}

#[cfg(target_os = "macos")]
pub use macos_impl::Identifier;

#[cfg(target_os = "linux")]
pub use linux_impl::Identifier;

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
#[derive(Default)]
pub struct Identifier {
    _private: (),
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
impl Identifier {
    pub fn identify(&mut self, _pid: u32) -> Option<Rc<Executable>> {
        None
    }
}

/// Linux user-writable heuristic: Downloads, Desktop, Documents, hidden home dirs and
/// temporary folders. Package-managed paths (/usr, /opt, /snap) are not flagged.
pub fn user_writable_linux(path: &str, home: Option<&str>) -> bool {
    if path.starts_with("/tmp/") || path.starts_with("/var/tmp/") || path.starts_with("/dev/shm/") {
        return true;
    }
    home.is_some_and(|home| {
        let home = home.trim_end_matches('/');
        ["Downloads", "Desktop", "Documents"]
            .iter()
            .any(|folder| path.starts_with(&format!("{home}/{folder}/")))
    })
}

/// Package owner lookup keyed by file path, built from dpkg `*.list` files. No subprocess.
#[cfg(target_os = "linux")]
pub fn dpkg_owned_paths(list_dir: &std::path::Path) -> std::collections::HashSet<String> {
    let mut owned = std::collections::HashSet::new();
    let Ok(entries) = std::fs::read_dir(list_dir) else {
        return owned;
    };
    for entry in entries.flatten() {
        if entry.path().extension().is_some_and(|ext| ext == "list") {
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                owned.extend(text.lines().map(str::to_owned));
            }
        }
    }
    owned
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::{dpkg_owned_paths, user_writable_linux, Executable, Signature};
    use std::{collections::HashMap, path::PathBuf, rc::Rc};

    pub struct Identifier {
        by_path: HashMap<PathBuf, Rc<Executable>>,
        owned: Option<std::collections::HashSet<String>>,
        self_path: Option<PathBuf>,
        home: Option<String>,
    }

    impl Default for Identifier {
        fn default() -> Self {
            Self {
                by_path: HashMap::new(),
                owned: None,
                self_path: std::env::current_exe().ok(),
                home: std::env::var("HOME").ok(),
            }
        }
    }

    impl Identifier {
        /// Linux has no executable signatures. "Signed" here means the image is owned by an
        /// installed distro package (dpkg); the "signer" is the literal string `package`.
        /// Everything else is `Unsigned`; unreadable `/proc/<pid>/exe` is `Unknown`.
        pub fn identify(&mut self, pid: u32) -> Option<Rc<Executable>> {
            let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
            Some(self.identify_path(exe))
        }

        pub(crate) fn identify_for_scan(&mut self, pid: u32) -> (Option<Rc<Executable>>, bool) {
            let Ok(path) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
                return (None, false);
            };
            let executable = self.identify_path(path.clone());
            let verified = executable.unverified()
                && !executable.user_writable
                && crate::linux_background::verified_package(pid, &path);
            (Some(executable), verified)
        }

        fn identify_path(&mut self, exe: PathBuf) -> Rc<Executable> {
            if let Some(found) = self.by_path.get(&exe) {
                return found.clone();
            }
            let text = exe
                .to_string_lossy()
                .trim_end_matches(" (deleted)")
                .to_owned();
            let owned = self.owned.get_or_insert_with(|| {
                dpkg_owned_paths(std::path::Path::new("/var/lib/dpkg/info"))
            });
            let signature = if owned.contains(&text) {
                Signature::Signed("package".into())
            } else if owned.is_empty() {
                // No dpkg database (non-Debian distro): ownership is unknowable, never "unsigned".
                Signature::Unknown
            } else {
                Signature::Unsigned
            };
            let executable = Rc::new(Executable {
                signature,
                company: None,
                original_filename: None,
                product_name: None,
                user_writable: user_writable_linux(&text, self.home.as_deref()),
                is_self: self.self_path.as_ref() == Some(&exe),
            });
            self.by_path.insert(exe, executable.clone());
            executable
        }
    }
}

/// A signature is present but not trustworthy, matching `Get-AuthenticodeSignature`
/// statuses HashMismatch / NotTrusted / UnknownError-for-cert. Any other failure (I/O, access
/// denied, sharing violation, out of memory) means "could not verify" and is `Unknown`, so
/// transient errors never inflate the unsigned count.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn untrusted_signature(code: u32) -> bool {
    matches!(
        code,
        0x8009_6010 // TRUST_E_BAD_DIGEST (tampered / hash mismatch)
            | 0x800B_0109 // CERT_E_UNTRUSTEDROOT (self-signed / test cert)
            | 0x800B_010A // CERT_E_CHAINING
            | 0x800B_0111 // TRUST_E_EXPLICIT_DISTRUST
            | 0x800B_0101 // CERT_E_EXPIRED (not timestamped)
            | 0x800B_010C // CERT_E_REVOKED
            | 0x800B_0004 // TRUST_E_SUBJECT_NOT_TRUSTED
            | 0x8009_6004 // TRUST_E_NO_SIGNER_CERT
            | 0x8009_6019 // TRUST_E_BASIC_CONSTRAINTS
            | 0x800B_0110 // CERT_E_WRONG_USAGE
            | 0x800B_0112 // CERT_E_UNTRUSTEDCA
    )
}

#[cfg(test)]
mod untrusted_signature_tests {
    use super::untrusted_signature;

    #[test]
    fn only_listed_verifier_codes_count_as_unsigned() {
        // A present but untrusted signature (self-signed / test root) is unsigned.
        assert!(untrusted_signature(0x800B_0109));
        assert!(untrusted_signature(0x8009_6010));
        // Transient verifier failures are Unknown, never unsigned.
        assert!(!untrusted_signature(0x8007_0020)); // ERROR_SHARING_VIOLATION
        assert!(!untrusted_signature(0x8007_0005)); // E_ACCESSDENIED
        assert!(!untrusted_signature(0x8007_000E)); // E_OUTOFMEMORY
                                                    // No embedded signature is handled separately (catalog lookup), not as untrusted.
        assert!(!untrusted_signature(0x800B_0100));
    }
}

#[cfg(target_os = "windows")]
mod windows_impl {
    use super::{user_writable, Executable, Signature};
    use std::{collections::HashMap, rc::Rc};
    use windows::{
        core::{GUID, PCWSTR, PWSTR},
        Win32::{
            Foundation::{CloseHandle, BOOL, GENERIC_READ, HANDLE, HWND},
            Security::{
                Cryptography::{
                    Catalog::{
                        CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
                        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
                        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
                    },
                    CertGetNameStringW, BCRYPT_SHA1_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
                    CERT_NAME_SIMPLE_DISPLAY_TYPE,
                },
                WinTrust::{
                    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
                    WTHelperProvDataFromStateData, WinVerifyTrust,
                    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
                    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
                    WTD_CHOICE_CATALOG, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE,
                    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
                },
            },
            Storage::FileSystem::{
                CreateFileW, GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
                FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
                OPEN_EXISTING,
            },
            System::Threading::{
                OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
                PROCESS_QUERY_LIMITED_INFORMATION,
            },
        },
    };

    // TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN, TRUST_E_PROVIDER_UNKNOWN:
    // no embedded signature, so the image may still be catalog-signed (most OS files).
    const NO_EMBEDDED_SIGNATURE: [u32; 3] = [0x800B_0100, 0x800B_0003, 0x800B_0001];

    use super::untrusted_signature;

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    pub struct Identifier {
        by_path: HashMap<String, Rc<Executable>>,
        /// SHA-256 then SHA-1 catalog contexts: older and many inbox catalogs are SHA-1 only.
        catalog_admins: Vec<isize>,
        self_path: Option<String>,
        profile: Option<String>,
        temp: Option<String>,
    }

    impl Default for Identifier {
        fn default() -> Self {
            let catalog_admins = [BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA1_ALGORITHM]
                .into_iter()
                .filter_map(|algorithm| {
                    let mut admin = 0isize;
                    unsafe { CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, 0) }
                        .ok()
                        .map(|_| admin)
                })
                .collect();
            Self {
                by_path: HashMap::new(),
                catalog_admins,
                self_path: std::env::current_exe()
                    .ok()
                    .map(|path| path.to_string_lossy().to_ascii_lowercase()),
                profile: std::env::var("USERPROFILE").ok(),
                temp: std::env::var("TEMP").ok(),
            }
        }
    }

    impl Drop for Identifier {
        fn drop(&mut self) {
            for admin in &self.catalog_admins {
                unsafe {
                    let _ = CryptCATAdminReleaseContext(*admin, 0);
                }
            }
        }
    }

    impl Identifier {
        pub fn identify(&mut self, pid: u32) -> Option<Rc<Executable>> {
            let path = image_path(pid)?;
            Some(self.identify_path(&path))
        }

        pub(crate) fn identify_for_scan(&mut self, pid: u32) -> (Option<Rc<Executable>>, bool) {
            with_process_image(pid, |process, path| {
                let executable = self.identify_path(path);
                let verified = !executable.is_self
                    && !executable.user_writable
                    && executable.signature == Signature::NoFileSignature
                    && crate::windows_background::verified_package(process, path);
                (Some(executable), verified)
            })
            .unwrap_or_default()
        }

        fn identify_path(&mut self, path: &str) -> Rc<Executable> {
            let key = path.to_ascii_lowercase();
            if let Some(found) = self.by_path.get(&key) {
                return found.clone();
            }
            let wide_path = wide(path);
            let (company, original_filename, product_name) = version_strings(&wide_path);
            let executable = Rc::new(Executable {
                signature: self.signature(&wide_path),
                company,
                original_filename,
                product_name,
                user_writable: user_writable(path, self.profile.as_deref(), self.temp.as_deref()),
                is_self: self.self_path.as_deref() == Some(key.as_str()),
            });
            self.by_path.insert(key, executable.clone());
            executable
        }

        fn signature(&self, path: &[u16]) -> Signature {
            let mut file = WINTRUST_FILE_INFO {
                cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
                pcwszFilePath: PCWSTR(path.as_ptr()),
                ..Default::default()
            };
            let data = WINTRUST_DATA {
                dwUnionChoice: WTD_CHOICE_FILE,
                Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
                ..trust_data()
            };
            match verify(data) {
                (0, signer) => Signature::Signed(signer.unwrap_or_default()),
                (code, _) if NO_EMBEDDED_SIGNATURE.contains(&code) => self.catalog_signature(path),
                (code, _) if untrusted_signature(code) => Signature::Unsigned,
                _ => Signature::Unknown,
            }
        }

        /// Distinguish a missing catalog entry from an explicitly rejected signature.
        fn catalog_signature(&self, path: &[u16]) -> Signature {
            let mut result = match self.catalog_admins.len() {
                0 => Signature::Unknown,
                2 => Signature::NoFileSignature,
                // Preserve the unsigned finding, but require both catalog contexts for
                // the package exception.
                _ => Signature::Unsigned,
            };
            for admin in &self.catalog_admins {
                match self.catalog_signature_with(*admin, path) {
                    Signature::Signed(signer) => return Signature::Signed(signer),
                    Signature::Unsigned => result = Signature::Unsigned,
                    Signature::Unknown if result != Signature::Unsigned => {
                        result = Signature::Unknown
                    }
                    _ => {}
                }
            }
            result
        }

        fn catalog_signature_with(&self, admin: isize, path: &[u16]) -> Signature {
            let Ok(handle) = (unsafe {
                CreateFileW(
                    PCWSTR(path.as_ptr()),
                    GENERIC_READ.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    HANDLE::default(),
                )
            }) else {
                return Signature::Unknown;
            };
            let result = (|| {
                let mut hash = [0u8; 64];
                let mut length = hash.len() as u32;
                unsafe {
                    CryptCATAdminCalcHashFromFileHandle2(
                        admin,
                        handle,
                        &mut length,
                        Some(hash.as_mut_ptr()),
                        0,
                    )
                }
                .map_err(|_| Signature::Unknown)?;
                let hash = &hash[..length as usize];
                let catalog = unsafe { CryptCATAdminEnumCatalogFromHash(admin, hash, 0, None) };
                if catalog == 0 {
                    return Err(Signature::NoFileSignature);
                }
                let mut info = CATALOG_INFO {
                    cbStruct: size_of::<CATALOG_INFO>() as u32,
                    ..Default::default()
                };
                let found = unsafe { CryptCATCatalogInfoFromContext(catalog, &mut info, 0) };
                unsafe {
                    let _ = CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
                }
                found.map_err(|_| Signature::Unknown)?;
                let tag = wide(
                    &hash
                        .iter()
                        .map(|byte| format!("{byte:02X}"))
                        .collect::<String>(),
                );
                let mut member = WINTRUST_CATALOG_INFO {
                    cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                    pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
                    pcwszMemberTag: PCWSTR(tag.as_ptr()),
                    pcwszMemberFilePath: PCWSTR(path.as_ptr()),
                    hMemberFile: handle,
                    pbCalculatedFileHash: hash.as_ptr() as *mut u8,
                    cbCalculatedFileHash: hash.len() as u32,
                    hCatAdmin: admin,
                    ..Default::default()
                };
                let data = WINTRUST_DATA {
                    dwUnionChoice: WTD_CHOICE_CATALOG,
                    Anonymous: WINTRUST_DATA_0 {
                        pCatalog: &mut member,
                    },
                    ..trust_data()
                };
                match verify(data) {
                    (0, signer) => Ok(Signature::Signed(signer.unwrap_or_default())),
                    (code, _) if untrusted_signature(code) => Err(Signature::Unsigned),
                    _ => Err(Signature::Unknown),
                }
            })();
            unsafe {
                let _ = CloseHandle(handle);
            }
            result.unwrap_or_else(|signature| signature)
        }
    }

    // Offline only: no revocation fetches, cache-only URL retrieval, no UI.
    fn trust_data() -> WINTRUST_DATA {
        WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..Default::default()
        }
    }

    fn verify(mut data: WINTRUST_DATA) -> (u32, Option<String>) {
        let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let code = unsafe {
            WinVerifyTrust(
                HWND::default(),
                &mut action,
                (&mut data as *mut WINTRUST_DATA).cast(),
            )
        } as u32;
        let signer = (code == 0)
            .then(|| signer_name(data.hWVTStateData))
            .flatten();
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        unsafe {
            WinVerifyTrust(
                HWND::default(),
                &mut action,
                (&mut data as *mut WINTRUST_DATA).cast(),
            );
        }
        (code, signer)
    }

    fn signer_name(state: HANDLE) -> Option<String> {
        unsafe {
            let provider = WTHelperProvDataFromStateData(state);
            if provider.is_null() {
                return None;
            }
            let signer = WTHelperGetProvSignerFromChain(provider, 0, BOOL(0), 0);
            if signer.is_null() {
                return None;
            }
            let cert = WTHelperGetProvCertFromChain(signer, 0);
            if cert.is_null() || (*cert).pCert.is_null() {
                return None;
            }
            let mut name = [0u16; 256];
            let length = CertGetNameStringW(
                (*cert).pCert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                None,
                Some(&mut name),
            );
            (length > 1).then(|| String::from_utf16_lossy(&name[..length as usize - 1]))
        }
    }

    pub fn image_path(pid: u32) -> Option<String> {
        with_process_image(pid, |_, path| path.to_owned())
    }

    fn with_process_image<T>(pid: u32, f: impl FnOnce(HANDLE, &str) -> T) -> Option<T> {
        struct Process(HANDLE);
        impl Drop for Process {
            fn drop(&mut self) {
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
        let process =
            Process(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?);
        let mut buffer = [0u16; 1024];
        let mut length = buffer.len() as u32;
        let result = unsafe {
            QueryFullProcessImageNameW(
                process.0,
                PROCESS_NAME_WIN32,
                PWSTR(buffer.as_mut_ptr()),
                &mut length,
            )
        };
        result.ok()?;
        let path = String::from_utf16(&buffer[..length as usize]).ok()?;
        Some(f(process.0, &path))
    }

    fn version_strings(path: &[u16]) -> (Option<String>, Option<String>, Option<String>) {
        let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(path.as_ptr()), None) };
        if size == 0 {
            return (None, None, None);
        }
        let mut block = vec![0u8; size as usize];
        if unsafe { GetFileVersionInfoW(PCWSTR(path.as_ptr()), 0, size, block.as_mut_ptr().cast()) }
            .is_err()
        {
            return (None, None, None);
        }
        let query = |sub: &str| -> Option<(*const u16, u32)> {
            let mut value = std::ptr::null_mut();
            let mut length = 0u32;
            let sub = wide(sub);
            let found = unsafe {
                VerQueryValueW(
                    block.as_ptr().cast(),
                    PCWSTR(sub.as_ptr()),
                    &mut value,
                    &mut length,
                )
            };
            (found.as_bool() && !value.is_null() && length > 0)
                .then_some((value as *const u16, length))
        };
        let Some((translation, length)) = query("\\VarFileInfo\\Translation") else {
            return (None, None, None);
        };
        if length < 4 {
            return (None, None, None);
        }
        let (language, codepage) = unsafe { (*translation, *translation.add(1)) };
        let string = |name: &str| {
            let (value, length) = query(&format!(
                "\\StringFileInfo\\{language:04x}{codepage:04x}\\{name}"
            ))?;
            let text = unsafe { std::slice::from_raw_parts(value, length as usize) };
            let text = String::from_utf16_lossy(text)
                .trim_end_matches('\0')
                .trim()
                .to_owned();
            (!text.is_empty()).then_some(text)
        };
        (
            string("CompanyName"),
            string("OriginalFilename"),
            string("ProductName"),
        )
    }
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use super::{Executable, Signature};
    use std::{collections::HashMap, ffi::c_void, rc::Rc};
    type Ref = *const c_void;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFRelease(value: Ref);
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: Ref,
            buffer: *const u8,
            length: isize,
            directory: bool,
        ) -> Ref;
        fn CFDictionaryGetValue(dictionary: Ref, key: Ref) -> Ref;
        fn CFStringGetCString(string: Ref, buffer: *mut u8, size: isize, encoding: u32) -> bool;
        fn CFGetTypeID(value: Ref) -> usize;
        fn CFStringGetTypeID() -> usize;
    }
    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SecStaticCodeCreateWithPath(path: Ref, flags: u32, code: *mut Ref) -> i32;
        fn SecStaticCodeCheckValidity(code: Ref, flags: u32, requirement: Ref) -> i32;
        fn SecCodeCopySigningInformation(code: Ref, flags: u32, info: *mut Ref) -> i32;
        static kSecCodeInfoTeamIdentifier: Ref;
        static kSecCodeInfoPlatformIdentifier: Ref;
        static kSecCodeInfoIdentifier: Ref;
    }
    extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut c_void, size: u32) -> i32;
    }
    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SecRequirementCreateWithString(text: Ref, flags: u32, requirement: *mut Ref) -> i32;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFStringCreateWithBytes(
            allocator: Ref,
            bytes: *const u8,
            length: isize,
            encoding: u32,
            external: bool,
        ) -> Ref;
    }

    /// Strict check for a trust decision: the main executable is fully hashed against its
    /// signature and must satisfy `anchor apple generic` with this Team ID. Sealed resources are
    /// not re-hashed (kSecCSDoNotValidateResources) to keep the check fast on large bundles.
    pub fn satisfies_team(path: &str, team: &str) -> bool {
        let requirement_text =
            format!("anchor apple generic and certificate leaf[subject.OU] = \"{team}\"");
        satisfies_requirement(path, &requirement_text)
    }

    fn satisfies_requirement(path: &str, requirement_text: &str) -> bool {
        unsafe {
            let url = CFURLCreateFromFileSystemRepresentation(
                std::ptr::null(),
                path.as_ptr(),
                path.len() as isize,
                false,
            );
            if url.is_null() {
                return false;
            }
            let mut code = std::ptr::null();
            let created = SecStaticCodeCreateWithPath(url, 0, &mut code);
            CFRelease(url);
            if created != 0 || code.is_null() {
                return false;
            }
            let text = CFStringCreateWithBytes(
                std::ptr::null(),
                requirement_text.as_ptr(),
                requirement_text.len() as isize,
                0x0800_0100,
                false,
            );
            let mut requirement = std::ptr::null();
            let parsed = !text.is_null()
                && SecRequirementCreateWithString(text, 0, &mut requirement) == 0
                && !requirement.is_null();
            let valid = parsed && SecStaticCodeCheckValidity(code, 1 << 2, requirement) == 0;
            if !text.is_null() {
                CFRelease(text);
            }
            if !requirement.is_null() {
                CFRelease(requirement);
            }
            CFRelease(code);
            valid
        }
    }

    // kSecCSBasicValidateOnly: check the signature structure without hashing every page or
    // sealed resource, so large app bundles stay fast. kSecCSSigningInformation = 1 << 1.
    const BASIC_VALIDATE_ONLY: u32 = (1 << 1) | (1 << 2);
    const SIGNING_INFORMATION: u32 = 1 << 1;
    const UNSIGNED: [i32; 3] = [-67062, -67061, -67045];
    const UTF8: u32 = 0x0800_0100;

    #[derive(Default)]
    pub struct Identifier {
        by_path: HashMap<Vec<u8>, Rc<Executable>>,
        self_path: Option<Vec<u8>>,
    }

    pub fn image_path(pid: u32) -> Option<String> {
        let mut buffer = [0u8; 4096];
        let length = unsafe { proc_pidpath(pid as i32, buffer.as_mut_ptr().cast(), 4096) };
        (length > 0).then(|| String::from_utf8_lossy(&buffer[..length as usize]).into_owned())
    }

    impl Identifier {
        pub(crate) fn identify_for_scan(&mut self, pid: u32) -> (Option<Rc<Executable>>, bool) {
            let Some(path) = image_path(pid) else {
                return (None, false);
            };
            let executable = self.identify_path(path.as_bytes().to_vec());
            let verified = executable.unverified()
                && !executable.user_writable
                && crate::macos_background::listed_image(&path)
                && satisfies_requirement(&path, "anchor apple");
            (Some(executable), verified)
        }

        pub fn identify(&mut self, pid: u32) -> Option<Rc<Executable>> {
            let mut buffer = [0u8; 4096];
            let length = unsafe { proc_pidpath(pid as i32, buffer.as_mut_ptr().cast(), 4096) };
            if length <= 0 {
                return None;
            }
            Some(self.identify_path(buffer[..length as usize].to_vec()))
        }

        fn identify_path(&mut self, path: Vec<u8>) -> Rc<Executable> {
            if let Some(found) = self.by_path.get(&path) {
                return found.clone();
            }
            let self_path = self.self_path.get_or_insert_with(|| {
                std::env::current_exe()
                    .map(|path| path.into_os_string().into_encoded_bytes())
                    .unwrap_or_default()
            });
            let text = String::from_utf8_lossy(&path).into_owned();
            let (signature, bundle) = signature(&path);
            let home = std::env::var("HOME").ok();
            let executable = Rc::new(Executable {
                signature,
                company: None,
                original_filename: None,
                // macOS: the signing identifier / bundle ID (e.g. com.carriez.rustdesk) survives a rename.
                product_name: bundle,
                user_writable: user_writable_mac(&text, home.as_deref()),
                is_self: *self_path == path,
            });
            self.by_path.insert(path, executable.clone());
            executable
        }
    }

    /// macOS user-writable heuristic: Downloads, Desktop, Documents and temporary folders.
    pub fn user_writable_mac(path: &str, home: Option<&str>) -> bool {
        if path.starts_with("/private/var/folders/")
            || path.starts_with("/tmp/")
            || path.starts_with("/private/tmp/")
        {
            return true;
        }
        home.is_some_and(|home| {
            ["Downloads", "Desktop", "Documents"].iter().any(|folder| {
                path.starts_with(&format!("{}/{folder}/", home.trim_end_matches('/')))
            })
        })
    }

    unsafe fn string(dictionary: Ref, key: Ref) -> Option<String> {
        let value = unsafe { CFDictionaryGetValue(dictionary, key) };
        if value.is_null() || unsafe { CFGetTypeID(value) != CFStringGetTypeID() } {
            return None;
        }
        let mut buffer = [0u8; 512];
        unsafe { CFStringGetCString(value, buffer.as_mut_ptr(), 512, UTF8) }.then(|| {
            let end = buffer.iter().position(|byte| *byte == 0).unwrap_or(0);
            String::from_utf8_lossy(&buffer[..end]).into_owned()
        })
    }

    /// Apple platform binaries (MobileDeviceUpdater, cryptexd, remotepairingd, …) are validly
    /// signed by Apple but carry no Team ID and may not report a platform identifier here, so
    /// the generic valid+no-team rule below would call them Unsigned. Anchor on the signed
    /// identifier plus a system path only: a renamed copy in a user folder keeps neither.
    fn apple_platform_binary(identifier: Option<&str>, path: &[u8]) -> bool {
        let Some(identifier) = identifier else {
            return false;
        };
        if !identifier.starts_with("com.apple.") {
            return false;
        }
        let path = std::str::from_utf8(path).unwrap_or_default();
        [
            "/System/Library/",
            "/System/Applications/",
            "/Library/Apple/",
            "/usr/libexec/",
        ]
        .iter()
        .any(|prefix| path.starts_with(prefix))
    }

    /// Returns the signature and the signing identifier (bundle ID for apps) used as the
    /// macOS analogue of OriginalFilename.
    fn signature(path: &[u8]) -> (Signature, Option<String>) {
        unsafe {
            let url = CFURLCreateFromFileSystemRepresentation(
                std::ptr::null(),
                path.as_ptr(),
                path.len() as isize,
                false,
            );
            if url.is_null() {
                return (Signature::Unknown, None);
            }
            let mut code = std::ptr::null();
            let created = SecStaticCodeCreateWithPath(url, 0, &mut code);
            CFRelease(url);
            if created != 0 || code.is_null() {
                return (Signature::Unknown, None);
            }
            let valid = SecStaticCodeCheckValidity(code, BASIC_VALIDATE_ONLY, std::ptr::null());
            let mut info = std::ptr::null();
            let copied = SecCodeCopySigningInformation(code, SIGNING_INFORMATION, &mut info);
            CFRelease(code);
            if copied != 0 || info.is_null() {
                return (Signature::Unknown, None);
            }
            let identifier = string(info, kSecCodeInfoIdentifier);
            let team = string(info, kSecCodeInfoTeamIdentifier);
            let platform = !CFDictionaryGetValue(info, kSecCodeInfoPlatformIdentifier).is_null();
            CFRelease(info);
            let signature = match valid {
                0 if platform || apple_platform_binary(identifier.as_deref(), path) => {
                    Signature::Signed("Apple".into())
                }
                // Ad-hoc signatures (no Team ID) carry no publisher identity.
                0 => team.map_or(Signature::Unsigned, Signature::Signed),
                code if UNSIGNED.contains(&code) => Signature::Unsigned,
                _ => Signature::Unknown,
            };
            (signature, identifier)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::{apple_platform_binary, satisfies_requirement};

        #[test]
        fn macos_background_fallback_requires_apple_system_signature() {
            assert!(crate::macos_background::listed_image("/sbin/launchd"));
            assert!(satisfies_requirement("/sbin/launchd", "anchor apple"));
            let test_binary = std::env::current_exe().unwrap();
            assert!(!satisfies_requirement(
                test_binary.to_str().unwrap(),
                "anchor apple"
            ));
        }

        #[test]
        fn apple_platform_binary_requires_apple_id_and_system_path() {
            let daemon = "/Library/Apple/System/Library/PrivateFrameworks/MobileDevice.framework\
                          /Versions/A/Resources/MobileDeviceUpdater.app/Contents/MacOS/MobileDeviceUpdater";
            assert!(apple_platform_binary(
                Some("com.apple.MobileDeviceUpdater"),
                daemon.as_bytes()
            ));
            // A renamed copy under a user folder keeps neither anchor.
            assert!(!apple_platform_binary(
                Some("com.apple.MobileDeviceUpdater"),
                b"/Users/student/Downloads/MobileDeviceUpdater"
            ));
            assert!(!apple_platform_binary(
                Some("com.evil.agent"),
                b"/usr/libexec/agent"
            ));
            assert!(!apple_platform_binary(None, b"/usr/libexec/foo"));
            assert!(apple_platform_binary(
                Some("com.apple.Music"),
                b"/System/Applications/Music.app/Contents/MacOS/Music"
            ));
            assert!(!apple_platform_binary(
                Some("com.apple.Music"),
                b"/Users/student/Downloads/Music.app/Contents/MacOS/Music"
            ));
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos_impl::{image_path, satisfies_team, user_writable_mac};
