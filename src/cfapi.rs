//! Windows Cloud Files API (`cfapi`) mount backend for Google Drive.
//!
//! Registers a local NTFS directory with both the Windows Shell
//! (`StorageProviderSyncRootManager`) and the Cloud Filter driver (`cldapi`) so
//! File Explorer shows Drive files as 0-byte placeholders in the navigation
//! pane with native right-click "Always keep on this device" (offline pin) and
//! "Free up space" (dehydrate) menus, backed by gdirect's IP-scanned direct
//! Google Front End transport.

use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
};

static THUMBNAILS: AtomicBool = AtomicBool::new(false);
static CONNECTIONS: AtomicU8 = AtomicU8::new(4);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferState {
    Running,
    /// Full file finished hydrating (`true`), or a partial range read finished (`false`).
    Done { full_file: bool },
    Failed(String),
}

#[derive(Clone)]
pub struct TransferEvent {
    pub id: u64,
    pub file_id: String,
    pub path: PathBuf,
    pub name: String,
    pub done: u64,
    pub total: u64,
    pub speed: u64,
    pub connections: i32,
    pub state: TransferState,
    pub cancel: Arc<AtomicBool>,
}

type ProgressSink = Arc<dyn Fn(TransferEvent) + Send + Sync>;

fn progress_sink() -> &'static Mutex<Option<ProgressSink>> {
    static SINK: OnceLock<Mutex<Option<ProgressSink>>> = OnceLock::new();
    SINK.get_or_init(|| Mutex::new(None))
}

/// Registers a listener (used by `gdirect-desktop`) to receive real-time
/// progress updates for all Cloud Files downloads.
pub fn set_progress_sink(sink: Option<ProgressSink>) {
    *progress_sink().lock().unwrap() = sink;
}

#[cfg(windows)]
pub(crate) fn emit_progress(event: TransferEvent) {
    let sink = progress_sink().lock().unwrap().clone();
    if let Some(cb) = sink {
        cb(event);
    }
}

/// Sets the number of parallel HTTP Range streams per Cloud Files download (1..=16).
pub fn set_connections(n: u8) {
    CONNECTIONS.store(n.clamp(1, 16), Ordering::Relaxed);
}

pub fn connections() -> usize {
    CONNECTIONS.load(Ordering::Relaxed).clamp(1, 16) as usize
}

#[cfg(windows)]
pub(crate) fn next_transfer_id() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Controls whether background shell thumbnail/preview extractors (`dllhost.exe`,
/// `prevhost.exe`, Windows Search indexers) are allowed to hydrate cloud-only
/// placeholders. Takes effect immediately, even while mounted.
pub fn set_thumbnails(enabled: bool) {
    THUMBNAILS.store(enabled, Ordering::Relaxed);
}

pub fn thumbnails_enabled() -> bool {
    THUMBNAILS.load(Ordering::Relaxed)
}

/// Replaces characters forbidden in Windows NTFS filenames and trims trailing
/// dots/spaces that Explorer rejects.
pub fn sanitize_windows_name(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim_end_matches([' ', '.']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "untitled".into()
    } else {
        trimmed.into()
    }
}

/// Deduplicates case-insensitive Windows filenames within a single folder
/// (Google Drive allows multiple items with the same name in one folder).
pub fn unique_windows_name(raw_name: &str, file_id: &str, seen: &mut HashSet<String>) -> String {
    let base = sanitize_windows_name(raw_name);
    if seen.insert(base.to_ascii_lowercase()) {
        return base;
    }
    let short_id: String = file_id.chars().take(6).collect();
    let candidate = match base.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => format!("{stem} ({short_id}).{ext}"),
        _ => format!("{base} ({short_id})"),
    };
    seen.insert(candidate.to_ascii_lowercase());
    candidate
}

/// Parses an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS...Z`) into a Windows
/// FILETIME (100-nanosecond intervals since 1601-01-01T00:00:00Z).
pub fn rfc3339_to_filetime(ts: &str) -> i64 {
    let bytes = ts.as_bytes();
    if bytes.len() < 19 || bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return 0;
    }
    let parse = |range: std::ops::Range<usize>| -> Option<i64> {
        std::str::from_utf8(bytes.get(range)?).ok()?.parse().ok()
    };
    let (Some(y), Some(m), Some(d), Some(hh), Some(mm), Some(ss)) = (
        parse(0..4),
        parse(5..7),
        parse(8..10),
        parse(11..13),
        parse(14..16),
        parse(17..19),
    ) else {
        return 0;
    };
    let unix_days = days_from_civil(y, m, d);
    let unix_secs = unix_days * 86_400 + hh * 3_600 + mm * 60 + ss;
    // Difference between 1601-01-01 and 1970-01-01 in seconds: 11_644_473_600.
    (unix_secs + 11_644_473_600).saturating_mul(10_000_000)
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(windows)]
mod win {
    use super::{
        TransferEvent, TransferState, connections, emit_progress, next_transfer_id,
        rfc3339_to_filetime, set_thumbnails, thumbnails_enabled, unique_windows_name,
    };
    use crate::api::{Api, Query};
    use anyhow::{Context, Result, bail, ensure};
    use std::{
        collections::{BTreeMap, HashMap, HashSet},
        ffi::OsStr,
        fs,
        io::Read,
        mem::{offset_of, size_of},
        os::windows::{ffi::OsStrExt, fs::MetadataExt, process::CommandExt},
        path::{Path, PathBuf},
        process::Command,
        ptr,
        sync::{
            Arc, Condvar, Mutex, OnceLock,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, Instant},
    };
    use windows::{
        Security::Cryptography::CryptographicBuffer,
        Storage::{
            Provider::{
                StorageProviderHardlinkPolicy, StorageProviderHydrationPolicy,
                StorageProviderHydrationPolicyModifier, StorageProviderInSyncPolicy,
                StorageProviderPopulationPolicy, StorageProviderProtectionMode,
                StorageProviderSyncRootInfo, StorageProviderSyncRootManager,
            },
            StorageFolder,
        },
        core::HSTRING,
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS},
        Storage::{
            CloudFilters::{
                CF_CALLBACK_FETCH_DATA_FLAG_EXPLICIT_HYDRATION, CF_CALLBACK_INFO,
                CF_CALLBACK_PARAMETERS, CF_CALLBACK_REGISTRATION, CF_CALLBACK_TYPE_FETCH_DATA,
                CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS, CF_CALLBACK_TYPE_NONE,
                CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE, CF_CONNECT_FLAG_BLOCK_SELF_IMPLICIT_HYDRATION,
                CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH, CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO,
                CF_CONNECTION_KEY, CF_DEHYDRATE_FLAG_NONE, CF_FS_METADATA, CF_HYDRATE_FLAG_NONE,
                CF_IN_SYNC_STATE_IN_SYNC, CF_OPERATION_ACK_DEHYDRATE_FLAG_NONE, CF_OPERATION_INFO,
                CF_OPERATION_PARAMETERS, CF_OPERATION_PARAMETERS_0, CF_OPERATION_PARAMETERS_0_0,
                CF_OPERATION_PARAMETERS_0_4, CF_OPERATION_PARAMETERS_0_5,
                CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
                CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION,
                CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_NONE, CF_OPERATION_TYPE_ACK_DEHYDRATE,
                CF_OPERATION_TYPE_TRANSFER_DATA, CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS,
                CF_PIN_STATE_UNSPECIFIED, CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC,
                CF_PLACEHOLDER_CREATE_INFO, CF_PLACEHOLDER_STATE_PARTIAL,
                CF_PROVIDER_STATUS_DISCONNECTED, CF_PROVIDER_STATUS_IDLE,
                CF_SET_IN_SYNC_FLAG_NONE, CF_SET_PIN_FLAG_NONE,
                CfConnectSyncRoot, CfDehydratePlaceholder, CfDisconnectSyncRoot, CfExecute,
                CfGetPlaceholderStateFromAttributeTag, CfHydratePlaceholder,
                CfReportProviderProgress, CfSetInSyncState, CfSetPinState, CfUnregisterSyncRoot,
                CfUpdateSyncProviderStatus,
            },
            FileSystem::{
                CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
                FILE_ATTRIBUTE_PINNED, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
                FILE_ATTRIBUTE_TAG_INFO, FILE_ATTRIBUTE_UNPINNED, FILE_BASIC_INFO,
                FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
                FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_INFORMATION, FILE_READ_ATTRIBUTES,
                FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
                FILE_WRITE_DATA, FileAttributeTagInfo, GetFileInformationByHandleEx,
                OPEN_EXISTING, ReadDirectoryChangesW,
            },
        },
        System::{
            Console::SetConsoleCtrlHandler, CorrelationVector::CORRELATION_VECTOR, IO::CancelIoEx,
        },
        UI::Shell::SHChangeNotify,
    };

    const CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MiB (4096-byte aligned for cfapi)
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SHCNE_UPDATEDIR_I32: i32 = 0x0000_1000;
    const SHCNE_UPDATEITEM_I32: i32 = 0x0000_2000;
    const SHCNE_ASSOCCHANGED_I32: i32 = 0x0800_0000;
    const SHCNF_PATHW_U32: u32 = 0x0005;
    const STATUS_SUCCESS: NTSTATUS = 0;
    const STATUS_UNSUCCESSFUL: NTSTATUS = -1073741823; // 0xC0000001

    static STOP: AtomicBool = AtomicBool::new(false);

    struct SyncContext {
        api: Api,
    }

    struct WatcherControl {
        stop: Arc<AtomicBool>,
        dir_handle: usize,
    }

    impl WatcherControl {
        fn stop(&self) {
            self.stop.store(true, Ordering::SeqCst);
            if self.dir_handle != 0 {
                unsafe {
                    let _ = CancelIoEx(self.dir_handle as HANDLE, ptr::null());
                }
            }
        }
    }

    /// Value-copied callback ticket so `CfExecute` can run asynchronously on a
    /// worker thread without blocking `cldapi.dll`'s callback dispatcher.
    #[derive(Clone, Copy)]
    struct OpTicket {
        conn_key: CF_CONNECTION_KEY,
        transfer_key: i64,
        request_key: i64,
        cv: Option<CORRELATION_VECTOR>,
    }

    impl OpTicket {
        fn from_info(info: &CF_CALLBACK_INFO) -> Self {
            let cv = if info.CorrelationVector.is_null() {
                None
            } else {
                Some(unsafe { *info.CorrelationVector })
            };
            Self {
                conn_key: info.ConnectionKey,
                transfer_key: info.TransferKey,
                request_key: info.RequestKey,
                cv,
            }
        }

        fn op_info(&self, op_type: i32) -> CF_OPERATION_INFO {
            CF_OPERATION_INFO {
                StructSize: size_of::<CF_OPERATION_INFO>() as u32,
                Type: op_type,
                ConnectionKey: self.conn_key,
                TransferKey: self.transfer_key,
                CorrelationVector: self.cv.as_ref().map_or(ptr::null(), ptr::from_ref),
                SyncStatus: ptr::null(),
                RequestKey: self.request_key,
            }
        }
    }

    struct ActiveMount {
        path: PathBuf,
        conn_key: CF_CONNECTION_KEY,
        ctx: Arc<SyncContext>,
        watcher: WatcherControl,
    }

    fn active_mounts() -> &'static Mutex<HashMap<String, ActiveMount>> {
        static ACTIVE: OnceLock<Mutex<HashMap<String, ActiveMount>>> = OnceLock::new();
        ACTIVE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    fn current_user_sid() -> Result<String> {
        let out = Command::new("whoami.exe")
            .args(["/user", "/fo", "csv", "/nh"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .context("failed to query Windows user SID via whoami.exe")?;
        ensure!(out.status.success(), "whoami.exe failed");
        let line = String::from_utf8_lossy(&out.stdout);
        let sid = line
            .trim()
            .rsplit_once(',')
            .map(|(_, s)| s.trim().trim_matches('"'))
            .filter(|s| s.starts_with("S-1-"))
            .context("could not parse Windows SID from whoami output")?;
        Ok(sid.to_owned())
    }

    fn sync_root_id(sid: &str, account: &str) -> String {
        let safe_acc: String = account
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        format!("gdirect!{sid}!{safe_acc}")
    }

    /// Registers the directory with the Windows Shell (`SyncRootManager`) so
    /// Explorer shows cloud status icons and right-click "Always keep on this
    /// device" / "Free up space" menu items.
    fn register_shell_sync_root(root: &Path, account: &str) -> Result<()> {
        let root_h = HSTRING::from(root.as_os_str());
        let folder = StorageFolder::GetFolderFromPathAsync(&root_h)
            .context("StorageFolder::GetFolderFromPathAsync")?
            .get()
            .with_context(|| format!("cannot open StorageFolder for {}", root.display()))?;

        if StorageProviderSyncRootManager::GetSyncRootInformationForFolder(&folder).is_err() {
            let root_w = to_wide(root.as_os_str());
            let _ = unsafe { CfUnregisterSyncRoot(root_w.as_ptr()) };
        }

        let sid = current_user_sid()?;
        let id = sync_root_id(&sid, account);
        let info = StorageProviderSyncRootInfo::new()?;
        info.SetId(&HSTRING::from(&id))?;
        info.SetPath(&folder)?;
        info.SetDisplayNameResource(&HSTRING::from(format!("Google Drive ({account})")))?;
        info.SetIconResource(&HSTRING::from("%SystemRoot%\\system32\\imageres.dll,-1043"))?;
        info.SetVersion(&HSTRING::from(env!("CARGO_PKG_VERSION")))?;
        info.SetHydrationPolicy(StorageProviderHydrationPolicy::Progressive)?;
        info.SetHydrationPolicyModifier(
            StorageProviderHydrationPolicyModifier::StreamingAllowed
                | StorageProviderHydrationPolicyModifier::AutoDehydrationAllowed,
        )?;
        info.SetPopulationPolicy(StorageProviderPopulationPolicy::Full)?;
        info.SetInSyncPolicy(StorageProviderInSyncPolicy::PreserveInsyncForSyncEngine)?;
        info.SetHardlinkPolicy(StorageProviderHardlinkPolicy::None)?;
        info.SetProtectionMode(StorageProviderProtectionMode::Personal)?;
        info.SetAllowPinning(true)?;
        info.SetShowSiblingsAsGroup(false)?;
        let context_buf = CryptographicBuffer::CreateFromByteArray(account.as_bytes())?;
        info.SetContext(&context_buf)?;

        StorageProviderSyncRootManager::Register(&info).with_context(|| {
            format!(
                "StorageProviderSyncRootManager::Register failed for {}",
                root.display()
            )
        })?;
        Ok(())
    }

    /// Watches the Sync Root for Explorer's "Always keep on this device"
    /// (`FILE_ATTRIBUTE_PINNED`) and "Free up space" (`FILE_ATTRIBUTE_UNPINNED`)
    /// attribute changes, calling `CfHydratePlaceholder` /
    /// `CfDehydratePlaceholder` automatically.
    fn spawn_pin_watcher(root: PathBuf) -> WatcherControl {
        let stop = Arc::new(AtomicBool::new(false));
        let root_w = to_wide(root.as_os_str());
        let handle = unsafe {
            CreateFileW(
                root_w.as_ptr(),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return WatcherControl {
                stop,
                dir_handle: 0,
            };
        }
        let handle_usize = handle as usize;
        let stop_thread = stop.clone();

        std::thread::spawn(move || {
            let inflight: Arc<Mutex<HashSet<PathBuf>>> = Arc::new(Mutex::new(HashSet::new()));
            // Resume any files that were already pinned before this mount started.
            scan_existing_pins(&root, &stop_thread, &inflight);

            let mut buf = vec![0u64; 8192]; // 64 KiB aligned buffer
            while !stop_thread.load(Ordering::Relaxed) {
                let mut returned: u32 = 0;
                let ok = unsafe {
                    ReadDirectoryChangesW(
                        handle_usize as HANDLE,
                        buf.as_mut_ptr().cast(),
                        (buf.len() * size_of::<u64>()) as u32,
                        1,
                        FILE_NOTIFY_CHANGE_ATTRIBUTES,
                        &mut returned,
                        ptr::null_mut(),
                        None,
                    )
                };
                if ok == 0 || stop_thread.load(Ordering::Relaxed) {
                    break;
                }
                if returned == 0 {
                    continue;
                }
                let base_ptr = buf.as_ptr().cast::<u8>();
                let mut offset = 0usize;
                loop {
                    if offset + size_of::<FILE_NOTIFY_INFORMATION>() > returned as usize {
                        break;
                    }
                    let entry =
                        unsafe { &*(base_ptr.add(offset).cast::<FILE_NOTIFY_INFORMATION>()) };
                    let name_u16_len = (entry.FileNameLength as usize) / 2;
                    let name_ptr = entry.FileName.as_ptr();
                    let rel = String::from_utf16_lossy(unsafe {
                        std::slice::from_raw_parts(name_ptr, name_u16_len)
                    });
                    if !rel.is_empty() {
                        handle_pin_change(root.join(rel), &stop_thread, &inflight);
                    }
                    if entry.NextEntryOffset == 0 {
                        break;
                    }
                    offset += entry.NextEntryOffset as usize;
                }
            }
            unsafe {
                let _ = CloseHandle(handle_usize as HANDLE);
            }
        });

        WatcherControl {
            stop,
            dir_handle: handle_usize,
        }
    }

    /// Walks already-populated local directories on startup (without triggering
    /// cloud population of unvisited folders) to hydrate any files with pending
    /// `FILE_ATTRIBUTE_PINNED`.
    fn scan_existing_pins(
        dir: &Path,
        stop: &Arc<AtomicBool>,
        inflight: &Arc<Mutex<HashSet<PathBuf>>>,
    ) {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let attrs = meta.file_attributes();
            let path = entry.path();
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                if (attrs & FILE_ATTRIBUTE_PINNED) != 0 {
                    handle_pin_change(path, stop, inflight);
                } else if is_dir_populated(&path) {
                    scan_existing_pins(&path, stop, inflight);
                }
            } else if (attrs & (FILE_ATTRIBUTE_PINNED | FILE_ATTRIBUTE_UNPINNED)) != 0 {
                handle_pin_change(path, stop, inflight);
            }
        }
    }

    fn is_dir_populated(path: &Path) -> bool {
        let path_w = to_wide(path.as_os_str());
        let h = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return false;
        }
        let mut tag_info = FILE_ATTRIBUTE_TAG_INFO {
            FileAttributes: 0,
            ReparseTag: 0,
        };
        let ok = unsafe {
            GetFileInformationByHandleEx(
                h,
                FileAttributeTagInfo,
                (&raw mut tag_info).cast(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        };
        unsafe {
            let _ = CloseHandle(h);
        }
        if ok == 0 {
            return false;
        }
        let state = unsafe {
            CfGetPlaceholderStateFromAttributeTag(tag_info.FileAttributes, tag_info.ReparseTag)
        };
        (state & CF_PLACEHOLDER_STATE_PARTIAL) == 0
    }

    fn handle_pin_change(
        path: PathBuf,
        stop: &Arc<AtomicBool>,
        inflight: &Arc<Mutex<HashSet<PathBuf>>>,
    ) {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return;
        };
        let attrs = meta.file_attributes();
        let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

        if (attrs & FILE_ATTRIBUTE_PINNED) != 0 {
            if is_dir {
                let stop_c = stop.clone();
                let inflight_c = inflight.clone();
                std::thread::spawn(move || {
                    hydrate_folder_recursive(&path, &stop_c, &inflight_c);
                });
            } else if (attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0 {
                spawn_hydrate_file(path, inflight);
            }
        } else if !is_dir && (attrs & FILE_ATTRIBUTE_UNPINNED) != 0 {
            std::thread::spawn(move || {
                dehydrate_file(&path);
            });
        }
    }

    fn hydrate_folder_recursive(
        dir: &Path,
        stop: &Arc<AtomicBool>,
        inflight: &Arc<Mutex<HashSet<PathBuf>>>,
    ) {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let attrs = meta.file_attributes();
            let path = entry.path();
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                hydrate_folder_recursive(&path, stop, inflight);
            } else if (attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0 {
                spawn_hydrate_file(path, inflight);
            }
        }
    }

    fn notify_shell_item(path: &Path) {
        let item_w = to_wide(path.as_os_str());
        unsafe {
            SHChangeNotify(
                SHCNE_UPDATEITEM_I32,
                SHCNF_PATHW_U32,
                item_w.as_ptr().cast(),
                ptr::null(),
            );
        }
        if let Some(parent) = path.parent() {
            let dir_w = to_wide(parent.as_os_str());
            unsafe {
                SHChangeNotify(
                    SHCNE_UPDATEDIR_I32,
                    SHCNF_PATHW_U32,
                    dir_w.as_ptr().cast(),
                    ptr::null(),
                );
            }
        }
    }

    fn spawn_hydrate_file(path: PathBuf, inflight: &Arc<Mutex<HashSet<PathBuf>>>) {
        {
            let mut set = inflight.lock().unwrap();
            if !set.insert(path.clone()) {
                return;
            }
        }
        let inflight_c = inflight.clone();
        std::thread::spawn(move || {
            let path_w = to_wide(path.as_os_str());
            let h = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE && !h.is_null() {
                let hr = unsafe {
                    CfHydratePlaceholder(h, 0, -1, CF_HYDRATE_FLAG_NONE, ptr::null_mut())
                };
                if hr >= 0 {
                    let _ = unsafe {
                        CfSetInSyncState(
                            h,
                            CF_IN_SYNC_STATE_IN_SYNC,
                            CF_SET_IN_SYNC_FLAG_NONE,
                            ptr::null_mut(),
                        )
                    };
                } else {
                    eprintln!(
                        "cfapi: CfHydratePlaceholder({}) failed: 0x{:08X}",
                        path.display(),
                        hr as u32
                    );
                }
                unsafe {
                    let _ = CloseHandle(h);
                }
                notify_shell_item(&path);
            }
            inflight_c.lock().unwrap().remove(&path);
        });
    }

    fn dehydrate_file(path: &Path) {
        let path_w = to_wide(path.as_os_str());
        let h = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE && !h.is_null() {
            let _ = unsafe {
                CfDehydratePlaceholder(h, 0, -1, CF_DEHYDRATE_FLAG_NONE, ptr::null_mut())
            };
            let _ = unsafe {
                CfSetPinState(
                    h,
                    CF_PIN_STATE_UNSPECIFIED,
                    CF_SET_PIN_FLAG_NONE,
                    ptr::null_mut(),
                )
            };
            let _ = unsafe {
                CfSetInSyncState(
                    h,
                    CF_IN_SYNC_STATE_IN_SYNC,
                    CF_SET_IN_SYNC_FLAG_NONE,
                    ptr::null_mut(),
                )
            };
            unsafe {
                let _ = CloseHandle(h);
            }
            notify_shell_item(path);
        }
    }

    fn connect_sync_root(
        api: &Api,
        path: Option<&Path>,
    ) -> Result<(
        PathBuf,
        String,
        CF_CONNECTION_KEY,
        Arc<SyncContext>,
        WatcherControl,
    )> {
        let account = api.account.clone().context("run gdirect login first")?;
        api.token()?;

        let root = path
            .map(Path::to_path_buf)
            .map(Ok)
            .unwrap_or_else(default_mount)?;
        fs::create_dir_all(&root)
            .with_context(|| format!("cannot create sync root directory {}", root.display()))?;
        let root = std::path::absolute(&root)?;

        register_shell_sync_root(&root, &account)?;

        let root_w = to_wide(root.as_os_str());
        let ctx = Arc::new(SyncContext { api: api.clone() });
        let callbacks = [
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS,
                Callback: Some(on_fetch_placeholders),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_FETCH_DATA,
                Callback: Some(on_fetch_data),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE,
                Callback: Some(on_notify_dehydrate),
            },
            CF_CALLBACK_REGISTRATION {
                Type: CF_CALLBACK_TYPE_NONE,
                Callback: None,
            },
        ];

        let mut conn_key: CF_CONNECTION_KEY = 0;
        let hr = unsafe {
            CfConnectSyncRoot(
                root_w.as_ptr(),
                callbacks.as_ptr(),
                Arc::as_ptr(&ctx).cast(),
                CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO
                    | CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH
                    | CF_CONNECT_FLAG_BLOCK_SELF_IMPLICIT_HYDRATION,
                &mut conn_key,
            )
        };
        check_hr(hr, "CfConnectSyncRoot")?;

        // Mark provider online and notify Windows Explorer so cloud badges and
        // "Always keep on this device" context menus appear without restarting Explorer.
        let _ = unsafe { CfUpdateSyncProviderStatus(conn_key, CF_PROVIDER_STATUS_IDLE) };
        unsafe {
            SHChangeNotify(SHCNE_ASSOCCHANGED_I32, 0, ptr::null(), ptr::null());
        }

        let watcher = spawn_pin_watcher(root.clone());
        Ok((root, account, conn_key, ctx, watcher))
    }

    /// Starts an in-process Windows Cloud Files mount (non-blocking; used by
    /// the desktop GUI).
    pub fn start_background(api: &Api, path: Option<&Path>, thumbnails: bool) -> Result<PathBuf> {
        set_thumbnails(thumbnails);
        let account = api.account.clone().context("run gdirect login first")?;
        ensure!(
            !active_mounts().lock().unwrap().contains_key(&account),
            "{account} is already mounted"
        );
        let (root, account, conn_key, ctx, watcher) = connect_sync_root(api, path)?;
        active_mounts().lock().unwrap().insert(
            account,
            ActiveMount {
                path: root.clone(),
                conn_key,
                ctx,
                watcher,
            },
        );
        Ok(root)
    }

    /// Disconnects an active in-process Windows Cloud Files mount (offline
    /// files on disk are preserved).
    pub fn stop_background(account: &str) -> Result<()> {
        let active = active_mounts()
            .lock()
            .unwrap()
            .remove(account)
            .with_context(|| format!("{account} is not mounted"))?;
        active.watcher.stop();
        let _ =
            unsafe { CfUpdateSyncProviderStatus(active.conn_key, CF_PROVIDER_STATUS_DISCONNECTED) };
        let _ = unsafe { CfDisconnectSyncRoot(active.conn_key) };
        drop(active.ctx);
        Ok(())
    }

    /// Returns the mounted sync root path for `account`, if currently active.
    pub fn active_path(account: &str) -> Option<PathBuf> {
        active_mounts()
            .lock()
            .unwrap()
            .get(account)
            .map(|m| m.path.clone())
    }

    /// Returns true if `path` is currently registered with Windows SyncRootManager.
    pub fn is_registered(path: &Path) -> bool {
        if !path.exists() {
            return false;
        }
        let Ok(root) = std::path::absolute(path) else {
            return false;
        };
        let root_h = HSTRING::from(root.as_os_str());
        StorageFolder::GetFolderFromPathAsync(&root_h)
            .and_then(|op| op.get())
            .and_then(|folder| {
                StorageProviderSyncRootManager::GetSyncRootInformationForFolder(&folder)
            })
            .is_ok()
    }

    fn default_mount() -> Result<PathBuf> {
        Ok(dirs::home_dir()
            .context("cannot locate home directory")?
            .join("GoogleDrive"))
    }

    fn to_wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn check_hr(hr: i32, action: &str) -> Result<()> {
        if hr < 0 {
            bail!("{action} failed (HRESULT 0x{:08X})", hr as u32);
        }
        Ok(())
    }

    unsafe extern "system" fn ctrl_handler(_ctrl_type: u32) -> i32 {
        STOP.store(true, Ordering::SeqCst);
        1
    }

    /// Mounts Google Drive via Windows Cloud Files API (`cfapi`) in the
    /// foreground until Ctrl-C.
    pub fn run(api: &Api, path: Option<&Path>, thumbnails: bool) -> Result<()> {
        set_thumbnails(thumbnails);
        let (root, account, conn_key, ctx, watcher) = connect_sync_root(api, path)?;

        STOP.store(false, Ordering::SeqCst);
        unsafe {
            SetConsoleCtrlHandler(Some(ctrl_handler), 1);
        }

        println!("Cloud Files mount active: {}", root.display());
        println!("Account: {account}");
        println!(
            "Right-click files in Explorer for \"Always keep on this device\" / \"Free up space\"."
        );
        println!("Press Ctrl-C to disconnect (offline files are preserved).");

        while !STOP.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(200));
        }

        eprintln!("Disconnecting Cloud Files sync root...");
        watcher.stop();
        let _ = unsafe { CfUpdateSyncProviderStatus(conn_key, CF_PROVIDER_STATUS_DISCONNECTED) };
        let _ = unsafe { CfDisconnectSyncRoot(conn_key) };
        drop(ctx);
        Ok(())
    }

    /// Unregisters a Windows Cloud Files sync root directory from both Explorer
    /// (`StorageProviderSyncRootManager`) and the Cloud Filter driver, and
    /// removes unhydrated 0-byte cloud placeholders while keeping any
    /// offline-downloaded files intact.
    pub fn unregister(path: Option<&Path>) -> Result<()> {
        let root = path
            .map(Path::to_path_buf)
            .map(Ok)
            .unwrap_or_else(default_mount)?;
        ensure!(root.exists(), "sync root {} does not exist", root.display());
        let root = std::path::absolute(&root)?;

        let root_h = HSTRING::from(root.as_os_str());
        let mut unregistered = false;
        if let Ok(folder) = StorageFolder::GetFolderFromPathAsync(&root_h).and_then(|op| op.get())
            && let Ok(info) =
                StorageProviderSyncRootManager::GetSyncRootInformationForFolder(&folder)
            && let Ok(id) = info.Id()
        {
            StorageProviderSyncRootManager::Unregister(&id)?;
            unregistered = true;
        }
        if !unregistered {
            let root_w = to_wide(root.as_os_str());
            let hr = unsafe { CfUnregisterSyncRoot(root_w.as_ptr()) };
            check_hr(hr, "CfUnregisterSyncRoot")?;
        }
        clean_dehydrated_placeholders(&root);
        unsafe {
            SHChangeNotify(SHCNE_ASSOCCHANGED_I32, 0, ptr::null(), ptr::null());
        }
        println!("Unregistered Cloud Files sync root: {}", root.display());
        Ok(())
    }

    /// Removes unhydrated cloud-only placeholders and empty placeholder folders
    /// after unregistration, never touching hydrated/local files.
    fn clean_dehydrated_placeholders(dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let Ok(meta) = fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let attrs = meta.file_attributes();
            let p = entry.path();
            if (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                clean_dehydrated_placeholders(&p);
                let _ = fs::remove_dir(&p); // Only succeeds if empty
            } else if (attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0 {
                let _ = fs::remove_file(&p);
            }
        }
    }

    fn identity_str(info: &CF_CALLBACK_INFO) -> String {
        if info.FileIdentity.is_null() || info.FileIdentityLength == 0 {
            return "root".into();
        }
        let slice = unsafe {
            std::slice::from_raw_parts(
                info.FileIdentity.cast::<u8>(),
                info.FileIdentityLength as usize,
            )
        };
        String::from_utf8_lossy(slice).into_owned()
    }

    unsafe extern "system" fn on_fetch_placeholders(
        callback_info: *const CF_CALLBACK_INFO,
        _callback_params: *const CF_CALLBACK_PARAMETERS,
    ) {
        let info = unsafe { &*callback_info };
        let ctx = unsafe { &*(info.CallbackContext.cast::<SyncContext>()) };
        let api = ctx.api.clone();
        let folder_id = identity_str(info);
        let ticket = OpTicket::from_info(info);

        std::thread::spawn(move || {
            fetch_placeholders_worker(api, folder_id, ticket);
        });
    }

    fn fetch_placeholders_worker(api: Api, folder_id: String, ticket: OpTicket) {
        match api.query_all(&Query::folder(&folder_id, None)) {
            Ok(files) => {
                let mut seen = HashSet::new();
                let mut names: Vec<Vec<u16>> = Vec::new();
                let mut ids: Vec<Vec<u8>> = Vec::new();
                let mut metas: Vec<CF_FS_METADATA> = Vec::new();

                for f in files {
                    let is_dir = f.folder();
                    if !is_dir && f.workspace() {
                        continue;
                    }
                    let size = if is_dir {
                        0
                    } else {
                        f.size
                            .as_deref()
                            .and_then(|s| s.parse::<i64>().ok())
                            .unwrap_or(0)
                    };
                    let mtime = f
                        .modified_time
                        .as_deref()
                        .map(rfc3339_to_filetime)
                        .unwrap_or(0);
                    let ctime = f
                        .created_time
                        .as_deref()
                        .map(rfc3339_to_filetime)
                        .unwrap_or(mtime);
                    let name = unique_windows_name(&f.name, &f.id, &mut seen);
                    names.push(to_wide(OsStr::new(&name)));
                    ids.push(f.id.into_bytes());
                    metas.push(CF_FS_METADATA {
                        BasicInfo: FILE_BASIC_INFO {
                            CreationTime: ctime,
                            LastAccessTime: mtime,
                            LastWriteTime: mtime,
                            ChangeTime: mtime,
                            FileAttributes: if is_dir {
                                FILE_ATTRIBUTE_DIRECTORY
                            } else {
                                FILE_ATTRIBUTE_NORMAL
                            },
                        },
                        FileSize: size,
                    });
                }

                let mut placeholders: Vec<CF_PLACEHOLDER_CREATE_INFO> = (0..names.len())
                    .map(|i| CF_PLACEHOLDER_CREATE_INFO {
                        RelativeFileName: names[i].as_ptr(),
                        FsMetadata: metas[i],
                        FileIdentity: ids[i].as_ptr().cast(),
                        FileIdentityLength: ids[i].len() as u32,
                        Flags: CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC,
                        Result: 0,
                        CreateUsn: 0,
                    })
                    .collect();

                let count = placeholders.len() as u32;
                let op = ticket.op_info(CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS);
                let pop_flags =
                    CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION;
                let mut params = CF_OPERATION_PARAMETERS {
                    ParamSize: (offset_of!(CF_OPERATION_PARAMETERS, Anonymous)
                        + size_of::<CF_OPERATION_PARAMETERS_0_4>())
                        as u32,
                    Anonymous: CF_OPERATION_PARAMETERS_0 {
                        TransferPlaceholders: CF_OPERATION_PARAMETERS_0_4 {
                            Flags: pop_flags,
                            CompletionStatus: STATUS_SUCCESS,
                            PlaceholderTotalCount: count as i64,
                            PlaceholderArray: if count == 0 {
                                ptr::null_mut()
                            } else {
                                placeholders.as_mut_ptr()
                            },
                            PlaceholderCount: count,
                            EntriesProcessed: 0,
                        },
                    },
                };
                let hr = unsafe { CfExecute(&op, &mut params) };
                if hr < 0 {
                    eprintln!(
                        "cfapi: TransferPlaceholders failed for {folder_id}: 0x{:08X}",
                        hr as u32
                    );
                }
            }
            Err(err) => {
                eprintln!("cfapi: query_all({folder_id}) failed: {err:#}");
                let op = ticket.op_info(CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS);
                let mut params = CF_OPERATION_PARAMETERS {
                    ParamSize: (offset_of!(CF_OPERATION_PARAMETERS, Anonymous)
                        + size_of::<CF_OPERATION_PARAMETERS_0_4>())
                        as u32,
                    Anonymous: CF_OPERATION_PARAMETERS_0 {
                        TransferPlaceholders: CF_OPERATION_PARAMETERS_0_4 {
                            Flags: CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_NONE,
                            CompletionStatus: STATUS_UNSUCCESSFUL,
                            PlaceholderTotalCount: 0,
                            PlaceholderArray: ptr::null_mut(),
                            PlaceholderCount: 0,
                            EntriesProcessed: 0,
                        },
                    },
                };
                let _ = unsafe { CfExecute(&op, &mut params) };
            }
        }
    }

    fn pwstr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while len < 4096 && unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) })
    }

    fn callback_file_path(info: &CF_CALLBACK_INFO, fallback_id: &str) -> (PathBuf, String) {
        let vol = pwstr_to_string(info.VolumeDosName);
        let norm = pwstr_to_string(info.NormalizedPath);
        let full = if !vol.is_empty() && !norm.is_empty() {
            PathBuf::from(format!("{vol}{norm}"))
        } else if !norm.is_empty() {
            PathBuf::from(norm)
        } else {
            PathBuf::from(fallback_id)
        };
        let name = full
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| fallback_id.to_owned());
        (full, name)
    }

    fn is_background_thumbnailer(info: &CF_CALLBACK_INFO) -> bool {
        if info.ProcessInfo.is_null() {
            return false;
        }
        let path = pwstr_to_string(unsafe { (*info.ProcessInfo).ImagePath });
        if path.is_empty() {
            return false;
        }
        let exe = path
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        matches!(
            exe.as_str(),
            "dllhost.exe"
                | "prevhost.exe"
                | "searchprotocolhost.exe"
                | "searchfilterhost.exe"
                | "searchindexer.exe"
                | "wmpnetwk.exe"
        )
    }

    unsafe extern "system" fn on_fetch_data(
        callback_info: *const CF_CALLBACK_INFO,
        callback_params: *const CF_CALLBACK_PARAMETERS,
    ) {
        let info = unsafe { &*callback_info };
        let fetch = unsafe { (*callback_params).Anonymous.FetchData };
        let start = fetch.RequiredFileOffset.max(0) as u64;
        let total_len = fetch.RequiredLength.max(0) as u64;
        let ticket = OpTicket::from_info(info);

        let explicit = (fetch.Flags & CF_CALLBACK_FETCH_DATA_FLAG_EXPLICIT_HYDRATION) != 0;
        if !explicit && !thumbnails_enabled() && is_background_thumbnailer(info) {
            fail_transfer_data(&ticket, start as i64, total_len as i64);
            return;
        }

        let ctx = unsafe { &*(info.CallbackContext.cast::<SyncContext>()) };
        let api = ctx.api.clone();
        let file_id = identity_str(info);
        let (file_path, file_name) = callback_file_path(info, &file_id);
        let file_size = info.FileSize.max(0) as u64;

        std::thread::spawn(move || {
            fetch_data_worker(
                api, file_id, file_path, file_name, file_size, start, total_len, explicit, ticket,
            );
        });
    }

    /// Pipelined multi-connection chunk downloader: fetches up to
    /// `connections()` 4 MiB chunks concurrently over gdirect's scanned GFE
    /// route while writing chunks sequentially into `CfExecute` and reporting
    /// real-time progress to both Explorer and the desktop GUI.
    #[allow(clippy::too_many_arguments)]
    fn fetch_data_worker(
        api: Api,
        file_id: String,
        file_path: PathBuf,
        file_name: String,
        file_size: u64,
        start: u64,
        total_len: u64,
        explicit: bool,
        ticket: OpTicket,
    ) {
        if total_len == 0 {
            return;
        }
        let max_streams = connections();
        let chunk_count = total_len.div_ceil(CHUNK_SIZE as u64) as usize;
        let workers = chunk_count.min(max_streams);
        let transfer_id = next_transfer_id();
        let cancel = Arc::new(AtomicBool::new(false));
        let progress_total = file_size.max(start + total_len);
        let started_at = Instant::now();

        emit_progress(TransferEvent {
            id: transfer_id,
            file_id: file_id.clone(),
            path: file_path.clone(),
            name: file_name.clone(),
            done: start,
            total: progress_total,
            speed: 0,
            connections: workers as i32,
            state: TransferState::Running,
            cancel: cancel.clone(),
        });

        type QueueState = (usize, BTreeMap<usize, Result<Vec<u8>>>, bool);
        let shared: Arc<(Mutex<QueueState>, Condvar)> =
            Arc::new((Mutex::new((0usize, BTreeMap::new(), false)), Condvar::new()));

        for _ in 0..workers {
            let shared_w = shared.clone();
            let api_w = api.clone();
            let id_w = file_id.clone();
            let cancel_w = cancel.clone();
            std::thread::spawn(move || {
                loop {
                    if cancel_w.load(Ordering::Relaxed) {
                        return;
                    }
                    let idx = {
                        let (lock, cvar) = &*shared_w;
                        let mut state = lock.lock().unwrap();
                        while !state.2
                            && !cancel_w.load(Ordering::Relaxed)
                            && state.1.len() >= max_streams * 2
                        {
                            state = cvar.wait(state).unwrap();
                        }
                        if state.2 || cancel_w.load(Ordering::Relaxed) || state.0 >= chunk_count {
                            return;
                        }
                        let idx = state.0;
                        state.0 += 1;
                        idx
                    };
                    let chunk_offset = start + (idx as u64) * (CHUNK_SIZE as u64);
                    let chunk_len =
                        (total_len - (idx as u64) * (CHUNK_SIZE as u64)).min(CHUNK_SIZE as u64);
                    let res = (|| -> Result<Vec<u8>> {
                        let mut resp = api_w.download_range(&id_w, chunk_offset, chunk_len)?;
                        let mut buf = Vec::with_capacity(chunk_len as usize);
                        resp.read_to_end(&mut buf)?;
                        ensure!(!buf.is_empty(), "empty chunk response");
                        Ok(buf)
                    })();
                    let (lock, cvar) = &*shared_w;
                    let mut state = lock.lock().unwrap();
                    state.1.insert(idx, res);
                    cvar.notify_all();
                }
            });
        }

        let mut transferred: u64 = 0;
        for expected_idx in 0..chunk_count {
            let chunk_offset = start + (expected_idx as u64) * (CHUNK_SIZE as u64);
            let remaining = total_len - transferred;

            if cancel.load(Ordering::Relaxed) {
                let (lock, cvar) = &*shared;
                lock.lock().unwrap().2 = true;
                cvar.notify_all();
                fail_transfer_data(&ticket, chunk_offset as i64, remaining as i64);
                emit_progress(TransferEvent {
                    id: transfer_id,
                    file_id,
                    path: file_path,
                    name: file_name,
                    done: start + transferred,
                    total: progress_total,
                    speed: 0,
                    connections: workers as i32,
                    state: TransferState::Failed("Cancelled".into()),
                    cancel,
                });
                return;
            }

            let res = {
                let (lock, cvar) = &*shared;
                let mut state = lock.lock().unwrap();
                while !state.1.contains_key(&expected_idx) {
                    state = cvar.wait(state).unwrap();
                }
                let item = state.1.remove(&expected_idx).unwrap();
                cvar.notify_all();
                item
            };

            match res {
                Ok(buf) => {
                    let actual_len = buf.len() as i64;
                    let op = ticket.op_info(CF_OPERATION_TYPE_TRANSFER_DATA);
                    let mut params = CF_OPERATION_PARAMETERS {
                        ParamSize: (offset_of!(CF_OPERATION_PARAMETERS, Anonymous)
                            + size_of::<CF_OPERATION_PARAMETERS_0_0>())
                            as u32,
                        Anonymous: CF_OPERATION_PARAMETERS_0 {
                            TransferData: CF_OPERATION_PARAMETERS_0_0 {
                                Flags: CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
                                CompletionStatus: STATUS_SUCCESS,
                                Buffer: buf.as_ptr().cast(),
                                Offset: chunk_offset as i64,
                                Length: actual_len,
                            },
                        },
                    };
                    let hr = unsafe { CfExecute(&op, &mut params) };
                    if hr < 0 {
                        eprintln!(
                            "cfapi: TransferData failed for {file_id} at {chunk_offset}: 0x{:08X}",
                            hr as u32
                        );
                        let (lock, cvar) = &*shared;
                        lock.lock().unwrap().2 = true;
                        cvar.notify_all();
                        emit_progress(TransferEvent {
                            id: transfer_id,
                            file_id,
                            path: file_path,
                            name: file_name,
                            done: start + transferred,
                            total: progress_total,
                            speed: 0,
                            connections: workers as i32,
                            state: TransferState::Failed(format!("CFAPI 0x{:08X}", hr as u32)),
                            cancel,
                        });
                        return;
                    }
                    transferred += buf.len() as u64;
                    let progress_done = (start + transferred).min(progress_total);
                    let elapsed = started_at.elapsed().as_secs_f64();
                    let speed = if elapsed > 0.05 {
                        (transferred as f64 / elapsed) as u64
                    } else {
                        0
                    };
                    // Only report intermediate progress; calling CfReportProviderProgress
                    // *after* the final chunk's CfExecute completes leaves a stale 100%
                    // progress bar in Explorer instead of flipping to the green checkmark.
                    if progress_done < progress_total {
                        let _ = unsafe {
                            CfReportProviderProgress(
                                ticket.conn_key,
                                ticket.transfer_key,
                                progress_total as i64,
                                progress_done as i64,
                            )
                        };
                    }
                    emit_progress(TransferEvent {
                        id: transfer_id,
                        file_id: file_id.clone(),
                        path: file_path.clone(),
                        name: file_name.clone(),
                        done: progress_done,
                        total: progress_total,
                        speed,
                        connections: workers as i32,
                        state: TransferState::Running,
                        cancel: cancel.clone(),
                    });
                }
                Err(err) => {
                    let msg = format!("{err:#}");
                    eprintln!("cfapi: download_range({file_id}, {chunk_offset}) failed: {msg}");
                    let (lock, cvar) = &*shared;
                    lock.lock().unwrap().2 = true;
                    cvar.notify_all();
                    fail_transfer_data(&ticket, chunk_offset as i64, remaining as i64);
                    emit_progress(TransferEvent {
                        id: transfer_id,
                        file_id,
                        path: file_path,
                        name: file_name,
                        done: start + transferred,
                        total: progress_total,
                        speed: 0,
                        connections: workers as i32,
                        state: TransferState::Failed(msg),
                        cancel,
                    });
                    return;
                }
            }
        }

        let full_file = explicit
            || (progress_total > 0
                && start + transferred >= progress_total
                && (start == 0 || total_len > CHUNK_SIZE as u64));
        if full_file {
            notify_shell_item(&file_path);
        }
        emit_progress(TransferEvent {
            id: transfer_id,
            file_id,
            path: file_path,
            name: file_name,
            done: (start + transferred).min(progress_total),
            total: progress_total,
            speed: 0,
            connections: workers as i32,
            state: TransferState::Done { full_file },
            cancel,
        });
    }

    fn fail_transfer_data(ticket: &OpTicket, offset: i64, length: i64) {
        let op = ticket.op_info(CF_OPERATION_TYPE_TRANSFER_DATA);
        let mut params = CF_OPERATION_PARAMETERS {
            ParamSize: (offset_of!(CF_OPERATION_PARAMETERS, Anonymous)
                + size_of::<CF_OPERATION_PARAMETERS_0_0>()) as u32,
            Anonymous: CF_OPERATION_PARAMETERS_0 {
                TransferData: CF_OPERATION_PARAMETERS_0_0 {
                    Flags: CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
                    CompletionStatus: STATUS_UNSUCCESSFUL,
                    Buffer: ptr::null(),
                    Offset: offset,
                    Length: length,
                },
            },
        };
        let _ = unsafe { CfExecute(&op, &mut params) };
    }

    unsafe extern "system" fn on_notify_dehydrate(
        callback_info: *const CF_CALLBACK_INFO,
        _callback_params: *const CF_CALLBACK_PARAMETERS,
    ) {
        let info = unsafe { &*callback_info };
        let ticket = OpTicket::from_info(info);
        let op = ticket.op_info(CF_OPERATION_TYPE_ACK_DEHYDRATE);
        let mut params = CF_OPERATION_PARAMETERS {
            ParamSize: (offset_of!(CF_OPERATION_PARAMETERS, Anonymous)
                + size_of::<CF_OPERATION_PARAMETERS_0_5>()) as u32,
            Anonymous: CF_OPERATION_PARAMETERS_0 {
                AckDehydrate: CF_OPERATION_PARAMETERS_0_5 {
                    Flags: CF_OPERATION_ACK_DEHYDRATE_FLAG_NONE,
                    CompletionStatus: STATUS_SUCCESS,
                    FileIdentity: info.FileIdentity,
                    FileIdentityLength: info.FileIdentityLength,
                },
            },
        };
        let _ = unsafe { CfExecute(&op, &mut params) };
    }
}

#[cfg(windows)]
pub use win::{active_path, is_registered, run, start_background, stop_background, unregister};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_and_deduplicates_windows_names() {
        assert_eq!(sanitize_windows_name("a:b/c*d?.txt"), "a_b_c_d_.txt");
        assert_eq!(sanitize_windows_name("trailing. "), "trailing");
        assert_eq!(sanitize_windows_name(".."), "untitled");

        let mut seen = HashSet::new();
        assert_eq!(
            unique_windows_name("Doc.pdf", "1234567890", &mut seen),
            "Doc.pdf"
        );
        assert_eq!(
            unique_windows_name("doc.pdf", "abcdef9999", &mut seen),
            "doc (abcdef).pdf"
        );
    }

    #[test]
    fn converts_rfc3339_to_windows_filetime() {
        assert_eq!(
            rfc3339_to_filetime("1970-01-01T00:00:00Z"),
            116_444_736_000_000_000
        );
        assert_eq!(rfc3339_to_filetime("not-a-date"), 0);
    }
}
