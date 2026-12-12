//! Windows Cloud Files API (`cfapi`) mount backend for Google Drive.
//!
//! Registers a local NTFS directory with both the Windows Shell
//! (`StorageProviderSyncRootManager`) and the Cloud Filter driver (`cldapi`) so
//! File Explorer shows Drive files as 0-byte placeholders in the navigation
//! pane with native right-click "Always keep on this device" (offline pin) and
//! "Free up space" (dehydrate) menus, bidirectional local-to-cloud upload/edit/
//! rename/trash sync, background cloud-to-local Drive Changes polling, and
//! gdirect's IP-scanned direct Google Front End transport.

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

/// Controls whether background shell thumbnail/preview extractors (`dllhost.exe`,
/// `prevhost.exe`, Windows Search indexers) are allowed to hydrate cloud-only
/// placeholders. Takes effect immediately, even while mounted.
pub fn set_thumbnails(enabled: bool) {
    THUMBNAILS.store(enabled, Ordering::Relaxed);
}

pub fn thumbnails_enabled() -> bool {
    THUMBNAILS.load(Ordering::Relaxed)
}

/// Maximum number of pinned files hydrated concurrently.
pub const MAX_PARALLEL_FILES: usize = 5;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransferDirection {
    #[default]
    Download,
    Upload,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransferState {
    Queued,
    Running,
    /// Full file finished transferring (`true`), or a partial range probe finished (`false`).
    Done { full_file: bool },
    Failed(String),
}

#[derive(Clone)]
pub struct TransferEvent {
    pub id: u64,
    pub direction: TransferDirection,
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
/// progress updates for all Cloud Files downloads and uploads.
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

/// True for transient editor/shell scratch files that should not be uploaded to Drive.
pub fn should_ignore_sync_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "desktop.ini" | "thumbs.db" | "ehthumbs.db" | ".ds_store"
    ) || lower.starts_with("~$")
        || lower.starts_with(".~")
        || lower.starts_with(".gdirect")
        || lower.ends_with(".tmp")
        || lower.ends_with(".temp")
        || lower.ends_with(".part")
        || lower.ends_with(".aria2")
        || lower.ends_with(".crdownload")
        || lower.ends_with(".gdirect")
        || lower.ends_with(".swp")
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
        MAX_PARALLEL_FILES, TransferDirection, TransferEvent, TransferState, connections,
        emit_progress, next_transfer_id, rfc3339_to_filetime, sanitize_windows_name,
        set_thumbnails, should_ignore_sync_name, thumbnails_enabled, unique_windows_name,
    };
    use crate::api::{Api, Change, File, Query};
    use anyhow::{Context, Result, bail, ensure};
    use std::{
        collections::{BTreeMap, HashMap, HashSet, VecDeque},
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
                CF_CALLBACK_PARAMETERS, CF_CALLBACK_REGISTRATION,
                CF_CALLBACK_TYPE_CANCEL_FETCH_DATA, CF_CALLBACK_TYPE_FETCH_DATA,
                CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS, CF_CALLBACK_TYPE_NONE,
                CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE, CF_CONNECT_FLAG_BLOCK_SELF_IMPLICIT_HYDRATION,
                CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH, CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO,
                CF_CONNECTION_KEY, CF_CONVERT_FLAG_MARK_IN_SYNC, CF_CREATE_FLAG_NONE,
                CF_DEHYDRATE_FLAG_NONE, CF_FS_METADATA, CF_HYDRATE_FLAG_NONE,
                CF_IN_SYNC_STATE_IN_SYNC, CF_IN_SYNC_STATE_NOT_IN_SYNC,
                CF_OPEN_FILE_FLAG_WRITE_ACCESS, CF_OPERATION_ACK_DEHYDRATE_FLAG_NONE,
                CF_OPERATION_INFO, CF_OPERATION_PARAMETERS, CF_OPERATION_PARAMETERS_0,
                CF_OPERATION_PARAMETERS_0_0, CF_OPERATION_PARAMETERS_0_4,
                CF_OPERATION_PARAMETERS_0_5, CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
                CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION,
                CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_NONE, CF_OPERATION_TYPE_ACK_DEHYDRATE,
                CF_OPERATION_TYPE_TRANSFER_DATA, CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS,
                CF_PIN_STATE_PINNED, CF_PIN_STATE_UNSPECIFIED,
                CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC, CF_PLACEHOLDER_CREATE_INFO,
                CF_PLACEHOLDER_INFO_STANDARD, CF_PLACEHOLDER_STANDARD_INFO,
                CF_PLACEHOLDER_STATE_INVALID, CF_PLACEHOLDER_STATE_PARTIAL,
                CF_PLACEHOLDER_STATE_PLACEHOLDER, CF_PROVIDER_STATUS_DISCONNECTED,
                CF_PROVIDER_STATUS_IDLE, CF_SET_IN_SYNC_FLAG_NONE, CF_SET_PIN_FLAG_NONE,
                CF_UPDATE_FLAG_DEHYDRATE, CF_UPDATE_FLAG_MARK_IN_SYNC, CfCloseHandle,
                CfConnectSyncRoot, CfConvertToPlaceholder, CfCreatePlaceholders,
                CfDehydratePlaceholder, CfDisconnectSyncRoot, CfExecute, CfGetPlaceholderInfo,
                CfGetPlaceholderStateFromAttributeTag, CfGetWin32HandleFromProtectedHandle,
                CfHydratePlaceholder, CfOpenFileWithOplock, CfReferenceProtectedHandle,
                CfReleaseProtectedHandle, CfReportProviderProgress, CfSetInSyncState,
                CfSetPinState, CfUnregisterSyncRoot, CfUpdatePlaceholder,
                CfUpdateSyncProviderStatus,
            },
            FileSystem::{
                CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
                FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME,
                FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_PINNED,
                FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
                FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TAG_INFO, FILE_ATTRIBUTE_TEMPORARY,
                FILE_ATTRIBUTE_UNPINNED, FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS,
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_ATTRIBUTES,
                FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
                FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_INFORMATION,
                FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE, FILE_SHARE_READ,
                FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FileAttributeTagInfo,
                GetFileInformationByHandleEx, OPEN_EXISTING, ReadDirectoryChangesW, WRITE_DAC,
            },
        },
        System::{
            Console::SetConsoleCtrlHandler, CorrelationVector::CORRELATION_VECTOR, IO::CancelIoEx,
        },
        UI::Shell::SHChangeNotify,
    };

    const CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MiB (4096-byte aligned for cfapi)
    const MAX_RAM_CHUNKS: usize = 64; // 256 MiB in-RAM prefetch buffer per file
    const COALESCE_CHUNKS: usize = 8; // 32 MiB sequential coalesced write block
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SHCNE_UPDATEDIR_I32: i32 = 0x0000_1000;
    const SHCNE_UPDATEITEM_I32: i32 = 0x0000_2000;
    const SHCNE_ASSOCCHANGED_I32: i32 = 0x0800_0000;
    const SHCNF_PATHW_U32: u32 = 0x0005;
    const STATUS_SUCCESS: NTSTATUS = 0;
    const STATUS_UNSUCCESSFUL: NTSTATUS = -1073741823; // 0xC0000001

    /// Debounce delays for local filesystem operations before syncing to Drive.
    const LOCAL_UPSERT_DEBOUNCE: Duration = Duration::from_millis(1200);
    const LOCAL_RENAME_DEBOUNCE: Duration = Duration::from_millis(350);
    const LOCAL_DELETE_DEBOUNCE: Duration = Duration::from_millis(1600);
    /// Background polling cadence for Google Drive `changes.list`.
    const REMOTE_POLL_INTERVAL: Duration = Duration::from_secs(6);
    /// Duration to suppress local watcher events triggered by our own CFAPI mutations.
    const SUPPRESS_WINDOW: Duration = Duration::from_secs(3);

    static STOP: AtomicBool = AtomicBool::new(false);

    struct SyncContext {
        api: Api,
        sync: Arc<SyncEngine>,
    }

    #[derive(Clone, Debug)]
    struct TrackedEntry {
        id: String,
        path: PathBuf,
        is_dir: bool,
        size: u64,
        local_mtime: u64,
        remote_mtime: i64,
        md5: Option<String>,
    }

    struct SyncIndex {
        root_drive_id: Option<String>,
        by_id: HashMap<String, TrackedEntry>,
        by_key: HashMap<String, String>,
        populated_dirs: HashSet<String>,
        suppressed: HashMap<String, Instant>,
        suppressed_trees: HashMap<String, Instant>,
    }

    impl SyncIndex {
        fn new() -> Self {
            Self {
                root_drive_id: None,
                by_id: HashMap::new(),
                by_key: HashMap::new(),
                populated_dirs: HashSet::new(),
                suppressed: HashMap::new(),
                suppressed_trees: HashMap::new(),
            }
        }

        fn suppress(&mut self, path: &Path, duration: Duration) {
            self.suppressed
                .insert(norm_key(path), Instant::now() + duration);
        }

        fn suppress_tree(&mut self, path: &Path, duration: Duration) {
            self.suppressed_trees
                .insert(norm_key(path), Instant::now() + duration);
        }

        fn is_suppressed(&mut self, path: &Path) -> bool {
            let now = Instant::now();
            self.suppressed.retain(|_, until| *until > now);
            self.suppressed_trees.retain(|_, until| *until > now);
            let key = norm_key(path);
            if self.suppressed.contains_key(&key) || self.suppressed_trees.contains_key(&key) {
                return true;
            }
            let mut cur = path.parent();
            while let Some(p) = cur {
                if self.suppressed_trees.contains_key(&norm_key(p)) {
                    return true;
                }
                cur = p.parent();
            }
            false
        }

        fn record(&mut self, entry: TrackedEntry) {
            let key = norm_key(&entry.path);
            if let Some(prev) = self.by_id.insert(entry.id.clone(), entry.clone()) {
                let prev_key = norm_key(&prev.path);
                if prev_key != key {
                    self.by_key.remove(&prev_key);
                }
            }
            self.by_key.insert(key, entry.id);
        }

        fn remove_by_id(&mut self, id: &str) -> Option<TrackedEntry> {
            let entry = self.by_id.remove(id)?;
            let key = norm_key(&entry.path);
            self.by_key.remove(&key);
            if entry.is_dir {
                self.populated_dirs.remove(&key);
                let prefix = format!("{key}\\");
                let child_ids: Vec<String> = self
                    .by_key
                    .iter()
                    .filter(|(k, _)| k.starts_with(&prefix))
                    .map(|(_, cid)| cid.clone())
                    .collect();
                for cid in child_ids {
                    if let Some(c) = self.by_id.remove(&cid) {
                        let ck = norm_key(&c.path);
                        self.by_key.remove(&ck);
                        self.populated_dirs.remove(&ck);
                    }
                }
            }
            Some(entry)
        }

        fn relocate_entry(&mut self, id: &str, new_path: PathBuf) {
            let Some(mut entry) = self.by_id.remove(id) else {
                return;
            };
            let old_path = entry.path.clone();
            let old_key = norm_key(&old_path);
            let new_key = norm_key(&new_path);
            self.by_key.remove(&old_key);
            let was_populated = self.populated_dirs.remove(&old_key);
            entry.path = new_path.clone();
            self.by_key.insert(new_key.clone(), id.to_owned());
            if was_populated {
                self.populated_dirs.insert(new_key);
            }
            let is_dir = entry.is_dir;
            self.by_id.insert(id.to_owned(), entry);

            if is_dir {
                let prefix = format!("{old_key}\\");
                let descendants: Vec<String> = self
                    .by_key
                    .iter()
                    .filter(|(k, _)| k.starts_with(&prefix))
                    .map(|(_, cid)| cid.clone())
                    .collect();
                for cid in descendants {
                    if let Some(mut child) = self.by_id.remove(&cid) {
                        let ck = norm_key(&child.path);
                        self.by_key.remove(&ck);
                        let child_pop = self.populated_dirs.remove(&ck);
                        if let Ok(rel) = child.path.strip_prefix(&old_path) {
                            child.path = new_path.join(rel);
                        }
                        let nk = norm_key(&child.path);
                        if child_pop {
                            self.populated_dirs.insert(nk.clone());
                        }
                        self.by_key.insert(nk, cid.clone());
                        self.by_id.insert(cid, child);
                    }
                }
            }
        }
    }

    #[derive(Default)]
    struct LocalQueueState {
        upserts: HashMap<String, (PathBuf, Instant)>,
        renames: VecDeque<(PathBuf, PathBuf, Instant)>,
        deletes: HashMap<String, (PathBuf, String, Instant)>,
        stopped: bool,
    }

    struct SyncEngine {
        api: Api,
        root_path: PathBuf,
        root_key: String,
        index: Mutex<SyncIndex>,
        local_q: (Mutex<LocalQueueState>, Condvar),
        /// Serializes folder creation / local uploads with remote delta application.
        op_lock: Mutex<()>,
        remote_wake: (Mutex<u64>, Condvar),
    }

    impl SyncEngine {
        fn new(api: Api, root_path: PathBuf) -> Arc<Self> {
            let root_key = norm_key(&root_path);
            Arc::new(Self {
                api,
                root_path,
                root_key,
                index: Mutex::new(SyncIndex::new()),
                local_q: (Mutex::new(LocalQueueState::default()), Condvar::new()),
                op_lock: Mutex::new(()),
                remote_wake: (Mutex::new(0), Condvar::new()),
            })
        }

        fn suppress(&self, path: &Path) {
            self.index.lock().unwrap().suppress(path, SUPPRESS_WINDOW);
        }

        fn suppress_tree(&self, path: &Path) {
            self.index
                .lock()
                .unwrap()
                .suppress_tree(path, SUPPRESS_WINDOW);
        }

        fn is_suppressed(&self, path: &Path) -> bool {
            self.index.lock().unwrap().is_suppressed(path)
        }

        fn mark_dir_populated(&self, folder_id: &str, dir_path: &Path) {
            let mut idx = self.index.lock().unwrap();
            let key = norm_key(dir_path);
            idx.populated_dirs.insert(key.clone());
            if key != self.root_key && !folder_id.is_empty() && folder_id != "root" {
                let (size, local_mtime) = disk_size_mtime(dir_path);
                let remote_mtime = idx
                    .by_id
                    .get(folder_id)
                    .map(|e| e.remote_mtime)
                    .unwrap_or(0);
                idx.record(TrackedEntry {
                    id: folder_id.to_owned(),
                    path: dir_path.to_path_buf(),
                    is_dir: true,
                    size,
                    local_mtime,
                    remote_mtime,
                    md5: None,
                });
            }
        }

        fn record_file_from_drive(&self, file: &File, local_path: PathBuf) {
            let is_dir = file.folder();
            let (disk_size, local_mtime) = disk_size_mtime(&local_path);
            let size = if is_dir {
                0
            } else {
                file.size
                    .as_deref()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(disk_size)
            };
            let remote_mtime = file
                .modified_time
                .as_deref()
                .map(rfc3339_to_filetime)
                .unwrap_or(0);
            self.index.lock().unwrap().record(TrackedEntry {
                id: file.id.clone(),
                path: local_path,
                is_dir,
                size,
                local_mtime,
                remote_mtime,
                md5: file.md5_checksum.clone(),
            });
        }

        fn refresh_local_mtime(&self, path: &Path) {
            let (size, local_mtime) = disk_size_mtime(path);
            let key = norm_key(path);
            let mut idx = self.index.lock().unwrap();
            if let Some(id) = idx.by_key.get(&key).cloned()
                && let Some(entry) = idx.by_id.get_mut(&id)
            {
                entry.size = size;
                entry.local_mtime = local_mtime;
            }
        }

        fn is_root_id(&self, id: &str) -> bool {
            if id == "root" {
                return true;
            }
            self.index
                .lock()
                .unwrap()
                .root_drive_id
                .as_deref()
                .is_some_and(|r| r == id)
        }

        fn populated_dir_for_drive_id(&self, parent_id: &str) -> Option<PathBuf> {
            let idx = self.index.lock().unwrap();
            let dir_path = if parent_id == "root"
                || idx.root_drive_id.as_deref() == Some(parent_id)
            {
                self.root_path.clone()
            } else {
                let entry = idx.by_id.get(parent_id)?;
                if !entry.is_dir {
                    return None;
                }
                entry.path.clone()
            };
            let key = norm_key(&dir_path);
            if idx.populated_dirs.contains(&key) || is_dir_populated(&dir_path) {
                Some(dir_path)
            } else {
                None
            }
        }

        fn drive_id_for_dir(&self, dir_path: &Path) -> Option<String> {
            let key = norm_key(dir_path);
            if key == self.root_key {
                return Some(
                    self.index
                        .lock()
                        .unwrap()
                        .root_drive_id
                        .clone()
                        .unwrap_or_else(|| "root".into()),
                );
            }
            if let Some(pm) = placeholder_info(dir_path) {
                return Some(pm.file_id);
            }
            self.index.lock().unwrap().by_key.get(&key).cloned()
        }

        fn enqueue_upsert(&self, path: PathBuf) {
            if self.should_skip_local_path(&path) {
                return;
            }
            let key = norm_key(&path);
            if key == self.root_key {
                return;
            }
            let (lock, cvar) = &self.local_q;
            let mut q = lock.lock().unwrap();
            if q.stopped {
                return;
            }
            q.upserts.insert(key, (path, Instant::now() + LOCAL_UPSERT_DEBOUNCE));
            cvar.notify_one();
        }

        fn enqueue_rename(&self, old_path: PathBuf, new_path: PathBuf) {
            let old_ignored = has_ignored_component(&old_path, &self.root_path);
            let new_ignored = has_ignored_component(&new_path, &self.root_path);
            match (old_ignored, new_ignored) {
                (true, true) => {}
                (true, false) => {
                    // Atomic editor save (`foo.tmp` -> `foo.txt`): handle as upsert on `new_path`.
                    self.enqueue_upsert(new_path);
                }
                (false, true) => {
                    // Renamed to a scratch/backup name: schedule old path for deletion if not replaced.
                    self.enqueue_delete(old_path);
                }
                (false, false) => {
                    let old_key = norm_key(&old_path);
                    let (lock, cvar) = &self.local_q;
                    let mut q = lock.lock().unwrap();
                    if q.stopped {
                        return;
                    }
                    q.deletes.remove(&old_key);
                    q.upserts.remove(&old_key);
                    q.renames.push_back((
                        old_path,
                        new_path,
                        Instant::now() + LOCAL_RENAME_DEBOUNCE,
                    ));
                    cvar.notify_one();
                }
            }
        }

        fn enqueue_delete(&self, path: PathBuf) {
            if has_ignored_component(&path, &self.root_path) {
                return;
            }
            let key = norm_key(&path);
            if key == self.root_key {
                return;
            }
            let tracked_id = self.index.lock().unwrap().by_key.get(&key).cloned();
            let (lock, cvar) = &self.local_q;
            let mut q = lock.lock().unwrap();
            if q.stopped {
                return;
            }
            q.upserts.remove(&key);
            if let Some(id) = tracked_id {
                q.deletes
                    .insert(key, (path, id, Instant::now() + LOCAL_DELETE_DEBOUNCE));
                cvar.notify_one();
            }
        }

        fn should_skip_local_path(&self, path: &Path) -> bool {
            has_ignored_component(path, &self.root_path)
                || self.is_suppressed(path)
                || is_transfer_running(path)
        }

        fn shutdown(&self) {
            {
                let (lock, cvar) = &self.local_q;
                let mut q = lock.lock().unwrap();
                q.stopped = true;
                q.upserts.clear();
                q.renames.clear();
                q.deletes.clear();
                cvar.notify_all();
            }
            {
                let (lock, cvar) = &self.remote_wake;
                *lock.lock().unwrap() += 1;
                cvar.notify_all();
            }
        }
    }

    fn has_ignored_component(path: &Path, root: &Path) -> bool {
        let rel = path.strip_prefix(root).unwrap_or(path);
        rel.components().any(|c| {
            c.as_os_str()
                .to_str()
                .is_none_or(should_ignore_sync_name)
        })
    }

    fn disk_size_mtime(path: &Path) -> (u64, u64) {
        fs::symlink_metadata(path)
            .map(|m| (m.file_size(), m.last_write_time()))
            .unwrap_or((0, 0))
    }

    struct PlaceholderMeta {
        file_id: String,
        in_sync: bool,
        on_disk_size: i64,
    }

    fn placeholder_info(path: &Path) -> Option<PlaceholderMeta> {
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
            return None;
        }
        let mut buf = vec![0u64; 520]; // > 4096 bytes, 8-byte aligned
        let mut returned: u32 = 0;
        let hr = unsafe {
            CfGetPlaceholderInfo(
                h,
                CF_PLACEHOLDER_INFO_STANDARD,
                buf.as_mut_ptr().cast(),
                (buf.len() * size_of::<u64>()) as u32,
                &mut returned,
            )
        };
        unsafe {
            let _ = CloseHandle(h);
        }
        if hr < 0 || (returned as usize) < offset_of!(CF_PLACEHOLDER_STANDARD_INFO, FileIdentity) {
            return None;
        }
        let info = unsafe { &*(buf.as_ptr().cast::<CF_PLACEHOLDER_STANDARD_INFO>()) };
        let id_len = info.FileIdentityLength as usize;
        let id_off = offset_of!(CF_PLACEHOLDER_STANDARD_INFO, FileIdentity);
        let max_bytes = buf.len() * size_of::<u64>();
        if id_len == 0 || id_off + id_len > max_bytes {
            return None;
        }
        let raw_bytes =
            unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>().add(id_off), id_len) };
        let file_id = String::from_utf8(raw_bytes.to_vec()).ok()?;
        if file_id.is_empty() {
            return None;
        }
        Some(PlaceholderMeta {
            file_id,
            in_sync: info.InSyncState == CF_IN_SYNC_STATE_IN_SYNC,
            on_disk_size: info.OnDiskDataSize,
        })
    }

    fn convert_to_placeholder(path: &Path, file_id: &str, is_dir: bool) -> Result<()> {
        let path_w = to_wide(path.as_os_str());
        let flags = if is_dir {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            0
        };
        let mut h = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | FILE_WRITE_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        if (h == INVALID_HANDLE_VALUE || h.is_null()) && is_dir {
            h = unsafe {
                CreateFileW(
                    path_w.as_ptr(),
                    FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | WRITE_DAC,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    ptr::null(),
                    OPEN_EXISTING,
                    flags,
                    ptr::null_mut(),
                )
            };
        }
        ensure!(
            h != INVALID_HANDLE_VALUE && !h.is_null(),
            "cannot open {} to convert placeholder",
            path.display()
        );
        let hr = unsafe {
            CfConvertToPlaceholder(
                h,
                file_id.as_ptr().cast(),
                file_id.len() as u32,
                CF_CONVERT_FLAG_MARK_IN_SYNC,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if hr < 0 {
            // Already a placeholder (e.g. replaced in-place): update identity and mark in sync.
            let hr_up = unsafe {
                CfUpdatePlaceholder(
                    h,
                    ptr::null(),
                    file_id.as_ptr().cast(),
                    file_id.len() as u32,
                    ptr::null(),
                    0,
                    CF_UPDATE_FLAG_MARK_IN_SYNC,
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if hr_up < 0 {
                unsafe {
                    let _ = CloseHandle(h);
                }
                check_hr(hr, "CfConvertToPlaceholder")?;
            }
        }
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
        Ok(())
    }

    fn mark_placeholder_in_sync(path: &Path, is_dir: bool) {
        let path_w = to_wide(path.as_os_str());
        let flags = FILE_FLAG_OPEN_REPARSE_POINT
            | if is_dir {
                FILE_FLAG_BACKUP_SEMANTICS
            } else {
                0
            };
        let h = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                flags,
                ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE && !h.is_null() {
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
        }
    }

    fn update_placeholder_from_remote(
        path: &Path,
        file_id: &str,
        size: u64,
        ctime: i64,
        mtime: i64,
        dehydrate: bool,
    ) -> Result<()> {
        let fs_meta = CF_FS_METADATA {
            BasicInfo: FILE_BASIC_INFO {
                CreationTime: ctime,
                LastAccessTime: mtime,
                LastWriteTime: mtime,
                ChangeTime: mtime,
                FileAttributes: FILE_ATTRIBUTE_NORMAL,
            },
            FileSize: size as i64,
        };
        let update_flags = if dehydrate {
            CF_UPDATE_FLAG_MARK_IN_SYNC | CF_UPDATE_FLAG_DEHYDRATE
        } else {
            CF_UPDATE_FLAG_MARK_IN_SYNC
        };
        let path_w = to_wide(path.as_os_str());
        let mut protected: HANDLE = ptr::null_mut();
        let hr_open = unsafe {
            CfOpenFileWithOplock(
                path_w.as_ptr(),
                CF_OPEN_FILE_FLAG_WRITE_ACCESS,
                &mut protected,
            )
        };
        if hr_open >= 0 && !protected.is_null() {
            let referenced = unsafe { CfReferenceProtectedHandle(protected) };
            let win_h = unsafe { CfGetWin32HandleFromProtectedHandle(protected) };
            let hr = unsafe {
                CfUpdatePlaceholder(
                    win_h,
                    &fs_meta,
                    file_id.as_ptr().cast(),
                    file_id.len() as u32,
                    ptr::null(),
                    0,
                    update_flags,
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if referenced {
                unsafe {
                    CfReleaseProtectedHandle(protected);
                }
            }
            unsafe {
                CfCloseHandle(protected);
            }
            if hr >= 0 {
                return Ok(());
            }
        }

        // Fallback via direct reparse handle if oplock open was unavailable.
        let h = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | FILE_WRITE_DATA,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        ensure!(
            h != INVALID_HANDLE_VALUE && !h.is_null(),
            "cannot open {} for remote placeholder update",
            path.display()
        );
        let hr = unsafe {
            CfUpdatePlaceholder(
                h,
                &fs_meta,
                file_id.as_ptr().cast(),
                file_id.len() as u32,
                ptr::null(),
                0,
                update_flags,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        unsafe {
            let _ = CloseHandle(h);
        }
        check_hr(hr, "CfUpdatePlaceholder")
    }

    fn create_remote_placeholder(parent_dir: &Path, file: &File, local_name: &str) -> Result<PathBuf> {
        let is_dir = file.folder();
        let size = if is_dir {
            0
        } else {
            file.size
                .as_deref()
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0)
        };
        let mtime = file
            .modified_time
            .as_deref()
            .map(rfc3339_to_filetime)
            .unwrap_or(0);
        let ctime = file
            .created_time
            .as_deref()
            .map(rfc3339_to_filetime)
            .unwrap_or(mtime);
        let name_w = to_wide(OsStr::new(local_name));
        let parent_w = to_wide(parent_dir.as_os_str());
        let id_bytes = file.id.as_bytes();
        let mut info = CF_PLACEHOLDER_CREATE_INFO {
            RelativeFileName: name_w.as_ptr(),
            FsMetadata: CF_FS_METADATA {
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
            },
            FileIdentity: id_bytes.as_ptr().cast(),
            FileIdentityLength: id_bytes.len() as u32,
            Flags: CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC,
            Result: 0,
            CreateUsn: 0,
        };
        let mut processed: u32 = 0;
        let hr = unsafe {
            CfCreatePlaceholders(
                parent_w.as_ptr(),
                &mut info,
                1,
                CF_CREATE_FLAG_NONE,
                &mut processed,
            )
        };
        check_hr(hr, "CfCreatePlaceholders")?;
        check_hr(info.Result, "CfCreatePlaceholders item")?;
        Ok(parent_dir.join(local_name))
    }

    /// True when no external writer currently holds a write handle to `path`.
    fn is_file_ready_for_read(path: &Path) -> bool {
        let path_w = to_wide(path.as_os_str());
        let h = unsafe {
            CreateFileW(
                path_w.as_ptr(),
                FILE_READ_DATA,
                FILE_SHARE_READ,
                ptr::null(),
                OPEN_EXISTING,
                0,
                ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return false;
        }
        unsafe {
            let _ = CloseHandle(h);
        }
        true
    }

    fn pick_unique_disk_name(
        parent_dir: &Path,
        raw_name: &str,
        file_id: &str,
        self_path: Option<&Path>,
    ) -> String {
        let mut seen = HashSet::new();
        let self_key = self_path.map(norm_key);
        if let Ok(entries) = fs::read_dir(parent_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if self_key.as_deref() == Some(norm_key(&p).as_str()) {
                    continue;
                }
                if let Some(pm) = placeholder_info(&p)
                    && pm.file_id == file_id
                {
                    continue;
                }
                if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                    seen.insert(name.to_ascii_lowercase());
                }
            }
        }
        unique_windows_name(raw_name, file_id, &mut seen)
    }

    /// Recursively ensures `dir_path` (inside SyncRoot) exists on Google Drive,
    /// converting new local directories to in-sync CFAPI placeholders.
    fn ensure_folder_synced(sync: &Arc<SyncEngine>, dir_path: &Path) -> Result<String> {
        let key = norm_key(dir_path);
        if key == sync.root_key {
            return Ok(sync
                .index
                .lock()
                .unwrap()
                .root_drive_id
                .clone()
                .unwrap_or_else(|| "root".into()));
        }
        ensure!(
            key.starts_with(&format!("{}\\", sync.root_key)),
            "directory {} lies outside SyncRoot",
            dir_path.display()
        );
        if let Some(pm) = placeholder_info(dir_path) {
            sync.mark_dir_populated(&pm.file_id, dir_path);
            return Ok(pm.file_id);
        }
        if let Some(existing_id) = sync.index.lock().unwrap().by_key.get(&key).cloned() {
            return Ok(existing_id);
        }
        let parent_dir = dir_path
            .parent()
            .context("directory inside SyncRoot missing parent")?;
        let parent_id = ensure_folder_synced(sync, parent_dir)?;
        let folder_name = dir_path
            .file_name()
            .and_then(|n| n.to_str())
            .context("folder name must be valid UTF-8")?;
        let created = sync.api.create(&parent_id, folder_name, true)?;
        sync.suppress(dir_path);
        convert_to_placeholder(dir_path, &created.id, true)?;
        sync.mark_dir_populated(&created.id, dir_path);
        sync.record_file_from_drive(&created, dir_path.to_path_buf());
        notify_shell_item(dir_path);
        Ok(created.id)
    }

    enum LocalUploadMode {
        Create { parent_id: String, name: String },
        Update { file_id: String },
    }

    fn run_local_file_upload(
        sync: &Arc<SyncEngine>,
        path: &Path,
        total_size: u64,
        mode: LocalUploadMode,
    ) -> Result<File> {
        let transfer_id = next_transfer_id();
        let cancel = Arc::new(AtomicBool::new(false));
        let display_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let initial_file_id = match &mode {
            LocalUploadMode::Create { .. } => String::new(),
            LocalUploadMode::Update { file_id } => file_id.clone(),
        };
        let started_at = Instant::now();
        emit_progress(TransferEvent {
            id: transfer_id,
            direction: TransferDirection::Upload,
            file_id: initial_file_id.clone(),
            path: path.to_path_buf(),
            name: display_name.clone(),
            done: 0,
            total: total_size,
            speed: 0,
            connections: 1,
            state: TransferState::Running,
            cancel: cancel.clone(),
        });

        let api_cancellable = sync.api.cancellable(cancel.clone());
        let path_for_cb = path.to_path_buf();
        let name_for_cb = display_name.clone();
        let id_for_cb = initial_file_id.clone();
        let cancel_for_cb = cancel.clone();
        let mut on_progress = |done: u64, total: u64| {
            let elapsed = started_at.elapsed().as_secs_f64();
            let speed = if elapsed > 0.05 {
                (done as f64 / elapsed) as u64
            } else {
                0
            };
            emit_progress(TransferEvent {
                id: transfer_id,
                direction: TransferDirection::Upload,
                file_id: id_for_cb.clone(),
                path: path_for_cb.clone(),
                name: name_for_cb.clone(),
                done,
                total,
                speed,
                connections: 1,
                state: TransferState::Running,
                cancel: cancel_for_cb.clone(),
            });
        };

        let result = match mode {
            LocalUploadMode::Create { parent_id, name } => {
                api_cancellable.upload_with(path, &parent_id, Some(&name), &mut on_progress)
            }
            LocalUploadMode::Update { file_id } => {
                api_cancellable.update_file_with(&file_id, path, &mut on_progress)
            }
        };

        match result {
            Ok(uploaded) => {
                emit_progress(TransferEvent {
                    id: transfer_id,
                    direction: TransferDirection::Upload,
                    file_id: uploaded.id.clone(),
                    path: path.to_path_buf(),
                    name: display_name,
                    done: total_size,
                    total: total_size,
                    speed: 0,
                    connections: 1,
                    state: TransferState::Done { full_file: true },
                    cancel,
                });
                Ok(uploaded)
            }
            Err(err) => {
                let msg = if cancel.load(Ordering::Relaxed) {
                    "Cancelled".into()
                } else {
                    format!("{err:#}")
                };
                emit_progress(TransferEvent {
                    id: transfer_id,
                    direction: TransferDirection::Upload,
                    file_id: initial_file_id,
                    path: path.to_path_buf(),
                    name: display_name,
                    done: 0,
                    total: total_size,
                    speed: 0,
                    connections: 1,
                    state: TransferState::Failed(msg),
                    cancel,
                });
                Err(err)
            }
        }
    }

    fn process_local_upsert(
        sync: &Arc<SyncEngine>,
        path: PathBuf,
        replaced_id: Option<String>,
    ) -> Result<()> {
        if sync.should_skip_local_path(&path) {
            return Ok(());
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return Ok(());
        };
        let attrs = meta.file_attributes();
        if (attrs & (FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_TEMPORARY)) != 0 {
            return Ok(());
        }
        let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if is_dir {
            let _guard = sync.op_lock.lock().unwrap();
            let had_identity = placeholder_info(&path).is_some();
            let _ = ensure_folder_synced(sync, &path)?;
            if !had_identity {
                // A folder moved or pasted into SyncRoot may already contain child
                // files/subfolders that did not fire individual ADDED events.
                queue_untracked_children(sync, &path);
            }
            return Ok(());
        }

        // Dehydrated or partially hydrated cloud placeholders have no complete local edits to upload.
        if (attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0 {
            return Ok(());
        }
        if !is_file_ready_for_read(&path) {
            // Writer still holds the file open; re-debounce cleanly.
            sync.enqueue_upsert(path);
            return Ok(());
        }

        let _guard = sync.op_lock.lock().unwrap();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return Ok(());
        };
        let size = meta.file_size();
        let local_mtime = meta.last_write_time();

        if let Some(pm) = placeholder_info(&path) {
            let needs_update = {
                let idx = sync.index.lock().unwrap();
                match idx.by_id.get(&pm.file_id) {
                    Some(tracked) => {
                        !pm.in_sync || tracked.size != size || tracked.local_mtime != local_mtime
                    }
                    None => !pm.in_sync,
                }
            };
            if !needs_update {
                return Ok(());
            }
            let updated = run_local_file_upload(
                sync,
                &path,
                size,
                LocalUploadMode::Update {
                    file_id: pm.file_id.clone(),
                },
            )?;
            sync.suppress(&path);
            mark_placeholder_in_sync(&path, false);
            sync.record_file_from_drive(&updated, path.clone());
            notify_shell_item(&path);
            return Ok(());
        }

        // Atomic save replacement: a non-placeholder file replaced a tracked placeholder at the same path.
        if let Some(old_id) = replaced_id {
            let updated = run_local_file_upload(
                sync,
                &path,
                size,
                LocalUploadMode::Update { file_id: old_id },
            )?;
            sync.suppress(&path);
            convert_to_placeholder(&path, &updated.id, false)?;
            sync.record_file_from_drive(&updated, path.clone());
            notify_shell_item(&path);
            return Ok(());
        }

        // Brand-new local file created/copied inside SyncRoot.
        let parent_dir = path.parent().context("file missing parent directory")?;
        let parent_id = ensure_folder_synced(sync, parent_dir)?;
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .context("file name must be valid UTF-8")?
            .to_owned();
        let uploaded = run_local_file_upload(
            sync,
            &path,
            size,
            LocalUploadMode::Create { parent_id, name },
        )?;
        sync.suppress(&path);
        convert_to_placeholder(&path, &uploaded.id, false)?;
        sync.record_file_from_drive(&uploaded, path.clone());
        notify_shell_item(&path);
        Ok(())
    }

    fn queue_untracked_children(sync: &Arc<SyncEngine>, dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if has_ignored_component(&p, &sync.root_path) {
                continue;
            }
            if placeholder_info(&p).is_none() {
                sync.enqueue_upsert(p);
            }
        }
    }

    fn process_local_rename(
        sync: &Arc<SyncEngine>,
        old_path: PathBuf,
        new_path: PathBuf,
    ) -> Result<()> {
        if sync.is_suppressed(&old_path) || sync.is_suppressed(&new_path) {
            return Ok(());
        }
        if !new_path.exists() {
            return Ok(());
        }
        let _guard = sync.op_lock.lock().unwrap();
        let old_key = norm_key(&old_path);
        let file_id = placeholder_info(&new_path)
            .map(|p| p.file_id)
            .or_else(|| sync.index.lock().unwrap().by_key.get(&old_key).cloned());
        let Some(file_id) = file_id else {
            // Renamed before initial upload finished: upload under its new path.
            drop(_guard);
            sync.enqueue_upsert(new_path);
            return Ok(());
        };

        let old_parent = old_path.parent();
        let new_parent = new_path.parent();
        if old_parent.map(norm_key) != new_parent.map(norm_key)
            && let Some(np) = new_parent
        {
            let new_parent_id = ensure_folder_synced(sync, np)?;
            let _ = sync.api.move_to(&file_id, &new_parent_id)?;
        }

        let new_name = new_path
            .file_name()
            .and_then(|n| n.to_str())
            .context("renamed item must have a valid UTF-8 name")?;
        if old_path.file_name() != new_path.file_name() {
            let _ = sync.api.rename(&file_id, new_name)?;
        }

        let is_dir = fs::symlink_metadata(&new_path)
            .map(|m| (m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0)
            .unwrap_or(false);
        sync.suppress(&new_path);
        mark_placeholder_in_sync(&new_path, is_dir);
        sync.index.lock().unwrap().relocate_entry(&file_id, new_path.clone());
        sync.refresh_local_mtime(&new_path);
        notify_shell_item(&new_path);
        Ok(())
    }

    fn process_local_delete(sync: &Arc<SyncEngine>, path: PathBuf, file_id: String) -> Result<()> {
        if path.exists() || sync.is_suppressed(&path) {
            return Ok(());
        }
        let _guard = sync.op_lock.lock().unwrap();
        // Verify the item wasn't already relocated to a new path by a concurrent rename.
        let still_at_deleted_path = sync
            .index
            .lock()
            .unwrap()
            .by_id
            .get(&file_id)
            .is_none_or(|e| norm_key(&e.path) == norm_key(&path));
        if !still_at_deleted_path {
            return Ok(());
        }
        sync.index.lock().unwrap().remove_by_id(&file_id);
        let _ = sync.api.trash(&file_id)?;
        Ok(())
    }

    enum NextLocalTask {
        Stop,
        Wait(Duration),
        Rename(PathBuf, PathBuf),
        Upsert(PathBuf, Option<String>),
        Delete(PathBuf, String),
    }

    fn pop_next_local_task(q: &mut LocalQueueState) -> NextLocalTask {
        if q.stopped {
            return NextLocalTask::Stop;
        }
        let now = Instant::now();
        let mut earliest: Option<Instant> = None;

        if let Some((_, _, due)) = q.renames.front() {
            if *due <= now {
                let (old_p, new_p, _) = q.renames.pop_front().unwrap();
                return NextLocalTask::Rename(old_p, new_p);
            }
            earliest = Some(*due);
        }

        let ready_upsert = q
            .upserts
            .iter()
            .find(|(_, (_, due))| *due <= now)
            .map(|(k, _)| k.clone());
        if let Some(key) = ready_upsert {
            let (path, _) = q.upserts.remove(&key).unwrap();
            let replaced = q.deletes.remove(&key).map(|(_, id, _)| id);
            return NextLocalTask::Upsert(path, replaced);
        }
        for (_, due) in q.upserts.values() {
            earliest = Some(earliest.map_or(*due, |e| e.min(*due)));
        }

        let ready_delete = q
            .deletes
            .iter()
            .find(|(_, (_, _, due))| *due <= now)
            .map(|(k, _)| k.clone());
        if let Some(key) = ready_delete {
            let (path, id, _) = q.deletes.remove(&key).unwrap();
            return NextLocalTask::Delete(path, id);
        }
        for (_, _, due) in q.deletes.values() {
            earliest = Some(earliest.map_or(*due, |e| e.min(*due)));
        }

        match earliest {
            Some(due) => NextLocalTask::Wait(due.saturating_duration_since(now)),
            None => NextLocalTask::Wait(Duration::from_secs(3600)),
        }
    }

    fn local_sync_worker_loop(sync: Arc<SyncEngine>, stop: Arc<AtomicBool>) {
        loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            let task = {
                let (lock, cvar) = &sync.local_q;
                let mut q = lock.lock().unwrap();
                loop {
                    match pop_next_local_task(&mut q) {
                        NextLocalTask::Stop => return,
                        NextLocalTask::Wait(dur) => {
                            if stop.load(Ordering::Relaxed) {
                                return;
                            }
                            let (next_q, _) = cvar
                                .wait_timeout(q, dur.min(Duration::from_millis(500)))
                                .unwrap();
                            q = next_q;
                        }
                        ready => break ready,
                    }
                }
            };

            match task {
                NextLocalTask::Rename(old_p, new_p) => {
                    if let Err(e) = process_local_rename(&sync, old_p, new_p) {
                        eprintln!("cfapi: local rename sync failed: {e:#}");
                    }
                }
                NextLocalTask::Upsert(path, replaced_id) => {
                    if let Err(e) = process_local_upsert(&sync, path, replaced_id) {
                        eprintln!("cfapi: local upload sync failed: {e:#}");
                    }
                }
                NextLocalTask::Delete(path, file_id) => {
                    if let Err(e) = process_local_delete(&sync, path, file_id) {
                        eprintln!("cfapi: local trash sync failed: {e:#}");
                    }
                }
                NextLocalTask::Stop | NextLocalTask::Wait(_) => {}
            }
        }
    }

    #[allow(clippy::permissions_set_readonly_false)]
    fn remove_local_entry_quietly(sync: &Arc<SyncEngine>, pool: &Arc<PinPool>, path: &Path, is_dir: bool) {
        pool.cancel(path, is_dir);
        if is_dir {
            sync.suppress_tree(path);
            let _ = fs::remove_dir_all(path);
        } else {
            sync.suppress(path);
            if let Ok(meta) = fs::symlink_metadata(path)
                && (meta.file_attributes() & FILE_ATTRIBUTE_READONLY) != 0
            {
                let mut perms = meta.permissions();
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
            let _ = fs::remove_file(path);
        }
        notify_shell_item(path);
    }

    fn apply_remote_changes(sync: &Arc<SyncEngine>, pool: &Arc<PinPool>, changes: Vec<Change>) {
        if changes.is_empty() {
            return;
        }
        let _guard = sync.op_lock.lock().unwrap();
        for change in changes {
            let removed = change.removed || change.file.as_ref().is_some_and(|f| f.trashed);
            if removed {
                let entry = sync.index.lock().unwrap().remove_by_id(&change.file_id);
                if let Some(entry) = entry {
                    remove_local_entry_quietly(sync, pool, &entry.path, entry.is_dir);
                }
                continue;
            }

            let Some(file) = change.file else {
                continue;
            };
            let is_dir = file.folder();
            if !is_dir && file.workspace() {
                continue;
            }

            let parent_id = file.parents.first().map(String::as_str);
            let target_parent_dir =
                parent_id.and_then(|pid| sync.populated_dir_for_drive_id(pid));
            let existing = sync.index.lock().unwrap().by_id.get(&file.id).cloned();

            match (existing, target_parent_dir) {
                (Some(old_entry), None) => {
                    // Moved into a remote folder that is not populated locally: remove from old folder.
                    let old_parent_matches = old_entry
                        .path
                        .parent()
                        .and_then(|p| sync.drive_id_for_dir(p))
                        .zip(parent_id)
                        .is_some_and(|(lp, rp)| {
                            lp == rp || (sync.is_root_id(&lp) && sync.is_root_id(rp))
                        });
                    if !old_parent_matches {
                        sync.index.lock().unwrap().remove_by_id(&file.id);
                        remove_local_entry_quietly(sync, pool, &old_entry.path, old_entry.is_dir);
                    }
                }
                (Some(old_entry), Some(target_dir)) => {
                    let mut current_path = old_entry.path.clone();
                    let same_dir = current_path
                        .parent()
                        .is_some_and(|p| norm_key(p) == norm_key(&target_dir));
                    let clean_name = sanitize_windows_name(&file.name);
                    let same_exact_name = current_path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n == clean_name);

                    if !(same_dir && same_exact_name) {
                        let local_name = pick_unique_disk_name(
                            &target_dir,
                            &file.name,
                            &file.id,
                            Some(&current_path),
                        );
                        let dest_path = target_dir.join(&local_name);
                        if dest_path != current_path && current_path.exists() {
                            sync.suppress(&current_path);
                            sync.suppress(&dest_path);
                            if fs::rename(&current_path, &dest_path).is_ok() {
                                sync.index
                                    .lock()
                                    .unwrap()
                                    .relocate_entry(&file.id, dest_path.clone());
                                notify_shell_item(&current_path);
                                notify_shell_item(&dest_path);
                                current_path = dest_path;
                            }
                        }
                    }

                    if !is_dir && current_path.exists() {
                        let remote_size = file
                            .size
                            .as_deref()
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(0);
                        let remote_mtime = file
                            .modified_time
                            .as_deref()
                            .map(rfc3339_to_filetime)
                            .unwrap_or(0);
                        let remote_ctime = file
                            .created_time
                            .as_deref()
                            .map(rfc3339_to_filetime)
                            .unwrap_or(remote_mtime);

                        // Skip dehydrating when content MD5 & size already match our synced file.
                        let same_content = old_entry.size == remote_size
                            && match (&old_entry.md5, &file.md5_checksum) {
                                (Some(a), Some(b)) => a == b,
                                _ => old_entry.remote_mtime == remote_mtime,
                            };
                        if same_content {
                            sync.record_file_from_drive(&file, current_path);
                            continue;
                        }

                        // Do not overwrite an unsynced local modification still waiting to upload.
                        if let Ok(meta) = fs::symlink_metadata(&current_path) {
                            let attrs = meta.file_attributes();
                            let pm = placeholder_info(&current_path);
                            if (attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) == 0
                                && pm.as_ref().is_some_and(|p| !p.in_sync)
                            {
                                continue;
                            }
                            let dehydrate = pm.as_ref().is_some_and(|p| p.on_disk_size > 0);
                            pool.cancel(&current_path, false);
                            sync.suppress(&current_path);
                            if update_placeholder_from_remote(
                                &current_path,
                                &file.id,
                                remote_size,
                                remote_ctime,
                                remote_mtime,
                                dehydrate,
                            )
                            .is_ok()
                            {
                                sync.record_file_from_drive(&file, current_path.clone());
                                notify_shell_item(&current_path);
                                if (attrs & FILE_ATTRIBUTE_PINNED) != 0 && remote_size > 0 {
                                    pool.enqueue(current_path, remote_size);
                                }
                            }
                        }
                    } else if is_dir {
                        sync.record_file_from_drive(&file, current_path);
                    }
                }
                (None, Some(target_dir)) => {
                    // Brand-new remote item inside a locally populated folder.
                    let local_name = pick_unique_disk_name(&target_dir, &file.name, &file.id, None);
                    let target_path = target_dir.join(&local_name);
                    if target_path.exists()
                        && let Some(pm) = placeholder_info(&target_path)
                        && pm.file_id == file.id
                    {
                        sync.record_file_from_drive(&file, target_path);
                        continue;
                    }
                    sync.suppress(&target_path);
                    if let Ok(created_path) =
                        create_remote_placeholder(&target_dir, &file, &local_name)
                    {
                        sync.record_file_from_drive(&file, created_path.clone());
                        notify_shell_item(&created_path);
                    }
                }
                (None, None) => {}
            }
        }
    }

    fn remote_changes_loop(sync: Arc<SyncEngine>, stop: Arc<AtomicBool>, pool: Arc<PinPool>) {
        if let Ok(root_meta) = sync.api.metadata("root") {
            sync.index.lock().unwrap().root_drive_id = Some(root_meta.id);
        }
        let mut page_token = loop {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            match sync.api.changes_start_token() {
                Ok(tok) => break tok,
                Err(_) => std::thread::sleep(Duration::from_secs(3)),
            }
        };

        let mut seen_wake = *sync.remote_wake.0.lock().unwrap();
        while !stop.load(Ordering::Relaxed) {
            {
                let (lock, cvar) = &sync.remote_wake;
                let guard = lock.lock().unwrap();
                if *guard == seen_wake && !stop.load(Ordering::Relaxed) {
                    let (next_guard, _) = cvar.wait_timeout(guard, REMOTE_POLL_INTERVAL).unwrap();
                    seen_wake = *next_guard;
                } else {
                    seen_wake = *guard;
                }
            }
            if stop.load(Ordering::Relaxed) {
                return;
            }
            if let Ok((changes, next_token)) = sync.api.changes_since(&page_token) {
                page_token = next_token;
                apply_remote_changes(&sync, &pool, changes);
            }
        }
    }

    /// Registry of active `fetch_data_worker` cancellation tokens so unpinning
    /// a file in Explorer or `CF_CALLBACK_TYPE_CANCEL_FETCH_DATA` immediately
    /// aborts in-flight HTTP Range streams.
    #[derive(Default)]
    struct RunningTransfers {
        by_key: HashMap<(CF_CONNECTION_KEY, i64), (String, Arc<AtomicBool>)>,
        by_path: HashMap<String, Vec<(u64, Arc<AtomicBool>)>>,
    }

    fn running_transfers() -> &'static Mutex<RunningTransfers> {
        static REG: OnceLock<Mutex<RunningTransfers>> = OnceLock::new();
        REG.get_or_init(|| Mutex::new(RunningTransfers::default()))
    }

    fn norm_key(path: &Path) -> String {
        std::path::absolute(path)
            .unwrap_or_else(|_| path.to_path_buf())
            .to_string_lossy()
            .to_ascii_lowercase()
    }

    fn is_transfer_running(path: &Path) -> bool {
        let key = norm_key(path);
        running_transfers().lock().unwrap().by_path.contains_key(&key)
    }

    fn register_transfer(
        conn_key: CF_CONNECTION_KEY,
        transfer_key: i64,
        transfer_id: u64,
        path: &Path,
        cancel: Arc<AtomicBool>,
    ) {
        let key = norm_key(path);
        let mut reg = running_transfers().lock().unwrap();
        reg.by_key
            .insert((conn_key, transfer_key), (key.clone(), cancel.clone()));
        reg.by_path
            .entry(key)
            .or_default()
            .push((transfer_id, cancel));
    }

    fn unregister_transfer(
        conn_key: CF_CONNECTION_KEY,
        transfer_key: i64,
        transfer_id: u64,
        path: &Path,
    ) {
        let key = norm_key(path);
        let mut reg = running_transfers().lock().unwrap();
        reg.by_key.remove(&(conn_key, transfer_key));
        if let Some(list) = reg.by_path.get_mut(&key) {
            list.retain(|(id, _)| *id != transfer_id);
            if list.is_empty() {
                reg.by_path.remove(&key);
            }
        }
    }

    fn cancel_transfers_under(path: &Path, is_dir: bool) -> bool {
        let target = norm_key(path);
        let prefix = format!("{target}\\");
        let reg = running_transfers().lock().unwrap();
        let mut cancelled = false;
        for (k, list) in &reg.by_path {
            if *k == target || (is_dir && k.starts_with(&prefix)) {
                for (_, flag) in list {
                    flag.store(true, Ordering::SeqCst);
                    cancelled = true;
                }
            }
        }
        cancelled
    }

    /// Bounded 5-worker hydration queue for "Always keep on this device" so
    /// pinning many files or a whole folder runs at most `MAX_PARALLEL_FILES`
    /// downloads concurrently and supports instant cancellation from Explorer or GUI.
    struct QueuedPin {
        id: u64,
        path: PathBuf,
        key: String,
        size: u64,
        cancel: Arc<AtomicBool>,
    }

    struct PinPoolState {
        queue: VecDeque<QueuedPin>,
        running: HashMap<String, Arc<AtomicBool>>,
        stopped: bool,
    }

    struct PinPool {
        inner: Arc<(Mutex<PinPoolState>, Condvar)>,
    }

    impl PinPool {
        fn new(sync: Arc<SyncEngine>) -> Self {
            let inner = Arc::new((
                Mutex::new(PinPoolState {
                    queue: VecDeque::new(),
                    running: HashMap::new(),
                    stopped: false,
                }),
                Condvar::new(),
            ));
            for _ in 0..MAX_PARALLEL_FILES {
                let shared = inner.clone();
                let sync_w = sync.clone();
                std::thread::spawn(move || pin_worker_loop(shared, sync_w));
            }
            Self { inner }
        }

        fn enqueue(&self, path: PathBuf, size: u64) {
            let key = norm_key(&path);
            let cancel = Arc::new(AtomicBool::new(false));
            let id = next_transfer_id();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            {
                let (lock, cvar) = &*self.inner;
                let mut st = lock.lock().unwrap();
                if st.stopped
                    || st.running.contains_key(&key)
                    || st.queue.iter().any(|q| q.key == key)
                {
                    return;
                }
                st.queue.push_back(QueuedPin {
                    id,
                    path: path.clone(),
                    key,
                    size,
                    cancel: cancel.clone(),
                });
                cvar.notify_one();
            }
            emit_progress(TransferEvent {
                id,
                direction: TransferDirection::Download,
                file_id: String::new(),
                path,
                name,
                done: 0,
                total: size,
                speed: 0,
                connections: 0,
                state: TransferState::Queued,
                cancel,
            });
        }

        /// Cancels any queued or running pin-hydration matching `path` (or inside `path` if `is_dir`).
        fn cancel(&self, path: &Path, is_dir: bool) -> bool {
            let target = norm_key(path);
            let prefix = format!("{target}\\");
            let mut removed = Vec::new();
            let mut hit_running = false;
            {
                let (lock, _) = &*self.inner;
                let mut st = lock.lock().unwrap();
                let mut i = 0;
                while i < st.queue.len() {
                    let matches = st.queue[i].key == target
                        || (is_dir && st.queue[i].key.starts_with(&prefix));
                    if matches {
                        removed.push(st.queue.remove(i).unwrap());
                    } else {
                        i += 1;
                    }
                }
                for (k, cancel) in &st.running {
                    if *k == target || (is_dir && k.starts_with(&prefix)) {
                        cancel.store(true, Ordering::SeqCst);
                        hit_running = true;
                    }
                }
            }
            let hit_transfer = cancel_transfers_under(path, is_dir);
            for q in &removed {
                q.cancel.store(true, Ordering::SeqCst);
                let name = q
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                emit_progress(TransferEvent {
                    id: q.id,
                    direction: TransferDirection::Download,
                    file_id: String::new(),
                    path: q.path.clone(),
                    name,
                    done: 0,
                    total: q.size,
                    speed: 0,
                    connections: 0,
                    state: TransferState::Failed("Cancelled".into()),
                    cancel: q.cancel.clone(),
                });
                notify_shell_item(&q.path);
            }
            !removed.is_empty() || hit_running || hit_transfer
        }

        fn shutdown(&self) {
            let (lock, cvar) = &*self.inner;
            let mut st = lock.lock().unwrap();
            st.stopped = true;
            for q in st.queue.drain(..) {
                q.cancel.store(true, Ordering::SeqCst);
            }
            for cancel in st.running.values() {
                cancel.store(true, Ordering::SeqCst);
            }
            cvar.notify_all();
        }
    }

    fn pin_worker_loop(shared: Arc<(Mutex<PinPoolState>, Condvar)>, sync: Arc<SyncEngine>) {
        loop {
            let job = {
                let (lock, cvar) = &*shared;
                let mut st = lock.lock().unwrap();
                while !st.stopped && st.queue.is_empty() {
                    st = cvar.wait(st).unwrap();
                }
                if st.stopped {
                    return;
                }
                let job = st.queue.pop_front().unwrap();
                if job.cancel.load(Ordering::Relaxed) {
                    let name = job
                        .path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    emit_progress(TransferEvent {
                        id: job.id,
                        direction: TransferDirection::Download,
                        file_id: String::new(),
                        path: job.path,
                        name,
                        done: 0,
                        total: job.size,
                        speed: 0,
                        connections: 0,
                        state: TransferState::Failed("Cancelled".into()),
                        cancel: job.cancel,
                    });
                    continue;
                }
                st.running.insert(job.key.clone(), job.cancel.clone());
                job
            };

            // Remove the placeholder "Queued" row; `on_fetch_data` immediately
            // replaces it with the live Running row carrying real chunk stats.
            let name = job
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            emit_progress(TransferEvent {
                id: job.id,
                direction: TransferDirection::Download,
                file_id: String::new(),
                path: job.path.clone(),
                name,
                done: 0,
                total: job.size,
                speed: 0,
                connections: 0,
                state: TransferState::Failed("Cancelled".into()),
                cancel: job.cancel.clone(),
            });

            // Re-verify the file is still pinned before starting network hydration.
            let still_pinned = fs::symlink_metadata(&job.path)
                .map(|m| {
                    let a = m.file_attributes();
                    (a & FILE_ATTRIBUTE_PINNED) != 0
                        && (a & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0
                })
                .unwrap_or(false);

            if still_pinned && !job.cancel.load(Ordering::Relaxed) {
                let path_w = to_wide(job.path.as_os_str());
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
                    sync.suppress(&job.path);
                    if hr >= 0 {
                        let _ = unsafe {
                            CfSetInSyncState(
                                h,
                                CF_IN_SYNC_STATE_IN_SYNC,
                                CF_SET_IN_SYNC_FLAG_NONE,
                                ptr::null_mut(),
                            )
                        };
                    } else if !job.cancel.load(Ordering::Relaxed) {
                        let _ = unsafe {
                            CfSetInSyncState(
                                h,
                                CF_IN_SYNC_STATE_NOT_IN_SYNC,
                                CF_SET_IN_SYNC_FLAG_NONE,
                                ptr::null_mut(),
                            )
                        };
                    }
                    unsafe {
                        let _ = CloseHandle(h);
                    }
                    sync.refresh_local_mtime(&job.path);
                    if let Ok(meta) = fs::symlink_metadata(&job.path) {
                        let a = meta.file_attributes();
                        if (a & FILE_ATTRIBUTE_PINNED) == 0 {
                            dehydrate_file(&sync, &job.path);
                        }
                    }
                    notify_shell_item(&job.path);
                }
            }

            let (lock, _) = &*shared;
            lock.lock().unwrap().running.remove(&job.key);
        }
    }

    struct WatcherControl {
        stop: Arc<AtomicBool>,
        dir_handle: usize,
        pool: Arc<PinPool>,
        sync: Arc<SyncEngine>,
    }

    impl WatcherControl {
        fn stop(&self) {
            self.stop.store(true, Ordering::SeqCst);
            self.pool.shutdown();
            self.sync.shutdown();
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

    fn spawn_sync_workers(root: PathBuf, sync: Arc<SyncEngine>) -> WatcherControl {
        let stop = Arc::new(AtomicBool::new(false));
        let pool = Arc::new(PinPool::new(sync.clone()));

        // Index already-populated placeholders synchronously before starting watchers so
        // immediate renames/deletes after mount reconnect already know their Drive IDs.
        if is_dir_populated(&root) {
            sync.mark_dir_populated("root", &root);
            index_existing_tree(&root, &sync, &stop, &pool);
        }

        {
            let sync_local = sync.clone();
            let stop_local = stop.clone();
            std::thread::spawn(move || local_sync_worker_loop(sync_local, stop_local));
        }
        {
            let sync_remote = sync.clone();
            let stop_remote = stop.clone();
            let pool_remote = pool.clone();
            std::thread::spawn(move || remote_changes_loop(sync_remote, stop_remote, pool_remote));
        }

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
                pool,
                sync,
            };
        }
        let handle_usize = handle as usize;
        let stop_thread = stop.clone();
        let pool_thread = pool.clone();
        let sync_thread = sync.clone();

        std::thread::spawn(move || {
            let notify_filter = FILE_NOTIFY_CHANGE_ATTRIBUTES
                | FILE_NOTIFY_CHANGE_FILE_NAME
                | FILE_NOTIFY_CHANGE_DIR_NAME
                | FILE_NOTIFY_CHANGE_LAST_WRITE
                | FILE_NOTIFY_CHANGE_SIZE;
            let mut buf = vec![0u64; 16384]; // 128 KiB aligned buffer
            while !stop_thread.load(Ordering::Relaxed) {
                let mut returned: u32 = 0;
                let ok = unsafe {
                    ReadDirectoryChangesW(
                        handle_usize as HANDLE,
                        buf.as_mut_ptr().cast(),
                        (buf.len() * size_of::<u64>()) as u32,
                        1,
                        notify_filter,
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
                let mut rename_old: Option<PathBuf> = None;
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
                        let full = root.join(&rel);
                        match entry.Action {
                            FILE_ACTION_RENAMED_OLD_NAME => {
                                if let Some(prev_old) = rename_old.take() {
                                    sync_thread.enqueue_delete(prev_old);
                                }
                                rename_old = Some(full);
                            }
                            FILE_ACTION_RENAMED_NEW_NAME => {
                                if let Some(old_p) = rename_old.take() {
                                    sync_thread.enqueue_rename(old_p, full);
                                } else {
                                    sync_thread.enqueue_upsert(full);
                                }
                            }
                            FILE_ACTION_REMOVED => {
                                if let Some(prev_old) = rename_old.take() {
                                    sync_thread.enqueue_delete(prev_old);
                                }
                                pool_thread.cancel(&full, true);
                                sync_thread.enqueue_delete(full);
                            }
                            FILE_ACTION_ADDED | FILE_ACTION_MODIFIED => {
                                if let Some(prev_old) = rename_old.take() {
                                    sync_thread.enqueue_delete(prev_old);
                                }
                                handle_pin_change(
                                    full.clone(),
                                    &sync_thread,
                                    &stop_thread,
                                    &pool_thread,
                                );
                                sync_thread.enqueue_upsert(full);
                            }
                            _ => {}
                        }
                    }
                    if entry.NextEntryOffset == 0 {
                        break;
                    }
                    offset += entry.NextEntryOffset as usize;
                }
                if let Some(unpaired_old) = rename_old.take() {
                    sync_thread.enqueue_delete(unpaired_old);
                }
            }
            unsafe {
                let _ = CloseHandle(handle_usize as HANDLE);
            }
        });

        WatcherControl {
            stop,
            dir_handle: handle_usize,
            pool,
            sync,
        }
    }

    fn index_existing_tree(
        dir: &Path,
        sync: &Arc<SyncEngine>,
        stop: &Arc<AtomicBool>,
        pool: &Arc<PinPool>,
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
            let path = entry.path();
            if has_ignored_component(&path, &sync.root_path) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let attrs = meta.file_attributes();
            let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
            let size = meta.file_size();
            let local_mtime = meta.last_write_time();

            match placeholder_info(&path) {
                Some(pm) => {
                    sync.index.lock().unwrap().record(TrackedEntry {
                        id: pm.file_id.clone(),
                        path: path.clone(),
                        is_dir,
                        size,
                        local_mtime,
                        remote_mtime: 0,
                        md5: None,
                    });
                    if is_dir {
                        if is_dir_populated(&path) {
                            sync.mark_dir_populated(&pm.file_id, &path);
                            index_existing_tree(&path, sync, stop, pool);
                        }
                        if (attrs & FILE_ATTRIBUTE_PINNED) != 0 {
                            handle_pin_change(path, sync, stop, pool);
                        }
                    } else {
                        if !pm.in_sync && (attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) == 0 {
                            // Local offline edit made while gdirect was closed: upload now.
                            sync.enqueue_upsert(path.clone());
                        }
                        if (attrs & (FILE_ATTRIBUTE_PINNED | FILE_ATTRIBUTE_UNPINNED)) != 0 {
                            handle_pin_change(path, sync, stop, pool);
                        }
                    }
                }
                None => {
                    // Untracked local file or directory created while unmounted: queue for upload.
                    sync.enqueue_upsert(path);
                }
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
        state != CF_PLACEHOLDER_STATE_INVALID
            && (state & CF_PLACEHOLDER_STATE_PLACEHOLDER) != 0
            && (state & CF_PLACEHOLDER_STATE_PARTIAL) == 0
    }

    fn handle_pin_change(
        path: PathBuf,
        sync: &Arc<SyncEngine>,
        stop: &Arc<AtomicBool>,
        pool: &Arc<PinPool>,
    ) {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            return;
        };
        let attrs = meta.file_attributes();
        let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;

        if (attrs & FILE_ATTRIBUTE_PINNED) != 0 {
            if is_dir {
                let stop_c = stop.clone();
                let pool_c = pool.clone();
                std::thread::spawn(move || {
                    hydrate_folder_recursive(&path, &stop_c, &pool_c);
                });
            } else if (attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0 {
                pool.enqueue(path, meta.file_size());
            }
        } else {
            // Pin was cleared (unchecked "Always keep on this device" or clicked "Free up space"):
            // immediately abort any queued or active download for this file/folder!
            let was_active = pool.cancel(&path, is_dir);
            if !is_dir && ((attrs & FILE_ATTRIBUTE_UNPINNED) != 0 || was_active) {
                let sync_c = sync.clone();
                std::thread::spawn(move || {
                    if was_active {
                        std::thread::sleep(Duration::from_millis(120));
                    }
                    dehydrate_file(&sync_c, &path);
                });
            }
        }
    }

    fn hydrate_folder_recursive(dir: &Path, stop: &Arc<AtomicBool>, pool: &Arc<PinPool>) {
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
                hydrate_folder_recursive(&path, stop, pool);
            } else if (attrs & FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0 {
                pool.enqueue(path, meta.file_size());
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

    fn dehydrate_file(sync: &Arc<SyncEngine>, path: &Path) {
        sync.suppress(path);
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
            sync.refresh_local_mtime(path);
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
        let sync = SyncEngine::new(api.clone(), root.clone());
        let ctx = Arc::new(SyncContext {
            api: api.clone(),
            sync: sync.clone(),
        });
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
                Type: CF_CALLBACK_TYPE_CANCEL_FETCH_DATA,
                Callback: Some(on_cancel_fetch_data),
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

        let _ = unsafe { CfUpdateSyncProviderStatus(conn_key, CF_PROVIDER_STATUS_IDLE) };
        unsafe {
            SHChangeNotify(SHCNE_ASSOCCHANGED_I32, 0, ptr::null(), ptr::null());
        }

        let watcher = spawn_sync_workers(root.clone(), sync);
        Ok((root, account, conn_key, ctx, watcher))
    }

    /// Starts an in-process Windows Cloud Files mount (non-blocking; used by
    /// the desktop GUI).
    pub fn start_background(api: &Api, path: Option<&Path>, thumbnails: bool) -> Result<PathBuf> {
        set_thumbnails(thumbnails);
        let account = api.account.clone().context("run gdirect login first")?;
        if let Some(existing) = active_mounts().lock().unwrap().get(&account) {
            return Ok(existing.path.clone());
        }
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

    /// Re-pins and re-queues a failed Cloud Files placeholder for resume
    /// hydration (already-transferred 4 MiB chunks on disk are skipped by the OS).
    pub fn retry_file(path: &Path) -> bool {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        let size = meta.file_size();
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
            let _ = unsafe {
                CfSetPinState(
                    h,
                    CF_PIN_STATE_PINNED,
                    CF_SET_PIN_FLAG_NONE,
                    ptr::null_mut(),
                )
            };
            unsafe {
                let _ = CloseHandle(h);
            }
        }
        let target = norm_key(path);
        let mounts = active_mounts().lock().unwrap();
        for m in mounts.values() {
            let root_prefix = format!("{}\\", norm_key(&m.path));
            if target.starts_with(&root_prefix) {
                m.watcher.pool.enqueue(path.to_path_buf(), size);
                return true;
            }
        }
        false
    }

    /// Re-queues a failed local-to-cloud Cloud Files sync upload.
    pub fn retry_upload(path: &Path) -> bool {
        if !path.exists() {
            return false;
        }
        let target = norm_key(path);
        let mounts = active_mounts().lock().unwrap();
        for m in mounts.values() {
            let root_prefix = format!("{}\\", norm_key(&m.path));
            if target.starts_with(&root_prefix) {
                m.watcher.sync.enqueue_upsert(path.to_path_buf());
                return true;
            }
        }
        false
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

        println!("Cloud Files mount active (bidirectional sync): {}", root.display());
        println!("Account: {account}");
        println!(
            "Right-click files in Explorer for \"Always keep on this device\" / \"Free up space\"."
        );
        println!("Local edits/uploads and remote Google Drive changes sync automatically.");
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
                let _ = fs::remove_dir(&p);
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
        let sync = ctx.sync.clone();
        let folder_id = identity_str(info);
        let (raw_path, _) = callback_file_path(info, &folder_id);
        let folder_path = if folder_id == "root" && !raw_path.is_absolute() {
            sync.root_path.clone()
        } else {
            raw_path
        };
        let ticket = OpTicket::from_info(info);

        std::thread::spawn(move || {
            fetch_placeholders_worker(api, sync, folder_id, folder_path, ticket);
        });
    }

    fn fetch_placeholders_worker(
        api: Api,
        sync: Arc<SyncEngine>,
        folder_id: String,
        folder_path: PathBuf,
        ticket: OpTicket,
    ) {
        match api.query_all(&Query::folder(&folder_id, None)) {
            Ok(files) => {
                let mut seen = HashSet::new();
                // Avoid colliding with any untracked local files already present in `folder_path`.
                if let Ok(existing) = fs::read_dir(&folder_path) {
                    for entry in existing.flatten() {
                        if let Some(n) = entry.file_name().to_str() {
                            seen.insert(n.to_ascii_lowercase());
                        }
                    }
                }
                let mut kept_files: Vec<(File, String)> = Vec::new();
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
                    sync.suppress(&folder_path.join(&name));
                    names.push(to_wide(OsStr::new(&name)));
                    ids.push(f.id.clone().into_bytes());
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
                    kept_files.push((f, name));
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
                } else {
                    sync.mark_dir_populated(&folder_id, &folder_path);
                    for (f, local_name) in kept_files {
                        sync.record_file_from_drive(&f, folder_path.join(local_name));
                    }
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

    unsafe extern "system" fn on_cancel_fetch_data(
        callback_info: *const CF_CALLBACK_INFO,
        _callback_params: *const CF_CALLBACK_PARAMETERS,
    ) {
        let info = unsafe { &*callback_info };
        let reg = running_transfers().lock().unwrap();
        if let Some((_, cancel)) = reg.by_key.get(&(info.ConnectionKey, info.TransferKey)) {
            cancel.store(true, Ordering::SeqCst);
        }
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
        let sync = ctx.sync.clone();
        let file_id = identity_str(info);
        let (file_path, file_name) = callback_file_path(info, &file_id);
        let file_size = info.FileSize.max(0) as u64;

        std::thread::spawn(move || {
            fetch_data_worker(
                api, sync, file_id, file_path, file_name, file_size, start, total_len, explicit,
                ticket,
            );
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn fetch_data_worker(
        api: Api,
        sync: Arc<SyncEngine>,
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

        register_transfer(
            ticket.conn_key,
            ticket.transfer_key,
            transfer_id,
            &file_path,
            cancel.clone(),
        );

        emit_progress(TransferEvent {
            id: transfer_id,
            direction: TransferDirection::Download,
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
                            && state.1.len() >= MAX_RAM_CHUNKS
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
                    let mut attempt = 0u8;
                    let res = loop {
                        attempt += 1;
                        let one = (|| -> Result<Vec<u8>> {
                            let mut resp = api_w.download_range(&id_w, chunk_offset, chunk_len)?;
                            let mut buf = Vec::with_capacity(chunk_len as usize);
                            let mut scratch = [0u8; 64 * 1024];
                            loop {
                                if cancel_w.load(Ordering::Relaxed) {
                                    bail!("Cancelled");
                                }
                                let n = resp.read(&mut scratch)?;
                                if n == 0 {
                                    break;
                                }
                                buf.extend_from_slice(&scratch[..n]);
                            }
                            ensure!(!buf.is_empty(), "empty chunk response");
                            Ok(buf)
                        })();
                        match one {
                            Ok(buf) => break Ok(buf),
                            Err(e) if cancel_w.load(Ordering::Relaxed) || attempt >= 3 => {
                                break Err(e);
                            }
                            Err(_) => {
                                std::thread::sleep(Duration::from_millis(300 * attempt as u64));
                            }
                        }
                    };
                    let (lock, cvar) = &*shared_w;
                    let mut state = lock.lock().unwrap();
                    state.1.insert(idx, res);
                    cvar.notify_all();
                }
            });
        }

        let finish_cleanup = |path: &Path| {
            sync.suppress(path);
            sync.refresh_local_mtime(path);
            unregister_transfer(ticket.conn_key, ticket.transfer_key, transfer_id, path);
        };

        let mut transferred: u64 = 0;
        let mut coalesce_buf: Vec<u8> = Vec::new();
        let mut expected_idx = 0usize;
        while expected_idx < chunk_count {
            let chunk_offset = start + (expected_idx as u64) * (CHUNK_SIZE as u64);
            let remaining = total_len - transferred;

            let res = {
                let (lock, cvar) = &*shared;
                let mut state = lock.lock().unwrap();
                while !state.1.contains_key(&expected_idx) && !cancel.load(Ordering::Relaxed) {
                    let (next_state, _) = cvar
                        .wait_timeout(state, Duration::from_millis(100))
                        .unwrap();
                    state = next_state;
                }
                if cancel.load(Ordering::Relaxed) {
                    state.2 = true;
                    cvar.notify_all();
                    drop(state);
                    fail_transfer_data(&ticket, chunk_offset as i64, remaining as i64);
                    finish_cleanup(&file_path);
                    notify_shell_item(&file_path);
                    emit_progress(TransferEvent {
                        id: transfer_id,
                        direction: TransferDirection::Download,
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
                let first = state.1.remove(&expected_idx).unwrap();
                let mut extra = Vec::new();
                if first.is_ok() {
                    let limit = (expected_idx + COALESCE_CHUNKS).min(chunk_count);
                    let mut probe = expected_idx + 1;
                    while probe < limit {
                        if state.1.get(&probe).is_some_and(Result::is_ok) {
                            extra.push(state.1.remove(&probe).unwrap().unwrap());
                            probe += 1;
                        } else {
                            break;
                        }
                    }
                }
                cvar.notify_all();
                (first, extra)
            };

            let (res, extra) = res;
            let consumed_chunks = 1 + extra.len();
            match res {
                Ok(first_buf) => {
                    let write_slice: &[u8] = if extra.is_empty() {
                        &first_buf
                    } else {
                        coalesce_buf.clear();
                        coalesce_buf.reserve(
                            first_buf.len() + extra.iter().map(Vec::len).sum::<usize>(),
                        );
                        coalesce_buf.extend_from_slice(&first_buf);
                        for b in &extra {
                            coalesce_buf.extend_from_slice(b);
                        }
                        &coalesce_buf
                    };
                    let actual_len = write_slice.len() as i64;
                    let op = ticket.op_info(CF_OPERATION_TYPE_TRANSFER_DATA);
                    let mut params = CF_OPERATION_PARAMETERS {
                        ParamSize: (offset_of!(CF_OPERATION_PARAMETERS, Anonymous)
                            + size_of::<CF_OPERATION_PARAMETERS_0_0>())
                            as u32,
                        Anonymous: CF_OPERATION_PARAMETERS_0 {
                            TransferData: CF_OPERATION_PARAMETERS_0_0 {
                                Flags: CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
                                CompletionStatus: STATUS_SUCCESS,
                                Buffer: write_slice.as_ptr().cast(),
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
                        finish_cleanup(&file_path);
                        notify_shell_item(&file_path);
                        emit_progress(TransferEvent {
                            id: transfer_id,
                            direction: TransferDirection::Download,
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
                    transferred += write_slice.len() as u64;
                    expected_idx += consumed_chunks;
                    let progress_done = (start + transferred).min(progress_total);
                    let elapsed = started_at.elapsed().as_secs_f64();
                    let speed = if elapsed > 0.05 {
                        (transferred as f64 / elapsed) as u64
                    } else {
                        0
                    };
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
                        direction: TransferDirection::Download,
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
                    let is_cancelled = cancel.load(Ordering::Relaxed) || msg.contains("Cancelled");
                    if !is_cancelled {
                        eprintln!("cfapi: download_range({file_id}, {chunk_offset}) failed: {msg}");
                    }
                    let (lock, cvar) = &*shared;
                    lock.lock().unwrap().2 = true;
                    cvar.notify_all();
                    fail_transfer_data(&ticket, chunk_offset as i64, remaining as i64);
                    finish_cleanup(&file_path);
                    notify_shell_item(&file_path);
                    emit_progress(TransferEvent {
                        id: transfer_id,
                        direction: TransferDirection::Download,
                        file_id,
                        path: file_path,
                        name: file_name,
                        done: start + transferred,
                        total: progress_total,
                        speed: 0,
                        connections: workers as i32,
                        state: TransferState::Failed(if is_cancelled {
                            "Cancelled".into()
                        } else {
                            msg
                        }),
                        cancel,
                    });
                    return;
                }
            }
        }

        finish_cleanup(&file_path);
        let full_file = explicit
            || (progress_total > 0
                && start + transferred >= progress_total
                && (start == 0 || total_len > CHUNK_SIZE as u64));
        if full_file {
            notify_shell_item(&file_path);
        }
        emit_progress(TransferEvent {
            id: transfer_id,
            direction: TransferDirection::Download,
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
pub use win::{
    active_path, is_registered, retry_file, retry_upload, run, start_background, stop_background,
    unregister,
};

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
    fn ignores_transient_and_shell_files() {
        for ignored in [
            "desktop.ini",
            "Thumbs.db",
            "~$Report.docx",
            ".~lock.calc.xlsx",
            "video.mp4.crdownload",
            "chunk.part",
            "movie.mkv.aria2",
            "draft.txt.tmp",
            ".gdirect-owner",
        ] {
            assert!(should_ignore_sync_name(ignored), "should ignore {ignored}");
        }
        for valid in ["Report.docx", "notes.txt", "archive.tar.gz", "photo (1).jpg"] {
            assert!(
                !should_ignore_sync_name(valid),
                "should keep real file {valid}"
            );
        }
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
