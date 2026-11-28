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
    sync::atomic::{AtomicBool, Ordering},
};

static THUMBNAILS: AtomicBool = AtomicBool::new(false);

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
    use super::{rfc3339_to_filetime, set_thumbnails, thumbnails_enabled, unique_windows_name};
    use crate::api::{Api, Query};
    use anyhow::{Context, Result, bail, ensure};
    use std::{
        collections::{HashMap, HashSet},
        ffi::OsStr,
        fs,
        io::Read,
        mem::{offset_of, size_of},
        os::windows::{ffi::OsStrExt, process::CommandExt},
        path::{Path, PathBuf},
        process::Command,
        ptr,
        sync::{
            Arc, Mutex, OnceLock,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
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
        Foundation::NTSTATUS,
        Storage::{
            CloudFilters::{
                CF_CALLBACK_FETCH_DATA_FLAG_EXPLICIT_HYDRATION, CF_CALLBACK_INFO,
                CF_CALLBACK_PARAMETERS, CF_CALLBACK_REGISTRATION, CF_CALLBACK_TYPE_FETCH_DATA, CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS,
                CF_CALLBACK_TYPE_NONE, CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE,
                CF_CONNECT_FLAG_BLOCK_SELF_IMPLICIT_HYDRATION,
                CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH, CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO,
                CF_CONNECTION_KEY, CF_FS_METADATA, CF_OPERATION_ACK_DEHYDRATE_FLAG_NONE,
                CF_OPERATION_INFO, CF_OPERATION_PARAMETERS, CF_OPERATION_PARAMETERS_0,
                CF_OPERATION_PARAMETERS_0_0, CF_OPERATION_PARAMETERS_0_4,
                CF_OPERATION_PARAMETERS_0_5, CF_OPERATION_TRANSFER_DATA_FLAG_NONE,
                CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_DISABLE_ON_DEMAND_POPULATION,
                CF_OPERATION_TRANSFER_PLACEHOLDERS_FLAG_NONE, CF_OPERATION_TYPE_ACK_DEHYDRATE,
                CF_OPERATION_TYPE_TRANSFER_DATA, CF_OPERATION_TYPE_TRANSFER_PLACEHOLDERS,
                CF_PLACEHOLDER_CREATE_FLAG_MARK_IN_SYNC, CF_PLACEHOLDER_CREATE_INFO,
                CfConnectSyncRoot, CfDisconnectSyncRoot, CfExecute, CfReportProviderProgress,
                CfUnregisterSyncRoot,
            },
            FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_BASIC_INFO},
        },
        System::{Console::SetConsoleCtrlHandler, CorrelationVector::CORRELATION_VECTOR},
    };

    const CHUNK_SIZE: usize = 4 * 1024 * 1024; // 4 MiB (4096-byte aligned for cfapi)
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const STATUS_SUCCESS: NTSTATUS = 0;
    const STATUS_UNSUCCESSFUL: NTSTATUS = -1073741823; // 0xC0000001

    static STOP: AtomicBool = AtomicBool::new(false);

    struct SyncContext {
        api: Api,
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

        // Upgrade path: if an older gdirect build registered `root` via raw
        // `CfRegisterSyncRoot` without a Shell SyncRoot entry, clean that raw
        // reparse tag first so `StorageProviderSyncRootManager::Register` succeeds.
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
        // Progressive hydration prevents Explorer thumbnail/metadata reads from
        // downloading multi-GB files completely, while AllowPinning=true lets
        // "Always keep on this device" hydrate 100% of pinned files.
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

    fn connect_sync_root(
        api: &Api,
        path: Option<&Path>,
    ) -> Result<(PathBuf, String, CF_CONNECTION_KEY, Arc<SyncContext>)> {
        let account = api.account.clone().context("run gdirect login first")?;
        // Fail fast if saved login is expired/broken.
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
        Ok((root, account, conn_key, ctx))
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
        let (root, account, conn_key, ctx) = connect_sync_root(api, path)?;
        active_mounts().lock().unwrap().insert(
            account,
            ActiveMount {
                path: root.clone(),
                conn_key,
                ctx,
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
        let (root, account, conn_key, ctx) = connect_sync_root(api, path)?;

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
        let _ = unsafe { CfDisconnectSyncRoot(conn_key) };
        drop(ctx);
        Ok(())
    }

    /// Unregisters a Windows Cloud Files sync root directory from both Explorer
    /// (`StorageProviderSyncRootManager`) and the Cloud Filter driver.
    pub fn unregister(path: Option<&Path>) -> Result<()> {
        let root = path
            .map(Path::to_path_buf)
            .map(Ok)
            .unwrap_or_else(default_mount)?;
        ensure!(root.exists(), "sync root {} does not exist", root.display());
        let root = std::path::absolute(&root)?;

        let root_h = HSTRING::from(root.as_os_str());
        if let Ok(folder) = StorageFolder::GetFolderFromPathAsync(&root_h).and_then(|op| op.get())
            && let Ok(info) =
                StorageProviderSyncRootManager::GetSyncRootInformationForFolder(&folder)
            && let Ok(id) = info.Id()
        {
            StorageProviderSyncRootManager::Unregister(&id)?;
            println!("Unregistered Cloud Files sync root: {}", root.display());
            return Ok(());
        }

        let root_w = to_wide(root.as_os_str());
        let hr = unsafe { CfUnregisterSyncRoot(root_w.as_ptr()) };
        check_hr(hr, "CfUnregisterSyncRoot")?;
        println!("Unregistered Cloud Files sync root: {}", root.display());
        Ok(())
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

        // Return immediately from cldapi's callback thread; execute network I/O
        // and CfExecute asynchronously on a worker thread.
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
                // CRITICAL: DISABLE_ON_DEMAND_POPULATION marks this directory as
                // completely populated so Explorer does not re-trigger
                // FETCH_PLACEHOLDERS on every subsequent directory query.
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

    fn is_background_thumbnailer(info: &CF_CALLBACK_INFO) -> bool {
        if info.ProcessInfo.is_null() {
            return false;
        }
        let image_ptr = unsafe { (*info.ProcessInfo).ImagePath };
        if image_ptr.is_null() {
            return false;
        }
        let mut len = 0usize;
        while len < 4096 && unsafe { *image_ptr.add(len) } != 0 {
            len += 1;
        }
        let path = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(image_ptr, len) });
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
        let file_size = info.FileSize.max(0) as u64;

        std::thread::spawn(move || {
            fetch_data_worker(api, file_id, file_size, start, total_len, ticket);
        });
    }

    fn fetch_data_worker(
        api: Api,
        file_id: String,
        file_size: u64,
        start: u64,
        total_len: u64,
        ticket: OpTicket,
    ) {
        let mut transferred: u64 = 0;

        while transferred < total_len {
            let remaining = total_len - transferred;
            let chunk_len = remaining.min(CHUNK_SIZE as u64);
            let chunk_offset = start + transferred;

            let result = (|| -> Result<Vec<u8>> {
                let mut resp = api.download_range(&file_id, chunk_offset, chunk_len)?;
                let mut buf = Vec::with_capacity(chunk_len as usize);
                resp.read_to_end(&mut buf)?;
                Ok(buf)
            })();

            match result {
                Ok(buf) if !buf.is_empty() => {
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
                        return;
                    }
                    transferred += buf.len() as u64;
                    let progress_total = file_size.max(start + total_len) as i64;
                    let progress_done = (start + transferred).min(progress_total as u64) as i64;
                    let _ = unsafe {
                        CfReportProviderProgress(
                            ticket.conn_key,
                            ticket.transfer_key,
                            progress_total,
                            progress_done,
                        )
                    };
                }
                Ok(_) => {
                    eprintln!("cfapi: empty response for {file_id} at {chunk_offset}");
                    fail_transfer_data(&ticket, chunk_offset as i64, remaining as i64);
                    return;
                }
                Err(err) => {
                    eprintln!("cfapi: download_range({file_id}, {chunk_offset}) failed: {err:#}");
                    fail_transfer_data(&ticket, chunk_offset as i64, remaining as i64);
                    return;
                }
            }
        }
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
pub use win::{active_path, run, start_background, stop_background, unregister};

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
