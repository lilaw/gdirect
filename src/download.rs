use crate::drive;
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs,
    io::{Read, Write},
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::Sender,
    },
    time::{Duration, Instant},
};
use url::Url;

static SESSION: Mutex<()> = Mutex::new(());
#[derive(Clone)]
pub struct Args {
    pub file: String,
    pub output: PathBuf,
    pub ip: Option<IpAddr>,
    pub sni: Option<String>,
    /// Retry once under the other TLS identity when the connection fails
    /// (only when the user did not pick --sni/--no-sni explicitly).
    pub auto: bool,
    /// Other verified endpoints (with their stored identity) to resume on
    /// when this one fails at the transport level.
    pub backups: Vec<crate::api::Endpoint>,
    /// State database used to mark a dead endpoint after both identities fail.
    pub db: Option<PathBuf>,
    pub token: Option<String>,
    pub export: Option<String>,
    /// Drive's md5Checksum, when known, to verify the saved file.
    pub md5: Option<String>,
    pub connections: u8,
    pub ca_cert: Option<PathBuf>,
}
#[derive(Clone, Copy, Default, Debug)]
pub struct Stats {
    pub done: u64,
    pub total: u64,
    pub speed: u64,
    pub connections: i32,
}
pub struct Progress {
    pub tx: Sender<Stats>,
    pub cancel: Arc<AtomicBool>,
}
extern "C" fn on_progress(
    done: i64,
    total: i64,
    speed: i32,
    connections: i32,
    data: *mut std::ffi::c_void,
) -> i32 {
    // Only invoked synchronously by libaria2 while Progress lives on this worker's stack.
    let p = unsafe { &*(data as *const Progress) };
    let _ = p.tx.send(Stats {
        done: done.max(0) as u64,
        total: total.max(0) as u64,
        speed: speed.max(0) as u64,
        connections,
    });
    i32::from(p.cancel.load(Ordering::Relaxed))
}
unsafe extern "C" {
    fn gdirect_download_ex(
        url: *const std::ffi::c_char,
        dir: *const std::ffi::c_char,
        name: *const std::ffi::c_char,
        ip: *const std::ffi::c_char,
        sni: *const std::ffi::c_char,
        token: *const std::ffi::c_char,
        ca: *const std::ffi::c_char,
        connections: i32,
        callback: Option<extern "C" fn(i64, i64, i32, i32, *mut std::ffi::c_void) -> i32>,
        data: *mut std::ffi::c_void,
        signals: bool,
        ifindex: u32,
    ) -> i32;
}

pub fn allowed_url(url: &Url) -> bool {
    let h = url.host_str().unwrap_or_default();
    url.scheme() == "https"
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && (matches!(
            h,
            "drive.google.com"
                | "drive.usercontent.google.com"
                | "www.googleapis.com"
                | "content.googleapis.com"
                | "drive.googleapis.com"
        ) || h.ends_with(".googleusercontent.com"))
}

fn download(
    args: &Args,
    url: &Url,
    token: Option<&str>,
    sni: Option<&str>,
    progress: Option<&mut Progress>,
) -> Result<i32> {
    let output = std::path::absolute(&args.output)?;
    let parent = output.parent().context("output needs a parent directory")?;
    fs::create_dir_all(parent)?;
    let name = output
        .file_name()
        .context("output needs a filename")?
        .to_str()
        .context("output must be UTF-8")?;
    let url = CString::new(url.as_str())?;
    let dir = CString::new(parent.to_str().context("output must be UTF-8")?)?;
    let name = CString::new(name)?;
    let ip = CString::new(args.ip.map(|x| x.to_string()).unwrap_or_default())?;
    let sni = sni.map(CString::new).transpose()?;
    let token = CString::new(token.unwrap_or_default())?;
    let ca_path = args.ca_cert.clone().or_else(bundled_ca);
    let ca = CString::new(
        ca_path
            .as_ref()
            .map(|p| p.to_str().context("CA path must be UTF-8"))
            .transpose()?
            .unwrap_or_default(),
    )?;
    // A single worker owns the native session; strings live until its synchronous call returns.
    let signals = progress.is_none();
    let data = progress.map_or(std::ptr::null_mut(), |p| {
        p as *mut Progress as *mut std::ffi::c_void
    });
    // A pinned download leaves through the physical interface when bypassing
    // TUN proxies; the system-network fallback (no IP) follows the proxy.
    let ifindex = args
        .ip
        .and_then(|_| crate::netif::bound())
        .map_or(0, |interface| interface.index);
    let _lock = SESSION
        .lock()
        .map_err(|_| anyhow::anyhow!("download session lock poisoned"))?;
    Ok(unsafe {
        gdirect_download_ex(
            url.as_ptr(),
            dir.as_ptr(),
            name.as_ptr(),
            ip.as_ptr(),
            sni.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            token.as_ptr(),
            ca.as_ptr(),
            args.connections.into(),
            if data.is_null() {
                None
            } else {
                Some(on_progress)
            },
            data,
            signals,
            ifindex,
        )
    })
}
// TLS handshake, connect and DNS failures: exactly what the fallback route is for.
fn transport(code: i32) -> bool {
    matches!(code, 1 | 2 | 6 | 19)
}
fn mark_dead(args: &Args) {
    crate::netif::forget();
    let (Some(ip), Some(db)) = (args.ip, &args.db) else {
        return;
    };
    if let Ok(db) = crate::store::Store::open(db) {
        let _ = db.endpoint(
            &ip.to_string(),
            None,
            Some("download transport failure"),
            "",
        );
    }
}
fn aria2_error(code: i32) -> &'static str {
    match code {
        1 => "connection or TLS failure; try another --ip or --sni",
        2 => "timed out; try another --ip or rerun gdirect scan",
        3 => "file not found or not shared with this account",
        6 => "network problem",
        9 => "not enough disk space",
        13 => "output file already exists",
        15..=18 => "cannot write the output file",
        19 => "name resolution failed",
        22 => "Drive returned an HTTP error (quota, permission or download limit)",
        24 => "Drive rejected the authorization; run gdirect login --reauth",
        _ => "libaria2 error",
    }
}

pub fn run(mut args: Args, progress: Option<&mut Progress>) -> Result<()> {
    let file = drive::FileRef::parse(&args.file)?;
    if let Some(sni) = &args.sni {
        ensure!(
            sni.is_empty()
                || (sni.len() <= 253
                    && sni.split('.').all(|part| !part.is_empty()
                        && part.len() <= 63
                        && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))),
            "invalid SNI hostname"
        );
    }
    let token = args
        .token
        .clone()
        .map(crate::api::validate_token)
        .transpose()?;
    let mut url = file.url(token.is_some(), args.export.as_deref())?;
    // Never treat an unrelated existing file as a resumable download.
    let control = PathBuf::from(format!("{}.aria2", args.output.display()));
    if args.output.exists() && !control.exists() {
        ensure!(
            matches_md5(&args.output, args.md5.as_deref())?,
            "output already exists; choose another -o path"
        );
        if progress.is_none() {
            println!("Already downloaded {}", args.output.display());
        }
        return Ok(());
    }
    if progress.is_none() {
        eprintln!(
            "libaria2 1.37.0 · IP={} · SNI={} · certificate verification ON",
            args.ip
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "system DNS".into()),
            match args.sni.as_deref() {
                None => "original",
                Some("") => "none",
                Some(sni) => sni,
            }
        );
    }
    let mut progress = progress;
    let mut sni = args.sni.clone();
    let mut tried_alt = false;
    for attempt in 0..3 {
        let mut code = download(
            &args,
            &url,
            token.as_deref(),
            sni.as_deref(),
            progress.as_deref_mut(),
        )?;
        loop {
            if code != 0 && args.auto && !tried_alt && transport(code) {
                tried_alt = true;
                sni = match &sni {
                    Some(_) => None,
                    None => Some(crate::api::FORGED_HOST.to_owned()),
                };
                code = download(
                    &args,
                    &url,
                    token.as_deref(),
                    sni.as_deref(),
                    progress.as_deref_mut(),
                )?;
            }
            if code == 0 || !transport(code) || args.backups.is_empty() {
                break;
            }
            // This endpoint is gone: resume the partial file on the next one.
            mark_dead(&args);
            let (ip, stored) = args.backups.remove(0);
            if progress.is_none() {
                eprintln!(
                    "Endpoint {} failed; resuming via {ip}",
                    args.ip.map(|i| i.to_string()).unwrap_or_default()
                );
            }
            args.ip = Some(ip);
            sni = if args.auto { stored } else { args.sni.clone() };
            tried_alt = false;
            code = download(
                &args,
                &url,
                token.as_deref(),
                sni.as_deref(),
                progress.as_deref_mut(),
            )?;
        }
        if code != 0 {
            if transport(code) {
                mark_dead(&args);
            }
            bail!(
                "download failed: {} (libaria2 code {code}); partial data is kept, rerun to resume",
                aria2_error(code)
            );
        }
        let mut prefix = Vec::new();
        fs::File::open(&args.output)?
            .take(1024 * 1024)
            .read_to_end(&mut prefix)?;
        // Public downloads can return the virus-scan confirmation form with HTTP 200.
        // Only Drive's own HTML pages are inspected; other files stay untouched.
        if token.is_none() && html_page(&prefix) {
            let text = String::from_utf8_lossy(&prefix);
            if text.contains("download-form") {
                let next = drive::confirmation(&text, &url)?;
                ensure!(attempt < 2, "Drive confirmation loop");
                fs::remove_file(&args.output)?;
                url = next;
                continue;
            }
            if text.contains("accounts.google.com/ServiceLogin")
                || text.contains("Google Drive - Quota exceeded")
                || text.contains("Google Drive - Access denied")
            {
                bail!(
                    "Drive returned a login/quota error page; saved for inspection at {}",
                    args.output.display()
                );
            }
        }
        ensure!(
            args.md5.is_none() || matches_md5(&args.output, args.md5.as_deref())?,
            "MD5 does not match Drive's checksum; the file is kept at {} for inspection",
            args.output.display()
        );
        if progress.is_none() {
            println!("Saved {}", args.output.display());
        }
        return Ok(());
    }
    unreachable!()
}

/// Downloads a Drive file using a bounded 512 MiB RAM buffer across parallel
/// direct GFE Range streams, flushing to disk strictly in contiguous 64 MiB
/// sequential blocks so USB flash drives never suffer random-write stalls.
pub fn run_ram_sequential(
    api: &crate::api::Api,
    file_id: &str,
    total_size: u64,
    output: &Path,
    expected_md5: Option<&str>,
    connections: u8,
    progress: Option<&Progress>,
) -> Result<()> {
    use md5::{Digest, Md5};

    const CHUNK_BYTES: usize = 4 * 1024 * 1024; // 4 MiB network chunk
    const FLUSH_CHUNKS: usize = 16; // 64 MiB sequential disk flush
    const FLUSH_BYTES: u64 = (CHUNK_BYTES * FLUSH_CHUNKS) as u64;
    const MAX_RAM_CHUNKS: usize = 128; // 512 MiB max RAM buffer

    let part_path = PathBuf::from(format!("{}.part", output.display()));
    if output.exists() && !part_path.exists() {
        ensure!(
            expected_md5.is_none() || matches_md5(output, expected_md5)?,
            "output already exists; choose another path"
        );
        return Ok(());
    }
    if let Some(parent) = output.parent() {
        fs::create_dir_all(parent)?;
    }
    if total_size == 0 {
        fs::write(output, b"")?;
        return Ok(());
    }

    let existing_len = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
    let (resume_offset, mut part_file) = if existing_len > 0
        && existing_len < total_size
        && (existing_len & (FLUSH_BYTES - 1)) == 0
    {
            (
                existing_len,
                fs::OpenOptions::new().create(true).append(true).open(&part_path)?,
            )
        } else {
            (0u64, fs::File::create(&part_path)?)
        };

    let remaining_total = total_size - resume_offset;
    let chunk_count = remaining_total.div_ceil(CHUNK_BYTES as u64) as usize;
    let max_streams = connections.clamp(1, 16) as usize;
    let workers = chunk_count.min(max_streams);

    let cancel = progress
        .map(|p| p.cancel.clone())
        .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
    let progress_tx = progress.map(|p| p.tx.clone());
    let downloaded_bytes = Arc::new(AtomicU64::new(0));
    let started_at = Instant::now();

    type RamState = (usize, BTreeMap<usize, Result<Vec<u8>>>, bool);
    let shared: Arc<(Mutex<RamState>, Condvar)> =
        Arc::new((Mutex::new((0usize, BTreeMap::new(), false)), Condvar::new()));

    for _ in 0..workers {
        let shared_w = shared.clone();
        let api_w = api.clone();
        let id_w = file_id.to_owned();
        let cancel_w = cancel.clone();
        let dl_bytes = downloaded_bytes.clone();
        let tx_w = progress_tx.clone();
        std::thread::spawn(move || {
            loop {
                if cancel_w.load(Ordering::Relaxed) {
                    return;
                }
                let idx = {
                    let (lock, cvar) = &*shared_w;
                    let mut st = lock.lock().unwrap();
                    while !st.2
                        && !cancel_w.load(Ordering::Relaxed)
                        && st.1.len() >= MAX_RAM_CHUNKS
                    {
                        st = cvar.wait(st).unwrap();
                    }
                    if st.2 || cancel_w.load(Ordering::Relaxed) || st.0 >= chunk_count {
                        return;
                    }
                    let idx = st.0;
                    st.0 += 1;
                    idx
                };

                let chunk_offset = resume_offset + (idx as u64) * (CHUNK_BYTES as u64);
                let chunk_len =
                    (remaining_total - (idx as u64) * (CHUNK_BYTES as u64)).min(CHUNK_BYTES as u64);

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
                        Ok(buf) => {
                            let new_dl = dl_bytes.fetch_add(buf.len() as u64, Ordering::Relaxed)
                                + buf.len() as u64;
                            if let Some(tx) = &tx_w {
                                let elapsed = started_at.elapsed().as_secs_f64();
                                let speed = if elapsed > 0.05 {
                                    (new_dl as f64 / elapsed) as u64
                                } else {
                                    0
                                };
                                let _ = tx.send(Stats {
                                    done: (resume_offset + new_dl).min(total_size),
                                    total: total_size,
                                    speed,
                                    connections: workers as i32,
                                });
                            }
                            break Ok(buf);
                        }
                        Err(e) if cancel_w.load(Ordering::Relaxed) || attempt >= 3 => {
                            break Err(e);
                        }
                        Err(_) => {
                            std::thread::sleep(Duration::from_millis(300 * attempt as u64));
                        }
                    }
                };

                let (lock, cvar) = &*shared_w;
                let mut st = lock.lock().unwrap();
                st.1.insert(idx, res);
                cvar.notify_all();
            }
        });
    }

    let mut hasher = (resume_offset == 0 && expected_md5.is_some()).then(Md5::new);
    let mut flush_buf = Vec::with_capacity(FLUSH_BYTES as usize);
    let mut next_idx = 0usize;

    while next_idx < chunk_count {
        let batch_end = (next_idx + FLUSH_CHUNKS).min(chunk_count);
        flush_buf.clear();

        for expected in next_idx..batch_end {
            let item = {
                let (lock, cvar) = &*shared;
                let mut st = lock.lock().unwrap();
                while !st.1.contains_key(&expected) && !cancel.load(Ordering::Relaxed) {
                    let (next_st, _) = cvar
                        .wait_timeout(st, Duration::from_millis(100))
                        .unwrap();
                    st = next_st;
                }
                if cancel.load(Ordering::Relaxed) {
                    st.2 = true;
                    cvar.notify_all();
                    bail!("Cancelled");
                }
                let item = st.1.remove(&expected).unwrap();
                cvar.notify_all();
                item
            };
            match item {
                Ok(buf) => flush_buf.extend_from_slice(&buf),
                Err(err) => {
                    let (lock, cvar) = &*shared;
                    lock.lock().unwrap().2 = true;
                    cvar.notify_all();
                    return Err(err);
                }
            }
        }

        // Single 64 MiB contiguous sequential write to disk/USB!
        part_file
            .write_all(&flush_buf)
            .context("cannot write to the output file")?;
        if let Some(h) = &mut hasher {
            h.update(&flush_buf);
        }
        next_idx = batch_end;
    }

    part_file.sync_data()?;
    drop(part_file);

    if let Some(expected) = expected_md5 {
        let ok = if let Some(h) = hasher {
            let actual: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            actual.eq_ignore_ascii_case(expected)
        } else {
            matches_md5(&part_path, Some(expected))?
        };
        if !ok {
            if output.exists() {
                let _ = fs::remove_file(output);
            }
            fs::rename(&part_path, output)?;
            bail!(
                "MD5 does not match Drive's checksum; the file is kept at {} for inspection",
                output.display()
            );
        }
    }

    if output.exists() {
        fs::remove_file(output)?;
    }
    fs::rename(&part_path, output)?;
    Ok(())
}

fn html_page(prefix: &[u8]) -> bool {
    let start = prefix.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(prefix);
    let start = &start[start
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(start.len())..];
    let head = String::from_utf8_lossy(&start[..start.len().min(16)]).to_ascii_lowercase();
    head.starts_with("<!doctype html") || head.starts_with("<html")
}
fn file_md5(path: &Path) -> Result<String> {
    use md5::{Digest, Md5};
    let mut file = fs::File::open(path)?;
    let mut hasher = Md5::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}
/// Whether `path` has the given MD5; false when there is none to compare.
pub fn matches_md5(path: &Path, expected: Option<&str>) -> Result<bool> {
    let Some(expected) = expected else {
        return Ok(false);
    };
    Ok(file_md5(path)?.eq_ignore_ascii_case(expected))
}

// Verification anchors Google's own GTS roots only (see api::GTS_PEM): a
// generic CA bundle would keep trusting a compromised CA like the leaked
// eMudhra intermediates, letting an on-path attacker mint Google
// certificates and tamper with downloads.
fn bundled_ca() -> Option<PathBuf> {
    let dir = dirs::data_local_dir()?.join("gdirect");
    fs::create_dir_all(&dir).ok()?;
    let path = dir.join("gts-roots.pem");
    match fs::read(&path) {
        Ok(existing) if existing == crate::api::GTS_PEM.as_bytes() => {}
        _ => fs::write(&path, crate::api::GTS_PEM).ok()?,
    }
    Some(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_html_pages_are_sniffed() {
        assert!(html_page(
            b"\n  <!DOCTYPE html><html><form id=\"download-form\">"
        ));
        assert!(html_page(b"\xEF\xBB\xBF<HTML lang=en>"));
        assert!(!html_page(b"PK\x03\x04 download-form"));
        assert!(!html_page(b"notes about <html> and download-form"));
        assert!(!html_page(b""));
    }
    #[test]
    fn md5_matches_drive_checksums() {
        let path = std::env::temp_dir().join(format!("gdirect-md5-{}", std::process::id()));
        fs::write(&path, b"abc").unwrap();
        assert_eq!(file_md5(&path).unwrap(), "900150983cd24fb0d6963f7d28e17f72");
        assert!(matches_md5(&path, Some("900150983CD24FB0D6963F7D28E17F72")).unwrap());
        assert!(!matches_md5(&path, Some("d41d8cd98f00b204e9800998ecf8427e")).unwrap());
        assert!(!matches_md5(&path, None).unwrap());
        fs::remove_file(path).unwrap();
    }
}
