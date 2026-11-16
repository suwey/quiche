//! In-process crash reporting → `crash.log`.
//!
//! Field motivation: the Windows build dies intermittently ~1s into startup
//! with a native fail-fast abort (0xC0000409 / FAST_FAIL_FATAL_APP_EXIT).
//! UCRT's `abort()` invokes a registered SIGABRT handler **synchronously on
//! the aborting thread** before fast-failing, so the abort class IS
//! interceptable in-process — the handler can snapshot the stack, the loaded
//! module list and process state into `crash.log` before letting UCRT
//! proceed (exit code and WER dump behavior stay unchanged).
//!
//! IMPORTANT class split: `std::process::abort()` on Windows does NOT go
//! through UCRT abort — std raises `int 0x29` (FAST_FAIL_FATAL_APP_EXIT)
//! directly, bypassing SIGABRT handlers, UEF, every in-process hook. Use
//! [`abort_via_crt`] when a self-test wants the interceptable path. Field
//! crashes whose abort originates in C code (UCRT abort) are capturable;
//! direct fast-fails are not (WER dumps remain the only record).
//!
//! Three hooks, installed once by [`install`]:
//! - Windows `signal(SIGABRT)` → covers every `abort()` (the observed class).
//! - Windows `SetUnhandledExceptionFilter` → covers 0xC0000005-style faults.
//!   True `__fastfail` (e.g. `__report_gsfailure`) bypasses SEH entirely and
//!   cannot be caught in-process; OS-level WER dumps (already enabled on the
//!   field machine) remain the fallback for that class.
//! - `std::panic` hook (all platforms) → panics land in the same log next to
//!   the native ones; the default stderr hook still runs.
//!
//! The Windows release binary ships unstripped, so every `module+0xrva` line
//! in the report symbolizes directly against the deployed exe via
//! `objdump -t` — no layout-matching rebuilds needed.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

const MAX_LOG_BYTES: u64 = 8 * 1024 * 1024;

static INSTALLED: AtomicBool = AtomicBool::new(false);
static SINCE: OnceLock<Instant> = OnceLock::new();
static OUTPUT: OnceLock<Mutex<PathBuf>> = OnceLock::new();
static STAGES: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

/// Record a startup milestone ("tun adapter created", "rules loaded", ...).
/// Reports print the stage list, so an intermittent startup crash
/// immediately shows how far boot got and via which path — e.g. whether
/// the wintun adapter was reused or freshly created.
pub fn set_stage(stage: &str) {
    let elapsed = SINCE.get().map(|s| s.elapsed()).unwrap_or_default();
    let _ = STAGES
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .map(|mut v| v.push(format!("[{:.3}s] {}", elapsed.as_secs_f64(), stage)));
}

fn output_path() -> PathBuf {
    OUTPUT
        .get_or_init(|| {
            Mutex::new(
                std::env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                    .unwrap_or_default()
                    .join("crash.log"),
            )
        })
        .lock()
        .map(|p| p.clone())
        .unwrap_or_else(|e| e.into_inner().clone())
}

/// Redirect future crash reports to `dir/crash.log` (the cache dir, resolved
/// after config load). Windows only in effect — other platforms only have the
/// panic hook, which uses the same output path logic.
pub fn set_output_dir(dir: &std::path::Path) {
    let _ = OUTPUT
        .get_or_init(|| Mutex::new(PathBuf::new()))
        .lock()
        .map(|mut p| {
            *p = dir.join("crash.log");
        });
}

/// Install all hooks. Idempotent; call once at process start.
pub fn install() {
    if INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = SINCE.set(Instant::now());

    // Panic hook first (all platforms): append to crash.log, then chain to
    // the default hook so stderr behavior is unchanged.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let loc = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown>".to_string());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            format!("{:?}", info.payload().type_id())
        };
        let thread = std::thread::current();
        let bt = std::backtrace::Backtrace::force_capture().to_string();
        let body = format!(
            "panic location: {loc}\npanic payload: {payload}\nthread: {}\nbacktrace:\n{bt}\n",
            thread.name().unwrap_or("<unnamed>"),
        );
        write_report("panic", &body);
        default_hook(info);
    }));

    #[cfg(windows)]
    windows::install();
}

/// Append one report. `kind` distinguishes abort / exception / panic.
fn write_report(kind: &str, body: &str) {
    let path = output_path();
    // Rotate: a crash-loop with appending would otherwise grow forever.
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
        let _ = std::fs::remove_file(&path);
    }
    let uptime = SINCE.get().map(|s| s.elapsed()).unwrap_or_default();
    let header = format!(
        "=== anywhere crash report [{kind}] ===\ntime: {}\nversion: {}\nuptime: {:.1}s\npid: {} tid: {}\n",
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f"),
        crate::VERSION,
        uptime.as_secs_f64(),
        std::process::id(),
        current_thread_id(),
    );
    let stages = STAGES
        .get()
        .and_then(|v| v.lock().ok())
        .map(|v| {
            if v.is_empty() {
                String::new()
            } else {
                format!("startup stages reached:\n  {}\n", v.join("\n  "))
            }
        })
        .unwrap_or_default();
    let mut line = String::with_capacity(body.len() + stages.len() + 2048);
    for l in format!("{header}{stages}{body}").lines() {
        line.push_str(l.trim_end());
        line.push('\n');
    }
    line.push_str("=== end ===\n\n");
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        use std::io::Write;
        let _ = f.write_all(line.as_bytes());
    }
}

fn current_thread_id() -> u32 {
    #[cfg(windows)]
    {
        windows::current_thread_id()
    }
    #[cfg(not(windows))]
    {
        // No stable std API; the OS-level tid is not critical on unix yet.
        0
    }
}

/// Trigger a UCRT `abort()` — the interceptable abort path. Windows routes
/// through the CRT's abort (SIGABRT dispatch → fast-fail on return); other
/// platforms fall back to `std::process::abort`.
pub fn abort_via_crt() -> ! {
    #[cfg(windows)]
    {
        windows::abort_via_crt()
    }
    #[cfg(not(windows))]
    {
        std::process::abort()
    }
}

// ---------------------------------------------------------------------------
// Windows: SIGABRT hook + unhandled-exception filter + stack/module capture
// ---------------------------------------------------------------------------
#[cfg(windows)]
mod windows {
    use super::write_report;
    use std::ffi::c_void;

    const SIGABRT: i32 = 22;
    const BACKTRACE_FRAMES: u32 = 64;
    const TH32CS_SNAPMODULE: u32 = 0x8;
    const EXCEPTION_EXECUTE_HANDLER: i32 = 1;

    #[repr(C)]
    struct ModuleEntry32W {
        dw_size: u32,
        th32_module_id: u32,
        th32_process_id: u32,
        glblcnt_usage: u32,
        proccnt_usage: u32,
        mod_base_addr: *mut u8,
        mod_base_size: u32,
        h_module: *mut c_void,
        sz_module: [u16; 256],
        sz_exe_path: [u16; 260],
    }

    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[repr(C)]
    struct ExceptionRecord {
        exception_code: u32,
        exception_flags: u32,
        inner_record: *mut ExceptionRecord,
        exception_address: *mut c_void,
        number_parameters: u32,
        exception_information: [usize; 15],
    }

    #[repr(C)]
    struct ExceptionPointers {
        record: *mut ExceptionRecord,
        context: *mut c_void, // CONTEXT; only Rip/Rsp are read (x64 layout)
    }

    unsafe extern "system" {
        fn SetUnhandledExceptionFilter(filter: usize) -> usize;
        fn RtlCaptureStackBackTrace(
            frames_to_skip: u32, frames_to_capture: u32,
            backtrace: *mut *mut c_void, hash: *mut u32,
        ) -> u16;
        fn GetCurrentThreadId() -> u32;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
        fn Module32FirstW(snap: *mut c_void, entry: *mut ModuleEntry32W) -> i32;
        fn Module32NextW(snap: *mut c_void, entry: *mut ModuleEntry32W) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
    }

    unsafe extern "C" {
        // CRT export; present in both msvcrt and ucrt flavors mingw links.
        fn signal(sig: i32, handler: usize) -> usize;
        fn abort() -> !;
    }

    pub fn current_thread_id() -> u32 {
        unsafe { GetCurrentThreadId() }
    }

    /// Abort through UCRT abort (NOT std::process::abort, which raises a
    /// bare int 0x29 that no in-process hook can see).
    pub fn abort_via_crt() -> ! {
        unsafe { abort() }
    }

    pub fn install() {
        unsafe {
            // UCRT abort() invokes this synchronously on the aborting thread
            // before fast-failing. Returning from the handler lets UCRT
            // continue its normal fast-fail path, so exit codes / WER dumps
            // are unchanged.
            let prev =
                signal(SIGABRT, on_sigabrt as *const () as usize);
            SetUnhandledExceptionFilter(
                on_unhandled_exception as *const () as usize,
            );
            if std::env::var_os("ANYWHERE_CRASH_TEST").is_some() {
                let _ = std::fs::write(
                    std::env::temp_dir().join("aborthook_install.txt"),
                    format!("{prev}"),
                );
            }
        }
    }

    unsafe extern "C" fn on_sigabrt(_sig: i32) {
        if std::env::var_os("ANYWHERE_CRASH_TEST").is_some() {
            let _ = std::fs::write(std::env::temp_dir().join("aborthook_ran.txt"), b"1");
        }
        write_report("abort", &process_snapshot());
        // Return → UCRT proceeds to fast-fail; exit code stays 0xC0000409.
    }

    unsafe extern "system" fn on_unhandled_exception(ptr: *mut ExceptionPointers) -> i32 {
        let mut body = process_snapshot();
        if !ptr.is_null() {
            let p = unsafe { &*ptr };
            if !p.record.is_null() {
                let rec = unsafe { &*p.record };
                body.push_str(&format!(
                    "exception code: 0x{:08x} at {:?}\n",
                    rec.exception_code, rec.exception_address,
                ));
            }
            if !p.context.is_null() {
                // x64 CONTEXT: Rsp at 0x90, Rip at 0xF8.
                let ctx = p.context as *const u8;
                let rsp = unsafe { (ctx.add(0x90) as *const u64).read_unaligned() };
                let rip = unsafe { (ctx.add(0xF8) as *const u64).read_unaligned() };
                body.push_str(&format!("context rip: 0x{rip:x} rsp: 0x{rsp:x}\n"));
            }
        }
        write_report("exception", &body);
        EXCEPTION_EXECUTE_HANDLER
    }

    /// Backtrace + module map + memory snapshot, shared by both hooks.
    fn process_snapshot() -> String {
        let mut body = String::with_capacity(4096);
        let modules = loaded_modules();
        let exe = std::env::current_exe()
            .map(|p| p.display().to_string())
            .unwrap_or_default();
        body.push_str(&format!("exe: {exe}\n"));

        // Captured frames, resolved against the module list (module+0xrva).
        let mut frames: [*mut c_void; BACKTRACE_FRAMES as usize] =
            [std::ptr::null_mut(); BACKTRACE_FRAMES as usize];
        let captured = unsafe {
            RtlCaptureStackBackTrace(0, BACKTRACE_FRAMES, frames.as_mut_ptr(), std::ptr::null_mut())
        };
        body.push_str(&format!("backtrace (frames: {captured}):\n"));
        for i in 0..captured as usize {
            let addr = frames[i] as usize;
            body.push_str(&format!("  #{i:02} {}\n", resolve_module(&modules, addr)));
        }

        // Loaded modules (name, base, size) — pairs with the frames above.
        body.push_str("modules:\n");
        for m in &modules {
            body.push_str(&format!(
                "  {} base=0x{:x} size=0x{:x}\n",
                m.0, m.1, m.2
            ));
        }

        let mut mem = MemoryStatusEx {
            dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
            dw_memory_load: 0,
            ull_total_phys: 0,
            ull_avail_phys: 0,
            ull_total_page_file: 0,
            ull_avail_page_file: 0,
            ull_total_virtual: 0,
            ull_avail_virtual: 0,
            ull_avail_extended_virtual: 0,
        };
        if unsafe { GlobalMemoryStatusEx(&mut mem) } != 0 {
            body.push_str(&format!(
                "memory: load={}MB total={}MB avail={}MB\n",
                mem.dw_memory_load,
                mem.ull_total_phys / 1024 / 1024,
                mem.ull_avail_phys / 1024 / 1024,
            ));
        }
        body
    }

    /// (name, base, size) of every module in this process, sorted by base.
    fn loaded_modules() -> Vec<(String, usize, usize)> {
        let mut out = Vec::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, 0);
            if snap.is_null() || snap as isize == -1 {
                return out;
            }
            let mut entry = ModuleEntry32W {
                dw_size: std::mem::size_of::<ModuleEntry32W>() as u32,
                th32_module_id: 0,
                th32_process_id: 0,
                glblcnt_usage: 0,
                proccnt_usage: 0,
                mod_base_addr: std::ptr::null_mut(),
                mod_base_size: 0,
                h_module: std::ptr::null_mut(),
                sz_module: [0; 256],
                sz_exe_path: [0; 260],
            };
            if Module32FirstW(snap, &mut entry) != 0 {
                loop {
                    let len = entry
                        .sz_module
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.sz_module.len());
                    let name = String::from_utf16_lossy(&entry.sz_module[..len]);
                    out.push((
                        name,
                        entry.mod_base_addr as usize,
                        entry.mod_base_size as usize,
                    ));
                    if Module32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        out.sort_by_key(|(_, base, _)| *base);
        out
    }

    fn resolve_module(modules: &[(String, usize, usize)], addr: usize) -> String {
        // Last module whose base <= addr; offset must fall inside its size.
        let mut best: Option<&(String, usize, usize)> = None;
        for m in modules {
            if m.1 <= addr {
                best = Some(m);
            } else {
                break;
            }
        }
        match best {
            Some((name, base, size)) if addr < base + size => {
                format!("{name}+0x{:x}", addr - base)
            },
            _ => format!("0x{addr:x}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_is_idempotent() {
        install();
        install();
        // The output path defaults next to the test binary.
        assert!(output_path().ends_with("crash.log"));
    }

    #[test]
    fn write_report_appends() {
        install();
        let path = output_path();
        write_report("test", "synthetic body line\n");
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("=== anywhere crash report [test] ==="));
        assert!(content.contains("synthetic body line"));
        assert!(content.contains("=== end ==="));
        let _ = std::fs::remove_file(&path);
    }
}
