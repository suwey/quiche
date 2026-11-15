#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use anywhere::openrung::DEFAULT_BROKER_URL;
use anywhere::runner::{RunOptions, run};
use clap::Parser;

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

/// anywhere — a versatile proxy tool with multiple inbound/outbound protocols.
#[derive(Parser)]
#[command(
    name = "anywhere",
    // clap's `version` attribute only takes plain literals and can't carry
    // the build hash — the custom -V flag below prints anywhere::VERSION.
    disable_version_flag = true
)]
struct Args {
    /// Print the build identity (crate version + git hash) and exit.
    #[arg(short = 'V', long = "version")]
    print_version: bool,

    /// Path to the configuration file
    #[arg(short = 'c', long = "config", default_value = "config.toml")]
    config: String,

    /// Fetch a subscription URL and convert to sub.toml
    #[arg(long = "sub")]
    sub: Option<String>,

    /// Fetch the signed OpenRung relay directory, verify its Ed25519
    /// signature, and convert to openrung.toml. Optional value: broker base
    /// URL (default: https://broker.openrung.org/), or a file:// URL / local
    /// path for offline import.
    #[arg(
        long = "sub-openrung",
        num_args = 0..=1,
        default_missing_value = DEFAULT_BROKER_URL
    )]
    sub_openrung: Option<String>,

    /// User-Agent for subscription fetch.
    /// Default: `clash-verge/v{ver} Platform/{os}`.
    #[arg(long = "sub-ua")]
    sub_ua: Option<String>,

    /// Output path for `--sub` (default: `sub.toml`) or `--sub-openrung`
    /// (default: `openrung.toml`).
    #[arg(long = "sub-out")]
    sub_out: Option<String>,

    /// Command to restart the process (used by the UI).
    /// If set, `restart` is invoked as `<start_cmd> restart <service_name>`.
    /// If unset, the process re-executes itself via execve.
    #[arg(short = 's', long = "start-cmd")]
    start_cmd: Option<String>,

    /// Validate a configuration file and exit (0 = ok, 1 = error), then
    /// print the reason on failure. Optional value: path to the config —
    /// omitted, the `-c` path is used (default: `config.toml` in the
    /// working directory).
    #[arg(short = 't', long = "test-config", num_args = 0..=1)]
    test_config: Option<Option<String>>,
}

// ---------------------------------------------------------------------------
// Import mode resolution
// ---------------------------------------------------------------------------

/// Which one-shot import `main` should perform, if any.
#[derive(Debug, PartialEq)]
enum ImportPlan {
    /// `--sub <url>`: plain subscription conversion.
    Subscription { url: String, out: String },
    /// `--sub-openrung [<source>]`: signed OpenRung relay directory.
    Openrung { source: String, out: String },
}

/// Resolve the import plan from the parsed args. `--sub` and
/// `--sub-openrung` are mutually exclusive (error, not a clap conflict, so
/// the ambiguity is reported the same way from scripts and the UI).
fn resolve_import_plan(
    sub: &Option<String>, sub_openrung: &Option<String>,
    sub_out: &Option<String>,
) -> Result<Option<ImportPlan>, String> {
    if sub.is_some() && sub_openrung.is_some() {
        return Err(
            "--sub and --sub-openrung are mutually exclusive; pass only one"
                .to_string(),
        );
    }
    if let Some(url) = sub {
        return Ok(Some(ImportPlan::Subscription {
            url: url.clone(),
            out: sub_out.clone().unwrap_or_else(|| "sub.toml".to_string()),
        }));
    }
    if let Some(source) = sub_openrung {
        return Ok(Some(ImportPlan::Openrung {
            source: source.clone(),
            out: sub_out
                .clone()
                .unwrap_or_else(|| "openrung.toml".to_string()),
        }));
    }
    Ok(None)
}

// ---------------------------------------------------------------------------
// Entrypoint
// ---------------------------------------------------------------------------

/// Raise the file descriptor soft limit to the hard limit.
///
/// On macOS, launchd defaults to soft=256 regardless of `kern.maxfilesperproc`,
/// which is far too low for TUN transparent proxy (each TCP connection uses
/// ~2 fds). This is a no-op on platforms where the soft limit already equals
/// the hard limit.
fn raise_fd_limit() {
    #[cfg(unix)]
    unsafe {
        let mut rlim: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) != 0 {
            log::warn!("getrlimit(RLIMIT_NOFILE) failed");
            return;
        }
        let soft = rlim.rlim_cur;
        let hard = rlim.rlim_max;
        if soft < hard {
            rlim.rlim_cur = hard;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &rlim) != 0 {
                log::warn!(
                    "setrlimit(RLIMIT_NOFILE, {hard}) failed, keeping soft={soft}"
                );
            } else {
                log::info!("Raised NOFILE soft limit from {soft} to {hard}");
            }
        }
    }
}

/// Windows: raise the system timer resolution to 1ms for the process
/// lifetime. The default ~15.6ms interrupt granularity rounds every
/// `tokio::time::sleep` up (tokio never calls timeBeginPeriod itself; only
/// std's `Thread::sleep` does, transiently), which inflated tls-fragment
/// inter-segment delays and dial timeouts measurably.
#[cfg(target_os = "windows")]
fn raise_windows_timer_resolution() {
    #[link(name = "winmm")]
    unsafe extern "system" {
        fn timeBeginPeriod(uPeriod: u32) -> u32;
    }
    // TIMERR_NOERROR == 0; nothing sane to recover — keep OS defaults.
    unsafe { timeBeginPeriod(1) };
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Raise fd limit before any I/O starts. Most critical on macOS (launchd
    // caps soft at 256), but harmless on other Unix platforms.
    raise_fd_limit();
    #[cfg(target_os = "windows")]
    raise_windows_timer_resolution();

    // Crash reporting (crash.log): SIGABRT + unhandled-exception + panic
    // hooks. Installed before anything else so early crashes are captured.
    anywhere::crash_report::install();
    // Self-test: ANYWHERE_CRASH_TEST=abort|panic triggers an immediate crash
    // right after install to validate the crash.log pipeline end to end.
    match std::env::var("ANYWHERE_CRASH_TEST").as_deref() {
        // abort: UCRT abort -> SIGABRT hook -> crash.log (interceptable path)
        Ok("abort") => anywhere::crash_report::abort_via_crt(),
        // fastfail: std::process::abort raises int 0x29 directly — no
        // in-process hook can see it; only the OS WER dump records it.
        Ok("fastfail") => std::process::abort(),
        Ok("panic") => panic!("crash_report self-test panic"),
        _ => {},
    }

    let args = Args::parse();

    // -V: build identity (crate version + git hash, -dirty when the tree
    // had uncommitted changes).
    if args.print_version {
        println!("anywhere v{}", anywhere::VERSION);
        return Ok(());
    }

    // One-shot config check (-t): parse + the registry-level validation the
    // engine runs at startup, print the reason on failure. Checked before
    // the import modes so it is always a pure check that never touches the
    // network.
    // -t present: with a value, check that path; bare -t, check the -c
    // path (which itself defaults to config.toml in the working dir).
    if let Some(path) =
        args.test_config.clone().map(|p| p.unwrap_or(args.config.clone()))
    {
        return match anywhere::runner::check_config(&path) {
            Ok(()) => {
                println!("config OK: {path}");
                Ok(())
            },
            Err(e) => {
                eprintln!("config error: {e}");
                std::process::exit(1);
            },
        };
    }

    // Handle one-shot import modes (subscription / OpenRung directory).
    let plan = match resolve_import_plan(
        &args.sub,
        &args.sub_openrung,
        &args.sub_out,
    ) {
        Ok(plan) => plan,
        Err(e) => return Err(e.into()),
    };
    if let Some(plan) = plan {
        let ua = args.sub_ua.clone().unwrap_or_else(|| {
            format!(
                "clash-verge/v{} Platform/{}",
                "20.0.0",
                std::env::consts::OS
            )
        });
        match plan {
            ImportPlan::Subscription { url, out } => {
                anywhere::subscription::run_subscription(&url, &ua, &out)
                    .await?;
            },
            ImportPlan::Openrung { source, out } => {
                anywhere::openrung::run_openrung_import(&source, &ua, &out)
                    .await?;
            },
        }
        return Ok(());
    }

    // Single-instance guard (all platforms): two engines share the tun0
    // adapter (same LUID => same ifindex on Windows), so the first
    // instance's exit-cleanup deletes the second instance's capture/DNS
    // routes by prefix — the survivor keeps running with a black-hole
    // tunnel that silently drops every packet (2026-11-16 Foker: the
    // manually-launched instance lost all v6 capture routes when the
    // scheduled one exited 38 s later; the browser then spent 17 minutes
    // sending traffic to the physical NIC).
    //
    // Scope is MACHINE-WIDE on the desktop: the TUN adapter, capture routes
    // and the ::/1 funnel are global resources, so cross-user double runs
    // corrupt each other exactly like same-user ones. Android stays
    // per-app-sandbox (jni.rs) — clone/profile instances have separate
    // sandboxes and the system arbitrates the VPN itself.
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
        use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::System::Threading::CreateMutexW;
        // Machine-wide mutex via the Global\ namespace. Creating one needs
        // SeCreateGlobalPrivilege (admins/services have it — the TUN engine
        // runs elevated); a standard user without it falls back to the
        // per-session Local\ namespace. Opening an existing Global mutex
        // needs no privilege, so the standard-user instance still sees the
        // elevated one's mutex.
        // SAFETY: CreateMutexW with a static name; the returned handle is
        // deliberately leaked so the mutex lives for the whole process —
        // the kernel releases it when the process exits.
        let handle = unsafe {
            let global: Vec<u16> = "Global\\anywhere-engine-singleton\0"
                .encode_utf16()
                .collect();
            let h = CreateMutexW(std::ptr::null(), 0, global.as_ptr());
            if h.is_null() && GetLastError() == ERROR_ACCESS_DENIED {
                let local: Vec<u16> = "Local\\anywhere-engine-singleton\0"
                    .encode_utf16()
                    .collect();
                CreateMutexW(std::ptr::null(), 0, local.as_ptr())
            } else {
                h
            }
        };
        if !handle.is_null() && unsafe { GetLastError() } == ERROR_ALREADY_EXISTS
        {
            eprintln!(
                "another anywhere instance is already running — stop it \
                 first (UI stop button, tray icon, or its console window); \
                 two engines sharing one TUN adapter corrupt each other's \
                 routes on exit"
            );
            std::process::exit(1);
        }
    }
    #[cfg(all(unix, not(target_os = "android")))]
    {
        // Machine-wide flock on /tmp (shared on macOS and Linux — do NOT use
        // temp_dir(): macOS's is per-user, which would let two users run
        // concurrently against one global route table).
        //
        // Permission trap handled: a sudo run leaves a root-owned lock file;
        // flock only needs a READABLE fd, so the fallback opens read-only —
        // a dead holder's lock is acquirable (file stays root-owned, the
        // user's lock now protects it) and a live one conflicts as usual.
        // Only a 0600 root-owned file that even read() denies refuses the
        // start, with instructions.
        let lock_path = std::path::PathBuf::from("/tmp/anywhere-engine.lock");
        let rw = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .read(true)
            .open(&lock_path);
        let open = rw.or_else(|_| {
            std::fs::OpenOptions::new().read(true).open(&lock_path)
        });
        match open {
            Ok(file) => {
                use std::os::fd::AsRawFd;
                let acquired = unsafe {
                    libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB)
                } == 0;
                if !acquired {
                    eprintln!(
                        "another anywhere instance is already running (lock \
                         held: {}) — stop it first; two engines sharing one \
                         TUN adapter corrupt each other's routes on exit",
                        lock_path.display()
                    );
                    std::process::exit(1);
                }
                // Deliberately leaked: the fd (and thus the flock) must live
                // for the whole process; the kernel releases it on exit.
                std::mem::forget(file);
            },
            Err(e) => {
                eprintln!(
                    "cannot open the machine-wide singleton lock {} ({e}) — \
                     stop the instance that owns it or remove the file \
                     (sudo rm {}) before starting this one",
                    lock_path.display(),
                    lock_path.display()
                );
                std::process::exit(1);
            },
        }
    }

    let opts = RunOptions {
        config_path: Some(args.config.clone()),
        config_content: None,
        #[cfg(unix)]
        tun_fd: None,
        cache_dir: None, // desktop: use config's [common].cache_dir or CWD
        start_cmd: args.start_cmd,
    };

    loop {
        run(opts.clone()).await?;
        if !anywhere::runner::RESTART_REQUESTED
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            break;
        }
        log::info!("In-process restart: re-running run()");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_is_valid() {
        Args::command().debug_assert();
    }

    #[test]
    fn sub_openrung_flag_without_value_uses_default_broker() {
        let args = Args::try_parse_from(["anywhere", "--sub-openrung"])
            .expect("--sub-openrung must work as a bare flag");
        assert_eq!(
            args.sub_openrung.as_deref(),
            Some(anywhere::openrung::DEFAULT_BROKER_URL)
        );
        assert_eq!(args.sub, None);
    }

    #[test]
    fn sub_openrung_flag_accepts_a_value() {
        let args = Args::try_parse_from([
            "anywhere",
            "--sub-openrung",
            "file:///tmp/relays.json",
        ])
        .expect("--sub-openrung must accept a value");
        assert_eq!(
            args.sub_openrung.as_deref(),
            Some("file:///tmp/relays.json")
        );

        let args = Args::try_parse_from([
            "anywhere",
            "--sub-openrung=https://broker.openrung.org/",
        ])
        .expect("--sub-openrung=<v> must work");
        assert_eq!(
            args.sub_openrung.as_deref(),
            Some("https://broker.openrung.org/")
        );
    }

    #[test]
    fn sub_openrung_flag_does_not_swallow_following_flags() {
        let args = Args::try_parse_from([
            "anywhere",
            "--sub-openrung",
            "--sub-out",
            "x.toml",
        ])
        .expect("flags after the bare flag must parse");
        assert!(args.sub_openrung.is_some());
        assert_eq!(args.sub_out.as_deref(), Some("x.toml"));
    }

    #[test]
    fn plan_subscription_regression() {
        // --sub keeps its previous behavior: default output sub.toml,
        // explicit --sub-out honored.
        let plan = resolve_import_plan(
            &Some("http://example.com/sub".to_string()),
            &None,
            &None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            plan,
            ImportPlan::Subscription {
                url: "http://example.com/sub".to_string(),
                out: "sub.toml".to_string()
            }
        );

        let plan = resolve_import_plan(
            &Some("http://example.com/sub".to_string()),
            &None,
            &Some("out.toml".to_string()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            plan,
            ImportPlan::Subscription {
                url: "http://example.com/sub".to_string(),
                out: "out.toml".to_string()
            }
        );
    }

    #[test]
    fn plan_openrung_defaults_to_openrung_toml() {
        let plan = resolve_import_plan(
            &None,
            &Some(anywhere::openrung::DEFAULT_BROKER_URL.to_string()),
            &None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            plan,
            ImportPlan::Openrung {
                source: anywhere::openrung::DEFAULT_BROKER_URL.to_string(),
                out: "openrung.toml".to_string()
            }
        );

        // explicit --sub-out wins in openrung mode too
        let plan = resolve_import_plan(
            &None,
            &Some("/tmp/relays.json".to_string()),
            &Some("custom.toml".to_string()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            plan,
            ImportPlan::Openrung {
                source: "/tmp/relays.json".to_string(),
                out: "custom.toml".to_string()
            }
        );
    }

    #[test]
    fn plan_mutually_exclusive() {
        let err = resolve_import_plan(
            &Some("http://example.com/sub".to_string()),
            &Some("https://broker.openrung.org/".to_string()),
            &None,
        )
        .unwrap_err();
        assert!(err.contains("mutually exclusive"), "{err}");
    }

    #[test]
    fn plan_none_when_no_import_flags() {
        assert!(
            resolve_import_plan(&None, &None, &None)
                .unwrap()
                .is_none()
        );
    }
}
