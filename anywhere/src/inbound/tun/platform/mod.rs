//! Platform-specific TUN operations.

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::process::Command;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(target_os = "linux")]
pub(super) mod bypass_watcher;

#[cfg(target_os = "android")]
pub mod android;

#[cfg(target_os = "macos")]
pub mod macos;

#[cfg(target_os = "windows")]
pub mod windows;

/// Pure-iphlpapi routing primitives for the Windows TUN (no subprocesses).
/// Windows-only: all types come from windows-sys behind Windows-specific
/// Cargo features, so the module is only compiled on Windows. `pub(crate)`:
/// p2p/candidate.rs reuses the adapter enumeration for candidate gathering.
#[cfg(target_os = "windows")]
pub(crate) mod windows_route;

/// Run an arbitrary command, returning an error on non-zero exit.
/// All shell commands from TUN routing should go through this so
/// there is a single place with debug logging and error formatting.
///
/// Uses `status()` (not `output()`) so macOS uses `posix_spawn` instead of
/// `fork()+exec()`. `fork()` is O(RSS): it copies the entire page table even
/// though pages are copy-on-write. With hundreds of MB of RSS this makes each
/// command take 0.5-2s instead of ~1ms.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[allow(dead_code)]
pub(super) fn run_cmd(
    cmd: &str, args: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    log::debug!("{cmd} {}", args.join(" "));
    let status = Command::new(cmd).args(args).status()?;
    if !status.success() {
        return Err(format!(
            "{cmd} {} failed (exit {})",
            args.join(" "),
            status.code().unwrap_or(-1)
        )
        .into());
    }
    Ok(())
}

/// Whether an IPv6 address is a global unicast in 2000::/3 — the leak
/// guards' trigger predicate ("the physical interface carries a routable
/// v6 address"). Link-local (fe80::/10), ULA (fc00::/7), multicast and
/// loopback all fall outside the range. Pure so every platform's parser
/// shares one definition and it is testable anywhere — no cfg gate:
/// p2p/candidate.rs uses it on every target including Android.
pub(crate) fn is_global_v6(addr: std::net::Ipv6Addr) -> bool {
    let hextet = u16::from_be_bytes([addr.octets()[0], addr.octets()[1]]);
    (0x2000..=0x3FFF).contains(&hextet)
}

#[cfg(all(
    test,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
mod global_v6_tests {
    use super::is_global_v6;

    #[test]
    fn only_2000_3_is_global() {
        for text in [
            "2001:db8::1",
            "240e:391:ebc:2db0::1",
            "2606:4700::1111",
            "3fff::1",
        ] {
            let a: std::net::Ipv6Addr = text.parse().unwrap();
            assert!(is_global_v6(a), "{text} must be global");
        }
        for text in [
            "fe80::1",           // link-local
            "fdfe:dcba:9876::1", // ULA (the fake-ip v6 pool)
            "ff02::1",           // multicast
            "::1",               // loopback
            "::",                // unspecified
        ] {
            let a: std::net::Ipv6Addr = text.parse().unwrap();
            assert!(!is_global_v6(a), "{text} must not be global");
        }
    }
}
