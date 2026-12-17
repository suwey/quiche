/// Full build identity: crate version + the git hash the binary was built
/// from (captured at compile time by build.rs, `-dirty` when the tree had
/// uncommitted changes). Same value as `-V`, the engine's /version endpoint,
/// and the Android versionName.
pub const VERSION: &str =
    concat!(env!("CARGO_PKG_VERSION"), "+", env!("ANYWHERE_GIT_HASH"));

pub mod android;
pub mod cache;
pub mod certpin;
pub mod command;
pub mod config;
pub mod connection;
pub mod crash_report;
pub mod context;
pub mod crypto;
pub mod dns;
pub mod ech;
pub mod fingerprint;
pub mod http_client;
pub mod inbound;
pub mod netinfo;
pub mod obfuscation;
pub mod openrung;
pub mod outbound;
pub mod p2p;
pub mod protocol;
pub mod relay;
pub mod rules;
pub mod runner;
pub mod sniff;
pub mod subscription;
pub mod tlsfragment;
pub mod tlsresume;
pub mod transport;
pub mod ui;
pub mod wssfront;

// Re-export the core entry point so both the desktop binary (main.rs)
// and the Android JNI bridge (android/jni.rs) can call the same code.
pub use crate::runner::run;

/// Send SIGINT to our own process so Drop handlers run before exit.
/// Call this instead of `std::process::exit()` when cleanup matters
/// (TUN interface deletion, route/DNS restoration, etc.).
#[cfg(not(target_os = "android"))]
pub fn graceful_shutdown() {
    use std::process::Command;
    let pid = std::process::id();
    let _ = Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status();
}

/// On Android, graceful shutdown is handled by the JNI layer (Kotlin
/// VpnService destroys the TUN interface). This is a no-op stub.
#[cfg(target_os = "android")]
pub fn graceful_shutdown() {}
