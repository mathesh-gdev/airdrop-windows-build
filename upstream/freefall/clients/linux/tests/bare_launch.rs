use std::net::TcpListener;
use std::process::Command;

/// The menu entry runs the client with no arguments. Without --text it only
/// checks the connection: it must not build the real screen backends (on
/// Wayland that opens the screen-share dialog) before it even reaches the
/// brain. With no brain listening, the only error is the connection's.
#[test]
fn a_run_without_text_builds_no_screen_backend() {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let out = Command::new(env!("CARGO_BIN_EXE_freefall-linux"))
        .args(["--brain", &format!("ws://127.0.0.1:{port}/v1/session")])
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("cannot reach the brain"), "{stderr}");
    assert!(!stderr.contains("Freefall is sharing"), "{stderr}");
}
