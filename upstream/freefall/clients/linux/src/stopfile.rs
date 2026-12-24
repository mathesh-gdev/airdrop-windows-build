//! A stop that works on every desktop: `freefall-linux stop`, the stop file
//! it writes, or SIGUSR1 to the client (public #820, #2297, #2417, #2392).
//!
//! On Wayland the only global key a client can get is the GlobalShortcuts
//! portal's, and some desktops never give it one: GNOME before 48 has no
//! such portal, GNOME refuses an app without an installed .desktop file
//! ("An app id is required"), and Hyprland ignores `preferred_trigger` and
//! binds no keys. Without a way to stop, Background mode was refused there.
//!
//! This stop needs nothing from the compositor. While a run is going, the
//! client watches `~/.freefall/stop` and SIGUSR1:
//!
//! - `freefall-linux stop` (or `Freefall.AppImage stop`) creates the file
//!   new (0600, never through an existing file or link) in `~/.freefall`,
//!   which it makes 0700 or tightens to 0700; bind it to a key in the
//!   desktop's own keyboard settings, or run it from another terminal;
//! - `kill -USR1 <pid>` (the pid is printed at start).
//!
//! Either one stops everything at once, like Esc twice. A stop file left
//! from before the run is removed when the run starts, so it never stops a
//! new run by itself.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::time::Duration;

use crate::monitor::Signal;

/// The file name under the Freefall data folder (`~/.freefall`).
pub const FILE: &str = "stop";

/// How often the watcher looks at the file and the signal.
pub const POLL: Duration = Duration::from_millis(100);

/// `~/.freefall/stop`, next to the consent file. None without a home folder.
pub fn default_path() -> Option<PathBuf> {
    let consent = freefall_client_core::consent::default_path()?;
    Some(consent.parent()?.join(FILE))
}

/// `freefall-linux stop`: ask the running client to stop.
///
/// The file is only ever created new (`create_new`, O_EXCL), never opened:
/// O_EXCL does not follow a symlink, so a link planted at the path fails
/// instead of emptying or creating its target. A regular file already there
/// is a stop already asked for; anything else there is refused.
pub fn request_stop(path: &Path) -> Result<(), String> {
    let dir = path.parent().ok_or("the stop file has no folder")?;
    private_dir(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => match std::fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_file() => Ok(()),
            _ => Err(format!(
                "{} is there and is not a regular file (a link?); remove it and try again",
                path.display()
            )),
        },
        Err(err) => Err(format!("{}: {err}", path.display())),
    }
}

/// The Freefall data folder, made 0700 if new and tightened to 0700 if an
/// older one was looser (as `restore` does).
fn private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Set by the SIGUSR1 handler; the watcher turns it into a stop.
static SIGNALLED: AtomicBool = AtomicBool::new(false);

/// SIGUSR1's number on this OS.
#[cfg(target_os = "linux")]
pub const SIGUSR1: i32 = 10;
#[cfg(not(target_os = "linux"))]
pub const SIGUSR1: i32 = 30;

#[cfg(unix)]
mod sys {
    unsafe extern "C" {
        /// libc's `signal` (glibc and musl: the handler stays installed).
        pub fn signal(signum: i32, handler: usize) -> usize;
    }
    /// `SIG_ERR`.
    pub const SIG_ERR: usize = usize::MAX;
}

#[cfg(unix)]
extern "C" fn on_sigusr1(_: i32) {
    // Only an atomic store: safe in a signal handler.
    SIGNALLED.store(true, Ordering::SeqCst);
}

/// Install the SIGUSR1 handler. Until then SIGUSR1 would end the process,
/// which also stops the agent, so a signal is never lost either way.
pub fn install_signal() -> Result<(), String> {
    #[cfg(unix)]
    {
        let handler: extern "C" fn(i32) = on_sigusr1;
        // SAFETY: `on_sigusr1` only stores to an atomic.
        let old = unsafe { sys::signal(SIGUSR1, handler as usize) };
        if old == sys::SIG_ERR {
            return Err("could not install the SIGUSR1 handler".into());
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        Err("no SIGUSR1 on this OS".into())
    }
}

/// One look: a stop file there (removed, so the next run is not stopped by
/// it) or a signal since the last look.
pub fn check(path: &Path, signal: Option<&AtomicBool>) -> bool {
    let file = std::fs::remove_file(path).is_ok();
    let signalled = signal.is_some_and(|s| s.swap(false, Ordering::SeqCst));
    file || signalled
}

/// Watch `path` (and SIGUSR1 when `signal` is set) on a thread, sending a
/// stop for each request. A stop file from before is removed first; if it
/// can not be, this fails, so the file is never one the run can not see.
pub fn watch(path: PathBuf, signal: bool, tx: Sender<Signal>) -> Result<(), String> {
    let dir = path.parent().ok_or("the stop file has no folder")?;
    private_dir(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("old stop file {}: {err}", path.display())),
    }
    let flag: Option<&'static AtomicBool> = if signal {
        install_signal()?;
        SIGNALLED.store(false, Ordering::SeqCst);
        Some(&SIGNALLED)
    } else {
        None
    };
    std::thread::Builder::new()
        .name("freefall-stop-file".into())
        .spawn(move || {
            loop {
                if check(&path, flag) && tx.send(Signal::Stop).is_err() {
                    return;
                }
                std::thread::sleep(POLL);
            }
        })
        .map_err(|err| format!("stop file thread: {err}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::ChannelMonitor;
    use std::time::Instant;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("freefall-stopfile-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn wait_for_stop(m: &mut ChannelMonitor) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if !m.drain().is_empty() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        false
    }

    #[test]
    fn freefall_linux_stop_reaches_the_watcher_and_is_used_once() {
        let d = dir("request");
        let path = d.join(".freefall").join(FILE);
        let (mut m, tx) = ChannelMonitor::new();
        watch(path.clone(), false, tx).unwrap();
        std::thread::sleep(POLL * 2);
        assert!(m.drain().is_empty(), "nothing asked yet");
        request_stop(&path).unwrap();
        assert!(wait_for_stop(&mut m), "the stop file stops the run");
        std::thread::sleep(POLL * 3);
        assert!(!path.exists(), "the watcher removed it");
        assert!(m.drain().is_empty(), "one request, one stop");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_stop_file_left_from_before_does_not_stop_a_new_run() {
        let d = dir("stale");
        let path = d.join(".freefall").join(FILE);
        request_stop(&path).unwrap();
        let (mut m, tx) = ChannelMonitor::new();
        watch(path.clone(), false, tx).unwrap();
        std::thread::sleep(POLL * 3);
        assert!(m.drain().is_empty(), "removed at start, not a stop");
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn the_stop_file_and_its_folder_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("mode");
        let path = d.join(".freefall").join(FILE);
        request_stop(&path).unwrap();
        let file = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(file & 0o077, 0, "{file:o}");
        let folder = std::fs::metadata(path.parent().unwrap()).unwrap().permissions().mode();
        assert_eq!(folder & 0o077, 0, "{folder:o}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_planted_link_never_empties_its_target_and_a_looser_folder_is_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("link");
        let folder = d.join(".freefall");
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
        let victim = d.join("victim.txt");
        std::fs::write(&victim, "keep me").unwrap();
        let path = folder.join(FILE);
        std::os::unix::fs::symlink(&victim, &path).unwrap();
        let err = request_stop(&path).unwrap_err();
        assert!(err.contains("not a regular file"), "{err}");
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep me");
        let mode = std::fs::metadata(&folder).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700, "{mode:o}");
        // A dangling link is refused too, and creates nothing at its target.
        std::fs::remove_file(&path).unwrap();
        let missing = d.join("created-through-link");
        std::os::unix::fs::symlink(&missing, &path).unwrap();
        assert!(request_stop(&path).is_err());
        assert!(!missing.exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn asking_twice_before_the_run_looks_is_one_stop() {
        let d = dir("twice");
        let path = d.join(".freefall").join(FILE);
        request_stop(&path).unwrap();
        request_stop(&path).unwrap();
        assert!(check(&path, None));
        assert!(!check(&path, None));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_signal_is_a_stop_and_is_taken_once() {
        let flag = AtomicBool::new(false);
        let d = dir("signal");
        let path = d.join(FILE);
        assert!(!check(&path, Some(&flag)));
        flag.store(true, Ordering::SeqCst);
        assert!(check(&path, Some(&flag)));
        assert!(!check(&path, Some(&flag)), "taken");
        assert!(!check(&path, None));
    }

    #[cfg(unix)]
    #[test]
    fn sigusr1_sets_the_flag_once_the_handler_is_installed() {
        unsafe extern "C" {
            fn raise(sig: i32) -> i32;
        }
        install_signal().unwrap();
        // SAFETY: the handler is installed, so the signal only sets the flag.
        assert_eq!(unsafe { raise(SIGUSR1) }, 0);
        let deadline = Instant::now() + Duration::from_secs(2);
        while !SIGNALLED.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(SIGNALLED.swap(false, Ordering::SeqCst));
    }

    #[test]
    fn a_dead_watcher_still_reads_as_a_stop() {
        // The watcher thread holds the only sender: if it ever ends, the
        // monitor reports a stop, as for the other monitors.
        let (mut m, tx) = ChannelMonitor::new();
        drop(tx);
        assert!(!m.drain().is_empty());
    }
}
