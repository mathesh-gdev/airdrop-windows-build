//! Saved screen-share permission for the Wayland portals (public #2608).
//!
//! The ScreenCast and RemoteDesktop portals ask on every run unless the app
//! asks them to remember the choice (`persist_mode` 2, until revoked) and
//! sends back the `restore_token` the last `Start` returned. KDE keeps no
//! memory of its own, so without this the dialog comes back every time.
//!
//! One token per kind of session and per source:
//!
//! - screencast or screencast plus remote desktop (drive mode): a token from
//!   one never opens the other, so no run gets input control from a
//!   screencast-only answer;
//! - monitor (full screen) or window (Private mode), and a window token is
//!   also kept per `--private` name (its file is named by the SHA-256 of
//!   the whole name): a window picked for one app is never restored for
//!   another app, and never for full screen. `--private pid:N` is never
//!   kept, since a later process with that number is another app.
//!
//! A restored window prints one line with the file to delete to pick again.
//!
//! The tokens live in `~/.freefall/portal-restore/` (folder 0700, files
//! 0600). A token is single-use: every `Start` returns a new one, which
//! replaces it, and a `Start` that returns none removes it. A token the
//! portal rejects is removed and the run asks again.
//!
//! Pure file handling, tested on any OS; the D-Bus calls are in
//! `portal_dbus`.

use std::io::Write;
use std::path::{Path, PathBuf};

/// `persist_mode` 2: the portal remembers the choice until the user revokes
/// it (1 is only while the app runs, 0 never).
pub const PERSIST_UNTIL_REVOKED: u32 = 2;

/// The folder under the Freefall data folder (`~/.freefall`).
pub const DIR: &str = "portal-restore";

/// A longer or odd token is not one a portal gave (they are UUIDs).
const MAX_TOKEN_LEN: usize = 256;

/// Which saved token a run may use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// Drive mode: screencast plus remote desktop in one session.
    pub remote: bool,
    /// Private mode: the `--private` name the window was picked for. None is
    /// full screen (a monitor source).
    pub window_for: Option<String>,
}

impl Key {
    pub fn new(remote: bool, window_for: Option<&str>) -> Key {
        Key {
            remote,
            window_for: window_for.map(str::to_string),
        }
    }

    /// The file name: kind, source and, for a window, the SHA-256 of the
    /// whole `--private` name, so two names never share a file however long
    /// they are, and no name can leave the folder.
    pub fn file_name(&self) -> String {
        let kind = if self.remote { "remote-desktop" } else { "screencast" };
        match &self.window_for {
            None => format!("{kind}-monitor.token"),
            Some(name) => format!(
                "{kind}-window-{}.token",
                freefall_client_core::owner::sha256_hex(name.as_bytes())
            ),
        }
    }

    /// Whether this session's choice is kept at all. `--private pid:N` names
    /// one process, and a later process with the same number is another app,
    /// so its window is never remembered.
    pub fn remembered(&self) -> bool {
        !self
            .window_for
            .as_deref()
            .is_some_and(|name| name.trim().starts_with("pid:"))
    }
}

/// The store a session uses: the default one, or none when the session's
/// choice is not kept (`Key::remembered`).
pub fn store_for(key: &Key) -> Option<Store> {
    if key.remembered() {
        Store::default_location()
    } else {
        None
    }
}

/// Printed when a remembered window was restored without asking: which one,
/// and the file to delete to pick again. None for full screen.
pub fn restored_line(key: &Key, store: &Store) -> Option<String> {
    let name = key.window_for.as_deref()?;
    Some(format!(
        "restored the window you picked before for --private {name}; to pick another one, delete {}",
        store.path(key).display()
    ))
}

/// A token as a portal gives it: short, printable ASCII, no spaces.
pub fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= MAX_TOKEN_LEN && token.bytes().all(|b| b.is_ascii_graphic())
}

/// The saved tokens, in one folder.
#[derive(Debug, Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn at(dir: PathBuf) -> Store {
        Store { dir }
    }

    /// `~/.freefall/portal-restore`, next to the consent file. None without a
    /// home folder: then nothing is saved and the portal asks every run.
    pub fn default_location() -> Option<Store> {
        let consent = freefall_client_core::consent::default_path()?;
        Some(Store::at(consent.parent()?.join(DIR)))
    }

    pub fn path(&self, key: &Key) -> PathBuf {
        self.dir.join(key.file_name())
    }

    /// The saved token for `key`, if one is there and looks like a token.
    pub fn load(&self, key: &Key) -> Option<String> {
        let text = std::fs::read_to_string(self.path(key)).ok()?;
        let token = text.trim();
        valid_token(token).then(|| token.to_string())
    }

    /// Keep `token` for the next run of this kind (replaces the old one).
    pub fn save(&self, key: &Key, token: &str) -> Result<(), String> {
        if !valid_token(token) {
            return Err("the portal returned a restore token that is not one".into());
        }
        private_dir(&self.dir).map_err(|err| format!("restore token folder {}: {err}", self.dir.display()))?;
        let path = self.path(key);
        let tmp = self
            .dir
            .join(format!(".{}.{}.tmp", key.file_name(), std::process::id()));
        let written = write_private(&tmp, token).and_then(|()| std::fs::rename(&tmp, &path));
        if written.is_err() {
            let _ = std::fs::remove_file(&tmp);
        }
        written.map_err(|err| format!("restore token {}: {err}", path.display()))
    }

    /// Forget the token for `key` (rejected, used up, or none returned).
    pub fn forget(&self, key: &Key) {
        let _ = std::fs::remove_file(self.path(key));
    }
}

fn private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        // A folder made before with looser rights is tightened.
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

fn write_private(path: &Path, token: &str) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(token.as_bytes())?;
    file.sync_all()
}

/// The portal call a session is remembered on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// RemoteDesktop.SelectDevices (drive mode only).
    SelectDevices,
    /// ScreenCast.SelectSources.
    SelectSources,
}

/// One option added to a portal call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opt {
    U32(u32),
    Str(String),
}

/// What `step` adds so the portal remembers the choice: `persist_mode` 2,
/// and the saved token when there is one. A remote desktop session is
/// remembered on SelectDevices (the portal ignores, or refuses, persistence
/// on its SelectSources); a screencast-only session on SelectSources.
pub fn options(remote: bool, step: Step, token: Option<&str>) -> Vec<(&'static str, Opt)> {
    let here = match step {
        Step::SelectDevices => remote,
        Step::SelectSources => !remote,
    };
    if !here {
        return Vec::new();
    }
    let mut o = vec![("persist_mode", Opt::U32(PERSIST_UNTIL_REVOKED))];
    if let Some(t) = token.filter(|t| valid_token(t)) {
        o.push(("restore_token", Opt::Str(t.to_string())));
    }
    o
}

/// Start a portal session with the saved token, and keep the one `Start`
/// returns. `attempt` runs the whole portal sequence with the token to send
/// (None: the portal shows its dialog) and returns the session and the new
/// token. A start that fails after sending a token forgets it and, unless
/// the user cancelled, asks once more without it. A token that cannot be
/// saved only means the portal asks next time.
///
/// Returns the session and whether it started from the saved token.
pub fn start_with<S>(
    store: Option<&Store>,
    key: &Key,
    mut attempt: impl FnMut(Option<&str>) -> Result<(S, Option<String>), String>,
) -> Result<(S, bool), String> {
    let saved = store.and_then(|s| s.load(key));
    let mut restored = saved.is_some();
    let result = match attempt(saved.as_deref()) {
        Err(err) if saved.is_some() => {
            if let Some(s) = store {
                s.forget(key);
            }
            if !retry_without_token(true, &err) {
                return Err(err);
            }
            restored = false;
            attempt(None)
        }
        other => other,
    };
    let (session, token) = result?;
    if let Some(s) = store {
        match token {
            Some(t) if s.save(key, &t).is_ok() => {}
            _ => s.forget(key),
        }
    }
    Ok((session, restored))
}

/// Whether a failed start that sent `token` should be tried once more
/// without it: the portal may refuse a stale token outright instead of
/// showing its dialog. A cancelled dialog is the user's answer and is never
/// asked again in the same run.
pub fn retry_without_token(sent_token: bool, error: &str) -> bool {
    sent_token && !error.contains("cancelled")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("freefall-restore-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn a_token_round_trips_and_is_replaced_by_the_next_one() {
        let d = dir("round-trip");
        let store = Store::at(d.join(DIR));
        let key = Key::new(false, None);
        assert_eq!(store.load(&key), None, "nothing saved yet");
        store.save(&key, "first-token").unwrap();
        assert_eq!(store.load(&key).as_deref(), Some("first-token"));
        store.save(&key, "second").unwrap();
        assert_eq!(
            store.load(&key).as_deref(),
            Some("second"),
            "single-use: the new one wins"
        );
        let leftovers: Vec<_> = std::fs::read_dir(d.join(DIR))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(
            leftovers,
            vec!["screencast-monitor.token".to_string()],
            "no temp file left"
        );
        store.forget(&key);
        assert_eq!(store.load(&key), None);
        store.forget(&key);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn the_token_file_is_0600_and_its_folder_0700() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("mode");
        std::fs::create_dir_all(d.join(DIR)).unwrap();
        std::fs::set_permissions(d.join(DIR), std::fs::Permissions::from_mode(0o755)).unwrap();
        let store = Store::at(d.join(DIR));
        let key = Key::new(true, Some("gedit"));
        store.save(&key, "tok").unwrap();
        let file = std::fs::metadata(store.path(&key)).unwrap().permissions().mode();
        assert_eq!(file & 0o777, 0o600, "{file:o}");
        let folder = std::fs::metadata(d.join(DIR)).unwrap().permissions().mode();
        assert_eq!(folder & 0o777, 0o700, "a looser folder is tightened: {folder:o}");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn each_kind_and_source_has_its_own_token() {
        let names: Vec<String> = [
            Key::new(false, None),
            Key::new(true, None),
            Key::new(false, Some("gedit")),
            Key::new(true, Some("gedit")),
            Key::new(false, Some("firefox")),
        ]
        .iter()
        .map(Key::file_name)
        .collect();
        assert_eq!(names[0], "screencast-monitor.token");
        assert_eq!(names[1], "remote-desktop-monitor.token");
        let gedit = freefall_client_core::owner::sha256_hex(b"gedit");
        assert_eq!(names[2], format!("screencast-window-{gedit}.token"));
        assert_eq!(names[3], format!("remote-desktop-window-{gedit}.token"));
        let mut unique = names.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), names.len(), "{names:?}");

        // A window token is never read for full screen, nor for another app.
        let d = dir("separate");
        let store = Store::at(d.join(DIR));
        store.save(&Key::new(false, Some("gedit")), "window-token").unwrap();
        assert_eq!(store.load(&Key::new(false, None)), None);
        assert_eq!(store.load(&Key::new(true, Some("gedit"))), None);
        assert_eq!(store.load(&Key::new(false, Some("firefox"))), None);
        assert_eq!(
            store.load(&Key::new(false, Some("gedit"))).as_deref(),
            Some("window-token")
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn odd_app_names_never_leave_the_folder_or_collide() {
        for name in ["../../etc/passwd", "a/b", ".hidden", "", "Google Chrome", "gedit"] {
            let f = Key::new(false, Some(name)).file_name();
            let hash = f
                .strip_prefix("screencast-window-")
                .and_then(|r| r.strip_suffix(".token"))
                .unwrap();
            assert!(
                hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
                "{name:?}: {f}"
            );
        }
        assert_ne!(
            Key::new(false, Some("a b")).file_name(),
            Key::new(false, Some("a_b")).file_name()
        );
        // The whole name is hashed: names that share their first 64 bytes or
        // more still get their own file.
        let long = "x".repeat(200);
        assert_ne!(
            Key::new(false, Some(&format!("{long}a"))).file_name(),
            Key::new(false, Some(&format!("{long}b"))).file_name()
        );
    }

    #[test]
    fn a_pid_name_is_never_remembered() {
        assert!(Key::new(false, None).remembered());
        assert!(Key::new(true, Some("gedit")).remembered());
        for name in ["pid:42", " pid:7 "] {
            let key = Key::new(false, Some(name));
            assert!(!key.remembered(), "{name}");
            assert!(store_for(&key).is_none(), "no store, so nothing is saved or sent");
        }
        // With no store the portal asks every time and nothing is written.
        let (r, sent) = run(None, &Key::new(false, Some("pid:42")), &[Ok(Some("t"))]);
        assert_eq!(r, Ok(false));
        assert_eq!(sent, vec![None]);
    }

    #[test]
    fn a_restored_window_names_the_file_to_delete() {
        let store = Store::at(PathBuf::from("/h/.freefall").join(DIR));
        let key = Key::new(false, Some("gedit"));
        let line = restored_line(&key, &store).unwrap();
        assert!(line.contains("--private gedit"), "{line}");
        assert!(line.ends_with(&store.path(&key).display().to_string()), "{line}");
        assert_eq!(
            restored_line(&Key::new(false, None), &store),
            None,
            "full screen prints nothing"
        );
    }

    #[test]
    fn a_damaged_token_file_is_no_token() {
        let d = dir("damaged");
        let store = Store::at(d.join(DIR));
        let key = Key::new(false, None);
        std::fs::create_dir_all(d.join(DIR)).unwrap();
        for bad in ["", "  \n", "has space", &"x".repeat(MAX_TOKEN_LEN + 1)] {
            std::fs::write(store.path(&key), bad).unwrap();
            assert_eq!(store.load(&key), None, "{bad:?}");
        }
        std::fs::write(store.path(&key), "tok\n").unwrap();
        assert_eq!(store.load(&key).as_deref(), Some("tok"), "a trailing newline is fine");
        assert!(store.save(&key, "has space").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn persistence_goes_on_select_devices_for_drive_and_select_sources_otherwise() {
        let persist = ("persist_mode", Opt::U32(2));
        let token = ("restore_token", Opt::Str("tok".into()));
        // Screencast only (full screen or Private mode).
        assert_eq!(options(false, Step::SelectDevices, Some("tok")), vec![]);
        assert_eq!(options(false, Step::SelectSources, None), vec![persist.clone()]);
        assert_eq!(
            options(false, Step::SelectSources, Some("tok")),
            vec![persist.clone(), token.clone()]
        );
        // Drive mode: remote desktop plus screencast in one session.
        assert_eq!(options(true, Step::SelectSources, Some("tok")), vec![]);
        assert_eq!(options(true, Step::SelectDevices, None), vec![persist.clone()]);
        assert_eq!(options(true, Step::SelectDevices, Some("tok")), vec![persist, token]);
        // A damaged token is never sent.
        assert_eq!(options(false, Step::SelectSources, Some("a b")).len(), 1);
    }

    /// Runs `start_with` against a fake portal that answers each attempt
    /// from a script: the result, and the token each attempt sent.
    fn run(
        store: Option<&Store>,
        key: &Key,
        answers: &[Result<Option<&str>, &str>],
    ) -> (Result<bool, String>, Vec<Option<String>>) {
        let mut sent = Vec::new();
        let mut answers = answers.iter();
        let result = start_with(store, key, |token| {
            sent.push(token.map(str::to_string));
            match answers.next().expect("one answer per attempt") {
                Ok(next) => Ok(((), next.map(str::to_string))),
                Err(e) => Err(e.to_string()),
            }
        });
        (result.map(|((), restored)| restored), sent)
    }

    #[test]
    fn the_first_run_asks_and_the_next_run_restores() {
        let d = dir("flow");
        let store = Store::at(d.join(DIR));
        let key = Key::new(false, None);
        let (r, sent) = run(Some(&store), &key, &[Ok(Some("t1"))]);
        assert_eq!(r, Ok(false), "nothing restored");
        assert_eq!(sent, vec![None], "first run: no token, the dialog shows");
        assert_eq!(store.load(&key).as_deref(), Some("t1"));
        let (r, sent) = run(Some(&store), &key, &[Ok(Some("t2"))]);
        assert_eq!(r, Ok(true), "restored from the saved token");
        assert_eq!(sent, vec![Some("t1".to_string())], "second run sends it");
        assert_eq!(store.load(&key).as_deref(), Some("t2"), "and keeps the new one");
        // A start that returns no token (the user did not tick remember).
        assert!(run(Some(&store), &key, &[Ok(None)]).0.is_ok());
        assert_eq!(store.load(&key), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_rejected_token_is_dropped_and_the_portal_asks_again() {
        let d = dir("rejected");
        let store = Store::at(d.join(DIR));
        let key = Key::new(false, Some("gedit"));
        store.save(&key, "stale").unwrap();
        let (r, sent) = run(
            Some(&store),
            &key,
            &[Err("the portal request failed"), Ok(Some("fresh"))],
        );
        assert_eq!(r, Ok(false), "asked again, so not restored");
        assert_eq!(sent, vec![Some("stale".to_string()), None]);
        assert_eq!(store.load(&key).as_deref(), Some("fresh"));

        // Rejected, and the second ask fails too: the error, no token kept.
        let (r, sent) = run(Some(&store), &key, &[Err("refused"), Err("the portal request failed")]);
        assert_eq!(r.unwrap_err(), "the portal request failed");
        assert_eq!(sent.len(), 2);
        assert_eq!(store.load(&key), None);

        // A cancelled dialog is the user's no: dropped, never asked again.
        store.save(&key, "stale").unwrap();
        let (r, sent) = run(Some(&store), &key, &[Err("the user cancelled the portal dialog")]);
        assert!(r.unwrap_err().contains("cancelled"));
        assert_eq!(sent.len(), 1);
        assert_eq!(store.load(&key), None);

        // Without a saved token a failure is not retried.
        let (r, sent) = run(Some(&store), &key, &[Err("the portal request failed")]);
        assert!(r.is_err());
        assert_eq!(sent.len(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn without_a_home_folder_the_portal_just_asks() {
        let (r, sent) = run(None, &Key::new(false, None), &[Ok(Some("t"))]);
        assert!(r.is_ok());
        assert_eq!(sent, vec![None]);
    }

    #[test]
    fn a_refused_token_is_retried_without_it_but_a_cancel_is_final() {
        assert!(retry_without_token(true, "the portal request failed"));
        assert!(retry_without_token(
            true,
            "portal: org.freedesktop.portal.Error.InvalidArgument: bad token"
        ));
        assert!(!retry_without_token(true, "the user cancelled the portal dialog"));
        assert!(
            !retry_without_token(false, "the portal request failed"),
            "no token, nothing to drop"
        );
    }
}
