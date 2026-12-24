//! The user's input, watched without consuming it, for the core runner's
//! `RunHooks.user_events`.
//!
//! X11: XInput2 raw events on the root window (every key, button and motion,
//! whatever window has focus). Events from an XTest device are the agent's
//! own (drive mode posts through XTest), so they carry `EVENT_TAG` and the
//! arbiter ignores them.
//!
//! Wayland: a client can not see global keys. The GlobalShortcuts portal
//! binds a stop shortcut the user confirms in the compositor; any activation
//! stops everything at once.
//!
//! Both: the stop file and SIGUSR1 (`stopfile`), which need nothing from
//! the desktop, run next to those and alone where they did not start.
//!
//! The OS side runs on its own thread and sends here through a channel.

use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::Instant;

use freefall_client_core::safety::{EVENT_TAG, UserEvent, UserEventKind};

/// XInput2 raw event types (XI2.h).
pub const XI_RAW_KEY_PRESS: u16 = 13;
pub const XI_RAW_KEY_RELEASE: u16 = 14;
pub const XI_RAW_BUTTON_PRESS: u16 = 15;
pub const XI_RAW_BUTTON_RELEASE: u16 = 16;
pub const XI_RAW_MOTION: u16 = 17;

/// One raw XI2 event to a user event. `escape` are the keycodes that carry
/// the Escape keysym; `xtest` the XTest slave device ids.
pub fn from_raw(evtype: u16, detail: u32, sourceid: u16, escape: &[u32], xtest: &[u16], t: f64) -> Option<UserEvent> {
    let kind = match evtype {
        XI_RAW_KEY_PRESS => UserEventKind::KeyDown {
            escape: escape.contains(&detail),
        },
        XI_RAW_KEY_RELEASE => UserEventKind::KeyUp,
        XI_RAW_BUTTON_PRESS if (4..=7).contains(&detail) => UserEventKind::Scroll,
        XI_RAW_BUTTON_PRESS => UserEventKind::MouseDown,
        XI_RAW_BUTTON_RELEASE if (4..=7).contains(&detail) => return None,
        XI_RAW_BUTTON_RELEASE => UserEventKind::MouseUp,
        XI_RAW_MOTION => UserEventKind::MouseMove,
        _ => return None,
    };
    let tag = if xtest.contains(&sourceid) { EVENT_TAG } else { 0 };
    Some(UserEvent { kind, tag, t })
}

/// XTest devices are named "Virtual core XTEST pointer" / "... keyboard".
pub fn is_xtest_device(name: &str) -> bool {
    name.contains("XTEST")
}

/// Shortcut id bound through the GlobalShortcuts portal.
pub const STOP_SHORTCUT_ID: &str = "freefall-stop";
pub const STOP_SHORTCUT_TRIGGER: &str = "LOGO+Escape";

/// What the OS side sends to the session.
#[derive(Debug, Clone, PartialEq)]
pub enum Signal {
    /// A key, button or pointer event: Esc twice and user takeover are the
    /// core arbiter's call.
    User(UserEvent),
    /// The stop shortcut: stop everything at once.
    Stop,
}

pub fn shortcut_activated(id: &str) -> Option<Signal> {
    (id == STOP_SHORTCUT_ID).then_some(Signal::Stop)
}

/// The stop shortcut only counts when the compositor says which keys trigger
/// it (`trigger_description` from BindShortcuts): a binding the user never
/// confirmed, or one with no keys, is no way to stop the agent.
pub fn bound_trigger(shortcuts: &[(String, String)]) -> Result<String, String> {
    shortcuts
        .iter()
        .find(|(id, trigger)| id == STOP_SHORTCUT_ID && !trigger.trim().is_empty())
        .map(|(_, trigger)| trigger.trim().to_string())
        .ok_or_else(|| "the compositor bound no keys to the stop shortcut".into())
}

/// The app id Freefall registers with the portal before binding the stop
/// shortcut (public #906): GNOME refuses BindShortcuts from an unregistered
/// host app with "An app id is required". The portal accepts an id only when
/// a `.desktop` file of that basename is installed, so FREEFALL_APP_ID names
/// another one (for example the id a package manager gave the AppImage).
pub const DEFAULT_APP_ID: &str = "ai.freefall.app";

pub fn app_id(env: Option<String>) -> String {
    env.map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_APP_ID.into())
}

/// Registering is best-effort: portals before xdg-desktop-portal 1.19 have
/// no Registry, and KDE and wlroots bind shortcuts without one. Only when
/// binding then fails does the registration error matter, so it is added
/// to the bind error instead of stopping the monitor on its own.
pub fn bind_error(err: String, app_id: &str, registered: &Result<(), String>) -> String {
    match registered {
        Ok(()) => err,
        Err(why) => format!(
            "{err}; registering the portal app id {app_id:?} failed ({why}): install {app_id}.desktop \
             or set FREEFALL_APP_ID to the id of an installed .desktop file"
        ),
    }
}

/// Two Escape presses at the same instant: the core arbiter's "Esc twice",
/// which stops everything. How a stop reaches the session through
/// `RunHooks.user_events`.
pub fn stop_events(t: f64) -> [UserEvent; 2] {
    let esc = UserEvent {
        kind: UserEventKind::KeyDown { escape: true },
        tag: 0,
        t,
    };
    [esc, esc]
}

/// One OS side's channel, and whether its death was reported.
#[derive(Debug)]
struct Source {
    rx: Receiver<Signal>,
    dead: bool,
}

/// The session's end of the monitor threads (Esc twice or the stop
/// shortcut, and the stop file; see [`ChannelMonitor::join`]). A thread that
/// dies (lost X connection, portal closed) is reported as a stop, even while
/// another one still runs: the user may be counting on the one that died.
#[derive(Debug)]
pub struct ChannelMonitor {
    sources: Vec<Source>,
    start: Instant,
    /// `idle()` keeps its own sender, so the channel never disconnects.
    _keep: Option<Sender<Signal>>,
}

impl ChannelMonitor {
    pub fn new() -> (ChannelMonitor, Sender<Signal>) {
        let (tx, rx) = channel();
        (
            ChannelMonitor {
                sources: vec![Source { rx, dead: false }],
                start: Instant::now(),
                _keep: None,
            },
            tx,
        )
    }

    /// A monitor with no OS side, for modes that post nothing (dry-run,
    /// Guide) when no real monitor could start: it never reports anything,
    /// in particular never a disconnect (which would read as a stop).
    pub fn idle() -> ChannelMonitor {
        let (tx, rx) = channel();
        ChannelMonitor {
            sources: vec![Source { rx, dead: false }],
            start: Instant::now(),
            _keep: Some(tx),
        }
    }

    /// One monitor over every OS side that started. Join only monitors whose
    /// thread is running: one that failed to start has dropped its sender,
    /// and would read as a stop at once.
    pub fn join(monitors: Vec<ChannelMonitor>) -> Option<ChannelMonitor> {
        let mut it = monitors.into_iter();
        let mut first = it.next()?;
        for m in it {
            first.sources.extend(m.sources);
            if first._keep.is_none() {
                first._keep = m._keep;
            }
        }
        Some(first)
    }

    /// Events since the last call, for `RunHooks.user_events`. Never blocks.
    pub fn drain(&mut self) -> Vec<UserEvent> {
        let t = self.start.elapsed().as_secs_f64();
        let mut out = Vec::new();
        for s in &mut self.sources {
            loop {
                match s.rx.try_recv() {
                    Ok(Signal::User(e)) => out.push(e),
                    Ok(Signal::Stop) => out.extend(stop_events(t)),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        if !s.dead {
                            s.dead = true;
                            out.extend(stop_events(t));
                        }
                        break;
                    }
                }
            }
        }
        out
    }
}

/// The ways to stop this run, printed plainly at its start.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StopMethods {
    /// X11: Esc twice, from XInput2 raw events.
    pub esc_twice: bool,
    /// Wayland: the keys the compositor bound to the stop shortcut.
    pub shortcut: Option<String>,
    /// `freefall-linux stop`, which writes this file.
    pub stop_file: Option<std::path::PathBuf>,
    /// SIGUSR1 to this process id.
    pub signal_pid: Option<u32>,
    /// Why a method that usually works here did not start (the stop
    /// shortcut's portal error, a missing XInput2).
    pub missing: Vec<String>,
}

impl StopMethods {
    /// Each active method, in plain words.
    pub fn active(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.esc_twice {
            out.push("press Esc twice".to_string());
        }
        if let Some(keys) = &self.shortcut {
            out.push(format!("press the stop shortcut ({keys})"));
        }
        if let Some(path) = &self.stop_file {
            out.push(format!(
                "run `freefall-linux stop` (or `freefall stop`; it creates {})",
                path.display()
            ));
        }
        if let Some(pid) = self.signal_pid {
            out.push(format!("run `kill -USR1 {pid}`"));
        }
        out
    }

    /// The lines printed at the start of a run: what stops it, and why a
    /// usual way is missing.
    pub fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self.active().as_slice() {
            [] => out.push("stop: no way to stop the agent is active".to_string()),
            active => out.push(format!("stop: {}", active.join("; or "))),
        }
        for why in &self.missing {
            out.push(format!("stop: not available: {why}"));
        }
        out
    }

    /// For the sharing line after the yes.
    pub fn sentence(&self) -> String {
        match self.active().as_slice() {
            [] => "Nothing can stop the agent except closing this terminal.".to_string(),
            active => format!("To stop everything, {}.", active.join(", or ")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_portal_app_id_defaults_and_can_be_overridden() {
        assert_eq!(app_id(None), DEFAULT_APP_ID);
        assert_eq!(app_id(Some("  ".into())), DEFAULT_APP_ID);
        assert_eq!(app_id(Some("io.example.Freefall".into())), "io.example.Freefall");
    }

    #[test]
    fn a_failed_registration_is_named_only_when_binding_fails() {
        // public #906: GNOME refuses BindShortcuts with "An app id is required".
        let bind = "An app id is required".to_string();
        assert_eq!(bind_error(bind.clone(), DEFAULT_APP_ID, &Ok(())), bind);
        let e = bind_error(bind, "ai.freefall.app", &Err("App info not found".into()));
        assert!(e.starts_with("An app id is required; registering"), "{e}");
        assert!(
            e.contains("ai.freefall.app.desktop") && e.contains("FREEFALL_APP_ID"),
            "{e}"
        );
    }
    use freefall_client_core::safety::{Decision, InputArbiter};

    #[test]
    fn raw_events_map_and_xtest_is_tagged() {
        let esc = [9];
        let key = from_raw(XI_RAW_KEY_PRESS, 9, 3, &esc, &[4, 5], 1.0).unwrap();
        assert_eq!((key.kind, key.tag), (UserEventKind::KeyDown { escape: true }, 0));
        let ours = from_raw(XI_RAW_KEY_PRESS, 9, 5, &esc, &[4, 5], 1.0).unwrap();
        assert_eq!(ours.tag, EVENT_TAG);
        assert_eq!(
            from_raw(XI_RAW_KEY_PRESS, 38, 3, &esc, &[], 1.0).unwrap().kind,
            UserEventKind::KeyDown { escape: false }
        );
        assert_eq!(
            from_raw(XI_RAW_BUTTON_PRESS, 4, 3, &esc, &[], 1.0).unwrap().kind,
            UserEventKind::Scroll
        );
        assert_eq!(from_raw(XI_RAW_BUTTON_RELEASE, 5, 3, &esc, &[], 1.0), None);
        assert_eq!(
            from_raw(XI_RAW_BUTTON_PRESS, 1, 3, &esc, &[], 1.0).unwrap().kind,
            UserEventKind::MouseDown
        );
        assert_eq!(
            from_raw(XI_RAW_MOTION, 0, 3, &esc, &[], 1.0).unwrap().kind,
            UserEventKind::MouseMove
        );
        assert_eq!(from_raw(2, 0, 3, &esc, &[], 1.0), None);
        assert!(is_xtest_device("Virtual core XTEST keyboard"));
        assert!(!is_xtest_device("AT Translated Set 2 keyboard"));
    }

    fn kills(events: &[UserEvent], arbiter: &mut InputArbiter) -> bool {
        events.iter().any(|e| arbiter.observe(*e, true) == Decision::KillAll)
    }

    #[test]
    fn a_stop_or_a_dead_thread_is_esc_twice_to_the_core() {
        let (mut m, tx) = ChannelMonitor::new();
        assert!(m.drain().is_empty());
        let user = from_raw(XI_RAW_KEY_PRESS, 38, 3, &[9], &[], 0.1).unwrap();
        tx.send(Signal::User(user)).unwrap();
        assert_eq!(m.drain(), vec![user]);
        // A single real Esc earlier does not change the outcome.
        let mut a = InputArbiter::new();
        assert!(!kills(
            &[UserEvent {
                kind: UserEventKind::KeyDown { escape: true },
                tag: 0,
                t: 99.0
            }],
            &mut a
        ));
        tx.send(shortcut_activated(STOP_SHORTCUT_ID).unwrap()).unwrap();
        assert!(kills(&m.drain(), &mut a), "the stop shortcut stops everything");
        assert_eq!(shortcut_activated("other"), None);
        drop(tx);
        assert!(
            kills(&m.drain(), &mut InputArbiter::new()),
            "a dead monitor stops everything"
        );
        assert!(m.drain().is_empty(), "reported once");
    }

    #[test]
    fn a_joined_monitor_hears_every_side_and_a_dead_one_still_stops() {
        let (keys, keys_tx) = ChannelMonitor::new();
        let (file, file_tx) = ChannelMonitor::new();
        let mut m = ChannelMonitor::join(vec![keys, file]).unwrap();
        assert!(m.drain().is_empty());
        // Esc twice from the X11 side still stops through the core arbiter.
        let esc = from_raw(XI_RAW_KEY_PRESS, 9, 3, &[9], &[], 0.1).unwrap();
        keys_tx.send(Signal::User(esc)).unwrap();
        keys_tx.send(Signal::User(esc)).unwrap();
        assert!(kills(&m.drain(), &mut InputArbiter::new()), "Esc twice");
        // The stop file side.
        file_tx.send(Signal::Stop).unwrap();
        assert!(kills(&m.drain(), &mut InputArbiter::new()), "stop file");
        // The shortcut thread dies while the file watcher runs: still a stop.
        drop(keys_tx);
        assert!(kills(&m.drain(), &mut InputArbiter::new()), "a dead side stops");
        assert!(m.drain().is_empty(), "reported once");
        drop(file_tx);
        assert!(kills(&m.drain(), &mut InputArbiter::new()));
        assert!(ChannelMonitor::join(Vec::new()).is_none());
    }

    #[test]
    fn the_stop_methods_are_named_plainly() {
        let none = StopMethods::default();
        assert_eq!(none.lines(), vec!["stop: no way to stop the agent is active"]);
        let x11 = StopMethods {
            esc_twice: true,
            stop_file: Some("/home/u/.freefall/stop".into()),
            signal_pid: Some(42),
            ..Default::default()
        };
        assert_eq!(
            x11.lines(),
            vec![
                "stop: press Esc twice; or run `freefall-linux stop` (or `freefall stop`; it creates \
                 /home/u/.freefall/stop); or run `kill -USR1 42`"
            ]
        );
        let hyprland = StopMethods {
            stop_file: Some("/s".into()),
            missing: vec!["the stop shortcut: the compositor bound no keys to the stop shortcut".into()],
            ..Default::default()
        };
        let lines = hyprland.lines();
        assert_eq!(lines.len(), 2);
        assert!(
            lines[1].starts_with("stop: not available: the stop shortcut"),
            "{lines:?}"
        );
        let gnome = StopMethods {
            shortcut: Some("Super+Escape".into()),
            ..Default::default()
        };
        assert_eq!(
            gnome.sentence(),
            "To stop everything, press the stop shortcut (Super+Escape)."
        );
    }

    #[test]
    fn an_idle_monitor_never_reports_a_stop() {
        let mut m = ChannelMonitor::idle();
        for _ in 0..5 {
            assert!(m.drain().is_empty(), "no disconnect, no Esc twice");
        }
    }

    #[test]
    fn the_stop_shortcut_needs_keys_the_compositor_bound() {
        let s = |id: &str, t: &str| (id.to_string(), t.to_string());
        assert_eq!(
            bound_trigger(&[s(STOP_SHORTCUT_ID, "Super+Escape")]),
            Ok("Super+Escape".into())
        );
        assert!(bound_trigger(&[s(STOP_SHORTCUT_ID, "  ")]).is_err());
        assert!(bound_trigger(&[s("other", "Ctrl+Q")]).is_err());
        assert!(bound_trigger(&[]).is_err());
    }
}
