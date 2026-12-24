//! Freefall client for Linux.
//!
//! The session, protocol, safety and privacy rules come from
//! `freefall-client-core`. This crate adds the Linux backends:
//!
//! - X11 ([`x11`]): full screen from the root window (the default); Private
//!   mode pastes only the bound process's own window pixmaps (Composite,
//!   `_NET_WM_PID` plus the /proc start time) onto a black frame, and fails
//!   closed: a window shows only after the Damage extension reports the app
//!   drew into it. Drive-mode input with XTest. Esc twice from XInput2 raw events.
//! - Wayland ([`portal_dbus`]): the ScreenCast portal (monitor source for full
//!   screen, window source for Private mode) with frames from PipeWire
//!   (`pipewire` feature); the user's choice is remembered with a restore
//!   token ([`restore`]); drive-mode input through the RemoteDesktop portal;
//!   the GlobalShortcuts portal binds a stop shortcut that stops everything.
//! - A stop on any desktop ([`stopfile`]): `freefall-linux stop` or SIGUSR1,
//!   for desktops that bind no stop shortcut (GNOME without an app id or
//!   before 48, Hyprland).
//! - Accessibility on both ([`atspi`], [`ax`], [`atspi_dbus`]): AT-SPI over
//!   D-Bus, only the target's own connections (pid plus start time), checked
//!   again for every bus name met while walking. Background mode acts through
//!   Action, EditableText and Component.GrabFocus, never the pointer. Password
//!   text is never read: the field is listed by role and frame only, and only
//!   focused by element. Full-screen sessions do not touch AT-SPI at all.
//!
//! `platform: "linux"` in session.create comes from the client name (core
//! `platform_of`). User input reaches the session through the core runner's
//! `RunHooks.user_events`; acting modes are refused without a working stop
//! monitor.
//!
//! Everything OS-specific is behind `cfg(target_os = "linux")`; the rules
//! (pixels, ownership, paint tracking, the AT-SPI walk, key maps, event
//! mapping, portal parsing) are pure and tested on any OS.

pub mod atspi;
pub mod ax;
pub mod display;
pub mod input;
pub mod keysyms;
pub mod monitor;
pub mod pixels;
pub mod portal;
pub mod proc;
pub mod restore;
pub mod stopfile;
pub mod target;
pub mod windows;

#[cfg(target_os = "linux")]
pub mod atspi_dbus;
#[cfg(target_os = "linux")]
pub mod portal_dbus;
#[cfg(all(target_os = "linux", feature = "pipewire"))]
pub mod pw;
#[cfg(target_os = "linux")]
pub mod x11;

use freefall_client_core::backend::Backends;
use freefall_client_core::consent::Gate;
use freefall_client_core::fakes;
use freefall_client_core::privacy::TargetBinding;
use freefall_client_core::protocol::Mode;
use freefall_client_core::runner::{self, Args, FAKE_TARGET, RunHooks};
use freefall_client_core::session::UserMonitor;

use crate::monitor::{ChannelMonitor, StopMethods};

pub const CLIENT_NAME: &str = concat!(
    "freefall-linux/",
    env!("CARGO_PKG_VERSION_MAJOR"),
    ".",
    env!("CARGO_PKG_VERSION_MINOR")
);

/// Shown before the first frame: what is shared, with whom, and how to stop
/// (the methods that are active in this run).
pub fn disclosure(a: &Args, stops: &StopMethods) -> String {
    let what = match &a.private {
        Some(name) => format!("only the windows of {name} (Private mode)"),
        None => "your full screen (display 1)".into(),
    };
    format!(
        "Freefall is sharing {what} with the brain at {} until this run ends. {}",
        a.brain,
        stops.sentence()
    )
}

/// The real backends for one run, with the app instance `--private` resolved
/// to and the user-input monitor (None when none could start).
pub struct Real {
    pub backends: Backends,
    pub target: Option<TargetBinding>,
    pub monitor: Option<ChannelMonitor>,
    /// Why no monitor started; folded into the "needs a way to stop" refusal
    /// so a portal error (for example "An app id is required") is visible.
    pub monitor_error: Option<String>,
    /// What can stop this run, printed at its start.
    pub stops: StopMethods,
}

/// Acting modes need a way for the user to stop the agent.
pub fn require_monitor(mode: Mode, monitor: Option<ChannelMonitor>) -> Result<ChannelMonitor, String> {
    match monitor {
        Some(m) => Ok(m),
        None if mode.posts_nothing() => Ok(ChannelMonitor::idle()),
        None => Err(format!(
            "{} mode needs a way to stop the agent (Esc twice on X11, a bound stop shortcut on Wayland, \
             or `freefall-linux stop`), and none is available",
            mode.as_str()
        )),
    }
}

/// Start the stop that needs nothing from the desktop (`stopfile`): the
/// stop file, and SIGUSR1 when `signal`. It runs next to Esc twice or the
/// stop shortcut, and alone where those did not start (public #820, #2392).
pub fn add_stop_file(
    path: Option<std::path::PathBuf>,
    signal: bool,
    stops: &mut StopMethods,
    monitors: &mut Vec<ChannelMonitor>,
) {
    let Some(path) = path else {
        stops
            .missing
            .push("`freefall-linux stop`: no home folder for the stop file".into());
        return;
    };
    let (m, tx) = ChannelMonitor::new();
    match stopfile::watch(path.clone(), signal, tx) {
        Ok(()) => {
            stops.stop_file = Some(path);
            stops.signal_pid = signal.then(std::process::id);
            monitors.push(m);
        }
        Err(err) => stops.missing.push(format!("`freefall-linux stop`: {err}")),
    }
}

/// The monitor over every stop that started, and, when none did, why.
pub fn joined(monitors: Vec<ChannelMonitor>, stops: &StopMethods) -> (Option<ChannelMonitor>, Option<String>) {
    match ChannelMonitor::join(monitors) {
        Some(m) => (Some(m), None),
        None => (None, (!stops.missing.is_empty()).then(|| stops.missing.join("; "))),
    }
}

/// The refusal with why the stop monitor did not start (public #906): the
/// portal's own words, such as "An app id is required", instead of only
/// "none is available".
pub fn with_cause(why: String, cause: Option<String>) -> String {
    match cause {
        Some(c) => format!("{why}: {c}"),
        None => why,
    }
}

/// The Linux client's own flag, after the shared ones in `--help`.
pub const MAX_WIDTH_USAGE: &str = "       [--max-width N]  scale screenshots down to at most N px wide (default 1920; \
     1280 helps a slow model on this computer, public #1225)";

/// `freefall-linux stop`, after the flags in `--help`.
pub const STOP_USAGE: &str = "freefall-linux stop     stop the running client on any desktop (or kill -USR1 <pid>)";

/// Smallest and largest `--max-width`.
pub const MAX_WIDTH_RANGE: std::ops::RangeInclusive<u32> = 320..=7680;

/// Take `--max-width N` out of the arguments (the shared parser does not know
/// it): the rest, and the width when given.
pub fn take_max_width(args: Vec<String>) -> Result<(Vec<String>, Option<u32>), String> {
    let mut rest = Vec::with_capacity(args.len());
    let mut width = None;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        if arg != "--max-width" {
            rest.push(arg);
            continue;
        }
        let value = it.next().ok_or("--max-width needs a value")?;
        let w: u32 = value
            .parse()
            .ok()
            .filter(|w| MAX_WIDTH_RANGE.contains(w))
            .ok_or_else(|| {
                format!(
                    "--max-width must be a number from {} to {}",
                    MAX_WIDTH_RANGE.start(),
                    MAX_WIDTH_RANGE.end()
                )
            })?;
        width = Some(w);
    }
    Ok((rest, width))
}

/// Run against the brain with the real Linux backends.
pub fn run_real(a: &Args, mut output: impl FnMut(String)) -> Result<(), String> {
    let real = real_backends(a.mode, a.private.as_deref())?;
    // Plainly, before anything acts: what stops this run, and what is missing.
    for line in real.stops.lines() {
        output(line);
    }
    let monitor = require_monitor(a.mode, real.monitor).map_err(|why| with_cause(why, real.monitor_error))?;
    let hooks = RunHooks {
        // Unused without --private (full screen binds nothing).
        target: real.target.unwrap_or(FAKE_TARGET),
        user_events: user_monitor(monitor),
        // What is shared, printed once the user said yes.
        consent: Some(Gate::terminal(a.yes).sharing(disclosure(a, &real.stops))),
        owner_token: None,
    };
    runner::run_with_output(CLIENT_NAME, a, real.backends, hooks, output)
}

/// The core's `UserMonitor`: the session polls it between brain messages and
/// before every command.
pub fn user_monitor(mut monitor: ChannelMonitor) -> UserMonitor {
    Box::new(move || monitor.drain())
}

/// The binary: `--fake` runs the fake backends on any OS; otherwise the real
/// Linux backends (Linux only).
pub fn main() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("stop") {
        return stop_command(&args[1..], stopfile::default_path(), &mut |line| println!("{line}"));
    }
    let (args, max_width) = match take_max_width(args) {
        Ok(split) => split,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    if let Some(width) = max_width {
        pixels::set_frame_width(width);
    }
    let a = match runner::parse_args(&args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            if e.starts_with("usage:") || e.contains("\nusage:") {
                eprintln!("{MAX_WIDTH_USAGE}");
                eprintln!("{STOP_USAGE}");
            }
            return 2;
        }
    };
    let print = |line: String| println!("{line}");
    // A run without --text only checks the connection: it builds no screen
    // backend at all (on Wayland that would open the screen-share dialog and
    // a PipeWire stream), so the fake ones stand in and no frame is sent.
    let result = if a.fake || a.text.is_none() {
        let backends = fakes::backends(a.private.as_ref().map(|_| FAKE_TARGET)).0;
        runner::run_with_output(CLIENT_NAME, &a, backends, RunHooks::fake(), print)
    } else {
        run_real(&a, print)
    };
    runner::exit_code(result)
}

/// `freefall-linux stop`: ask the running client to stop everything, from
/// another terminal or a key bound in the desktop's own settings.
pub fn stop_command(rest: &[String], path: Option<std::path::PathBuf>, output: &mut dyn FnMut(String)) -> i32 {
    if !rest.is_empty() {
        eprintln!("usage: freefall-linux stop");
        return 2;
    }
    let Some(path) = path else {
        eprintln!("error: no home folder, so there is no stop file");
        return 1;
    };
    match stopfile::request_stop(&path) {
        Ok(()) => {
            output(format!(
                "asked the running Freefall to stop (it checks {} every {} ms)",
                path.display(),
                stopfile::POLL.as_millis()
            ));
            0
        }
        Err(err) => {
            eprintln!("error: {err}");
            1
        }
    }
}

/// The Linux backends for this session.
pub fn real_backends(mode: Mode, private: Option<&str>) -> Result<Real, String> {
    #[cfg(target_os = "linux")]
    {
        linux::build(mode, private)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (mode, private);
        Err("the real Linux backends run on Linux only; use --fake here".into())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use freefall_client_core::backend::{Accessibility, AxAction, Input};
    use freefall_client_core::privacy::{AxNode, ProcessProbe};
    use freefall_client_core::protocol::AxElement;

    use crate::display::{self, DisplayServer};
    use crate::proc::ProcProbe;
    use crate::target::{self, Candidate};

    /// How long `--private NAME` waits for the app to register on the AT-SPI
    /// bus after `DbusSource::connect` turned accessibility on, and how often
    /// it looks (see [`target::resolve_waiting`]).
    const REGISTER_WAIT: std::time::Duration = std::time::Duration::from_secs(5);
    const REGISTER_POLL: std::time::Duration = std::time::Duration::from_millis(250);

    fn atspi_candidates(src: &mut atspi_dbus::DbusSource, probe: &ProcProbe) -> Vec<Candidate> {
        src.app_names()
            .into_iter()
            .filter_map(|(pid, name)| {
                let start_time = probe.start_time(pid)?;
                let mut names = crate::proc::names(pid);
                names.push(name);
                Some(Candidate {
                    binding: TargetBinding { pid, start_time },
                    names,
                })
            })
            .collect()
    }

    pub fn build(mode: Mode, private: Option<&str>) -> Result<Real, String> {
        let server = display::detect(&|k| std::env::var(k).ok());
        let probe = ProcProbe;
        let (keys_monitor, tx) = ChannelMonitor::new();
        let mut stops = StopMethods::default();
        let mut monitors = Vec::new();
        // AT-SPI only in Private mode: full screen reads no app's tree, so it
        // neither connects to the accessibility bus nor turns it on.
        let mut atspi = match private {
            Some(_) => Some(
                atspi_dbus::DbusSource::connect()
                    .map_err(|err| format!("Private mode needs the AT-SPI bus (at-spi2-core): {err}"))?,
            ),
            None => None,
        };
        match server {
            DisplayServer::None => Err("no graphical session (DISPLAY or WAYLAND_DISPLAY is not set)".into()),
            DisplayServer::X11 => {
                let x = x11::X11::connect()?;
                let target = match (private, atspi.as_mut()) {
                    (Some(name), Some(a)) => Some(target::resolve_waiting(name, REGISTER_WAIT, REGISTER_POLL, || {
                        let mut candidates = x.candidates(&probe);
                        candidates.extend(atspi_candidates(a, &probe));
                        candidates
                    })?),
                    _ => None,
                };
                let capture = x11::X11Capture::new(x, target)?;
                let input: Box<dyn Input> = if mode == Mode::Drive {
                    Box::new(x11::XTestInput::new(x11::X11::connect()?)?)
                } else {
                    Box::new(input::ElementsOnly)
                };
                match x11::start_monitor(tx) {
                    Ok(()) => {
                        stops.esc_twice = true;
                        monitors.push(keys_monitor);
                    }
                    Err(err) => stops.missing.push(format!("Esc twice: {err}")),
                }
                add_stop_file(stopfile::default_path(), true, &mut stops, &mut monitors);
                let (monitor, monitor_error) = joined(monitors, &stops);
                Ok(Real {
                    backends: Backends {
                        capture: Box::new(capture),
                        ax: ax_backend(atspi),
                        input,
                        probe: Box::new(ProcProbe),
                    },
                    target,
                    monitor,
                    monitor_error,
                    stops,
                })
            }
            DisplayServer::Wayland => {
                let target = match (private, atspi.as_mut()) {
                    (Some(name), Some(a)) => Some(target::resolve_waiting(name, REGISTER_WAIT, REGISTER_POLL, || {
                        atspi_candidates(a, &probe)
                    })?),
                    _ => None,
                };
                // The window token is kept per --private name (`restore`).
                let window_for = private.filter(|_| target.is_some());
                let mut session = portal_dbus::Portal::connect()?.start(window_for, mode == Mode::Drive)?;
                let frames = frame_source(session.fd.take().ok_or("no PipeWire remote")?, &session.stream)?;
                let session = std::rc::Rc::new(session);
                let capture = portal_dbus::PortalCapture::new(session.clone(), frames, target);
                let input: Box<dyn Input> = if mode == Mode::Drive {
                    Box::new(portal_dbus::RemoteInput::new(session))
                } else {
                    Box::new(input::ElementsOnly)
                };
                // The stop shortcut where the compositor binds one; the stop
                // file and SIGUSR1 everywhere (GNOME without an app id or
                // before 48, Hyprland). With neither, acting modes are refused.
                match portal_dbus::start_shortcut_monitor(tx) {
                    Ok(keys) => {
                        stops.shortcut = Some(keys);
                        monitors.push(keys_monitor);
                    }
                    Err(err) => stops.missing.push(format!("the stop shortcut: {err}")),
                }
                add_stop_file(stopfile::default_path(), true, &mut stops, &mut monitors);
                let (monitor, monitor_error) = joined(monitors, &stops);
                Ok(Real {
                    backends: Backends {
                        capture: Box::new(capture),
                        ax: ax_backend(atspi),
                        input,
                        probe: Box::new(ProcProbe),
                    },
                    target,
                    monitor,
                    monitor_error,
                    stops,
                })
            }
        }
    }

    fn ax_backend(atspi: Option<atspi_dbus::DbusSource>) -> Box<dyn Accessibility> {
        match atspi {
            Some(src) => Box::new(ax::AtspiAx::new(src, Box::new(ProcProbe))),
            None => Box::new(NoAccessibility),
        }
    }

    /// Full screen: no target, so no app's tree is ever read.
    struct NoAccessibility;

    impl Accessibility for NoAccessibility {
        fn tree(&mut self, _t: TargetBinding, _r: [f64; 4], _f: [u32; 2]) -> Result<Vec<AxNode>, String> {
            Ok(Vec::new())
        }
        fn act(&mut self, _t: TargetBinding, _e: &AxElement, _a: &AxAction) -> Result<&'static str, String> {
            Err("no_target_app".into())
        }
    }

    #[cfg(feature = "pipewire")]
    fn frame_source(
        fd: zbus::zvariant::OwnedFd,
        stream: &crate::portal::Stream,
    ) -> Result<Box<dyn portal_dbus::FrameSource>, String> {
        Ok(Box::new(pw::PipeWireFrames::start(fd, stream)?))
    }

    #[cfg(not(feature = "pipewire"))]
    fn frame_source(
        _fd: zbus::zvariant::OwnedFd,
        _stream: &crate::portal::Stream,
    ) -> Result<Box<dyn portal_dbus::FrameSource>, String> {
        Err("this build has no PipeWire support (Wayland capture); rebuild with --features pipewire".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use freefall_client_core::protocol::platform_of;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn max_width_is_taken_out_before_the_shared_parser() {
        // public #1225: a slow local model answers with smaller screenshots.
        let (rest, width) = take_max_width(s(&["--mode", "guide", "--max-width", "1280", "--text", "hi"])).unwrap();
        assert_eq!(rest, s(&["--mode", "guide", "--text", "hi"]));
        assert_eq!(width, Some(1280));
        assert!(runner::parse_args(&rest).is_ok(), "the shared parser never sees it");
        let (rest, width) = take_max_width(s(&["--fake"])).unwrap();
        assert_eq!((rest, width), (s(&["--fake"]), None));
        // The last one wins, as for the shared flags.
        assert_eq!(
            take_max_width(s(&["--max-width", "800", "--max-width", "960"]))
                .unwrap()
                .1,
            Some(960)
        );
        for bad in [
            &["--max-width"][..],
            &["--max-width", "0"],
            &["--max-width", "100"],
            &["--max-width", "wide"],
        ] {
            assert!(take_max_width(s(bad)).is_err(), "{bad:?}");
        }
        assert!(MAX_WIDTH_USAGE.contains("--max-width"));
    }

    #[test]
    fn the_frame_width_defaults_to_1920_and_follows_the_flag() {
        assert_eq!(pixels::MAX_FRAME_WIDTH, 1920);
        let before = pixels::frame_width();
        pixels::set_frame_width(1280);
        let canvas = pixels::Canvas::black(1920, 1080);
        let fitted = canvas.fit_width(pixels::frame_width());
        assert_eq!((fitted.width, fitted.height), (960, 540), "a whole factor: 1920 / 2");
        pixels::set_frame_width(before);
    }

    #[test]
    fn client_name_reports_the_package_release() {
        let release = CLIENT_NAME.strip_prefix("freefall-linux/").unwrap();
        assert!(release.split('.').eq(env!("CARGO_PKG_VERSION").split('.').take(2)));
    }

    #[test]
    fn disclosure_platform_and_the_stop_monitor_rule() {
        let full = runner::parse_args(&["--fake".to_string()]).unwrap();
        let x11 = StopMethods {
            esc_twice: true,
            ..Default::default()
        };
        assert!(disclosure(&full, &x11).contains("full screen") && disclosure(&full, &x11).contains("Esc twice"));
        let private = runner::parse_args(&["--private".to_string(), "gedit".to_string()]).unwrap();
        assert!(disclosure(&private, &x11).contains("only the windows of gedit"));
        // Wayland without a bound shortcut names only what works.
        let file_only = StopMethods {
            stop_file: Some("/h/.freefall/stop".into()),
            ..Default::default()
        };
        let d = disclosure(&private, &file_only);
        assert!(d.contains("freefall-linux stop") && !d.contains("Esc twice"), "{d}");
        assert_eq!(platform_of(CLIENT_NAME), Some("linux"));
        assert!(require_monitor(Mode::DryRun, None).is_ok());
        assert!(require_monitor(Mode::Guide, None).is_ok());
        assert!(
            require_monitor(Mode::Background, None)
                .unwrap_err()
                .contains("stop the agent")
        );
        assert!(require_monitor(Mode::Background, Some(ChannelMonitor::new().0)).is_ok());
        // public #906: the portal's reason reaches the refusal.
        let why = require_monitor(Mode::Background, None).unwrap_err();
        let full = with_cause(why.clone(), Some("An app id is required".into()));
        assert!(
            full.starts_with(&why) && full.ends_with(": An app id is required"),
            "{full}"
        );
        assert_eq!(with_cause(why.clone(), None), why);
        let (m, tx) = ChannelMonitor::new();
        let mut poll = user_monitor(m);
        tx.send(monitor::Signal::Stop).unwrap();
        let events = poll();
        assert_eq!(events.len(), 2, "a stop reaches the session as Esc twice");
        assert!(poll().is_empty());
        #[cfg(not(target_os = "linux"))]
        assert!(real_backends(Mode::DryRun, None).err().unwrap().contains("Linux only"));
    }

    use freefall_client_core::Client;
    use freefall_client_core::transport::MemTransport;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("freefall-linux-stop-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// A Background session on the fake backends, with `monitor` as its
    /// user monitor.
    fn background_client(monitor: ChannelMonitor) -> (Client<MemTransport>, MemTransport) {
        use freefall_client_core::ClientConfig;
        use freefall_client_core::transport::{Transport, mem_pair};
        let (client_end, mut brain) = mem_pair();
        let created = r#"{"type":"session.created","id":"e","session":"s_1","ts":1.0,"data":{"session":"s_1","brain":"freefall/0.3"}}"#;
        brain.send_text(created.into()).unwrap();
        let mut cfg = ClientConfig::new(CLIENT_NAME);
        cfg.mode = Mode::Background;
        let mut c = Client::new(cfg, client_end, fakes::backends(Some(FAKE_TARGET)).0);
        c.set_user_monitor(user_monitor(monitor));
        c.start(std::time::Duration::from_secs(1)).unwrap();
        (c, brain)
    }

    fn stops_within(c: &mut Client<MemTransport>) -> bool {
        use freefall_client_core::safety::Decision;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if c.poll_user().unwrap() == Decision::KillAll {
                return c.stopped();
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        false
    }

    #[test]
    fn without_a_stop_shortcut_background_mode_runs_and_freefall_linux_stop_stops_it() {
        // public #820, #2392: no shortcut bound (an app id is required, or
        // Hyprland bound no keys). The stop file alone is a way to stop.
        let d = scratch("file");
        let path = d.join(".freefall").join(stopfile::FILE);
        let mut stops = StopMethods::default();
        stops
            .missing
            .push("the stop shortcut: the compositor bound no keys to the stop shortcut".into());
        let mut monitors = Vec::new();
        add_stop_file(Some(path.clone()), false, &mut stops, &mut monitors);
        assert_eq!(stops.stop_file.as_deref(), Some(path.as_path()));
        let lines = stops.lines();
        assert!(lines[0].contains("freefall-linux stop"), "{lines:?}");
        assert!(
            lines[1].contains("bound no keys"),
            "the missing shortcut is named: {lines:?}"
        );
        let (monitor, error) = joined(monitors, &stops);
        assert_eq!(error, None);
        let monitor = require_monitor(Mode::Background, monitor).expect("Background mode is allowed");
        let (mut c, _brain) = background_client(monitor);
        assert_eq!(c.poll_user().unwrap(), freefall_client_core::safety::Decision::Ignore);
        let mut out = Vec::new();
        assert_eq!(stop_command(&[], Some(path.clone()), &mut |l| out.push(l)), 0);
        assert!(out[0].starts_with("asked the running Freefall to stop"), "{out:?}");
        assert!(stops_within(&mut c), "the stop file stops everything");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn esc_twice_still_stops_next_to_the_stop_file() {
        let d = scratch("esc");
        let (keys, keys_tx) = ChannelMonitor::new();
        let mut stops = StopMethods {
            esc_twice: true,
            ..Default::default()
        };
        let mut monitors = vec![keys];
        add_stop_file(Some(d.join(stopfile::FILE)), false, &mut stops, &mut monitors);
        let (mut c, _brain) = background_client(require_monitor(Mode::Background, joined(monitors, &stops).0).unwrap());
        let esc = monitor::from_raw(monitor::XI_RAW_KEY_PRESS, 9, 3, &[9], &[], 0.1).unwrap();
        keys_tx.send(monitor::Signal::User(esc)).unwrap();
        keys_tx.send(monitor::Signal::User(esc)).unwrap();
        assert!(stops_within(&mut c), "Esc twice");
        // The shortcut or X11 side dying is a stop too, as before.
        let (keys, keys_tx) = ChannelMonitor::new();
        let mut monitors = vec![keys];
        add_stop_file(Some(d.join(stopfile::FILE)), false, &mut stops, &mut monitors);
        let (mut c, _brain) = background_client(require_monitor(Mode::Background, joined(monitors, &stops).0).unwrap());
        drop(keys_tx);
        assert!(stops_within(&mut c), "a dead key monitor stops everything");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn with_no_stop_at_all_background_is_still_refused_with_every_reason() {
        let mut stops = StopMethods::default();
        stops.missing.push("the stop shortcut: An app id is required".into());
        add_stop_file(None, false, &mut stops, &mut Vec::new());
        let (monitor, error) = joined(Vec::new(), &stops);
        let why = require_monitor(Mode::Background, monitor).unwrap_err();
        let full = with_cause(why, error);
        assert!(
            full.contains("An app id is required") && full.contains("no home folder"),
            "{full}"
        );
        assert_eq!(stops.lines()[0], "stop: no way to stop the agent is active");
        assert_eq!(stop_command(&["now".into()], None, &mut |_| {}), 2);
        assert_eq!(stop_command(&[], None, &mut |_| {}), 1);
    }

    #[test]
    fn a_dry_run_without_a_stop_monitor_keeps_running() {
        use freefall_client_core::safety::Decision;
        use freefall_client_core::transport::{Transport, mem_pair};
        use freefall_client_core::{Client, ClientConfig};
        use std::time::Duration;

        // Wayland without GlobalShortcuts, or a cancelled bind dialog: no monitor.
        for mode in [Mode::DryRun, Mode::Guide] {
            let (client_end, mut brain) = mem_pair();
            let created = r#"{"type":"session.created","id":"e","session":"s_1","ts":1.0,"data":{"session":"s_1","brain":"freefall/0.2"}}"#;
            brain.send_text(created.into()).unwrap();
            let mut cfg = ClientConfig::new(CLIENT_NAME);
            cfg.mode = mode;
            let mut c = Client::new(cfg, client_end, fakes::backends(None).0);
            c.set_user_monitor(user_monitor(require_monitor(mode, None).unwrap()));
            c.start(Duration::from_secs(1)).unwrap();
            for frame in 1..=3 {
                assert_eq!(
                    c.poll_user().unwrap(),
                    Decision::Ignore,
                    "{} poll {frame}",
                    mode.as_str()
                );
                assert!(c.capture_once().unwrap(), "{} frame {frame} sent", mode.as_str());
            }
            assert!(!c.stopped());
        }
    }
}
