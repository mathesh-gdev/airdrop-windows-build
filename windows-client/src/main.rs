//! Airdrop resident Windows client adapter (M3 + M4).
//!
//! Keeps one idle, owner-verified WebSocket session connected to the Freefall
//! brain, enforces single-app binding and capture consent before sending frames,
//! handles interactive `confirm.request` over a token-authenticated loopback
//! NDJSON control channel, runs the double-Esc kill switch, and records
//! per-stage capture/action timings for M4 benchmarks.

mod confirm;
mod fast_capture;

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use confirm::{ConfirmGate, PendingConfirmView};
use fast_capture::{CaptureProfile, CaptureStageTiming, TargetHealth, check_target_health};
use freefall_client_core::backend::{Accessibility, AxAction, Capture, Input};
use freefall_client_core::fakes;
use freefall_client_core::lines::{self, Line};
use freefall_client_core::media::{self, MediaKind};
use freefall_client_core::owner;
use freefall_client_core::plan::{self, Mapping};
use freefall_client_core::privacy::{self, CaptureScope, FrameGuard, ProcessProbe, TargetBinding, WindowInfo};
use freefall_client_core::protocol::*;
use freefall_client_core::safety::{self, Decision, InputArbiter, UserEvent};
use freefall_client_core::transport::{Incoming, Transport, WsTransport};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const CLIENT_NAME: &str = "freefall-windows/0.3-airdrop";
const IPC_TOKEN_ENV: &str = "AIRDROP_CLIENT_IPC_TOKEN";
const KEEP_FRAMES: usize = 16;
const KEEP_TABLES: usize = 8;
const MAX_TIMINGS: usize = 64;

#[derive(Debug, Clone)]
struct Opts {
    brain: String,
    ipc_port: u16,
    mode: Mode,
    private: Option<String>,
    fake: bool,
    accept_consent: bool,
    profile: CaptureProfile,
    hide_password_managers: bool,
    frame_interval_ms: u64,
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        brain: DEFAULT_BRAIN_URL.into(),
        ipc_port: 8767,
        mode: Mode::DryRun,
        private: None,
        fake: false,
        accept_consent: false,
        profile: CaptureProfile::Tuned,
        hide_password_managers: true,
        frame_interval_ms: 400,
    };
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let mut val = || it.next().cloned().ok_or_else(|| format!("{flag} needs a value"));
        match flag.as_str() {
            "--brain" => o.brain = val()?,
            "--ipc-port" => o.ipc_port = val()?.parse().map_err(|_| "invalid --ipc-port")?,
            "--mode" => o.mode = Mode::parse(&val()?).ok_or("mode must be dry-run or background")?,
            "--private" => o.private = Some(val()?),
            "--fake" => o.fake = true,
            "--accept-capture-consent" => o.accept_consent = true,
            "--capture-profile" => {
                o.profile = CaptureProfile::parse(&val()?)
                    .ok_or("--capture-profile must be baseline or tuned")?
            }
            "--show-password-managers" => o.hide_password_managers = false,
            "--frame-interval-ms" => {
                o.frame_interval_ms = val()?.parse().map_err(|_| "invalid --frame-interval-ms")?
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if o.mode == Mode::Drive {
        return Err("Drive mode is disabled until foreground consent and real-desktop takeover validation are enabled.".into());
    }
    if o.mode == Mode::Background && o.private.is_none() {
        return Err("Background mode requires --private APP.".into());
    }
    Ok(o)
}

fn valid_ipc_token(tok: &str) -> bool {
    tok.len() >= 32 && tok.is_ascii() && tok.bytes().all(|b| b.is_ascii_graphic())
}

#[derive(Debug, Deserialize)]
struct IpcReq {
    op: String,
    token: String,
    #[serde(default)]
    accepted: Option<bool>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    confirm_id: Option<String>,
    #[serde(default)]
    task_id: Option<i64>,
    #[serde(default)]
    cmd_id: Option<String>,
    #[serde(default)]
    approved: Option<bool>,
    #[serde(default)]
    text: Option<String>,
}

struct IpcCommand {
    req: IpcReq,
    reply: Sender<Value>,
}

#[derive(Debug, Clone, Serialize)]
struct ActionTiming {
    cmd_id: String,
    ok: bool,
    via: Option<String>,
    duration_us: u64,
    mode: String,
}

#[derive(Debug, Clone, Serialize)]
struct StatusSnapshot {
    ok: bool,
    connected: bool,
    session_id: Option<String>,
    mode: String,
    profile: String,
    target_app: Option<String>,
    target_pid: Option<u32>,
    target_health: TargetHealth,
    capture_consent: bool,
    frames_sent: u64,
    frames_ready: bool,
    stopped: bool,
    active_task_id: Option<i64>,
    pending_confirm: Option<PendingConfirmView>,
    last_error: Option<String>,
    last_capture_timing: Option<CaptureStageTiming>,
    action_timings: Vec<ActionTiming>,
    capture_timings: Vec<CaptureStageTiming>,
}

fn spawn_ipc_server(port: u16, token: String) -> Result<Receiver<IpcCommand>, String> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("ipc bind 127.0.0.1:{port}: {e}"))?;
    let (tx, rx) = mpsc::channel::<IpcCommand>();
    std::thread::Builder::new()
        .name("airdrop-ipc".into())
        .spawn(move || {
            for conn in listener.incoming() {
                let Ok(stream) = conn else { continue };
                let tx = tx.clone();
                let token = token.clone();
                std::thread::spawn(move || handle_ipc_conn(stream, &token, tx));
            }
        })
        .map_err(|e| format!("ipc thread: {e}"))?;
    Ok(rx)
}

fn handle_ipc_conn(stream: TcpStream, expected_token: &str, tx: Sender<IpcCommand>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(mut writer) = stream.try_clone() else { return };
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).ok().unwrap_or(0) == 0 {
        return;
    }
    let req: IpcReq = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(_) => {
            let _ = writeln!(writer, "{}", json!({ "ok": false, "error": "invalid_json" }));
            return;
        }
    };
    if !owner::matches(&req.token, expected_token) {
        let _ = writeln!(writer, "{}", json!({ "ok": false, "error": "unauthorized" }));
        return;
    }
    let (rtx, rrx) = mpsc::channel();
    if tx.send(IpcCommand { req, reply: rtx }).is_err() {
        let _ = writeln!(writer, "{}", json!({ "ok": false, "error": "shutting_down" }));
        return;
    }
    let resp = rrx
        .recv_timeout(Duration::from_secs(8))
        .unwrap_or_else(|_| json!({ "ok": false, "error": "timeout" }));
    let _ = writeln!(writer, "{resp}");
}

struct Resident {
    opts: Opts,
    t: WsTransport,
    capture: Box<dyn freefall_client_core::backend::Capture>,
    #[cfg(windows)]
    fast_cap_probe: Arc<Mutex<Option<CaptureStageTiming>>>,
    ax: Box<dyn Accessibility>,
    input: Box<dyn Input>,
    probe: Box<dyn ProcessProbe>,
    monitor: Box<dyn FnMut() -> Vec<UserEvent>>,
    started: Instant,
    ids: u64,
    session_id: Option<String>,
    seq: u32,
    scope: CaptureScope,
    target_name: Option<String>,
    target_binding: Option<TargetBinding>,
    guard: FrameGuard,
    frames: VecDeque<(u32, Mapping)>,
    tables: VecDeque<(String, Vec<AxElement>)>,
    last_table: Option<(Vec<AxElement>, [u32; 2])>,
    table_serial: u32,
    arbiter: InputArbiter,
    confirm: ConfirmGate,
    queue: VecDeque<WireCommand>,
    wake: Option<Instant>,
    finished: Vec<CommandResult>,
    capture_consent: bool,
    frames_sent: u64,
    stopped: bool,
    active_task_id: Option<i64>,
    clicked: Option<((i64, i64), Mapping)>,
    secure_focus: bool,
    last_error: Option<String>,
    last_capture: Option<Instant>,
    capture_timings: VecDeque<CaptureStageTiming>,
    action_timings: VecDeque<ActionTiming>,
    shutdown: bool,
}

#[cfg(windows)]
struct TimingCaptureWrapper {
    inner: fast_capture::FastWinCapture,
    sink: Arc<Mutex<Option<CaptureStageTiming>>>,
}

#[cfg(windows)]
impl freefall_client_core::backend::Capture for TimingCaptureWrapper {
    fn refresh(&mut self) {
        self.inner.refresh();
    }
    fn displays(&self) -> Vec<DisplayInfo> {
        self.inner.displays()
    }
    fn display_bounds(&self, display: u32) -> Option<[f64; 4]> {
        self.inner.display_bounds(display)
    }
    fn windows(&self) -> Vec<freefall_client_core::privacy::WindowInfo> {
        self.inner.windows()
    }
    fn password_manager_windows(&self) -> Vec<[f64; 4]> {
        self.inner.password_manager_windows()
    }
    fn grab(
        &mut self,
        display: u32,
        plan: &freefall_client_core::privacy::CapturePlan,
    ) -> Result<freefall_client_core::backend::Frame, String> {
        let res = self.inner.grab(display, plan);
        if let Some(t) = self.inner.last_timing.take()
            && let Ok(mut guard) = self.sink.lock()
        {
            *guard = Some(t);
        }
        res
    }
}

fn pick_private_display(binding: TargetBinding, displays: &[DisplayInfo], windows: &[WindowInfo]) -> Option<u32> {
    let win = windows.iter().find(|w| w.on_screen && w.owner == binding)?;
    let (wx, wy, ww, wh) = (win.rect[0], win.rect[1], win.rect[2], win.rect[3]);
    displays
        .iter()
        .map(|d| {
            let x1 = wx.max(d.origin[0]);
            let y1 = wy.max(d.origin[1]);
            let x2 = (wx + ww).min(d.origin[0] + d.width_pt);
            let y2 = (wy + wh).min(d.origin[1] + d.height_pt);
            let area = (x2 - x1).max(0.0) * (y2 - y1).max(0.0);
            (d.id, area)
        })
        .filter(|(_, area)| *area > 0.0)
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(id, _)| id)
}

fn into_focused_field(line: &Line) -> bool {
    match line {
        Line::Type { .. } => true,
        Line::Press { keys } => {
            keys.iter().any(|k| matches!(k.as_str(), "return" | "enter" | "ret" | "↩"))
                || (keys.iter().any(|k| matches!(k.as_str(), "space" | "spacebar"))
                    && keys.iter().all(|k| matches!(k.as_str(), "space" | "spacebar" | "shift")))
        }
        Line::Hold { key } => matches!(key.as_str(), "return" | "enter" | "ret" | "↩" | "space" | "spacebar"),
        _ => false,
    }
}

fn leaves_field_then_types(line: &Line) -> bool {
    let Line::Type { text } = line else { return false };
    let breaks = ['\n', '\r'];
    match text.char_indices().find(|(_, ch)| ch.is_control() && !breaks.contains(ch)) {
        Some((i, ch)) => text[i + ch.len_utf8()..].chars().any(|c| breaks.contains(&c) || !c.is_control()),
        None => false,
    }
}

impl Resident {
    fn now(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    fn send(&mut self, kind: &str, data: &impl Serialize) -> Result<(), String> {
        self.ids += 1;
        let text = encode(kind, self.session_id.as_deref(), self.now(), self.ids, data);
        self.t.send_text(text)
    }

    fn target_health(&self) -> TargetHealth {
        match self.target_binding {
            Some(b) if !self.opts.fake => check_target_health(b),
            Some(_) => TargetHealth { alive: true, window_count: 1, ..Default::default() },
            None => TargetHealth { alive: true, ..Default::default() },
        }
    }

    fn handshake(&mut self, owner_token: Option<String>) -> Result<(), String> {
        let mut modes = vec![Mode::DryRun];
        if self.opts.mode != Mode::DryRun {
            modes.push(self.opts.mode);
        }
        let mut capabilities = vec![CAPABILITIES[0].to_string()];
        if self.target_name.is_some() {
            capabilities.push(CAPABILITIES[1].to_string());
        }
        let displays = self.capture.displays();
        let mut create = SessionCreate {
            client: CLIENT_NAME.into(),
            displays,
            modes,
            mode: self.opts.mode,
            input_backend: if self.opts.mode.posts_nothing() {
                "dry-run".into()
            } else {
                self.input.name().into()
            },
            target_app: self.target_name.clone(),
            capabilities,
            drive_consent: Some(false),
            platform: Some("windows".into()),
            owner_nonce: None,
            owner_proof: None,
        };
        let mut expected = None;
        if let Some(token) = &owner_token {
            let nonce = owner::random_hex()?;
            create.owner_proof = Some(owner::proof(token, owner::Role::App, &nonce));
            expected = Some(owner::proof(token, owner::Role::Brain, &nonce));
            create.owner_nonce = Some(nonce);
        }
        self.send(ev::SESSION_CREATE, &create)?;
        let deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < deadline {
            let Some(Incoming::Text(text)) = self.t.recv(Duration::from_millis(200))? else {
                continue;
            };
            let Ok(BrainEvent::SessionCreated(c)) = BrainEvent::parse(&text) else {
                continue;
            };
            if let Some(exp) = &expected
                && !c.owner_proof.as_deref().is_some_and(|p| owner::matches(p, exp))
            {
                return Err("brain owner proof verification failed".into());
            }
            self.session_id = Some(c.session);
            return Ok(());
        }
        Err("timed out waiting for session.created".into())
    }

    fn capture_frame(&mut self) -> Result<Option<CaptureStageTiming>, String> {
        if self.stopped || !self.capture_consent || self.guard.tripped().is_some() {
            return Ok(None);
        }
        self.capture.refresh();
        let display = self.scope.display();
        let bounds = self.capture.display_bounds(display).ok_or("unknown display")?;
        let windows = self.capture.windows();
        let mut plan = match privacy::plan_capture(&self.scope, bounds, &windows) {
            Ok(p) => p,
            Err(why) => {
                self.last_error = Some(format!("no frame: {why:?}"));
                return Ok(None);
            }
        };
        if self.opts.hide_password_managers {
            plan.hide = privacy::hidden_rects(&self.capture.password_manager_windows(), plan.region);
            plan.hide_password_managers = true;
        }
        let captured = self.now();
        let frame = self.capture.grab(display, &plan)?;
        if !self.guard.allow(frame.owner, self.probe.as_ref()) {
            self.last_error = Some(format!("capture guard tripped: {}", self.guard.tripped().unwrap_or("guard")));
            self.trigger_stop("guard")?;
            return Ok(None);
        }
        self.seq += 1;
        let seq = self.seq;
        let size = [frame.width, frame.height];
        self.t.send_binary(media::encode(MediaKind::ScreenFrame, self.now(), seq, &frame.jpeg))?;
        let private = plan.keep.is_some();
        self.send(
            ev::FRAME_META,
            &FrameMeta {
                seq,
                width: frame.width,
                height: frame.height,
                display,
                scale: frame.width as f64 / plan.region[2],
                changed_rect: None,
                region: private.then_some(plan.region),
                windows: plan.windows,
                captured: Some(captured),
            },
        )?;
        self.frames.push_back((seq, Mapping { region: plan.region, frame: size }));
        while self.frames.len() > KEEP_FRAMES {
            self.frames.pop_front();
        }
        self.frames_sent += 1;
        self.last_capture = Some(Instant::now());
        if let Some(target) = self.target_binding {
            self.send_table(target, seq, plan.region, size)?;
        }
        #[cfg(windows)]
        let timing = self.fast_cap_probe.lock().ok().and_then(|mut g| g.take());
        #[cfg(not(windows))]
        let timing: Option<CaptureStageTiming> = None;
        if let Some(t) = &timing {
            self.capture_timings.push_back(t.clone());
            while self.capture_timings.len() > MAX_TIMINGS {
                self.capture_timings.pop_front();
            }
        }
        Ok(timing)
    }

    fn send_table(&mut self, target: TargetBinding, seq: u32, region: [f64; 4], size: [u32; 2]) -> Result<(), String> {
        let tree = self.ax.tree(target, region, size)?;
        let (elements, truncated) = privacy::element_table(&tree, target, size);
        if self.last_table.as_ref() == Some(&(elements.clone(), size))
            && let Some((table, _)) = self.tables.back()
        {
            return self.send(
                ev::AX_ELEMENTS,
                &AxElements {
                    table: table.clone(),
                    frame_seq: seq,
                    frame: size,
                    elements: None,
                    truncated: None,
                    unchanged: Some(true),
                },
            );
        }
        self.table_serial += 1;
        let table = format!("t{}", self.table_serial);
        self.tables.push_back((table.clone(), elements.clone()));
        while self.tables.len() > KEEP_TABLES {
            self.tables.pop_front();
        }
        self.last_table = Some((elements.clone(), size));
        self.send(
            ev::AX_ELEMENTS,
            &AxElements {
                table,
                frame_seq: seq,
                frame: size,
                elements: Some(elements),
                truncated: truncated.then_some(true),
                unchanged: None,
            },
        )
    }

    fn reply_confirm(&mut self, decision: confirm::ConfirmDecision) -> Result<(), String> {
        self.send(
            ev::CONFIRM_REPLY,
            &ConfirmReply {
                confirm_id: decision.confirm_id,
                approved: decision.approved,
            },
        )
    }

    fn trigger_stop(&mut self, _reason: &str) -> Result<(), String> {
        self.stopped = true;
        if let Some(d) = self.confirm.deny_active("stopped") {
            let _ = self.reply_confirm(d);
        }
        let released = if self.opts.mode.posts_nothing() {
            Vec::new()
        } else {
            self.input.let_go().unwrap_or_default()
        };
        let cmd_ids: Vec<String> = self.queue.drain(..).map(|c| c.cmd_id).collect();
        self.wake = None;
        let at = self.now();
        self.finished.extend(cmd_ids.iter().map(|id| CommandResult {
            cmd_id: id.clone(),
            ok: false,
            at,
            error: Some("bad_command: stopped by the user".into()),
            observed: None,
        }));
        let _ = self.send(
            ev::INPUT_NACK,
            &InputNack {
                scope: NackScope::Escape,
                cmd_ids,
                released,
            },
        );
        let _ = self.send_results();
        Ok(())
    }

    fn poll_user(&mut self) -> Result<(), String> {
        let events = (self.monitor)();
        for e in events {
            let d = self.arbiter.observe(e, false);
            if d == Decision::KillAll {
                self.trigger_stop("double_esc")?;
            }
        }
        Ok(())
    }

    fn handle_event(&mut self, event: BrainEvent) -> Result<(), String> {
        match event {
            BrainEvent::SessionCreated(c) => self.session_id = Some(c.session),
            BrainEvent::TaskUpdated(t) => {
                let tid = t.task_id.as_i64();
                if matches!(t.state.as_str(), "active" | "queued") {
                    if tid.is_some() {
                        self.active_task_id = tid;
                    }
                    // A fresh task clears a prior manual stop only if consent and target are intact.
                    if self.stopped {
                        self.stopped = false;
                    }
                } else if tid.is_some() && self.active_task_id == tid {
                    self.active_task_id = None;
                    if let Some(d) = self.confirm.deny_active("task_ended") {
                        self.reply_confirm(d)?;
                    }
                }
            }
            BrainEvent::Label(l) => {
                if matches!(l.label.as_str(), "Paused" | "Listening") {
                    self.queue.clear();
                    self.wake = None;
                    if !self.opts.mode.posts_nothing() {
                        let _ = self.input.let_go();
                    }
                }
            }
            BrainEvent::Commands(c) => {
                self.queue.extend(c.cmds);
                self.run_queue()?;
            }
            BrainEvent::ConfirmRequest(r) => {
                if self.stopped {
                    self.reply_confirm(confirm::ConfirmDecision {
                        confirm_id: r.confirm_id,
                        approved: false,
                        reason: "stopped",
                    })?;
                    return Ok(());
                }
                let parked = self.confirm.park(
                    r.confirm_id.clone(),
                    self.active_task_id,
                    r.cmd_id,
                    self.target_name.clone(),
                    r.summary,
                    r.countdown_s,
                    Instant::now(),
                );
                if let Err(deny) = parked {
                    self.reply_confirm(deny)?;
                }
            }
            BrainEvent::AxQuery(q) => {
                let (elements, frame) = match (self.target_binding, self.frames.back().map(|(_, m)| *m)) {
                    (Some(target), Some(m)) => {
                        let tree = self.ax.tree(target, m.region, m.frame)?;
                        (privacy::element_table(&tree, target, m.frame).0, Some(m.frame))
                    }
                    _ => (Vec::new(), None),
                };
                self.send(
                    ev::AX_RESULT,
                    &AxResult {
                        query_id: q.query_id,
                        app: self.target_name.clone(),
                        elements,
                        frame,
                    },
                )?;
            }
            BrainEvent::Error(e) => {
                self.last_error = Some(format!("{}: {}", e.code, e.message));
            }
            _ => {}
        }
        Ok(())
    }

    fn run_queue(&mut self) -> Result<(), String> {
        while let Some(c) = self.queue.front().cloned() {
            self.poll_user()?;
            if self.stopped {
                break;
            }
            if let Ok(Line::Wait { ms }) = lines::parse(&c.line) {
                let now = Instant::now();
                if now < *self.wake.get_or_insert(now + Duration::from_millis(ms)) {
                    break;
                }
                self.wake = None;
            }
            let t0 = Instant::now();
            let result = self.execute_cmd(&c);
            let via = result.observed.as_ref().and_then(|v| v.get("via")).and_then(Value::as_str).map(String::from);
            self.action_timings.push_back(ActionTiming {
                cmd_id: result.cmd_id.clone(),
                ok: result.ok,
                via,
                duration_us: t0.elapsed().as_micros() as u64,
                mode: self.opts.mode.as_str().into(),
            });
            while self.action_timings.len() > MAX_TIMINGS {
                self.action_timings.pop_front();
            }
            self.finished.push(result);
            self.queue.pop_front();
        }
        self.send_results()
    }

    fn send_results(&mut self) -> Result<(), String> {
        if self.finished.is_empty() {
            return Ok(());
        }
        let results = std::mem::take(&mut self.finished);
        self.send(ev::COMMAND_RESULTS, &CommandResults { results })
    }

    fn execute_cmd(&mut self, c: &WireCommand) -> CommandResult {
        let out = self.run_cmd(c);
        let at = self.now();
        match out {
            Ok(observed) => CommandResult { cmd_id: c.cmd_id.clone(), ok: true, at, error: None, observed: Some(observed) },
            Err(error) => CommandResult { cmd_id: c.cmd_id.clone(), ok: false, at, error: Some(error), observed: None },
        }
    }

    fn run_cmd(&mut self, c: &WireCommand) -> Result<Value, String> {
        if self.stopped {
            return Err("bad_command: stopped by the user".into());
        }
        let line = lines::parse(&c.line).map_err(|e| format!("bad_command: {e}"))?;
        if !line.posts_input() {
            return Ok(json!({ "via": "noop" }));
        }
        safety::check_mode(self.opts.mode, c.mode, false, self.target_binding.is_some())?;
        if line.is_element() {
            return self.run_element(c, &line);
        }
        if matches!(&line, Line::Release { key } if key == "all") {
            if self.opts.mode == Mode::DryRun {
                return Ok(json!({ "via": "dry-run", "planned": ["release all"] }));
            }
            let released = self.input.release_all()?;
            return Ok(json!({ "via": "pid-events", "released": released }));
        }
        if let Line::Open { target } = &line {
            let app = |s: &str| s.trim().to_lowercase().trim_end_matches(".exe").to_string();
            if let Some(bound) = &self.target_name
                && app(target) != app(bound)
            {
                return Err("off_target_app".into());
            }
            if self.opts.mode == Mode::DryRun {
                return Ok(json!({ "via": "dry-run", "planned": ["open"] }));
            }
            return Err("bad_command: resident client does not launch apps".into());
        }
        let seq = c.frame_seq.or(c.seq).ok_or("no_frame_mapping")?;
        let mapping = self.frames.iter().find(|(s, _)| *s == seq).map(|(_, m)| *m).ok_or("no_frame_mapping")?;
        let events = plan::plan(&line, &mapping)?;
        if self.opts.mode == Mode::DryRun {
            let planned: Vec<String> = events.iter().map(ToString::to_string).collect();
            return Ok(json!({ "via": "dry-run", "planned": planned }));
        }
        if c.confirmed != Some(true)
            && (leaves_field_then_types(&line) || (into_focused_field(&line) && self.types_into_secure()))
        {
            return Err(privacy::SECURE_FIELD.into());
        }
        let via = self.input.post(&events, self.opts.mode, self.target_binding)?;
        match line {
            Line::Click { x, y, .. } | Line::Double { x, y } => {
                self.clicked = Some(((x, y), mapping));
                self.secure_focus = false;
            }
            _ => {}
        }
        Ok(json!({ "via": via }))
    }

    fn types_into_secure(&mut self) -> bool {
        if self.secure_focus {
            return true;
        }
        let Some(target) = self.target_binding else { return true };
        let (clicked, m) = match self.clicked {
            Some((p, m)) => (Some(p), m),
            None => match self.frames.back() {
                Some((_, m)) => (None, *m),
                None => return true,
            },
        };
        match self.ax.tree(target, m.region, m.frame) {
            Ok(tree) => privacy::types_into_secure(&tree, target, clicked),
            Err(_) => true,
        }
    }

    fn run_element(&mut self, c: &WireCommand, line: &Line) -> Result<Value, String> {
        let target = self.target_binding.ok_or("no_target_app")?;
        let r = c.element.as_ref().ok_or("bad_command: element line without a table")?;
        let n = match line {
            Line::PressElement { n } | Line::TypeElement { n, .. } | Line::FocusElement { n } => *n,
            _ => unreachable!(),
        };
        if n != r.n {
            return Err("bad_command: element id differs from the table reference".into());
        }
        let (_, table) = self.tables.iter().find(|(t, _)| *t == r.table).ok_or("stale_target")?;
        let el = table.iter().find(|e| e.n == Some(n)).cloned().ok_or("stale_target")?;
        let m = self.frames.back().map(|(_, m)| *m).ok_or("no_frame_mapping")?;
        let tree = self.ax.tree(target, m.region, m.frame)?;
        let (now, _) = privacy::element_table(&tree, target, m.frame);
        let current = now
            .into_iter()
            .find(|e| {
                e.role == el.role
                    && (e.title.as_ref(), e.label.as_ref(), e.placeholder.as_ref(), e.id.as_ref())
                        == (el.title.as_ref(), el.label.as_ref(), el.placeholder.as_ref(), el.id.as_ref())
                    && (e.x - el.x).abs() <= 1
                    && (e.y - el.y).abs() <= 1
                    && (e.w - el.w).abs() <= 1
                    && (e.h - el.h).abs() <= 1
            })
            .ok_or("stale_target")?;
        let action = match line {
            Line::PressElement { .. } => AxAction::Press,
            Line::FocusElement { .. } => AxAction::Focus,
            Line::TypeElement { text, .. } => AxAction::Insert(text.clone()),
            _ => unreachable!(),
        };
        if current.enabled == Some(false) && action != AxAction::Focus {
            return Err("element_disabled".into());
        }
        let secure_row = current.role == privacy::SECURE_ROLE;
        if self.opts.mode == Mode::Background && secure_row {
            return Err(privacy::SECURE_BACKGROUND_FOCUS.into());
        }
        if self.opts.mode == Mode::Background
            && (matches!(action, AxAction::Focus)
                || (matches!(action, AxAction::Press)
                    && matches!(current.role.as_str(), "field" | "combobox" | "document")))
        {
            return Err("background_focus: focusing would steal foreground in Background mode".into());
        }
        let read_back = json!({ "role": current.role, "title": current.title, "label": current.label });
        if self.opts.mode == Mode::DryRun {
            return Ok(json!({ "via": "dry-run", "planned": [format!("ax #{n}")], "element": read_back }));
        }
        self.clicked = None;
        let via = self.ax.act(target, &current, &action)?;
        self.secure_focus = secure_row;
        Ok(json!({ "via": via, "element": read_back }))
    }

    fn status(&self) -> StatusSnapshot {
        StatusSnapshot {
            ok: true,
            connected: self.session_id.is_some(),
            session_id: self.session_id.clone(),
            mode: self.opts.mode.as_str().into(),
            profile: match self.opts.profile {
                CaptureProfile::Baseline => "baseline".into(),
                CaptureProfile::Tuned => "tuned".into(),
            },
            target_app: self.target_name.clone(),
            target_pid: self.target_binding.map(|b| b.pid),
            target_health: self.target_health(),
            capture_consent: self.capture_consent,
            frames_sent: self.frames_sent,
            frames_ready: self.frames_sent > 0 && self.capture_consent && !self.stopped,
            stopped: self.stopped,
            active_task_id: self.active_task_id,
            pending_confirm: self.confirm.view(Instant::now()),
            last_error: self.last_error.clone(),
            last_capture_timing: self.capture_timings.back().cloned(),
            action_timings: self.action_timings.iter().cloned().collect(),
            capture_timings: self.capture_timings.iter().cloned().collect(),
        }
    }

    fn handle_ipc(&mut self, req: IpcReq) -> Value {
        match req.op.as_str() {
            "status" => serde_json::to_value(self.status()).unwrap_or_else(|_| json!({"ok": false})),
            "set_consent" => {
                self.capture_consent = req.accepted.unwrap_or(false);
                if self.capture_consent {
                    let _ = self.capture_frame();
                }
                serde_json::to_value(self.status()).unwrap_or_else(|_| json!({"ok": false}))
            }
            "bind_target" => {
                let Some(name) = req.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                    return json!({ "ok": false, "error": "target name required" });
                };
                if name.eq_ignore_ascii_case("windowsterminal") || name.eq_ignore_ascii_case("applicationframehost") {
                    return json!({ "ok": false, "error": "refused target app" });
                }
                if self.opts.fake {
                    self.target_name = Some(name.into());
                    self.target_binding = Some(TargetBinding { pid: 4242, start_time: 1 });
                    return serde_json::to_value(self.status()).unwrap_or_else(|_| json!({"ok": false}));
                }
                #[cfg(windows)]
                {
                    match freefall_windows::win::find_target(name) {
                        Ok(binding) => {
                            let h = check_target_health(binding);
                            if h.elevated_mismatch {
                                return json!({ "ok": false, "error": "target is elevated", "health": h });
                            }
                            self.target_name = Some(name.into());
                            self.target_binding = Some(binding);
                            let displays = self.capture.displays();
                            let display = match displays.as_slice() {
                                [only] => only.id,
                                _ => pick_private_display(binding, &displays, &self.capture.windows()).unwrap_or(1),
                            };
                            self.scope = CaptureScope::Private { display, binding, name: name.into() };
                            self.guard = FrameGuard::new(&self.scope);
                            return serde_json::to_value(self.status()).unwrap_or_else(|_| json!({"ok": false}));
                        }
                        Err(e) => return json!({ "ok": false, "error": e }),
                    }
                }
                #[cfg(not(windows))]
                json!({ "ok": false, "error": "windows only" })
            }
            "confirm_reply" => {
                let Some(cid) = req.confirm_id.as_deref() else {
                    return json!({ "ok": false, "error": "confirm_id required" });
                };
                let target_alive = self.target_binding.is_none_or(|b| self.probe.start_time(b.pid) == Some(b.start_time));
                match self.confirm.resolve(
                    cid,
                    req.task_id,
                    req.cmd_id.as_deref(),
                    req.approved.unwrap_or(false),
                    target_alive,
                    Instant::now(),
                ) {
                    Ok(decision) => {
                        let approved = decision.approved;
                        let reason = decision.reason;
                        let _ = self.reply_confirm(decision);
                        json!({ "ok": true, "approved": approved, "reason": reason })
                    }
                    Err(reason) => json!({ "ok": false, "error": reason }),
                }
            }
            "submit_text" => {
                if !self.capture_consent {
                    return json!({ "ok": false, "error": "capture consent required" });
                }
                let Some(text) = req.text.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                    return json!({ "ok": false, "error": "text required" });
                };
                let _ = self.capture_frame();
                match self.send(ev::INPUT_TEXT_APPEND, &json!({ "text": text })) {
                    Ok(()) => json!({ "ok": true }),
                    Err(e) => json!({ "ok": false, "error": e }),
                }
            }
            "capture_once" => {
                if !self.capture_consent {
                    return json!({ "ok": false, "error": "capture consent required" });
                }
                match self.capture_frame() {
                    Ok(timing) => json!({ "ok": true, "timing": timing, "frames_sent": self.frames_sent }),
                    Err(e) => json!({ "ok": false, "error": e }),
                }
            }
            "stop" => {
                let _ = self.trigger_stop("ipc_stop");
                json!({ "ok": true, "stopped": true })
            }
            "metrics" => json!({
                "ok": true,
                "capture_timings": self.capture_timings.iter().collect::<Vec<_>>(),
                "action_timings": self.action_timings.iter().collect::<Vec<_>>(),
                "frames_sent": self.frames_sent,
            }),
            "shutdown" => {
                let _ = self.trigger_stop("shutdown");
                self.shutdown = true;
                json!({ "ok": true, "shutdown": true })
            }
            _ => json!({ "ok": false, "error": "unknown_op" }),
        }
    }

    fn run_loop(&mut self, ipc_rx: Receiver<IpcCommand>) -> Result<(), String> {
        let interval = Duration::from_millis(self.opts.frame_interval_ms.max(50));
        while !self.shutdown {
            self.poll_user()?;
            if let Some(expired) = self.confirm.expire(Instant::now()) {
                let _ = self.reply_confirm(expired);
            }
            while let Ok(cmd) = ipc_rx.try_recv() {
                let resp = self.handle_ipc(cmd.req);
                let _ = cmd.reply.send(resp);
            }
            if self.shutdown {
                break;
            }
            let due = self.wake.map_or(Duration::from_millis(25), |w| w.saturating_duration_since(Instant::now()).min(Duration::from_millis(25)));
            match self.t.recv(due) {
                Ok(Some(Incoming::Text(text))) => {
                    if let Ok(event) = BrainEvent::parse(&text) {
                        self.handle_event(event)?;
                    }
                }
                Ok(Some(Incoming::Binary(_))) => {}
                Ok(Some(Incoming::Closed)) => {
                    let _ = self.trigger_stop("disconnected");
                    break;
                }
                Ok(None) => {
                    self.run_queue()?;
                }
                Err(e) => {
                    self.last_error = Some(e);
                    let _ = self.trigger_stop("transport_error");
                    break;
                }
            }
            if self.capture_consent
                && !self.stopped
                && self.last_capture.is_none_or(|t| t.elapsed() >= interval)
            {
                let _ = self.capture_frame();
            }
        }
        Ok(())
    }
}

impl Drop for Resident {
    fn drop(&mut self) {
        if let Some(d) = self.confirm.deny_active("disconnect") {
            let _ = self.reply_confirm(d);
        }
        if !self.opts.mode.posts_nothing() {
            let _ = self.input.let_go();
        }
    }
}

fn run(opts: Opts) -> Result<(), String> {
    let ipc_token = std::env::var(IPC_TOKEN_ENV)
        .map_err(|_| format!("{IPC_TOKEN_ENV} must be set"))?;
    if !valid_ipc_token(&ipc_token) {
        return Err(format!("{IPC_TOKEN_ENV} must be 32+ printable ASCII chars with no spaces"));
    }

    #[cfg(windows)]
    let fast_cap_probe = Arc::new(Mutex::new(None));

    let (capture, ax, input, probe, scope, binding, monitor): (
        Box<dyn freefall_client_core::backend::Capture>,
        Box<dyn Accessibility>,
        Box<dyn Input>,
        Box<dyn ProcessProbe>,
        CaptureScope,
        Option<TargetBinding>,
        Box<dyn FnMut() -> Vec<UserEvent>>,
    ) = if opts.fake {
        let b = opts.private.as_ref().map(|_| TargetBinding { pid: 4242, start_time: 1 });
        let (backends, _) = fakes::backends(b);
        let sc = match (&opts.private, b) {
            (Some(name), Some(binding)) => CaptureScope::Private { display: 1, binding, name: name.clone() },
            _ => CaptureScope::FullScreen { display: 1 },
        };
        (backends.capture, backends.ax, backends.input, backends.probe, sc, b, Box::new(Vec::new))
    } else {
        #[cfg(windows)]
        {
            freefall_windows::win::init()?;
            let target = opts.private.as_deref().map(freefall_windows::win::find_target).transpose()?;
            let fast = fast_capture::FastWinCapture::new(target, opts.profile)?;
            let displays = fast.displays();
            let sc = match (&opts.private, target) {
                (Some(name), Some(binding)) => {
                    let display = match displays.as_slice() {
                        [only] => only.id,
                        _ => pick_private_display(binding, &displays, &fast.windows())
                            .ok_or_else(|| format!("no visible window of {name:?} on any display"))?,
                    };
                    CaptureScope::Private { display, binding, name: name.clone() }
                }
                _ => CaptureScope::FullScreen { display: 1 },
            };
            let cap_box: Box<dyn freefall_client_core::backend::Capture> = Box::new(TimingCaptureWrapper {
                inner: fast,
                sink: Arc::clone(&fast_cap_probe),
            });
            let ax_box = Box::new(freefall_windows::win::ax::WinAx::new(opts.mode == Mode::Background)?);
            let input_box = Box::new(freefall_windows::win::input::WinInput::default());
            let probe_box = Box::new(freefall_windows::win::probe::WinProbe);
            let mon = freefall_windows::win::monitor::Monitor::start()?;
            (cap_box, ax_box, input_box, probe_box, sc, target, Box::new(move || mon.drain()))
        }
        #[cfg(not(windows))]
        return Err("real Windows backends run on Windows only; use --fake".into());
    };

    let ipc_rx = spawn_ipc_server(opts.ipc_port, ipc_token)?;
    let t = WsTransport::connect(&opts.brain, Duration::from_secs(5))?;
    let owner_token = owner::from_env(&opts.brain);
    let guard = FrameGuard::new(&scope);

    let mut resident = Resident {
        target_name: opts.private.clone(),
        target_binding: binding,
        capture_consent: opts.accept_consent,
        opts,
        t,
        capture,
        #[cfg(windows)]
        fast_cap_probe,
        ax,
        input,
        probe,
        monitor,
        started: Instant::now(),
        ids: 0,
        session_id: None,
        seq: 0,
        scope,
        guard,
        frames: VecDeque::new(),
        tables: VecDeque::new(),
        last_table: None,
        table_serial: 0,
        arbiter: InputArbiter::new(),
        confirm: ConfirmGate::new(),
        queue: VecDeque::new(),
        wake: None,
        finished: Vec::new(),
        frames_sent: 0,
        stopped: false,
        active_task_id: None,
        clicked: None,
        secure_focus: false,
        last_error: None,
        last_capture: None,
        capture_timings: VecDeque::new(),
        action_timings: VecDeque::new(),
        shutdown: false,
    };
    resident.handshake(owner_token)?;
    if resident.capture_consent {
        let _ = resident.capture_frame();
    }
    resident.run_loop(ipc_rx)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let opts = match parse_opts(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    if let Err(e) = run(opts) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
