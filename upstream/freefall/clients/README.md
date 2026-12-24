# Freefall clients for Windows and Linux

Rust workspace: `core` (shared, OS-neutral), `windows`, `linux`. The macOS
client is the Swift package in `app/` (moving to `clients/macos/`). Layout,
technology choice and first tasks: `MONOREPO.md`.

```
make test-clients       # every Rust test, plus end-to-end runs against the real brain with the fake model
make test-windows       # Windows crate only
make check-windows      # type-check the real Windows backends from any OS (needs the msvc target in rustup)
make test-linux         # Linux crate only
make check-linux        # type-check the Linux backends for x86_64 Linux from any OS (rustup target)
make e2e-linux          # Linux only: real backends against Xvfb, at-spi2-core and GTK windows
make appimage-linux     # Linux x86_64 only: AppImage with the bundled brain (the release workflow builds the published one)
make build-clients      # release binaries
```

The Windows client's real backends, its fixture app, end-to-end test and MSI
packaging: `windows/README.md`.

Every test runs on any OS: the OS seams (`core/src/backend.rs`: capture,
accessibility, input, process identity) have fakes (`core/src/fakes.rs`) that
never capture the real screen or touch the real pointer or keyboard. The
end-to-end tests start the brain with the scripted fake model
(`scripts/fake_brain.py`, loopback only, no key) when `FREEFALL_PYTHON` points
at a Python with the brain installed; `make test-clients` sets it.

Try a client against a local brain, with the fakes:

```
cargo run --manifest-path clients/Cargo.toml -p freefall-linux -- --fake --text "show me a dry run"
```

Modes: dry-run (the default), background (needs `--private`: it acts only on
the bound app), guide (explain, point and draw; the client refuses every
acting command itself) and drive (needs the app's consent flow, so the
headless binaries refuse it).

## Linux client

```
freefall-linux [--brain URL] [--text TEXT] [--mode dry-run|background|guide] [--private NAME|pid:N]
               [--max-width N]
freefall-linux stop     stop the running client (see "Stop on any desktop")
```

Screenshots are scaled down by a whole factor to at most 1920 px wide.
`--max-width N` (320 to 7680) sets another cap. A vision model on this
computer (Ollama, LM Studio, vLLM) can take over a minute to read a 1920 px
screenshot on a small GPU or the CPU; `--max-width 1280` sends 960 px on a
1920-wide screen and answers much sooner (public #1225). The brain gives a
model server on this computer up to 300 s per read, and a timeout with one
names this flag.

| Part | X11 | Wayland |
|---|---|---|
| Full screen (default) | root window, RandR monitors | ScreenCast portal, monitor source, PipeWire (`pipewire` feature) |
| Private mode (fail closed) | the target's own window pixmaps (Composite) on a black frame; windows by `_NET_WM_PID` plus /proc start time; a window shows only after Damage reports the app redrew all of it since its pixmap was made (first redirect, map, resize) | ScreenCast portal, window source (the compositor streams that one window) |
| Password manager windows (desktop apps) | the visible part blacked out of every frame, full screen and Private mode, by /proc name, executable or WM_CLASS, and the KDE wallet daemon's "KDE Wallet" and Seahorse's "Passwords and Keys" by exact WM_NAME (`privacy::is_password_manager`); a managed, non-32-bit window above covers it (`privacy::visible_vaults`); the list is read before and after each grab; `--show-password-managers` turns it off | not hidden: the portal hands over finished frames and lists no windows |
| Accessibility (Private mode only) | AT-SPI over zbus, only connections whose pid (and start time) is the target, checked again for every bus name met while walking; password text never read (listed by role and frame only); full-screen runs never touch AT-SPI | same |
| Background mode | AT-SPI Action (a press-like action only, never "action 0"), EditableText, Component.GrabFocus; pointer and keyboard untouched; coordinate input refused | same |
| Drive mode | XTest (refused while the user holds a modifier) | RemoteDesktop portal |
| Esc twice | XInput2 raw events; XTest input is tagged as the agent's | GlobalShortcuts portal stop shortcut (default Super+Esc), stops everything at once; counts only when the compositor reports the keys it bound |
| Stop on any desktop | `freefall-linux stop`, or `kill -USR1 <pid>` | same |

Every run prints at its start which stops are active, for example
`stop: press the stop shortcut (Super+Escape); or run freefall-linux stop ...;
or run kill -USR1 4242`, and, on its own line, why one that usually works is
missing (`stop: not available: the stop shortcut: ...`, with the portal's
own words). The sharing line after the yes names the same ones.

`freefall-linux stop` (`Freefall.AppImage stop`, or `freefall stop` with the
one-line install) creates `~/.freefall/stop` (always as a new file, mode
0600, so a link put there is refused, never followed; `~/.freefall` is made
or tightened to 0700). A running client checks for it
every 100 ms, removes it and stops everything at once, like Esc twice. It
needs nothing from the desktop, so it works where the stop shortcut can not
be bound (public #820, #2297, #2417, #2392): GNOME before 48 (no
GlobalShortcuts portal), GNOME without an installed `.desktop` file for the
app id ("An app id is required"), and Hyprland, which ignores the proposed
keys and binds none. To stop with one key there, add a custom shortcut in
the desktop's own keyboard settings that runs `freefall-linux stop` (GNOME:
Settings > Keyboard > Custom Shortcuts; Hyprland: `bind = SUPER SHIFT,
Escape, exec, freefall stop`; use the full path of the AppImage or of
`freefall-linux` when it is not on the desktop's PATH), or run it from
another terminal. SIGUSR1 to the
client's process id (printed at start) does the same. A stop file left from
before a run is removed when the run starts, so it never stops a new run.
Ctrl+C in the client's terminal also ends the run. Esc twice on X11 and the
stop shortcut on Wayland keep working as before, next to it, and if any of
these watchers ends, the run stops. The Linux client sends no voice, so a
spoken stop word does not apply to it.

Background mode needs at least one working stop (Esc twice, a bound stop
shortcut, or the stop file): without any, only dry-run and guide run, and
the refusal names each reason.
Portal calls time out (10 s for a call, 120 s for a dialog answer).
The screen-share dialog is remembered (public #2608): Freefall asks the
portal to keep the choice until revoked (`persist_mode` 2, on SelectSources
for a screencast, on SelectDevices for screencast plus remote desktop) and
sends back the `restore_token` the last Start returned, so after you allow
it once (KDE: "allow without asking next time") the next run starts without
the dialog. Tokens are kept in `~/.freefall/portal-restore/` (folder 0700,
files 0600), one per session kind and source: full screen has its own, and
a Private-mode window has one per `--private` name (the file is named by
the SHA-256 of the whole name), so a window picked for one app is never
restored for full screen or another app. `--private pid:N` is never
remembered: a later process with that number is another app. When a
remembered window is restored, the run prints one line naming the app and
the token file to delete to pick another window. A token is used once and
replaced by the new one. If the portal refuses a saved token, it is deleted
and the dialog shows again; a cancelled dialog is not asked again in that
run. To forget every choice, delete that folder (or revoke it in the
desktop's settings).
After the Wayland portal opens the stream, Freefall waits up to 5 seconds
for the first usable PipeWire frame. If the portal omits the stream size
or reports an empty size, Freefall uses the frame dimensions.
The capture links only to the portal's own stream: by its `pipewire-serial`
(ScreenCast v6), or, from an older portal, by the node id that session
returned, and only when the portal's PipeWire remote lists that node. If it
does not, capture is refused; it never falls back to another node, such as
a camera.
Frames come as 32-bit RGB in shared memory or, for compositors that share
only DMA-BUFs and require a modifier (niri), as linear DMA-BUFs, which the
CPU reads directly. Tiled DMA-BUF layouts are not offered. If the compositor
and Freefall find no format in common, PipeWire's error ("no more input
formats") stops capture at once instead of after the 5 seconds.

`--private NAME` matches /proc comm, the executable name, X11 WM_CLASS or the
AT-SPI application name; two running instances are refused (use `pid:N`).
The client sends `platform: "linux"` in session.create (the core derives it
from the client name).

What has run where:

- macOS: every pure part (pixels and JPEG, window ownership, paint tracking,
  the AT-SPI walk over a scripted bus, key maps, XInput2 mapping, portal
  parsing, target resolution, the stop-monitor rule) is unit-tested;
  `make check-linux` type-checks and clippy-checks all Linux code except the
  `pipewire` module.
- Real Linux (Ubuntu 24.04, Xvfb, throwaway machine): `scripts/e2e.sh`
  passes, and `pw.rs` type-checks against libpipewire. The Wayland portals
  at runtime have not run; the AppImage script has run there (see the PR).
- Wayland Private mode: the portal does not say which process owns the
  window the user picked, so the binding is the user's pick in the dialog.

The AppImage script remaps build paths in the binary (`--remap-path-prefix`),
drops pip's `direct_url.json`, and fails if the home or repo path appears in
the client, the brain or its metadata.

Hosted services (public #1250): the brain the AppImage or the Windows client
starts by itself keeps the shell's keys but runs with `serve
--only-named-hosted`, so the safety check and speech-to-text use a hosted
model only when you named one (`decider` / `stt` in the config file,
`FREEFALL_DECIDER` / `FREEFALL_STT`, `--decider` / `--stt`). Both
clients print at the start of every run which hosted services the brain sends
the screen, text or audio to, from its `session.created`; a job an older brain
does not report is printed as "an unknown service". `Freefall.AppImage brain`
and `freefall-brain.cmd` run by hand do not add the flag.

Consent before the first frame: a run without `--text` connects, prints
"connected, no screen sent" and exits. It sends no frame, and the client
builds no screen or input backend for it (on Wayland no screen-share dialog).
A real run with `--text` names those hosted services, and the brain itself
when `--brain` is on another machine, then waits for Enter before its first
frame (`--yes` accepts without asking; no terminal and no `--yes` sends no
frame). What is shared and how to stop is printed after the yes. The yes is
kept per recipient in `~/.freefall/client-consent.json`
(`%USERPROFILE%\.freefall` on Windows), and a run that names a service not
accepted yet asks again, as the Mac app's disclosure does. `--fake` runs send
the fixture frame and do not ask.

Owner proof: a launcher that starts the brain (AppRun, `freefall.cmd`, the
Windows client's own start) gives it a fresh 32-byte token in
`FREEFALL_OWNER_TOKEN`, and the client the same token with
`FREEFALL_OWNER_BRAIN` naming that brain's URL. The client proves the token
with HMAC-SHA256 over a fresh nonce in `session.create` and stops with "brain
not verified" before any frame unless the brain proves it back in
`session.created` (the Mac app's handshake, `core/src/owner.rs`). A brain the
launch did not start is used but named: "brain not verified: this launch did
not start the brain". The Windows client starts its brain on the next free
port when another program (not a Freefall brain) holds the asked one.
`FREEFALL_OWNER_BRAIN` names the brain the token is for, so a token in the
environment is never offered to a brain at another address. Until the proof
matches, the client acts on nothing the brain sends. A brain started with a
token serves only the Freefall that started it, so a second launch while it
runs (a second AppImage, Start menu entry or terminal run) is refused: the
client says another Freefall is running and to close it first, and exits 3.

Dependencies are pinned exactly in `Cargo.toml` and fixed with checksums in
`Cargo.lock`; build with `--locked`. Add one only pinned, with a reason.
Linux: `x11rb` 0.13.2, `zbus` 5.13.2 (pure Rust), `jpeg-encoder` 0.6.1 (pure
Rust, all OSes), `pipewire` 0.9.2 (optional, needs libpipewire-0.3 and clang).
