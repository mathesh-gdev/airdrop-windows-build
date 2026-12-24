//! M4 capture backend with reusable D3D11 staging textures, tighter WGC polling,
//! configurable scale/quality, single-window zero-clone fast path, per-stage
//! timing metrics, and explicit window health diagnostics (hung/minimized/elevated).
//!
//! Preserves exact coordinate mapping and password-manager black-out redaction.

#[cfg(windows)]
use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureProfile {
    Baseline,
    Tuned,
}

impl CaptureProfile {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "baseline" => Some(Self::Baseline),
            "tuned" => Some(Self::Tuned),
            _ => None,
        }
    }

    pub fn max_edge(self) -> u32 {
        match self {
            Self::Baseline => 1920,
            Self::Tuned => 1280,
        }
    }

    pub fn jpeg_quality(self) -> f32 {
        match self {
            Self::Baseline => 0.70,
            Self::Tuned => 0.65,
        }
    }

    pub fn reuse_staging(self) -> bool {
        matches!(self, Self::Tuned)
    }

    pub fn poll_sleep(self) -> Duration {
        match self {
            Self::Baseline => Duration::from_millis(10),
            Self::Tuned => Duration::from_millis(2),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CaptureStageTiming {
    pub profile: &'static str,
    pub layout_us: u64,
    pub wgc_wait_us: u64,
    pub d3d_read_us: u64,
    pub composite_us: u64,
    pub blackout_us: u64,
    pub fit_us: u64,
    pub jpeg_us: u64,
    pub total_us: u64,
    pub jpeg_bytes: usize,
    pub frame_w: u32,
    pub frame_h: u32,
    pub staging_reused: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TargetHealth {
    pub alive: bool,
    pub minimized: bool,
    pub hung: bool,
    pub elevated_mismatch: bool,
    pub window_count: usize,
    pub note: Option<String>,
}

#[cfg(windows)]
mod imp {
    use std::mem::ManuallyDrop;

    use freefall_client_core::backend::{Capture, Frame};
    use freefall_client_core::privacy::{CapturePlan, TargetBinding, WindowInfo, black_out};
    use freefall_client_core::protocol::DisplayInfo;
    use freefall_windows::frame::{self, Bgra, Layer};
    use freefall_windows::win::probe;
    use freefall_windows::winlist;
    use windows::Graphics::Capture::{Direct3D11CaptureFramePool, GraphicsCaptureItem, GraphicsCaptureSession};
    use windows::Graphics::DirectX::Direct3D11::IDirect3DDevice;
    use windows::Graphics::DirectX::DirectXPixelFormat;
    use windows::Graphics::SizeInt32;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HGLOBAL, HMODULE, LPARAM, RECT};
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
    use windows::Win32::Graphics::Direct3D11::{
        D3D11_CPU_ACCESS_READ, D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_MAP_READ, D3D11_MAPPED_SUBRESOURCE,
        D3D11_SDK_VERSION, D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING, D3D11CreateDevice, ID3D11Device,
        ID3D11DeviceContext, ID3D11Multithread, ID3D11Texture2D,
    };
    use windows::Win32::Graphics::Dxgi::IDXGIDevice;
    use windows::Win32::Graphics::Gdi::{EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO};
    use windows::Win32::Graphics::Imaging::{
        CLSID_WICImagingFactory, GUID_ContainerFormatJpeg, GUID_WICPixelFormat24bppBGR, IWICBitmapFrameEncode,
        IWICImagingFactory, WICBitmapEncoderNoCache,
    };
    use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
    use windows::Win32::System::Com::StructuredStorage::{CreateStreamOnHGlobal, IPropertyBag2, PROPBAG2};
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, CoCreateInstance, STATFLAG_NONAME, STATSTG, STREAM_SEEK_SET,
    };
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::Win32::System::Variant::{VARIANT, VARIANT_0, VARIANT_0_0, VARIANT_0_0_0, VT_R4};
    use windows::Win32::System::WinRT::Direct3D11::{
        CreateDirect3D11DeviceFromDXGIDevice, IDirect3DDxgiInterfaceAccess,
    };
    use windows::Win32::System::WinRT::Graphics::Capture::IGraphicsCaptureItemInterop;
    use windows::Win32::UI::WindowsAndMessaging::{IsHungAppWindow, IsIconic, MONITORINFOF_PRIMARY};
    use windows::core::{BOOL, GUID, Interface, PWSTR, w};

    use super::{CaptureProfile, CaptureStageTiming, TargetHealth};
    use std::time::{Duration, Instant};

    const FORMAT: DirectXPixelFormat = DirectXPixelFormat::B8G8R8A8UIntNormalized;
    const FIRST_FRAME_WAIT: Duration = Duration::from_secs(2);

    fn err(what: &'static str) -> impl Fn(windows::core::Error) -> String {
        move |e| format!("capture: {what}: {e}")
    }

    pub fn is_process_elevated(pid: u32) -> Option<bool> {
        unsafe {
            let handle = if pid == GetCurrentProcessId() {
                GetCurrentProcess()
            } else {
                OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?
            };
            let close_proc = pid != GetCurrentProcessId();
            let mut token = HANDLE::default();
            let tok_ok = OpenProcessToken(handle, TOKEN_QUERY, &mut token).is_ok();
            let elevated = if tok_ok {
                let mut info = TOKEN_ELEVATION::default();
                let mut ret_len = 0u32;
                let ok = GetTokenInformation(
                    token,
                    TokenElevation,
                    Some(&mut info as *mut _ as *mut _),
                    size_of::<TOKEN_ELEVATION>() as u32,
                    &mut ret_len,
                )
                .is_ok();
                let _ = CloseHandle(token);
                ok.then_some(info.TokenIsElevated != 0)
            } else {
                None
            };
            if close_proc {
                let _ = CloseHandle(handle);
            }
            elevated
        }
    }

    pub fn check_target_health(target: TargetBinding) -> TargetHealth {
        if probe::start_time(target.pid) != Some(target.start_time) {
            return TargetHealth {
                alive: false,
                note: Some("Target process exited.".into()),
                ..Default::default()
            };
        }
        let windows = probe::windows();
        let owned = winlist::paint_order(&windows, target);
        let self_elevated = is_process_elevated(unsafe { GetCurrentProcessId() }).unwrap_or(false);
        let target_elevated = is_process_elevated(target.pid).unwrap_or(false);
        let elevated_mismatch = target_elevated && !self_elevated;
        let mut minimized = false;
        let mut hung = false;
        for (h, _) in &owned {
            unsafe {
                let hwnd = probe::hwnd(*h);
                if IsIconic(hwnd).as_bool() {
                    minimized = true;
                }
                if IsHungAppWindow(hwnd).as_bool() {
                    hung = true;
                }
            }
        }
        let note = if elevated_mismatch {
            Some("Target is running as administrator; background input and Esc hooks may be blocked.".into())
        } else if hung {
            Some("Target window is not responding (hung).".into())
        } else if owned.is_empty() {
            Some("Target has no visible uncloaked window (may be minimized or hidden).".into())
        } else if minimized {
            Some("Target window is minimized.".into())
        } else {
            None
        };
        TargetHealth {
            alive: true,
            minimized,
            hung,
            elevated_mismatch,
            window_count: owned.len(),
            note,
        }
    }

    struct JpegEnc {
        factory: IWICImagingFactory,
        quality: f32,
    }

    impl JpegEnc {
        fn new(quality: f32) -> Result<Self, String> {
            let factory = unsafe { CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER) }
                .map_err(err("wic factory"))?;
            Ok(Self { factory, quality })
        }

        fn encode(&self, img: &Bgra) -> Result<Vec<u8>, String> {
            let (stride, rows) = frame::to_bgr24(img);
            unsafe {
                let stream = CreateStreamOnHGlobal(HGLOBAL::default(), true).map_err(err("stream"))?;
                let encoder = self
                    .factory
                    .CreateEncoder(&GUID_ContainerFormatJpeg, std::ptr::null())
                    .map_err(err("encoder"))?;
                encoder
                    .Initialize(&stream, WICBitmapEncoderNoCache)
                    .map_err(err("encoder init"))?;
                let mut f: Option<IWICBitmapFrameEncode> = None;
                let mut props: Option<IPropertyBag2> = None;
                encoder.CreateNewFrame(&mut f, &mut props).map_err(err("jpeg frame"))?;
                let f = f.ok_or("jpeg: no frame")?;
                if let Some(props) = &props {
                    let name = w!("ImageQuality");
                    let bag = PROPBAG2 {
                        pstrName: PWSTR(name.as_ptr() as *mut u16),
                        ..Default::default()
                    };
                    let value = VARIANT {
                        Anonymous: VARIANT_0 {
                            Anonymous: ManuallyDrop::new(VARIANT_0_0 {
                                vt: VT_R4,
                                Anonymous: VARIANT_0_0_0 { fltVal: self.quality },
                                ..Default::default()
                            }),
                        },
                    };
                    props.Write(1, &bag, &value).map_err(err("jpeg quality"))?;
                }
                f.Initialize(props.as_ref()).map_err(err("frame init"))?;
                f.SetSize(img.width, img.height).map_err(err("size"))?;
                let mut format: GUID = GUID_WICPixelFormat24bppBGR;
                f.SetPixelFormat(&mut format).map_err(err("format"))?;
                if format != GUID_WICPixelFormat24bppBGR {
                    return Err("jpeg: encoder refused 24-bit BGR".into());
                }
                f.WritePixels(img.height, stride, &rows).map_err(err("pixels"))?;
                f.Commit().map_err(err("frame commit"))?;
                encoder.Commit().map_err(err("commit"))?;

                let mut stat = STATSTG::default();
                stream.Stat(&mut stat, STATFLAG_NONAME).map_err(err("stat"))?;
                let len = usize::try_from(stat.cbSize).map_err(|_| "jpeg: too large")?;
                stream.Seek(0, STREAM_SEEK_SET, None).map_err(err("seek"))?;
                let mut out = vec![0u8; len];
                let mut read = 0u32;
                stream
                    .Read(out.as_mut_ptr().cast(), len as u32, Some(&mut read))
                    .ok()
                    .map_err(err("read"))?;
                out.truncate(read as usize);
                if out.len() < 4 || out[..2] != [0xFF, 0xD8] {
                    return Err("jpeg: invalid output".into());
                }
                Ok(out)
            }
        }
    }

    struct StagingCache {
        key: (u32, u32, i32),
        tex: ID3D11Texture2D,
    }

    struct D3d {
        device: ID3D11Device,
        context: ID3D11DeviceContext,
        winrt: IDirect3DDevice,
        staging: Option<StagingCache>,
        reuse: bool,
    }

    impl D3d {
        fn new(reuse: bool) -> Result<Self, String> {
            let mut device: Option<ID3D11Device> = None;
            let mut context: Option<ID3D11DeviceContext> = None;
            unsafe {
                D3D11CreateDevice(
                    None,
                    D3D_DRIVER_TYPE_HARDWARE,
                    HMODULE::default(),
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    None,
                    D3D11_SDK_VERSION,
                    Some(&mut device),
                    None,
                    Some(&mut context),
                )
            }
            .map_err(err("D3D11 device"))?;
            let device = device.ok_or("capture: no D3D11 device")?;
            let context = context.ok_or("capture: no D3D11 context")?;
            let guard: ID3D11Multithread = context.cast().map_err(err("D3D11 multithread"))?;
            let _ = unsafe { guard.SetMultithreadProtected(true) };
            let dxgi: IDXGIDevice = device.cast().map_err(err("DXGI device"))?;
            let winrt: IDirect3DDevice = unsafe { CreateDirect3D11DeviceFromDXGIDevice(&dxgi) }
                .and_then(|i| i.cast())
                .map_err(err("WinRT device"))?;
            Ok(Self {
                device,
                context,
                winrt,
                staging: None,
                reuse,
            })
        }

        fn read(&mut self, texture: &ID3D11Texture2D, size: SizeInt32) -> Result<(Bgra, bool), String> {
            let mut desc = D3D11_TEXTURE2D_DESC::default();
            unsafe {
                texture.GetDesc(&mut desc);
                let key = (desc.Width, desc.Height, desc.Format.0);
                let mut reused = false;
                let staging = if self.reuse
                    && self.staging.as_ref().is_some_and(|s| s.key == key)
                {
                    reused = true;
                    self.staging.as_ref().unwrap().tex.clone()
                } else {
                    let mut sdesc = desc;
                    sdesc.Usage = D3D11_USAGE_STAGING;
                    sdesc.BindFlags = 0;
                    sdesc.CPUAccessFlags = D3D11_CPU_ACCESS_READ.0 as u32;
                    sdesc.MiscFlags = 0;
                    let mut tex: Option<ID3D11Texture2D> = None;
                    self.device
                        .CreateTexture2D(&sdesc, None, Some(&mut tex))
                        .map_err(err("staging texture"))?;
                    let tex = tex.ok_or("capture: no staging texture")?;
                    if self.reuse {
                        self.staging = Some(StagingCache { key, tex: tex.clone() });
                    }
                    tex
                };

                self.context.CopyResource(&staging, texture);
                let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                self.context
                    .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                    .map_err(err("map"))?;
                let w = (size.Width.max(1) as u32).min(desc.Width);
                let h = (size.Height.max(1) as u32).min(desc.Height);
                let pitch = mapped.RowPitch as usize;
                let row = w as usize * 4;
                let img = if mapped.pData.is_null() || h == 0 || row == 0 || pitch < row {
                    Err("capture: short texture readback".into())
                } else {
                    let len = pitch * (h as usize - 1) + row;
                    let bytes = std::slice::from_raw_parts(mapped.pData as *const u8, len);
                    Bgra::from_rows(w, h, pitch, bytes)
                };
                self.context.Unmap(&staging, 0);
                Ok((img?, reused))
            }
        }
    }

    struct Stream {
        pool: Direct3D11CaptureFramePool,
        session: GraphicsCaptureSession,
        size: SizeInt32,
        last: Option<Bgra>,
    }

    impl Stream {
        fn open(d3d: &D3d, item: GraphicsCaptureItem) -> Result<Self, String> {
            let size = item.Size().map_err(err("item size"))?;
            let pool = Direct3D11CaptureFramePool::CreateFreeThreaded(&d3d.winrt, FORMAT, 2, size)
                .map_err(err("frame pool"))?;
            let session = pool.CreateCaptureSession(&item).map_err(err("session"))?;
            session.StartCapture().map_err(err("start"))?;
            Ok(Self {
                pool,
                session,
                size,
                last: None,
            })
        }

        fn latest(
            &mut self,
            d3d: &mut D3d,
            poll_sleep: Duration,
        ) -> Result<(&Bgra, u64, u64, bool), String> {
            let t0 = Instant::now();
            let mut d3d_read_us = 0u64;
            let mut reused = false;
            let deadline = Instant::now()
                + if self.last.is_none() {
                    FIRST_FRAME_WAIT
                } else {
                    Duration::ZERO
                };
            let mut wait_us = 0u64;
            loop {
                let mut newest = None;
                while let Ok(f) = self.pool.TryGetNextFrame() {
                    if let Some(old) = newest.replace(f) {
                        let _ = old.Close();
                    }
                }
                if let Some(f) = newest {
                    wait_us = t0.elapsed().as_micros() as u64;
                    let content = f.ContentSize().map_err(err("content size"))?;
                    if !frame::has_pixels(content.Width, content.Height) {
                        let _ = f.Close();
                    } else {
                        let surface = f.Surface().map_err(err("surface"))?;
                        let access: IDirect3DDxgiInterfaceAccess =
                            surface.cast().map_err(err("surface access"))?;
                        let texture: ID3D11Texture2D =
                            unsafe { access.GetInterface() }.map_err(err("texture"))?;
                        let td = Instant::now();
                        let read_res = d3d.read(&texture, content);
                        d3d_read_us = td.elapsed().as_micros() as u64;
                        let _ = f.Close();
                        if content.Width != self.size.Width || content.Height != self.size.Height {
                            self.pool
                                .Recreate(&d3d.winrt, FORMAT, 2, content)
                                .map_err(err("recreate"))?;
                            self.size = content;
                        }
                        let (img, r) = read_res?;
                        reused = r;
                        self.last = Some(img);
                    }
                }
                if self.last.is_some() || Instant::now() >= deadline {
                    if wait_us == 0 {
                        wait_us = t0.elapsed().as_micros() as u64;
                    }
                    break;
                }
                std::thread::sleep(poll_sleep);
            }
            let img = self
                .last
                .as_ref()
                .ok_or_else(|| "capture: Windows.Graphics.Capture sent no frame".to_string())?;
            Ok((img, wait_us, d3d_read_us, reused))
        }
    }

    impl Drop for Stream {
        fn drop(&mut self) {
            let _ = self.session.Close();
            let _ = self.pool.Close();
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Monitor {
        handle: HMONITOR,
        rect: [i32; 4],
    }

    unsafe extern "system" fn collect_monitor(m: HMONITOR, _: HDC, _: *mut RECT, lparam: LPARAM) -> BOOL {
        let out = unsafe { &mut *(lparam.0 as *mut Vec<(HMONITOR, bool, RECT)>) };
        let mut info = MONITORINFO {
            cbSize: size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if unsafe { GetMonitorInfoW(m, &mut info) }.as_bool() {
            out.push((m, info.dwFlags & MONITORINFOF_PRIMARY != 0, info.rcMonitor));
        }
        BOOL(1)
    }

    fn monitors() -> Vec<Monitor> {
        let mut found: Vec<(HMONITOR, bool, RECT)> = Vec::new();
        let _ = unsafe {
            EnumDisplayMonitors(
                None,
                None,
                Some(collect_monitor),
                LPARAM(&mut found as *mut _ as isize),
            )
        };
        found.sort_by_key(|(_, primary, r)| (!primary, r.left, r.top));
        found
            .into_iter()
            .map(|(handle, _, r)| Monitor {
                handle,
                rect: [r.left, r.top, r.right, r.bottom],
            })
            .collect()
    }

    pub struct FastWinCapture {
        profile: CaptureProfile,
        d3d: D3d,
        jpeg: JpegEnc,
        monitors: Vec<Monitor>,
        streams: HashMap<isize, Stream>,
        target: Option<TargetBinding>,
        pub last_timing: Option<CaptureStageTiming>,
    }

    impl FastWinCapture {
        pub fn new(target: Option<TargetBinding>, profile: CaptureProfile) -> Result<Self, String> {
            let mut session = 0u32;
            let session = unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) }
                .ok()
                .map(|_| session);
            let supported = GraphicsCaptureSession::IsSupported()
                .map_err(|e| format!("{} ({:#010x})", e.message(), e.code().0));
            if let Some(why) = frame::capture_unavailable(session, supported) {
                return Err(why);
            }
            let monitors = monitors();
            if monitors.is_empty() {
                return Err("capture: no monitor".into());
            }
            Ok(Self {
                profile,
                d3d: D3d::new(profile.reuse_staging())?,
                jpeg: JpegEnc::new(profile.jpeg_quality())?,
                monitors,
                streams: HashMap::new(),
                target,
                last_timing: None,
            })
        }

        pub fn set_target(&mut self, target: Option<TargetBinding>) {
            self.target = target;
            self.streams.retain(|k, _| *k < 0);
        }

        fn interop() -> Result<IGraphicsCaptureItemInterop, String> {
            windows::core::factory::<GraphicsCaptureItem, IGraphicsCaptureItemInterop>()
                .map_err(err("interop"))
        }

        fn refresh_layout(&mut self) {
            let fresh = monitors();
            if fresh.is_empty() {
                return;
            }
            let old_pairs: Vec<(isize, [i32; 4])> =
                self.monitors.iter().map(|m| (m.handle.0 as isize, m.rect)).collect();
            let new_pairs: Vec<(isize, [i32; 4])> =
                fresh.iter().map(|m| (m.handle.0 as isize, m.rect)).collect();
            for key in winlist::stale_monitor_keys(&old_pairs, &new_pairs) {
                self.streams.remove(&key);
            }
            self.monitors = fresh;
        }

        fn ensure_monitor_stream(&mut self, display: u32) -> Result<([i32; 4], isize), String> {
            let m = *self
                .monitors
                .get(display.wrapping_sub(1) as usize)
                .ok_or("capture: unknown display")?;
            let key = -(display as isize);
            if !self.streams.contains_key(&key) {
                let item: GraphicsCaptureItem =
                    unsafe { Self::interop()?.CreateForMonitor(m.handle) }.map_err(err("monitor item"))?;
                self.streams.insert(key, Stream::open(&self.d3d, item)?);
            }
            Ok((m.rect, key))
        }

        fn ensure_window_stream(&mut self, hwnd: isize) -> Result<(), String> {
            if !self.streams.contains_key(&hwnd) {
                let item: GraphicsCaptureItem =
                    unsafe { Self::interop()?.CreateForWindow(probe::hwnd(hwnd)) }
                        .map_err(err("window item"))?;
                self.streams.insert(hwnd, Stream::open(&self.d3d, item)?);
            }
            Ok(())
        }

        fn finish_frame(
            &mut self,
            img: Bgra,
            owner: Option<TargetBinding>,
            mut timing: CaptureStageTiming,
            t_start: Instant,
        ) -> Result<Frame, String> {
            let tf = Instant::now();
            let fitted = frame::fit(img, self.profile.max_edge());
            timing.fit_us = tf.elapsed().as_micros() as u64;
            let tj = Instant::now();
            let jpeg = self.jpeg.encode(&fitted)?;
            timing.jpeg_us = tj.elapsed().as_micros() as u64;
            timing.jpeg_bytes = jpeg.len();
            timing.frame_w = fitted.width;
            timing.frame_h = fitted.height;
            timing.total_us = t_start.elapsed().as_micros() as u64;
            self.last_timing = Some(timing);
            Ok(Frame {
                jpeg,
                width: fitted.width,
                height: fitted.height,
                owner,
            })
        }
    }

    fn intersect(a: [f64; 4], b: [f64; 4]) -> Option<[f64; 4]> {
        let x1 = a[0].max(b[0]);
        let y1 = a[1].max(b[1]);
        let x2 = (a[0] + a[2]).min(b[0] + b[2]);
        let y2 = (a[1] + a[3]).min(b[1] + b[3]);
        (x2 > x1 && y2 > y1).then_some([x1, y1, x2 - x1, y2 - y1])
    }

    impl Capture for FastWinCapture {
        fn refresh(&mut self) {
            self.refresh_layout();
        }

        fn displays(&self) -> Vec<DisplayInfo> {
            self.monitors
                .iter()
                .enumerate()
                .map(|(i, m)| DisplayInfo {
                    id: i as u32 + 1,
                    width_pt: (m.rect[2] - m.rect[0]) as f64,
                    height_pt: (m.rect[3] - m.rect[1]) as f64,
                    scale: 1.0,
                    origin: [m.rect[0] as f64, m.rect[1] as f64],
                })
                .collect()
        }

        fn display_bounds(&self, display: u32) -> Option<[f64; 4]> {
            let m = self.monitors.get(display.checked_sub(1)? as usize)?;
            Some([
                m.rect[0] as f64,
                m.rect[1] as f64,
                (m.rect[2] - m.rect[0]) as f64,
                (m.rect[3] - m.rect[1]) as f64,
            ])
        }

        fn windows(&self) -> Vec<WindowInfo> {
            probe::windows().into_iter().map(|(_, w)| w).collect()
        }

        fn grab(&mut self, display: u32, plan: &CapturePlan) -> Result<Frame, String> {
            let t_start = Instant::now();
            let mut timing = CaptureStageTiming {
                profile: match self.profile {
                    CaptureProfile::Baseline => "baseline",
                    CaptureProfile::Tuned => "tuned",
                },
                ..Default::default()
            };
            let poll = self.profile.poll_sleep();

            let Some(keep) = &plan.keep else {
                self.refresh_layout();
                timing.layout_us = t_start.elapsed().as_micros() as u64;
                let (rect, key) = self.ensure_monitor_stream(display)?;
                let stream = self.streams.get_mut(&key).unwrap();
                let (raw, wait_us, read_us, reused) = stream.latest(&mut self.d3d, poll)?;
                timing.wgc_wait_us = wait_us;
                timing.d3d_read_us = read_us;
                timing.staging_reused = reused;
                let tc = Instant::now();
                let mut img = frame::crop(raw, [rect[0] as f64, rect[1] as f64], plan.region)?;
                timing.composite_us = tc.elapsed().as_micros() as u64;
                let tb = Instant::now();
                let hide = plan.hidden_after_grab(probe::password_manager_windows);
                black_out(&mut img.data, img.width, img.height, 4, plan.region, &hide);
                timing.blackout_us = tb.elapsed().as_micros() as u64;
                return self.finish_frame(img, None, timing, t_start);
            };

            let target = self.target.ok_or("capture: Private mode without a bound target")?;
            let windows = probe::windows();
            let order = winlist::paint_order(&windows, target);
            let mut wanted: Vec<(isize, [f64; 4], [f64; 4])> = Vec::new();
            for (hwnd, rect) in order {
                let (pid, _) = probe::owner_of(probe::hwnd(hwnd));
                if pid != target.pid || probe::start_time(pid) != Some(target.start_time) {
                    return Err("capture: a window changed owner".into());
                }
                for k in keep {
                    if let Some(part) = intersect(rect, *k) {
                        wanted.push((hwnd, rect, part));
                    }
                }
            }
            if wanted.is_empty() {
                return Err("capture: no window of the target app on screen".into());
            }
            timing.layout_us = t_start.elapsed().as_micros() as u64;

            let live: Vec<isize> = wanted.iter().map(|(h, _, _)| *h).collect();
            self.streams.retain(|k, _| *k < 0 || live.contains(k));

            // M4 zero-clone fast path for single-window Private capture in Tuned profile.
            if self.profile == CaptureProfile::Tuned && wanted.len() == 1 {
                let (hwnd, rect, part) = wanted[0];
                self.ensure_window_stream(hwnd)?;
                let stream = self.streams.get_mut(&hwnd).unwrap();
                let (raw, wait_us, read_us, reused) = stream.latest(&mut self.d3d, poll)?;
                timing.wgc_wait_us = wait_us;
                timing.d3d_read_us = read_us;
                timing.staging_reused = reused;
                let (pid, _) = probe::owner_of(probe::hwnd(hwnd));
                if pid != target.pid || probe::start_time(pid) != Some(target.start_time) {
                    self.streams.remove(&hwnd);
                    return Err("capture: no window of the target app on screen".into());
                }
                let tc = Instant::now();
                let mut img = frame::composite(
                    plan.region,
                    &[Layer {
                        image: raw,
                        origin: [rect[0], rect[1]],
                        keep: part,
                    }],
                );
                timing.composite_us = tc.elapsed().as_micros() as u64;
                let tb = Instant::now();
                let hide = plan.hidden_after_grab(probe::password_manager_windows);
                black_out(&mut img.data, img.width, img.height, 4, plan.region, &hide);
                timing.blackout_us = tb.elapsed().as_micros() as u64;
                return self.finish_frame(img, Some(target), timing, t_start);
            }

            let mut images: Vec<(Bgra, [f64; 4], [f64; 4])> = Vec::new();
            for (hwnd, rect, part) in wanted {
                self.ensure_window_stream(hwnd)?;
                let stream = self.streams.get_mut(&hwnd).unwrap();
                let (raw, wait_us, read_us, reused) = stream.latest(&mut self.d3d, poll)?;
                timing.wgc_wait_us += wait_us;
                timing.d3d_read_us += read_us;
                timing.staging_reused = timing.staging_reused || reused;
                let img = raw.clone();
                let (pid, _) = probe::owner_of(probe::hwnd(hwnd));
                if pid != target.pid || probe::start_time(pid) != Some(target.start_time) {
                    self.streams.remove(&hwnd);
                    continue;
                }
                images.push((img, rect, part));
            }
            if images.is_empty() {
                return Err("capture: no window of the target app on screen".into());
            }
            let tc = Instant::now();
            let layers: Vec<Layer> = images
                .iter()
                .map(|(image, rect, part)| Layer {
                    image,
                    origin: [rect[0], rect[1]],
                    keep: *part,
                })
                .collect();
            let mut img = frame::composite(plan.region, &layers);
            timing.composite_us = tc.elapsed().as_micros() as u64;
            let tb = Instant::now();
            let hide = plan.hidden_after_grab(probe::password_manager_windows);
            black_out(&mut img.data, img.width, img.height, 4, plan.region, &hide);
            timing.blackout_us = tb.elapsed().as_micros() as u64;
            self.finish_frame(img, Some(target), timing, t_start)
        }

        fn password_manager_windows(&self) -> Vec<[f64; 4]> {
            probe::password_manager_windows()
        }
    }
}

#[cfg(windows)]
pub use imp::{FastWinCapture, check_target_health};

#[cfg(not(windows))]
pub fn check_target_health(_target: freefall_client_core::privacy::TargetBinding) -> TargetHealth {
    TargetHealth {
        alive: true,
        ..Default::default()
    }
}
