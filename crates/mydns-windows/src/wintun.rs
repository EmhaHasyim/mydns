//! Hand-rolled, runtime-loaded Wintun binding (no new dependency).
//!
//! Wintun is the TUN driver for Windows (a signed kernel driver shipped
//! as `wintun.dll`). The DLL is loaded from the executable's directory
//! first, then the standard search path; `WintunCreateAdapter` needs an
//! elevated process.
//!
//! Concurrency model: one reader thread owns `WintunReceivePacket`
//! (blocking on the session's read-wait event) and forwards packets to an
//! async channel; one writer thread owns `WintunAllocateSendPacket` and
//! drains an mpsc channel. The session handle is shared between them -
//! Wintun allows concurrent receive (single thread) and send.
//!
//! SAFETY: all raw-pointer calls are confined to this module; handles are
//! only used while non-null, packets are copied out of the ring before
//! `WintunReleaseReceivePacket`, and the session is ended only after both
//! threads are joined.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

type Handle = *mut c_void;

/// Fixed adapter GUID so a crashed run reuses its adapter instead of
/// leaking a new one per launch.
const ADAPTER_GUID: Guid = Guid {
    data1: 0x4D79_444E, // "MyDN"
    data2: 0x5300,
    data3: 0x0001,
    data4: [0x8C, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E, 0x6F, 0x70],
};

/// Wintun ring capacity (docs' example value, 4 MiB).
const RING_CAPACITY: u32 = 0x40_0000;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const INFINITE: u32 = 0xFFFF_FFFF;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

struct Api {
    create_adapter: unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> Handle,
    close_adapter: unsafe extern "system" fn(Handle),
    start_session: unsafe extern "system" fn(Handle, u32) -> Handle,
    end_session: unsafe extern "system" fn(Handle),
    get_read_wait_event: unsafe extern "system" fn(Handle) -> Handle,
    receive_packet: unsafe extern "system" fn(Handle, *mut u32) -> *mut u8,
    release_receive_packet: unsafe extern "system" fn(Handle, *const u8),
    allocate_send_packet: unsafe extern "system" fn(Handle, u32) -> *mut u8,
    send_packet: unsafe extern "system" fn(Handle, *const u8),
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
    fn WaitForSingleObject(handle: Handle, millis: u32) -> u32;
    fn SetEvent(handle: Handle) -> i32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn last_error() -> u32 {
    unsafe { GetLastError() }
}

impl Api {
    fn load() -> Result<Api, String> {
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("wintun.dll"));
            }
        }
        candidates.push(std::path::PathBuf::from("wintun.dll"));

        let mut module = std::ptr::null_mut();
        let mut tried = Vec::new();
        for c in candidates {
            tried.push(c.display().to_string());
            let w = wide(&c.to_string_lossy());
            module = unsafe { LoadLibraryW(w.as_ptr()) };
            if !module.is_null() {
                break;
            }
        }
        if module.is_null() {
            return Err(format!(
                "wintun.dll not found (tried: {}); download it from https://www.wintun.net and place it next to mydns.exe",
                tried.join(", ")
            ));
        }

        unsafe fn sym(module: Handle, name: &str) -> Result<*mut c_void, String> {
            let name = format!("{name}\0");
            let p = unsafe { GetProcAddress(module, name.as_ptr()) };
            if p.is_null() {
                Err(format!("wintun.dll is missing symbol {name}"))
            } else {
                Ok(p)
            }
        }
        // SAFETY: the symbols are resolved by name and cast to the exact
        // signatures declared in wintun.h.
        unsafe {
            let create_adapter: unsafe extern "system" fn(
                *const u16,
                *const u16,
                *const Guid,
            ) -> Handle = std::mem::transmute(sym(module, "WintunCreateAdapter")?);
            let close_adapter: unsafe extern "system" fn(Handle) =
                std::mem::transmute(sym(module, "WintunCloseAdapter")?);
            let start_session: unsafe extern "system" fn(Handle, u32) -> Handle =
                std::mem::transmute(sym(module, "WintunStartSession")?);
            let end_session: unsafe extern "system" fn(Handle) =
                std::mem::transmute(sym(module, "WintunEndSession")?);
            let get_read_wait_event: unsafe extern "system" fn(Handle) -> Handle =
                std::mem::transmute(sym(module, "WintunGetReadWaitEvent")?);
            let receive_packet: unsafe extern "system" fn(Handle, *mut u32) -> *mut u8 =
                std::mem::transmute(sym(module, "WintunReceivePacket")?);
            let release_receive_packet: unsafe extern "system" fn(Handle, *const u8) =
                std::mem::transmute(sym(module, "WintunReleaseReceivePacket")?);
            let allocate_send_packet: unsafe extern "system" fn(Handle, u32) -> *mut u8 =
                std::mem::transmute(sym(module, "WintunAllocateSendPacket")?);
            let send_packet: unsafe extern "system" fn(Handle, *const u8) =
                std::mem::transmute(sym(module, "WintunSendPacket")?);
            Ok(Api {
                create_adapter,
                close_adapter,
                start_session,
                end_session,
                get_read_wait_event,
                receive_packet,
                release_receive_packet,
                allocate_send_packet,
                send_packet,
            })
        }
    }
}

/// Raw handles are used from the reader/writer threads; Wintun documents
/// the session as usable for one receiver plus concurrent senders.
struct SharedHandle(Handle);
unsafe impl Send for SharedHandle {}
unsafe impl Sync for SharedHandle {}

pub struct WintunDevice {
    api: Arc<Api>,
    adapter: SharedHandle,
    session: Arc<SharedHandle>,
    read_event: isize,
    stop: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
    outbound_tx: Option<tokio::sync::mpsc::Sender<Vec<u8>>>,
    inbound_rx: Option<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    reader: Option<std::thread::JoinHandle<()>>,
    writer: Option<std::thread::JoinHandle<()>>,
    pub name: String,
}

impl WintunDevice {
    /// Create (or reopen) the `name` adapter and start its session.
    /// Requires an elevated process. Thread exits that are not part of a
    /// normal shutdown are reported through `log`.
    pub fn create(
        name: &str,
        log: Arc<dyn Fn(String) + Send + Sync>,
    ) -> Result<WintunDevice, String> {
        let api = Arc::new(Api::load()?);
        let adapter_name = wide(name);
        let tunnel_type = wide("MyDns");
        let adapter = unsafe {
            (api.create_adapter)(adapter_name.as_ptr(), tunnel_type.as_ptr(), &ADAPTER_GUID)
        };
        if adapter.is_null() {
            let err = last_error();
            let hint = if err == 5 {
                " (access denied - run as Administrator)"
            } else {
                ""
            };
            return Err(format!(
                "wintun: create adapter {name:?} failed (error {err}){hint}"
            ));
        }
        let adapter = SharedHandle(adapter);

        let session = unsafe { (api.start_session)(adapter.0, RING_CAPACITY) };
        if session.is_null() {
            let err = last_error();
            unsafe { (api.close_adapter)(adapter.0) };
            return Err(format!("wintun: start session failed (error {err})"));
        }
        let session = Arc::new(SharedHandle(session));
        let read_event = unsafe { (api.get_read_wait_event)(session.0) };
        if read_event.is_null() {
            unsafe {
                (api.end_session)(session.0);
                (api.close_adapter)(adapter.0);
            }
            return Err("wintun: read wait event unavailable".into());
        }

        // Bounded inbound: a stalled pump must exert backpressure on the
        // reader thread instead of buffering the whole TUN in RAM. When
        // full, the packet waits in the Wintun ring (blocking_send).
        let (in_tx, in_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
        let stop = Arc::new(AtomicBool::new(false));
        let failed = Arc::new(AtomicBool::new(false));

        let reader = {
            let api = Arc::clone(&api);
            let session = Arc::clone(&session);
            let event = read_event as isize;
            let stop = Arc::clone(&stop);
            let failed = Arc::clone(&failed);
            let log = Arc::clone(&log);
            std::thread::Builder::new()
                .name("mydns-tun-rx".into())
                .spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        unsafe { WaitForSingleObject(event as Handle, INFINITE) };
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        loop {
                            let mut size = 0u32;
                            let ptr = unsafe { (api.receive_packet)(session.0, &mut size) };
                            if ptr.is_null() {
                                if last_error() == ERROR_NO_MORE_ITEMS {
                                    break; // drained; wait for the next event
                                }
                                failed.store(true, Ordering::SeqCst);
                                log(format!(
                                    "mydns: TUN reader stopped (error {})",
                                    last_error()
                                ));
                                return;
                            }
                            // SAFETY: Wintun owns `size` bytes at `ptr` until
                            // ReleaseReceivePacket; copy before releasing.
                            let packet =
                                unsafe { std::slice::from_raw_parts(ptr, size as usize) }.to_vec();
                            unsafe { (api.release_receive_packet)(session.0, ptr) };
                            if in_tx.blocking_send(packet).is_err() {
                                return;
                            }
                        }
                    }
                })
                .map_err(|e| format!("spawn TUN reader: {e}"))?
        };

        let writer = {
            let api = Arc::clone(&api);
            let session = Arc::clone(&session);
            let failed = Arc::clone(&failed);
            let log = Arc::clone(&log);
            std::thread::Builder::new()
                .name("mydns-tun-tx".into())
                .spawn(move || {
                    while let Some(packet) = out_rx.blocking_recv() {
                        let ptr =
                            unsafe { (api.allocate_send_packet)(session.0, packet.len() as u32) };
                        if ptr.is_null() {
                            failed.store(true, Ordering::SeqCst);
                            log(format!(
                                "mydns: TUN writer stopped (error {})",
                                last_error()
                            ));
                            return;
                        }
                        // SAFETY: the ring reserved `packet.len()` bytes.
                        unsafe {
                            std::ptr::copy_nonoverlapping(packet.as_ptr(), ptr, packet.len());
                            (api.send_packet)(session.0, ptr);
                        }
                    }
                })
                .map_err(|e| format!("spawn TUN writer: {e}"))?
        };

        Ok(WintunDevice {
            api,
            adapter,
            session,
            read_event: read_event as isize,
            stop,
            failed,
            outbound_tx: Some(out_tx),
            inbound_rx: Some(in_rx),
            reader: Some(reader),
            writer: Some(writer),
            name: name.to_string(),
        })
    }

    /// Packets read from the adapter. Take once, before pumping.
    pub fn take_inbound(&mut self) -> Option<tokio::sync::mpsc::Receiver<Vec<u8>>> {
        self.inbound_rx.take()
    }

    /// True when a reader/writer thread exited unexpectedly; the app
    /// checks this periodically and tears the tunnel down instead of
    /// leaving traffic blackholed into a dead adapter.
    pub fn is_failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }

    /// Cloneable handle for tasks that only write to the adapter.
    pub fn sender(&self) -> Result<tokio::sync::mpsc::Sender<Vec<u8>>, String> {
        self.outbound_tx
            .clone()
            .ok_or_else(|| "TUN already shut down".to_string())
    }

    /// Stop both threads, end the session, and delete the adapter.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        unsafe { SetEvent(self.read_event as Handle) };
        // Ends the writer loop.
        self.outbound_tx = None;
        if let Some(t) = self.reader.take() {
            let _ = t.join();
        }
        if let Some(t) = self.writer.take() {
            let _ = t.join();
        }
        unsafe {
            (self.api.end_session)(self.session.0);
            (self.api.close_adapter)(self.adapter.0);
        }
    }
}
