use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashSet;
use std::ptr::addr_of_mut;

use std::default::Default;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use windows::Win32::Foundation::{FALSE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    DEVMODEW, DISPLAY_DEVICE_ATTACHED_TO_DESKTOP, DISPLAY_DEVICEW, ENUM_CURRENT_SETTINGS,
    EnumDisplayDevicesW, EnumDisplaySettingsW,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::core::{PCWSTR, w};

use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, CreateWindowExW, DispatchMessageW, EDD_GET_DEVICE_INTERFACE_NAME, GetMessageW,
    HOOKPROC, KBDLLHOOKSTRUCT, LLKHF_EXTENDED, MSG, MSLLHOOKSTRUCT, PM_NOREMOVE, PeekMessageW,
    PostThreadMessageW, RegisterClassW, SetWindowsHookExW, TranslateMessage, UnhookWindowsHookEx,
    WH_KEYBOARD_LL, WH_MOUSE_LL, WINDOW_STYLE, WM_DISPLAYCHANGE, WM_KEYDOWN, WM_KEYUP,
    WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP, WM_MOUSEHWHEEL, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SYSKEYDOWN, WM_SYSKEYUP, WM_USER,
    WM_XBUTTONDOWN, WM_XBUTTONUP, WNDCLASSW, WNDPROC,
};

use input_event::{
    BTN_BACK, BTN_FORWARD, BTN_LEFT, BTN_MIDDLE, BTN_RIGHT, Event, KeyboardEvent, PointerEvent,
    scancode::{self, Linux},
};

use super::event_queue::QueueSender;
use super::{CaptureEvent, Position, display_util};

pub(crate) struct EventThread {
    request_buffer: Arc<Mutex<Vec<ClientUpdate>>>,
    thread: Option<thread::JoinHandle<()>>,
    thread_id: u32,
}

impl EventThread {
    pub(crate) fn new(event_tx: QueueSender) -> Self {
        let request_buffer = Default::default();
        let (thread, thread_id) = start(event_tx, Arc::clone(&request_buffer));
        Self {
            request_buffer,
            thread: Some(thread),
            thread_id,
        }
    }

    pub(crate) fn release_capture(&self) {
        self.signal(RequestType::Release);
    }

    pub(crate) fn create(&self, pos: Position) {
        self.client_update(ClientUpdate::Create(pos));
    }

    pub(crate) fn destroy(&self, pos: Position) {
        self.client_update(ClientUpdate::Destroy(pos));
    }

    fn exit(&self) -> bool {
        self.signal(RequestType::Exit)
    }

    fn client_update(&self, request: ClientUpdate) {
        {
            let mut requests = self.request_buffer.lock().unwrap();
            requests.push(request);
        }
        self.signal(RequestType::ClientUpdate);
    }

    /// Whether the request reached the thread's message queue.
    fn signal(&self, event_type: RequestType) -> bool {
        let id = self.thread_id;
        // Runs on the daemon's side, including in `drop`: a failure is
        // logged, never a panic. The thread creates its message queue before
        // it reports its id, so a post to a running thread does not fail.
        let posted =
            unsafe { PostThreadMessageW(id, WM_USER, WPARAM(event_type as usize), LPARAM(0)) };
        if let Err(e) = &posted {
            log::warn!("input capture: could not signal the hook thread: {e}");
        }
        posted.is_ok()
    }
}

impl Drop for EventThread {
    fn drop(&mut self) {
        // Joining a thread that was never told to exit would block the
        // daemon's loop for good; detached, it only outlives its queue,
        // whose pushes are then discarded.
        let told = self.exit();
        if let Some(thread) = self.thread.take() {
            if told {
                let _ = thread.join();
            } else {
                log::warn!("input capture: the hook thread was left running");
            }
        }
    }
}

enum RequestType {
    ClientUpdate = 0,
    Release = 1,
    Exit = 2,
}

enum ClientUpdate {
    Create(Position),
    Destroy(Position),
}

/// Hands an event to the daemon. Called from inside the hook procedures, so
/// it cannot block, fail or panic: the queue decides what a full queue costs
/// (motion merges, presses are refused, held keys and buttons are released),
/// never a lost release (#81, #80).
fn push_event(pos: Position, event: CaptureEvent) {
    let _ = EVENT_TX.try_with(|tx| {
        if let Some(tx) = tx.get() {
            tx.push(pos, event);
        }
    });
}

thread_local! {
    /// all configured clients
    static CLIENTS: RefCell<HashSet<Position>> = RefCell::new(HashSet::new());
    /// currently active client
    static ACTIVE_CLIENT: Cell<Option<Position>> = const { Cell::new(None) };
    /// input event queue; set once, before the hooks are installed
    static EVENT_TX: OnceCell<QueueSender> = const { OnceCell::new() };
    /// position of barrier entry
    static ENTRY_POINT: Cell<(i32, i32)> = const { Cell::new((0, 0)) };
    /// previous mouse position
    static PREV_POS: Cell<Option<(i32, i32)>> = const { Cell::new(None) };
    /// displays and generation counter
    static DISPLAYS: RefCell<(Vec<RECT>, i32)> = const { RefCell::new((Vec::new(), 0)) };
}

fn get_msg() -> Option<MSG> {
    unsafe {
        let mut msg = std::mem::zeroed();
        let ret = GetMessageW(addr_of_mut!(msg), None, 0, 0);
        match ret.0 {
            0 => None,
            x if x > 0 => Some(msg),
            _ => panic!("error in GetMessageW"),
        }
    }
}

fn start(
    event_tx: QueueSender,
    request_buffer: Arc<Mutex<Vec<ClientUpdate>>>,
) -> (thread::JoinHandle<()>, u32) {
    /* condition variable to wait for thead id */
    let thread_id = Arc::new((Condvar::new(), Mutex::new(None)));
    let thread_id_ = Arc::clone(&thread_id);

    let msg_thread = thread::spawn(|| start_routine(thread_id_, event_tx, request_buffer));

    /* wait for thread to set its id */
    let (cond, thread_id) = &*thread_id;
    let mut thread_id = thread_id.lock().unwrap();
    while (*thread_id).is_none() {
        thread_id = cond.wait(thread_id).expect("channel closed");
    }
    (msg_thread, thread_id.expect("thread id"))
}

fn start_routine(
    ready: Arc<(Condvar, Mutex<Option<u32>>)>,
    event_tx: QueueSender,
    request_buffer: Arc<Mutex<Vec<ClientUpdate>>>,
) {
    let _ = EVENT_TX.with(|tx| tx.set(event_tx));
    /* create this thread's message queue, so a PostThreadMessageW made as
     * soon as the id is known cannot fail for want of one */
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        let _ = PeekMessageW(addr_of_mut!(msg), None, WM_USER, WM_USER, PM_NOREMOVE);
    }
    /* communicate thread id */
    {
        let (cnd, mtx) = &*ready;
        let mut ready = mtx.lock().unwrap();
        *ready = Some(unsafe { GetCurrentThreadId() });
        cnd.notify_one();
    }

    let mouse_proc: HOOKPROC = Some(mouse_proc);
    let kybrd_proc: HOOKPROC = Some(kybrd_proc);
    let window_proc: WNDPROC = Some(window_proc);

    /* register hooks */
    let hooks = unsafe {
        [
            SetWindowsHookExW(WH_MOUSE_LL, mouse_proc, None, 0).unwrap(),
            SetWindowsHookExW(WH_KEYBOARD_LL, kybrd_proc, None, 0).unwrap(),
        ]
    };

    let instance = unsafe { GetModuleHandleW(None).unwrap() };
    let instance = instance.into();
    let window_class: WNDCLASSW = WNDCLASSW {
        lpfnWndProc: window_proc,
        hInstance: instance,
        lpszClassName: w!("lan-mouse-message-window-class"),
        ..Default::default()
    };

    static WINDOW_CLASS_REGISTERED: AtomicBool = AtomicBool::new(false);
    if WINDOW_CLASS_REGISTERED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        /* register window class if not yet done so */
        unsafe {
            let ret = RegisterClassW(&window_class);
            if ret == 0 {
                panic!("RegisterClassW");
            }
        }
    }

    /* window is used ro receive WM_DISPLAYCHANGE messages */
    unsafe {
        CreateWindowExW(
            Default::default(),
            w!("lan-mouse-message-window-class"),
            w!("lan-mouse-msg-window"),
            WINDOW_STYLE::default(),
            0,
            0,
            0,
            0,
            None,
            None,
            Some(instance),
            None,
        )
        .expect("CreateWindowExW");
    }

    /* run message loop */
    while let Some(msg) = get_msg() {
        // mouse / keybrd proc do not actually return a message
        if msg.hwnd.0.is_null() {
            /* messages sent via PostThreadMessage */
            match msg.wParam.0 {
                x if x == RequestType::Exit as usize => break,
                x if x == RequestType::Release as usize => {
                    ACTIVE_CLIENT.take();
                }
                x if x == RequestType::ClientUpdate as usize => {
                    let requests = {
                        let mut res = vec![];
                        let mut requests = request_buffer.lock().unwrap();
                        for request in requests.drain(..) {
                            res.push(request);
                        }
                        res
                    };

                    for request in requests {
                        update_clients(request)
                    }
                }
                _ => {}
            }
        } else {
            /* other messages for window_procs */
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    /* Remove both hooks before returning: this thread's queue sender goes
     * with its thread-locals, and the receiver goes after the join that
     * waits for this. No hook procedure runs after this point. */
    for hook in hooks {
        if let Err(e) = unsafe { UnhookWindowsHookEx(hook) } {
            log::warn!("input capture: could not remove a hook: {e}");
        }
    }
    ACTIVE_CLIENT.take();
}

fn check_client_activation(wparam: WPARAM, lparam: LPARAM) -> bool {
    if wparam.0 != WM_MOUSEMOVE as usize {
        return ACTIVE_CLIENT.get().is_some();
    }
    let mouse_low_level: MSLLHOOKSTRUCT = unsafe { *(lparam.0 as *const MSLLHOOKSTRUCT) };
    let curr_pos = (mouse_low_level.pt.x, mouse_low_level.pt.y);
    let prev_pos = PREV_POS.get().unwrap_or(curr_pos);
    PREV_POS.replace(Some(curr_pos));

    /* next event is the first actual event */
    let ret = ACTIVE_CLIENT.get().is_some();

    /* client already active, no need to check */
    if ACTIVE_CLIENT.get().is_some() {
        return ret;
    }

    /* check if a client was activated */
    let entered = DISPLAYS.with_borrow_mut(|(displays, generation)| {
        update_display_regions(displays, generation);
        display_util::entered_barrier(prev_pos, curr_pos, displays)
    });

    let Some(pos) = entered else {
        return ret;
    };

    /* check if a client is registered for the barrier */
    if !CLIENTS.with_borrow(|clients| clients.contains(&pos)) {
        return ret;
    }

    /* a crossing needs the display it left, to know where the cursor stops */
    let entry_point = DISPLAYS.with_borrow(|(displays, _)| {
        display_util::clamp_to_display_bounds(displays, prev_pos, curr_pos)
    });
    let Some(entry_point) = entry_point else {
        return ret;
    };

    /* update active client and entry point */
    ACTIVE_CLIENT.replace(Some(pos));
    ENTRY_POINT.replace(entry_point);

    /* notify main thread */
    log::debug!("ENTERED @ {prev_pos:?} -> {curr_pos:?}");
    push_event(pos, CaptureEvent::Begin);

    ret
}

unsafe extern "system" fn mouse_proc(ncode: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let active = check_client_activation(wparam, lparam);

    /* no client was active */
    if !active {
        return CallNextHookEx(None, ncode, wparam, lparam);
    }

    /* get active client if any */
    let Some(pos) = ACTIVE_CLIENT.get() else {
        return LRESULT(1);
    };

    /* convert to lan-mouse event */
    let Some(pointer_event) = to_mouse_event(wparam, lparam) else {
        return LRESULT(1);
    };

    /* notify mainthread */
    push_event(pos, CaptureEvent::Input(Event::Pointer(pointer_event)));

    /* don't pass event to applications */
    LRESULT(1)
}

/// Caps / Num / Scroll Lock, as Windows virtual-key codes.
///
/// These need different hook handling from every other key — see `kybrd_proc`.
fn is_lock_vk(vk: u32) -> bool {
    const VK_CAPITAL: u32 = 0x14;
    const VK_NUMLOCK: u32 = 0x90;
    const VK_SCROLL: u32 = 0x91;
    matches!(vk, VK_CAPITAL | VK_NUMLOCK | VK_SCROLL)
}

/// DIAGNOSTIC (#275), not for merge: where each media key comes from.
///
/// Media keys only, and never which one (#117), crossed or not. `injected` is
/// LLKHF_INJECTED (0x10): set for a key made by software (SendInput,
/// keybd_event), clear for one from a keyboard driver. `lower_il` is
/// LLKHF_LOWER_IL_INJECTED (0x02). `extra` is dwExtraInfo, which software
/// that injects often stamps with its own tag.
fn log_media_key_source(wparam: WPARAM, lparam: LPARAM, crossed: Option<Position>) {
    let k: KBDLLHOOKSTRUCT = unsafe { *(lparam.0 as *const KBDLLHOOKSTRUCT) };
    if media_vk_to_evdev(k.vkCode).is_none() {
        return;
    }
    let dir = match wparam.0 as u32 {
        WM_KEYDOWN | WM_SYSKEYDOWN => "down",
        WM_KEYUP | WM_SYSKEYUP => "up",
        _ => "other",
    };
    // Which media key is left out (#117): the receiver's own log names it,
    // and the timing joins the two.
    log::info!(
        "#275 a media key went {dir}: injected={} lower_il={} flags={:#x} extra={:#x} t={} crossed={crossed:?}",
        k.flags.0 & 0x10 != 0,
        k.flags.0 & 0x02 != 0,
        k.flags.0,
        k.dwExtraInfo,
        k.time,
    );
}

unsafe extern "system" fn kybrd_proc(ncode: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    log_media_key_source(wparam, lparam, ACTIVE_CLIENT.get());

    /* get active client if any */
    let Some(client) = ACTIVE_CLIENT.get() else {
        return CallNextHookEx(None, ncode, wparam, lparam);
    };

    let vk = unsafe { (*(lparam.0 as *const KBDLLHOOKSTRUCT)).vkCode };

    /* convert to key event */
    let Some(key_event) = to_key_event(wparam, lparam) else {
        return LRESULT(1);
    };

    push_event(client, CaptureEvent::Input(Event::Keyboard(key_event)));

    // Lock keys must NOT be swallowed, unlike every other key.
    //
    // Measured on the rig 2026-08-19: holding Caps Lock while crossed made
    // Windows beep dozens of times (ToggleKeys); holding it while NOT crossed
    // beeps exactly once. The lock STATE is updated below the hook chain, but
    // Windows' repeat-SUPPRESSION happens in the normal processing that
    // LRESULT(1) blocks — so swallowing turns one press into one toggle per
    // auto-repeat.
    //
    // Passing them through restores the uncrossed behaviour (one toggle, one
    // beep) while the keypress still reaches the peer above. The cost is that a
    // lock key also reaches local apps and flips this machine's lock state —
    // which it already did, just repeatedly. Making the local LEDs reflect the
    // CONTROLLED machine instead is a separate piece of work.
    if is_lock_vk(vk) {
        return CallNextHookEx(None, ncode, wparam, lparam);
    }

    /* don't pass event to applications */
    LRESULT(1)
}

unsafe extern "system" fn window_proc(
    _hwnd: HWND,
    uint: u32,
    _wparam: WPARAM,
    _lparam: LPARAM,
) -> LRESULT {
    if uint == WM_DISPLAYCHANGE {
        log::debug!("display resolution changed");
        DISPLAY_RESOLUTION_GENERATION.fetch_add(1, Ordering::Release);
    }
    LRESULT(1)
}

static DISPLAY_RESOLUTION_GENERATION: AtomicI32 = AtomicI32::new(1);

fn update_display_regions(displays: &mut Vec<RECT>, generation: &mut i32) {
    let global_generation = DISPLAY_RESOLUTION_GENERATION.load(Ordering::Acquire);
    if *generation != global_generation {
        enumerate_displays(displays);
        log::debug!("displays: {displays:?}");
        *generation = global_generation;
    }
}

fn enumerate_displays(display_rects: &mut Vec<RECT>) {
    display_rects.clear();
    unsafe {
        let mut devices = vec![];
        for i in 0.. {
            let mut device: DISPLAY_DEVICEW = std::mem::zeroed();
            device.cb = std::mem::size_of::<DISPLAY_DEVICEW>() as u32;
            let ret = EnumDisplayDevicesW(None, i, &mut device, EDD_GET_DEVICE_INTERFACE_NAME);
            if ret == FALSE {
                break;
            }
            if device
                .StateFlags
                .contains(DISPLAY_DEVICE_ATTACHED_TO_DESKTOP)
            {
                devices.push(device.DeviceName);
            }
        }
        for device in devices {
            let mut dev_mode: DEVMODEW = std::mem::zeroed();
            dev_mode.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
            let ret = EnumDisplaySettingsW(
                PCWSTR::from_raw(&device as *const _),
                ENUM_CURRENT_SETTINGS,
                &mut dev_mode,
            );
            if ret == FALSE {
                log::warn!("no display mode");
            }

            let pos = dev_mode.Anonymous1.Anonymous2.dmPosition;
            let (x, y) = (pos.x, pos.y);
            let (width, height) = (dev_mode.dmPelsWidth, dev_mode.dmPelsHeight);

            display_rects.push(RECT {
                left: x,
                right: x + width as i32,
                top: y,
                bottom: y + height as i32,
            });
        }
    }
}

fn update_clients(request: ClientUpdate) {
    match request {
        ClientUpdate::Create(pos) => {
            CLIENTS.with_borrow_mut(|clients| clients.insert(pos));
        }
        ClientUpdate::Destroy(pos) => {
            if let Some(active_pos) = ACTIVE_CLIENT.get() {
                if pos == active_pos {
                    let _ = ACTIVE_CLIENT.take();
                }
            }
            CLIENTS.with_borrow_mut(|clients| clients.remove(&pos));
        }
    }
}

fn to_key_event(wparam: WPARAM, lparam: LPARAM) -> Option<KeyboardEvent> {
    let kybrdllhookstruct: KBDLLHOOKSTRUCT = unsafe { *(lparam.0 as *const KBDLLHOOKSTRUCT) };

    // Media / consumer keys (volume, play/pause, next/prev) come through the
    // low-level hook with scanCode 0, so the scancode tables can't resolve them —
    // map by virtual-key code instead.
    let scan_code = if let Some(evdev) = media_vk_to_evdev(kybrdllhookstruct.vkCode) {
        evdev
    } else {
        let mut scan_code = kybrdllhookstruct.scanCode;
        if kybrdllhookstruct.flags.contains(LLKHF_EXTENDED) {
            scan_code |= 0xE000;
        }
        // Which key goes to the keylog, never to the general log: a warn line
        // is written at the default level (#117).
        let Ok(win_scan_code) = scancode::Windows::try_from(scan_code) else {
            input_event::keylog::key(scan_code, 0, "windows:unknown");
            log::warn!("dropped a key with no Windows scancode");
            return None;
        };
        let Ok(linux_scan_code): Result<Linux, ()> = win_scan_code.try_into() else {
            input_event::keylog::key(scan_code, 0, &format!("windows:{win_scan_code:?}"));
            log::warn!("dropped a key with no Linux scancode");
            return None;
        };
        linux_scan_code as u32
    };
    match wparam {
        WPARAM(p) if p == WM_KEYDOWN as usize => Some(KeyboardEvent::Key {
            time: 0,
            key: scan_code,
            state: 1,
        }),
        WPARAM(p) if p == WM_KEYUP as usize => Some(KeyboardEvent::Key {
            time: 0,
            key: scan_code,
            state: 0,
        }),
        WPARAM(p) if p == WM_SYSKEYDOWN as usize => Some(KeyboardEvent::Key {
            time: 0,
            key: scan_code,
            state: 1,
        }),
        WPARAM(p) if p == WM_SYSKEYUP as usize => Some(KeyboardEvent::Key {
            time: 0,
            key: scan_code,
            state: 0,
        }),
        _ => None,
    }
}

/// Maps a Windows media/consumer virtual-key code to its evdev code. These keys
/// arrive through the low-level keyboard hook with scanCode 0, so they can't be
/// resolved via the scancode tables; the virtual-key code is the reliable id.
fn media_vk_to_evdev(vk: u32) -> Option<u32> {
    Some(match vk {
        0xAD => 113, // VK_VOLUME_MUTE      -> KEY_MUTE
        0xAE => 114, // VK_VOLUME_DOWN      -> KEY_VOLUMEDOWN
        0xAF => 115, // VK_VOLUME_UP        -> KEY_VOLUMEUP
        0xB0 => 163, // VK_MEDIA_NEXT_TRACK -> KEY_NEXTSONG
        0xB1 => 165, // VK_MEDIA_PREV_TRACK -> KEY_PREVIOUSSONG
        0xB2 => 166, // VK_MEDIA_STOP       -> KEY_STOPCD
        0xB3 => 164, // VK_MEDIA_PLAY_PAUSE -> KEY_PLAYPAUSE
        _ => return None,
    })
}

fn to_mouse_event(wparam: WPARAM, lparam: LPARAM) -> Option<PointerEvent> {
    let mouse_low_level: MSLLHOOKSTRUCT = unsafe { *(lparam.0 as *const MSLLHOOKSTRUCT) };
    match wparam {
        WPARAM(p) if p == WM_LBUTTONDOWN as usize => Some(PointerEvent::Button {
            time: 0,
            button: BTN_LEFT,
            state: 1,
        }),
        WPARAM(p) if p == WM_MBUTTONDOWN as usize => Some(PointerEvent::Button {
            time: 0,
            button: BTN_MIDDLE,
            state: 1,
        }),
        WPARAM(p) if p == WM_RBUTTONDOWN as usize => Some(PointerEvent::Button {
            time: 0,
            button: BTN_RIGHT,
            state: 1,
        }),
        WPARAM(p) if p == WM_LBUTTONUP as usize => Some(PointerEvent::Button {
            time: 0,
            button: BTN_LEFT,
            state: 0,
        }),
        WPARAM(p) if p == WM_MBUTTONUP as usize => Some(PointerEvent::Button {
            time: 0,
            button: BTN_MIDDLE,
            state: 0,
        }),
        WPARAM(p) if p == WM_RBUTTONUP as usize => Some(PointerEvent::Button {
            time: 0,
            button: BTN_RIGHT,
            state: 0,
        }),
        WPARAM(p) if p == WM_MOUSEMOVE as usize => {
            let (x, y) = (mouse_low_level.pt.x, mouse_low_level.pt.y);
            let (ex, ey) = ENTRY_POINT.get();
            let (dx, dy) = (x - ex, y - ey);
            let (dx, dy) = (dx as f64, dy as f64);
            Some(PointerEvent::Motion { time: 0, dx, dy })
        }
        WPARAM(p) if p == WM_MOUSEWHEEL as usize => Some(PointerEvent::AxisDiscrete120 {
            axis: 0,
            value: -(mouse_low_level.mouseData as i32 >> 16),
        }),
        WPARAM(p) if p == WM_XBUTTONDOWN as usize || p == WM_XBUTTONUP as usize => {
            let hb = mouse_low_level.mouseData >> 16;
            let button = match hb {
                1 => BTN_BACK,
                2 => BTN_FORWARD,
                _ => {
                    log::warn!("unknown mouse button");
                    return None;
                }
            };
            Some(PointerEvent::Button {
                time: 0,
                button,
                state: if p == WM_XBUTTONDOWN as usize { 1 } else { 0 },
            })
        }
        WPARAM(p) if p == WM_MOUSEHWHEEL as usize => Some(PointerEvent::AxisDiscrete120 {
            axis: 1, // Horizontal
            value: mouse_low_level.mouseData as i32 >> 16,
        }),
        w => {
            log::warn!("unknown mouse event: {w:?}");
            None
        }
    }
}
