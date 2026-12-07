use crate::config::{local_caps, local_commit};
use crate::listen::{LanMouseListener, ListenEvent, ListenerCreationError};
use crate::restart::RESTART_AFTER;
use futures::{FutureExt, StreamExt, future::LocalBoxFuture};
use hops_proto::{Position, ProtoEvent};
use input_emulation::{EmulationHandle, InputEmulation, InputEmulationError, Restart};
use input_event::{Event, PointerEvent};
use local_channel::mpsc::{Receiver, Sender, channel};
use std::{
    cell::Cell,
    collections::VecDeque,
    collections::{HashMap, HashSet},
    net::SocketAddr,
    rc::Rc,
    time::{Duration, Instant},
};
use tokio::{
    select,
    task::{JoinHandle, spawn_local},
};

/// Whether a peer is driving this machine, as the service's refusal of the
/// requests that widen trust reads it (#107).
///
/// On a KVM the pointer is not proof that anyone is at this machine: a peer
/// that holds it can move it onto an approval and click. Its last event is
/// not the whole of that. A key it holds down repeats here with nothing more
/// sent, and a button it holds comes up when its session ends, which
/// completes a click with no event from it at all.
#[derive(Default)]
pub(crate) struct Driven {
    /// When a peer last put input into this machine: an event it sent, as it
    /// arrived and again as it was injected, a key or button let go for it
    /// when its session ended, or its leaving.
    last_input: Cell<Option<Instant>>,
    /// Whether a peer has crossed onto this machine and not left.
    crossed: Cell<bool>,
    /// Whether a key or button a peer pressed is still down here.
    held: Cell<bool>,
}

impl Driven {
    /// True while a peer is crossed onto this machine or holds a key or
    /// button down here, and for `quiet` after its last input, after what it
    /// held was let go, or after it left.
    pub(crate) fn within(&self, quiet: Duration) -> bool {
        self.crossed.get()
            || self.held.get()
            || self.last_input.get().is_some_and(|t| t.elapsed() < quiet)
    }

    fn input_now(&self) {
        self.last_input.set(Some(Instant::now()));
    }

    /// After an event is injected: it counts from now, not from when it
    /// arrived. An event that waited behind a backlog lands here late, and a
    /// click that lands is what could approve something.
    fn injected(&self, still_held: bool) {
        self.input_now();
        self.held.set(still_held);
    }

    /// After a teardown: a key or button let go for a peer is its input,
    /// since the up is what completes the click.
    fn let_go(&self, was_held: bool, still_held: bool) {
        if was_held {
            self.input_now();
        }
        self.held.set(still_held);
    }
}

/// The peers crossed onto this machine and not left, kept in step with
/// [`Driven::crossed`].
struct Crossed {
    peers: HashSet<SocketAddr>,
    driven: Rc<Driven>,
}

impl Crossed {
    fn new(driven: Rc<Driven>) -> Self {
        Self {
            peers: HashSet::new(),
            driven,
        }
    }

    fn insert(&mut self, addr: SocketAddr) {
        self.peers.insert(addr);
        self.driven.crossed.set(true);
    }

    /// A peer that leaves stops driving from now: the quiet window runs
    /// from its leaving, not from its last event.
    fn remove(&mut self, addr: &SocketAddr) {
        if self.peers.remove(addr) {
            self.driven.input_now();
        }
        self.driven.crossed.set(!self.peers.is_empty());
    }

    fn contains(&self, addr: &SocketAddr) -> bool {
        self.peers.contains(addr)
    }
}

impl Drop for Crossed {
    /// The listener is gone, and with it every peer's session. Left set, the
    /// widening requests would stay refused until the daemon restarts.
    fn drop(&mut self) {
        self.driven.crossed.set(false);
    }
}

/// emulation handling events received from a listener
pub(crate) struct Emulation {
    /// shared with the proxy and the listener: whether a peer drives this machine
    driven: Rc<Driven>,
    task: JoinHandle<()>,
    request_tx: Sender<EmulationRequest>,
    event_rx: Receiver<EmulationEvent>,
}

pub(crate) enum EmulationEvent {
    /// Input emulation RUNS a backend that DISCARDS events: `dummy`, asked
    /// for or overridden. Raised so this reaches the user instead of being a
    /// log line they never see. Never raised for a `dummy` that was refused
    /// (#238): that is `EmulationFailed`.
    BackendDegraded(String),
    Connected {
        addr: SocketAddr,
        fingerprint: String,
    },
    /// A refused handshake, with the address it came from (#83).
    ConnectionAttempt {
        fingerprint: String,
        addr: SocketAddr,
    },
    /// A handshake from `addr` refused because it offered only classical
    /// key exchange: a hops older than v0.13.1 (#18).
    WithoutHybrid { addr: SocketAddr },
    /// new connection
    Entered {
        /// address of the connection
        addr: SocketAddr,
        /// position of the connection
        pos: hops_ipc::Position,
        /// certificate fingerprint of the connection
        fingerprint: String,
    },
    /// connection closed
    Disconnected { addr: SocketAddr },
    /// The machine that proved `fingerprint` closed the link it opened to
    /// this one because it removed this machine (#184).
    RemovedBy { fingerprint: String },
    /// the port of the listener has changed
    PortChanged(Result<u16, ListenerCreationError>),
    /// emulation was disabled
    EmulationDisabled,
    /// Emulation was enabled, through a backend that `needs` these
    /// permissions while it runs (#240): none for `dummy`.
    EmulationEnabled {
        needs: &'static [input_emulation::Permission],
    },
    /// Emulation could not start, or stopped with an error: why, and the
    /// permission to grant when that is why.
    EmulationFailed(hops_ipc::EmulationFault),
    /// capture should be released
    ReleaseNotify,
    /// the remote-controlled cursor was deliberately pushed past a screen
    /// edge on this device (adaptive edge crossing, receiver side). The
    /// service decides whether that edge belongs to the controlling peer
    /// and, if so, hands the cursor back.
    EdgePushed {
        /// peer whose input pushed the edge
        addr: SocketAddr,
        /// which edge was pushed
        side: hops_ipc::Position,
    },
    /// peer sent us a Hello with its build commit hash. Used to
    /// populate `client_manager.peer_commit` from the listen side
    /// too — without this, peer-version visibility silently fails
    /// whenever the outgoing connection in the *other* direction is
    /// broken (one-way setups, asymmetric NAT, peer's TCP listener
    /// down). The connect-side path stays as the primary source;
    /// this is the defensive fallback.
    ///
    /// `fingerprint` is the certificate the connection presented: the
    /// service records the commit on the device pinned to it. Two machines
    /// can share an address, so the address says nothing about which device
    /// this is.
    PeerHello {
        fingerprint: Rc<str>,
        commit: [u8; 8],
    },
    /// peer sent us a Capability event advertising its supported
    /// features. Routed upward (mirroring `PeerHello`) so the service
    /// can record it via `client_manager.set_peer_caps` — the receiver
    /// side needs the sender's caps to gate the future Trueloop
    /// return-channel, just as the sender needs the receiver's. Matched to
    /// a device by `fingerprint`, as `PeerHello` is.
    PeerCaps { fingerprint: Rc<str>, flags: u32 },
}

enum EmulationRequest {
    Reenable,
    /// The system took these permissions while emulation ran (#240).
    StopForMissing(Vec<input_emulation::Permission>),
    Release(SocketAddr),
    ChangePort(u16),
    Terminate,
}

impl Emulation {
    /// [`Self::among`] the backends a machine tries on its own.
    #[cfg(test)]
    pub(crate) fn new(
        backend: Option<input_emulation::Backend>,
        listener: LanMouseListener,
        trust: crate::transport::Trust,
    ) -> Self {
        Self::among(backend, InputEmulation::auto_order(), listener, trust)
    }

    /// Emulation through `backend`, or through the first of `candidates`
    /// that starts when none is configured.
    pub(crate) fn among(
        backend: Option<input_emulation::Backend>,
        candidates: Vec<input_emulation::Backend>,
        listener: LanMouseListener,
        trust: crate::transport::Trust,
    ) -> Self {
        let emulation_proxy =
            EmulationProxy::among(backend, candidates, listener.pressure(), trust.clone());
        let driven = emulation_proxy.driven.clone();
        let (request_tx, request_rx) = channel();
        let (event_tx, event_rx) = channel();
        let emulation_task = ListenTask {
            listener,
            emulation_proxy,
            request_rx,
            event_tx,
            trust,
            peer_of: HashMap::new(),
        };
        let task = spawn_local(emulation_task.run());
        Self {
            driven,
            task,
            request_tx,
            event_rx,
        }
    }

    /// True while a peer drives this machine, and for `quiet` after. See
    /// [`Driven::within`].
    pub(crate) fn remotely_driven_within(&self, quiet: Duration) -> bool {
        self.driven.within(quiet)
    }

    pub(crate) fn send_leave_event(&self, addr: SocketAddr) {
        self.request_tx
            .send(EmulationRequest::Release(addr))
            .expect("channel closed");
    }

    pub(crate) fn reenable(&self) {
        self.request_tx
            .send(EmulationRequest::Reenable)
            .expect("channel closed");
    }

    /// The system no longer grants `missing`, and what emulation posts is
    /// dropped without a word (#240). Emulation stops at once, letting go of
    /// nothing more, and reports them as missing; it starts again only when
    /// asked, as after any failure.
    pub(crate) fn stop_for_missing(&self, missing: Vec<input_emulation::Permission>) {
        self.request_tx
            .send(EmulationRequest::StopForMissing(missing))
            .expect("channel closed");
    }

    pub(crate) fn request_port_change(&self, port: u16) {
        self.request_tx
            .send(EmulationRequest::ChangePort(port))
            .expect("channel closed")
    }

    pub(crate) async fn event(&mut self) -> EmulationEvent {
        self.event_rx.recv().await.expect("channel closed")
    }

    /// wait for termination
    pub(crate) async fn terminate(&mut self) {
        log::debug!("terminating emulation");
        self.request_tx
            .send(EmulationRequest::Terminate)
            .expect("channel closed");
        if let Err(e) = (&mut self.task).await {
            log::warn!("{e}");
        }
    }
}

/// Reconstructs per-event relative deltas from the cumulative absolute
/// displacement carried by [`ProtoEvent::PointerMotionAbsolute`] (Stage 2).
/// Each peer's displacement is anchored at (0,0) on Enter — matching the
/// sender resetting its cumulative displacement at each crossing — and the
/// reconstructed delta is `current − previous`. Absolute displacement is
/// self-correcting: a lost or reordered update just means the next delta
/// spans the gap, so no drift accumulates (unlike a relative-delta stream).
/// The reconstructed delta is fed to the UNCHANGED injection path (the clamp
/// + edge detector on the macOS side), so the crown-jewel motion arm is
///   untouched.
///
/// Contract PR-4's sender must uphold: motion is emitted ONLY after the Enter
/// is acked. hops's capture state machine already enforces this — every event
/// during `State::WaitingForAck` becomes an Enter re-send (`capture.rs`), and
/// `PointerMotionAbsolute` would be emitted only in `State::Sending`. So every
/// `anchor()` (one per Enter re-send) lands before the first motion, and the
/// last — at the WaitingForAck→Sending boundary — is the live anchor. If a
/// future sender ever emitted motion before the Ack, this baseline would be
/// wrong; it must not.
#[derive(Default)]
struct AbsMotionReconstructor {
    prev: HashMap<SocketAddr, (f32, f32)>,
}

impl AbsMotionReconstructor {
    /// Anchor this peer at the origin — call on Enter, matching the sender's
    /// reset of its cumulative displacement at each crossing.
    fn anchor(&mut self, addr: SocketAddr) {
        self.prev.insert(addr, (0.0, 0.0));
    }

    /// Reconstruct the relative delta (f64, for the injection path) from a
    /// cumulative (vx, vy) update. A never-seen peer defaults to the origin,
    /// so a stray update before Enter degrades to "delta == absolute" rather
    /// than a jump from stale state.
    fn delta(&mut self, addr: SocketAddr, vx: f32, vy: f32) -> (f64, f64) {
        let (px, py) = self.prev.get(&addr).copied().unwrap_or((0.0, 0.0));
        self.prev.insert(addr, (vx, vy));
        ((vx - px) as f64, (vy - py) as f64)
    }

    /// Drop this peer's state — call on Leave/disconnect.
    fn forget(&mut self, addr: SocketAddr) {
        self.prev.remove(&addr);
    }
}

struct ListenTask {
    listener: LanMouseListener,
    emulation_proxy: EmulationProxy,
    request_rx: Receiver<EmulationRequest>,
    event_tx: Sender<EmulationEvent>,
    /// The store, so an expiring lease is refused AT THE POINT OF INJECTION.
    ///
    /// The sweep on the service loop catches a lapse eventually, but a timer is
    /// something a busy thread can delay. This check cannot be delayed, because
    /// it rides the attacker's own code path: to keep injecting, they have to
    /// execute it. That is the difference between a lease and a label.
    ///
    /// No lease lapses in this release (#183), so today what this refuses is a
    /// removed device; the lapse half is kept for when a term returns (#185).
    trust: crate::transport::Trust,
    /// Which peer each admitted address belongs to. Populated on accept, so the
    /// per-event check is a map lookup rather than a certificate parse. Shared
    /// with every event queued for injection, which is checked again there.
    peer_of: HashMap<SocketAddr, Rc<str>>,
}

/// The per-event check: may the peer admitted at `addr` inject input right now?
///
/// Asked for every input event, against the store as it is at that moment, so
/// a removal bites between two events rather than at the next handshake.
pub(crate) fn input_permitted<F: AsRef<str>>(
    peer_of: &HashMap<SocketAddr, F>,
    trust: &crate::transport::Trust,
    addr: SocketAddr,
) -> bool {
    peer_of
        .get(&addr)
        .is_some_and(|fp| trust.read().expect("lock").may_drive_us(fp.as_ref()))
}

/// Whether the peer at `addr` has crossed onto this machine and may inject.
/// A peer sending input without crossing is logged once, by name (#102).
fn has_crossed(
    driving: &Crossed,
    logged: &mut HashSet<SocketAddr>,
    addr: SocketAddr,
    peer: &str,
) -> bool {
    if driving.contains(&addr) {
        return true;
    }
    if logged.insert(addr) {
        log::warn!("dropped input from {addr} ({peer}): it has not crossed onto this machine");
    }
    false
}

impl ListenTask {
    /// Whose input this is, if the peer at `addr` may drive this machine right
    /// now. If not, it is released: once per refusal rather than per event,
    /// since every refused event would otherwise tear down and rebuild its
    /// handle.
    ///
    /// Every event that can move, press or take this machine comes through
    /// here: `Enter`, `Input` and absolute motion alike (#156).
    fn admit(&self, refused: &mut HashSet<SocketAddr>, addr: SocketAddr) -> Option<Rc<str>> {
        if input_permitted(&self.peer_of, &self.trust, addr) {
            if !refused.is_empty() {
                refused.remove(&addr);
            }
            return self.peer_of.get(&addr).cloned();
        }
        if refused.insert(addr) {
            // Its button- and key-ups are refused from here on too, so whatever
            // it holds would stay down until its connection ends.
            log::warn!("releasing held keys and buttons: {addr} may no longer drive this machine");
            self.emulation_proxy.remove(addr);
        }
        None
    }

    async fn run(mut self) {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        let mut last_response = HashMap::new();
        let mut absmotion = AbsMotionReconstructor::default();
        // Peers released because the trust check refused them, until one of
        // their events is permitted again.
        let mut refused = HashSet::new();
        // Peers that crossed onto this machine and have not left. Only these
        // inject: a paired peer that never sent Enter would otherwise type into
        // this machine with no crossing, no "entered" line in the log and
        // nothing in the app saying it was in control (#102). The session ends
        // on the peer's Leave, its connection closing, its reaping or a new
        // connection, never on our own release: its key-ups are still on the
        // way then.
        let mut driving = Crossed::new(self.emulation_proxy.driven.clone());
        // Peers already logged for sending input without crossing, so one
        // that keeps doing it costs one line, not one per event.
        let mut unentered_logged: HashSet<SocketAddr> = HashSet::new();
        loop {
            select! {
                e = self.listener.next() => {match e {
                    Some(ListenEvent::Msg { event, addr }) => {
                        log::trace!("{event} <-<-<-<-<- {addr}");
                        last_response.insert(addr, Instant::now());
                        match event {
                            // A peer that may not drive this machine cannot take it
                            // either: no Ack, no "entered", nothing released for it.
                            ProtoEvent::Enter(_) if self.admit(&mut refused, addr).is_none() => {}
                            ProtoEvent::Enter(pos) => {
                                if let Some(fingerprint) = self.listener.get_certificate_fingerprint(addr).await {
                                    // per-wire-event (the sender re-sends Enter until the
                                    // Ack); the once-per-crossing "entered" line is logged by
                                    // the service via hop_log::Lifecycle::Entered.
                                    log::trace!("Enter received from {addr}");
                                    self.event_tx.send(EmulationEvent::ReleaseNotify).expect("channel closed");
                                    self.listener.reply(addr, ProtoEvent::Ack(0)).await;
                                    // Anchor absolute-motion reconstruction at this
                                    // crossing (the sender resets its cumulative
                                    // displacement to 0 on Enter). Idempotent across the
                                    // pre-Ack Enter re-sends; motion only arrives after.
                                    absmotion.anchor(addr);
                                    driving.insert(addr);
                                    unentered_logged.remove(&addr);
                                    self.event_tx.send(EmulationEvent::Entered{addr, pos: to_ipc_pos(pos), fingerprint}).expect("channel closed");
                                }
                            }
                            ProtoEvent::Leave(_) => {
                                driving.remove(&addr);
                                self.emulation_proxy.remove(addr);
                                absmotion.forget(addr);
                                self.listener.reply(addr, ProtoEvent::Ack(0)).await;
                            }
                            ProtoEvent::Input(event) => {
                                // Cheap and unstarvable. Roughly 20 ns against
                                // the ~100 µs blocking syscall that dominates
                                // an injected event, so it is not measurable on
                                // the path it protects.
                                if let Some(peer) = self.admit(&mut refused, addr) {
                                    if has_crossed(&driving, &mut unentered_logged, addr, &peer) {
                                        self.emulation_proxy.consume(event, addr, peer);
                                    }
                                }
                            }
                            ProtoEvent::Ping => self.listener.reply(addr, ProtoEvent::Pong(self.emulation_proxy.emulation_active.get())).await,
                            // Peer's version handshake. Echo our own
                            // commit back so the peer's connect-side
                            // receive_loop populates its `peer_commit`,
                            // AND publish a PeerHello upward so our
                            // service can populate ours from the listen
                            // side too — the connect side is the primary
                            // path, but if the outbound direction is
                            // broken (one-way setup, NAT, peer's TCP
                            // listener down) the version display would
                            // otherwise silently say "unknown" while
                            // the peer is in fact happily talking to us.
                            ProtoEvent::Hello { commit } => {
                                self.listener.reply(addr, ProtoEvent::Hello { commit: local_commit() }).await;
                                // Advertise our own capabilities right after the Hello
                                // reply, on the same reply stream (so the peer sees Hello
                                // then Capability, in order). Unconditional: an older
                                // sender that predates the event skips the unknown type
                                // and keeps the connection alive.
                                self.listener.reply(addr, ProtoEvent::Capability { flags: local_caps() }).await;
                                if let Some(fingerprint) = self.peer_of.get(&addr).cloned() {
                                    self.event_tx.send(EmulationEvent::PeerHello { fingerprint, commit }).expect("channel closed");
                                }
                            }
                            ProtoEvent::Capability { flags } => {
                                if let Some(fingerprint) = self.peer_of.get(&addr).cloned() {
                                    self.event_tx.send(EmulationEvent::PeerCaps { fingerprint, flags }).expect("channel closed");
                                }
                            }
                            // Stage 2 absolute motion: reconstruct the per-event delta
                            // from the cumulative displacement and feed the UNCHANGED
                            // injection path (clamp + edge detector) as a relative
                            // Motion — the macOS motion arm stays untouched. `seq` is
                            // for the Stage 3 servo; unused here. Inert until a peer
                            // negotiates caps::ABSOLUTE_MOTION and emits these (PR-4).
                            ProtoEvent::PointerMotionAbsolute { seq: _, ts, vx, vy } => {
                                if let Some(peer) = self
                                    .admit(&mut refused, addr)
                                    .filter(|peer| has_crossed(&driving, &mut unentered_logged, addr, peer))
                                {
                                    let (dx, dy) = absmotion.delta(addr, vx, vy);
                                    self.emulation_proxy.consume(
                                        Event::Pointer(PointerEvent::Motion { time: ts, dx, dy }),
                                        addr,
                                        peer,
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                    Some(ListenEvent::Accept { addr, fingerprint }) => {
                        // A new connection is a new session, whatever the old
                        // one on this address was doing.
                        driving.remove(&addr);
                        unentered_logged.remove(&addr);
                        self.peer_of.insert(addr, Rc::from(fingerprint.as_str()));
                        self.event_tx.send(EmulationEvent::Connected { addr, fingerprint }).expect("channel closed");
                    }
                    // Every refused handshake goes up. Whether it may prompt, and
                    // whether it repeats one just shown, is decided in one place,
                    // behind the pairing window (`prompt_gate`, #195).
                    Some(ListenEvent::Rejected { fingerprint, addr }) => {
                        self.event_tx.send(EmulationEvent::ConnectionAttempt { fingerprint, addr }).expect("channel closed");
                    }
                    // The peer's link is gone, so its button- and key-ups can
                    // no longer arrive. Let go of what it held now, after
                    // anything it sent first, rather than at the watchdog
                    // 10-15 s later, and end its session (#156).
                    Some(ListenEvent::RemovedBy { fingerprint }) => {
                        self.event_tx.send(EmulationEvent::RemovedBy { fingerprint }).expect("channel closed");
                    }
                    Some(ListenEvent::WithoutHybrid { addr }) => {
                        self.event_tx.send(EmulationEvent::WithoutHybrid { addr }).expect("channel closed");
                    }
                    Some(ListenEvent::Closed { addr }) => {
                        log::debug!("{addr} closed its connection: letting go of anything it held");
                        self.emulation_proxy.remove(addr);
                        absmotion.forget(addr);
                        refused.remove(&addr);
                        driving.remove(&addr);
                        unentered_logged.remove(&addr);
                        // The watchdog has nothing left to find for it.
                        last_response.remove(&addr);
                        self.peer_of.remove(&addr);
                        self.event_tx.send(EmulationEvent::Disconnected { addr }).expect("channel closed");
                    }
                    None => break
                }}
                event = self.emulation_proxy.event() => {
                    self.event_tx.send(event).expect("channel closed");
                }
                request = self.request_rx.recv() => match request.expect("channel closed") {
                    // reenable emulation
                    EmulationRequest::Reenable => self.emulation_proxy.reenable(),
                    EmulationRequest::StopForMissing(missing) => self.emulation_proxy.stop_for_missing(missing),
                    // notify the other end that we hit a barrier (should release capture)
                    EmulationRequest::Release(addr) => self.listener.reply(addr, ProtoEvent::Leave(0)).await,
                    EmulationRequest::ChangePort(port) => {
                        self.listener.request_port_change(port);
                        let result = self.listener.port_changed().await;
                        self.event_tx.send(EmulationEvent::PortChanged(result)).expect("channel closed");
                    }
                    EmulationRequest::Terminate => break,
                },
                _ = interval.tick() => {
                    last_response.retain(|&addr,instant| {
                        // QUIC keep-alive handles real liveness; only treat a
                        // peer as gone after a long quiet window so normal
                        // pauses / load don't falsely release keys mid-session.
                        if instant.elapsed() > Duration::from_secs(10) {
                            log::warn!("releasing held keys and buttons: {addr} not responding!");
                            self.emulation_proxy.remove(addr);
                            // Forgotten along with the peer.
                            refused.remove(&addr);
                            driving.remove(&addr);
                            unentered_logged.remove(&addr);
                            let _ = self.event_tx.send(EmulationEvent::Disconnected { addr });
                            false
                        } else {
                            true
                        }
                    });
                }
            }
        }
        self.listener.terminate().await;
        self.emulation_proxy.terminate().await;
    }
}

/// proxy handling the actual input emulation,
/// discarding events when it is disabled
pub(crate) struct EmulationProxy {
    /// Whether a peer drives this machine. Read by the service to refuse trust
    /// GRANTS while the cursor is not ours — otherwise a peer that still holds
    /// control can drive the pointer onto an approval button and click it,
    /// manufacturing its own consent.
    driven: Rc<Driven>,
    emulation_active: Rc<Cell<bool>>,
    exit_requested: Rc<Cell<bool>>,
    request_tx: Sender<ProxyRequest>,
    event_rx: Receiver<EmulationEvent>,
    metrics: Rc<QueueMetrics>,
    task: JoinHandle<()>,
}

/// How many events the injection loop may consume before handing the runtime
/// back to every other task on the thread.
///
/// The runtime is single-threaded. A peer driving input keeps `request_rx.recv()`
/// ready forever, so without an explicit yield the injection loop is the only
/// thing that runs and a revocation cannot be serviced until the flood stops.
///
/// 8 is measured, not chosen for looking round: yielding every event costs 12.9%
/// of injection throughput, every 8 costs 1.7%, and both bound revoke latency to
/// single-digit milliseconds against 1.811 s unbounded.
///
/// NOT UNIT-TESTED, deliberately. Three attempts to assert the scheduling effect
/// from inside the same runtime were all flaky: `LocalSet` may run several ticks
/// of a spawned task per poll of the outer future, so neither "how much drained
/// before another task ran" nor "was the backlog ever seen partly drained" is
/// deterministic. A flaky test that trains people to re-run until green is worse
/// than an honest gap. The effect is measured end to end instead — revoke
/// latency under a 20,000-event flood — and that belongs in a rig check, not in
/// `cargo test`.
const YIELD_EVERY_N_EVENTS: u32 = 8;

enum ProxyRequest {
    /// An event, the address it came from, and whose it is.
    Input(Event, SocketAddr, Rc<str>),
    Remove(SocketAddr),
    Terminate,
    Reenable,
    /// End the session: the system no longer grants these.
    StopForMissing(Vec<input_emulation::Permission>),
}

/// Diagnostic counters for the network→injection queue: input events enqueued
/// (network side) vs injected (emulation side), and the peak backlog between
/// them. The runtime is single-threaded (`spawn_local` + `local_channel`), so a
/// shared `Rc<QueueMetrics>` with `Cell` is safe and lock-free. The emulation
/// task reports these once per second whenever there's input activity — this is
/// how we confirm whether the cursor lag under load is the queue backing up.
#[derive(Default)]
struct QueueMetrics {
    enqueued: Cell<u64>,
    injected: Cell<u64>,
    peak_backlog: Cell<u64>,
}

impl QueueMetrics {
    fn on_enqueue(&self) {
        let enqueued = self.enqueued.get() + 1;
        self.enqueued.set(enqueued);
        let backlog = enqueued.saturating_sub(self.injected.get());
        if backlog > self.peak_backlog.get() {
            self.peak_backlog.set(backlog);
        }
    }

    fn on_inject(&self) {
        self.injected.set(self.injected.get() + 1);
    }
}

impl EmulationProxy {
    /// [`Self::among`] the backends a machine tries on its own.
    #[cfg(test)]
    fn new(
        backend: Option<input_emulation::Backend>,
        pressure: Rc<crate::listen::InputPressure>,
        trust: crate::transport::Trust,
    ) -> Self {
        Self::among(backend, InputEmulation::auto_order(), pressure, trust)
    }

    fn among(
        backend: Option<input_emulation::Backend>,
        candidates: Vec<input_emulation::Backend>,
        pressure: Rc<crate::listen::InputPressure>,
        trust: crate::transport::Trust,
    ) -> Self {
        let (request_tx, request_rx) = channel();
        let (event_tx, event_rx) = channel();
        let emulation_active = Rc::new(Cell::new(false));
        let exit_requested = Rc::new(Cell::new(false));
        let metrics = Rc::new(QueueMetrics::default());
        let driven = Rc::new(Driven::default());
        let emulation_task = EmulationTask {
            driven: driven.clone(),
            backend,
            candidates,
            exit_requested: exit_requested.clone(),
            request_rx,
            event_tx,
            handles: Default::default(),
            next_id: 0,
            metrics: metrics.clone(),
            queued: Default::default(),
            pressure,
            trust,
            restarts: None,
            restart_with: None,
        };
        let task = spawn_local(emulation_task.run());
        Self {
            driven,
            emulation_active,
            exit_requested,
            request_tx,
            task,
            event_rx,
            metrics,
        }
    }

    /// [`Driven::within`], for this proxy's peers.
    ///
    /// Production reads this through `Emulation`, which shares the same state;
    /// this exists so the test can drive `consume()` directly without standing up
    /// a listener, hence `cfg(test)` rather than an allow(dead_code).
    #[cfg(test)]
    pub(crate) fn remotely_driven_within(&self, quiet: Duration) -> bool {
        self.driven.within(quiet)
    }

    async fn event(&mut self) -> EmulationEvent {
        let event = self.event_rx.recv().await.expect("channel closed");
        if let EmulationEvent::EmulationEnabled { .. } = event {
            self.emulation_active.replace(true);
        }
        if let EmulationEvent::EmulationDisabled = event {
            self.emulation_active.replace(false);
        }
        event
    }

    fn consume(&self, event: Event, addr: SocketAddr, peer: Rc<str>) {
        // stamped before the enabled-check: what matters is that a REMOTE peer is
        // driving, not whether we happened to act on it
        self.driven.input_now();
        // ignore events if emulation is currently disabled
        if self.emulation_active.get() {
            self.request_tx
                .send(ProxyRequest::Input(event, addr, peer))
                .expect("channel closed");
            self.metrics.on_enqueue();
        }
    }

    fn remove(&self, addr: SocketAddr) {
        self.request_tx
            .send(ProxyRequest::Remove(addr))
            .expect("channel closed");
    }

    fn reenable(&self) {
        self.request_tx
            .send(ProxyRequest::Reenable)
            .expect("channel closed");
    }

    /// Nothing more is queued from here; the session ends with `missing`.
    fn stop_for_missing(&self, missing: Vec<input_emulation::Permission>) {
        self.emulation_active.replace(false);
        self.request_tx
            .send(ProxyRequest::StopForMissing(missing))
            .expect("channel closed");
    }

    async fn terminate(&mut self) {
        self.exit_requested.replace(true);
        self.request_tx
            .send(ProxyRequest::Terminate)
            .expect("channel closed");
        crate::teardown::stop_within(
            "input emulation",
            &mut self.task,
            crate::teardown::STOP_WITHIN,
        )
        .await;
    }
}

struct EmulationTask {
    /// Told what peers hold down here, and when a teardown lets go of it.
    driven: Rc<Driven>,
    /// The backend configured, if any.
    backend: Option<input_emulation::Backend>,
    /// Tried in order when none is configured.
    candidates: Vec<input_emulation::Backend>,
    exit_requested: Rc<Cell<bool>>,
    request_rx: Receiver<ProxyRequest>,
    event_tx: Sender<EmulationEvent>,
    handles: HashMap<SocketAddr, EmulationHandle>,
    next_id: EmulationHandle,
    metrics: Rc<QueueMetrics>,
    /// What waits for injection, one queue per peer.
    queued: PeerQueues,
    /// Peers told to stop sending until their queue drains.
    pressure: Rc<crate::listen::InputPressure>,
    /// Asked again before each event is injected: a peer can lose permission
    /// while its input waits in the queue (#156).
    trust: crate::transport::Trust,
    /// The backend of the session that just ended, when it can start again
    /// with nothing shown to the user (#258).
    restarts: Option<input_emulation::Backend>,
    /// The backend an automatic restart starts, and only it: falling down
    /// the list could reach one that asks the user.
    restart_with: Option<input_emulation::Backend>,
}

/// How many requests may wait for one peer before its connection stops
/// reading. Relative motion merges, so an honest mouse never reaches this;
/// what does is a peer sending events that cannot merge faster than this
/// machine can inject them.
const PEER_QUEUE_LIMIT: usize = 256;

/// How many arrived requests are sorted into queues between two injections,
/// so a key from one peer joins its queue while another peer is flooding.
const SORT_BATCH: usize = 64;

/// What one peer has asked for and this machine has not done yet.
enum Queued {
    /// An event and the fingerprint of the peer that sent it.
    Input(Event, Rc<str>),
    /// Tear the peer's handle down, after everything it sent before.
    Remove,
}

/// Every peer's queue, served in turn (#82).
///
/// Injection used to take requests from one queue in arrival order, so a peer
/// sending faster than this machine injects pushed every other peer's input
/// behind its whole backlog. Now each peer waits in its own queue and each
/// turn injects one request from the next peer that has one.
#[derive(Default)]
struct PeerQueues {
    /// Peers with something queued, in the order they are served.
    turn: VecDeque<SocketAddr>,
    queues: HashMap<SocketAddr, VecDeque<Queued>>,
}

impl PeerQueues {
    /// Queue `item` for `addr`. Consecutive relative motion merges into one
    /// event carrying the sum: the pointer ends up in the same place, and a
    /// fast mouse costs one queue slot, not hundreds. Returns whether it merged
    /// and how many requests now wait for `addr`.
    fn push(&mut self, addr: SocketAddr, item: Queued) -> (bool, usize) {
        let queue = self.queues.entry(addr).or_default();
        if queue.is_empty() {
            self.turn.push_back(addr);
        }
        if let (
            Some(Queued::Input(Event::Pointer(PointerEvent::Motion { time, dx, dy }), queued_by)),
            Queued::Input(
                Event::Pointer(PointerEvent::Motion {
                    time: later,
                    dx: more_x,
                    dy: more_y,
                }),
                from,
            ),
        ) = (queue.back_mut(), &item)
        {
            // Only one peer's motion merges into its own: a new connection
            // from the same address may be a different machine.
            if queued_by == from {
                *dx += *more_x;
                *dy += *more_y;
                *time = *later;
                return (true, queue.len());
            }
        }
        queue.push_back(item);
        (false, queue.len())
    }

    /// The next peer's next request, and how many of that peer's are left.
    fn pop(&mut self) -> Option<(SocketAddr, Queued, usize)> {
        let addr = self.turn.pop_front()?;
        let queue = self.queues.get_mut(&addr)?;
        let item = queue.pop_front()?;
        let left = queue.len();
        if left > 0 {
            self.turn.push_back(addr);
        } else {
            self.queues.remove(&addr);
        }
        Some((addr, item, left))
    }

    fn is_empty(&self) -> bool {
        self.turn.is_empty()
    }

    /// Forget everything queued for `addr`; returns how much that was.
    fn drop_peer(&mut self, addr: SocketAddr) -> usize {
        self.turn.retain(|&a| a != addr);
        self.queues.remove(&addr).map_or(0, |q| q.len())
    }

    /// Drop everything, returning how many inputs were waiting.
    fn clear(&mut self) -> u64 {
        let inputs = self
            .queues
            .values()
            .flatten()
            .filter(|q| matches!(q, Queued::Input(..)))
            .count() as u64;
        self.turn.clear();
        self.queues.clear();
        inputs
    }
}

/// Why `emulation` may not run, or `None` when it may: a real backend, or
/// `dummy` asked for (`asked`) or overridden. A real backend the system
/// withheld a permission from on the way down to `dummy` is named, so the
/// person is told what to grant rather than only that input would be
/// discarded; the override still runs `dummy` in its place.
fn refuse_the_fall(
    emulation: &InputEmulation,
    asked: Option<input_emulation::Backend>,
    overridden: bool,
) -> Option<InputEmulationError> {
    let dummy = input_emulation::Backend::Dummy;
    if emulation.backend() != dummy || asked == Some(dummy) || overridden {
        return None;
    }
    let withheld = emulation.withheld_permissions();
    Some(if withheld.is_empty() {
        InputEmulationError::NoUsableBackend
    } else {
        InputEmulationError::Withheld(withheld.to_vec())
    })
}

/// What to tell the user about emulation that ended with `e`: the settings
/// to change when a permission is missing, and the error otherwise.
fn fault_of(e: &InputEmulationError) -> hops_ipc::EmulationFault {
    match e.missing_permissions() {
        Some(missing) if !missing.is_empty() => hops_ipc::EmulationFault::Missing(
            missing
                .iter()
                .map(|p| match p {
                    input_emulation::Permission::Accessibility => {
                        hops_ipc::Permission::Accessibility
                    }
                })
                .collect(),
        ),
        _ => hops_ipc::EmulationFault::Backend(e.to_string()),
    }
}

/// How emulation that ended with `e` starts again without being asked:
/// only after the system ended a session that ran, through a backend that
/// can start again with nothing shown to the user (`unasked`), so a restart
/// never raises a permission dialog nobody asked for (#258).
fn restart_of(e: &InputEmulationError, unasked: bool) -> Option<Restart> {
    e.restart().filter(|_| unasked)
}

/// How long after emulation ended the screen shield may take to read as
/// up, when the shield is what ended it (#258). GNOME closes remote-desktop
/// sessions as the shield goes up, before it says so: in gnome-shell 50.1
/// `activate` pushes the unlock-dialog mode, which inhibits remote access,
/// then `LockedHint` is set within milliseconds for an account with a
/// password, and the screensaver reads active only after the lock screen
/// slides in and fades (250 + 300 + 300 ms). Five seconds is several times
/// that, for a loaded machine.
const SHIELD_SETTLES: Duration = Duration::from_secs(5);

/// How often the shield is read while it settles.
const SHIELD_READ_EVERY: Duration = Duration::from_millis(250);

/// How long one reading of the shield may take before it counts as
/// unreadable: a D-Bus call has no timeout of its own, and a service that
/// never answers must not hold a restart forever.
const SHIELD_READ_TIMEOUT: Duration = Duration::from_secs(1);

/// What an automatic restart does, from what is known of the screen shield
/// (#258).
#[derive(Debug, PartialEq, Eq)]
enum Gate {
    /// Start: the shield is down.
    Go,
    /// Ask again later: the shield is up.
    Wait,
    /// Leave it to the user: whether the shield is up cannot be read, and a
    /// start under it could spend the restore token.
    WaitForUser,
}

/// An automatic restart starts only when the shield is known to be down.
fn gate(up: Option<bool>) -> Gate {
    match up {
        Some(false) => Gate::Go,
        Some(true) => Gate::Wait,
        None => Gate::WaitForUser,
    }
}

/// One reading of the shield, unreadable after [`SHIELD_READ_TIMEOUT`].
async fn read_shield(shield: &mut input_emulation::ShieldWatch) -> Option<bool> {
    tokio::time::timeout(SHIELD_READ_TIMEOUT, shield.up())
        .await
        .unwrap_or(None)
}

/// What the shield read as within [`SHIELD_SETTLES`] of the end.
#[derive(Debug, PartialEq, Eq)]
enum ShieldAtTheEnd {
    /// Up at some reading: the shield ended the session.
    Up,
    /// Down at every reading that answered.
    Down,
    /// No reading answered.
    Unreadable,
}

/// Read the shield until it reads up or [`SHIELD_SETTLES`] passes: GNOME
/// closes the session before it says the shield is up, so the first
/// reading is usually down.
async fn shield_at_the_end(shield: &mut input_emulation::ShieldWatch) -> ShieldAtTheEnd {
    let until = tokio::time::Instant::now() + SHIELD_SETTLES;
    let mut answered = false;
    loop {
        match read_shield(shield).await {
            Some(true) => return ShieldAtTheEnd::Up,
            Some(false) => answered = true,
            None => {}
        }
        if tokio::time::Instant::now() >= until {
            return if answered {
                ShieldAtTheEnd::Down
            } else {
                ShieldAtTheEnd::Unreadable
            };
        }
        tokio::time::sleep(SHIELD_READ_EVERY).await;
    }
}

/// `Some(backend)` once `backend`, whose session the screen shield ended,
/// may start again: not before `at`, and only once the shield is down,
/// read every [`RESTART_AFTER`] over one connection. `None` when anything
/// else ended it, such as the user stopping screen sharing, or when the
/// shield cannot be read: only the user starts it then (#258).
async fn restart_after_the_shield(
    at: tokio::time::Instant,
    backend: input_emulation::Backend,
) -> Option<input_emulation::Backend> {
    let mut shield = InputEmulation::shield_watch(backend);
    match shield_at_the_end(&mut shield).await {
        ShieldAtTheEnd::Up => log::info!(
            "the screen shield ended input emulation: it starts again once the shield is down"
        ),
        ShieldAtTheEnd::Down => {
            log::info!(
                "input emulation ended while the screen shield was down, as when screen \
                 sharing is stopped: it starts again only when switched on"
            );
            return None;
        }
        ShieldAtTheEnd::Unreadable => {
            log::warn!(
                "cannot tell whether the screen shield was up: input emulation starts \
                 again only when switched on"
            );
            return None;
        }
    }
    tokio::time::sleep_until(at).await;
    loop {
        match gate(read_shield(&mut shield).await) {
            Gate::Go => {
                log::info!("the screen shield is down: input emulation starts again");
                return Some(backend);
            }
            Gate::Wait => tokio::time::sleep(RESTART_AFTER).await,
            Gate::WaitForUser => {
                log::warn!(
                    "cannot tell whether the screen shield is up: input emulation starts \
                     again only when switched on"
                );
                return None;
            }
        }
    }
}

/// `restart`, or never when there is none.
async fn until_restart<T>(restart: &mut Option<LocalBoxFuture<'static, T>>) -> T {
    match restart {
        Some(restart) => restart.as_mut().await,
        None => std::future::pending().await,
    }
}

impl EmulationTask {
    async fn run(mut self) {
        loop {
            // When to start again without being asked, and through which
            // backend (#258). A refused or missing permission waits for the
            // permission watch or the user, as capture does (#240).
            let mut restart_at = None;
            let result = self.do_emulation().await;
            let restarts = self.restarts.take();
            if let Err(e) = result {
                log::warn!("input emulation exited: {e}");
                let _ = self
                    .event_tx
                    .send(EmulationEvent::EmulationFailed(fault_of(&e)));
                // Always the first wait, never a growing one as capture's:
                // the shield gate keeps a restart from repeating while the
                // screen is locked, and a failed automatic start is never
                // tried again, so a growing wait would only keep emulation
                // off for up to a minute after an unlock.
                if let (Some(_), Some(backend)) = (restart_of(&e, restarts.is_some()), restarts) {
                    restart_at = Some((tokio::time::Instant::now() + RESTART_AFTER, backend));
                }
            }
            if self.exit_requested.get() {
                break;
            }
            // wait for reenable request, or the restart. The user's request
            // is never held back by the screen shield.
            let mut restart =
                restart_at.map(|(at, backend)| restart_after_the_shield(at, backend).boxed_local());
            loop {
                tokio::select! {
                    again = until_restart(&mut restart) => match again {
                        Some(backend) => {
                            self.restart_with = Some(backend);
                            break;
                        }
                        None => restart = None,
                    },
                    r = self.request_rx.recv() => match r.expect("channel closed") {
                        ProxyRequest::Reenable => break,
                        ProxyRequest::Terminate => return,
                        // emulation inactive => drop, but keep the backlog counter honest
                        ProxyRequest::Input(..) => self.metrics.on_inject(),
                        // The system no longer grants what the backend
                        // needs: no restart until the permission watch or
                        // the user asks for one.
                        ProxyRequest::StopForMissing(..) => restart = None,
                        ProxyRequest::Remove(..) => { /* emulation inactive => ignore */ }
                    },
                }
            }
        }
    }

    async fn do_emulation(&mut self) -> Result<(), InputEmulationError> {
        log::info!("creating input emulation ...");
        // An automatic restart starts only the backend that ran, which said
        // it starts again unasked; the user's own request tries the list.
        let (backend, candidates) = match self.restart_with.take() {
            Some(again) => (Some(again), vec![]),
            None => (self.backend, self.candidates.clone()),
        };
        let chosen = async move {
            match backend {
                Some(_) => InputEmulation::new(backend).await,
                None => InputEmulation::first_that_starts(candidates).await,
            }
        };
        let mut emulation = tokio::select! {
            r = chosen => r?,
            // allow termination event while requesting input emulation
            _ = wait_for_termination(&mut self.request_rx) => return Ok(()),
        };

        // A fallback to Dummy accepts every event and throws it away while the
        // UI still reports "connected" — this project lost hours to exactly that.
        //
        // Choosing dummy deliberately (config/CLI) is legitimate and stays
        // supported. FALLING INTO it is not: it means every real backend was
        // unavailable, and the honest response is to refuse rather than pretend.
        // The Linux release shipped exactly this for months (#47) — built with
        // no backend features at all, so selection had nowhere to go.
        let overridden = std::env::var("HOPS_ALLOW_DUMMY").is_ok_and(|v| v != "0");
        if let Some(refusal) = refuse_the_fall(&emulation, self.backend, overridden) {
            log::error!(
                "input emulation fell back to `dummy` — all input would be silently \
                 discarded. Refusing. Set HOPS_ALLOW_DUMMY=1 to override."
            );
            return Err(refusal);
        }

        // used to send enabled and disabled events
        let _emulation_guard = DropGuard::new(
            self.event_tx.clone(),
            EmulationEvent::EmulationEnabled {
                needs: emulation.needs(),
            },
            EmulationEvent::EmulationDisabled,
        );
        // Only a dummy backend that RUNS discards input, so only one that runs
        // is reported as discarding; a refused one is reported by the failure
        // above, which names what to grant (#238). After the enabled event, so
        // a frontend that clears this notice when emulation changes state
        // clears an earlier one, not this.
        if emulation.backend() == input_emulation::Backend::Dummy {
            let _ = self.event_tx.send(EmulationEvent::BackendDegraded(
                emulation.backend().to_string(),
            ));
        }

        // create active handles
        if let Err(e) = self.create_clients(&mut emulation).await {
            emulation.terminate().await;
            return Err(e);
        }

        let res = self.do_emulation_session(&mut emulation).await;
        // What was still waiting goes with the session. Its peers may read
        // again, and the backlog counter stays honest.
        let waiting: Vec<SocketAddr> = self.queued.queues.keys().copied().collect();
        for addr in waiting {
            self.pressure.release(addr);
        }
        for _ in 0..self.queued.clear() {
            self.metrics.on_inject();
        }
        // Asked before the backend is torn down: whether a session the
        // system ended may start again on its own (#258).
        self.restarts = emulation.starts_unasked().then_some(emulation.backend());
        // FIXME replace with async drop when stabilized
        let was_held = emulation.holds_anything();
        emulation.terminate().await;
        self.driven.let_go(was_held, false);
        res
    }

    async fn create_clients(
        &mut self,
        emulation: &mut InputEmulation,
    ) -> Result<(), InputEmulationError> {
        for handle in self.handles.values() {
            tokio::select! {
                _ = emulation.create(*handle) => {},
                _ = wait_for_termination(&mut self.request_rx) => return Ok(()),
            }
        }
        Ok(())
    }

    async fn do_emulation_session(
        &mut self,
        emulation: &mut InputEmulation,
    ) -> Result<(), InputEmulationError> {
        // 1 Hz diagnostic report of the injection queue (input rate + backlog).
        // Only logs on active seconds, so it's silent when idle.
        let mut report = tokio::time::interval(Duration::from_secs(1));
        report.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut prev_enqueued = self.metrics.enqueued.get();
        let mut injected_since_yield: u32 = 0;
        loop {
            // Sort what has already arrived into its peers' queues first, so a
            // key from one peer joins its queue while another peer floods.
            for _ in 0..SORT_BATCH {
                match self.request_rx.recv().now_or_never() {
                    Some(request) => {
                        if let Some(end) = self.sort(request.expect("channel closed")) {
                            return end;
                        }
                    }
                    None => break,
                }
            }
            tokio::select! {
                biased;
                _ = report.tick() => {
                    let enqueued = self.metrics.enqueued.get();
                    let rate = enqueued - prev_enqueued;
                    prev_enqueued = enqueued;
                    if rate > 0 {
                        let backlog = enqueued.saturating_sub(self.metrics.injected.get());
                        let peak = self.metrics.peak_backlog.get();
                        // debug, not info: this fires once per ACTIVE second
                        // with no rotation anywhere, and accounted for the bulk
                        // of a 71.9 MB daemon log over 57 days.
                        log::debug!(
                            "[motion-metrics] {rate} input/s | backlog now {backlog} | peak {peak}"
                        );
                        self.metrics.peak_backlog.set(backlog);
                    }
                }
                _ = std::future::ready(()), if !self.queued.is_empty() => {
                    let (addr, item, left) = self.queued.pop().expect("a peer has something queued");
                    if left < PEER_QUEUE_LIMIT / 2 {
                        self.pressure.release(addr);
                    }
                    match item {
                        Queued::Input(_, peer)
                            if !self.trust.read().expect("lock").may_drive_us(&peer) =>
                        {
                            // Lost permission while this waited. Nothing it
                            // queued goes in, and what it holds is let go.
                            let dropped = self.queued.drop_peer(addr);
                            self.pressure.release(addr);
                            log::warn!(
                                "dropped {} queued event(s) and released held input: \
                                 {addr} may no longer drive this machine",
                                dropped + 1
                            );
                            if let Some(handle) = self.handles.remove(&addr) {
                                self.destroy(emulation, handle).await;
                            }
                        }
                        Queued::Input(event, _) => {
                            let handle = match self.handles.get(&addr) {
                                Some(&handle) => handle,
                                None => {
                                    let handle = self.next_id;
                                    self.next_id += 1;
                                    emulation.create(handle).await;
                                    self.handles.insert(addr, handle);
                                    handle
                                }
                            };
                            let injected = emulation.consume(event, handle).await;
                            self.driven.injected(emulation.holds_anything());
                            injected?;
                            self.metrics.on_inject();
                            // Hand the runtime back periodically. `local_channel`
                            // recv resolves immediately while the queue is
                            // non-empty, and the runtime is `new_current_thread`
                            // (main.rs:337) — so without this, a peer that floods
                            // input starves every other task on the thread,
                            // including the one that services a revocation. That is
                            // denial-of-revocation by injection: the single most
                            // likely thing an attacker does once discovered.
                            //
                            // Measured, 20,000-event backlog: revoke serviced after
                            // 1.811 s with no yield, ~2 ms yielding every 8, and the
                            // revoke was never serviced mid-flood at all. Yielding
                            // on EVERY event costs 12.9% injection throughput for
                            // 300 µs nobody can perceive; every 8 costs 1.7%.
                            injected_since_yield += 1;
                            if injected_since_yield >= YIELD_EVERY_N_EVENTS {
                                injected_since_yield = 0;
                                tokio::task::yield_now().await;
                            }
                            // adaptive edge: the backend may have concluded this
                            // event was a deliberate push past a screen edge
                            if let Some(side) = emulation.take_edge_push() {
                                self.event_tx
                                    .send(EmulationEvent::EdgePushed {
                                        addr,
                                        side: edge_to_ipc_pos(side),
                                    })
                                    .expect("channel closed");
                            }

                        }
                        Queued::Remove => {
                            if let Some(handle) = self.handles.remove(&addr) {
                                self.destroy(emulation, handle).await;
                            }
                        }
                    }
                }
                e = self.request_rx.recv() => {
                    if let Some(end) = self.sort(e.expect("channel closed")) {
                        break end;
                    }
                }
                // The system ended the session with nothing injected: known
                // now, not at the next event, so the app and the peers are
                // told at once (#258).
                e = emulation.ended() => break Err(e.into()),
            }
        }
    }

    /// Tear `handle` down, letting go of what it holds. What is let go counts
    /// as that peer's input: a button coming up completes a click.
    async fn destroy(&self, emulation: &mut InputEmulation, handle: EmulationHandle) {
        let was_held = emulation.holds(handle);
        emulation.destroy(handle).await;
        self.driven.let_go(was_held, emulation.holds_anything());
    }

    /// File one request into its peer's queue. `Some` with how the session
    /// ends, for `Terminate` and `StopForMissing`: what is still queued is
    /// then dropped, not injected.
    fn sort(&mut self, request: ProxyRequest) -> Option<Result<(), InputEmulationError>> {
        match request {
            ProxyRequest::Input(event, addr, peer) => {
                let (merged, waiting) = self.queued.push(addr, Queued::Input(event, peer));
                if merged {
                    // Merged into an event already waiting: done, as far as the
                    // backlog counter is concerned.
                    self.metrics.on_inject();
                }
                if waiting >= PEER_QUEUE_LIMIT {
                    self.pressure.hold(addr);
                }
                None
            }
            ProxyRequest::Remove(addr) => {
                self.queued.push(addr, Queued::Remove);
                None
            }
            ProxyRequest::Terminate => Some(Ok(())),
            ProxyRequest::Reenable => None,
            ProxyRequest::StopForMissing(missing) => {
                Some(Err(InputEmulationError::Revoked(missing)))
            }
        }
    }
}

fn to_ipc_pos(pos: Position) -> hops_ipc::Position {
    match pos {
        Position::Left => hops_ipc::Position::Left,
        Position::Right => hops_ipc::Position::Right,
        Position::Top => hops_ipc::Position::Top,
        Position::Bottom => hops_ipc::Position::Bottom,
    }
}

fn edge_to_ipc_pos(side: input_emulation::EdgeSide) -> hops_ipc::Position {
    match side {
        input_emulation::EdgeSide::Left => hops_ipc::Position::Left,
        input_emulation::EdgeSide::Right => hops_ipc::Position::Right,
        input_emulation::EdgeSide::Top => hops_ipc::Position::Top,
        input_emulation::EdgeSide::Bottom => hops_ipc::Position::Bottom,
    }
}

async fn wait_for_termination(rx: &mut Receiver<ProxyRequest>) {
    loop {
        match rx.recv().await.expect("channel closed") {
            ProxyRequest::Terminate => return,
            ProxyRequest::Input(..) => continue,
            ProxyRequest::Remove(_) => continue,
            ProxyRequest::Reenable => continue,
            ProxyRequest::StopForMissing(_) => continue,
        }
    }
}

struct DropGuard<T> {
    tx: Sender<T>,
    on_drop: Option<T>,
}

impl<T> DropGuard<T> {
    fn new(tx: Sender<T>, on_new: T, on_drop: T) -> Self {
        tx.send(on_new).expect("channel closed");
        let on_drop = Some(on_drop);
        Self { tx, on_drop }
    }
}

impl<T> Drop for DropGuard<T> {
    fn drop(&mut self) {
        self.tx
            .send(self.on_drop.take().expect("item"))
            .expect("channel closed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr(n: u16) -> SocketAddr {
        format!("127.0.0.1:{n}").parse().unwrap()
    }

    /// The pointer is not proof of local presence on a KVM: a peer that still
    /// holds control can drive the cursor onto an approval button and click it.
    /// The daemon refuses trust GRANTS while this reads true.
    #[test]
    fn peer_input_marks_the_machine_as_remotely_driven() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let local = tokio::task::LocalSet::new();
        local.block_on(&rt, async {
            let trust = std::sync::Arc::new(std::sync::RwLock::new(
                crate::trust::TrustStore::new(&["aa"; 32].join(":"), 0).expect("a store"),
            ));
            let proxy = EmulationProxy::new(None, Default::default(), trust);
            let window = Duration::from_secs(2);
            assert!(
                !proxy.remotely_driven_within(window),
                "a machine nobody has driven is not remotely driven"
            );

            proxy.consume(
                Event::Pointer(PointerEvent::Motion {
                    time: 0,
                    dx: 1.0,
                    dy: 0.0,
                }),
                addr(1),
                Rc::from("cc:dd"),
            );
            assert!(
                proxy.remotely_driven_within(window),
                "peer input must mark the machine as remotely driven"
            );

            // and the window is a window, not a latch
            assert!(
                !proxy.remotely_driven_within(Duration::from_nanos(1)),
                "the check must expire, or trust changes would be blocked forever"
            );
        });
    }

    // LEDGER DR-2 | class B | 1 struct state: EmulationProxy::consume into the recording backend, the driven state
    /// A key a peer holds down keeps this machine driven for as long as it is
    /// down, however long ago the peer sent it: the backend repeats a held key
    /// with nothing more arriving, so a window after its last event would
    /// open while it still types here (#107).
    #[test]
    fn a_held_key_keeps_the_machine_driven_until_it_is_let_go() {
        use crate::test_harness::{machine, run_local, trust, wait_until};
        use input_emulation::recording::{Recorded, Recording};
        use input_event::{KeyboardEvent, scancode};

        let key = |state| {
            Event::Keyboard(KeyboardEvent::Key {
                time: 0,
                key: scancode::Linux::KeyA as u32,
                state,
            })
        };
        run_local(async {
            let (us, peer) = (machine(), machine());
            let recording = Recording::new();
            let mut proxy = EmulationProxy::new(
                Some(recording.backend()),
                Default::default(),
                trust(&us, &[&peer], crate::trust::Caps::INBOUND),
            );
            tokio::time::timeout(Duration::from_secs(10), async {
                while !matches!(proxy.event().await, EmulationEvent::EmulationEnabled { .. }) {}
            })
            .await
            .expect("emulation to start");
            let from = Rc::<str>::from(peer.fingerprint.as_str());
            let recording = &recording;
            let reached = |event| {
                move || {
                    recording
                        .calls()
                        .iter()
                        .any(|c| matches!(c, Recorded::Consume(e, _) if *e == event))
                }
            };

            proxy.consume(key(1), addr(1), from.clone());
            wait_until("the key-down to be injected", DEADLINE, reached(key(1))).await;
            assert!(
                proxy.remotely_driven_within(Duration::ZERO),
                "a peer holds a key down here, and the machine reads as not driven \
                 once the window after its last event has passed"
            );

            proxy.consume(key(0), addr(1), from);
            wait_until("the key-up to be injected", DEADLINE, reached(key(0))).await;
            wait_until("the machine to read as not driven", DEADLINE, || {
                !proxy.remotely_driven_within(Duration::ZERO)
            })
            .await;
        });
    }

    // LEDGER DR-3 | class B | 1 struct state: EmulationProxy::consume into a slow recording backend, the driven state
    /// A click that waited in the queue lands when it is injected, and the
    /// quiet window runs from then (#107). Run from its arrival, a peer that
    /// queued a click behind a backlog longer than the window, then left,
    /// would have it land on an approval with the window already shut.
    #[test]
    fn input_counts_from_when_it_is_injected_not_when_it_arrived() {
        use crate::test_harness::{machine, run_local, trust, wait_until};
        use input_emulation::recording::{Recorded, Recording};
        use input_event::BTN_LEFT;

        let button = |state| {
            Event::Pointer(PointerEvent::Button {
                time: 0,
                button: BTN_LEFT,
                state,
            })
        };
        run_local(async {
            let (us, peer) = (machine(), machine());
            let recording = Recording::new();
            let mut proxy = EmulationProxy::new(
                Some(recording.backend()),
                Default::default(),
                trust(&us, &[&peer], crate::trust::Caps::INBOUND),
            );
            tokio::time::timeout(Duration::from_secs(10), async {
                while !matches!(proxy.event().await, EmulationEvent::EmulationEnabled { .. }) {}
            })
            .await
            .expect("emulation to start");
            // Injection is the slow step, so the click waits in the queue.
            recording.consume_takes(Duration::from_millis(300));
            let from = Rc::<str>::from(peer.fingerprint.as_str());

            proxy.consume(button(1), addr(1), from.clone());
            proxy.consume(button(0), addr(1), from);
            let arrived = Instant::now();
            let recording = &recording;
            wait_until("the click to be injected", DEADLINE, || {
                recording
                    .calls()
                    .iter()
                    .any(|c| matches!(c, Recorded::Consume(e, _) if *e == button(0)))
                    && !proxy.remotely_driven_within(Duration::ZERO)
            })
            .await;
            assert!(
                proxy.remotely_driven_within(arrived.elapsed()),
                "the quiet window ran from when the click arrived, not from when \
                 it was injected: a click queued behind a backlog lands with the \
                 window already shut"
            );
        });
    }

    // LEDGER DR-7 | class B | 1 struct state: EmulationProxy::consume and remove into the recording backend, the driven state
    /// The button-up a teardown sends for a peer is that peer's input, since
    /// it completes a click, and the quiet window runs from it (#107). No
    /// listener here, so nothing else (a Leave, a crossing) stamps anything:
    /// only the let-go can.
    #[test]
    fn a_button_let_go_when_a_peer_is_removed_counts_from_the_let_go() {
        use crate::test_harness::{machine, run_local, trust, wait_until};
        use input_emulation::recording::{Recorded, Recording};
        use input_event::BTN_LEFT;

        let button = |state| {
            Event::Pointer(PointerEvent::Button {
                time: 0,
                button: BTN_LEFT,
                state,
            })
        };
        run_local(async {
            let (us, peer) = (machine(), machine());
            let recording = Recording::new();
            let mut proxy = EmulationProxy::new(
                Some(recording.backend()),
                Default::default(),
                trust(&us, &[&peer], crate::trust::Caps::INBOUND),
            );
            tokio::time::timeout(Duration::from_secs(10), async {
                while !matches!(proxy.event().await, EmulationEvent::EmulationEnabled { .. }) {}
            })
            .await
            .expect("emulation to start");
            let recording = &recording;
            let reached = |event| {
                move || {
                    recording
                        .calls()
                        .iter()
                        .any(|c| matches!(c, Recorded::Consume(e, _) if *e == event))
                }
            };

            let from = Rc::<str>::from(peer.fingerprint.as_str());
            proxy.consume(button(1), addr(1), from);
            wait_until("the press to be injected", DEADLINE, reached(button(1))).await;
            let pressed = Instant::now();

            proxy.remove(addr(1));
            wait_until("the teardown to let the button go", DEADLINE, || {
                reached(button(0))() && !proxy.remotely_driven_within(Duration::ZERO)
            })
            .await;
            assert!(
                proxy.remotely_driven_within(pressed.elapsed()),
                "the button-up a teardown sent was not counted as input: the quiet \
                 window ran from the press, so a peer that pressed over an \
                 approval, waited and left had its click land unrefused"
            );
        });
    }

    /// Generous: these wait for a condition, and a loaded machine is slow.
    const DEADLINE: Duration = Duration::from_secs(20);

    #[test]
    fn reconstructs_cumulative_to_per_event_deltas() {
        let mut r = AbsMotionReconstructor::default();
        let a = addr(1);
        r.anchor(a);
        // cumulative displacement from the anchor -> per-event delta
        assert_eq!(r.delta(a, 10.0, 5.0), (10.0, 5.0)); // first, from origin
        assert_eq!(r.delta(a, 15.0, 5.0), (5.0, 0.0));
        assert_eq!(r.delta(a, 15.0, 20.0), (0.0, 15.0));
        assert_eq!(r.delta(a, 12.0, 18.0), (-3.0, -2.0)); // deltas can be negative
    }

    #[test]
    fn anchor_resets_on_reentry() {
        let mut r = AbsMotionReconstructor::default();
        let a = addr(1);
        r.anchor(a);
        r.delta(a, 100.0, 100.0); // cursor traveled far this visit
        // re-enter: the sender resets its cumulative displacement to 0, so must we
        r.anchor(a);
        assert_eq!(r.delta(a, 3.0, 3.0), (3.0, 3.0)); // NOT (3 - 100)
    }

    #[test]
    fn unseen_peer_degrades_to_absolute_not_a_jump() {
        let mut r = AbsMotionReconstructor::default();
        // no anchor() first (stray update) -> prev defaults to the origin
        assert_eq!(r.delta(addr(9), 7.0, -4.0), (7.0, -4.0));
    }

    #[test]
    fn peers_are_independent_and_forget_clears() {
        let mut r = AbsMotionReconstructor::default();
        let (a, b) = (addr(1), addr(2));
        r.anchor(a);
        r.anchor(b);
        r.delta(a, 50.0, 0.0);
        assert_eq!(r.delta(b, 4.0, 4.0), (4.0, 4.0)); // b independent of a
        r.forget(a);
        // a forgotten -> its next delta is measured from the origin again
        assert_eq!(r.delta(a, 8.0, 8.0), (8.0, 8.0));
    }

    /// End-to-end contract (PR-4 sender ⇄ PR-3 receiver): the sender accumulates
    /// deltas in f64 and puts the cumulative on the wire as f32
    /// (`abs_vx as f32`); the receiver reconstructs per-event deltas. The sum of
    /// reconstructed deltas must equal the sender's intended total displacement,
    /// to within f32 precision — no drift across a visit.
    #[test]
    fn absolute_roundtrip_preserves_total_displacement() {
        let mut r = AbsMotionReconstructor::default();
        let a = addr(1);
        r.anchor(a);
        let deltas = [
            (10.0, 5.0),
            (3.5, -2.0),
            (0.0, 8.0),
            (-4.0, -4.0),
            (1234.5, -987.25),
        ];
        let (mut avx, mut avy) = (0.0f64, 0.0f64); // sender accumulator (f64)
        let (mut rx, mut ry) = (0.0f64, 0.0f64); // sum of reconstructed deltas
        for &(dx, dy) in &deltas {
            avx += dx;
            avy += dy;
            let (rdx, rdy) = r.delta(a, avx as f32, avy as f32); // wire is f32
            rx += rdx;
            ry += rdy;
        }
        let (wx, wy) = deltas
            .iter()
            .fold((0.0f64, 0.0f64), |acc, &(x, y)| (acc.0 + x, acc.1 + y));
        assert!((rx - wx).abs() < 0.01, "x total drift: {rx} vs {wx}");
        assert!((ry - wy).abs() < 0.01, "y total drift: {ry} vs {wy}");
    }
}

#[cfg(test)]
mod held_input_is_released {
    //! Every way a peer's session on this machine ends must let go of what the
    //! peer was holding: buttons as well as keys (#89).
    //!
    //! The release was keyboard-only. A peer that vanished mid-drag left the
    //! button down here, so the drag carried on under whatever the local mouse
    //! did next, and could drop a file somewhere nobody chose.
    //!
    //! These drive the production path end to end over loopback: real dialers,
    //! the real listener and emulation task, and a recording backend in place of
    //! the OS.

    use super::*;
    use crate::test_harness::{Dialer, Machine, dialer, machine, run_local, trust, wait_until};
    use crate::trust::Caps;
    use input_emulation::ButtonScope;
    use input_emulation::recording::{Recorded, Recording};
    use input_event::{BTN_LEFT, BTN_RIGHT, KeyboardEvent, scancode};

    const KEY_A: u32 = scancode::Linux::KeyA as u32;
    const KEY_B: u32 = scancode::Linux::KeyB as u32;
    const KEY_C: u32 = scancode::Linux::KeyC as u32;

    struct Session {
        recording: Recording,
        emulation: Emulation,
        /// One per peer, each already crossed onto this machine.
        peers: Vec<Dialer>,
        /// This machine's trust store, which the listener checks per event.
        trust: crate::transport::Trust,
        /// Each peer's fingerprint, in the order of `peers`.
        fingerprints: Vec<String>,
        /// This machine, and the port it listens on, for a test that dials it
        /// without the production dialler.
        receiver: Machine,
        port: u16,
        /// Closes this machine's side of a peer's link, as removing the
        /// device does.
        revoker: crate::listen::ConnRevoker,
    }

    /// `n` senders that have crossed onto this machine and are ready to inject,
    /// into a backend whose handles share one device.
    async fn session_with(n: usize) -> Session {
        session_scoped(n, ButtonScope::Machine).await
    }

    /// [`session_with`], into a backend that counts buttons as `scope` says.
    async fn session_scoped(n: usize, scope: ButtonScope) -> Session {
        connected(n, scope, true).await
    }

    /// `n` senders connected to this machine, crossed onto it if `cross`.
    async fn connected(n: usize, scope: ButtonScope, cross: bool) -> Session {
        connected_through(n, scope, cross, None).await
    }

    /// [`connected`], with no backend configured and `next` tried after the
    /// recording's when one is given, as a machine picks its own.
    async fn connected_through(
        n: usize,
        scope: ButtonScope,
        cross: bool,
        next: Option<input_emulation::Backend>,
    ) -> Session {
        let receiver = machine();
        let senders: Vec<_> = (0..n).map(|_| machine()).collect();
        let receiver_trust = trust(
            &receiver,
            &senders.iter().collect::<Vec<_>>(),
            Caps::INBOUND,
        );
        let (clipboard_tx, _) = channel();
        let (listener, port) = LanMouseListener::bind_loopback(
            receiver.identity.clone(),
            receiver_trust.clone(),
            clipboard_tx,
        )
        .await
        .expect("listener");
        let revoker = listener.revoker();
        let recording = Recording::with_button_scope(scope);
        let emulation = match next {
            Some(next) => Emulation::among(
                None,
                vec![recording.backend(), next],
                listener,
                receiver_trust.clone(),
            ),
            None => Emulation::new(Some(recording.backend()), listener, receiver_trust.clone()),
        };
        let mut peers = vec![];
        for sender in &senders {
            let peer = dialer(
                sender,
                trust(sender, &[&receiver], Caps::OUTBOUND),
                port,
                hops_ipc::Position::Left,
            );
            peer.until_alive().await;
            if cross {
                peer.send(ProtoEvent::Enter(Position::Right)).await;
            }
            peers.push(peer);
        }
        Session {
            recording,
            emulation,
            peers,
            trust: receiver_trust,
            fingerprints: senders.iter().map(|m| m.fingerprint.clone()).collect(),
            receiver,
            port,
            revoker,
        }
    }

    async fn session() -> Session {
        session_with(1).await
    }

    fn button(button: u32, state: u32) -> Event {
        Event::Pointer(PointerEvent::Button {
            time: 0,
            button,
            state,
        })
    }

    fn key(key: u32, state: u8) -> Event {
        Event::Keyboard(KeyboardEvent::Key {
            time: 0,
            key,
            state,
        })
    }

    impl Session {
        fn dialer(&self) -> &Dialer {
            &self.peers[0]
        }

        /// Send `event` from the first peer and wait until it reaches the
        /// backend. Returns the emulation handle it was injected under.
        async fn inject(&self, event: Event) -> EmulationHandle {
            self.inject_from(0, event).await
        }

        /// [`Self::inject`] from peer `from`.
        async fn inject_from(&self, from: usize, event: Event) -> EmulationHandle {
            let before = self.consumed(event).len();
            self.peers[from].send(ProtoEvent::Input(event)).await;
            wait_until(
                &format!("{event} to reach the backend"),
                Duration::from_secs(10),
                || self.consumed(event).len() > before,
            )
            .await;
            self.consumed(event)[before].1
        }

        /// Every time `event` reached the backend: where in the log, and for
        /// which handle.
        fn consumed(&self, event: Event) -> Vec<(usize, EmulationHandle)> {
            self.recording
                .calls()
                .iter()
                .enumerate()
                .filter_map(|(at, c)| match c {
                    Recorded::Consume(e, h) if *e == event => Some((at, *h)),
                    _ => None,
                })
                .collect()
        }

        fn position(&self, event: Event) -> Option<usize> {
            self.consumed(event).first().map(|&(at, _)| at)
        }

        /// The handle each time `event` reached the backend, in order.
        fn handles_of(&self, event: Event) -> Vec<EmulationHandle> {
            self.consumed(event).iter().map(|&(_, h)| h).collect()
        }

        /// Wait for `handle` to be destroyed, and say where in the log it was.
        async fn destroyed(&self, handle: EmulationHandle) -> usize {
            let at = || {
                self.recording
                    .calls()
                    .iter()
                    .position(|c| *c == Recorded::Destroy(handle))
            };
            wait_until(
                "the peer's emulation handle to be destroyed",
                Duration::from_secs(30),
                || at().is_some(),
            )
            .await;
            at().expect("destroyed")
        }

        /// Wait for `handle` to be destroyed, then say whether `event` reached
        /// the backend for it before that.
        async fn released_before_destroy(&self, handle: EmulationHandle, event: Event) -> bool {
            let destroyed = self.destroyed(handle).await;
            self.consumed(event)
                .iter()
                .any(|&(at, h)| h == handle && at < destroyed)
        }
    }

    /// A peer that speaks the wire protocol directly, from one socket of its
    /// own, so a test can do what the production dialler never does: go
    /// quiet without closing, or open a second connection from the address
    /// of the first.
    struct RawPeer {
        endpoint: quinn::Endpoint,
        at: SocketAddr,
    }

    impl RawPeer {
        /// A peer the session's machine trusts to drive it.
        fn new(s: &Session) -> RawPeer {
            let peer = machine();
            s.trust
                .write()
                .expect("trust lock")
                .issue_confirmed(&peer.fingerprint, "raw peer", Caps::INBOUND)
                .expect("grant");
            let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().expect("loopback"))
                .expect("endpoint");
            endpoint.set_default_client_config(crate::test_harness::raw_client_config(
                &peer,
                trust(&peer, &[&s.receiver], Caps::OUTBOUND),
                1 << 20,
            ));
            RawPeer {
                endpoint,
                at: SocketAddr::new("127.0.0.1".parse().expect("loopback"), s.port),
            }
        }

        /// A new connection, crossed onto the session's machine, and the
        /// stream its input goes on.
        async fn connect(&self) -> (quinn::Connection, quinn::SendStream) {
            let conn = self
                .endpoint
                .connect(self.at, "grabbr")
                .expect("dial")
                .await
                .expect("handshake");
            let mut input = conn.open_uni().await.expect("input stream");
            crate::transport::write_frame(&mut input, ProtoEvent::Enter(Position::Right))
                .await
                .expect("enter");
            (conn, input)
        }
    }

    impl Session {
        /// Send `event` on `input` and wait until it reaches the backend.
        /// Returns the emulation handle it was injected under.
        async fn inject_on(&self, input: &mut quinn::SendStream, event: Event) -> EmulationHandle {
            let before = self.consumed(event).len();
            crate::transport::write_frame(input, ProtoEvent::Input(event))
                .await
                .expect("send");
            wait_until(
                &format!("{event} to reach the backend"),
                Duration::from_secs(10),
                || self.consumed(event).len() > before,
            )
            .await;
            self.consumed(event)[before].1
        }
    }

    // LEDGER T1 | class B | 6 struct state: Recording::calls() and the driven state after the ListenTask watchdog
    /// The case the watchdog is still for: no Leave and no close. The peer
    /// sends nothing more while its connection stays up, as when the link
    /// stalls or the other machine hangs. Only the watchdog can notice, 10-15 s
    /// later, and whatever was held must come up then. A link that closes is
    /// released at once (T60). The peer's crossing ends with it, or the
    /// requests that widen trust stay refused until the link closes (#107).
    #[test]
    fn a_peer_that_vanishes_mid_drag_leaves_no_button_held() {
        run_local(async {
            // The raw peer is the only one crossed in.
            let s = connected(0, ButtonScope::Machine, true).await;
            let peer = RawPeer::new(&s);
            let (conn, mut input) = peer.connect().await;
            let handle = s.inject_on(&mut input, button(BTN_LEFT, 1)).await;
            s.inject_on(&mut input, key(KEY_A, 1)).await;

            // Nothing more is sent, and the connection is kept open.
            assert!(
                s.released_before_destroy(handle, button(BTN_LEFT, 0)).await,
                "the peer went quiet holding the left button and it was never \
                 released here: {:?}",
                s.recording.calls()
            );
            assert!(
                s.released_before_destroy(handle, key(KEY_A, 0)).await,
                "held keys must still be released: {:?}",
                s.recording.calls()
            );
            wait_until(
                "the watchdog to end the quiet peer's crossing",
                Duration::from_secs(10),
                || !s.emulation.remotely_driven_within(Duration::ZERO),
            )
            .await;
            assert!(
                conn.close_reason().is_none(),
                "the link closed, so this did not exercise the watchdog: {:?}",
                conn.close_reason()
            );
        });
    }

    // LEDGER DR-8 | class B | 5 process-in-test + 1 struct state: a second connection from one address over loopback QUIC, the driven state
    /// A new connection from a peer's address is a new session, not yet
    /// crossed in. The old session's crossing ends there, and the quiet
    /// window runs from then; left set, the requests that widen trust stay
    /// refused until the old link closes (#107).
    #[test]
    fn a_new_connection_from_a_crossed_peers_address_ends_its_crossing() {
        run_local(async {
            let s = connected(0, ButtonScope::Machine, true).await;
            // One socket, so both connections come from one address.
            let peer = RawPeer::new(&s);
            let (_older, mut older_input) = peer.connect().await;
            wait_until(
                "the crossing to mark this machine as driven",
                Duration::from_secs(20),
                || s.emulation.remotely_driven_within(Duration::ZERO),
            )
            .await;

            let reconnecting = Instant::now();
            let _newer = peer
                .endpoint
                .connect(peer.at, "grabbr")
                .expect("dial")
                .await
                .expect("handshake");
            // The old link keeps answering, so the watchdog, which would also
            // end the crossing, never fires for it.
            let deadline = Instant::now() + Duration::from_secs(20);
            while s.emulation.remotely_driven_within(Duration::ZERO) {
                assert!(
                    Instant::now() < deadline,
                    "a new connection came from a crossed peer's address, and the \
                     old session still reads as crossed in 20s later"
                );
                crate::transport::write_frame(&mut older_input, ProtoEvent::Ping)
                    .await
                    .expect("ping");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(
                s.emulation.remotely_driven_within(reconnecting.elapsed()),
                "the crossing ended at the new connection, and the quiet window \
                 did not run from then"
            );
        });
    }

    /// How soon a closed link must be let go of here. Loopback delivers the
    /// close in about a millisecond; the watchdog, which used to be the only
    /// release, takes 10 to 15 seconds.
    const AT_ONCE: Duration = Duration::from_secs(1);

    // LEDGER T60 | class B | 6 struct state: Recording::calls() within 1 s of the peer's link closing
    /// A link that closes lets go of what its peer held at once. The peer can
    /// no longer send the ups, so nothing else will (#156).
    #[test]
    fn a_closed_link_releases_held_input_at_once() {
        run_local(async {
            let s = session().await;
            let handle = s.inject(button(BTN_LEFT, 1)).await;
            s.inject(key(KEY_A, 1)).await;

            // Close without a Leave, as a stopped service or a removed device
            // does.
            let addr = s
                .dialer()
                .clients
                .active_addr(s.dialer().handle)
                .expect("connected");
            s.dialer().conn.revoker().close_addr(addr).await;

            wait_until(
                "the closed link's held input to be released",
                AT_ONCE,
                || s.recording.calls().contains(&Recorded::Destroy(handle)),
            )
            .await;
            assert!(
                s.released_before_destroy(handle, button(BTN_LEFT, 0)).await,
                "the link closed while the left button was held and it was not \
                 released: {:?}",
                s.recording.calls()
            );
            assert!(
                s.released_before_destroy(handle, key(KEY_A, 0)).await,
                "the link closed while a key was held and it was not released: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T63 | class B | 6 struct state: Recording::calls() within 1 s of removing a peer that sent nothing since its press
    /// Removing a device while it holds a key, with nothing more on the way
    /// from it: its link is cut here, and what it held comes up at once
    /// rather than at the watchdog (#216).
    #[test]
    fn removing_a_peer_that_holds_a_key_releases_it_at_once() {
        run_local(async {
            let s = session().await;
            let handle = s.inject(key(KEY_A, 1)).await;

            // What removing the device does: no more trust, and its link cut.
            s.trust
                .write()
                .expect("trust lock")
                .forget(&s.fingerprints[0]);
            s.revoker.close_fingerprint(&s.fingerprints[0]).await;

            wait_until(
                "the removed peer's held key to be released",
                AT_ONCE,
                || s.recording.calls().contains(&Recorded::Destroy(handle)),
            )
            .await;
            assert!(
                s.released_before_destroy(handle, key(KEY_A, 0)).await,
                "the peer was removed while holding a key and it was not \
                 released: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T61 | class B | 1 return value: Emulation::event() within 1 s of the peer's link closing
    /// The service is told at once that a link closed, including one from a
    /// peer that never crossed onto this machine, so the app stops showing it
    /// as connected (#34).
    #[test]
    fn a_closed_link_is_reported_at_once_even_if_the_peer_never_crossed() {
        run_local(async {
            let mut s = connected(1, ButtonScope::Machine, false).await;
            let addr = sync(&mut s, 0)
                .await
                .iter()
                .find_map(|e| match e {
                    EmulationEvent::Connected { addr, .. } => Some(*addr),
                    _ => None,
                })
                .expect("the peer's connection was reported");

            let remote = s
                .dialer()
                .clients
                .active_addr(s.dialer().handle)
                .expect("connected");
            s.dialer().conn.revoker().close_addr(remote).await;

            let reported = tokio::time::timeout(AT_ONCE, async {
                loop {
                    if let EmulationEvent::Disconnected { addr: gone } = s.emulation.event().await {
                        if gone == addr {
                            break;
                        }
                    }
                }
            })
            .await;
            assert!(
                reported.is_ok(),
                "a peer that never crossed closed its link, and that was not \
                 reported within {AT_ONCE:?}"
            );
        });
    }

    // LEDGER T62 | class B | 6 struct state: Recording::calls() after an older connection from the same address closes
    /// Two connections from one address: the sender reached this machine
    /// again from the same socket before its old connection ended here. The
    /// old one closing must not end the new one's session or let go of what
    /// it holds.
    #[test]
    fn a_late_close_from_an_older_connection_keeps_the_newer_session() {
        run_local(async {
            let s = session().await;
            // One socket, so both connections come from one address.
            let peer = RawPeer::new(&s);
            let (older, mut older_input) = peer.connect().await;
            s.inject_on(&mut older_input, key(KEY_A, 1)).await;
            let (_newer, mut newer_input) = peer.connect().await;
            let handle = s.inject_on(&mut newer_input, key(KEY_B, 1)).await;

            older.close(0u32.into(), b"gone");
            // Loopback delivers the close in about a millisecond.
            tokio::time::sleep(Duration::from_millis(500)).await;

            s.inject_on(&mut newer_input, key(KEY_C, 1)).await;
            assert!(
                !s.recording.calls().contains(&Recorded::Destroy(handle)),
                "the older connection closed and the newer one's held keys were \
                 let go: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T69 | class B | 6 struct state + 1 return value: Recording::calls() and Emulation::event() within 1 s of one of two peers' links closing
    /// Two peers drive this machine and one link closes. That peer's held
    /// input comes up and the service is told at once, whether or not another
    /// peer is still connected; the other peer's session is left alone.
    #[test]
    fn a_closed_link_is_let_go_while_another_peer_stays_connected() {
        run_local(async {
            let mut s = session_with(2).await;
            let closing = s.inject_from(0, key(KEY_A, 1)).await;
            let staying = s.inject_from(1, key(KEY_B, 1)).await;
            assert_ne!(closing, staying, "precondition: one handle per peer");
            let addr = sync(&mut s, 0)
                .await
                .iter()
                .find_map(|e| match e {
                    EmulationEvent::Connected { addr, fingerprint }
                        if *fingerprint == s.fingerprints[0] =>
                    {
                        Some(*addr)
                    }
                    _ => None,
                })
                .expect("the closing peer's connection was reported");

            let remote = s.peers[0]
                .clients
                .active_addr(s.peers[0].handle)
                .expect("connected");
            s.peers[0].conn.revoker().close_addr(remote).await;

            let reported = tokio::time::timeout(AT_ONCE, async {
                loop {
                    if let EmulationEvent::Disconnected { addr: gone } = s.emulation.event().await {
                        if gone == addr {
                            break;
                        }
                    }
                }
            })
            .await;
            assert!(
                reported.is_ok(),
                "one of two connected peers closed its link, and that was not \
                 reported within {AT_ONCE:?}"
            );
            wait_until(
                "the closed link's held key to be released while another peer \
                 stays connected",
                AT_ONCE,
                || s.recording.calls().contains(&Recorded::Destroy(closing)),
            )
            .await;
            assert!(
                s.released_before_destroy(closing, key(KEY_A, 0)).await,
                "the closed link's held key was not released: {:?}",
                s.recording.calls()
            );

            // Its link is still up, so it keeps what it holds and still drives.
            let kept = || {
                !s.recording.calls().contains(&Recorded::Destroy(staying))
                    && s.position(key(KEY_B, 0)).is_none()
            };
            assert!(
                kept(),
                "one peer's link closed and the other's held key was let go: {:?}",
                s.recording.calls()
            );
            s.inject_from(1, key(KEY_C, 1)).await;
            assert!(
                kept(),
                "one peer's link closed and the other's held key was let go: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T2 | class B | 6 struct state: Recording::calls() after a Leave
    #[test]
    fn a_leave_releases_a_held_button_with_the_keys() {
        run_local(async {
            let s = session().await;
            let handle = s.inject(button(BTN_RIGHT, 1)).await;
            s.inject(key(KEY_A, 1)).await;

            s.dialer().send(ProtoEvent::Leave(0)).await;

            assert!(
                s.released_before_destroy(handle, button(BTN_RIGHT, 0))
                    .await,
                "a Leave while the right button was held left it down: {:?}",
                s.recording.calls()
            );
            assert!(
                s.released_before_destroy(handle, key(KEY_A, 0)).await,
                "a Leave must still release held keys: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER DR-4 | class B | 5 process-in-test + 1 struct state: Enter and Leave over loopback QUIC, the driven state
    /// A peer crossed onto this machine drives it until it leaves, whether or
    /// not it has sent anything since, and the quiet window runs from its
    /// leaving (#107).
    #[test]
    fn a_crossed_peer_drives_this_machine_until_it_leaves() {
        run_local(async {
            let s = session().await;
            wait_until(
                "the crossing to mark this machine as driven",
                Duration::from_secs(20),
                || s.emulation.remotely_driven_within(Duration::ZERO),
            )
            .await;

            let leaving = Instant::now();
            s.dialer().send(ProtoEvent::Leave(0)).await;
            wait_until(
                "the Leave to end the crossing",
                Duration::from_secs(20),
                || !s.emulation.remotely_driven_within(Duration::ZERO),
            )
            .await;
            assert!(
                s.emulation.remotely_driven_within(leaving.elapsed()),
                "a peer that sent nothing while crossed in left, and the machine \
                 read as not driven at once: the quiet window did not run from \
                 its leaving"
            );
        });
    }

    // LEDGER DR-6 | class B | 5 process-in-test + 1 struct state: Emulation::terminate with a button held over loopback QUIC, the driven state
    /// When the listener goes, every crossed peer's session goes with it, and
    /// what they held is let go. Neither may leave the machine reading as
    /// driven for good, and the let-go still counts as input (#107).
    #[test]
    fn shutting_down_ends_the_crossing_and_counts_the_let_go() {
        run_local(async {
            let mut s = session().await;
            s.inject(button(BTN_LEFT, 1)).await;
            let pressed = Instant::now();

            s.emulation.terminate().await;
            assert!(
                s.position(button(BTN_LEFT, 0)).is_some(),
                "the held button was not let go at shutdown: {:?}",
                s.recording.calls()
            );
            assert!(
                !s.emulation.remotely_driven_within(Duration::ZERO),
                "the listener is gone, yet the machine still reads as driven with \
                 no quiet window at all: widening requests stay refused until a \
                 restart"
            );
            assert!(
                s.emulation.remotely_driven_within(pressed.elapsed()),
                "the button let go at shutdown was not counted as input"
            );
        });
    }

    // LEDGER DR-5 | class B | 5 process-in-test + 1 struct state: a Leave or a closed link over loopback QUIC, the recording backend, the driven state
    /// A button a peer held comes up here when its session ends, and that up
    /// completes a click. It counts as the peer's input, so the quiet window
    /// starts again from it, however long the peer waited before leaving
    /// (#107).
    #[test]
    fn a_button_let_go_at_a_leave_is_the_peers_input() {
        run_local(a_button_let_go_at_the_end_of_a_session_is_input(true));
    }

    /// [`a_button_let_go_at_a_leave_is_the_peers_input`], when the peer drops
    /// the link instead of leaving.
    #[test]
    fn a_button_let_go_at_a_closed_link_is_the_peers_input() {
        run_local(a_button_let_go_at_the_end_of_a_session_is_input(false));
    }

    /// The peer, the only one, presses a button and then sends a Leave if
    /// `leaves`, or else closes its link.
    async fn a_button_let_go_at_the_end_of_a_session_is_input(leaves: bool) {
        let how = if leaves { "a Leave" } else { "a closed link" };
        let s = connected(usize::from(leaves), ButtonScope::Machine, true).await;
        let (handle, pressed, _conn) = if leaves {
            let handle = s.inject(button(BTN_LEFT, 1)).await;
            let pressed = Instant::now();
            s.dialer().send(ProtoEvent::Leave(0)).await;
            (handle, pressed, None)
        } else {
            let (conn, mut input) = RawPeer::new(&s).connect().await;
            let handle = s.inject_on(&mut input, button(BTN_LEFT, 1)).await;
            let pressed = Instant::now();
            conn.close(0u32.into(), b"gone");
            (handle, pressed, Some(conn))
        };
        assert!(
            s.released_before_destroy(handle, button(BTN_LEFT, 0)).await,
            "the held button was not let go at {how}: {:?}",
            s.recording.calls()
        );
        assert!(
            !s.emulation.remotely_driven_within(Duration::ZERO),
            "after {how} nothing is crossed or held, yet the machine still reads \
             as driven with no quiet window at all"
        );
        assert!(
            s.emulation.remotely_driven_within(pressed.elapsed()),
            "the button that came up at {how} was not counted as input: the quiet \
             window ran from the press, so a peer that pressed over an approval, \
             waited and left had its click land unrefused"
        );
    }

    // LEDGER T117-1 | class B | 5 log line: InputEmulation::release_held via a Leave over loopback
    /// Releasing a held key is logged at warn, the level a default install
    /// writes and macOS copies into the system log. The line says a key was
    /// released, never which one (#117).
    #[test]
    fn a_key_released_at_teardown_is_not_named_in_the_log() {
        const HELD: scancode::Linux = scancode::Linux::KeyA;
        run_local(async {
            let logs = crate::test_harness::logs::capture();
            let s = session().await;
            let handle = s.inject(key(HELD as u32, 1)).await;

            s.dialer().send(ProtoEvent::Leave(0)).await;
            assert!(
                s.released_before_destroy(handle, key(HELD as u32, 0)).await,
                "the held key must still be released: {:?}",
                s.recording.calls()
            );

            let lines = logs.lines();
            assert!(
                lines.iter().any(|l| l.level == log::Level::Trace
                    && l.target == "hops::emulation"
                    && l.text.contains("<-<-<-<-<-")
                    && l.text.contains("key(")),
                "the receiver's trace line for the key never reached the capture, \
                 so an empty result below would prove nothing: {lines:#?}"
            );
            assert!(
                lines.iter().any(|l| l.level == log::Level::Warn
                    && l.target.starts_with("input_emulation")
                    && l.text.contains("stuck key")),
                "the warn line for the released key never reached the capture: {lines:#?}"
            );
            let naming = logs.naming(HELD);
            assert!(
                naming.is_empty(),
                "the log names the key the peer typed. Raising the log level, or \
                 none at all for a warn line, must not record what someone types: \
                 {naming:#?}"
            );
        });
    }

    // LEDGER T3 | class B | 6 struct state: Recording::calls() after Emulation::terminate
    #[test]
    fn shutting_down_releases_a_held_button() {
        run_local(async {
            let mut s = session().await;
            s.inject(button(BTN_LEFT, 1)).await;

            s.emulation.terminate().await;

            let calls = s.recording.calls();
            let terminated = calls
                .iter()
                .position(|c| matches!(c, Recorded::Terminate))
                .expect("shutdown terminates the backend");
            assert!(
                s.position(button(BTN_LEFT, 0))
                    .is_some_and(|at| at < terminated),
                "shutting down while a peer held the left button left it down: {calls:?}"
            );
        });
    }

    // LEDGER T4 | class B | 6 struct state: Recording::calls() after a backend error
    /// A backend that fails ends the emulation session, which tears down every
    /// handle; that teardown must release too.
    #[test]
    fn a_backend_error_mid_drag_still_releases_the_button() {
        run_local(async {
            let s = session().await;
            let handle = s.inject(button(BTN_LEFT, 1)).await;

            let motion = Event::Pointer(PointerEvent::Motion {
                time: 0,
                dx: 1.0,
                dy: 0.0,
            });
            s.recording.fail_when(move |e| *e == motion);
            s.dialer().send(ProtoEvent::Input(motion)).await;

            assert!(
                s.released_before_destroy(handle, button(BTN_LEFT, 0)).await,
                "an emulation error mid-drag left the left button down: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T5 | class B | 6 struct state: Recording::calls() after a failed release
    /// Returning at the first failed release left everything after it held.
    #[test]
    fn one_failed_release_does_not_strand_the_rest() {
        run_local(async {
            let s = session().await;
            let handle = s.inject(button(BTN_LEFT, 1)).await;
            s.inject(button(BTN_RIGHT, 1)).await;
            s.inject(key(KEY_A, 1)).await;

            let left_up = button(BTN_LEFT, 0);
            s.recording.fail_when(move |e| *e == left_up);
            s.dialer().send(ProtoEvent::Leave(0)).await;

            assert!(
                s.released_before_destroy(handle, left_up).await,
                "the failing release must still have been attempted: {:?}",
                s.recording.calls()
            );
            assert!(
                s.released_before_destroy(handle, button(BTN_RIGHT, 0))
                    .await,
                "one failed button release stranded another button: {:?}",
                s.recording.calls()
            );
            assert!(
                s.released_before_destroy(handle, key(KEY_A, 0)).await,
                "one failed button release stranded a held key: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T6 | class B | 6 struct state: Recording::calls() after Leave from each of two peers
    /// Two peers can hold the same button at once. The machine has one left
    /// button, so the first to leave must not let go of it while the other
    /// still holds it; the last holder does. This covers teardown only; the
    /// two tests below cover a button-up arriving before a teardown.
    #[test]
    fn a_leaving_peer_keeps_a_button_another_peer_holds() {
        run_local(async {
            let s = session_with(2).await;
            let first = s.inject_from(0, button(BTN_LEFT, 1)).await;
            let second = s.inject_from(1, button(BTN_LEFT, 1)).await;
            assert_ne!(first, second, "precondition: one handle per peer");

            s.peers[0].send(ProtoEvent::Leave(0)).await;
            s.destroyed(first).await;
            assert!(
                s.position(button(BTN_LEFT, 0)).is_none(),
                "the first peer's Leave released the left button while the \
                 second peer still held it: {:?}",
                s.recording.calls()
            );

            s.peers[1].send(ProtoEvent::Leave(0)).await;
            assert!(
                s.released_before_destroy(second, button(BTN_LEFT, 0)).await,
                "the last peer holding the left button left and it stayed down: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T10 | class B | 6 struct state: Recording::calls() after a button-up from another peer, then a Leave
    /// A sender that crossed back on a new connection while holding the button
    /// lets go of it there. That button-up comes from a peer that never pressed
    /// it, yet it releases the button for the machine; the old connection's
    /// teardown must not release it a second time.
    #[test]
    fn a_button_let_go_through_another_peer_is_not_released_again() {
        run_local(async {
            let s = session_with(2).await;
            let first = s.inject_from(0, button(BTN_LEFT, 1)).await;
            let second = s.inject_from(1, button(BTN_LEFT, 0)).await;
            assert_ne!(first, second, "precondition: one handle per peer");

            s.peers[0].send(ProtoEvent::Leave(0)).await;
            s.destroyed(first).await;

            assert_eq!(
                s.consumed(button(BTN_LEFT, 0)).len(),
                1,
                "the left button came up once, through the second peer, and the \
                 first peer's teardown injected another up: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T11 | class B | 6 struct state: Recording::calls() after one of two holders clicks, then the other leaves
    /// The same when the new connection presses and releases the button itself
    /// before the old one is retired: its up releases the one machine button,
    /// so the old connection holds nothing any more.
    #[test]
    fn a_click_through_another_peer_leaves_nothing_to_release_again() {
        run_local(async {
            let s = session_with(2).await;
            let first = s.inject_from(0, button(BTN_LEFT, 1)).await;
            let second = s.inject_from(1, button(BTN_LEFT, 1)).await;
            assert_ne!(first, second, "precondition: one handle per peer");
            s.inject_from(1, button(BTN_LEFT, 0)).await;

            s.peers[0].send(ProtoEvent::Leave(0)).await;
            s.destroyed(first).await;

            assert_eq!(
                s.consumed(button(BTN_LEFT, 0)).len(),
                1,
                "the second peer clicked, which let go of the left button, and \
                 the first peer's teardown injected another up: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T12 | class B | 6 struct state: Recording::calls() after a Leave, then the peer's own late up
    /// A link that stalls past the watchdog and then recovers delivers the
    /// peer's own button-up after this machine already released the button.
    /// Injected, that second up would end whatever holds the button by then.
    #[test]
    fn a_late_button_up_after_a_teardown_is_not_injected_again() {
        run_local(async {
            let s = session().await;
            let handle = s.inject(button(BTN_LEFT, 1)).await;
            s.dialer().send(ProtoEvent::Leave(0)).await;
            s.destroyed(handle).await;
            assert_eq!(
                s.consumed(button(BTN_LEFT, 0)).len(),
                1,
                "precondition: the Leave released the left button: {:?}",
                s.recording.calls()
            );

            // The up the peer sent before it knew, then a fresh crossing and a
            // key on the same stream, so the up has been handled once the key
            // arrives. A peer that has left cannot inject, so without the
            // crossing the key would never arrive either (#102).
            s.dialer()
                .send(ProtoEvent::Input(button(BTN_LEFT, 0)))
                .await;
            s.dialer().send(ProtoEvent::Enter(Position::Right)).await;
            s.inject(key(KEY_A, 1)).await;

            assert_eq!(
                s.consumed(button(BTN_LEFT, 0)).len(),
                1,
                "the left button was released at the Leave, and the peer's late \
                 up was injected as a second one: {:?}",
                s.recording.calls()
            );
        });
    }

    /// A scroll, which the queues never merge: the flood in the fairness test
    /// has to be events that cannot be collapsed into one.
    fn scroll(value: f64) -> Event {
        Event::Pointer(PointerEvent::Axis {
            time: 0,
            axis: 0,
            value,
        })
    }

    fn motion(dx: f64) -> Event {
        Event::Pointer(PointerEvent::Motion {
            time: 0,
            dx,
            dy: 0.,
        })
    }

    /// How many events the backend took before `mark`, and whether it took it.
    fn injected_before(calls: &[Recorded], mark: Event) -> Option<usize> {
        let at = calls
            .iter()
            .position(|c| matches!(c, Recorded::Consume(e, _) if *e == mark))?;
        Some(
            calls[..at]
                .iter()
                .filter(|c| matches!(c, Recorded::Consume(..)))
                .count(),
        )
    }

    // LEDGER T27 | class B | 6 struct state: Recording::calls() order under a flood from another peer
    /// One machine sending faster than this one can inject must not hold up
    /// another machine's key.
    ///
    /// Every peer's input used to wait in one queue in arrival order, so a key
    /// from a second machine sat behind the whole backlog of the first (#82).
    /// Injection is made the slow step here, which is what a real backend is.
    #[test]
    fn a_flood_from_one_peer_does_not_delay_another_peers_key() {
        run_local(async {
            let s = session_with(2).await;
            const FLOOD: usize = 300;
            s.recording.consume_takes(Duration::from_millis(2));

            for _ in 0..FLOOD {
                s.peers[0].send(ProtoEvent::Input(scroll(1.))).await;
            }
            s.peers[1].send(ProtoEvent::Input(key(KEY_A, 1))).await;

            wait_until(
                "the second peer's key to be injected",
                Duration::from_secs(20),
                || !s.consumed(key(KEY_A, 1)).is_empty(),
            )
            .await;
            let waited =
                injected_before(&s.recording.calls(), key(KEY_A, 1)).expect("the key was injected");
            assert!(
                waited < FLOOD / 4,
                "the key waited behind {waited} of the flood's {FLOOD} events; \
                 each peer is supposed to be served in turn"
            );
        });
    }

    /// Leave's release waits its turn behind input the same peer sent first.
    ///
    /// A key-down still queued when Leave arrives must be injected before the
    /// release, or it lands on a fresh handle after everything was let go and
    /// stays held (#82).
    #[test]
    fn a_key_down_queued_before_leave_is_released_last() {
        run_local(async {
            let s = session().await;
            s.recording.consume_takes(Duration::from_millis(2));

            // Scrolls do not merge, so the key-down really waits behind them.
            for _ in 0..100 {
                s.dialer().send(ProtoEvent::Input(scroll(1.))).await;
            }
            s.dialer().send(ProtoEvent::Input(key(KEY_A, 1))).await;
            s.dialer().send(ProtoEvent::Leave(0)).await;

            let first_destroy = || {
                s.recording
                    .calls()
                    .iter()
                    .position(|c| matches!(c, Recorded::Destroy(_)))
            };
            wait_until(
                "the key-down to be injected and the peer released",
                Duration::from_secs(20),
                || s.position(key(KEY_A, 1)).is_some() && first_destroy().is_some(),
            )
            .await;
            let key_at = s
                .position(key(KEY_A, 1))
                .expect("the key-down was injected");
            let released_at = first_destroy().expect("the peer was released");
            assert!(
                key_at < released_at,
                "the key-down queued before Leave was injected at {key_at}, after the \
                 release at {released_at}: nothing would ever let it go"
            );
        });
    }

    // LEDGER T28 | class B | 6 struct state: Recording::calls() after a high-rate mouse
    /// A fast mouse costs one queue slot, not hundreds, and the pointer still
    /// ends up where it was sent.
    ///
    /// Relative motion waiting behind an injection merges into the event
    /// already queued, carrying the sum (#82).
    #[test]
    fn a_high_rate_mouse_is_merged_and_still_lands_where_it_was_sent() {
        run_local(async {
            let s = session().await;
            const MOVES: usize = 400;
            s.recording.consume_takes(Duration::from_millis(2));

            for _ in 0..MOVES {
                s.dialer().send(ProtoEvent::Input(motion(1.))).await;
            }
            // A key after the motion: once it arrives, everything sent before
            // it has been dealt with.
            s.peers[0].send(ProtoEvent::Input(key(KEY_A, 1))).await;
            wait_until(
                "the key sent after the motion to be injected",
                Duration::from_secs(20),
                || !s.consumed(key(KEY_A, 1)).is_empty(),
            )
            .await;

            let moved: f64 = s
                .recording
                .calls()
                .iter()
                .filter_map(|c| match c {
                    Recorded::Consume(Event::Pointer(PointerEvent::Motion { dx, .. }), _) => {
                        Some(*dx)
                    }
                    _ => None,
                })
                .sum();
            let injections = s
                .recording
                .calls()
                .iter()
                .filter(|c| {
                    matches!(
                        c,
                        Recorded::Consume(Event::Pointer(PointerEvent::Motion { .. }), _)
                    )
                })
                .count();
            assert_eq!(
                moved, MOVES as f64,
                "the pointer moved {moved} of the {MOVES} it was sent"
            );
            assert!(
                injections < MOVES / 2,
                "{injections} injections for {MOVES} moves: motion waiting behind \
                 an injection is supposed to merge"
            );
        });
    }

    // LEDGER T13 | class B | 6 struct state: Recording::calls() after the per-event trust check refuses the peer
    /// Send a marker the listener never refuses on peer `from`'s stream, and
    /// return every event reported until it arrives. Once it does, the listener
    /// has handled everything that peer sent before it.
    async fn sync(s: &mut Session, from: usize) -> Vec<EmulationEvent> {
        const MARKER: u32 = 0x7e57_0156;
        s.peers[from]
            .send(ProtoEvent::Capability { flags: MARKER })
            .await;
        let mut seen = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match s.emulation.event().await {
                    EmulationEvent::PeerCaps { flags: MARKER, .. } => break,
                    other => seen.push(other),
                }
            }
        })
        .await
        .expect("the marker arrived");
        seen
    }

    fn absolute(seq: u32) -> ProtoEvent {
        ProtoEvent::PointerMotionAbsolute {
            seq,
            ts: 0,
            vx: 10.0 * seq as f32,
            vy: 0.0,
        }
    }

    fn motions(s: &Session) -> usize {
        s.recording
            .calls()
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    Recorded::Consume(Event::Pointer(PointerEvent::Motion { .. }), _)
                )
            })
            .count()
    }

    /// Absolute motion is on by default, so it has to be refused like any
    /// other input once the peer may no longer drive this machine (#156).
    #[test]
    fn a_removed_peer_cannot_move_the_pointer_with_absolute_motion() {
        run_local(async {
            let mut s = session().await;
            sync(&mut s, 0).await;
            s.trust
                .write()
                .expect("trust lock")
                .forget(&s.fingerprints[0]);
            for seq in 1..=5 {
                s.peers[0].send(absolute(seq)).await;
            }
            sync(&mut s, 0).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(
                motions(&s),
                0,
                "a removed peer moved the pointer with absolute motion: {:?}",
                s.recording.calls()
            );
        });
    }

    /// A peer that may not drive this machine cannot take it either: no
    /// crossing is reported, and the sender is not told it arrived (#156).
    #[test]
    fn a_removed_peer_cannot_take_this_machine_with_enter() {
        run_local(async {
            let mut s = session().await;
            sync(&mut s, 0).await;
            s.trust
                .write()
                .expect("trust lock")
                .forget(&s.fingerprints[0]);
            s.peers[0].send(ProtoEvent::Enter(Position::Right)).await;
            let seen = sync(&mut s, 0).await;
            assert!(
                !seen.iter().any(|e| matches!(
                    e,
                    EmulationEvent::Entered { .. } | EmulationEvent::ReleaseNotify
                )),
                "a removed peer's Enter was acted on"
            );
        });
    }

    /// Input already waiting when the peer loses permission is not injected,
    /// and what the peer held is let go (#156).
    #[test]
    fn input_queued_before_a_removal_is_dropped_and_held_input_released() {
        run_local(async {
            let mut s = session().await;
            let handle = s.inject(button(BTN_LEFT, 1)).await;
            s.recording.consume_takes(Duration::from_millis(2));
            for _ in 0..100 {
                s.peers[0].send(ProtoEvent::Input(scroll(1.))).await;
            }
            s.peers[0].send(ProtoEvent::Input(key(KEY_A, 1))).await;
            // The listener has admitted all of it: the key is queued behind
            // the scrolls, which take about 200 ms to inject.
            sync(&mut s, 0).await;
            s.trust
                .write()
                .expect("trust lock")
                .forget(&s.fingerprints[0]);

            assert!(
                s.released_before_destroy(handle, button(BTN_LEFT, 0)).await,
                "the peer held the left button and lost permission, and it was \
                 never released: {:?}",
                s.recording.calls()
            );
            tokio::time::sleep(Duration::from_millis(400)).await;
            assert!(
                s.consumed(key(KEY_A, 1)).is_empty(),
                "a key queued before the peer lost permission was injected after it"
            );
            // The button it held is no longer down, so once it leaves nothing
            // keeps this machine reading as driven (#107).
            s.peers[0].send(ProtoEvent::Leave(0)).await;
            wait_until(
                "the machine to read as not driven once the peer left",
                Duration::from_secs(20),
                || !s.emulation.remotely_driven_within(Duration::ZERO),
            )
            .await;
        });
    }

    /// Losing only the right to drive this machine, while keeping the other
    /// direction, refuses its input the same way (#156).
    #[test]
    fn a_peer_that_may_only_be_driven_cannot_inject() {
        run_local(async {
            let mut s = session().await;
            sync(&mut s, 0).await;
            s.trust
                .write()
                .expect("trust lock")
                .drop_capabilities(&s.fingerprints[0], Caps::DRIVE_ME);
            s.peers[0].send(ProtoEvent::Input(key(KEY_A, 1))).await;
            s.peers[0].send(absolute(1)).await;
            sync(&mut s, 0).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(
                s.consumed(key(KEY_A, 1)).is_empty() && motions(&s) == 0,
                "a peer without the right to drive this machine injected: {:?}",
                s.recording.calls()
            );
        });
    }

    /// A paired peer that connects but never crosses cannot type into this
    /// machine or move its pointer. Once it crosses, it can (#102).
    #[test]
    fn a_peer_that_never_crossed_cannot_inject() {
        run_local(async {
            let mut s = connected(1, ButtonScope::Machine, false).await;
            s.peers[0].send(ProtoEvent::Input(key(KEY_A, 1))).await;
            s.peers[0].send(absolute(1)).await;
            sync(&mut s, 0).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert!(
                s.consumed(key(KEY_A, 1)).is_empty() && motions(&s) == 0,
                "a peer that never crossed onto this machine injected: {:?}",
                s.recording.calls()
            );

            // The same peer, permitted all along, once it has crossed.
            s.peers[0].send(ProtoEvent::Enter(Position::Right)).await;
            s.inject(key(KEY_A, 1)).await;
        });
    }

    /// Leaving ends the peer's session: a key it presses after its Leave is
    /// not injected until it crosses again (#102). A late key-up is already
    /// stopped by the held-input bookkeeping, so this needs a key-down.
    #[test]
    fn a_peer_that_left_cannot_inject_until_it_crosses_again() {
        run_local(async {
            let mut s = session().await;
            let handle = s.inject(key(KEY_A, 1)).await;
            s.dialer().send(ProtoEvent::Leave(0)).await;
            s.destroyed(handle).await;

            s.peers[0].send(ProtoEvent::Input(key(KEY_A, 1))).await;
            sync(&mut s, 0).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(
                s.consumed(key(KEY_A, 1)).len(),
                1,
                "a peer pressed a key after it left, and it was injected: {:?}",
                s.recording.calls()
            );
        });
    }

    /// Handing the pointer back does not end the peer's session: the key-ups
    /// it sent before it heard are still let in, or the keys stay held.
    #[test]
    fn key_ups_after_we_hand_the_pointer_back_are_still_injected() {
        run_local(async {
            let mut s = session().await;
            let addr = sync(&mut s, 0)
                .await
                .iter()
                .find_map(|e| match e {
                    EmulationEvent::Entered { addr, .. } => Some(*addr),
                    _ => None,
                })
                .expect("the session crossed");
            s.inject(key(KEY_A, 1)).await;

            s.emulation.send_leave_event(addr);
            s.peers[0].send(ProtoEvent::Input(key(KEY_A, 0))).await;
            sync(&mut s, 0).await;
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(
                s.consumed(key(KEY_A, 0)).len(),
                1,
                "the key-up sent as this machine handed the pointer back was \
                 dropped, so the key stays held: {:?}",
                s.recording.calls()
            );
        });
    }

    /// Revoking or letting a lease lapse refuses the peer's events at the
    /// point of injection, its button- and key-ups included. What it held must
    /// come up then, not when the session is eventually cut.
    #[test]
    fn a_peer_refused_mid_drag_leaves_nothing_held() {
        run_local(async {
            let s = session().await;
            let handle = s.inject(button(BTN_LEFT, 1)).await;
            s.inject(key(KEY_A, 1)).await;

            s.trust
                .write()
                .expect("trust lock")
                .forget(&s.fingerprints[0]);
            // Refused: the peer is no longer allowed to drive this machine.
            s.dialer()
                .send(ProtoEvent::Input(button(BTN_LEFT, 0)))
                .await;

            assert!(
                s.released_before_destroy(handle, button(BTN_LEFT, 0)).await,
                "the peer was refused while holding the left button and it was \
                 never released: {:?}",
                s.recording.calls()
            );
            assert!(
                s.released_before_destroy(handle, key(KEY_A, 0)).await,
                "the peer was refused while holding a key and it was never \
                 released: {:?}",
                s.recording.calls()
            );
            assert_eq!(
                s.consumed(button(BTN_LEFT, 0)).len(),
                1,
                "exactly one up: the release, not the refused event: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T18 | class B | 6 struct state: Recording::calls() after refused Input events, synced by a Capability marker and a permitted peer's input
    /// A refusal releases the peer once. When absolute motion still slipped
    /// past the check it re-created the handle the refusal destroyed, so
    /// releasing on every refused event tore that handle down and built it
    /// again for each pair: on wlroots a new virtual pointer and keyboard every
    /// time. Absolute motion is refused too now (#156); a release per event
    /// would have no handle to destroy, and only the repeated warning shows it.
    #[test]
    fn a_refused_peer_is_released_once_not_per_event() {
        run_local(async {
            let mut s = session_with(2).await;
            let handle = s.inject_from(0, button(BTN_LEFT, 1)).await;

            s.trust
                .write()
                .expect("trust lock")
                .forget(&s.fingerprints[0]);
            let scroll = Event::Pointer(PointerEvent::Axis {
                time: 0,
                axis: 0,
                value: 1.0,
            });
            for seq in 1..=5u32 {
                s.peers[0]
                    .send(ProtoEvent::PointerMotionAbsolute {
                        seq,
                        ts: 0,
                        vx: seq as f32,
                        vy: 0.0,
                    })
                    .await;
                s.peers[0].send(ProtoEvent::Input(scroll)).await;
            }

            // Sent on the same stream after the events above and never
            // refused, so once the listener reports it, it has handled them
            // all and queued every release they asked for.
            const MARKER: u32 = 0x7e57_0018;
            s.peers[0]
                .send(ProtoEvent::Capability { flags: MARKER })
                .await;
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if let EmulationEvent::PeerCaps { flags: MARKER, .. } =
                        s.emulation.event().await
                    {
                        break;
                    }
                }
            })
            .await
            .expect("the listener handled the refused peer's events within 10s");
            // Queued behind those releases, so once it reaches the backend so
            // has every one of them.
            s.inject_from(1, key(KEY_A, 1)).await;

            let calls = s.recording.calls();
            assert!(
                calls.contains(&Recorded::Destroy(handle)),
                "precondition: the refusal released the peer: {calls:?}"
            );
            assert!(
                s.consumed(scroll).is_empty(),
                "precondition: the refused events were not injected: {calls:?}"
            );
            let destroyed = calls
                .iter()
                .filter(|c| matches!(c, Recorded::Destroy(_)))
                .count();
            assert_eq!(
                destroyed, 1,
                "five refused events each tore the refused peer's emulation \
                 handle down again: {calls:?}"
            );
        });
    }

    // LEDGER T21 | class B | 6 struct state: Recording::calls() after a refusal, a new grant, input, and a second refusal
    /// A peer granted again after a refusal can press a button again, and a
    /// second refusal must release that too.
    #[test]
    fn a_peer_refused_again_after_a_new_grant_is_released_again() {
        run_local(async {
            let s = session().await;
            let fingerprint = &s.fingerprints[0];
            let first = s.inject(button(BTN_LEFT, 1)).await;

            let lapse = || {
                s.trust
                    .write()
                    .expect("trust lock")
                    .drop_capabilities(fingerprint, Caps::DRIVE_ME);
            };
            lapse();
            s.dialer()
                .send(ProtoEvent::Input(button(BTN_LEFT, 0)))
                .await;
            assert!(
                s.released_before_destroy(first, button(BTN_LEFT, 0)).await,
                "precondition: the first refusal released the left button: {:?}",
                s.recording.calls()
            );

            s.trust
                .write()
                .expect("trust lock")
                .issue_confirmed(fingerprint, "peer", Caps::INBOUND)
                .expect("grant again");
            let second = s.inject(button(BTN_RIGHT, 1)).await;
            assert_ne!(first, second, "precondition: a new handle");

            lapse();
            s.dialer()
                .send(ProtoEvent::Input(button(BTN_RIGHT, 0)))
                .await;
            assert!(
                s.released_before_destroy(second, button(BTN_RIGHT, 0))
                    .await,
                "the peer was granted again, pressed the right button, and was \
                 refused again, and the right button was never released: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T23 | class B | 6 struct state: Recording::calls() after A holds, B presses and lets go, then A lets go (PerHandle)
    /// Where each peer has a device of its own and presses are counted across
    /// devices (wlroots 0.19 and later), the button comes up for applications
    /// only once every device that pressed it has let go. The first holder's
    /// own up must still go out, on its own device, after another peer's up.
    #[test]
    fn per_device_every_holder_lets_go_through_its_own_device() {
        run_local(async {
            let s = session_scoped(2, ButtonScope::PerHandle).await;
            let first = s.inject_from(0, button(BTN_LEFT, 1)).await;
            let second = s.inject_from(1, button(BTN_LEFT, 1)).await;
            assert_ne!(first, second, "precondition: one handle per peer");
            s.inject_from(1, button(BTN_LEFT, 0)).await;

            s.peers[0]
                .send(ProtoEvent::Input(button(BTN_LEFT, 0)))
                .await;
            // After the up on the same stream: once this is in, so is the up.
            s.inject_from(0, key(KEY_A, 1)).await;

            assert_eq!(
                s.handles_of(button(BTN_LEFT, 0)),
                vec![second, first],
                "each device pressed the left button once, so each must let go \
                 of it once; a counted press with no up keeps it held: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T24 | class B | 6 struct state: Recording::calls() after A leaves while B holds, then B lets go (PerHandle)
    /// A peer that leaves while another still holds the same button releases
    /// its own device's press. The other device's press keeps the button
    /// down until that peer lets go.
    #[test]
    fn per_device_a_leaving_peer_releases_its_press_while_another_holds() {
        run_local(async {
            let s = session_scoped(2, ButtonScope::PerHandle).await;
            let first = s.inject_from(0, button(BTN_LEFT, 1)).await;
            let second = s.inject_from(1, button(BTN_LEFT, 1)).await;
            assert_ne!(first, second, "precondition: one handle per peer");

            s.peers[0].send(ProtoEvent::Leave(0)).await;
            assert!(
                s.released_before_destroy(first, button(BTN_LEFT, 0)).await,
                "the first peer left holding the left button on its own device \
                 and that press was never released: {:?}",
                s.recording.calls()
            );

            s.inject_from(1, button(BTN_LEFT, 0)).await;
            assert_eq!(
                s.handles_of(button(BTN_LEFT, 0)),
                vec![first, second],
                "one up per device that pressed: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T25 | class B | 6 struct state: Recording::calls() after an up from a peer holding nothing, then the holder's Leave (PerHandle)
    /// A sender that crossed back on a new connection lets go there, while
    /// its old connection still holds the press. The up goes out on the
    /// device that pressed, and that device then has nothing left to release.
    #[test]
    fn per_device_an_up_from_another_peer_goes_out_on_the_pressing_device() {
        run_local(async {
            let s = session_scoped(2, ButtonScope::PerHandle).await;
            let first = s.inject_from(0, button(BTN_LEFT, 1)).await;

            s.peers[1]
                .send(ProtoEvent::Input(button(BTN_LEFT, 0)))
                .await;
            let second = s.inject_from(1, key(KEY_A, 1)).await;
            assert_ne!(first, second, "precondition: one handle per peer");
            assert_eq!(
                s.handles_of(button(BTN_LEFT, 0)),
                vec![first],
                "the up must go out on the device that pressed the button, or \
                 that device keeps its press: {:?}",
                s.recording.calls()
            );

            s.peers[0].send(ProtoEvent::Leave(0)).await;
            s.destroyed(first).await;
            assert_eq!(
                s.consumed(button(BTN_LEFT, 0)).len(),
                1,
                "the pressing device already let go, and its teardown injected \
                 another up: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T26 | class B | 6 struct state: Recording::calls() after the same peer presses twice (PerHandle)
    /// A device holds a button once and releases it once. A second press from
    /// the same peer would be counted with no up ever to match it.
    #[test]
    fn per_device_a_repeated_press_from_the_holder_is_not_injected() {
        run_local(async {
            let s = session_scoped(1, ButtonScope::PerHandle).await;
            s.inject(button(BTN_LEFT, 1)).await;

            s.dialer()
                .send(ProtoEvent::Input(button(BTN_LEFT, 1)))
                .await;
            s.inject(key(KEY_A, 1)).await;

            assert_eq!(
                s.consumed(button(BTN_LEFT, 1)).len(),
                1,
                "a second press of a button the device already holds reached \
                 the backend: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T27 | class B | 6 struct state: Recording::calls() after a Leave, then the peer's own late up (PerHandle)
    /// The late up of T12, where each peer has its own device: nothing holds
    /// the button any more, so the up is dropped here too.
    #[test]
    fn per_device_a_late_button_up_after_a_teardown_is_not_injected_again() {
        run_local(async {
            let s = session_scoped(1, ButtonScope::PerHandle).await;
            let handle = s.inject(button(BTN_LEFT, 1)).await;
            s.dialer().send(ProtoEvent::Leave(0)).await;
            s.destroyed(handle).await;

            s.dialer()
                .send(ProtoEvent::Input(button(BTN_LEFT, 0)))
                .await;
            // A peer that has left cannot inject: cross again first (#102).
            s.dialer().send(ProtoEvent::Enter(Position::Right)).await;
            s.inject(key(KEY_A, 1)).await;

            assert_eq!(
                s.consumed(button(BTN_LEFT, 0)).len(),
                1,
                "the left button was released at the Leave, and the peer's late \
                 up was injected as a second one: {:?}",
                s.recording.calls()
            );
        });
    }

    // LEDGER T2436 | class B | 1 Emulation::event + 6 Recording::calls() after Emulation::stop_for_missing
    /// macOS took Accessibility while a peer drives this machine. What
    /// emulation posts from then on is dropped without an error, so it must
    /// stop, report the permission, and inject nothing the peer sends after
    /// (#240).
    #[test]
    fn emulation_stopped_for_a_missing_permission_says_so_and_injects_nothing_more() {
        run_local(async {
            let mut s = session().await;
            s.inject(key(KEY_A, 1)).await;
            s.inject(key(KEY_A, 0)).await;

            s.emulation
                .stop_for_missing(vec![input_emulation::Permission::Accessibility]);
            let reported = tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    if let EmulationEvent::EmulationFailed(fault) = s.emulation.event().await {
                        return fault;
                    }
                }
            })
            .await;
            // The peer may already have been told emulation is off, and
            // refuse to send: either way nothing may reach the backend.
            for event in [key(KEY_B, 1), key(KEY_B, 0)] {
                let _ = s
                    .dialer()
                    .conn
                    .send(ProtoEvent::Input(event), s.dialer().handle)
                    .await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;

            let injected_after: Vec<Event> = [key(KEY_B, 1), key(KEY_B, 0)]
                .into_iter()
                .filter(|&e| !s.consumed(e).is_empty())
                .collect();
            assert_eq!(
                (reported.ok(), injected_after),
                (
                    Some(hops_ipc::EmulationFault::Missing(vec![
                        hops_ipc::Permission::Accessibility
                    ])),
                    vec![]
                ),
                "(what emulation reported, what the peer sent after the stop that \
                 reached the backend). It must report the permission macOS took, which \
                 puts the banner up in the app (None: no failure reported), and inject \
                 nothing more"
            );
        });
    }

    /// What emulation tells the service from now until it reports itself
    /// running, or `limit` passes: `"disabled"`, `"failed"` and `"enabled"`,
    /// in order.
    async fn told_until_enabled(s: &mut Session, limit: Duration) -> Vec<&'static str> {
        let mut told = vec![];
        let _ = tokio::time::timeout(limit, async {
            loop {
                match s.emulation.event().await {
                    EmulationEvent::EmulationFailed(_) => told.push("failed"),
                    EmulationEvent::EmulationDisabled => told.push("disabled"),
                    EmulationEvent::EmulationEnabled { .. } => {
                        told.push("enabled");
                        return;
                    }
                    _ => {}
                }
            }
        })
        .await;
        told
    }

    /// A session already reported running, whose backend can start again
    /// with nothing shown to the user when `unasked`.
    async fn running(unasked: bool) -> Session {
        running_through(unasked, None).await
    }

    /// [`running`], with `next` tried after the recording's.
    async fn running_through(unasked: bool, next: Option<input_emulation::Backend>) -> Session {
        let mut s = connected_through(1, ButtonScope::Machine, true, next).await;
        if unasked {
            s.recording.starts_without_asking();
        }
        assert_eq!(
            told_until_enabled(&mut s, Duration::from_secs(10)).await,
            ["enabled"],
            "emulation never reported it started"
        );
        s.inject(key(KEY_A, 1)).await;
        s.inject(key(KEY_A, 0)).await;
        s
    }

    /// End the session from the system's side with no event injected, with
    /// the screen shield reading `shield` from then on, and return what the
    /// service is told within a second.
    async fn end_with_shield(s: &mut Session, shield: Option<bool>) -> Vec<&'static str> {
        s.recording.shield(shield);
        s.recording.end_session();
        told_until_enabled(s, Duration::from_secs(1)).await
    }

    /// Long enough for an automatic restart to have happened: the shield
    /// settled, then three times the first wait.
    const PAST_A_RESTART: Duration = Duration::from_secs(8);

    // LEDGER | behaviour | 1 Emulation::event while the shield is up, then down, with no Reenable
    /// A Linux receiver whose screen locked had its libei stream closed by
    /// GNOME's shield, and emulation stayed off until someone switched it
    /// on again (#258). The end is reported when it happens, emulation does
    /// not start while the shield is up, since a start refused under it
    /// spends the portal's restore token, and it starts on its own once
    /// the shield is down.
    #[test]
    fn emulation_the_shield_ended_starts_again_once_the_shield_is_down() {
        run_local(async {
            let mut s = running(true).await;
            let ended = end_with_shield(&mut s, Some(true)).await;
            let shielded = told_until_enabled(&mut s, PAST_A_RESTART).await;
            s.recording.shield(Some(false));
            let down = told_until_enabled(&mut s, Duration::from_secs(10)).await;
            assert_eq!(
                (ended, shielded, down),
                (vec!["disabled", "failed"], vec![], vec!["enabled"]),
                "(what emulation told the service within a second of the end, while the \
                 shield stayed up, once it was down)"
            );
            // The sender, told emulation was off, hears it is on again.
            s.dialer().until_alive().await;
            s.inject(key(KEY_B, 1)).await;
            s.inject(key(KEY_B, 0)).await;
        });
    }

    // LEDGER | behaviour | 1 Emulation::event when the shield reads up only after the end
    /// GNOME closes the session before it says the shield is up: LockedHint
    /// follows in milliseconds, and the screensaver reads active about
    /// 850 ms later on the animated lock. A shield that reads down at the
    /// end and up within the settle window still ended the session (#258).
    #[test]
    fn a_shield_that_reads_up_only_after_the_end_still_restarts_emulation() {
        run_local(async {
            let mut s = running(true).await;
            let ended = end_with_shield(&mut s, Some(false)).await;
            // `end_with_shield` waited a second already: the shield is now
            // seen 1.6 s after the end, as on a slow lock animation.
            tokio::time::sleep(Duration::from_millis(600)).await;
            s.recording.shield(Some(true));
            tokio::time::sleep(Duration::from_secs(1)).await;
            s.recording.shield(Some(false));
            let down = told_until_enabled(&mut s, Duration::from_secs(10)).await;
            assert_eq!(
                (ended, down),
                (vec!["disabled", "failed"], vec!["enabled"]),
                "(what emulation told the service at the end, once the shield that \
                 came up after it went down)"
            );
        });
    }

    // LEDGER | behaviour | 1 Emulation::event timings over repeated shield ends
    /// The screen locked again and again: each unlock brings emulation back
    /// after the first wait, not after one that has grown to a minute
    /// (#258).
    #[test]
    fn emulation_after_repeated_locks_starts_again_without_a_growing_wait() {
        run_local(async {
            let mut s = running(true).await;
            let mut waits = vec![];
            for _ in 0..4 {
                let ended = tokio::time::Instant::now();
                assert_eq!(
                    end_with_shield(&mut s, Some(true)).await,
                    ["disabled", "failed"]
                );
                s.recording.shield(Some(false));
                assert_eq!(
                    told_until_enabled(&mut s, Duration::from_secs(20)).await,
                    ["enabled"]
                );
                waits.push(ended.elapsed());
            }
            // Doubling from 1 s, the fourth wait would be 8 s.
            assert!(
                waits.iter().all(|w| *w < Duration::from_secs(3)),
                "each restart after an unlock must take the same short wait; the \
                 waits from the end until emulation ran again were {waits:?}"
            );
        });
    }

    // LEDGER | behaviour | 1 Emulation::event when reading the shield hangs, then answers
    /// A service that never answers is unreadable after a second, so only
    /// the user starts emulation; a reading that answers late is not trusted
    /// after the fact (#258).
    #[test]
    fn a_shield_reading_that_hangs_waits_for_the_user() {
        run_local(async {
            let mut s = running(true).await;
            let ended = end_with_shield(&mut s, Some(true)).await;
            s.recording.stall_shield(true);
            tokio::time::sleep(SHIELD_READ_TIMEOUT + 2 * RESTART_AFTER).await;
            s.recording.shield(Some(false));
            s.recording.stall_shield(false);
            let unasked = told_until_enabled(&mut s, 4 * RESTART_AFTER).await;
            s.emulation.reenable();
            let asked = told_until_enabled(&mut s, Duration::from_secs(10)).await;
            assert_eq!(
                (ended, unasked, asked),
                (vec!["disabled", "failed"], vec![], vec!["enabled"]),
                "(what emulation told the service at the end, after the hung reading \
                 answered down, after the user asked)"
            );
        });
    }

    // LEDGER | behaviour | 1 Emulation::event after an end with the shield down, then with a Reenable
    /// GNOME's "Stop Screen Sharing" ends hops' session with the shield
    /// down. That is the user switching it off, and is never undone on its
    /// own (#258).
    #[test]
    fn emulation_ended_with_the_shield_down_waits_for_the_user() {
        run_local(async {
            let mut s = running(true).await;
            let ended = end_with_shield(&mut s, Some(false)).await;
            let unasked = told_until_enabled(&mut s, PAST_A_RESTART).await;
            s.emulation.reenable();
            let asked = told_until_enabled(&mut s, Duration::from_secs(10)).await;
            assert_eq!(
                (ended, unasked, asked),
                (vec!["disabled", "failed"], vec![], vec!["enabled"]),
                "(what emulation told the service at the end, before the user asked, \
                 after). It must stay off until asked"
            );
        });
    }

    // LEDGER | behaviour | 1 Emulation::event after a shield end through a backend that would ask the user
    /// A backend that would ask the user again, such as the portal without
    /// a restore token, is not started by anything but the user: a dialog
    /// nobody asked for must never appear (#258).
    #[test]
    fn emulation_that_would_ask_the_user_waits_for_the_user() {
        run_local(async {
            let mut s = running(false).await;
            let ended = end_with_shield(&mut s, Some(true)).await;
            s.recording.shield(Some(false));
            let unasked = told_until_enabled(&mut s, PAST_A_RESTART).await;
            assert_eq!(
                (ended, unasked),
                (vec!["disabled", "failed"], vec![]),
                "(what emulation told the service at the end, after the shield went \
                 down). It must stay off until asked"
            );
        });
    }

    // LEDGER | behaviour | 1 Emulation::event when the shield cannot be read, then with a Reenable
    /// Not knowing whether the shield is up stops the automatic restart for
    /// good: only the user starts emulation, and the user is never held back
    /// by it (#258).
    #[test]
    fn emulation_that_cannot_read_the_shield_waits_for_the_user() {
        run_local(async {
            let mut s = running(true).await;
            let ended = end_with_shield(&mut s, Some(true)).await;
            s.recording.shield(None);
            let unread = told_until_enabled(&mut s, PAST_A_RESTART).await;
            // Readable again, and down: still nothing without the user.
            s.recording.shield(Some(false));
            let readable = told_until_enabled(&mut s, 3 * RESTART_AFTER).await;
            s.recording.shield(None);
            s.emulation.reenable();
            let asked = told_until_enabled(&mut s, Duration::from_secs(10)).await;
            assert_eq!(
                (ended, unread, readable, asked),
                (vec!["disabled", "failed"], vec![], vec![], vec!["enabled"]),
                "(what emulation told the service at the end, while the shield could not \
                 be read, once it could, after the user asked). Only the user's request \
                 may start it"
            );
        });
    }

    // LEDGER | behaviour | 1 Emulation::event after an automatic restart fails to start
    /// An automatic restart that cannot start is not tried again: on the
    /// portal, the attempt spent the restore token, so the next one would
    /// show the dialog (#258).
    #[test]
    fn an_automatic_restart_that_cannot_start_waits_for_the_user() {
        run_local(async {
            let mut s = running(true).await;
            let ended = end_with_shield(&mut s, Some(true)).await;
            s.recording.refuse_permission();
            s.recording.shield(Some(false));
            let after = told_until_enabled(&mut s, PAST_A_RESTART).await;
            assert_eq!(
                (ended, after),
                (vec!["disabled", "failed"], vec!["failed"]),
                "(what emulation told the service at the end, after the shield went \
                 down). It must try once and then wait for the user"
            );
        });
    }

    // LEDGER | behaviour | 1 Emulation::event + 6 Recording::started() of the backend after the one that ran
    /// An automatic restart starts only the backend that ran. Falling down
    /// the list could reach one that asks the user, such as the portal
    /// backend with no restore token; the user's own request may (#258).
    #[test]
    fn an_automatic_restart_never_falls_back_to_another_backend() {
        run_local(async {
            let next = Recording::new();
            let mut s = running_through(true, Some(next.backend())).await;
            let ended = end_with_shield(&mut s, Some(true)).await;
            s.recording.refuse_permission();
            s.recording.shield(Some(false));
            let after = told_until_enabled(&mut s, PAST_A_RESTART).await;
            let next_started = next.started();
            s.emulation.reenable();
            let asked = told_until_enabled(&mut s, Duration::from_secs(10)).await;
            assert_eq!(
                (ended, after, next_started, asked, next.started()),
                (
                    vec!["disabled", "failed"],
                    vec!["failed"],
                    0,
                    vec!["enabled"],
                    1
                ),
                "(what emulation told the service at the end, after the automatic \
                 restart, how often the next backend started then, what it was told \
                 after the user asked, how often the next backend started then)"
            );
        });
    }
}

#[cfg(test)]
mod emulation_starts_again_only_unasked {
    //! Which ends of emulation start it again without the user asking
    //! (#258).

    use super::{Gate, gate, restart_of};
    use input_emulation::recording::RecordingEmulationCreationError;
    use input_emulation::{
        EmulationCreationError, EmulationError, InputEmulationError, Permission, Restart,
    };

    // LEDGER | behaviour | 1 return value: gate for each answer about the screen shield
    #[test]
    fn an_automatic_restart_starts_only_when_the_shield_is_known_to_be_down() {
        assert_eq!(
            [gate(Some(false)), gate(Some(true)), gate(None)],
            [Gate::Go, Gate::Wait, Gate::WaitForUser],
            "(down, up, cannot be read)"
        );
    }

    // LEDGER | behaviour | 1 return value: restart_of for each way emulation ends
    #[test]
    fn only_a_session_the_system_ended_starts_again_and_only_unasked() {
        let ended = || InputEmulationError::Emulate(EmulationError::EndOfStream);
        let accessibility = || vec![Permission::Accessibility];
        assert_eq!(
            [
                restart_of(&ended(), true),
                restart_of(&ended(), false),
                restart_of(&InputEmulationError::Revoked(accessibility()), true),
                restart_of(&InputEmulationError::Withheld(accessibility()), true),
                restart_of(
                    &InputEmulationError::Create(EmulationCreationError::Recording(
                        RecordingEmulationCreationError::Refused
                    )),
                    true
                ),
                restart_of(
                    &InputEmulationError::Create(EmulationCreationError::NoAvailableBackend),
                    true
                ),
                restart_of(&InputEmulationError::NoUsableBackend, true),
            ],
            [Some(Restart::Backoff), None, None, None, None, None, None],
            "(the system ended a session, the same through a backend that would ask \
             the user, a permission taken, a permission withheld, a permission \
             refused at start, no backend started, a fall to dummy refused)"
        );
    }
}

#[cfg(test)]
mod a_pairing_approved_both_ways {
    //! Two machines that each approved the other in both directions drive each
    //! other (#166). The first approval on each side lets one machine drive the
    //! other; the second, the reverse. Everything is the production path: the
    //! grant door the approval prompt calls, both TLS verifiers, the listener,
    //! the per-event check and the emulation task, into a recording backend.

    use super::*;
    use crate::service::grant_for_attempt;
    use crate::test_harness::{Dialer, Machine, dialer, machine, run_local, wait_until};
    use crate::transport::Trust;
    use crate::trust::TrustStore;
    use hops_ipc::AttemptOrigin;
    use input_emulation::recording::{Recorded, Recording};
    use input_event::{KeyboardEvent, scancode};
    use std::sync::{Arc, RwLock};

    /// One machine: its store, and the listener and emulation it receives on.
    struct Side {
        machine: Machine,
        trust: Trust,
        recording: Recording,
        _emulation: Emulation,
        port: u16,
    }

    async fn side() -> Side {
        let machine = machine();
        let trust: Trust = Arc::new(RwLock::new(
            TrustStore::new(&machine.fingerprint, 0).expect("our fingerprint"),
        ));
        let (clipboard_tx, _) = channel();
        let (listener, port) =
            LanMouseListener::bind_loopback(machine.identity.clone(), trust.clone(), clipboard_tx)
                .await
                .expect("listener");
        let recording = Recording::new();
        let emulation = Emulation::new(Some(recording.backend()), listener, trust.clone());
        Side {
            machine,
            trust,
            recording,
            _emulation: emulation,
            port,
        }
    }

    /// What the approval prompt does when the user says yes to `peer`, and
    /// the number is then confirmed on both machines if the pairing is new.
    fn approve(on: &Side, peer: &Side, origin: AttemptOrigin) {
        let mut trust = on.trust.write().expect("trust lock");
        grant_for_attempt(
            &mut trust,
            &peer.machine.fingerprint,
            "the other machine",
            Some(origin),
            // The direction these tests pair in: the machine that knocked
            // controls, and the one dialled is controlled.
            match origin {
                AttemptOrigin::Inbound => hops_ipc::Controller::ThatMachine,
                AttemptOrigin::OutboundDial => hops_ipc::Controller::ThisMachine,
            },
            false,
        )
        .expect("the approval grants");
        if trust.is_pairing(&peer.machine.fingerprint) {
            trust
                .confirm(&peer.machine.fingerprint)
                .expect("both machines confirmed the number");
        }
    }

    /// `from` dials `to` and crosses onto it.
    async fn drive(from: &Side, to: &Side) -> Dialer {
        let d = dialer(
            &from.machine,
            from.trust.clone(),
            to.port,
            hops_ipc::Position::Left,
        );
        d.until_alive().await;
        d.send(ProtoEvent::Enter(Position::Right)).await;
        d
    }

    fn key(key: u32) -> Event {
        Event::Keyboard(KeyboardEvent::Key {
            time: 0,
            key,
            state: 1,
        })
    }

    /// Send `event` over `d` and wait for it to reach `to`'s backend.
    async fn types(d: &Dialer, to: &Side, event: Event, what: &str) {
        let arrived = || {
            to.recording
                .calls()
                .iter()
                .any(|c| matches!(c, Recorded::Consume(e, _) if *e == event))
        };
        d.send(ProtoEvent::Input(event)).await;
        wait_until(what, Duration::from_secs(10), arrived).await;
    }

    // LEDGER T4 | class B | 6 struct state: Recording::calls() after service::grant_for_attempt on both machines, over LanMouseListener, Emulation and LanMouseConnection
    #[test]
    fn a_pairing_approved_both_ways_carries_input_both_ways() {
        run_local(async {
            let a = side().await;
            let b = side().await;

            // B drives A: A approved B's knock, B approved A answering its dial.
            approve(&a, &b, AttemptOrigin::Inbound);
            approve(&b, &a, AttemptOrigin::OutboundDial);
            let b_to_a = drive(&b, &a).await;
            types(
                &b_to_a,
                &a,
                key(scancode::Linux::KeyA as u32),
                "B's first key to reach A",
            )
            .await;

            // Then A drives B: the reverse approval on each machine.
            approve(&a, &b, AttemptOrigin::OutboundDial);
            approve(&b, &a, AttemptOrigin::Inbound);
            let a_to_b = drive(&a, &b).await;
            types(
                &a_to_b,
                &b,
                key(scancode::Linux::KeyB as u32),
                "A's key to reach B",
            )
            .await;

            // B still drives A, on the connection it already had...
            types(
                &b_to_a,
                &a,
                key(scancode::Linux::KeyC as u32),
                "B's key to reach A after A was approved to drive B (#166: the \
                 second approval replaced the first)",
            )
            .await;
            // ...and on a new one, which passes both verifiers again.
            let again = drive(&b, &a).await;
            types(
                &again,
                &a,
                key(scancode::Linux::KeyD as u32),
                "B's key to reach A over a new connection",
            )
            .await;
        });
    }
}

#[cfg(test)]
mod a_fall_to_dummy_names_what_was_withheld {
    //! A Mac without Accessibility falls past its real backend to `dummy`,
    //! which is refused. The refusal names the permission, so the app can
    //! say what to grant; the override still runs `dummy`.
    //!
    //! The emulations here are chosen the way a Mac chooses its own, with
    //! no backend configured: the recording stand-in refused its permission,
    //! then `dummy`.

    use super::{InputEmulationError, fault_of, refuse_the_fall};
    use crate::test_harness::run_local;
    use hops_ipc::{EmulationFault, Permission};
    use input_emulation::recording::Recording;
    use input_emulation::{Backend, InputEmulation};

    async fn chosen(backends: impl IntoIterator<Item = Backend>) -> InputEmulation {
        InputEmulation::first_that_starts(backends)
            .await
            .expect("dummy always starts")
    }

    // LEDGER G2-4 | class B | 1 return value: refuse_the_fall over emulations from first_that_starts, folded by fault_of
    #[test]
    fn the_refusal_names_the_permission_and_the_override_still_runs() {
        run_local(async {
            let refused = Recording::new();
            refused.refuse_permission();
            let fell_past_refusal = chosen([refused.backend(), Backend::Dummy]).await;
            let gone = Recording::new().backend();
            let fell_past_failure = chosen([gone, Backend::Dummy]).await;
            let working = Recording::new();
            let real = chosen([working.backend(), Backend::Dummy]).await;
            let told = |e: &InputEmulation, asked: Option<Backend>, overridden: bool| {
                refuse_the_fall(e, asked, overridden).map(|e| fault_of(&e))
            };
            assert_eq!(
                told(&fell_past_refusal, None, false),
                Some(EmulationFault::Missing(vec![Permission::Accessibility])),
                "a fall past a backend refused Accessibility must name it"
            );
            assert!(
                matches!(
                    refuse_the_fall(&fell_past_failure, None, false),
                    Some(InputEmulationError::NoUsableBackend)
                ),
                "a fall past backends that failed otherwise names no permission"
            );
            assert_eq!(
                (
                    told(&fell_past_refusal, Some(Backend::Dummy), false),
                    told(&fell_past_refusal, None, true),
                    told(&real, None, false),
                ),
                (None, None, None),
                "(dummy asked for, HOPS_ALLOW_DUMMY set, a real backend): each runs"
            );
            for e in [fell_past_refusal, fell_past_failure, real] {
                let mut e = e;
                e.terminate().await;
            }
        });
    }
}
